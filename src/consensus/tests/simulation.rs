//! In-process only. Four generated identities, three Simplex engines and one
//! Commonware fault actor. No external peers, databases or caller-supplied keys.
use super::{event, fixture};
use crate::{
    consensus::{
        block::VesBlock, epoch::Registry, execution::Ledger, faults::Monitor, node::fixed_config,
        recovery, Decision, Genesis, Header, Proof, Scheme, SimplexProfile,
    },
    crypto::AgentSigningKey,
    infra::ves_commitment::merkle,
    VesEventEnvelope,
};
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    simplex::{
        self,
        elector::{Random, RandomVersion},
        mocks::{conflicter, impersonator, nuller},
        types::{Activity, Context, Finalization, Notarize, Proposal, Vote},
    },
    types::{Epoch, Round, View},
    Automaton, CertifiableAutomaton, Relay, Reporter,
};
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    },
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest,
    Digestible, Sha256, Signer,
};
use commonware_p2p::{
    simulated::{self, Config, Link, Network},
    Receiver, Recipients, Sender,
};
use commonware_runtime::{
    buffer::paged::CacheRef, deterministic, Clock, Metrics, Quota, Runner, Supervisor,
};
use commonware_utils::{probability, N3f1, NZUsize, NZU16, NZU32};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const HEIGHT: usize = 6;
const RING_OUTAGE: Duration = Duration::from_secs(8);
type Batch = Vec<VesEventEnvelope>;
type Certificate = Finalization<Scheme, Digest>;
type Blocks = Arc<Mutex<BTreeMap<Digest, VesBlock>>>;

// The in-memory block store models payload availability only. A proposal
// never shares its execution result with the other engines. Every honest
// engine independently replays its proposed ancestry from the trusted root.
#[derive(Clone)]
struct Replica {
    index: usize,
    genesis: Arc<Genesis>,
    events: Arc<Vec<Batch>>,
    blocks: Blocks,
    finalized: mpsc::UnboundedSender<(usize, Certificate)>,
}

fn ancestry(blocks: &Blocks, mut digest: Digest) -> Vec<VesBlock> {
    let blocks = blocks.lock().unwrap();
    let mut path = Vec::new();
    while blocks[&digest].header.height != 0 {
        let block = &blocks[&digest];
        assert_eq!(block.digest(), digest);
        path.push(block.clone());
        assert!(path.len() <= blocks.len());
        digest = Digest(block.header.parent);
    }
    path.reverse();
    path
}

fn reply<T>(value: T) -> oneshot::Receiver<T> {
    let (send, recv) = oneshot::channel();
    assert!(send.send(value).is_ok());
    recv
}

impl Replica {
    fn parent(&self, digest: Digest) -> (Header, Ledger) {
        let mut head = self.genesis.root().unwrap().header;
        let mut ledger = Ledger::default();
        for block in ancestry(&self.blocks, digest) {
            ledger = ledger.replay(&self.genesis, &head, &block).unwrap().state;
            head = block.header;
        }
        assert_eq!(Digest(head.hash()), digest);
        (head, ledger)
    }
}

impl Automaton for Replica {
    type Context = Context<Digest, PublicKey>;
    type Digest = Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Digest> {
        let (parent, ledger) = self.parent(context.parent.1);
        let events = self
            .events
            .get(parent.height as usize)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let body = serde_json::to_vec(events).unwrap();
        let timestamp = parent.time_ms + 1 + self.index as i64;
        let block = ledger
            .execute(&self.genesis, &parent, timestamp, body)
            .unwrap()
            .block;
        let digest = block.digest();
        self.blocks.lock().unwrap().insert(digest, block);
        reply(digest)
    }

    async fn verify(&mut self, context: Self::Context, digest: Digest) -> oneshot::Receiver<bool> {
        let block = self.blocks.lock().unwrap().get(&digest).cloned();
        let Some(block) = block else {
            return reply(false);
        };
        let (parent, ledger) = self.parent(context.parent.1);
        reply(block.digest() == digest && ledger.replay(&self.genesis, &parent, &block).is_ok())
    }
}

impl CertifiableAutomaton for Replica {}

impl Relay for Replica {
    type PublicKey = PublicKey;
    type Digest = Digest;
    type Plan = simplex::Plan<PublicKey>;
    fn broadcast(&mut self, digest: Digest, _: Self::Plan) -> Feedback {
        assert!(self.blocks.lock().unwrap().contains_key(&digest));
        Feedback::Ok
    }
}

impl Reporter for Replica {
    type Activity = Activity<Scheme, Digest>;
    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Activity::Finalization(cert) = activity {
            self.finalized.send((self.index, cert)).unwrap();
        }
        Feedback::Ok
    }
}

#[derive(Clone, Copy)]
enum Fault {
    ConflictingVotes,
    NullifyAndFinalize,
    InvalidSigner,
    SplitLeader,
    SilentLeader(Connectivity),
}

#[derive(Clone, Copy)]
enum Connectivity {
    Local,
    LongHaul,
    OneWayRing,
}

struct Trial {
    first_finality: Duration,
    completion: Duration,
    inactivity_timeout: bool,
}

fn scenario() -> (Genesis, Vec<Batch>) {
    let (mut genesis, _) = fixture();
    genesis.validators = (0..4)
        .map(|i| {
            (
                hex::encode(PrivateKey::from_seed(i).public_key().as_ref()),
                ([127, 0, 0, 1], 18000 + i as u16).into(),
            )
        })
        .collect();
    let agent = AgentSigningKey::from_bytes(&[9; 32]).unwrap();
    genesis.agents.truncate(1);
    let grant = &mut genesis.agents[0];
    grant.public_key = hex::encode(agent.public_key_bytes());
    grant.policy.tenant_id = Uuid::from_u128(1);
    grant.policy.agent_id = Uuid::from_u128(2);
    grant.store_id = Uuid::from_u128(3);
    let update = |version, id| {
        let mut e = event(grant, &agent, version, Uuid::from_u128(100 + id));
        e.event_id = Uuid::from_u128(200 + id);
        e.created_at = "2026-01-01T00:00:00Z".into();
        e.sign_execution_controls(&agent);
        e
    };
    let mut events: Vec<_> = (0..HEIGHT)
        .map(|i| vec![update(i as u64, i as u128)])
        .collect();
    // Two different commands race for version zero. Reversing their order
    // changes the winning event, receipt root and committed VES history.
    events[0].push(update(0, HEIGHT as u128));
    (genesis, events)
}

// Direct certificates can cover different subsets of heights. A descendant
// also finalizes all its ancestors, which must agree for every replica.
#[derive(Default)]
struct Agreement {
    canonical: BTreeMap<usize, Header>,
    reached: [usize; 3],
}

impl Agreement {
    fn check(
        &mut self,
        genesis: &Genesis,
        blocks: &Blocks,
        events: &[Batch],
        index: usize,
        cert: Certificate,
    ) {
        let path = ancestry(blocks, cert.proposal.payload);
        let certificate = hex::encode(cert.encode());
        crate::consensus::block::verify_tip(genesis, &path.last().unwrap().header, &certificate)
            .unwrap();
        let mut ledger = Ledger::default();
        let mut head = genesis.root().unwrap().header;
        for (position, block) in path.iter().enumerate() {
            let transition = ledger.replay(genesis, &head, block).unwrap();
            ledger = transition.state;
            head = block.header.clone();
            assert_eq!(
                self.canonical
                    .entry(position)
                    .or_insert_with(|| head.clone()),
                &head
            );
            if position >= HEIGHT || position < self.reached[index - 1] {
                continue;
            }
            let outcomes = transition.outcomes;
            assert_eq!(outcomes.len(), events[position].len());
            let leaves: Vec<_> = outcomes.iter().map(|o| o.leaf()).collect();
            for (i, outcome) in outcomes.into_iter().enumerate() {
                let event = events[position]
                    .iter()
                    .find(|e| outcome.matches(e))
                    .unwrap();
                let expected = if i == 0 {
                    Decision::Accepted {
                        sequence: position as u64 + 1,
                    }
                } else {
                    Decision::VersionConflict { actual: 1 }
                };
                assert_eq!(outcome.decision, expected);
                Proof {
                    inclusion: merkle::prove_inclusion(i, &leaves).unwrap(),
                    outcome,
                    headers: path[position..].iter().map(|b| b.header.clone()).collect(),
                    certificate: certificate.clone(),
                }
                .verify(genesis, event)
                .unwrap();
            }
        }
        self.reached[index - 1] = self.reached[index - 1].max(path.len());
    }
}

fn check_counters(fault: Fault, metrics: &str) {
    let count = |kind: &str| -> u64 {
        let prefix = format!("validator_faults_{kind}_total{{");
        let samples: Vec<_> = metrics
            .lines()
            .filter(|line| line.starts_with(&prefix))
            .collect();
        assert_eq!(samples.len(), 3, "missing counter {kind}");
        samples
            .iter()
            .map(|s| s.split_whitespace().last().unwrap().parse::<u64>().unwrap())
            .sum()
    };
    let conflicts = count("conflicting_notarize") + count("conflicting_finalize");
    let both = count("nullify_finalize");
    match fault {
        Fault::ConflictingVotes => assert!(conflicts > 0 && both == 0),
        Fault::NullifyAndFinalize => assert!(both > 0 && conflicts == 0),
        // A split leader gives each peer a single vote. No peer receives
        // both signed messages directly in this scenario.
        Fault::InvalidSigner | Fault::SplitLeader | Fault::SilentLeader(_) => {
            assert_eq!(conflicts + both, 0)
        }
    }
    assert_eq!(count("dropped"), 0);
}

// Model a leader that proposes two executable orderings to disjoint groups
// in the simulated first view and then stops participating.
async fn split_first_view(
    genesis: &Genesis,
    events: &Batch,
    blocks: &Blocks,
    scheme: &Scheme,
    (mut tx, mut rx): (
        simulated::Sender<PublicKey, deterministic::Context>,
        simulated::Receiver<PublicKey>,
    ),
    honest: &[PublicKey],
) {
    let root = genesis.root().unwrap();
    let round = Round::new(Epoch::zero(), View::new(1));
    let mut expected = BTreeMap::new();
    let mut batch = events.clone();
    for group in [&honest[..2], &honest[2..]] {
        let body = serde_json::to_vec(&batch).unwrap();
        let proposal = Ledger::default()
            .execute(genesis, &root.header, root.header.time_ms + 1, body)
            .unwrap();
        let digest = proposal.block.digest();
        blocks.lock().unwrap().insert(digest, proposal.block);
        let vote = Notarize::sign(scheme, Proposal::new(round, View::zero(), digest)).unwrap();
        let sent = tx.send(
            Recipients::Some(group.to_vec()),
            Vote::Notarize(vote).encode(),
            true,
        );
        assert_eq!(sent.len(), group.len());
        for voter in group {
            expected.insert(voter.clone(), digest);
        }
        batch.reverse();
    }
    assert_ne!(expected[&honest[0]], expected[&honest[2]]);
    // Require actual first-view votes on both branches. A timeout followed
    // by an ordinary honest proposal would otherwise pass the agreement test.
    while !expected.is_empty() {
        let (sender, message) = rx.recv().await.unwrap();
        match Vote::<Scheme, Digest>::decode(message).unwrap() {
            Vote::Notarize(vote) => {
                assert_eq!(vote.proposal.round, round);
                assert_eq!(expected.remove(&sender), Some(vote.proposal.payload));
            }
            Vote::Nullify(_) => panic!("missed first-view proposal"),
            Vote::Finalize(_) => {}
        }
    }
}

fn saw_vote(metrics: &str, kind: &str, from: &PublicKey, to: &PublicKey) -> bool {
    let prefix = format!("network_messages_{kind}_total{{");
    let origin = format!("origin=\"{from}\"");
    let recipient = format!("recipient=\"{to}\"");
    // Channel 0 carries votes. Certificates and repair use separate channels.
    metrics.lines().any(|line| {
        line.starts_with(&prefix)
            && line.contains(&origin)
            && line.contains(&recipient)
            && line.contains("channel=\"0\"")
            && line
                .split_whitespace()
                .last()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
    })
}

fn run(fault: Fault, seed: u64, profile: SimplexProfile) -> Trial {
    let config = deterministic::Config::new()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(120)));
    deterministic::Runner::new(config).start(|mut ctx| async move {
        let (mut genesis, events) = scenario();
        let events = Arc::new(events);
        let players = genesis.committee().unwrap();
        let first = Round::new(Epoch::zero(), View::new(1));
        let faulty = if matches!(fault, Fault::SplitLeader | Fault::SilentLeader(_)) {
            usize::from(
                Random::<Sha256>::new(RandomVersion::V1).select_leader::<MinSig>(
                    first,
                    players.len() as u32,
                    None,
                ),
            )
        } else {
            0
        };
        let bad = players.get(faulty).unwrap();
        let (output, shares) =
            deal::<MinSig, _, N3f1>(&mut ctx, Mode::NonZeroCounter, players.clone()).unwrap();
        genesis.public_polynomial = Some(hex::encode(output.public().encode()));
        let genesis = Arc::new(genesis);
        let root = genesis.root().unwrap();
        let floor = root.digest();
        let blocks = Arc::new(Mutex::new(BTreeMap::from([(floor, root)])));
        let (network, oracle) = Network::new_with_peers(
            ctx.child("network"),
            Config {
                max_size: commonware_p2p::max_message_size([simplex::max_payload_size::<
                    Scheme,
                    Digest,
                >(4)]),
                max_peers_per_set: NZUsize!(4),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            players.iter().cloned(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NZU32!(64));
        // With the first leader silent, each honest voter can hear just one
        // other voter on a directed ring. No one can assemble three votes.
        let honest: Vec<_> = players.iter().filter(|k| *k != bad).cloned().collect();
        let mut lost = Vec::new();
        let link = match fault {
            Fault::SilentLeader(Connectivity::OneWayRing) => {
                for i in 0..honest.len() {
                    lost.push((&honest[i], &honest[(i + 1) % honest.len()]));
                }
                Link {
                    latency: Duration::from_millis(80),
                    jitter: Duration::from_millis(15),
                    success_rate: probability!(0.98),
                }
            }
            Fault::SilentLeader(Connectivity::LongHaul) => Link {
                latency: Duration::from_millis(180),
                jitter: Duration::from_millis(30),
                success_rate: probability!(1.0),
            },
            _ => Link {
                latency: Duration::from_millis(15),
                jitter: Duration::from_millis(2),
                success_rate: probability!(1.0),
            },
        };
        let mut channels = vec![];
        for from in players.iter() {
            let control = oracle.control(from.clone());
            channels.push((
                from,
                control.register(0, quota).await.unwrap(),
                control.register(1, quota).await.unwrap(),
                control.register(2, quota).await.unwrap(),
            ));
            for to in players.iter().filter(|p| *p != from) {
                let mut config = link.clone();
                if lost.contains(&(from, to)) {
                    config.success_rate = probability!(0.0);
                }
                oracle
                    .add_link(from.clone(), to.clone(), config)
                    .await
                    .unwrap();
            }
        }

        let (tx, mut rx) = mpsc::unbounded_channel();
        channels.swap(0, faulty);
        let mut leader = None;
        let mut silent = None;
        let started = ctx.current();
        for (index, (key, votes, certs, repair)) in channels.into_iter().enumerate() {
            let scheme =
                recovery::scheme(&genesis, key, shares.get_value(key).unwrap().clone()).unwrap();
            if index == 0 {
                let peer = ctx.child("fault");
                match fault {
                    Fault::SplitLeader => leader = Some((scheme, votes)),
                    // Keep sockets open without sending votes or proposals.
                    Fault::SilentLeader(_) => silent = Some((votes, certs, repair)),
                    Fault::ConflictingVotes => {
                        conflicter::Conflicter::<_, _, Sha256>::new(
                            peer,
                            conflicter::Config { scheme },
                        )
                        .start(votes);
                    }
                    Fault::NullifyAndFinalize => {
                        nuller::Nuller::<_, _, Sha256>::new(peer, nuller::Config { scheme })
                            .start(votes);
                    }
                    Fault::InvalidSigner => {
                        impersonator::Impersonator::<_, _, Sha256>::new(
                            peer,
                            impersonator::Config { scheme },
                        )
                        .start(votes);
                    }
                }
                continue;
            }
            let peer = ctx.child("validator").with_attribute("node", index);
            let registry = Registry::new(&genesis, scheme.clone()).unwrap();
            let monitor = Monitor::start(peer.child("faults"), registry);
            let app = monitor.observe(Replica {
                index,
                genesis: genesis.clone(),
                events: events.clone(),
                blocks: blocks.clone(),
                finalized: tx.clone(),
            });
            let cfg = fixed_config(
                scheme,
                oracle.control(key.clone()),
                app,
                format!("votes-{index}"),
                simplex::Floor::Genesis(floor),
                CacheRef::new(NZU16!(4096), NZUsize!(32)),
                profile.timing(),
            );
            simplex::Engine::new(peer.child("simplex"), cfg).start(votes, certs, repair);
        }
        drop(tx);

        if !lost.is_empty() {
            ctx.sleep(RING_OUTAGE).await;
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            // Check that votes really traversed the reverse directions and
            // that the missing directions saw attempts but no deliveries.
            let metrics = ctx.encode();
            for (from, to) in lost {
                assert!(saw_vote(&metrics, "sent", from, to));
                assert!(!saw_vote(&metrics, "received", from, to));
                assert!(saw_vote(&metrics, "received", to, from));
                oracle.remove_link(from.clone(), to.clone()).await.unwrap();
                oracle
                    .add_link(from.clone(), to.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
        if let Some((scheme, votes)) = leader {
            split_first_view(&genesis, &events[0], &blocks, &scheme, votes, &honest).await;
        }
        let mut history = Agreement::default();
        let mut first_finality = None;
        for target in [HEIGHT / 2, HEIGHT] {
            while history.reached.iter().any(|height| *height < target) {
                let (index, cert) = rx.recv().await.unwrap();
                history.check(&genesis, &blocks, &events, index, cert);
                first_finality
                    .get_or_insert_with(|| ctx.current().duration_since(started).unwrap());
            }
            // Each locally detectable fault must be isolated before the
            // final three updates. An honest validator must never be blocked.
            let blocked = oracle.blocked().await.unwrap();
            assert!(blocked.iter().all(|(from, to)| from != to && to == bad));
            if !matches!(fault, Fault::SplitLeader | Fault::SilentLeader(_)) {
                for key in players.iter().filter(|k| *k != bad) {
                    assert!(blocked.iter().any(|(from, _)| from == key));
                }
            }
        }
        let completion = ctx.current().duration_since(started).unwrap();
        // Count only timeouts against this silent key before all six updates
        // finalize. The metrics drain below can extend into another view.
        let inactivity_timeout = if silent.is_some() {
            let metrics = ctx.encode();
            let leader = format!("leader=\"{bad}\"");
            let observed = |reason: &str| {
                let reason = format!("reason=\"{reason}\"");
                metrics.lines().any(|line| {
                    line.contains("_timeouts_total{")
                        && line.contains(&leader)
                        && line.contains(&reason)
                        && line
                            .split_whitespace()
                            .last()
                            .unwrap()
                            .parse::<u64>()
                            .unwrap()
                            > 0
                })
            };
            assert!(observed("LeaderTimeout"));
            observed("Inactivity")
        } else {
            false
        };
        ctx.sleep(Duration::from_millis(100)).await;
        check_counters(fault, &ctx.encode());
        Trial {
            first_finality: first_finality.unwrap(),
            completion,
            inactivity_timeout,
        }
    })
}

#[test]
fn conflicting_votes_preserve_one_ves_history() {
    run(Fault::ConflictingVotes, 17, SimplexProfile::Standard);
}

#[test]
fn nullify_and_finalize_preserve_one_ves_history() {
    run(Fault::NullifyAndFinalize, 31, SimplexProfile::Standard);
}

#[test]
fn invalid_signer_cannot_frame_an_honest_voter() {
    run(Fault::InvalidSigner, 43, SimplexProfile::Standard);
}

#[test]
fn competing_valid_orderings_finalize_one_winner() {
    run(Fault::SplitLeader, 71, SimplexProfile::Standard);
}

#[test]
fn skip_profiles_preserve_agreement_under_byzantine_faults() {
    for profile in [SimplexProfile::Lan, SimplexProfile::Wan] {
        run(Fault::ConflictingVotes, 17, profile);
        run(Fault::NullifyAndFinalize, 31, profile);
        run(Fault::InvalidSigner, 43, profile);
        run(Fault::SplitLeader, 71, profile);
    }
}

#[test]
fn a_silent_first_leader_recovers_earlier_on_the_lan_profile() {
    // Compare identical simulated networks and signed events in virtual time.
    let fault = Fault::SilentLeader(Connectivity::Local);
    let standard = run(fault, 97, SimplexProfile::Standard).first_finality;
    let lan = run(fault, 97, SimplexProfile::Lan).first_finality;
    assert!(standard >= SimplexProfile::Standard.timing().leader);
    assert!(lan >= SimplexProfile::Lan.timing().leader);
    assert!(lan < standard, "LAN {lan:?}, standard {standard:?}");
}

#[test]
fn wan_skips_a_recurring_silent_leader_without_shortening_the_first_deadline() {
    let fault = Fault::SilentLeader(Connectivity::LongHaul);
    let standard = run(fault, 97, SimplexProfile::Standard);
    let wan = run(fault, 97, SimplexProfile::Wan);
    let deadline = SimplexProfile::Standard.timing().leader;
    assert!(standard.first_finality >= deadline && wan.first_finality >= deadline);
    assert!(!standard.inactivity_timeout);
    assert!(wan.inactivity_timeout);
    eprintln!(
        "Six verified updates in virtual time took {:?} on standard and {:?} on WAN",
        standard.completion, wan.completion
    );
    assert!(
        wan.completion < standard.completion,
        "WAN {:?}, standard {:?}",
        wan.completion,
        standard.completion
    );
}

#[test]
fn one_way_loss_stalls_finality_and_heals_with_a_silent_leader() {
    for profile in [
        SimplexProfile::Standard,
        SimplexProfile::Lan,
        SimplexProfile::Wan,
    ] {
        let trial = run(Fault::SilentLeader(Connectivity::OneWayRing), 113, profile);
        assert!(trial.first_finality > RING_OUTAGE);
    }
}
