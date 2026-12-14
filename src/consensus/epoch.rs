//! Scheduled rotation with optional quorum-approved changes. Commonware derives the
//! actual next committee from finalized dealer logs, including failed rounds.
use super::{
    block::{Header, VesBlock},
    execution::key_bytes,
    membership::{self, Change, History, MAX_CHANGE},
    Genesis, Scheme,
};
use crate::{crypto::sha256, Hash256};
use anyhow::{ensure, Context as _, Result};
use commonware_codec::{Copying, Decode, DecodeExt, Read, ReadExt, Write};
use commonware_consensus::{
    simplex::types::Context,
    types::{Epoch, Round, View},
    CertifiableBlock,
};
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::Output,
        primitives::{sharing::ModeVersion, variant::MinSig},
    },
    certificate::{Provider, Scoped},
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest,
    Signer,
};
use commonware_glue::dkg::{
    network::Addresses,
    types::{EpochInfo, EpochOutcome, Payload, SchemeInfo},
    ParticipantsProvider, Registrar, ReshareBlock,
};
use commonware_p2p::Address;
use commonware_utils::{
    ordered::{Map, Set},
    NZU32,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::Path,
    sync::{Arc, RwLock},
};

pub(super) type Data = Payload<MinSig, PublicKey, Addresses<PublicKey>>;
pub(super) type Proposal = Context<Digest, PublicKey>;
pub(super) const MAX_EXTRA: usize = 128 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub blocks_per_epoch: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub governed: bool,
    pub standby: String,
    pub address: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

impl Rotation {
    pub(super) fn validate(&self, genesis: &Genesis) -> Result<()> {
        let n = genesis.validators.len() as u64;
        ensure!(
            !self.governed || self.protected,
            "governed networks require protected storage"
        );
        ensure!(
            (4 * n..=1_000_000).contains(&self.blocks_per_epoch),
            "invalid epoch length"
        );
        let raw = key_bytes(&self.standby)?;
        ensure!(
            self.standby == hex::encode(raw)
                && !genesis.validators.contains_key(&self.standby)
                && !ed25519_dalek::VerifyingKey::from_bytes(&raw)?.is_weak(),
            "invalid standby identity"
        );
        ensure!(
            self.address.port() > 0
                && !self.address.ip().is_unspecified()
                && !genesis.validators.values().any(|v| *v == self.address),
            "invalid standby endpoint"
        );
        ensure!(
            self.output.is_some() == genesis.public_polynomial.is_some(),
            "incomplete bootstrap material"
        );
        Ok(())
    }
}

impl Genesis {
    pub(super) fn epoch(&self, height: u64) -> Epoch {
        Epoch::new(
            self.rotation
                .as_ref()
                .map_or(0, |r| height / r.blocks_per_epoch),
        )
    }

    pub(super) fn root(&self) -> Result<VesBlock> {
        let mut root = VesBlock::genesis(self.id()?);
        if let Some(r) = &self.rotation {
            let initial = self.committee()?;
            let output = Output::<MinSig, PublicKey>::decode_cfg(
                Copying(&hex::decode(
                    r.output.as_ref().context("run bootstrap first")?,
                )?),
                &(NZU32!(64), ModeVersion::v0()),
            )?;
            ensure!(
                output.players() == &initial && output.public() == &self.sharing(initial.len())?,
                "bootstrap output differs from committee"
            );
            let schedule = Schedule::new(self)?;
            let info = EpochInfo {
                epoch: Epoch::zero(),
                outcome: EpochOutcome::Success,
                output,
                players: schedule.targets(Epoch::zero()),
                next_players: schedule.targets(Epoch::new(1)),
                directory: schedule.directory,
            };
            let context = Proposal {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: initial.get(0).context("empty bootstrap committee")?.clone(),
                parent: (View::zero(), Digest([0; 32])),
            };
            root.body = wrap(context, Some(Data::EpochInfo(info)), None, &root.body)?;
            root.header.body_hash = body_hash(&root.body)?;
        }
        Ok(root)
    }
}

/// The bootstrap roster is sorted by identity. The standby follows it.
/// Each successful handoff moves the four (or 3f+1) seats by one position.
#[derive(Clone)]
pub(super) struct Schedule {
    roster: Vec<PublicKey>,
    directory: Addresses<PublicKey>,
}

impl Schedule {
    pub fn new(g: &Genesis) -> Result<Self> {
        let r = g.rotation.as_ref().context("expected rotating network")?;
        let mut roster = g.committee()?.iter().cloned().collect::<Vec<_>>();
        roster.push(PublicKey::decode(Copying(&key_bytes(&r.standby)?))?);
        let entries = roster
            .iter()
            .map(|pk| {
                let addr = g
                    .validators
                    .get(&hex::encode(pk.as_ref()))
                    .copied()
                    .unwrap_or(r.address);
                (pk.clone(), Address::from(addr))
            })
            .collect::<Vec<_>>();
        let directory = Map::try_from(entries)
            .map_err(|_| anyhow::anyhow!("duplicate peer"))?
            .into();
        Ok(Self { roster, directory })
    }

    fn targets(&self, epoch: Epoch) -> Set<PublicKey> {
        let size = self.roster.len();
        let offset = (epoch.get() % size as u64) as usize + 1;
        Set::from_iter_dedup(
            self.roster
                .iter()
                .cycle()
                .skip(offset)
                .take(size - 1)
                .cloned(),
        )
    }

    // Commonware calls participants(T) for the reshare in T, whose
    // resulting committee first signs in T+1.
    fn updated(&self, history: &History, target: Epoch) -> Result<Self> {
        if history.changes.is_empty() {
            return Ok(self.clone());
        }
        let mut roster = self.roster.clone();
        let mut directory = self
            .directory
            .clone()
            .into_inner()
            .into_iter()
            .collect::<Vec<_>>();
        for request in &history.changes {
            if request.activation()? > target.get().checked_add(1).context("epoch overflow")? {
                break;
            }
            let old = membership::public(&request.replace)?;
            let new = membership::public(&request.candidate)?;
            let seat = roster
                .iter_mut()
                .find(|pk| **pk == old)
                .context("missing outgoing identity")?;
            *seat = new.clone();
            directory.push((new, Address::from(request.address)));
        }
        Ok(Self {
            roster,
            directory: directory.into_iter().collect(),
        })
    }

    pub(super) fn roster_at(g: &Genesis, history: &History, epoch: Epoch) -> Result<Vec<String>> {
        let schedule = Self::new(g)?.updated(history, epoch.previous().unwrap_or(epoch))?;
        Ok(schedule
            .roster
            .iter()
            .map(|pk| hex::encode(pk.as_ref()))
            .collect())
    }

    fn addresses(&self, peers: &Set<PublicKey>) -> Result<Addresses<PublicKey>> {
        // Failed resharing may retain an older dealer. Keep its address
        // until the actual signed output no longer requires it.
        peers
            .iter()
            .map(|pk| {
                Ok((
                    pk.clone(),
                    self.directory.get(pk).context("unrecognized peer")?.clone(),
                ))
            })
            .collect()
    }
}

pub(super) struct LiveSchedule {
    pub initial: Schedule,
    pub state: Arc<tokio::sync::RwLock<super::application::State>>,
    pub length: u64,
}

impl LiveSchedule {
    async fn for_target(&self, target: Epoch) -> Schedule {
        // A target T is fixed at the end of T-2. Wait only for the
        // preceding boundary, which is already final before T-2 starts.
        // Never read a local pending ballot, even if projection runs ahead.
        let required = target
            .get()
            .saturating_sub(2)
            .saturating_mul(self.length)
            .saturating_sub(1);
        loop {
            let state = self.state.read().await;
            if state.tip.height >= required {
                return self
                    .initial
                    .updated(&state.ledger.membership, target)
                    .unwrap_or_else(|e| panic!("invalid finalized schedule: {e}"));
            }
            drop(state);
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
}

impl ParticipantsProvider for LiveSchedule {
    type PublicKey = PublicKey;
    type Directory = Addresses<PublicKey>;
    async fn participants(&mut self, epoch: Epoch) -> Set<PublicKey> {
        self.for_target(epoch).await.targets(epoch)
    }
    async fn directory(&mut self, epoch: Epoch, peers: Set<PublicKey>) -> Self::Directory {
        self.for_target(epoch.next())
            .await
            .addresses(&peers)
            .unwrap_or_else(|e| panic!("invalid finalized directory: {e}"))
    }
}

pub(super) fn wrap(
    context: Proposal,
    payload: Option<Data>,
    change: Option<&Change>,
    events: &[u8],
) -> Result<Vec<u8>> {
    let mut bytes = vec![u8::from(change.is_some())];
    context.write(&mut bytes);
    payload.write(&mut bytes);
    if let Some(change) = change {
        let encoded = serde_json::to_vec(change)?;
        ensure!(encoded.len() <= MAX_CHANGE, "oversized membership change");
        encoded.write(&mut bytes);
    }
    ensure!(bytes.len() <= MAX_EXTRA, "epoch metadata exceeds limit");
    bytes.extend_from_slice(events);
    Ok(bytes)
}

struct Metadata<'a> {
    proposal: Proposal,
    payload: Option<Data>,
    change: Option<Change>,
    events: &'a [u8],
}

fn split(body: &[u8]) -> Result<Metadata<'_>> {
    let (&tag, rest) = body.split_first().context("missing epoch metadata")?;
    ensure!(tag <= 1, "unknown epoch metadata");
    let mut input = Copying(rest);
    let proposal = Proposal::read(&mut input)?;
    let payload = Option::<Data>::read_cfg(&mut input, &(NZU32!(64), ModeVersion::v0()))?;
    let change = if tag == 1 {
        ensure!(
            matches!(payload, Some(Data::EpochInfo(_))),
            "change outside epoch boundary"
        );
        let raw = Vec::<u8>::read_cfg(&mut input, &((..=MAX_CHANGE).into(), ()))?;
        let change: Change = serde_json::from_slice(&raw)?;
        ensure!(
            raw == serde_json::to_vec(&change)?,
            "noncanonical membership change"
        );
        Some(change)
    } else {
        None
    };
    ensure!(
        body.len() - input.0.len() <= MAX_EXTRA,
        "epoch metadata exceeds limit"
    );
    Ok(Metadata {
        proposal,
        payload,
        change,
        events: input.0,
    })
}

pub(super) fn events<'a>(
    genesis: &Genesis,
    parent: &Header,
    body: &'a [u8],
    history: &mut Arc<History>,
) -> Result<&'a [u8]> {
    let Some(r) = &genesis.rotation else {
        return Ok(body);
    };
    let height = parent.height.checked_add(1).context("height overflow")?;
    let Metadata {
        proposal,
        payload,
        change,
        events,
    } = split(body)?;
    let epoch = genesis.epoch(height);
    ensure!(
        proposal.round.epoch() == epoch && proposal.parent.1 == Digest(parent.hash()),
        "invalid epoch context"
    );
    let position = height % r.blocks_per_epoch;
    match payload {
        Some(Data::EpochInfo(info)) => {
            ensure!(
                position + 1 == r.blocks_per_epoch && info.epoch == epoch.next(),
                "unexpected epoch boundary"
            );
            validate_info(genesis, &info, Some(history))?;
            if let Some(change) = change {
                history.validate(genesis, epoch.get(), &change)?;
                Arc::make_mut(history).changes.push(change.request);
            }
            if r.governed {
                Arc::make_mut(history).voters = ids(info.output.players());
            }
        }
        other => ensure!(
            position + 1 < r.blocks_per_epoch
                && (other.is_none() || position >= r.blocks_per_epoch / 2),
            "invalid reshare window"
        ),
    }
    Ok(events)
}

impl CertifiableBlock for VesBlock {
    type Context = Option<Proposal>;
    fn context(&self) -> Self::Context {
        split(&self.body).ok().map(|v| v.proposal)
    }
}
impl ReshareBlock for VesBlock {
    type Variant = MinSig;
    type PublicKey = PublicKey;
    type Directory = Addresses<PublicKey>;
    fn payload(&self) -> Option<Data> {
        split(&self.body).ok()?.payload
    }
}

struct Schemes {
    recent: BTreeMap<Epoch, Arc<Scheme>>,
    historical: BTreeMap<Epoch, Arc<Scheme>>,
}

impl Schemes {
    fn register(&mut self, namespace: &[u8], epoch: Epoch, scheme: Scheme) {
        self.recent.insert(epoch, Arc::new(scheme));
        // Mirror the reshare actor's current/previous epoch retention.
        // Keep verification available to Marshal after releasing old signers.
        let latest = self.recent.last_key_value().map_or(epoch, |(e, _)| *e);
        let min = latest.previous().unwrap_or(latest);
        while self.recent.first_key_value().is_some_and(|(e, _)| *e < min) {
            if let Some((old, scheme)) = self.recent.pop_first() {
                self.historical.insert(
                    old,
                    Arc::new(Scheme::verifier(
                        namespace,
                        scheme.participants().clone(),
                        scheme.polynomial().clone(),
                    )),
                );
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Registry {
    namespace: Arc<[u8]>,
    entries: Arc<RwLock<Schemes>>,
    status: Arc<RwLock<serde_json::Value>>,
}
impl Registry {
    pub fn new(g: &Genesis, scheme: Scheme) -> Result<Self> {
        Ok(Self {
            namespace: g.namespace()?.into(),
            entries: Arc::new(RwLock::new(Schemes {
                recent: BTreeMap::from([(Epoch::zero(), Arc::new(scheme))]),
                historical: BTreeMap::new(),
            })),
            status: Arc::default(),
        })
    }
    /// Marshal can verify the floor before the DKG registrar runs. Only the
    /// registrar can publish a role or install a signing share.
    pub(super) fn install_verifier(&self, info: &Boundary) {
        let scheme = Scheme::verifier(
            &self.namespace,
            info.output.players().clone(),
            info.output.public().clone(),
        );
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .register(&self.namespace, info.epoch, scheme);
    }
    pub fn status(&self) -> serde_json::Value {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
impl Provider for Registry {
    type Scope = Epoch;
    type Scheme = Scheme;
    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Scheme>> {
        self.scheme(epoch).map(Scoped::scheme)
    }
    fn scheme(&self, epoch: Epoch) -> Option<Arc<Scheme>> {
        let entries = self.entries.read().ok()?;
        entries
            .recent
            .get(&epoch)
            .or_else(|| entries.historical.get(&epoch))
            .cloned()
    }
}
impl Registrar for Registry {
    type Variant = MinSig;
    type PublicKey = PublicKey;
    async fn register(&self, epoch: Epoch, info: SchemeInfo<MinSig, PublicKey>) {
        let (role, members) = match &info {
            SchemeInfo::Signer { participants, .. } => ("signer", participants),
            SchemeInfo::Member { participants, .. } => ("member", participants),
            SchemeInfo::Verifier { participants, .. } => ("observer", participants),
        };
        let status = serde_json::json!({"epoch":epoch.get(),"role":role,
            "validators":members.iter().map(|pk| hex::encode(pk.as_ref())).collect::<Vec<_>>()});
        let scheme = match info {
            SchemeInfo::Signer {
                participants,
                sharing,
                share,
            } => Scheme::signer(&self.namespace, participants, sharing, share),
            SchemeInfo::Member {
                participants,
                sharing,
                public_key,
            } => Scheme::member(&self.namespace, participants, sharing, &public_key),
            SchemeInfo::Verifier {
                participants,
                sharing,
            } => Some(Scheme::verifier(&self.namespace, participants, sharing)),
        };
        // Registrar cannot return an error. Never open the orchestrator
        // gate when the epoch's key disagrees with the finalized transcript.
        let Some(scheme) = scheme else {
            panic!("invalid committee key for epoch {epoch}");
        };
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .register(&self.namespace, epoch, scheme);
        *self.status.write().unwrap_or_else(|e| e.into_inner()) = status;
    }
}

/// Initialize only the preannounced observer. Never create a voter from a
/// bootstrap manifest or import an existing validator's secrets.
pub fn join(genesis: &Genesis, secret: &str, dir: &Path) -> Result<()> {
    let signer = PrivateKey::decode(Copying(&key_bytes(secret.trim())?))?;
    let id = signer.public_key();
    let r = genesis
        .rotation
        .as_ref()
        .context("network has no standby")?;
    ensure!(
        hex::encode(id.as_ref()) == r.standby,
        "key does not match standby"
    );
    genesis.root()?;
    initialize_observer(genesis, &signer, dir, None)
}

pub(super) fn initialize_observer(
    genesis: &Genesis,
    signer: &PrivateKey,
    dir: &Path,
    admission: Option<&[u8]>,
) -> Result<()> {
    let r = genesis.rotation.as_ref().context("fixed committee")?;
    super::recovery::create_private_directory(dir)?;
    if r.protected {
        if let Err(error) = super::vault::Vault::initialize(dir, genesis, signer) {
            // A configuration error must allow a retry with the same path.
            // remove_dir only succeeds if our new directory is still empty.
            let _ = fs::remove_dir(dir);
            return Err(error);
        }
    }
    if let Some(record) = admission {
        super::recovery::publish(&dir.join("admission.json"), record)?;
    }
    super::dkg::write_atomic(
        &dir.join("committee.json"),
        &serde_json::to_vec_pretty(genesis)?,
    )?;
    Ok(())
}

pub(super) type Boundary = EpochInfo<MinSig, PublicKey, Addresses<PublicKey>>;

fn ids(keys: &Set<PublicKey>) -> Vec<String> {
    keys.iter().map(|k| hex::encode(k.as_ref())).collect()
}

fn validate_info(genesis: &Genesis, info: &Boundary, history: Option<&History>) -> Result<()> {
    let initial = Schedule::new(genesis)?;
    let original = genesis.sharing(genesis.validators.len())?;
    ensure!(
        info.output.public().public() == original.public()
            && info.output.public().total() == original.total()
            && info.output.public().required() == original.required()
            && info.output.players().len() == genesis.validators.len()
            && info.players.len() == genesis.validators.len()
            && info.next_players.len() == genesis.validators.len(),
        "wrong epoch configuration"
    );
    // A standalone governed proof authenticates the actual epoch artifact
    // under the group key. Full replay additionally derives its schedule
    // and voter eligibility from the preceding finalized changes.
    let governed = genesis.rotation.as_ref().is_some_and(|r| r.governed);
    if history.is_none() && governed && info.epoch.get() > 1 {
        return Ok(());
    }
    let empty = History::default();
    let history = history.unwrap_or(&empty);
    let next = info.epoch.next();
    let future = initial.updated(history, next)?;
    let peers = Set::from_iter_dedup(
        info.output
            .players()
            .iter()
            .chain(info.players.iter())
            .chain(info.next_players.iter())
            .cloned(),
    );
    ensure!(
        info.players == initial.updated(history, info.epoch)?.targets(info.epoch)
            && info.next_players == future.targets(next)
            && info.directory == future.addresses(&peers)?,
        "wrong epoch schedule"
    );
    if info.outcome == EpochOutcome::Success {
        let previous = info.epoch.previous().context("expected positive epoch")?;
        ensure!(
            info.output.players() == &initial.updated(history, previous)?.targets(previous),
            "unexpected incoming committee"
        );
    } else if governed {
        ensure!(
            ids(info.output.players()) == history.voters(genesis),
            "failed reshare changed voters"
        );
    }
    Ok(())
}

// Two domain-separated fields let a verifier open the public epoch metadata
// without also seeing the VES envelopes in the same block.
fn commitment(metadata: &[u8], events: Hash256) -> Hash256 {
    sha256(
        &[
            b"STATESET_VES_EPOCH_BODY_V1".as_slice(),
            &sha256(metadata),
            &events,
        ]
        .concat(),
    )
}

pub(super) fn body_hash(body: &[u8]) -> Result<Hash256> {
    if !matches!(body.first(), Some(0 | 1)) {
        return Ok(sha256(body));
    }
    let events = split(body)?.events;
    Ok(commitment(
        &body[..body.len() - events.len()],
        sha256(events),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochProof {
    metadata: String,
    events_hash: Hash256,
    headers: Vec<Header>,
    certificate: String,
}

impl EpochProof {
    pub(super) fn height(genesis: &Genesis, epoch: u64) -> Result<u64> {
        let length = genesis
            .rotation
            .as_ref()
            .context("fixed committee")?
            .blocks_per_epoch;
        epoch
            .checked_mul(length)
            .and_then(|h| h.checked_sub(1))
            .context("invalid epoch")
    }

    pub(super) fn new(block: &VesBlock, headers: Vec<Header>, certificate: String) -> Result<Self> {
        let events = split(&block.body)?.events;
        Ok(Self {
            metadata: hex::encode(&block.body[..block.body.len() - events.len()]),
            events_hash: sha256(events),
            headers,
            certificate,
        })
    }

    /// Check the boundary under the original threshold public key. The
    /// expected epoch comes from the caller, independently of the RPC.
    pub(super) fn checked(
        &self,
        genesis: &Genesis,
        epoch: u64,
    ) -> Result<(Boundary, Option<Change>)> {
        let expected = Self::height(genesis, epoch)?;
        let header = super::block::verify_finality(genesis, &self.headers, &self.certificate)?;
        ensure!(
            header.height == expected && self.metadata.len() <= MAX_EXTRA * 2,
            "wrong epoch or excessive metadata"
        );
        let raw = hex::decode(&self.metadata)?;
        ensure!(
            header.body_hash == commitment(&raw, self.events_hash),
            "invalid epoch commitment"
        );
        let Metadata {
            proposal: context,
            payload,
            change,
            events,
        } = split(&raw)?;
        let Some(Data::EpochInfo(info)) = payload else {
            anyhow::bail!("missing epoch record")
        };
        ensure!(
            events.is_empty()
                && info.epoch.get() == epoch
                && context.parent.1 == Digest(header.parent)
                && context.round.epoch() == genesis.epoch(expected),
            "invalid epoch boundary"
        );
        validate_info(genesis, &info, None)?;
        if let Some(change) = &change {
            if epoch == 1 {
                History::default().validate(genesis, 0, change)?;
            } else {
                change.quorum(genesis, epoch.checked_sub(1).context("invalid epoch")?)?;
            }
        }
        Ok((info, change))
    }

    pub fn verify(&self, genesis: &Genesis, epoch: u64) -> Result<serde_json::Value> {
        let (info, change) = self.checked(genesis, epoch)?;
        Ok(serde_json::json!({
            "network":hex::encode(genesis.id()?),
            "epoch":epoch,"boundaryHeight":Self::height(genesis, epoch)?,
            "outcome":match info.outcome {EpochOutcome::Success=>"success", EpochOutcome::Failure=>"failure"},
            "validators":ids(info.output.players()), "players":ids(&info.players),
            "nextPlayers":ids(&info.next_players), "change":change,
            "revealed":info.output.revealed().iter().map(|k|hex::encode(k.as_ref())).collect::<Vec<_>>(),
        }))
    }
}
