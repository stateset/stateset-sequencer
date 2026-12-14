use super::{
    block::{VesBlock, MAX_BODY},
    execution::Ledger,
    Decision, Genesis, Grant, Outcome,
};
use crate::{
    crypto::AgentSigningKey,
    domain::{AgentKeyId, EntityType, EventType},
    infra::{postgres::AgentEventPolicy, ves_commitment::merkle},
    AgentId, StoreId, TenantId, VesEventEnvelope,
};
use anyhow::Result;
use commonware_codec::{Copying, DecodeExt, Encode};
use uuid::Uuid;

mod parity;

#[cfg(feature = "commonware-simulation")]
mod simulation;

#[test]
fn marshal_tips_track_the_highest_observation_without_queuing_a_delivery() {
    use commonware_consensus::{
        marshal::Update,
        types::{Epoch, Height, Round, View},
        Reporter,
    };
    use commonware_cryptography::sha256::Digest;
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };

    let (blocks, mut receiver) = tokio::sync::mpsc::channel(1);
    let highest_tip = Arc::new(AtomicU64::new(22));
    let mut reporter = super::application::Delivery {
        blocks,
        highest_tip: highest_tip.clone(),
    };
    let round = Round::new(Epoch::zero(), View::new(37));
    for height in [19, 36, 36, 35] {
        let _ = reporter.report(Update::Tip(round, Height::new(height), Digest([0; 32])));
    }
    assert_eq!(highest_tip.load(Ordering::Relaxed), 36);
    assert!(matches!(
        receiver.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

pub(super) fn fixture() -> (Genesis, AgentSigningKey) {
    let signer = AgentSigningKey::generate();
    let policy = AgentEventPolicy {
        tenant_id: Uuid::new_v4(),
        agent_id: Uuid::new_v4(),
        allowed_event_types: vec!["order.*".into()],
        allowed_entity_types: vec!["order".into()],
        require_base_version: true,
        max_payload_bytes: Some(1024),
        enabled: true,
    };
    let genesis = Genesis {
        chain_id: "testing".into(),
        public_polynomial: None,
        rotation: None,
        validators: (0..4)
            .map(|i| {
                (
                    hex::encode(AgentSigningKey::generate().public_key_bytes()),
                    ([127, 0, 0, 1], 18000 + i).into(),
                )
            })
            .collect(),
        agents: (0..2)
            .map(|_| Grant {
                store_id: Uuid::new_v4(),
                key_id: 1,
                public_key: hex::encode(signer.public_key_bytes()),
                policy: policy.clone(),
            })
            .collect(),
    };
    (genesis, signer)
}

pub(super) fn event(
    grant: &Grant,
    signer: &AgentSigningKey,
    version: u64,
    cmd: Uuid,
) -> VesEventEnvelope {
    let mut e = VesEventEnvelope::new_plaintext(
        TenantId(grant.policy.tenant_id),
        StoreId(grant.store_id),
        AgentId(grant.policy.agent_id),
        AgentKeyId::new(grant.key_id),
        EntityType::order(),
        "order-1",
        EventType::from("order.updated"),
        serde_json::json!({"amount":25}),
        signer,
    );
    e.base_version = Some(version);
    e.command_id = Some(cmd);
    e.sign_execution_controls(signer);
    e
}

#[test]
fn authorization_and_signed_controls_are_enforced() -> Result<()> {
    let (mut genesis, signer) = fixture();
    genesis.committee()?;
    let original = event(&genesis.agents[0], &signer, 0, Uuid::new_v4());
    genesis.validate(&original)?;
    let mut e = original.clone();
    e.command_id = None;
    assert!(genesis.validate(&e).is_err());
    e = original.clone();
    e.base_version = Some(22);
    assert!(genesis.validate(&e).is_err());
    e = original.clone();
    e.ves_version = 1;
    e.agent_signature = signer.sign(&e.compute_signing_hash());
    assert!(genesis.validate(&e).is_err());
    e = original.clone();
    e.store_id = StoreId::new();
    e.sign_execution_controls(&signer);
    assert!(genesis.validate(&e).is_err());
    e = original.clone();
    e.payload = Some(serde_json::json!({"amount":26}));
    assert!(genesis.validate(&e).is_err());
    e = original.clone();
    e.sequence_number = Some(1);
    assert!(genesis.validate(&e).is_err());
    genesis.agents[0].policy.allowed_event_types = vec!["cart.*".into()];
    assert!(genesis.validate(&original).is_err());
    genesis.agents.push(genesis.agents[0].clone());
    assert!(genesis.committee().is_err());
    Ok(())
}

#[test]
fn conflicts_are_provable_and_forks_and_stores_are_independent() -> Result<()> {
    let (genesis, signer) = fixture();
    let root = VesBlock::genesis(genesis.id()?);
    let command = Uuid::new_v4();
    let retry = Uuid::new_v4();
    let a = &genesis.agents[0];
    let events = [
        event(a, &signer, 0, command),
        event(a, &signer, 0, retry),
        event(a, &signer, 1, retry),
        event(a, &signer, 2, command),
        event(&genesis.agents[1], &signer, 0, command),
    ];
    let snapshot = Ledger::default();
    let tx = snapshot
        .clone()
        .execute(&genesis, &root.header, 1, serde_json::to_vec(&events)?)?;
    assert_eq!(
        tx.outcomes
            .iter()
            .map(|o| o.decision.clone())
            .collect::<Vec<_>>(),
        vec![
            Decision::Accepted { sequence: 1 },
            Decision::VersionConflict { actual: 1 },
            Decision::Accepted { sequence: 2 },
            Decision::DuplicateCommand,
            Decision::Accepted { sequence: 1 },
        ]
    );
    let leaves = tx.outcomes.iter().map(Outcome::leaf).collect::<Vec<_>>();
    for (i, leaf) in leaves.iter().enumerate() {
        let inclusion = merkle::prove_inclusion(i, &leaves)?;
        assert!(merkle::verify_inclusion(
            *leaf,
            &inclusion,
            tx.block.header.receipts_root
        ));
    }
    assert_eq!(tx.streams.len(), 2);
    assert!(snapshot.seen.is_empty());
    let sibling = snapshot.execute(
        &genesis,
        &root.header,
        1,
        serde_json::to_vec(&events[1..2])?,
    )?;
    assert_eq!(
        sibling.outcomes[0].decision,
        Decision::Accepted { sequence: 1 }
    );
    assert!(tx
        .state
        .clone()
        .execute(
            &genesis,
            &tx.block.header,
            2,
            serde_json::to_vec(&events[..1])?
        )
        .is_err());
    let next = event(a, &signer, 2, Uuid::new_v4());
    let update = tx
        .state
        .execute(&genesis, &tx.block.header, 2, serde_json::to_vec(&[next])?)?;
    assert_eq!(update.streams[0].sequence_range, (3, 3));
    assert_eq!(
        update.streams[0].prev_state_root,
        tx.streams
            .iter()
            .find(|s| s.store_id.0 == a.store_id)
            .unwrap()
            .new_state_root
    );
    Ok(())
}

#[test]
fn decoding_and_replay_reject_corruption() -> Result<()> {
    let (genesis, signer) = fixture();
    let root = VesBlock::genesis(genesis.id()?);
    let e = event(&genesis.agents[0], &signer, 0, Uuid::new_v4());
    let initial = Ledger::default();
    let tx = initial
        .clone()
        .execute(&genesis, &root.header, 1, serde_json::to_vec(&[e])?)?;
    let mut bytes = tx.block.encode().to_vec();
    let mut decoded = VesBlock::decode(Copying(&bytes))?;
    assert_eq!(decoded, tx.block);
    assert_eq!(
        initial
            .clone()
            .replay(&genesis, &root.header, &decoded)?
            .outcomes,
        tx.outcomes
    );
    *bytes.last_mut().unwrap() ^= 1;
    assert!(VesBlock::decode(Copying(&bytes)).is_err());
    decoded.header.state_root[0] ^= 1;
    assert!(initial
        .clone()
        .replay(&genesis, &root.header, &decoded)
        .is_err());
    decoded = tx.block.clone();
    decoded.header.receipts_root[0] ^= 1;
    assert!(initial
        .clone()
        .replay(&genesis, &root.header, &decoded)
        .is_err());
    assert!(initial
        .clone()
        .execute(&genesis, &root.header, 0, b"[]".to_vec())
        .is_err());
    assert!(initial
        .clone()
        .execute(&genesis, &root.header, 1, b"[ ]".to_vec())
        .is_err());
    assert!(initial
        .execute(&genesis, &root.header, 1, vec![0; MAX_BODY + 1])
        .is_err());
    Ok(())
}

#[test]
fn admission_validates_the_entire_batch_and_deduplicates_retries() -> Result<()> {
    use super::{
        application::State,
        inbox::{validate_batch, AdmissionError},
    };
    let (genesis, signer) = fixture();
    let first = event(&genesis.agents[0], &signer, 0, Uuid::new_v4());
    let second = event(&genesis.agents[0], &signer, 1, Uuid::new_v4());
    let other = event(&genesis.agents[1], &signer, 0, Uuid::new_v4());
    let mut state = State {
        tip: VesBlock::genesis(genesis.id()?).header,
        last_advance: None,
        ledger: Ledger::default(),
        pending: Default::default(),
        change: None,
    };
    let mut bad = second.clone();
    bad.agent_signature[0] ^= 1;
    assert!(validate_batch(&genesis, &[first.clone(), bad]).is_err());
    assert!(validate_batch(&genesis, &[first.clone(), other.clone()]).is_err());
    assert!(validate_batch(&genesis, &[first.clone(), first.clone()]).is_err());
    let batch = vec![first.clone(), second.clone()];
    validate_batch(&genesis, &batch)?;
    let (done, new) = state.stage(batch.clone()).unwrap();
    assert!(!done);
    state.pending.extend(new);
    assert!(state.stage(batch.clone()).unwrap().1.is_empty());
    let mut collision = first.clone();
    collision.base_version = Some(99);
    collision.sign_execution_controls(&signer);
    assert!(matches!(
        state.stage(vec![collision]),
        Err(AdmissionError::Conflict)
    ));
    state.pending.push_back(other.clone());
    let mut offset = 0;
    assert_eq!(
        state.relay_batch(&mut offset)?.unwrap(),
        serde_json::to_vec(&batch)?
    );
    assert_eq!(
        state.relay_batch(&mut offset)?.unwrap(),
        serde_json::to_vec(&[other])?
    );
    assert_eq!(
        state.relay_batch(&mut offset)?.unwrap(),
        serde_json::to_vec(&batch)?
    );
    Ok(())
}

#[test]
fn recovered_share_must_match_validator_and_public_polynomial() -> Result<()> {
    use super::recovery::scheme;
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    };
    use commonware_utils::N3f1;
    let (mut genesis, _) = fixture();
    let players = genesis.committee()?;
    let (output, shares) =
        deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, players.clone()).unwrap();
    let (_, foreign) =
        deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, players.clone()).unwrap();
    genesis.public_polynomial = Some(hex::encode(output.public().encode()));
    let first = players.get(0).unwrap();
    let second = players.get(1).unwrap();
    let own = shares.get_value(first).unwrap();
    assert!(scheme(&genesis, first, own.clone()).is_ok());
    assert!(scheme(&genesis, second, own.clone()).is_err());
    assert!(scheme(&genesis, first, foreign.get_value(first).unwrap().clone()).is_err());
    Ok(())
}

#[test]
fn vote_scan_ignores_empty_sections_and_rejects_unrelated_files() -> Result<()> {
    use super::recovery::vote_view;
    let state = tempfile::tempdir()?;
    let votes = state.path().join("journal/votes");
    assert_eq!(vote_view(state.path())?, None);
    std::fs::create_dir_all(&votes)?;
    std::fs::write(votes.join("000000000000000c"), [])?;
    assert_eq!(vote_view(state.path())?, None);
    std::fs::write(votes.join("000000000000000a"), [1])?;
    std::fs::write(votes.join("0000000000000001"), [2])?;
    assert_eq!(vote_view(state.path())?, Some(10));
    std::fs::write(votes.join("other"), [3])?;
    assert!(vote_view(state.path()).is_err());
    Ok(())
}

#[test]
fn rotating_manifest_pins_roster_length_and_genesis_output() -> Result<()> {
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    };
    use commonware_utils::N3f1;
    let (mut g, _) = fixture();
    let legacy = g.id()?;
    assert!(serde_json::to_value(&g)?.get("rotation").is_none());
    assert_eq!(g.root()?, VesBlock::genesis(legacy));
    let (output, _) =
        deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, g.committee()?).unwrap();
    g.public_polynomial = Some(hex::encode(output.public().encode()));
    let mut r = super::Rotation {
        protected: false,
        governed: false,
        standby: hex::encode(AgentSigningKey::generate().public_key_bytes()),
        address: ([127, 0, 0, 1], 19000).into(),
        blocks_per_epoch: 16,
        output: Some(hex::encode(output.encode())),
    };
    g.rotation = Some(r.clone());
    let unprotected = g.id()?;
    assert!(serde_json::to_value(&r)?.get("protected").is_none());
    g.rotation.as_mut().unwrap().protected = true;
    assert_ne!(unprotected, g.id()?);
    g.rotation = Some(r.clone());
    let root = g.root()?;
    assert_eq!(root.header.network, g.id()?);
    assert_eq!(VesBlock::decode(Copying(&root.encode()))?, root);
    assert_eq!(g.epoch(15).get(), 0);
    assert_eq!(g.epoch(16).get(), 1);
    assert_eq!(super::EpochProof::height(&g, 2)?, 31);
    assert!(super::EpochProof::height(&g, u64::MAX).is_err());
    assert!(Ledger::default()
        .execute(&g, &root.header, 1, b"[]".to_vec())
        .is_err());
    let mut changed = r.clone();
    changed.blocks_per_epoch = 0;
    g.rotation = Some(changed);
    assert!(g.committee().is_err());
    let mut changed = r.clone();
    changed.address = *g.validators.values().next().unwrap();
    g.rotation = Some(changed);
    assert!(g.committee().is_err());
    let mut changed = r.clone();
    changed.standby = g.validators.keys().next().unwrap().clone();
    g.rotation = Some(changed);
    assert!(g.committee().is_err());
    r.output = None;
    g.rotation = Some(r);
    assert!(g.root().is_err());
    Ok(())
}

#[tokio::test]
async fn registry_retires_signers_but_keeps_historical_verifiers() -> Result<()> {
    use super::epoch::Registry;
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::{
        bls12381::{
            dkg::feldman_desmedt::deal,
            primitives::{sharing::Mode, variant::MinSig},
        },
        certificate::{Membership, Provider, Scheme as _},
    };
    use commonware_glue::dkg::{types::SchemeInfo, Registrar};
    use commonware_utils::N3f1;

    let (mut g, _) = fixture();
    let players = g.committee()?;
    let (output, shares) =
        deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, players.clone()).unwrap();
    g.public_polynomial = Some(hex::encode(output.public().encode()));
    let member = players.get(0).unwrap();
    let share = shares.get_value(member).unwrap();
    let registry = Registry::new(&g, super::recovery::scheme(&g, member, share.clone())?)?;
    for epoch in 1..=2 {
        registry
            .register(
                Epoch::new(epoch),
                SchemeInfo::Signer {
                    participants: players.clone(),
                    sharing: output.public().clone(),
                    share: share.clone(),
                },
            )
            .await;
    }
    let old = registry.scheme(Epoch::zero()).unwrap();
    assert!(old.me().is_none());
    assert_eq!(old.identity(), output.public().public());
    for epoch in 1..=2 {
        assert!(matches!(
            registry.scheme(Epoch::new(epoch)).unwrap().me(),
            Some(Membership::Signer(_))
        ));
    }
    Ok(())
}

pub(super) fn governed_committee() -> Result<(Genesis, Vec<AgentSigningKey>)> {
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    };
    use commonware_utils::N3f1;
    let (mut g, _) = fixture();
    let keys = (0..5)
        .map(|_| AgentSigningKey::generate())
        .collect::<Vec<_>>();
    g.validators = keys[..4]
        .iter()
        .enumerate()
        .map(|(i, k)| {
            (
                hex::encode(k.public_key_bytes()),
                ([127, 0, 0, 1], 19000 + i as u16).into(),
            )
        })
        .collect();
    let (output, _) =
        deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, g.committee()?).unwrap();
    g.public_polynomial = Some(hex::encode(output.public().encode()));
    g.rotation = Some(super::Rotation {
        protected: true,
        governed: true,
        standby: hex::encode(keys[4].public_key_bytes()),
        address: ([127, 0, 0, 1], 19004).into(),
        blocks_per_epoch: 32,
        output: Some(hex::encode(output.encode())),
    });
    Ok((g, keys))
}

#[test]
fn roster_approvals_bind_the_candidate_network_epoch_and_current_voters() -> Result<()> {
    use super::membership::{nominate, History};
    let (mut g, keys) = governed_committee()?;
    let dir = tempfile::tempdir()?;
    let address = ([127, 0, 0, 1], 19005).into();
    let old = hex::encode(keys[0].public_key_bytes());
    let mut change = nominate(&g, 0, old, address, &dir.path().join("new"))?;
    let mut history = History::default();
    for key in &keys[..2] {
        change.approve(&g, &hex::encode(key.to_bytes()))?;
    }
    assert!(history.validate(&g, 0, &change).is_err());
    assert!(change
        .approve(&g, &hex::encode(keys[0].to_bytes()))
        .is_err());
    change.approve(&g, &hex::encode(keys[2].to_bytes()))?;
    history.validate(&g, 0, &change)?;
    assert!(history.validate(&g, 1, &change).is_err());
    let mut forged = change.clone();
    forged.request.address.set_port(19100);
    assert!(history.validate(&g, 0, &forged).is_err());
    let mut forged = change.clone();
    forged.request.replace = hex::encode(keys[1].public_key_bytes());
    assert!(history.validate(&g, 0, &forged).is_err());
    let mut forged = change.clone();
    forged.request.epoch = 1;
    assert!(history.validate(&g, 1, &forged).is_err());
    let mut other = g.clone();
    other.chain_id = "different".into();
    assert!(history.validate(&other, 0, &change).is_err());
    history.voters = keys[1..]
        .iter()
        .map(|k| hex::encode(k.public_key_bytes()))
        .collect();
    assert!(history.validate(&g, 0, &change).is_err());
    g.rotation.as_mut().unwrap().protected = false;
    assert!(g.committee().is_err());
    Ok(())
}

#[test]
fn replacements_preserve_the_lookahead_and_prevent_identity_reuse() -> Result<()> {
    use super::membership::{nominate, History};
    let (g, keys) = governed_committee()?;
    let dir = tempfile::tempdir()?;
    let signed = |epoch, slot: usize, port: u16| -> Result<_> {
        let mut change = nominate(
            &g,
            epoch,
            hex::encode(keys[slot].public_key_bytes()),
            ([127, 0, 0, 1], port).into(),
            &dir.path().join(Uuid::new_v4().to_string()),
        )?;
        for key in &keys[..3] {
            change.approve(&g, &hex::encode(key.to_bytes()))?;
        }
        Ok(change)
    };
    let mut history = History::default();
    let initial = signed(0, 0, 19005)?;
    history.validate(&g, 0, &initial)?;
    assert_eq!(initial.request.activation()?, 4);
    history.changes.push(initial.request);
    assert!(history.validate(&g, 3, &signed(3, 1, 19006)?).is_err());
    assert!(history.validate(&g, 4, &signed(4, 0, 19006)?).is_err());
    assert!(history.validate(&g, 4, &signed(4, 1, 19005)?).is_err());
    history.validate(&g, 4, &signed(4, 1, 19006)?)?;
    Ok(())
}

#[test]
fn peer_profiles_change_only_dial_scheduling() -> Result<()> {
    use super::PeerProfile;
    use commonware_cryptography::{ed25519::PrivateKey, ChaCha20Poly1305, Signer};
    use commonware_p2p::authenticated::lookup;
    use commonware_stream::{
        cups::{self, Cups},
        sake::{self, Sake},
    };
    use commonware_utils::NZUsize;
    use std::time::Duration;

    assert_eq!("standard".parse::<PeerProfile>()?, PeerProfile::default());
    assert!("lan".parse::<PeerProfile>().is_err());
    for (address, local) in [("127.0.0.1:18200", true), ("10.0.0.10:18200", false)] {
        let handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                signer: PrivateKey::from_seed(1),
                synchrony_bound: Duration::from_secs(5),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        );
        let configure = if local {
            lookup::Config::local
        } else {
            lookup::Config::recommended
        };
        let mut cfg = configure(
            handshake,
            b"test",
            address.parse()?,
            NZUsize!(4),
            4096,
            NZUsize!(16),
        );
        let standard = PeerProfile::default().configure(&mut cfg);
        assert_eq!(
            cfg.peer_connection_cooldown,
            Duration::from_secs(if local { 1 } else { 5 })
        );
        assert_eq!(
            cfg.dial_frequency,
            Duration::from_millis(if local { 500 } else { 1000 })
        );
        assert_eq!(serde_json::to_value(standard)?["profile"], "standard");
        let directed = "directed".parse::<PeerProfile>()?.configure(&mut cfg);
        let mut expected = serde_json::to_value(standard)?;
        expected["profile"] = "directed".into();
        assert_eq!(serde_json::to_value(directed)?, expected);

        let ip = cfg.allowed_handshake_rate_per_ip;
        let subnet = cfg.allowed_handshake_rate_per_subnet;
        let concurrent = cfg.max_concurrent_handshakes;
        let handshake_timeout = cfg.handshake_timeout;
        let dial_timeout = cfg.dial_timeout;
        let block_duration = cfg.block_duration;
        let combined = "directed-responsive".parse::<PeerProfile>()?;
        assert!(combined.directed() && PeerProfile::Directed.directed());
        assert!(!PeerProfile::Responsive.directed() && !PeerProfile::Standard.directed());
        assert_eq!(
            serde_json::to_value(combined.configure(&mut cfg))?,
            serde_json::json!({
                "profile": "directed-responsive", "dialFrequencyMs":250, "reservationCooldownMs":1000
            })
        );
        let responsive = "responsive".parse::<PeerProfile>()?.configure(&mut cfg);
        assert_eq!(cfg.peer_connection_cooldown, Duration::from_secs(1));
        assert_eq!(cfg.dial_frequency, Duration::from_millis(250));
        assert_eq!(
            serde_json::to_value(responsive)?,
            serde_json::json!({
                "profile": "responsive", "dialFrequencyMs":250, "reservationCooldownMs":1000
            })
        );
        assert_eq!(cfg.allowed_handshake_rate_per_ip, ip);
        assert_eq!(cfg.allowed_handshake_rate_per_subnet, subnet);
        assert_eq!(cfg.max_concurrent_handshakes, concurrent);
        assert_eq!(cfg.handshake_timeout, handshake_timeout);
        assert_eq!(cfg.dial_timeout, dial_timeout);
        assert_eq!(cfg.block_duration, block_duration);
        assert!(!cfg.bypass_ip_check);
    }
    Ok(())
}
