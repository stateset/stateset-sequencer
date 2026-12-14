//! Consensus execution depends only on the parent ledger and the proposed block.
use super::block::{Header, VesBlock, MAX_BODY, MAX_EVENTS};
use super::signatures::VerifiedSignatures;
use crate::domain::VesBatchCommitmentParams;
use crate::{
    crypto::{
        compute_leaf_hash, compute_receipt_hash, compute_ves_state_root, sha256, LeafHashParams,
    },
    infra::{
        postgres::{AgentEventPolicy, PgAgentKeyRegistry, VesSequencer},
        ves_commitment::merkle,
    },
    Hash256, VesEventEnvelope,
};
use anyhow::{ensure, Context, Result};
use commonware_codec::DecodeExt;
use commonware_cryptography::ed25519::PublicKey;
use commonware_utils::{ordered::Set, TryCollect};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub chain_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_polynomial: Option<String>,
    /// Hex Ed25519 identity -> advertised peer address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<super::Rotation>,
    pub validators: BTreeMap<String, SocketAddr>,
    pub agents: Vec<Grant>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub store_id: Uuid,
    pub key_id: u32,
    pub public_key: String,
    pub policy: AgentEventPolicy,
}

pub(super) fn key_bytes(s: &str) -> Result<Hash256> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected a 32-byte key"))
}

impl Genesis {
    pub fn id(&self) -> Result<Hash256> {
        Ok(sha256(
            &[
                b"STATESET_VES_GENESIS_V1".as_slice(),
                &serde_json::to_vec(self)?,
            ]
            .concat(),
        ))
    }

    pub(super) fn namespace(&self) -> Result<Vec<u8>> {
        Ok([b"STATESET_VES_SIMPLEX_V1".as_slice(), &self.id()?].concat())
    }

    pub(super) fn committee(&self) -> Result<Set<PublicKey>> {
        let n = self.validators.len();
        ensure!(
            (4..=64).contains(&n) && (n - 1).is_multiple_of(3),
            "need 3f+1 validators (4 to 64)"
        );
        ensure!(
            !self.chain_id.is_empty() && !self.agents.is_empty(),
            "empty chain or agent set"
        );
        let mut addresses = HashSet::new();
        for (key, addr) in &self.validators {
            ensure!(
                key == &key.to_ascii_lowercase()
                    && addr.port() != 0
                    && !addr.ip().is_unspecified()
                    && addresses.insert(*addr),
                "invalid validator address or identity"
            );
        }
        if let Some(r) = &self.rotation {
            r.validate(self)?;
        }
        let mut grants = HashSet::new();
        for a in &self.agents {
            ensure!(
                a.policy.enabled && a.policy.max_payload_bytes.is_none_or(|n| n > 0),
                "invalid agent policy"
            );
            ensure!(
                grants.insert((a.policy.tenant_id, a.store_id, a.policy.agent_id, a.key_id)),
                "ambiguous agent grant"
            );
            ensure!(
                !ed25519_dalek::VerifyingKey::from_bytes(&key_bytes(&a.public_key)?)?.is_weak(),
                "weak agent key"
            );
        }
        let keys = self
            .validators
            .keys()
            .map(|key| {
                let bytes = key_bytes(key)?;
                ensure!(
                    !ed25519_dalek::VerifyingKey::from_bytes(&bytes)?.is_weak(),
                    "weak validator key"
                );
                Ok(PublicKey::decode(commonware_codec::Copying(&bytes))?)
            })
            .collect::<Result<Vec<_>>>()?;
        keys.into_iter()
            .try_collect()
            .map_err(|_| anyhow::anyhow!("duplicate validator"))
    }

    pub(super) fn validate(&self, e: &VesEventEnvelope) -> Result<()> {
        self.validated_hash(e, None).map(|_| ())
    }

    pub(super) fn validated_hash(
        &self,
        e: &VesEventEnvelope,
        verified: Option<&VerifiedSignatures>,
    ) -> Result<Hash256> {
        ensure!(
            e.sequence_number.is_none() && e.sequenced_at.is_none(),
            "already sequenced"
        );
        ensure!(
            matches!(e.agent_signature_scheme, None | Some(0 | 1))
                && e.agent_signature_bundle.is_none(),
            "expected Ed25519"
        );
        if let Some(err) =
            VesSequencer::<PgAgentKeyRegistry>::validate_envelope(e, true, true, "legacy")
        {
            anyhow::bail!("{}", err.reason);
        }
        // A valid proposal must also fit the PostgreSQL projection.
        ensure!(
            e.agent_key_id.0 <= i32::MAX as u32
                && e.base_version.is_none_or(|v| v <= i64::MAX as u64),
            "event exceeds storage limits"
        );
        let wire = serde_json::to_string(e)?;
        ensure!(
            wire.len() + 2 <= MAX_BODY && !wire.contains("\\u0000"),
            "unsupported event encoding"
        );
        let grant = self
            .agents
            .iter()
            .find(|g| {
                g.policy.tenant_id == e.tenant_id.0
                    && g.store_id == e.store_id.0
                    && g.policy.agent_id == e.source_agent_id.0
                    && g.key_id == e.agent_key_id.0
            })
            .context("unauthorized agent")?;
        grant.policy.validate(e).map_err(anyhow::Error::msg)?;
        let hash = e.compute_signing_hash();
        VerifiedSignatures::verify(
            verified,
            key_bytes(&grant.public_key)?,
            hash,
            e.agent_signature,
        )?;
        Ok(hash)
    }
}

pub(super) type Stream = (Uuid, Uuid);
pub(super) type Entity = (Stream, String, String);

/// Persistent maps share unchanged pages with the parent when a view forks.
#[derive(Clone, Default)]
pub(super) struct Ledger {
    pub membership: std::sync::Arc<super::membership::History>,
    pub heads: im::HashMap<Stream, (u64, Hash256)>,
    pub seen: im::HashMap<Uuid, Hash256>,
    pub versions: im::HashMap<Entity, u64>,
    pub commands: im::HashSet<(Stream, Uuid)>,
    pub index: Option<std::sync::Arc<super::index::Index>>,
    // Enabled only after recovery. Forks share positive signature checks.
    pub verified: Option<std::sync::Arc<VerifiedSignatures>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Accepted { sequence: u64 },
    DuplicateCommand,
    VersionConflict { actual: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Outcome {
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub event_id: Uuid,
    pub signing_hash: Hash256,
    pub decision: Decision,
}

impl Outcome {
    pub fn matches(&self, event: &VesEventEnvelope) -> bool {
        self.tenant_id == event.tenant_id.0
            && self.store_id == event.store_id.0
            && self.event_id == event.event_id
            && self.signing_hash == event.compute_signing_hash()
    }

    pub(super) fn leaf(&self) -> Hash256 {
        let (tag, value) = match self.decision {
            Decision::Accepted { sequence } => (0, sequence),
            Decision::DuplicateCommand => (1, 0),
            Decision::VersionConflict { actual } => (2, actual),
        };
        let hash = compute_receipt_hash(
            &self.tenant_id,
            &self.store_id,
            &self.event_id,
            value,
            &self.signing_hash,
        );
        sha256(&[b"STATESET_VES_OUTCOME_V1".as_slice(), &[tag], &hash].concat())
    }
}

pub(super) struct Transition {
    pub block: VesBlock,
    pub state: Ledger,
    pub outcomes: Vec<Outcome>,
    pub streams: Vec<VesBatchCommitmentParams>,
    pub events: Vec<VesEventEnvelope>,
}

impl Ledger {
    /// Invalid envelopes invalidate a proposal. Business conflicts are provable
    /// results and consume neither a stream position nor a command reservation.
    pub fn execute(
        mut self,
        genesis: &Genesis,
        parent: &Header,
        time_ms: i64,
        body: Vec<u8>,
    ) -> Result<Transition> {
        ensure!(
            time_ms > parent.time_ms && chrono::DateTime::from_timestamp_millis(time_ms).is_some(),
            "bad time"
        );
        let encoded = super::epoch::events(genesis, parent, &body, &mut self.membership)?;
        ensure!(encoded.len() <= MAX_BODY, "oversized block");
        let events: Vec<VesEventEnvelope> = serde_json::from_slice(encoded)?;
        ensure!(
            events.len() <= MAX_EVENTS && serde_json::to_vec(&events)? == encoded,
            "invalid block encoding"
        );
        let mut outcomes = Vec::with_capacity(events.len());
        let mut streams: BTreeMap<Stream, Vec<Hash256>> = BTreeMap::new();
        for e in &events {
            let signing_hash = genesis.validated_hash(e, self.verified.as_deref())?;
            ensure!(self.event_hash(e.event_id)?.is_none(), "event replay");
            self.seen.insert(e.event_id, signing_hash);
            let stream = (e.tenant_id.0, e.store_id.0);
            let entity = (
                stream,
                e.entity_type.as_str().to_owned(),
                e.entity_id.clone(),
            );
            let actual = self.entity_version(&entity)?.unwrap_or_default();
            let duplicate = match e.command_id {
                Some(id) => self.has_command(stream, id)?,
                None => false,
            };
            let decision = if duplicate {
                Decision::DuplicateCommand
            } else if e.base_version.is_some_and(|expected| expected != actual) {
                Decision::VersionConflict { actual }
            } else {
                let head = self.heads.entry(stream).or_default();
                ensure!(head.0 < i64::MAX as u64, "stream exhausted");
                head.0 += 1;
                self.versions.insert(entity, actual + 1);
                if let Some(id) = e.command_id {
                    self.commands.insert((stream, id));
                }
                streams
                    .entry(stream)
                    .or_default()
                    .push(compute_leaf_hash(&LeafHashParams {
                        tenant_id: &stream.0,
                        store_id: &stream.1,
                        sequence_number: head.0,
                        event_signing_hash: &signing_hash,
                        agent_signature: &e.agent_signature,
                    }));
                Decision::Accepted { sequence: head.0 }
            };
            outcomes.push(Outcome {
                tenant_id: stream.0,
                store_id: stream.1,
                event_id: e.event_id,
                signing_hash,
                decision,
            });
        }
        let receipts_root =
            merkle::compute_merkle_root(&outcomes.iter().map(Outcome::leaf).collect::<Vec<_>>());
        let body_hash = super::epoch::body_hash(&body)?;
        // History commitment, keyed by genesis. The ordered stream updates use
        // exactly one VES range per touched stream per finalized block.
        let mut updates = Vec::new();
        for (stream, leaves) in streams {
            let (end, root) = self.heads.get_mut(&stream).context("missing stream")?;
            let prev_state_root = *root;
            let merkle_root = merkle::compute_merkle_root(&leaves);
            *root = compute_ves_state_root(
                &stream.0,
                &stream.1,
                root,
                &merkle_root,
                *end - leaves.len() as u64 + 1,
                *end,
                leaves.len() as u32,
            );
            updates.push(VesBatchCommitmentParams {
                tenant_id: crate::TenantId(stream.0),
                store_id: crate::StoreId(stream.1),
                tree_depth: leaves.len().next_power_of_two().ilog2(),
                leaf_count: leaves.len() as u32,
                padded_leaf_count: leaves.len().next_power_of_two() as u32,
                merkle_root,
                prev_state_root,
                new_state_root: *root,
                sequence_range: (*end - leaves.len() as u64 + 1, *end),
            });
        }
        let header = Header {
            network: parent.network,
            height: parent.height.checked_add(1).context("height overflow")?,
            parent: parent.hash(),
            time_ms,
            body_hash,
            count: events.len() as u32,
            receipts_root,
            state_root: history_root(
                &parent.state_root,
                &body_hash,
                &receipts_root,
                updates.iter().map(|u| &u.new_state_root),
            ),
        };
        Ok(Transition {
            block: VesBlock { header, body },
            state: self,
            outcomes,
            events,
            streams: updates,
        })
    }

    pub fn replay(
        self,
        genesis: &Genesis,
        parent: &Header,
        block: &VesBlock,
    ) -> Result<Transition> {
        let tx = self.execute(genesis, parent, block.header.time_ms, block.body.clone())?;
        ensure!(tx.block.header == block.header, "block transition mismatch");
        Ok(tx)
    }
}

pub(super) fn history_root<'a>(
    parent: &Hash256,
    body: &Hash256,
    receipts: &Hash256,
    roots: impl IntoIterator<Item = &'a Hash256>,
) -> Hash256 {
    let mut history = [
        b"STATESET_VES_HISTORY_V1".as_slice(),
        parent,
        body,
        receipts,
    ]
    .concat();
    for root in roots {
        history.extend(root);
    }
    sha256(&history)
}
