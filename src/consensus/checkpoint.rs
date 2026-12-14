//! A local execution cache, authenticated by the node that computed it.
//! A different validator's signature is never sufficient to install this state.
use super::{
    application::App,
    dkg::write_atomic,
    execution::{Entity, Ledger, Stream},
    Header,
};
use crate::Hash256;
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::{
    ed25519::{PrivateKey, PublicKey, Signature},
    Signer, Verifier,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const DOMAIN: &[u8] = b"STATESET_VES_LOCAL_CHECKPOINT_V1";
const FILE: &str = "ledger.checkpoint";
const INTERVAL: u64 = 128;
const MAX_BYTES: u64 = 256 * 1024 * 1024;

// Encode one entry at a time so a cache over the size cap never needs a
// second, unconstrained copy of the ledger. The signature covers all records.
#[derive(Serialize, Deserialize)]
pub(super) enum Record {
    Tip(Header),
    Membership(super::membership::History),
    Head(Stream, u64, Hash256),
    Seen(Uuid, Hash256),
    Version(Entity, u64),
    Command(Stream, Uuid),
}

fn append(bytes: &mut Vec<u8>, record: Record) -> Result<()> {
    serde_json::to_writer(&mut *bytes, &record)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() as u64 + 64 <= MAX_BYTES,
        "checkpoint exceeds size limit"
    );
    Ok(())
}

fn save(dir: &Path, signer: &PrivateKey, tip: Header, ledger: Ledger) -> Result<()> {
    let mut bytes = Vec::new();
    append(&mut bytes, Record::Tip(tip))?;
    if !ledger.membership.voters.is_empty() {
        append(&mut bytes, Record::Membership((*ledger.membership).clone()))?;
    }
    ledger.indexed_records(|record| append(&mut bytes, record))?;
    for (stream, (height, hash)) in ledger.heads {
        append(&mut bytes, Record::Head(stream, height, hash))?;
    }
    for (id, hash) in ledger.seen {
        append(&mut bytes, Record::Seen(id, hash))?;
    }
    for (entity, version) in ledger.versions {
        append(&mut bytes, Record::Version(entity, version))?;
    }
    for (stream, id) in ledger.commands {
        append(&mut bytes, Record::Command(stream, id))?;
    }
    let signature = signer.sign(DOMAIN, &bytes);
    bytes.extend_from_slice(&signature.encode());
    write_atomic(&dir.join(FILE), &bytes)
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LoadStats {
    read_ms: u128,
    verify_ms: u128,
    rebuild_ms: u128,
    bytes: usize,
}

pub(super) fn load(
    dir: &Path,
    identity: &PublicKey,
    network: Hash256,
) -> Result<Option<(Header, Ledger, LoadStats)>> {
    let started = Instant::now();
    let file = match fs::File::open(dir.join(FILE)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        (65..=MAX_BYTES).contains(&(bytes.len() as u64)),
        "invalid checkpoint size"
    );
    let read = Instant::now();
    let (data, signature) = bytes.split_at(bytes.len() - 64);
    let signature = Signature::decode(Copying(signature))?;
    ensure!(
        identity.verify(DOMAIN, data, &signature),
        "invalid local checkpoint signature"
    );
    let verified = Instant::now();
    let mut records = serde_json::Deserializer::from_slice(data).into_iter::<Record>();
    let Some(Record::Tip(tip)) = records.next().transpose()? else {
        anyhow::bail!("missing checkpoint header")
    };
    ensure!(
        tip.network == network && tip.height != 0,
        "wrong checkpoint network or height"
    );
    let mut ledger = Ledger::default();
    // Keep small ledgers in memory as usual. Once any buffer is full,
    // rebuild the private index directly from the rest of the signed stream.
    for record in records.by_ref() {
        let new = match record? {
            Record::Seen(id, hash) => ledger.seen.insert(id, hash).is_none(),
            Record::Version(entity, version) => ledger.versions.insert(entity, version).is_none(),
            Record::Command(stream, id) => ledger.commands.insert((stream, id)).is_none(),
            metadata => ledger.restore_metadata(metadata)?,
        };
        ensure!(new, "duplicate checkpoint record");
        if ledger.needs_spill() {
            ledger.restore_index(records)?;
            break;
        }
    }
    let stats = LoadStats {
        read_ms: read.duration_since(started).as_millis(),
        verify_ms: verified.duration_since(read).as_millis(),
        rebuild_ms: verified.elapsed().as_millis(),
        bytes: bytes.len(),
    };
    Ok(Some((tip, ledger, stats)))
}

impl Ledger {
    pub(super) fn restore_metadata(&mut self, record: Record) -> Result<bool> {
        match record {
            Record::Membership(history) => {
                ensure!(
                    self.membership.voters.is_empty() && !history.voters.is_empty(),
                    "invalid membership checkpoint"
                );
                self.membership = history.into();
                Ok(true)
            }
            Record::Head(stream, height, hash) => {
                Ok(self.heads.insert(stream, (height, hash)).is_none())
            }
            _ => anyhow::bail!("unexpected checkpoint record"),
        }
    }
}

#[derive(Clone)]
pub(super) struct Control {
    pub loaded: u64,
    pub recovery: super::telemetry::Recovery,
    pub latest: Arc<AtomicU64>,
    request: mpsc::Sender<oneshot::Sender<Result<u64>>>,
}

impl Control {
    pub async fn force(&self) -> Result<u64> {
        let (reply, rx) = oneshot::channel();
        self.request
            .try_send(reply)
            .map_err(|_| anyhow::anyhow!("checkpoint worker busy"))?;
        rx.await.context("checkpoint worker stopped")?
    }
}

pub(super) struct Worker {
    dir: PathBuf,
    signer: PrivateKey,
    latest: Arc<AtomicU64>,
    requests: mpsc::Receiver<oneshot::Sender<Result<u64>>>,
}

impl Worker {
    pub fn new(dir: &Path, signer: PrivateKey, loaded: u64) -> (Self, Control) {
        let (request, requests) = mpsc::channel(1);
        let latest = Arc::new(AtomicU64::new(loaded));
        (
            Self {
                dir: dir.into(),
                signer,
                latest: latest.clone(),
                requests,
            },
            Control {
                loaded,
                recovery: Default::default(),
                latest,
                request,
            },
        )
    }

    pub async fn run(mut self, app: App) -> Result<()> {
        // Failed writes also wait for another interval. A full volume or
        // oversized ledger must not cause continuous retries.
        let mut attempted = self.latest.load(Ordering::Relaxed);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let reply = tokio::select! {
                _ = tick.tick() => None,
                req = self.requests.recv() => Some(req.context("checkpoint control closed")?),
            };
            // All persistent maps and the tip are captured at one committed
            // height. Disk I/O and serialization never hold the state lock.
            let (tip, ledger) = {
                let state = app.state.read().await;
                if reply.is_none() && state.tip.height.saturating_sub(attempted) < INTERVAL {
                    continue;
                }
                (state.tip.clone(), state.ledger.clone())
            };
            let height = tip.height;
            attempted = height;
            let dir = self.dir.clone();
            let signer = self.signer.clone();
            let result = tokio::task::spawn_blocking(move || {
                ensure!(height > 0, "no finalized block");
                save(&dir, &signer, tip, ledger)?;
                Ok::<_, anyhow::Error>(height)
            })
            .await?;
            match &result {
                Ok(h) => self.latest.store(*h, Ordering::Relaxed),
                Err(error) => {
                    tracing::warn!(%error, "checkpoint unavailable, retaining previous cache")
                }
            }
            if let Some(reply) = reply {
                let _ = reply.send(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer;

    #[test]
    fn signed_bulk_restore_checks_duplicates_across_commits_and_preserves_forks() -> Result<()> {
        use super::super::index::{LIMIT, RESTORE_BATCH};
        let dir = tempfile::tempdir()?;
        let signer = PrivateKey::from_seed(43);
        let mut tip = super::super::block::VesBlock::genesis([7; 32]).header;
        tip.height = 100;
        let stream = (Uuid::from_u128(1), Uuid::from_u128(2));
        let id = |n: usize| Uuid::from_u128(n as u128);
        let entity = (stream, "order".to_owned(), "first".to_owned());
        let restore = |data: &[u8]| {
            let mut bytes = data.to_vec();
            bytes.extend_from_slice(&signer.sign(DOMAIN, data).encode());
            fs::write(dir.path().join(FILE), bytes)?;
            load(dir.path(), &signer.public_key(), tip.network)
        };
        let mut data = Vec::new();
        append(&mut data, Record::Tip(tip.clone()))?;
        append(&mut data, Record::Command(stream, id(0)))?;
        for n in 0..LIMIT {
            append(&mut data, Record::Seen(id(n), [1; 32]))?;
        }
        append(&mut data, Record::Head(stream, 5, [2; 32]))?;
        append(&mut data, Record::Version(entity.clone(), 1))?;
        for duplicate in [
            Record::Command(stream, id(0)),
            Record::Seen(id(0), [3; 32]),
            Record::Head(stream, 6, [4; 32]),
            Record::Version(entity.clone(), 2),
        ] {
            let mut bad = data.clone();
            append(&mut bad, duplicate)?;
            let err = restore(&bad).err().expect("duplicate accepted");
            assert_eq!(err.to_string(), "duplicate checkpoint record");
        }

        let total = LIMIT + RESTORE_BATCH;
        for n in LIMIT..total {
            append(&mut data, Record::Seen(id(n), [5; 32]))?;
        }
        let (_, mut ledger, stats) = restore(&data)?.unwrap();
        assert_eq!(stats.bytes, data.len() + 64);
        assert_eq!(ledger.index_status()["indexedEvents"], total);
        assert_eq!(ledger.event_hash(id(total - 1))?, Some([5; 32]));
        assert!(ledger.has_command(stream, id(0))?);
        assert_eq!(ledger.heads[&stream], (5, [2; 32]));
        let fork = ledger.clone();
        ledger.versions.insert(entity.clone(), 2);
        for n in total..total + LIMIT {
            ledger.seen.insert(id(n), [6; 32]);
        }
        ledger.spill_if_full()?;
        assert_eq!(ledger.entity_version(&entity)?, Some(2));
        assert_eq!(fork.entity_version(&entity)?, Some(1));
        assert_eq!(fork.event_hash(id(total))?, None);

        append(&mut data, Record::Version(entity, 3))?;
        let err = restore(&data)
            .err()
            .expect("duplicate after commit accepted");
        assert_eq!(err.to_string(), "duplicate checkpoint record");
        Ok(())
    }

    #[test]
    fn spilled_checkpoint_preserves_every_key_and_newer_entity_versions() -> Result<()> {
        use super::super::index::LIMIT;
        let dir = tempfile::tempdir()?;
        let signer = PrivateKey::from_seed(42);
        let mut tip = super::super::block::VesBlock::genesis([7; 32]).header;
        tip.height = 100;
        let stream = (Uuid::new_v4(), Uuid::new_v4());
        let mut state = Ledger::default();
        let entity = |n: usize| (stream, "order".to_owned(), format!("item-{n}"));
        for n in 0..(2 * LIMIT + 1) {
            let id = Uuid::from_u128(n as u128);
            state.seen.insert(id, [n as u8; 32]);
            state.commands.insert((stream, id));
            state.versions.insert(entity(n), 1);
            state.spill_if_full()?;
            assert!(state.seen.len() < LIMIT);
        }
        state.versions.insert(entity(0), 2);
        assert_eq!(state.seen.len(), 1);
        save(dir.path(), &signer, tip.clone(), state)?;
        let (_, recovered, _) = load(dir.path(), &signer.public_key(), tip.network)?.unwrap();
        assert!(recovered.index.is_some());
        assert!(!recovered.needs_spill());
        for n in 0..(2 * LIMIT + 1) {
            let id = Uuid::from_u128(n as u128);
            assert_eq!(recovered.event_hash(id)?, Some([n as u8; 32]));
            assert!(recovered.has_command(stream, id)?);
            assert_eq!(
                recovered.entity_version(&entity(n))?,
                Some(if n == 0 { 2 } else { 1 })
            );
        }
        Ok(())
    }

    #[test]
    fn cache_rejects_wrong_identity_network_and_mutation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let signer = PrivateKey::from_seed(42);
        let mut tip = super::super::block::VesBlock::genesis([8; 32]).header;
        tip.height = 5;
        let stream = (Uuid::new_v4(), Uuid::new_v4());
        let entity = (stream, "order".to_string(), "x:y".to_string());
        let id = Uuid::new_v4();
        let mut state = Ledger::default();
        state.heads.insert(stream, (9, [4; 32]));
        state.seen.insert(id, [1; 32]);
        state.versions.insert(entity.clone(), 2);
        state.commands.insert((stream, id));
        save(dir.path(), &signer, tip.clone(), state)?;
        let (actual, recovered, _) = load(dir.path(), &signer.public_key(), tip.network)?.unwrap();
        assert_eq!(actual, tip);
        assert_eq!(recovered.versions.get(&entity), Some(&2));
        assert!(recovered.commands.contains(&(stream, id)));
        assert_eq!(recovered.heads.get(&stream), Some(&(9, [4; 32])));
        assert_eq!(recovered.seen.get(&id), Some(&[1; 32]));
        assert!(load(dir.path(), &signer.public_key(), [0; 32]).is_err());
        assert!(load(
            dir.path(),
            &PrivateKey::from_seed(43).public_key(),
            tip.network
        )
        .is_err());
        let mut bytes = fs::read(dir.path().join(FILE))?;
        bytes[2] ^= 1;
        fs::write(dir.path().join(FILE), bytes)?;
        assert!(load(dir.path(), &signer.public_key(), tip.network).is_err());
        Ok(())
    }
}
