//! Opt-in durable admission. Each validator attests to its own committed inbox
//! or finalized projection. These signatures never participate in Simplex.
use super::{
    application::App,
    block::MAX_BODY,
    inbox::{validate_batch, AdmissionError, Inbox},
    membership::{public, signature, threshold},
    EpochProof, Genesis,
};
use crate::{crypto::sha256, Hash256, VesEventEnvelope};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::{
    certificate::Provider,
    ed25519::{PrivateKey, PublicKey, Signature},
    Signer, Verifier,
};
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_utils::ordered::Set;
use futures::{stream::FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const ACK: &[u8] = b"STATESET_VES_DURABLE_ADMISSION_V1";
const MAX_ACTIVE: usize = 16;
const WAIT: Duration = Duration::from_secs(3);
pub(super) const MAX_REQUEST: usize = MAX_BODY + 256;
pub(super) const ADMISSION_TIMING: &str = "x-ves-admission-us";
type Votes = BTreeMap<String, String>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationRequest {
    pub network: String,
    pub epoch: u64,
    pub challenge: Uuid,
    pub events: Vec<VesEventEnvelope>,
}

impl ReplicationRequest {
    /// Bind the signed events to an independently selected network and epoch.
    /// Keep this exact request across retries, including the challenge.
    pub fn new(genesis: &Genesis, epoch: u64, events: Vec<VesEventEnvelope>) -> Result<Self> {
        let request = Self {
            network: hex::encode(genesis.id()?),
            epoch,
            challenge: Uuid::new_v4(),
            events,
        };
        request.validate(genesis)?;
        Ok(request)
    }

    pub(super) fn validate(&self, genesis: &Genesis) -> Result<Hash256> {
        let voters = genesis.committee()?;
        genesis.sharing(voters.len())?;
        genesis.root()?;
        if self.epoch != 0 {
            EpochProof::height(genesis, self.epoch)?;
        }
        validate_batch(genesis, &self.events)?;
        self.digest(genesis)
    }

    // Match the inbox and ledger's event identity, including signed controls.
    // Each element is a fixed-width digest. Array order is significant.
    pub(super) fn digest(&self, genesis: &Genesis) -> Result<Hash256> {
        let network = genesis.id()?;
        ensure!(hex::encode(network) == self.network, "wrong network");
        ensure!(!self.challenge.is_nil(), "missing replication challenge");
        let mut bytes = Vec::with_capacity(60 + 32 * self.events.len());
        bytes.extend_from_slice(&network);
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(self.challenge.as_bytes());
        bytes.extend_from_slice(&u32::try_from(self.events.len())?.to_be_bytes());
        for event in &self.events {
            bytes.extend_from_slice(&event.compute_signing_hash());
        }
        Ok(sha256(&bytes))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicationProof {
    request_hash: String,
    signatures: Votes,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_proof: Option<EpochProof>,
}

impl ReplicationProof {
    /// The caller supplies the original request, including its challenge and
    /// expected voting epoch. Never derive either from a remote acknowledgment.
    pub fn verify(&self, genesis: &Genesis, request: &ReplicationRequest) -> Result<()> {
        self.verify_digest(genesis, request.epoch, request.validate(genesis)?)
    }

    pub(super) fn verify_digest(
        &self,
        genesis: &Genesis,
        epoch: u64,
        digest: Hash256,
    ) -> Result<()> {
        ensure!(
            self.request_hash == hex::encode(digest),
            "wrong admission request"
        );
        ensure!(
            self.signatures.len() == threshold(genesis),
            "wrong acknowledgment count"
        );
        let voters = match (epoch, &self.epoch_proof) {
            (0, None) => genesis.committee()?,
            (epoch, Some(proof)) if epoch > 0 => {
                let (boundary, _) = proof.checked(genesis, epoch)?;
                boundary.output.players().clone()
            }
            _ => anyhow::bail!("wrong epoch proof"),
        };
        for (id, sig) in &self.signatures {
            let key = public(id)?;
            ensure!(
                voters.iter().any(|v| *v == key) && key.verify(ACK, &digest, &signature(sig)?),
                "invalid replication acknowledgment"
            );
        }
        Ok(())
    }
}

// Resolve the actual committee for the next block from the durable tip.
// A failed reshare may retain the prior voters instead of the scheduled set.
async fn voters(app: &App, epoch: u64, me: &PublicKey) -> Result<Set<PublicKey>, AdmissionError> {
    let state = app.state.read().await;
    let current = app.genesis.epoch(state.tip.height.saturating_add(1));
    if current.get() != epoch {
        return Err(AdmissionError::Invalid("wrong voting epoch".into()));
    }
    let scheme = app
        .registry
        .scheme(current)
        .ok_or(AdmissionError::Unavailable)?;
    if !scheme.participants().iter().any(|v| v == me) {
        return Err(AdmissionError::Invalid(
            "replication requires a voter".into(),
        ));
    }
    Ok(scheme.participants().clone())
}

struct Pending {
    voters: Set<PublicKey>,
    signatures: Votes,
    replies: Vec<oneshot::Sender<Votes>>,
}

impl Pending {
    fn waiting(&mut self) -> bool {
        self.replies.retain(|tx| !tx.is_closed());
        !self.replies.is_empty()
    }

    fn record(&mut self, digest: &Hash256, from: &PublicKey, sig: &Signature) {
        let id = hex::encode(from.as_ref());
        if !self.signatures.contains_key(&id)
            && self.voters.iter().any(|v| v == from)
            && from.verify(ACK, digest, sig)
        {
            self.signatures.insert(id, hex::encode(sig.as_ref()));
        }
    }
}

struct Job {
    digest: Hash256,
    wire: Vec<u8>,
    pending: Pending,
}

#[derive(Clone)]
pub(super) struct Client {
    me: PublicKey,
    tx: mpsc::Sender<Job>,
}

impl Client {
    pub async fn replicate(
        &self,
        app: &App,
        inbox: &Inbox,
        request: ReplicationRequest,
        epoch_proof: Option<EpochProof>,
    ) -> Result<(ReplicationProof, [Duration; 3]), AdmissionError> {
        let start = Instant::now();
        let slot = self.tx.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => AdmissionError::Full,
            mpsc::error::TrySendError::Closed(_) => AdmissionError::Unavailable,
        })?;
        let digest = request
            .digest(&app.genesis)
            .map_err(|e| AdmissionError::Invalid(e.to_string()))?;
        let wire =
            serde_json::to_vec(&request).map_err(|e| AdmissionError::Invalid(e.to_string()))?;
        if wire.len() > MAX_REQUEST {
            return Err(AdmissionError::Invalid("encoded request too large".into()));
        }
        voters(app, request.epoch, &self.me).await?;
        let (_, writer) = inbox.submit_timed(request.events).await?;
        let validation = start.elapsed().saturating_sub(writer);
        let collecting = Instant::now();
        // The single writer has committed all missing events. Recheck the
        // voting epoch after waiting for SQL, including on idempotent retries.
        let voters = voters(app, request.epoch, &self.me).await?;
        let (reply, result) = oneshot::channel();
        slot.send(Job {
            digest,
            wire,
            pending: Pending {
                voters,
                signatures: Votes::new(),
                replies: vec![reply],
            },
        });
        let signatures = tokio::time::timeout(WAIT, result)
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(AdmissionError::Unavailable)?;
        let quorum = collecting.elapsed();
        Ok((
            ReplicationProof {
                request_hash: hex::encode(digest),
                signatures,
                epoch_proof,
            },
            [validation, writer, quorum],
        ))
    }
}

pub(super) struct Service {
    signer: PrivateKey,
    jobs: mpsc::Receiver<Job>,
}

pub(super) fn channel(signer: PrivateKey) -> (Client, Service) {
    let (tx, jobs) = mpsc::channel(MAX_ACTIVE);
    (
        Client {
            me: signer.public_key(),
            tx,
        },
        Service { signer, jobs },
    )
}

async fn receive(
    app: &App,
    inbox: &Inbox,
    me: &PublicKey,
    from: PublicKey,
    wire: Vec<u8>,
) -> Option<(PublicKey, Hash256)> {
    let request: ReplicationRequest = serde_json::from_slice(&wire).ok()?;
    let members = voters(app, request.epoch, me).await.ok()?;
    if !members.iter().any(|v| *v == from) {
        return None;
    }
    let digest = request.digest(&app.genesis).ok()?;
    inbox.submit(request.events).await.ok()?;
    voters(app, request.epoch, me).await.ok()?;
    Some((from, digest))
}

impl Service {
    pub async fn run(
        mut self,
        app: &App,
        inbox: &Inbox,
        (mut send, mut requests): (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        (mut acknowledge, mut responses): (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
    ) -> Result<()> {
        let me = self.signer.public_key();
        let quorum = threshold(&app.genesis);
        let mut active = BTreeMap::<Hash256, Pending>::new();
        let mut accepting = FuturesUnordered::new();
        let mut cleanup = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = cleanup.tick() => active.retain(|_, p| p.waiting()),
                Some(job) = self.jobs.recv() => {
                    let Job { digest, wire, mut pending } = job;
                    // An immediate retry after timeout must not wait for the
                    // cleanup tick. Concurrent identical calls share one send.
                    active.retain(|_, p| p.waiting());
                    if !pending.waiting() {
                        continue;
                    }
                    if let Some(current) = active.get_mut(&digest) {
                        if current.replies.len() < MAX_ACTIVE {
                            current.replies.append(&mut pending.replies);
                        }
                        continue;
                    }
                    if active.len() >= MAX_ACTIVE {
                        continue;
                    }
                    pending.record(&digest, &me, &self.signer.sign(ACK, &digest));
                    let peers = pending.voters.iter().filter(|v| **v != me).cloned().collect();
                    active.insert(digest, pending);
                    send.send(Recipients::Some(peers), wire, false);
                }
                msg = requests.recv() => {
                    let (from, wire) = msg?;
                    if wire.len() <= MAX_REQUEST && accepting.len() < MAX_ACTIVE {
                        accepting.push(receive(app, inbox, &me, from, wire.as_ref().to_vec()));
                    }
                }
                Some(result) = accepting.next(), if !accepting.is_empty() => {
                    if let Some((peer, digest)) = result {
                        let sig = self.signer.sign(ACK, &digest);
                        acknowledge.send(Recipients::One(peer), (digest, sig).encode(), false);
                    }
                }
                msg = responses.recv() => {
                    let (from, data) = msg?;
                    let Ok((digest, sig)) = <(Hash256, Signature)>::decode(Copying(data.as_ref())) else {
                        continue;
                    };
                    if let Some(pending) = active.get_mut(&digest) {
                        pending.record(&digest, &from, &sig);
                        if pending.signatures.len() == quorum {
                            let pending = active.remove(&digest).context("missing replication request")?;
                            for reply in pending.replies {
                                let _ = reply.send(pending.signatures.clone());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tests::{event, governed_committee};
    use crate::crypto::AgentSigningKey;

    fn fixture() -> Result<(Genesis, ReplicationRequest, Vec<PrivateKey>)> {
        let (mut genesis, keys) = governed_committee()?;
        let agent = AgentSigningKey::generate();
        genesis.agents[0].public_key = hex::encode(agent.public_key_bytes());
        let request = ReplicationRequest {
            network: hex::encode(genesis.id()?),
            epoch: 0,
            challenge: Uuid::new_v4(),
            events: (0..2)
                .map(|i| event(&genesis.agents[0], &agent, i, Uuid::new_v4()))
                .collect(),
        };
        let signers = keys
            .iter()
            .map(|k| PrivateKey::decode(Copying(&k.to_bytes()[..])))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((genesis, request, signers))
    }

    #[test]
    fn only_distinct_voters_signing_this_request_count() -> Result<()> {
        let (genesis, request, keys) = fixture()?;
        let digest = request.digest(&genesis)?;
        let mut pending = Pending {
            voters: genesis.committee()?,
            signatures: Votes::new(),
            replies: Vec::new(),
        };
        let id = keys[0].public_key();
        let sig = keys[0].sign(ACK, &digest);
        pending.record(&digest, &id, &sig);
        pending.record(&digest, &id, &sig);
        pending.record(&digest, &keys[1].public_key(), &sig);
        pending.record(&digest, &keys[1].public_key(), &keys[1].sign(ACK, &[1; 32]));
        pending.record(
            &digest,
            &keys[1].public_key(),
            &keys[1].sign(b"other", &digest),
        );
        pending.record(&digest, &keys[4].public_key(), &keys[4].sign(ACK, &digest));
        assert_eq!(pending.signatures.len(), 1);
        for key in &keys[1..3] {
            pending.record(&digest, &key.public_key(), &key.sign(ACK, &digest));
        }
        let mut proof = ReplicationProof {
            request_hash: hex::encode(digest),
            signatures: pending.signatures,
            epoch_proof: None,
        };
        proof.verify(&genesis, &request)?;
        proof.signatures.remove(&hex::encode(id.as_ref()));
        assert!(proof.verify(&genesis, &request).is_err());
        // Even a genuine acknowledgment from the standby cannot fill a seat.
        proof.signatures.insert(
            hex::encode(keys[4].public_key().as_ref()),
            hex::encode(keys[4].sign(ACK, &digest).as_ref()),
        );
        assert!(proof.verify(&genesis, &request).is_err());
        Ok(())
    }

    #[test]
    fn original_signatures_bind_network_epoch_challenge_and_batch() -> Result<()> {
        let (mut genesis, mut request, keys) = fixture()?;
        let digest = request.digest(&genesis)?;
        let mut proof = ReplicationProof {
            request_hash: hex::encode(digest),
            signatures: keys[..3]
                .iter()
                .map(|k| {
                    (
                        hex::encode(k.public_key().as_ref()),
                        hex::encode(k.sign(ACK, &digest).as_ref()),
                    )
                })
                .collect(),
            epoch_proof: None,
        };
        proof.verify(&genesis, &request)?;
        // Recomputing the public hash cannot transplant old signatures.
        let mut reject = |g: &Genesis, r: &ReplicationRequest| {
            proof.request_hash = hex::encode(r.digest(g).unwrap());
            assert!(proof.verify(g, r).is_err());
        };
        request.events.reverse();
        reject(&genesis, &request);
        request.events.reverse();
        let challenge = request.challenge;
        request.challenge = Uuid::new_v4();
        reject(&genesis, &request);
        request.challenge = challenge;
        request.epoch = 1;
        assert_ne!(request.digest(&genesis)?, digest);
        reject(&genesis, &request);
        request.epoch = 0;
        genesis.chain_id.push_str("-other");
        assert!(request.digest(&genesis).is_err());
        request.network = hex::encode(genesis.id()?);
        reject(&genesis, &request);
        request.challenge = Uuid::nil();
        assert!(request.digest(&genesis).is_err());
        Ok(())
    }
}
