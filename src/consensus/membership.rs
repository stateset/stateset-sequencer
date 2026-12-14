//! Quorum-approved changes to a rotating roster. Requests are valid only
//! for one voting epoch. Consensus orders the change at that epoch's end.
use super::{discovery::CertifiedPeers, execution::key_bytes, recovery, EpochProof, Genesis};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{
    ed25519::{PrivateKey, PublicKey, Signature},
    Signer, Verifier,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, path::Path};
use zeroize::Zeroizing;

const CONSENT: &[u8] = b"STATESET_VES_CANDIDATE_V1";
const APPROVAL: &[u8] = b"STATESET_VES_ROSTER_VOTE_V1";
pub(super) const MAX_CHANGE: usize = 16 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub network: String,
    pub epoch: u64,
    pub replace: String,
    pub candidate: String,
    pub address: SocketAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub request: Request,
    consent: String,
    approvals: BTreeMap<String, String>,
}

// The actual previous voters matter on a failed reshare. The list of
// changes also lets a validator replay an older epoch after a DB restore.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct History {
    pub changes: Vec<Request>,
    pub voters: Vec<String>,
}

pub(super) fn public(id: &str) -> Result<PublicKey> {
    let raw = key_bytes(id)?;
    ensure!(
        hex::encode(raw) == id && !ed25519_dalek::VerifyingKey::from_bytes(&raw)?.is_weak(),
        "invalid member identity"
    );
    Ok(PublicKey::decode(Copying(&raw))?)
}

pub(super) fn signature(encoded: &str) -> Result<Signature> {
    let raw = hex::decode(encoded)?;
    ensure!(hex::encode(&raw) == encoded, "noncanonical signature");
    Ok(Signature::decode(Copying(&raw))?)
}

impl Request {
    // A ballot in E is finalized at its last block. E+1 can first use
    // that result to announce next_players at its own boundary. E+2 syncs,
    // E+3 distributes shares and the earliest vote is in E+4.
    pub fn activation(&self) -> Result<u64> {
        self.epoch
            .checked_add(4)
            .context("membership epoch overflow")
    }

    fn check(&self, genesis: &Genesis) -> Result<()> {
        let r = genesis
            .rotation
            .as_ref()
            .filter(|r| r.governed)
            .context("membership changes disabled")?;
        ensure!(self.network == hex::encode(genesis.id()?), "wrong network");
        ensure!(
            self.activation()?.checked_mul(r.blocks_per_epoch).is_some(),
            "invalid activation height"
        );
        public(&self.replace)?;
        public(&self.candidate)?;
        ensure!(
            self.replace != self.candidate
                && self.candidate != r.standby
                && !genesis.validators.contains_key(&self.candidate),
            "candidate already in roster"
        );
        ensure!(
            self.address.port() != 0
                && !self.address.ip().is_unspecified()
                && !self.address.ip().is_multicast()
                && self.address != r.address
                && !genesis.validators.values().any(|a| *a == self.address),
            "invalid candidate address"
        );
        Ok(())
    }
}

pub(super) fn threshold(genesis: &Genesis) -> usize {
    2 * (genesis.validators.len() / 3) + 1
}

impl Change {
    fn check(&self, genesis: &Genesis) -> Result<()> {
        self.request.check(genesis)?;
        ensure!(
            self.approvals.len() <= genesis.validators.len()
                && serde_json::to_vec(self)?.len() <= MAX_CHANGE,
            "oversized membership change"
        );
        let message = serde_json::to_vec(&self.request)?;
        ensure!(
            public(&self.request.candidate)?.verify(CONSENT, &message, &signature(&self.consent)?),
            "invalid candidate consent"
        );
        for (id, sig) in &self.approvals {
            ensure!(
                public(id)?.verify(APPROVAL, &message, &signature(sig)?),
                "invalid membership approval"
            );
        }
        Ok(())
    }

    pub(super) fn quorum(&self, genesis: &Genesis, epoch: u64) -> Result<()> {
        ensure!(self.request.epoch == epoch, "wrong voting epoch");
        ensure!(
            self.approvals.len() >= threshold(genesis),
            "insufficient membership approvals"
        );
        self.check(genesis)
    }

    /// Eligibility is checked against finalized voters at admission and
    /// during execution. No CLI signature can change the roster on its own.
    pub fn approve(&mut self, genesis: &Genesis, secret: &str) -> Result<()> {
        self.check(genesis)?;
        let raw = Zeroizing::new(key_bytes(secret.trim())?);
        let signer = PrivateKey::decode(Copying(&raw[..]))?;
        let id = hex::encode(signer.public_key().as_ref());
        ensure!(
            !self.approvals.contains_key(&id),
            "duplicate membership approval"
        );
        let sig = signer.sign(APPROVAL, &serde_json::to_vec(&self.request)?);
        self.approvals.insert(id, hex::encode(sig.as_ref()));
        self.check(genesis)
    }
}

impl History {
    pub fn voters(&self, g: &Genesis) -> Vec<String> {
        if self.voters.is_empty() {
            g.validators.keys().cloned().collect()
        } else {
            self.voters.clone()
        }
    }

    pub fn validate(&self, g: &Genesis, epoch: u64, change: &Change) -> Result<()> {
        change.quorum(g, epoch)?;
        self.eligible(g, epoch, change)
    }

    // The inbox verifies signatures off the single writer task. Eligibility
    // is always checked by the writer against its latest durable tip.
    pub fn eligible(&self, g: &Genesis, epoch: u64, change: &Change) -> Result<()> {
        ensure!(change.request.epoch == epoch, "wrong voting epoch");
        let voters = self.voters(g);
        ensure!(
            change.approvals.keys().all(|pk| voters.contains(pk)),
            "approval from a non-voter"
        );
        let req = &change.request;
        let r = g.rotation.as_ref().context("fixed committee")?;
        if let Some(last) = self.changes.last() {
            ensure!(
                epoch >= last.activation()?,
                "previous membership change still pending"
            );
        }
        ensure!(
            (g.validators.contains_key(&req.replace)
                || req.replace == r.standby
                || self.changes.iter().any(|old| old.candidate == req.replace))
                && !self.changes.iter().any(|old| old.replace == req.replace),
            "outgoing identity is not in roster"
        );
        ensure!(
            !self
                .changes
                .iter()
                .any(|old| old.candidate == req.candidate || old.address == req.address),
            "cannot reuse an identity or address"
        );
        Ok(())
    }
}

/// Generate a fresh identity locally. Only change.json travels to voters.
pub fn nominate(
    genesis: &Genesis,
    epoch: u64,
    replace: String,
    address: SocketAddr,
    dir: &Path,
) -> Result<Change> {
    genesis.root()?;
    let key = crate::crypto::AgentSigningKey::generate();
    let raw = Zeroizing::new(key.to_bytes());
    let signer = PrivateKey::decode(Copying(&raw[..]))?;
    let request = Request {
        network: hex::encode(genesis.id()?),
        epoch,
        replace,
        address,
        candidate: hex::encode(signer.public_key().as_ref()),
    };
    let consent = signer.sign(CONSENT, &serde_json::to_vec(&request)?);
    let change = Change {
        request,
        consent: hex::encode(consent.as_ref()),
        approvals: BTreeMap::new(),
    };
    change.check(genesis)?;
    recovery::create_private_directory(dir)?;
    let secret = Zeroizing::new(hex::encode(&raw[..]));
    recovery::publish(&dir.join("identity.key"), secret.as_bytes())?;
    recovery::publish(
        &dir.join("change.json"),
        &serde_json::to_vec_pretty(&change)?,
    )?;
    Ok(change)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    boundary: u64,
    proof: EpochProof,
}

impl Admission {
    fn verify(&self, genesis: &Genesis, id: &PublicKey) -> Result<CertifiedPeers> {
        let (info, change) = self.proof.checked(genesis, self.boundary)?;
        let change = change.context("no admission at this boundary")?;
        ensure!(
            hex::encode(id.as_ref()) == change.request.candidate,
            "candidate identity mismatch"
        );
        CertifiedPeers::from_verified(&info, genesis.validators.len(), change.request)
    }
}

pub fn join(
    genesis: &Genesis,
    secret: &str,
    boundary: u64,
    proof: EpochProof,
    dir: &Path,
) -> Result<()> {
    let raw = Zeroizing::new(key_bytes(secret.trim())?);
    let signer = PrivateKey::decode(Copying(&raw[..]))?;
    let admission = Admission { boundary, proof };
    admission.verify(genesis, &signer.public_key())?;
    super::epoch::initialize_observer(
        genesis,
        &signer,
        dir,
        Some(&serde_json::to_vec(&admission)?),
    )
}

pub(super) fn admission(
    genesis: &Genesis,
    id: &PublicKey,
    dir: &Path,
) -> Result<Option<CertifiedPeers>> {
    let identity = hex::encode(id.as_ref());
    if genesis.validators.contains_key(&identity)
        || genesis
            .rotation
            .as_ref()
            .is_some_and(|r| r.standby == identity)
    {
        return Ok(None);
    }
    let record = recovery::read_bounded(&dir.join("admission.json"), 2 * 1024 * 1024)?;
    let admission: Admission = serde_json::from_slice(&record)?;
    Ok(Some(admission.verify(genesis, id)?))
}
