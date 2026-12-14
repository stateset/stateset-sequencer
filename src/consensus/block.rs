//! Bounded wire format. Only the fixed-size header is needed for a light client.
use super::execution::{Genesis, Outcome};
use super::Scheme;
use crate::{
    crypto::sha256, domain::MerkleProof, infra::ves_commitment::merkle, Hash256, VesEventEnvelope,
};
use anyhow::{ensure, Result};
use commonware_codec::{Buf, Decode, EncodeSize, Read, ReadExt, Write};
use commonware_consensus::{
    simplex::types::Finalization, types::Height, Block, BoundedBlock, Heightable,
};
use commonware_cryptography::{sha256::Digest, Digestible};
use commonware_parallel::Sequential;
use commonware_runtime::BufMut;
use serde::{Deserialize, Serialize};

pub(super) const MAX_BODY: usize = 512 * 1024;
pub(super) const MAX_EVENTS: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub network: Hash256,
    pub height: u64,
    pub parent: Hash256,
    pub time_ms: i64,
    pub body_hash: Hash256,
    pub count: u32,
    pub receipts_root: Hash256,
    pub state_root: Hash256,
}

impl Header {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE);
        bytes.extend(self.network);
        bytes.extend(self.height.to_be_bytes());
        bytes.extend(self.parent);
        bytes.extend(self.time_ms.to_be_bytes());
        bytes.extend(self.body_hash);
        bytes.extend(self.count.to_be_bytes());
        bytes.extend(self.receipts_root);
        bytes.extend(self.state_root);
        bytes
    }

    pub(super) fn hash(&self) -> Hash256 {
        sha256(&[b"STATESET_VES_BLOCK_V1".as_slice(), &self.bytes()].concat())
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct VesBlock {
    pub header: Header,
    pub body: Vec<u8>,
}

impl VesBlock {
    pub fn genesis(network: Hash256) -> Self {
        let body = b"[]".to_vec();
        Self {
            header: Header {
                network,
                height: 0,
                parent: [0; 32],
                time_ms: 0,
                body_hash: sha256(&body),
                count: 0,
                receipts_root: [0; 32],
                state_root: network,
            },
            body,
        }
    }
}

impl Digestible for VesBlock {
    type Digest = Digest;
    fn digest(&self) -> Digest {
        Digest(self.header.hash())
    }
}

impl Heightable for VesBlock {
    fn height(&self) -> Height {
        Height::new(self.header.height)
    }
}

impl Block for VesBlock {
    fn parent(&self) -> Digest {
        Digest(self.header.parent)
    }
}

pub(super) const HEADER_SIZE: usize = 32 * 5 + 8 * 2 + 4;

impl Write for VesBlock {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.header.bytes());
        self.body.write(buf);
    }
}

impl EncodeSize for VesBlock {
    fn encode_size(&self) -> usize {
        HEADER_SIZE + self.body.encode_size()
    }
}

impl BoundedBlock for VesBlock {
    fn max_encode_size(_: &()) -> usize {
        HEADER_SIZE + MAX_BODY + super::epoch::MAX_EXTRA + 5
    }
}

impl Read for Header {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        let header = Self {
            network: Hash256::read(buf)?,
            height: u64::read(buf)?,
            parent: Hash256::read(buf)?,
            time_ms: i64::read(buf)?,
            body_hash: Hash256::read(buf)?,
            count: u32::read(buf)?,
            receipts_root: Hash256::read(buf)?,
            state_root: Hash256::read(buf)?,
        };
        if header.count as usize > MAX_EVENTS {
            return Err(commonware_codec::Error::Invalid(
                "VesBlock",
                "invalid count",
            ));
        }
        Ok(header)
    }
}

impl Read for VesBlock {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        let header = Header::read(buf)?;
        let body = Vec::<u8>::read_cfg(buf, &((..=MAX_BODY + super::epoch::MAX_EXTRA).into(), ()))?;
        if super::epoch::body_hash(&body).ok() != Some(header.body_hash) {
            return Err(commonware_codec::Error::Invalid("VesBlock", "invalid body"));
        }
        Ok(Self { header, body })
    }
}

/// Finalizing a descendant also finalizes its ancestors. The header chain starts
/// at the block containing the event and ends at the signed proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proof {
    pub outcome: Outcome,
    pub inclusion: MerkleProof,
    pub headers: Vec<Header>,
    pub certificate: String,
}

impl Proof {
    /// Genesis and the submitted event must come from the caller, never the RPC peer.
    pub fn verify(&self, genesis: &Genesis, event: &VesEventEnvelope) -> Result<()> {
        let first = verify_finality(genesis, &self.headers, &self.certificate)?;
        genesis.validate(event)?;
        self.verify_inclusion(first, event)
    }

    // For receipts whose exact chain and signed event have already been checked.
    pub(super) fn verify_inclusion(&self, first: &Header, event: &VesEventEnvelope) -> Result<()> {
        ensure!(self.outcome.matches(event), "event mismatch");
        let count = first.count as usize;
        let proof = &self.inclusion;
        ensure!(
            count <= MAX_EVENTS && proof.leaf_index < count,
            "invalid event index"
        );
        ensure!(
            proof.proof_path.len() == count.next_power_of_two().ilog2() as usize,
            "invalid proof length"
        );
        let expected = MerkleProof::new(
            self.outcome.leaf(),
            proof.proof_path.clone(),
            proof.leaf_index,
        );
        ensure!(
            proof.leaf_hash == expected.leaf_hash
                && proof.directions == expected.directions
                && merkle::verify_inclusion(expected.leaf_hash, &expected, first.receipts_root),
            "invalid inclusion"
        );
        Ok(())
    }
}

/// Common trust boundary for event receipts and independently relayed batches.
pub(super) fn verify_finality<'a>(
    genesis: &Genesis,
    headers: &'a [Header],
    certificate: &str,
) -> Result<&'a Header> {
    let first = headers
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing header"))?;
    ensure!(
        first.network == genesis.id()? && first.height > 0,
        "wrong chain"
    );
    let mut tip = first;
    for child in headers.iter().skip(1) {
        ensure!(
            child.network == first.network
                && tip.height.checked_add(1) == Some(child.height)
                && child.parent == tip.hash(),
            "disconnected headers"
        );
        tip = child;
    }
    verify_tip(genesis, tip, certificate)?;
    Ok(first)
}

pub(super) fn verify_tip(
    genesis: &Genesis,
    tip: &Header,
    certificate: &str,
) -> Result<Finalization<Scheme, Digest>> {
    ensure!(
        tip.network == genesis.id()? && tip.height > 0,
        "wrong chain"
    );
    let committee = genesis.committee()?;
    let finalization = Finalization::<Scheme, Digest>::decode_cfg(
        commonware_codec::Copying(&hex::decode(certificate)?),
        &(),
    )?;
    let public = genesis.sharing(committee.len())?;
    let verifier = Scheme::certificate_verifier(&genesis.namespace()?, *public.public());
    ensure!(
        finalization.proposal.round.epoch() == genesis.epoch(tip.height)
            && finalization.proposal.payload.0 == tip.hash()
            && finalization.verify(&mut rand10::rng(), &verifier, &Sequential),
        "invalid finalization"
    );
    Ok(finalization)
}
