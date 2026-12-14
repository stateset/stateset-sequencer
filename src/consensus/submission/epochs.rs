//! A retry may change only its voting epoch and challenge. A signed tip
//! proves that the network has reached an epoch, never that it is the latest.
use super::{cached, save, Session};
use crate::{
    consensus::{
        block::verify_finality, snapshot::Anchor, EpochProof, Genesis, Header, Proof,
        ReplicationProof, ReplicationRequest,
    },
    crypto::sha256,
    Hash256,
};
use anyhow::{ensure, Context, Result};
use futures::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, cmp::Reverse, collections::BTreeMap, fs, path::Path, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

const PREFIX: &str = "advance-";
const DOMAIN: &[u8] = b"STATESET_VES_ADMISSION_RETRY_V1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Advance {
    original: Hash256,
    tip: Anchor,
}

// Derive every retry directly from the caller's original random challenge
// and ordered batch digest, even when several epochs have been skipped.
fn challenge(original: &Hash256, epoch: u64) -> Uuid {
    let hash = sha256(&[DOMAIN, original, &epoch.to_be_bytes()].concat());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

fn certified_epoch(genesis: &Genesis, tip: &Anchor) -> Result<u64> {
    tip.verify(genesis)?;
    // The last block of epoch E commits the voting group for E+1.
    let next = tip
        .header
        .height
        .checked_add(1)
        .context("height overflow")?;
    Ok(genesis.epoch(next).get())
}

pub(super) struct Attempt<'a> {
    genesis: &'a Genesis,
    request: Cow<'a, ReplicationRequest>,
    original: Hash256,
    ceiling: Option<u64>,
}

impl<'a> Attempt<'a> {
    pub fn load(
        genesis: &'a Genesis,
        request: &'a ReplicationRequest,
        dir: &Path,
        ceiling: Option<u64>,
    ) -> Result<Self> {
        let original = request.validate(genesis)?;
        if let Some(limit) = ceiling {
            ensure!(limit >= request.epoch, "epoch limit below original request");
            if limit > 0 {
                EpochProof::height(genesis, limit)?;
            }
        }
        let mut attempt = Self {
            genesis,
            request: Cow::Borrowed(request),
            original,
            ceiling,
        };
        if !dir.try_exists()? {
            return Ok(attempt);
        }
        ensure!(
            fs::symlink_metadata(dir)?.is_dir(),
            "expected proof directory"
        );
        let mut highest = request.epoch;
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with(PREFIX) {
                continue;
            }
            let record = cached::<Advance>(&path)?.context("missing epoch advance")?;
            ensure!(
                record.original == original,
                "epoch advance belongs to another request"
            );
            let epoch = certified_epoch(genesis, &record.tip)
                .context("invalid saved finality certificate")?;
            ensure!(
                epoch > request.epoch && name == format!("{PREFIX}{epoch}.json"),
                "wrong saved epoch"
            );
            ensure!(
                epoch <= ceiling.unwrap_or(request.epoch),
                "saved admission epoch {epoch} requires --through-epoch {epoch} or higher"
            );
            highest = highest.max(epoch);
        }
        attempt.advance(highest);
        Ok(attempt)
    }

    pub fn request(&self) -> &ReplicationRequest {
        &self.request
    }

    // load validated every event. advance can only change epoch and challenge.
    pub fn verify_admission(&self, proof: &ReplicationProof) -> Result<()> {
        proof.verify_digest(
            self.genesis,
            self.request.epoch,
            self.request.digest(self.genesis)?,
        )
    }

    pub fn verifier(&self) -> ReceiptVerifier<'_> {
        ReceiptVerifier {
            genesis: self.genesis,
            request: self.request(),
            last: None,
        }
    }

    fn advance(&mut self, epoch: u64) {
        if epoch > self.request.epoch {
            let request = self.request.to_mut();
            request.epoch = epoch;
            request.challenge = challenge(&self.original, epoch);
        }
    }

    /// Choose the highest certified epoch among responsive endpoints. A
    /// missing or malformed tip cannot advance the request or reset its floor.
    pub async fn refresh(
        &mut self,
        client: &mut Session,
        dir: &Path,
        deadline: Instant,
    ) -> Result<()> {
        let Some(limit) = self.ceiling else {
            return Ok(());
        };
        // Leave at least half the remaining time for admission and receipts.
        const CONCURRENCY: usize = 4;
        let budget =
            (client.probe_budget(deadline, CONCURRENCY)? / 2).min(Duration::from_millis(400));
        let http = &*client;
        let mut replies = stream::iter(client.addresses.iter().copied())
            .map(|addr| async move {
                (
                    addr,
                    http.fetch::<Anchor>(addr, "finality", None, budget).await,
                )
            })
            .buffer_unordered(CONCURRENCY);
        let mut heights = BTreeMap::new();
        let mut highest = self.request.epoch;
        let mut best = None;
        while let Some((address, result)) = replies.next().await {
            let Ok((tip, _)) = result else { continue };
            let Ok(epoch) = certified_epoch(self.genesis, &tip) else {
                continue;
            };
            ensure!(
                epoch <= limit,
                "certified voting epoch {epoch} exceeds authorized limit {limit}"
            );
            heights.insert(address, tip.header.height);
            if epoch > highest {
                highest = epoch;
                best = Some(tip);
            }
        }
        drop(replies);
        // This order lives only for this submission. All proofs still have
        // to verify independently, regardless of which endpoint sent them.
        client
            .addresses
            .sort_by_key(|addr| Reverse(heights.get(addr).copied()));
        if let Some(tip) = best {
            // Publish before sending. A crash or a lost response must not
            // result in another attempt at a previously superseded epoch.
            let path = dir.join(format!("{PREFIX}{highest}.json"));
            save(
                &path,
                &Advance {
                    original: self.original,
                    tip,
                },
            )?;
            self.advance(highest);
        }
        Ok(())
    }
}

// Scoped to a single validated request. Reuse one successful BLS check
// only for an identical header chain and certificate, including on disk.
pub(super) struct ReceiptVerifier<'a> {
    genesis: &'a Genesis,
    request: &'a ReplicationRequest,
    last: Option<(Vec<Header>, String)>,
}

impl ReceiptVerifier<'_> {
    pub fn verify(&mut self, index: usize, proof: &Proof) -> Result<()> {
        let event = self
            .request
            .events
            .get(index)
            .context("unknown event index")?;
        if !self
            .last
            .as_ref()
            .is_some_and(|(chain, cert)| chain == &proof.headers && cert == &proof.certificate)
        {
            verify_finality(self.genesis, &proof.headers, &proof.certificate)?;
            self.last = Some((proof.headers.clone(), proof.certificate.clone()));
        }
        let first = proof.headers.first().context("missing event header")?;
        proof.verify_inclusion(first, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        recovery,
        tests::{event, fixture, governed_committee},
        Scheme,
    };
    use commonware_codec::Encode;
    use commonware_consensus::{
        simplex::types::{Finalization, Finalize, Proposal},
        types::{Round, View},
    };
    use commonware_cryptography::{
        bls12381::{
            dkg::feldman_desmedt::deal,
            primitives::{sharing::Mode, variant::MinSig},
        },
        sha256::Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, N3f1};

    fn network() -> Result<(Genesis, ReplicationRequest, Vec<Scheme>)> {
        let (mut genesis, _) = governed_committee()?;
        let (base, agent) = fixture();
        genesis.agents = base.agents;
        let voters = genesis.committee()?;
        let (output, shares) =
            deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, voters.clone()).unwrap();
        genesis.public_polynomial = Some(hex::encode(output.public().encode()));
        genesis.rotation.as_mut().unwrap().output = Some(hex::encode(output.encode()));
        let schemes = voters
            .iter()
            .take(3)
            .map(|id| recovery::scheme(&genesis, id, shares.get_value(id).unwrap().clone()))
            .collect::<Result<_>>()?;
        let events = (0..2)
            .map(|i| event(&genesis.agents[0], &agent, i, Uuid::new_v4()))
            .collect();
        let request = ReplicationRequest::new(&genesis, 0, events)?;
        Ok((genesis, request, schemes))
    }

    fn tip(genesis: &Genesis, schemes: &[Scheme], height: u64) -> Anchor {
        let mut header = genesis.root().unwrap().header;
        header.height = height;
        signed_tip(genesis, schemes, header)
    }

    fn signed_tip(genesis: &Genesis, schemes: &[Scheme], header: Header) -> Anchor {
        let proposal = Proposal::new(
            Round::new(genesis.epoch(header.height), View::new(3)),
            View::new(2),
            Digest(header.hash()),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        let certificate =
            Finalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential).unwrap();
        Anchor {
            header,
            certificate: hex::encode(certificate.encode()),
        }
    }

    #[test]
    fn grouped_receipts_require_exact_finality_and_distinct_requested_leaves() -> Result<()> {
        use super::super::check_group;
        use crate::{
            consensus::{Decision, Outcome},
            infra::ves_commitment::merkle,
        };

        let (genesis, request, schemes) = network()?;
        let dir = tempfile::tempdir()?;
        let attempt = Attempt::load(&genesis, &request, dir.path(), None)?;
        let outcomes: Vec<_> = request
            .events
            .iter()
            .map(|e| Outcome {
                tenant_id: e.tenant_id.0,
                store_id: e.store_id.0,
                event_id: e.event_id,
                signing_hash: e.compute_signing_hash(),
                decision: Decision::DuplicateCommand,
            })
            .collect();
        let leaves: Vec<_> = outcomes.iter().map(Outcome::leaf).collect();
        let mut header = genesis.root()?.header;
        header.height = 1;
        header.count = 2;
        header.receipts_root = merkle::compute_merkle_root(&leaves);
        let anchor = signed_tip(&genesis, &schemes, header);
        let proofs: Vec<_> = merkle::prove_inclusions(&[1, 0], &leaves)?
            .into_iter()
            .map(|inclusion| Proof {
                outcome: outcomes[inclusion.leaf_index].clone(),
                headers: vec![anchor.header.clone()],
                certificate: anchor.certificate.clone(),
                inclusion,
            })
            .collect();
        let ids = BTreeMap::from([(outcomes[0].event_id, 0), (outcomes[1].event_id, 1)]);
        check_group(&attempt, &ids, &proofs)?;
        check_group(&attempt, &ids, &proofs[..1])?;
        let only_first = BTreeMap::from([(outcomes[0].event_id, 0)]);
        assert!(check_group(&attempt, &only_first, &proofs).is_err());
        let mut bad = proofs.clone();
        bad[1] = bad[0].clone();
        assert!(check_group(&attempt, &ids, &bad).is_err());
        let mut verifier = attempt.verifier();
        verifier.verify(1, &proofs[0])?;
        assert!(verifier.verify(0, &proofs[0]).is_err());
        let mut altered = proofs[1].clone();
        altered.certificate.clear();
        assert!(verifier.verify(0, &altered).is_err());
        let mut altered = proofs[1].clone();
        altered.headers[0].time_ms += 1;
        assert!(verifier.verify(0, &altered).is_err());
        let mut altered = proofs[1].clone();
        altered.inclusion.proof_path[0][0] ^= 1;
        assert!(verifier.verify(0, &altered).is_err());
        verifier.verify(0, &proofs[1])?;
        Ok(())
    }

    #[test]
    fn a_certified_boundary_authorizes_the_next_voting_epoch() -> Result<()> {
        let (genesis, request, schemes) = network()?;
        let boundary = EpochProof::height(&genesis, 1)?;
        let mut signed = tip(&genesis, &schemes, boundary - 1);
        assert_eq!(certified_epoch(&genesis, &signed)?, 0);
        signed.header.height = boundary;
        assert!(certified_epoch(&genesis, &signed).is_err());
        let valid = tip(&genesis, &schemes, boundary);
        assert_eq!(certified_epoch(&genesis, &valid)?, 1);
        let mut unrelated = genesis.clone();
        unrelated.chain_id.push_str("-another");
        assert!(certified_epoch(&unrelated, &valid).is_err());

        let dir = tempfile::tempdir()?;
        let record = Advance {
            original: request.validate(&genesis)?,
            tip: valid,
        };
        let file = dir.path().join("advance-1.json");
        save(&file, &record)?;
        assert!(Attempt::load(&genesis, &request, dir.path(), None).is_err());
        let recovered = Attempt::load(&genesis, &request, dir.path(), Some(2))?;
        assert_eq!(recovered.request.epoch, 1);
        assert_ne!(recovered.request.challenge, request.challenge);
        assert_eq!(request.epoch, 0);
        let mut other = request.clone();
        other.challenge = Uuid::new_v4();
        assert!(Attempt::load(&genesis, &other, dir.path(), Some(2)).is_err());
        fs::rename(file, dir.path().join("advance-2.json"))?;
        assert!(Attempt::load(&genesis, &request, dir.path(), Some(2)).is_err());
        Ok(())
    }

    #[test]
    fn retries_are_independent_of_intermediate_epochs_and_bound_to_batch_order() -> Result<()> {
        let (genesis, request, _) = network()?;
        let dir = tempfile::tempdir()?;
        let mut direct = Attempt::load(&genesis, &request, dir.path(), Some(3))?;
        let mut stepped = Attempt::load(&genesis, &request, dir.path(), Some(3))?;
        direct.advance(3);
        stepped.advance(1);
        let first = stepped.request.challenge;
        stepped.advance(3);
        stepped.advance(2);
        assert_ne!(stepped.request.challenge, first);
        assert_eq!(
            serde_json::to_vec(direct.request.as_ref())?,
            serde_json::to_vec(stepped.request.as_ref())?
        );
        let mut reversed = request.clone();
        reversed.events.reverse();
        assert_ne!(
            direct.request.challenge,
            challenge(&reversed.validate(&genesis)?, 3)
        );
        let mut older = request.clone();
        older.epoch = 1;
        assert!(Attempt::load(&genesis, &older, dir.path(), Some(0)).is_err());
        assert!(Attempt::load(&genesis, &request, dir.path(), Some(u64::MAX)).is_err());
        Ok(())
    }
}
