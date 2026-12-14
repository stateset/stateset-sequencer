//! Optional post-finality STARK worker and independent, offline verification.
//! The opening is private. Only an operator with the storage key can export it.
use super::{store::worker_pool, Decision, Genesis, Proof};
use crate::{
    api::handlers::ves::ves_compliance_public_inputs,
    crypto::compute_ves_compliance_policy_hash,
    infra::{
        proof_worker::{spawn_validator_proof_worker, SEALED_PROOF_TYPE},
        PayloadEncryption, PayloadEncryptionMode, PgVesComplianceProofStore, ProofWorkerConfig,
        ProofWorkerMessage, VesComplianceEventInputs,
    },
    Hash256, VesEventEnvelope,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use ves_stark_primitives::payload_amount::{
    amount_witness_commitment_salted, extract_payload_amount,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub policy_id: String,
    pub policy_params: serde_json::Value,
}

impl Policy {
    fn hash(&self) -> Hash256 {
        compute_ves_compliance_policy_hash(&self.policy_id, &self.policy_params)
    }
}

/// For a party that already knows the signed plaintext. Publishing the
/// opening would allow guessing low-entropy amounts from the commitment.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceBundle {
    pub receipt: Proof,
    pub proof_version: u32,
    pub policy_hash: Hash256,
    pub opening: [u32; 4],
    pub stark_hex: String,
}

impl ComplianceBundle {
    /// Reconstruct the public inputs and the exact amount commitment from
    /// caller-supplied evidence. Never take a policy or amount from the prover.
    pub fn verify(
        &self,
        committee: &Genesis,
        event: &VesEventEnvelope,
        policy: &Policy,
    ) -> Result<()> {
        self.receipt.verify(committee, event)?;
        let Decision::Accepted { sequence } = self.receipt.outcome.decision else {
            anyhow::bail!("compliance requires a finalized acceptance");
        };
        ensure!(
            self.proof_version == ves_stark_verifier::PROOF_VERSION,
            "wrong proof version"
        );
        ensure!(self.policy_hash == policy.hash(), "wrong policy");
        let payload = event
            .payload
            .as_ref()
            .context("expected a plaintext event")?;
        let amount = extract_payload_amount(event.event_type.as_str(), payload)?;
        let commitment = amount_witness_commitment_salted(amount, &self.opening);
        let inputs = VesComplianceEventInputs {
            event_id: event.event_id,
            tenant_id: event.tenant_id,
            store_id: event.store_id,
            sequence_number: sequence,
            event_type: event.event_type.as_str().to_owned(),
            payload_kind: event.payload_kind.as_u32(),
            payload: Some(payload.clone()),
            payload_plain_hash: event.payload_plain_hash,
            payload_cipher_hash: event.payload_cipher_hash,
            event_signing_hash: event.compute_signing_hash(),
        };
        let public = ves_compliance_public_inputs(
            &inputs,
            &policy.policy_id,
            &policy.policy_params,
            &self.policy_hash,
        );
        // The witness-only verifier is safe here because we computed the
        // commitment above from the verified VES payload and its opening.
        ves_stark_verifier::verify_compliance_proof_auto_witness_strict(
            &hex::decode(&self.stark_hex)?,
            &serde_json::from_value(public)?,
            &commitment,
        )
        .map_err(|e| anyhow::anyhow!("STARK verification failed: {e}"))?;
        Ok(())
    }
}

async fn connect(
    committee: &Genesis,
    database: &str,
) -> Result<(PgPool, Arc<PgVesComplianceProofStore>)> {
    let encryption = PayloadEncryption::from_env_with_mode(PayloadEncryptionMode::Required)?;
    let pool = worker_pool(committee, database).await?;
    let store = PgVesComplianceProofStore::new(pool.clone(), Arc::new(encryption));
    Ok((pool, Arc::new(store)))
}

/// Run this in a separate process. A proof worker restart cannot delay voting.
pub async fn prove(committee: &Genesis, database: &str) -> Result<()> {
    let config = ProofWorkerConfig::from_env()?;
    let (pool, store) = connect(committee, database).await?;
    let mut lock = pool.acquire().await?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(872908442, hashtext(current_database()))")
            .fetch_one(&mut *lock)
            .await?;
    ensure!(acquired, "a proof worker already owns this database");
    tracing::info!(policy = %config.policy_id, "watching finalized VES events");
    let (mut task, control) = spawn_validator_proof_worker(config, store);
    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tokio::select! {
            result = &mut task => {
                result?;
                anyhow::bail!("proof worker stopped");
            }
            _ = heartbeat.tick() => {
                sqlx::query("SELECT 1").execute(&mut *lock).await.context("lost worker lock")?;
            }
            result = tokio::signal::ctrl_c() => {
                result?;
                let _ = control.send(ProofWorkerMessage::Shutdown).await;
                task.await?;
                return Ok(());
            }
        }
    }
}

pub async fn export(
    committee: &Genesis,
    database: &str,
    event: &VesEventEnvelope,
    receipt: Proof,
    policy: &Policy,
) -> Result<ComplianceBundle> {
    receipt.verify(committee, event)?;
    ensure!(
        matches!(receipt.outcome.decision, Decision::Accepted { .. }),
        "rejected event"
    );
    let (pool, store) = connect(committee, database).await?;
    let id: uuid::Uuid = sqlx::query_scalar(
        "SELECT proof_id FROM ves_compliance_proofs
         WHERE event_id=$1 AND policy_hash=$2 AND proof_type=$3 AND proof_version=$4",
    )
    .bind(event.event_id)
    .bind(policy.hash().as_slice())
    .bind(SEALED_PROOF_TYPE)
    .bind(ves_stark_verifier::PROOF_VERSION as i32)
    .fetch_optional(&pool)
    .await?
    .context("no proof for this event and policy")?;
    let proof = store.get_proof(id).await?.context("missing proof")?;
    ensure!(proof.proof.len() > 16, "truncated proof record");
    let mut opening = [0u32; 4];
    for (limb, bytes) in opening.iter_mut().zip(proof.proof[..16].as_chunks::<4>().0) {
        *limb = u32::from_be_bytes(*bytes);
    }
    let bundle = ComplianceBundle {
        receipt,
        policy_hash: proof.policy_hash,
        proof_version: proof.proof_version,
        opening,
        stark_hex: hex::encode(&proof.proof[16..]),
    };
    bundle.verify(committee, event, policy)?;
    Ok(bundle)
}
