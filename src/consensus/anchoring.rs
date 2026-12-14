//! A relayer has an L2 transaction key, never a Simplex signing share.
//! Reconstruct every commitBatch argument from a certified stream update.
use super::{
    block::{verify_finality, MAX_EVENTS},
    execution::history_root,
    store::worker_pool,
    Genesis, Header,
};
use crate::{
    anchor::{AnchorConfig, AnchorService},
    crypto::compute_ves_state_root,
    domain::VesBatchCommitment,
    infra::{
        anchor_worker::AnchorWorker, AnchorWorkerConfig, AnchorWorkerMessage, PgVesCommitmentEngine,
    },
    Hash256,
};
use alloy::{
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamUpdate {
    pub batch_id: Uuid,
    pub tenant_id: Uuid,
    pub store_id: Uuid,
    pub sequence_range: (u64, u64),
    pub leaf_count: u32,
    pub merkle_root: Hash256,
    pub prev_state_root: Hash256,
    pub new_state_root: Hash256,
}

impl From<&VesBatchCommitment> for StreamUpdate {
    fn from(c: &VesBatchCommitment) -> Self {
        Self {
            batch_id: c.batch_id,
            tenant_id: c.tenant_id.0,
            store_id: c.store_id.0,
            sequence_range: c.sequence_range,
            leaf_count: c.leaf_count,
            merkle_root: c.merkle_root,
            prev_state_root: c.prev_state_root,
            new_state_root: c.new_state_root,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchProof {
    pub batch: StreamUpdate,
    pub previous: Header,
    pub roots: Vec<Hash256>,
    pub headers: Vec<Header>,
    pub certificate: String,
}

impl BatchProof {
    pub fn verify(&self, genesis: &Genesis) -> Result<()> {
        let block = verify_finality(genesis, &self.headers, &self.certificate)?;
        ensure!(
            self.previous.network == block.network
                && self.previous.height.checked_add(1) == Some(block.height)
                && self.previous.hash() == block.parent,
            "unlinked history"
        );
        ensure!(
            block.count as usize <= MAX_EVENTS && self.roots.len() <= block.count as usize,
            "invalid stream count"
        );
        let batch = &self.batch;
        let (start, end) = batch.sequence_range;
        ensure!(
            start > 0
                && batch.leaf_count > 0
                && batch.leaf_count <= block.count
                && start.checked_add(u64::from(batch.leaf_count) - 1) == Some(end),
            "invalid batch sequence"
        );
        let root = compute_ves_state_root(
            &batch.tenant_id,
            &batch.store_id,
            &batch.prev_state_root,
            &batch.merkle_root,
            start,
            end,
            batch.leaf_count,
        );
        ensure!(
            root == batch.new_state_root
                && batch.batch_id.as_bytes() == &root[..16]
                && self.roots.contains(&root),
            "batch is not a certified update"
        );
        ensure!(
            history_root(
                &self.previous.state_root,
                &block.body_hash,
                &block.receipts_root,
                &self.roots
            ) == block.state_root,
            "wrong history commitment"
        );
        Ok(())
    }
}

pub(crate) struct Guard {
    committee: Genesis,
    address: SocketAddr,
    client: super::access::Http,
}

impl Guard {
    pub(crate) async fn check(
        &self,
        batch: &VesBatchCommitment,
        service: &AnchorService,
    ) -> Result<()> {
        let path = format!("commitments/{}", batch.batch_id);
        let mut response = self
            .client
            .request(self.address, reqwest::Method::GET, &path)
            .timeout(Duration::from_secs(5))
            .send()
            .await?
            .error_for_status()?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 4 * 1024 * 1024,
                "batch proof too large"
            );
            bytes.extend_from_slice(&chunk);
        }
        let proof: BatchProof = serde_json::from_slice(&bytes)?;
        ensure!(
            proof.batch == StreamUpdate::from(batch),
            "database and proof disagree"
        );
        proof.verify(&self.committee)?;
        // Strict SetRegistry checks continuity after the first batch. Require
        // the very first sequence to be 1 too, including after a failed RPC.
        if !service.verify_anchored(batch.batch_id).await? {
            let head = service
                .get_chain_head(batch.tenant_id.0, batch.store_id.0)
                .await?;
            ensure!(
                head.checked_add(1) == Some(batch.sequence_range.0),
                "waiting for predecessor"
            );
        }
        Ok(())
    }
}

pub async fn anchor(committee: Genesis, database: &str, address: SocketAddr) -> Result<()> {
    let client = super::access::Http::new(&committee, &[address])?;
    let pool = worker_pool(&committee, database).await?;
    let config = AnchorConfig::from_env()?.context("missing anchor configuration")?;
    let chain = i32::try_from(config.chain_id)?;
    ensure!(chain > 0, "invalid L2 chain ID");
    let _: PrivateKeySigner = config
        .private_key
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid L2 signing key"))?;
    let provider = ProviderBuilder::new().connect_http(config.rpc_url.parse()?);
    ensure!(
        provider.get_chain_id().await? == config.chain_id,
        "wrong L2 chain"
    );
    ensure!(
        !provider
            .get_code_at(config.registry_address)
            .await?
            .is_empty(),
        "missing registry contract"
    );
    let target = config.registry_address;
    let service = Arc::new(AnchorService::new(config));
    // Validate the read interface before recording a destination in the
    // database. An older registry also has bytecode but lacks these methods.
    service
        .verify_anchored(Uuid::nil())
        .await
        .context("registry lacks batchExists")?;
    service
        .get_chain_head(Uuid::nil(), Uuid::nil())
        .await
        .context("registry lacks getHeadSequence")?;
    let guard = Guard {
        committee,
        address,
        client,
    };
    let mut lock = pool.acquire().await?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(872908443,hashtext(current_database()))")
            .fetch_one(&mut *lock)
            .await?;
    ensure!(acquired, "anchor worker already running");
    let registry = target.as_slice();
    sqlx::query(
        "INSERT INTO ves_consensus_anchor_target(chain_id,registry) VALUES($1,$2)
                 ON CONFLICT(singleton) DO NOTHING",
    )
    .bind(chain)
    .bind(registry)
    .execute(&mut *lock)
    .await?;
    let matches: bool = sqlx::query_scalar(
        "SELECT chain_id=$1 AND registry=$2 FROM ves_consensus_anchor_target WHERE singleton",
    )
    .bind(chain)
    .bind(registry)
    .fetch_one(&mut *lock)
    .await?;
    ensure!(matches, "anchor target changed");
    let worker = AnchorWorker::new(
        AnchorWorkerConfig::from_env(),
        service,
        Arc::new(PgVesCommitmentEngine::new(pool)),
    )
    .require_certificate(guard);
    let control = worker.control_handle();
    let task = worker.run();
    tokio::pin!(task);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = &mut task => anyhow::bail!("anchor worker stopped"),
            _ = heartbeat.tick() => {
                sqlx::query("SELECT 1").execute(&mut *lock).await.context("lost anchor lock")?;
            }
            result = tokio::signal::ctrl_c() => {
                result?;
                let _ = control.send(AnchorWorkerMessage::Shutdown).await;
                task.await;
                return Ok(());
            }
        }
    }
}
