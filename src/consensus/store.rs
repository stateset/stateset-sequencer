//! The Marshal consumer and offline restore use the same projection. Each
//! finalized block and its changes to all VES stores commit atomically.
use super::{
    block::{VesBlock, HEADER_SIZE, MAX_EVENTS},
    execution::{Decision, Genesis, Ledger, Outcome, Transition},
    history::{History, StoredBlock},
    inbox::MAX_PENDING,
    membership::Change,
    Header,
};
use crate::VesEventEnvelope;
use crate::{
    domain::{SequencedVesEvent, VesBatchCommitment},
    infra::{
        postgres::{PgAgentKeyRegistry, VesSequencer},
        ves_commitment::PgVesCommitmentEngine,
    },
};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt, Encode};
use futures::TryStreamExt;
use sqlx::{types::Json, PgPool};
use std::{collections::VecDeque, sync::Arc};
use uuid::Uuid;

pub(super) struct Store {
    pub pool: PgPool,
    pub history: History,
    sequencer: VesSequencer<PgAgentKeyRegistry>,
}

/// Keep the session holding the advisory lock alive throughout a run or restore.
pub(super) async fn exclusive_pool(
    database: &str,
) -> Result<(PgPool, sqlx::pool::PoolConnection<sqlx::Postgres>)> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .connect(database)
        .await?;
    let mut exclusive = pool.acquire().await?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(872908441,hashtext(current_database()))")
            .fetch_one(&mut *exclusive)
            .await?;
    ensure!(acquired, "validator database is already in use");
    Ok((pool, exclusive))
}

/// A downstream worker must never initialize a new database or read an
/// unrelated sequencer's rows as certified data.
pub(super) async fn worker_pool(committee: &Genesis, database: &str) -> Result<PgPool> {
    let members = committee.committee()?;
    committee.sharing(members.len())?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(database)
        .await?;
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT digest FROM ves_consensus_blocks WHERE height=0")
            .fetch_one(&pool)
            .await
            .context("expected an initialized validator database")?;
    ensure!(
        digest == committee.root()?.header.hash(),
        "wrong validator database"
    );
    Ok(pool)
}

impl Store {
    pub async fn initialize(pool: PgPool, genesis: &Genesis) -> Result<(Self, Header)> {
        crate::migrations::run_postgres(&pool).await?;
        let initial = genesis.root()?;
        let sequencer = VesSequencer::new(
            pool.clone(),
            Arc::new(PgAgentKeyRegistry::new(pool.clone())),
        )
        .with_sequencer_id(Uuid::from_slice(&initial.header.network[..16])?);
        sequencer.initialize().await?;
        PgVesCommitmentEngine::new(pool.clone())
            .initialize()
            .await?;
        sqlx::raw_sql(include_str!("schema.sql"))
            .execute(&pool)
            .await?;
        let head = initial.header.clone();
        let first = sqlx::query_as::<_, (i64, Vec<u8>, Vec<u8>)>(
            "SELECT height,digest,block FROM ves_consensus_blocks ORDER BY height LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?;
        if let Some((height, digest, bytes)) = first {
            ensure!(
                height == 0 && digest == head.hash() && bytes == initial.encode().as_ref(),
                "database genesis mismatch"
            );
        } else {
            let occupied: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM ves_events)
                     OR EXISTS(SELECT FROM ves_sequencer_receipts)
                     OR EXISTS(SELECT FROM ves_sequence_counters)
                     OR EXISTS(SELECT FROM entity_versions)
                     OR EXISTS(SELECT FROM ves_command_dedupe)
                     OR EXISTS(SELECT FROM ves_commitments)",
            )
            .fetch_one(&pool)
            .await?;
            ensure!(!occupied, "consensus needs a dedicated empty database");
            sqlx::query("INSERT INTO ves_consensus_blocks(height,digest,block) VALUES (0,$1,$2)")
                .bind(head.hash().as_slice())
                .bind(initial.encode().as_ref())
                .execute(&pool)
                .await?;
        }
        Ok((
            Self {
                pool,
                sequencer,
                history: History::default(),
            },
            head,
        ))
    }

    pub async fn recover(
        &self,
        genesis: &Genesis,
        mut head: Header,
        cache: Option<(Header, Ledger)>,
    ) -> Result<(Header, Ledger, u64, u64)> {
        let mut ledger = Ledger::default();
        if let Some((tip, state)) = cache {
            let found = sqlx::query_as::<_, StoredBlock>(
                "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks WHERE height=$1",
            )
            .bind(i64::try_from(tip.height)?)
            .fetch_optional(&self.pool)
            .await?;
            if let Some(row) = found {
                ensure!(
                    self.history.resolve(row).await?.1.header == tip,
                    "local checkpoint conflicts with stored block"
                );
                ledger = state;
                head = tip;
            } else {
                tracing::warn!(
                    height = tip.height,
                    "local checkpoint absent from database, replaying from genesis"
                );
            }
        }
        let loaded = head.height;
        let mut replayed_events = 0u64;
        let mut rows = sqlx::query_as::<_, StoredBlock>(
            "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks WHERE height > $1 ORDER BY height",
        ).bind(i64::try_from(loaded)?).fetch(&self.pool);
        while let Some(row) = rows.try_next().await? {
            let (_, block) = self.history.resolve(row).await?;
            ledger = ledger.replay(genesis, &head, &block)?.state;
            replayed_events += u64::from(block.header.count);
            ledger.spill_if_full()?;
            head = block.header;
        }
        tracing::info!(
            checkpoint = loaded,
            replayed = head.height - loaded,
            replayed_events,
            "recovered VES execution state"
        );
        Ok((head, ledger, loaded, replayed_events))
    }

    pub async fn pending(
        &self,
        genesis: &Genesis,
        ledger: &Ledger,
    ) -> Result<VecDeque<VesEventEnvelope>> {
        let rows = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
            "SELECT event_id, envelope FROM ves_consensus_pending ORDER BY position LIMIT $1",
        )
        .bind(MAX_PENDING as i64 + 1)
        .fetch_all(&self.pool)
        .await?;
        ensure!(rows.len() <= MAX_PENDING, "durable inbox exceeds capacity");
        let mut pending = VecDeque::new();
        for (id, wire) in rows {
            let event: VesEventEnvelope = serde_json::from_slice(&wire)?;
            ensure!(
                event.event_id == id && ledger.event_hash(id)?.is_none(),
                "corrupt pending event"
            );
            genesis.validated_hash(&event, ledger.verified.as_deref())?;
            pending.push_back(event);
        }
        Ok(pending)
    }

    pub async fn enqueue(&self, events: &[VesEventEnvelope]) -> Result<()> {
        let ids = events.iter().map(|e| e.event_id).collect::<Vec<_>>();
        let bytes = events
            .iter()
            .map(serde_json::to_vec)
            .collect::<Result<Vec<_>, _>>()?;
        // One statement atomically inserts the complete batch in submission order.
        sqlx::query(
            "INSERT INTO ves_consensus_pending(event_id, envelope)
             SELECT id, data FROM unnest($1::uuid[], $2::bytea[]) WITH ORDINALITY AS r(id, data, n)
             ORDER BY n",
        )
        .bind(ids)
        .bind(bytes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn block(&self, height: u64) -> Result<VesBlock> {
        let row = sqlx::query_as::<_, StoredBlock>(
            "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks WHERE height=$1",
        )
        .bind(i64::try_from(height)?)
        .fetch_one(&self.pool)
        .await?;
        Ok(self.history.resolve(row).await?.1)
    }

    /// Finality chains require only the header, even for archived blocks.
    pub async fn header(&self, height: u64) -> Result<Header> {
        let (digest, data) = sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
            "SELECT digest, substring(block FROM 1 FOR $2) FROM ves_consensus_blocks WHERE height=$1")
            .bind(i64::try_from(height)?)
            .bind(i32::try_from(HEADER_SIZE)?)
            .fetch_one(&self.pool).await?;
        let header = Header::decode(Copying(&data))?;
        ensure!(
            header.height == height && digest == header.hash(),
            "corrupt block header"
        );
        Ok(header)
    }

    pub async fn pending_change(
        &self,
        genesis: &Genesis,
        tip: &Header,
        ledger: &Ledger,
    ) -> Result<Option<Change>> {
        let bytes: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT ballot FROM ves_consensus_pending_change WHERE singleton")
                .fetch_optional(&self.pool)
                .await?;
        bytes
            .map(|raw| {
                let change = serde_json::from_slice(&raw)?;
                let epoch = genesis.epoch(tip.height.saturating_add(1)).get();
                ledger.membership.validate(genesis, epoch, &change)?;
                Ok(change)
            })
            .transpose()
    }

    pub async fn enqueue_change(&self, change: &Change) -> Result<()> {
        sqlx::query("INSERT INTO ves_consensus_pending_change(ballot) VALUES ($1)")
            .bind(serde_json::to_vec(change)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn commit(&self, transition: Transition, closing: bool) -> Result<(Header, Ledger)> {
        let mut tx = self.pool.begin().await?;
        let result = self.project(&mut tx, transition).await?;
        if closing {
            sqlx::query("DELETE FROM ves_consensus_pending_change WHERE singleton")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(result)
    }

    pub async fn project(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        transition: Transition,
    ) -> Result<(Header, Ledger)> {
        let header = transition.block.header.clone();
        let time =
            chrono::DateTime::from_timestamp_millis(header.time_ms).context("invalid time")?;
        let height = i64::try_from(header.height)?;
        ensure!(
            transition.events.len() == transition.outcomes.len()
                && transition.events.len() == header.count as usize
                && transition.events.len() <= MAX_EVENTS,
            "finalized block has inconsistent event counts"
        );
        sqlx::query("INSERT INTO ves_consensus_blocks(height,digest,block) VALUES($1,$2,$3)")
            .bind(height)
            .bind(header.hash().as_slice())
            .bind(transition.block.encode().as_ref())
            .execute(&mut **tx)
            .await?;
        if !transition.outcomes.is_empty() {
            let ids = transition
                .outcomes
                .iter()
                .map(|o| o.event_id)
                .collect::<Vec<_>>();
            sqlx::query("DELETE FROM ves_consensus_pending WHERE event_id = ANY($1)")
                .bind(ids)
                .execute(&mut **tx)
                .await?;

            let mut insert = sqlx::QueryBuilder::new(
                "INSERT INTO ves_consensus_outcomes (event_id, height, position, outcome) ",
            );
            insert.push_values(
                transition.outcomes.iter().enumerate(),
                |mut row, (i, outcome)| {
                    row.push_bind(outcome.event_id)
                        .push_bind(height)
                        .push_bind(i as i32)
                        .push_bind(Json(outcome));
                },
            );
            insert.build().persistent(false).execute(&mut **tx).await?;

            let mut accepted = Vec::with_capacity(transition.events.len());
            for (outcome, mut envelope) in transition.outcomes.iter().zip(transition.events) {
                ensure!(
                    outcome.event_id == envelope.event_id,
                    "finalized event ID mismatch"
                );
                if let Decision::Accepted { sequence } = outcome.decision {
                    envelope.sequence_number = Some(sequence);
                    envelope.sequenced_at = Some(time);
                    accepted.push(SequencedVesEvent { envelope });
                }
            }
            self.sequencer.project_finalized(tx, &accepted).await?;
        }
        for params in transition.streams {
            let mut commitment = VesBatchCommitment::new_with_state_roots(params);
            commitment.batch_id = Uuid::from_slice(&commitment.new_state_root[..16])?;
            commitment.committed_at = time;
            PgVesCommitmentEngine::insert_commitment(&mut **tx, &commitment).await?;
        }
        Ok((header, transition.state))
    }

    pub async fn outcome_heights(&self, ids: &[Uuid]) -> Result<Vec<u64>> {
        let heights = sqlx::query_scalar::<_, i64>(
            "SELECT DISTINCT height FROM ves_consensus_outcomes WHERE event_id=ANY($1) ORDER BY height",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        heights
            .into_iter()
            .map(|height| Ok(u64::try_from(height)?))
            .collect()
    }

    pub async fn outcomes_at(&self, height: u64) -> Result<Vec<Outcome>> {
        let rows = sqlx::query_scalar::<_, Json<Outcome>>(
            "SELECT outcome FROM ves_consensus_outcomes WHERE height=$1 ORDER BY position LIMIT $2",
        )
        .bind(i64::try_from(height)?)
        .bind(MAX_EVENTS as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|j| j.0).collect())
    }
}
