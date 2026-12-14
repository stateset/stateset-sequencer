//! Feed the same signed envelopes to the standalone SQL sequencer and the
//! deterministic execution step each validator uses to check a proposal.
use super::{event, fixture, Decision, Genesis, Ledger, VesBlock};
use crate::{
    auth::{AgentKeyEntry, AgentKeyLookup, AgentKeyRegistry},
    crypto::AgentSigningKey,
    domain::AgentKeyId,
    infra::{PgAgentKeyRegistry, VesRejectionReason, VesSequencer},
    AgentId, StoreId, TenantId,
};
use anyhow::Result;
use std::sync::Arc;
use uuid::Uuid;

async fn setup() -> Result<(VesSequencer<PgAgentKeyRegistry>, Genesis, AgentSigningKey)> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    crate::migrations::run_postgres(&pool).await?;
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let (genesis, signer) = fixture();
    let grant = &genesis.agents[0];
    registry
        .register_key(
            &AgentKeyLookup::new(
                &TenantId(grant.policy.tenant_id),
                &AgentId(grant.policy.agent_id),
                AgentKeyId::new(grant.key_id),
            ),
            AgentKeyEntry::new(signer.public_key_bytes()),
        )
        .await?;
    let ves = VesSequencer::new(pool, registry).with_required_execution_binding(true);
    Ok((ves, genesis, signer))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via scripts/test_commonware.py --execution-parity"]
async fn ordered_commands_agree_across_stores_and_versions() -> Result<()> {
    let (ves, mut genesis, signer) = setup().await?;
    // Each occurrence has a fresh event ID. Repeated command IDs test
    // business deduplication independently of transport-level retries.
    // (store, command, base version)
    let alphabet = [(0, 0, 0), (0, 1, 1), (0, 0, 1), (1, 0, 0), (0, 2, 2)];
    for case in 0..alphabet.len().pow(3) {
        for grant in &mut genesis.agents {
            grant.store_id = Uuid::new_v4();
        }
        let commands = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let events = (0..3)
            .map(|position| {
                let index = (case / alphabet.len().pow(position)) % alphabet.len();
                let (store, command, base) = alphabet[index];
                event(&genesis.agents[store], &signer, base, commands[command])
            })
            .collect::<Vec<_>>();
        let root = VesBlock::genesis(genesis.id()?);
        let tx =
            Ledger::default().execute(&genesis, &root.header, 1, serde_json::to_vec(&events)?)?;
        assert_eq!(tx.outcomes.len(), events.len());
        for (position, (envelope, outcome)) in events.iter().zip(&tx.outcomes).enumerate() {
            assert!(outcome.matches(envelope));
            let result = ves.ingest(vec![envelope.clone()]).await?;
            let decision = match (&result.receipts[..], &result.events_rejected[..]) {
                ([receipt], []) => {
                    assert_eq!(receipt.event_id, envelope.event_id);
                    Decision::Accepted {
                        sequence: receipt.sequence_number,
                    }
                }
                ([], [rejection]) => {
                    assert_eq!(rejection.event_id, envelope.event_id);
                    match rejection.reason {
                        VesRejectionReason::VersionConflict { expected, actual } => {
                            assert_eq!(Some(expected), envelope.base_version);
                            Decision::VersionConflict { actual }
                        }
                        VesRejectionReason::DuplicateCommandId => Decision::DuplicateCommand,
                        ref other => panic!("case {case}/{position} unexpected rejection {other}"),
                    }
                }
                _ => panic!("case {case}/{position} expected one decision"),
            };
            assert_eq!(decision, outcome.decision, "case {case}/{position}");
        }
        for grant in &genesis.agents {
            let stream = (grant.policy.tenant_id, grant.store_id);
            let head = ves.head(&TenantId(stream.0), &StoreId(stream.1)).await?;
            assert_eq!(
                head,
                tx.state.heads.get(&stream).map_or(0, |h| h.0),
                "case {case}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via scripts/test_commonware.py --execution-parity"]
async fn one_api_batch_and_one_consensus_block_have_different_retry_boundaries() -> Result<()> {
    let (ves, genesis, signer) = setup().await?;
    let command = Uuid::new_v4();
    let grant = &genesis.agents[0];
    let stale = event(grant, &signer, 1, command);
    let corrected = event(grant, &signer, 0, command);
    let events = vec![stale.clone(), corrected.clone()];
    let root = VesBlock::genesis(genesis.id()?);
    let tx = Ledger::default().execute(&genesis, &root.header, 1, serde_json::to_vec(&events)?)?;
    assert_eq!(
        tx.outcomes[0].decision,
        Decision::VersionConflict { actual: 0 }
    );
    assert_eq!(tx.outcomes[1].decision, Decision::Accepted { sequence: 1 });

    // A standalone batch filters repeated command IDs before version checks.
    // A corrected attempt in a subsequent call can claim the released ID.
    let batch = ves.ingest(events).await?;
    assert_eq!(batch.head_sequence, 0);
    assert_eq!(batch.events_rejected.len(), 2);
    assert!(batch
        .events_rejected
        .iter()
        .any(|r| r.event_id == stale.event_id
            && r.reason
                == VesRejectionReason::VersionConflict {
                    expected: 1,
                    actual: 0
                }));
    assert!(batch
        .events_rejected
        .iter()
        .any(|r| r.event_id == corrected.event_id
            && r.reason == VesRejectionReason::DuplicateCommandId));
    let retry = ves.ingest(vec![corrected.clone()]).await?;
    assert_eq!(retry.events_accepted, 1);
    assert_eq!(retry.receipts[0].event_id, corrected.event_id);
    assert_eq!(retry.receipts[0].sequence_number, 1);
    Ok(())
}

#[sqlx::test(migrations = false)]
#[ignore = "requires disposable PostgreSQL via scripts/test_commonware.py --execution-parity"]
async fn finalized_blocks_preserve_streams_and_roll_back_on_conflicts(
    pool: sqlx::PgPool,
) -> Result<()> {
    use super::super::store::Store;

    let (genesis, signer) = fixture();
    let (store, root) = Store::initialize(pool.clone(), &genesis).await?;
    let [a, b] = &genesis.agents[..] else {
        unreachable!()
    };
    let shared = Uuid::new_v4();
    let retry = Uuid::new_v4();
    let mut no_command = event(b, &signer, 1, Uuid::new_v4());
    no_command.command_id = None;
    no_command.sign_execution_controls(&signer);
    let events = [
        event(a, &signer, 0, shared),
        event(b, &signer, 0, shared),
        event(a, &signer, 0, retry), // stale, must not reserve the command
        event(a, &signer, 1, retry),
        no_command,
        event(b, &signer, 2, shared), // duplicate, must not advance the head
    ];
    let first = || Ledger::default().execute(&genesis, &root, 1, serde_json::to_vec(&events)?);
    for (position, sequence) in [(0, 2), (3, 3), (3, 1)] {
        let mut invalid = first()?;
        invalid.outcomes[position].decision = Decision::Accepted { sequence };
        let error = store
            .commit(invalid, false)
            .await
            .err()
            .expect("invalid sequence");
        assert!(
            error.to_string().contains("consensus_projection"),
            "{error}"
        );
    }
    let expected = first()?.outcomes;
    let (head, state) = store.commit(first()?, false).await?;
    assert_eq!(store.outcomes_at(1).await?, expected);
    let counts = || {
        sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM ves_events),
                (SELECT count(*) FROM ves_sequencer_receipts),
                (SELECT count(*) FROM ves_command_dedupe),
                (SELECT count(*) FROM ves_consensus_outcomes),
                (SELECT count(*) FROM ves_consensus_blocks),
                (SELECT count(*) FROM ves_commitments)",
        )
        .fetch_one(&pool)
    };
    assert_eq!(counts().await?, (4, 4, 3, 6, 2, 2));

    // A local command conflict occurs after the new block, outcomes and
    // both events have been written. None of those rows may survive.
    let conflict = Uuid::new_v4();
    let next = [
        event(a, &signer, 2, Uuid::new_v4()),
        event(b, &signer, 2, conflict),
    ];
    let second = || {
        state
            .clone()
            .execute(&genesis, &head, 2, serde_json::to_vec(&next)?)
    };
    sqlx::query(
        "INSERT INTO ves_command_dedupe (tenant_id, store_id, command_id) VALUES ($1,$2,$3)",
    )
    .bind(b.policy.tenant_id)
    .bind(b.store_id)
    .bind(conflict)
    .execute(&pool)
    .await?;
    assert!(store.commit(second()?, false).await.is_err());
    assert_eq!(counts().await?, (4, 4, 4, 6, 2, 2));
    let streams = || {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT current_sequence, version FROM ves_sequence_counters
         JOIN entity_versions USING (tenant_id, store_id) ORDER BY store_id",
        )
        .fetch_all(&pool)
    };
    assert_eq!(streams().await?, [(2, 2), (2, 2)]);
    sqlx::query("DELETE FROM ves_command_dedupe WHERE command_id=$1")
        .bind(conflict)
        .execute(&pool)
        .await?;
    store.commit(second()?, false).await?;
    assert_eq!(counts().await?, (6, 6, 5, 8, 3, 4));
    assert_eq!(streams().await?, [(3, 3), (3, 3)]);
    let matched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ves_events JOIN ves_sequencer_receipts
         USING (event_id, sequence_number, sequenced_at)",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(matched, 6);
    Ok(())
}
