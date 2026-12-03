//! Postgres-backed integration tests.
//!
//! These are ignored by default and are intended to run in CI (or locally)
//! with `DATABASE_URL` set.

#![allow(clippy::clone_on_copy)]
// Several imports are used only by the STARK-gated proof-flow tests below; when
// the `stark` feature is off those tests are compiled out, leaving the imports
// unused. The imports are genuinely used when the feature is on.
#![cfg_attr(not(feature = "stark"), allow(unused_imports))]

use serde_json::json;
use std::sync::Arc;
use tokio::sync::Barrier;
use uuid::Uuid;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use tower::ServiceExt;

use stateset_sequencer::auth::{
    AgentKeyEntry, AgentKeyError, AgentKeyLookup, AgentKeyRegistry, ApiKeyValidator,
    AuthMiddlewareState, Authenticator, RateLimiter, RequestLimits,
};
use stateset_sequencer::crypto::{is_payload_at_rest_encrypted, AgentSigningKey, StaticKeyManager};
use stateset_sequencer::domain::{
    AgentId, AgentKeyId, EntityType, EventBatch, EventEnvelope, EventType, StoreId, TenantId,
    VesEventEnvelope,
};
use stateset_sequencer::infra::{
    AgentKeyCache, EventStore, IngestService, PayloadEncryption, PayloadEncryptionMode,
    PgAgentKeyRegistry, PgCommitmentEngine, PgEventStore, PgSequencer, PgVesCommitmentEngine,
    PgVesComplianceProofStore, PgVesValidityProofStore, SchemaValidationMode, Sequencer,
    SequencerError, VesSequencer,
};
use stateset_sequencer::server::AppState;

mod common;

async fn connect_db() -> Option<sqlx::PgPool> {
    common::connect_test_db(20).await
}

async fn wait_for_blocked_command_insert(pool: &sqlx::PgPool, table: &str) {
    let query_pattern = format!("%{table}%");
    for _ in 0..200 {
        let (blocked,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1",
        )
        .bind(&query_pattern)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("ingest did not reach the blocked {table} reservation");
}

#[tokio::test]
#[ignore]
async fn cached_key_validation_observes_remote_revocation_and_rotation() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();
    let tenant = TenantId::new();
    let agent = AgentId::new();
    let old_key = AgentSigningKey::generate();
    let new_key = AgentSigningKey::generate();
    let lookup = AgentKeyLookup::new(&tenant, &agent, AgentKeyId::default());
    let writer = PgAgentKeyRegistry::new(pool.clone());
    writer
        .register_key(&lookup, AgentKeyEntry::new(old_key.public_key_bytes()))
        .await
        .unwrap();

    let cached = PgAgentKeyRegistry::new(pool.clone()).with_cache(Arc::new(AgentKeyCache::new(
        8,
        std::time::Duration::from_secs(3600),
    )));
    cached
        .get_valid_key_at(&lookup, chrono::Utc::now())
        .await
        .unwrap();
    writer.revoke_key(&lookup).await.unwrap();
    assert!(matches!(
        cached.get_valid_key_at(&lookup, chrono::Utc::now()).await,
        Err(AgentKeyError::KeyRevoked)
    ));

    let new_id = writer
        .rotate_key(&tenant.0, &agent.0, new_key.public_key_bytes())
        .await
        .unwrap();
    let new_lookup = AgentKeyLookup {
        key_id: new_id,
        ..lookup.clone()
    };
    assert_eq!(
        cached
            .get_valid_key_at(&new_lookup, chrono::Utc::now())
            .await
            .unwrap()
            .public_key,
        new_key.public_key_bytes()
    );
}

#[tokio::test]
#[ignore]
async fn v2_controls_survive_ingest_replay_and_commitment_reconstruction() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();
    let tenant = TenantId::new();
    let store = StoreId::new();
    let agent = AgentId::new();
    let key = AgentSigningKey::generate();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    registry
        .register_key(
            &AgentKeyLookup::new(&tenant, &agent, AgentKeyId::default()),
            AgentKeyEntry::new(key.public_key_bytes()),
        )
        .await
        .unwrap();
    let sequencer = VesSequencer::new(pool.clone(), registry).with_required_execution_binding(true);
    let mut event = VesEventEnvelope::new_plaintext(
        tenant,
        store,
        agent,
        AgentKeyId::default(),
        EntityType::order(),
        "v2-order",
        EventType::new("order.created"),
        json!({"amount": 1}),
        &key,
    )
    .with_command_id(Uuid::new_v4())
    .with_base_version(0);
    let legacy = sequencer.ingest(vec![event.clone()]).await.unwrap();
    assert_eq!(legacy.events_accepted, 0);
    assert!(matches!(
        legacy.events_rejected[0].reason,
        stateset_sequencer::infra::VesRejectionReason::UnsupportedVersion
    ));
    event.sign_execution_controls(&key);
    let mut changed = event.clone();
    changed.base_version = None;
    let rejected = sequencer.ingest(vec![changed]).await.unwrap();
    assert_eq!(rejected.events_accepted, 0);
    assert!(matches!(
        rejected.events_rejected[0].reason,
        stateset_sequencer::infra::VesRejectionReason::InvalidSignature
    ));
    let first = sequencer.ingest(vec![event.clone()]).await.unwrap();
    assert_eq!(first.events_accepted, 1);
    let replay = sequencer.ingest(vec![event.clone()]).await.unwrap();
    assert!(replay.events_rejected.is_empty());
    assert_eq!(
        first.receipts[0].receipt_hash,
        replay.receipts[0].receipt_hash
    );
    let engine = PgVesCommitmentEngine::new(pool.clone());
    let seq = first.receipts[0].sequence_number;
    let leaves = engine
        .leaf_hashes_for_range(&tenant, &store, seq, seq)
        .await
        .unwrap();
    let reconstructed = engine
        .leaf_hashes_for_range(&tenant, &store, seq, seq)
        .await
        .unwrap();
    assert_eq!(leaves, reconstructed);
    let commitment = engine
        .create_commitment(&tenant, &store, (seq, seq))
        .await
        .unwrap();
    let proof = engine.prove_inclusion(0, &leaves).unwrap();
    assert!(engine.verify_inclusion(leaves[0], &proof, commitment.merkle_root));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_sequencer_concurrent_ingest_has_no_gaps() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let payload_encryption = Arc::new(PayloadEncryption::disabled());
    let sequencer = Arc::new(PgSequencer::new(pool.clone(), payload_encryption.clone()));

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();

    let tasks: usize = 8;
    let per_task: usize = 25;
    let expected_total = (tasks * per_task) as u64;

    let mut handles = Vec::with_capacity(tasks);
    for task_idx in 0..tasks {
        let sequencer = sequencer.clone();
        let tenant_id = tenant_id.clone();
        let store_id = store_id.clone();
        handles.push(tokio::spawn(async move {
            let agent_id = AgentId::new();
            let events: Vec<EventEnvelope> = (0..per_task)
                .map(|i| {
                    EventEnvelope::new(
                        tenant_id.clone(),
                        store_id.clone(),
                        EntityType::order(),
                        format!("ord-{task_idx}-{i}"),
                        EventType::new("order.created"),
                        json!({ "task": task_idx, "i": i }),
                        agent_id.clone(),
                    )
                })
                .collect();

            let batch = EventBatch::new(agent_id, events);
            sequencer.ingest(batch).await.unwrap()
        }));
    }

    let mut accepted_total: u64 = 0;
    for handle in handles {
        let receipt = handle.await.unwrap();
        accepted_total += receipt.events_accepted as u64;
        assert_eq!(
            receipt.events_rejected.len(),
            0,
            "expected no rejections in concurrent ingest"
        );
    }
    assert_eq!(accepted_total, expected_total);

    let head = sequencer.head(&tenant_id, &store_id).await.unwrap();
    assert_eq!(head, expected_total);

    let store = PgEventStore::new(pool, payload_encryption);
    let events = store
        .read_range(&tenant_id, &store_id, 1, head)
        .await
        .unwrap();
    assert_eq!(events.len() as u64, expected_total);

    for (idx, event) in events.iter().enumerate() {
        assert_eq!(event.sequence_number(), (idx as u64) + 1);
    }
}

#[tokio::test]
#[ignore]
async fn postgres_legacy_partial_batch_keeps_accepted_sequences_dense() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let sequencer = PgSequencer::new(pool.clone(), Arc::new(PayloadEncryption::disabled()));
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let make_event = |entity: &str, tag: &str| {
        EventEnvelope::new(
            tenant_id.clone(),
            store_id.clone(),
            EntityType::order(),
            entity,
            EventType::new("order.updated"),
            json!({"tag": tag}),
            agent_id.clone(),
        )
        .with_base_version(0)
    };
    let first = make_event("same-order", "first");
    let stale = make_event("same-order", "stale");
    let second = make_event("other-order", "second");
    let duplicate = first.clone();

    let receipt = sequencer
        .ingest(EventBatch::new(
            agent_id,
            vec![first.clone(), stale, second.clone(), duplicate],
        ))
        .await
        .unwrap();
    assert_eq!(receipt.events_accepted, 2);
    assert_eq!(receipt.events_rejected.len(), 2);
    assert_eq!(receipt.assigned_sequence_start, Some(1));
    assert_eq!(receipt.assigned_sequence_end, Some(2));
    assert_eq!(receipt.head_sequence, 2);
    assert_eq!(sequencer.head(&tenant_id, &store_id).await.unwrap(), 2);

    let stored: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT event_id, sequence_number FROM events WHERE tenant_id = $1 AND store_id = $2 ORDER BY sequence_number",
    )
    .bind(tenant_id.0)
    .bind(store_id.0)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored, vec![(first.event_id, 1), (second.event_id, 2)]);
}

#[tokio::test]
#[ignore]
async fn postgres_ves_commitments_start_at_one_and_chain_contiguously() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let key = AgentSigningKey::generate();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    registry
        .register_key(
            &AgentKeyLookup::new(&tenant_id, &agent_id, AgentKeyId::default()),
            AgentKeyEntry::new(key.public_key_bytes()),
        )
        .await
        .unwrap();
    let ves = VesSequencer::new(pool.clone(), registry);
    let events = (0..3)
        .map(|index| {
            VesEventEnvelope::new_plaintext(
                tenant_id.clone(),
                store_id.clone(),
                agent_id.clone(),
                AgentKeyId::default(),
                EntityType::order(),
                format!("commitment-{index}"),
                EventType::new("order.created"),
                json!({"index": index}),
                &key,
            )
        })
        .collect();
    assert_eq!(ves.ingest(events).await.unwrap().events_accepted, 3);

    let engine = PgVesCommitmentEngine::new(pool);
    assert!(engine
        .create_and_store_commitment(&tenant_id, &store_id, (2, 2))
        .await
        .is_err());
    let first = engine
        .create_and_store_commitment(&tenant_id, &store_id, (1, 1))
        .await
        .unwrap();
    let retry = engine
        .create_and_store_commitment(&tenant_id, &store_id, (1, 1))
        .await
        .unwrap();
    assert_eq!(retry.batch_id, first.batch_id);
    assert!(engine
        .create_and_store_commitment(&tenant_id, &store_id, (3, 3))
        .await
        .is_err());
    let second = engine
        .create_and_store_commitment(&tenant_id, &store_id, (2, 2))
        .await
        .unwrap();
    assert_eq!(second.prev_state_root, first.new_state_root);
    assert_eq!(second.sequence_range, (2, 2));

    engine
        .update_chain_tx_pending(first.batch_id, 1, [1u8; 32], Some(10))
        .await
        .unwrap();
    engine
        .update_chain_tx_pending(first.batch_id, 1, [2u8; 32], Some(11))
        .await
        .unwrap();
    let pending = engine
        .get_commitment(first.batch_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.chain_tx_hash, Some([1u8; 32]));
    assert_eq!(pending.chain_block_number, Some(10));
    assert!(pending.anchored_at.is_none());
    engine.confirm_anchored(first.batch_id).await.unwrap();
    let finalized = engine
        .get_commitment(first.batch_id)
        .await
        .unwrap()
        .unwrap();
    assert!(finalized.anchored_at.is_some());
    engine.clear_chain_tx(first.batch_id).await.unwrap();
    let reorged = engine
        .get_commitment(first.batch_id)
        .await
        .unwrap()
        .unwrap();
    assert!(reorged.chain_tx_hash.is_none());
    assert!(reorged.anchored_at.is_none());
}

#[tokio::test]
#[ignore]
async fn postgres_legacy_commitments_start_at_one_and_chain_contiguously() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let sequencer = PgSequencer::new(pool.clone(), Arc::new(PayloadEncryption::disabled()));
    let events = (0..2)
        .map(|index| {
            EventEnvelope::new(
                tenant_id.clone(),
                store_id.clone(),
                EntityType::order(),
                format!("legacy-commitment-{index}"),
                EventType::new("order.created"),
                json!({"index": index}),
                agent_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        sequencer
            .ingest(EventBatch::new(agent_id, events))
            .await
            .unwrap()
            .events_accepted,
        2
    );
    let engine = PgCommitmentEngine::new(pool);
    assert!(engine
        .create_and_store_commitment(&tenant_id, &store_id, (2, 2))
        .await
        .is_err());
    let first = engine
        .create_and_store_commitment(&tenant_id, &store_id, (1, 1))
        .await
        .unwrap();
    let second = engine
        .create_and_store_commitment(&tenant_id, &store_id, (2, 2))
        .await
        .unwrap();
    assert_eq!(second.prev_state_root, first.new_state_root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_sequence_reservations_are_disjoint_and_advance_shared_head() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let sequencer = Arc::new(PgSequencer::new(
        pool.clone(),
        Arc::new(PayloadEncryption::disabled()),
    ));
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();

    for writer in 0..2 {
        let sequencer = sequencer.clone();
        let tenant_id = tenant_id.clone();
        let store_id = store_id.clone();
        let agent_id = agent_id.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let events = (0..2)
                .map(|index| {
                    EventEnvelope::new(
                        tenant_id.clone(),
                        store_id.clone(),
                        EntityType::order(),
                        format!("reservation-{writer}-{index}"),
                        EventType::new("order.created"),
                        json!({"writer": writer, "index": index}),
                        agent_id.clone(),
                    )
                })
                .collect();
            barrier.wait().await;
            sequencer
                .sequence(events)
                .await
                .unwrap()
                .iter()
                .map(|event| event.sequence_number())
                .collect::<Vec<_>>()
        }));
    }
    barrier.wait().await;

    let mut ranges = Vec::new();
    for handle in handles {
        ranges.push(handle.await.unwrap());
    }
    ranges.sort();
    assert_eq!(ranges, vec![vec![1, 2], vec![3, 4]]);
    assert_eq!(sequencer.head(&tenant_id, &store_id).await.unwrap(), 4);

    let event = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::order(),
        "after-reservations",
        EventType::new("order.created"),
        json!({"kind": "ingest"}),
        agent_id.clone(),
    );
    let receipt = sequencer
        .ingest(EventBatch::new(agent_id, vec![event]))
        .await
        .unwrap();
    assert_eq!(receipt.events_accepted, 1);
    assert_eq!(receipt.assigned_sequence_start, Some(5));
    assert_eq!(sequencer.head(&tenant_id, &store_id).await.unwrap(), 5);

    let stored: Vec<(i64,)> = sqlx::query_as(
        "SELECT sequence_number FROM events WHERE tenant_id = $1 AND store_id = $2 ORDER BY sequence_number",
    )
    .bind(tenant_id.0)
    .bind(store_id.0)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored, vec![(5,)]);
}

#[tokio::test]
#[ignore]
async fn postgres_sequencer_rejects_duplicate_event_id_without_advancing_head() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let payload_encryption = Arc::new(PayloadEncryption::disabled());
    let sequencer = PgSequencer::new(pool.clone(), payload_encryption);

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let event_id = Uuid::new_v4();

    let mut event = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::order(),
        "ord-dup",
        EventType::new("order.created"),
        json!({ "kind": "first" }),
        agent_id.clone(),
    );
    event.event_id = event_id;

    let receipt1 = sequencer
        .ingest(EventBatch::new(agent_id.clone(), vec![event]))
        .await
        .unwrap();
    assert_eq!(receipt1.events_accepted, 1);
    assert_eq!(receipt1.events_rejected.len(), 0);
    assert_eq!(receipt1.head_sequence, 1);

    let mut dup = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::order(),
        "ord-dup",
        EventType::new("order.created"),
        json!({ "kind": "retry" }),
        agent_id.clone(),
    );
    dup.event_id = event_id;

    let receipt2 = sequencer
        .ingest(EventBatch::new(agent_id, vec![dup]))
        .await
        .unwrap();
    assert_eq!(receipt2.events_accepted, 0);
    assert_eq!(receipt2.assigned_sequence_start, None);
    assert_eq!(receipt2.assigned_sequence_end, None);
    assert_eq!(receipt2.head_sequence, 1);
    assert_eq!(receipt2.events_rejected.len(), 1);
    assert_eq!(receipt2.events_rejected[0].event_id, event_id);

    let head = sequencer.head(&tenant_id, &store_id).await.unwrap();
    assert_eq!(head, 1);
}

#[tokio::test]
#[ignore]
async fn postgres_sequencer_rejects_duplicate_command_id() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let payload_encryption = Arc::new(PayloadEncryption::disabled());
    let sequencer = PgSequencer::new(pool.clone(), payload_encryption);

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let command_id = Uuid::new_v4();

    let event1 = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::order(),
        "ord-1",
        EventType::new("order.created"),
        json!({ "kind": "first" }),
        agent_id.clone(),
    )
    .with_command_id(command_id);

    let receipt1 = sequencer
        .ingest(EventBatch::new(agent_id.clone(), vec![event1]))
        .await
        .unwrap();
    assert_eq!(receipt1.events_accepted, 1);
    assert_eq!(receipt1.events_rejected.len(), 0);
    assert_eq!(receipt1.head_sequence, 1);

    let event2 = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::order(),
        "ord-2",
        EventType::new("order.created"),
        json!({ "kind": "retry" }),
        agent_id.clone(),
    )
    .with_command_id(command_id);

    let receipt2 = sequencer
        .ingest(EventBatch::new(agent_id, vec![event2]))
        .await
        .unwrap();
    assert_eq!(receipt2.events_accepted, 0);
    assert_eq!(receipt2.head_sequence, 1);
    assert_eq!(receipt2.events_rejected.len(), 1);

    let head = sequencer.head(&tenant_id, &store_id).await.unwrap();
    assert_eq!(head, 1);
}

#[tokio::test]
#[ignore]
async fn postgres_ves_read_range_reports_gap_when_window_is_empty() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let source_agent_id = Uuid::new_v4();
    let payload = json!({ "kind": "ves-gap" });
    let created_at = chrono::Utc::now();
    let created_at_str = created_at.to_rfc3339();

    for seq in [1_i64, 3_i64] {
        let payload_plain_hash = vec![seq as u8; 32];
        let payload_cipher_hash = vec![0u8; 32];
        let event_signing_hash = vec![seq as u8; 32];
        let agent_signature = vec![seq as u8; 64];

        sqlx::query(
            r#"
            INSERT INTO ves_events (
                event_id,
                command_id,
                ves_version,
                tenant_id,
                store_id,
                source_agent_id,
                agent_key_id,
                entity_type,
                entity_id,
                event_type,
                created_at,
                created_at_str,
                payload_kind,
                payload,
                payload_encrypted,
                payload_plain_hash,
                payload_cipher_hash,
                event_signing_hash,
                agent_signature,
                sequence_number,
                base_version
            ) VALUES (
                $1,NULL,1,$2,$3,$4,1,'order',$5,'order.created',$6,$7,0,$8,NULL,$9,$10,$11,$12,$13,NULL
            )
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id.0)
        .bind(store_id.0)
        .bind(source_agent_id)
        .bind(format!("ord-{seq}"))
        .bind(created_at)
        .bind(&created_at_str)
        .bind(&payload)
        .bind(&payload_plain_hash)
        .bind(&payload_cipher_hash)
        .bind(&event_signing_hash)
        .bind(&agent_signature)
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap();
    }

    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves_sequencer = VesSequencer::new(pool.clone(), registry);
    let err = ves_sequencer
        .read_range(&tenant_id, &store_id, 2, 2)
        .await
        .unwrap_err();

    match err {
        SequencerError::InvariantViolation { invariant, message } => {
            assert_eq!(invariant, "sequence_range");
            assert!(message.contains("sequence gap in range 2..=2"));
        }
        other => panic!("expected sequence_range invariant, got {other:?}"),
    }

    let empty = ves_sequencer
        .read_range(&tenant_id, &store_id, 10, 10)
        .await
        .unwrap();
    assert!(empty.is_empty());
}

/// VES entity history is paged in SQL with a repository-enforced cap; see the
/// legacy-store counterpart in postgres_persistence_test.rs for the rationale.
#[tokio::test]
#[ignore]
async fn postgres_ves_read_entity_page_bounds_rows_and_reports_total() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let source_agent_id = Uuid::new_v4();
    let created_at = chrono::Utc::now();
    let created_at_str = created_at.to_rfc3339();
    let payload = json!({ "kind": "ves-page" });

    // Five events on one entity, one on another, contiguous sequence numbers.
    for seq in 1_i64..=6 {
        let entity = if seq <= 5 { "ord-paged" } else { "ord-other" };
        sqlx::query(
            r#"
            INSERT INTO ves_events (
                event_id, command_id, ves_version, tenant_id, store_id, source_agent_id,
                agent_key_id, entity_type, entity_id, event_type, created_at, created_at_str,
                payload_kind, payload, payload_encrypted, payload_plain_hash, payload_cipher_hash,
                event_signing_hash, agent_signature, sequence_number, base_version
            ) VALUES (
                $1,NULL,1,$2,$3,$4,1,'order',$5,'order.created',$6,$7,0,$8,NULL,$9,$10,$11,$12,$13,NULL
            )
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id.0)
        .bind(store_id.0)
        .bind(source_agent_id)
        .bind(entity)
        .bind(created_at)
        .bind(&created_at_str)
        .bind(&payload)
        .bind(vec![seq as u8; 32])
        .bind(vec![0u8; 32])
        .bind(vec![seq as u8; 32])
        .bind(vec![seq as u8; 64])
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap();
    }

    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves = VesSequencer::new(pool.clone(), registry);
    let order = stateset_sequencer::domain::EntityType::order();

    let page = ves
        .read_entity_page(&tenant_id, &store_id, &order, "ord-paged", 1, 2)
        .await
        .unwrap();
    assert_eq!(page.total, 5);
    let seqs: Vec<u64> = page.events.iter().map(|e| e.sequence_number()).collect();
    assert_eq!(seqs, vec![2, 3]);

    let past_end = ves
        .read_entity_page(&tenant_id, &store_id, &order, "ord-paged", 9, 2)
        .await
        .unwrap();
    assert_eq!(past_end.total, 5);
    assert!(past_end.events.is_empty());

    let clamped = ves
        .read_entity_page(&tenant_id, &store_id, &order, "ord-paged", 0, u32::MAX)
        .await
        .unwrap();
    assert_eq!(clamped.events.len(), 5);
}

#[tokio::test]
#[ignore]
async fn postgres_ves_read_range_rejects_oversized_span() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves = VesSequencer::new(pool, registry);
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let max = stateset_sequencer::domain::MAX_READ_RANGE_SPAN;

    let err = ves
        .read_range(&tenant_id, &store_id, 1, max + 1)
        .await
        .expect_err("a span of MAX_READ_RANGE_SPAN + 1 must be rejected");
    assert!(err.to_string().contains("span"), "got: {err}");
}

#[tokio::test]
#[ignore]
async fn postgres_sequencer_scopes_sequences_by_tenant_and_store() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let payload_encryption = Arc::new(PayloadEncryption::disabled());
    let sequencer = PgSequencer::new(pool.clone(), payload_encryption.clone());
    let store = PgEventStore::new(pool, payload_encryption);

    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let store_one = StoreId::new();
    let store_two = StoreId::new();

    let agent_a = AgentId::new();
    let agent_b = AgentId::new();

    let events_a1: Vec<EventEnvelope> = (0..2)
        .map(|i| {
            EventEnvelope::new(
                tenant_a.clone(),
                store_one.clone(),
                EntityType::order(),
                format!("a1-ord-{i}"),
                EventType::new("order.created"),
                json!({ "tenant": "a", "store": "one", "i": i }),
                agent_a.clone(),
            )
        })
        .collect();
    sequencer
        .ingest(EventBatch::new(agent_a.clone(), events_a1))
        .await
        .unwrap();

    let events_a2: Vec<EventEnvelope> = (0..1)
        .map(|i| {
            EventEnvelope::new(
                tenant_a.clone(),
                store_two.clone(),
                EntityType::order(),
                format!("a2-ord-{i}"),
                EventType::new("order.created"),
                json!({ "tenant": "a", "store": "two", "i": i }),
                agent_a.clone(),
            )
        })
        .collect();
    sequencer
        .ingest(EventBatch::new(agent_a, events_a2))
        .await
        .unwrap();

    let events_b1: Vec<EventEnvelope> = (0..3)
        .map(|i| {
            EventEnvelope::new(
                tenant_b.clone(),
                store_one.clone(),
                EntityType::order(),
                format!("b1-ord-{i}"),
                EventType::new("order.created"),
                json!({ "tenant": "b", "store": "one", "i": i }),
                agent_b.clone(),
            )
        })
        .collect();
    sequencer
        .ingest(EventBatch::new(agent_b, events_b1))
        .await
        .unwrap();

    let head_a_one = sequencer.head(&tenant_a, &store_one).await.unwrap();
    let head_a_two = sequencer.head(&tenant_a, &store_two).await.unwrap();
    let head_b_one = sequencer.head(&tenant_b, &store_one).await.unwrap();

    assert_eq!(head_a_one, 2);
    assert_eq!(head_a_two, 1);
    assert_eq!(head_b_one, 3);

    let events_a_one = store
        .read_range(&tenant_a, &store_one, 1, head_a_one)
        .await
        .unwrap();
    for (idx, event) in events_a_one.iter().enumerate() {
        assert_eq!(event.sequence_number(), (idx as u64) + 1);
    }

    let events_a_two = store
        .read_range(&tenant_a, &store_two, 1, head_a_two)
        .await
        .unwrap();
    for (idx, event) in events_a_two.iter().enumerate() {
        assert_eq!(event.sequence_number(), (idx as u64) + 1);
    }

    let events_b_one = store
        .read_range(&tenant_b, &store_one, 1, head_b_one)
        .await
        .unwrap();
    for (idx, event) in events_b_one.iter().enumerate() {
        assert_eq!(event.sequence_number(), (idx as u64) + 1);
    }
}

#[cfg(feature = "stark")]
#[tokio::test]
#[ignore]
async fn postgres_ves_validity_proofs_rest_flow() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = Uuid::new_v4();
    let store_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    let created_at = chrono::Utc::now();
    let created_at_str = created_at.to_rfc3339();

    for seq in 1..=3_i64 {
        let event_id = Uuid::new_v4();
        let payload = json!({ "seq": seq });
        let payload_plain_hash = vec![seq as u8; 32];
        let payload_cipher_hash = vec![0u8; 32];
        let event_signing_hash = vec![seq as u8; 32];
        let agent_signature = vec![seq as u8; 64];

        sqlx::query(
            r#"
            INSERT INTO ves_events (
                event_id,
                command_id,
                ves_version,
                tenant_id,
                store_id,
                source_agent_id,
                agent_key_id,
                entity_type,
                entity_id,
                event_type,
                created_at,
                created_at_str,
                payload_kind,
                payload,
                payload_encrypted,
                payload_plain_hash,
                payload_cipher_hash,
                event_signing_hash,
                agent_signature,
                sequence_number,
                base_version
            ) VALUES (
                $1,NULL,1,$2,$3,$4,1,'order',$5,'order.created',$6,$7,0,$8,NULL,$9,$10,$11,$12,$13,NULL
            )
            "#,
        )
        .bind(event_id)
        .bind(tenant_id)
        .bind(store_id)
        .bind(agent_id)
        .bind(format!("ord-{seq}"))
        .bind(created_at)
        .bind(&created_at_str)
        .bind(payload)
        .bind(payload_plain_hash)
        .bind(payload_cipher_hash)
        .bind(event_signing_hash)
        .bind(agent_signature)
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap();
    }

    let payload_encryption_events = Arc::new(PayloadEncryption::disabled());
    let payload_encryption_proofs = Arc::new(PayloadEncryption::new(
        PayloadEncryptionMode::Required,
        Arc::new(StaticKeyManager::new([7u8; 32])),
    ));

    let sequencer = Arc::new(PgSequencer::new(
        pool.clone(),
        payload_encryption_events.clone(),
    ));
    let event_store = Arc::new(PgEventStore::new(pool.clone(), payload_encryption_events));
    let commitment_engine = Arc::new(PgCommitmentEngine::new(pool.clone()));
    let commitment_reader = Arc::new(PgCommitmentEngine::new(pool.clone()));
    let ves_commitment_engine = Arc::new(PgVesCommitmentEngine::new(pool.clone()));
    let ves_commitment_reader = Arc::new(PgVesCommitmentEngine::new(pool.clone()));
    let ves_validity_proof_store = Arc::new(PgVesValidityProofStore::new(
        pool.clone(),
        payload_encryption_proofs.clone(),
    ));
    let ves_compliance_proof_store = Arc::new(PgVesComplianceProofStore::new(
        pool.clone(),
        payload_encryption_proofs,
    ));

    let cache_manager = Arc::new(stateset_sequencer::infra::CacheManager::new());
    let agent_key_registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves_sequencer = Arc::new(VesSequencer::new(pool.clone(), agent_key_registry.clone()));
    let ves_sequencer_reader =
        Arc::new(VesSequencer::new(pool.clone(), agent_key_registry.clone()));
    let schema_store = Arc::new(stateset_sequencer::infra::PgSchemaStore::new(pool.clone()));
    let x402_repository = Arc::new(stateset_sequencer::infra::PgX402Repository::new(
        pool.clone(),
    ));

    let metrics = Arc::new(stateset_sequencer::metrics::MetricsRegistry::new());
    let api_key_validator = Arc::new(ApiKeyValidator::new());
    let api_key_store = Arc::new(stateset_sequencer::auth::PgApiKeyStore::new(pool.clone()));

    let state = AppState {
        read_pool: pool.clone(),
        sequencer,
        event_store,
        commitment_engine,
        commitment_reader,
        ves_commitment_engine,
        ves_commitment_reader,
        ves_validity_proof_store,
        ves_compliance_proof_store,
        anchor_service: None,
        ves_sequencer,
        ves_sequencer_reader,
        agent_key_registry,
        schema_store,
        metrics,
        cache_manager,
        x402_repository,
        schema_validation_mode: SchemaValidationMode::Disabled,
        request_limits: RequestLimits::default(),
        pool_monitor: None,
        circuit_breaker_registry: None,
        api_key_validator: api_key_validator.clone(),
        api_key_store,
        public_registration_enabled: true,
        public_registration_limiter: None,
        trust_proxy_headers: false,
        audit_logger: None,
    };

    let authenticator = Arc::new(Authenticator::new(api_key_validator));
    let auth_state = AuthMiddlewareState {
        authenticator,
        require_auth: false,
        rate_limiter: None,
        credential_rate_limiter: Arc::new(RateLimiter::new(1000)),
        pool_monitor: None,
    };

    let api = stateset_sequencer::api::router().layer(axum::middleware::from_fn_with_state(
        auth_state,
        stateset_sequencer::auth::auth_middleware,
    ));
    let app = axum::Router::new()
        .nest("/api", api)
        .with_state::<()>(state);

    async fn send(app: &axum::Router<()>, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = app
            .clone()
            .into_service::<Body>()
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, bytes)
    }

    let create_commitment_body = json!({
        "tenant_id": tenant_id,
        "store_id": store_id,
        "sequence_start": 1,
        "sequence_end": 3
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/ves/commitments")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&create_commitment_body).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let commitment_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let batch_id = Uuid::parse_str(commitment_json["batch_id"].as_str().unwrap()).unwrap();

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/validity/{batch_id}/inputs"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inputs_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        inputs_json["batch_id"].as_str().unwrap(),
        batch_id.to_string()
    );
    assert!(inputs_json["public_inputs_hash"].as_str().is_some());

    let proof_bytes = b"proof-bytes-1".to_vec();
    let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof_bytes);

    let submit_body = json!({
        "proofType": "groth16",
        "proofVersion": 1,
        "proofB64": proof_b64
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/validity/{batch_id}/proofs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&submit_body).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let submit_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let proof_id = Uuid::parse_str(submit_json["proof_id"].as_str().unwrap()).unwrap();

    let (ciphertext,): (Vec<u8>,) =
        sqlx::query_as("SELECT proof FROM ves_validity_proofs WHERE proof_id = $1")
            .bind(proof_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(is_payload_at_rest_encrypted(&ciphertext));

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/validity/{batch_id}/proofs"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list_json["count"].as_u64().unwrap(), 1);

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/validity/proofs/{proof_id}"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let proof_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let roundtrip = base64::engine::general_purpose::STANDARD
        .decode(proof_json["proof_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(roundtrip, proof_bytes);

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/validity/proofs/{proof_id}/verify"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let verify_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(verify_json["valid"].as_bool().unwrap());
    assert!(verify_json["public_inputs_match"].as_bool().unwrap());

    let conflict_body = json!({
        "proofType": "groth16",
        "proofVersion": 1,
        "proofB64": base64::engine::general_purpose::STANDARD.encode(b"different")
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/validity/{batch_id}/proofs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&conflict_body).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "body={}",
        String::from_utf8_lossy(&body)
    );
}

#[tokio::test]
#[ignore]
async fn postgres_migrations_accept_max_length_identifiers() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let entity_type = "t".repeat(128);
    let entity_id = "i".repeat(512);
    let event_type = "e".repeat(256);

    let payload_encryption = Arc::new(PayloadEncryption::disabled());
    let sequencer = PgSequencer::new(pool.clone(), payload_encryption.clone());
    let event_store = PgEventStore::new(pool.clone(), payload_encryption);

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();

    let event = EventEnvelope::new(
        tenant_id.clone(),
        store_id.clone(),
        EntityType::new(entity_type.clone()),
        entity_id.clone(),
        EventType::new(event_type.clone()),
        json!({ "kind": "legacy" }),
        agent_id.clone(),
    );

    let receipt = sequencer
        .ingest(EventBatch::new(agent_id.clone(), vec![event]))
        .await
        .unwrap();
    assert_eq!(receipt.events_accepted, 1);

    let stored = event_store
        .read_range(&tenant_id, &store_id, 1, 1)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].envelope.entity_type.as_str(), entity_type);
    assert_eq!(stored[0].envelope.entity_id, entity_id);
    assert_eq!(stored[0].envelope.event_type.as_str(), event_type);

    let ves_tenant_id = TenantId::new();
    let ves_store_id = StoreId::new();
    let ves_agent_id = AgentId::new();
    let signing_key = AgentSigningKey::generate();
    let agent_key_registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let lookup = AgentKeyLookup::new(&ves_tenant_id, &ves_agent_id, AgentKeyId::default());
    agent_key_registry
        .register_key(&lookup, AgentKeyEntry::new(signing_key.public_key_bytes()))
        .await
        .unwrap();
    let ves_sequencer = VesSequencer::new(pool, agent_key_registry);

    let ves_event = VesEventEnvelope::new_plaintext(
        ves_tenant_id.clone(),
        ves_store_id.clone(),
        ves_agent_id,
        AgentKeyId::default(),
        EntityType::new(entity_type.clone()),
        entity_id.clone(),
        EventType::new(event_type.clone()),
        json!({ "kind": "ves" }),
        &signing_key,
    );

    let ves_receipt = ves_sequencer.ingest(vec![ves_event]).await.unwrap();
    assert_eq!(ves_receipt.events_accepted, 1);

    let ves_events = ves_sequencer
        .read_range(&ves_tenant_id, &ves_store_id, 1, 1)
        .await
        .unwrap();
    assert_eq!(ves_events.len(), 1);
    assert_eq!(ves_events[0].envelope.entity_type.as_str(), entity_type);
    assert_eq!(ves_events[0].envelope.entity_id, entity_id);
    assert_eq!(ves_events[0].envelope.event_type.as_str(), event_type);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_ves_sequencer_concurrent_exact_replay_returns_existing_receipt() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let signing_key = AgentSigningKey::generate();

    let agent_key_registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let lookup = AgentKeyLookup::new(&tenant_id, &agent_id, AgentKeyId::default());
    agent_key_registry
        .register_key(&lookup, AgentKeyEntry::new(signing_key.public_key_bytes()))
        .await
        .unwrap();

    let ves_sequencer = Arc::new(VesSequencer::new(pool, agent_key_registry));
    let event = VesEventEnvelope::new_plaintext(
        tenant_id.clone(),
        store_id.clone(),
        agent_id,
        AgentKeyId::default(),
        EntityType::order(),
        "ord-replay",
        EventType::new("order.updated"),
        json!({ "replayed": true }),
        &signing_key,
    )
    .with_command_id(Uuid::new_v4());
    let event_id = event.event_id;

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::with_capacity(2);
    for _ in 0..2 {
        let sequencer = ves_sequencer.clone();
        let barrier = barrier.clone();
        let event = event.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            sequencer.ingest(vec![event]).await.unwrap()
        }));
    }

    let mut receipts = Vec::new();
    let mut accepted_total = 0u32;
    let mut rejected_total = 0usize;
    for handle in handles {
        let result = handle.await.unwrap();
        accepted_total += result.events_accepted;
        rejected_total += result.events_rejected.len();
        receipts.extend(result.receipts);
    }

    assert_eq!(accepted_total, 1);
    assert_eq!(rejected_total, 0);
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].event_id, event_id);
    assert_eq!(receipts[1].event_id, event_id);
    assert_eq!(receipts[0].sequence_number, receipts[1].sequence_number);
    assert_eq!(receipts[0].receipt_hash, receipts[1].receipt_hash);

    let stored = ves_sequencer
        .read_range(&tenant_id, &store_id, 1, 1)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].event_id(), event_id);

    // A replay with changed signature metadata must not receive the original
    // receipt. Replay classification happens before normal signature checks.
    let mut changed_scheme = event.clone();
    changed_scheme.agent_signature_scheme = Some(2);
    let changed = ves_sequencer.ingest(vec![changed_scheme]).await.unwrap();
    assert_eq!(changed.events_accepted, 0);
    assert!(changed.receipts.is_empty());
    assert!(matches!(
        changed.events_rejected[0].reason,
        stateset_sequencer::infra::VesRejectionReason::DuplicateEventId
    ));

    let mut changed_bundle = event;
    changed_bundle.agent_signature_bundle = Some(
        stateset_sequencer::crypto::pqc_signing::ParsedSignatureBundle {
            ed25519_signature: Some(vec![1; 64]),
            ml_dsa_65_signature: None,
            pq_signature: None,
        },
    );
    let changed = ves_sequencer.ingest(vec![changed_bundle]).await.unwrap();
    assert_eq!(changed.events_accepted, 0);
    assert!(changed.receipts.is_empty());
    assert!(matches!(
        changed.events_rejected[0].reason,
        stateset_sequencer::infra::VesRejectionReason::DuplicateEventId
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_ves_version_conflict_does_not_consume_sequence_or_command() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let key = AgentSigningKey::generate();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    registry
        .register_key(
            &AgentKeyLookup::new(&tenant_id, &agent_id, AgentKeyId::default()),
            AgentKeyEntry::new(key.public_key_bytes()),
        )
        .await
        .unwrap();
    let ves =
        Arc::new(VesSequencer::new(pool.clone(), registry).with_required_execution_binding(true));

    let make_event = |tag: &str, command_id: Uuid, base_version: u64| {
        let mut event = VesEventEnvelope::new_plaintext(
            tenant_id.clone(),
            store_id.clone(),
            agent_id.clone(),
            AgentKeyId::default(),
            EntityType::order(),
            "shared-order",
            EventType::new("order.updated"),
            json!({"tag": tag}),
            &key,
        )
        .with_command_id(command_id)
        .with_base_version(base_version);
        event.sign_execution_controls(&key);
        event
    };

    let commands = [Uuid::new_v4(), Uuid::new_v4()];
    let events = [
        make_event("first", commands[0], 0),
        make_event("second", commands[1], 0),
    ];
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = events
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let ves = ves.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                (index, ves.ingest(vec![event]).await.unwrap())
            })
        })
        .collect();

    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    assert_eq!(
        results.iter().map(|(_, r)| r.events_accepted).sum::<u32>(),
        1
    );
    let failed_index = results
        .iter()
        .find_map(|(index, result)| {
            if result.events_accepted == 0 {
                assert!(result.receipts.is_empty());
                assert!(matches!(
                    result.events_rejected[0].reason,
                    stateset_sequencer::infra::VesRejectionReason::VersionConflict {
                        expected: 0,
                        actual: 1
                    }
                ));
                Some(*index)
            } else {
                None
            }
        })
        .expect("one stale writer must be rejected");
    assert_eq!(ves.head(&tenant_id, &store_id).await.unwrap(), 1);

    let retry = make_event("retry", commands[failed_index], 1);
    let retried = ves.ingest(vec![retry]).await.unwrap();
    assert_eq!(retried.events_accepted, 1);
    assert_eq!(retried.assigned_sequence_start, Some(2));
    assert_eq!(ves.head(&tenant_id, &store_id).await.unwrap(), 2);

    let version: (i64,) = sqlx::query_as(
        "SELECT version FROM entity_versions WHERE tenant_id = $1 AND store_id = $2 AND entity_type = $3 AND entity_id = $4",
    )
    .bind(tenant_id.0)
    .bind(store_id.0)
    .bind("order")
    .bind("shared-order")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(version.0, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_ves_cross_stream_event_id_race_releases_losing_command() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_a = TenantId::new();
    let store_a = StoreId::new();
    let tenant_b = TenantId::new();
    let store_b = StoreId::new();
    let agent_id = AgentId::new();
    let key = AgentSigningKey::generate();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    for tenant in [&tenant_a, &tenant_b] {
        registry
            .register_key(
                &AgentKeyLookup::new(tenant, &agent_id, AgentKeyId::default()),
                AgentKeyEntry::new(key.public_key_bytes()),
            )
            .await
            .unwrap();
    }
    let ves = Arc::new(VesSequencer::new(pool.clone(), registry));
    let command_id = Uuid::new_v4();
    let event_id = Uuid::new_v4();
    let make_event = |tenant: TenantId, store: StoreId, tag: &str, id: Uuid| {
        let mut event = VesEventEnvelope::new_plaintext(
            tenant,
            store,
            agent_id.clone(),
            AgentKeyId::default(),
            EntityType::order(),
            tag,
            EventType::new("order.updated"),
            json!({"tag": tag}),
            &key,
        )
        .with_command_id(command_id);
        event.event_id = id;
        event.sign_execution_controls(&key);
        event
    };

    // Hold B's command reservation so its event lookup sees no existing ID,
    // then let A commit the same global ID in a different stream.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO ves_command_dedupe (tenant_id, store_id, command_id) VALUES ($1, $2, $3)",
    )
    .bind(tenant_b.0)
    .bind(store_b.0)
    .bind(command_id)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let ves_b = ves.clone();
    let losing_event = make_event(tenant_b.clone(), store_b.clone(), "loser", event_id);
    let loser = tokio::spawn(async move { ves_b.ingest(vec![losing_event]).await.unwrap() });
    wait_for_blocked_command_insert(&pool, "ves_command_dedupe").await;

    let winner = ves
        .ingest(vec![make_event(tenant_a, store_a, "winner", event_id)])
        .await
        .unwrap();
    assert_eq!(winner.events_accepted, 1);
    blocker.rollback().await.unwrap();
    let lost = loser.await.unwrap();
    assert_eq!(lost.events_accepted, 0);
    assert!(matches!(
        lost.events_rejected[0].reason,
        stateset_sequencer::infra::VesRejectionReason::DuplicateEventId
    ));

    let (reservations,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM ves_command_dedupe WHERE tenant_id = $1 AND store_id = $2 AND command_id = $3",
    )
    .bind(tenant_b.0)
    .bind(store_b.0)
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reservations, 0, "losing stream retained an orphan command");

    let retry = ves
        .ingest(vec![make_event(tenant_b, store_b, "retry", Uuid::new_v4())])
        .await
        .unwrap();
    assert_eq!(retry.events_accepted, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_legacy_cross_stream_event_id_race_releases_losing_command() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_a = TenantId::new();
    let store_a = StoreId::new();
    let tenant_b = TenantId::new();
    let store_b = StoreId::new();
    let agent_id = AgentId::new();
    let sequencer = Arc::new(PgSequencer::new(
        pool.clone(),
        Arc::new(PayloadEncryption::disabled()),
    ));
    let command_id = Uuid::new_v4();
    let event_id = Uuid::new_v4();
    let make_event = |tenant: TenantId, store: StoreId, tag: &str, id: Uuid| {
        let mut event = EventEnvelope::new(
            tenant,
            store,
            EntityType::order(),
            tag,
            EventType::new("order.updated"),
            json!({"tag": tag}),
            agent_id.clone(),
        )
        .with_command_id(command_id);
        event.event_id = id;
        event
    };

    let mut blocker = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO event_command_dedupe (tenant_id, store_id, command_id) VALUES ($1, $2, $3)",
    )
    .bind(tenant_b.0)
    .bind(store_b.0)
    .bind(command_id)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let losing_event = make_event(tenant_b.clone(), store_b.clone(), "loser", event_id);
    let sequencer_b = sequencer.clone();
    let agent_b = agent_id.clone();
    let loser = tokio::spawn(async move {
        sequencer_b
            .ingest(EventBatch::new(agent_b, vec![losing_event]))
            .await
            .unwrap()
    });
    wait_for_blocked_command_insert(&pool, "event_command_dedupe").await;

    let winner = sequencer
        .ingest(EventBatch::new(
            agent_id.clone(),
            vec![make_event(tenant_a, store_a, "winner", event_id)],
        ))
        .await
        .unwrap();
    assert_eq!(winner.events_accepted, 1);
    blocker.rollback().await.unwrap();
    let lost = loser.await.unwrap();
    assert_eq!(lost.events_accepted, 0);
    assert!(matches!(
        lost.events_rejected[0].reason,
        stateset_sequencer::domain::RejectionReason::DuplicateEventId
    ));

    let (reservations,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM event_command_dedupe WHERE tenant_id = $1 AND store_id = $2 AND command_id = $3",
    )
    .bind(tenant_b.0)
    .bind(store_b.0)
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reservations, 0, "losing stream retained an orphan command");

    let retry = sequencer
        .ingest(EventBatch::new(
            agent_id.clone(),
            vec![make_event(tenant_b, store_b, "retry", Uuid::new_v4())],
        ))
        .await
        .unwrap();
    assert_eq!(retry.events_accepted, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_legacy_version_conflict_does_not_consume_sequence_or_command() {
    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let sequencer = Arc::new(PgSequencer::new(
        pool.clone(),
        Arc::new(PayloadEncryption::disabled()),
    ));
    let make_event = |tag: &str, command_id: Uuid, base_version: u64| {
        EventEnvelope::new(
            tenant_id.clone(),
            store_id.clone(),
            EntityType::order(),
            "shared-legacy-order",
            EventType::new("order.updated"),
            json!({"tag": tag}),
            agent_id.clone(),
        )
        .with_command_id(command_id)
        .with_base_version(base_version)
    };

    let commands = [Uuid::new_v4(), Uuid::new_v4()];
    let events = [
        make_event("first", commands[0], 0),
        make_event("second", commands[1], 0),
    ];
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = events
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let sequencer = sequencer.clone();
            let agent_id = agent_id.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                (
                    index,
                    sequencer
                        .ingest(EventBatch::new(agent_id, vec![event]))
                        .await
                        .unwrap(),
                )
            })
        })
        .collect();

    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    assert_eq!(
        results.iter().map(|(_, r)| r.events_accepted).sum::<u32>(),
        1
    );
    let failed_index = results
        .iter()
        .find_map(|(index, result)| {
            if result.events_accepted == 0 {
                assert!(matches!(
                    result.events_rejected[0].reason,
                    stateset_sequencer::domain::RejectionReason::VersionConflict
                ));
                Some(*index)
            } else {
                None
            }
        })
        .expect("one stale writer must be rejected");
    assert_eq!(sequencer.head(&tenant_id, &store_id).await.unwrap(), 1);

    let retry = make_event("retry", commands[failed_index], 1);
    let retried = sequencer
        .ingest(EventBatch::new(agent_id, vec![retry]))
        .await
        .unwrap();
    assert_eq!(retried.events_accepted, 1);
    assert_eq!(retried.assigned_sequence_start, Some(2));
    assert_eq!(sequencer.head(&tenant_id, &store_id).await.unwrap(), 2);

    let stored: Vec<(i64,)> = sqlx::query_as(
        "SELECT sequence_number FROM events WHERE tenant_id = $1 AND store_id = $2 ORDER BY sequence_number",
    )
    .bind(tenant_id.0)
    .bind(store_id.0)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored, vec![(1,), (2,)]);
}

/// N callers migrating a *fresh* database at once must all succeed.
/// `run_postgres` created the pgcrypto extension outside the migrator's
/// advisory lock, and Postgres's CREATE EXTENSION IF NOT EXISTS is not
/// concurrency-safe -- two sessions can both pass the existence check and one
/// then fails on pg_extension_name_index. Every parallel test binary (and any
/// multi-node deployment racing on first boot) could hit it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn postgres_concurrent_first_migration_is_race_free() {
    let Some(admin) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };
    let base = std::env::var("DATABASE_URL").unwrap();

    for round in 0..10 {
        let dbname = format!(
            "mig_race_{round}_{}",
            &Uuid::new_v4().simple().to_string()[..8]
        );
        sqlx::query(&format!("CREATE DATABASE {dbname}"))
            .execute(&admin)
            .await
            .unwrap();
        let url = {
            let idx = base.rfind('/').unwrap();
            format!("{}/{}", &base[..idx], dbname)
        };

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let url = url.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(2)
                    .connect(&url)
                    .await
                    .unwrap();
                barrier.wait().await;
                stateset_sequencer::migrations::run_postgres(&pool).await
            }));
        }
        for h in handles {
            h.await.unwrap().unwrap_or_else(|e| {
                panic!("round {round}: concurrent first migration failed: {e}")
            });
        }

        sqlx::query(&format!("DROP DATABASE {dbname} WITH (FORCE)"))
            .execute(&admin)
            .await
            .unwrap();
    }
}

/// Two batches that share command_ids and submit them in opposite orders must
/// both complete -- one wins each command, the other gets DuplicateCommandId.
/// Reserving command_ids in hash-set (i.e. arbitrary) order let the two
/// transactions take the `ves_command_dedupe` row locks in opposite orders,
/// and PostgreSQL resolved the resulting deadlock (40P01) by killing one whole
/// ingest. Reservation is now in sorted order, which is deadlock-free by
/// construction. Repeated because the interleaving is scheduler-dependent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn postgres_ves_concurrent_batches_with_shared_command_ids_never_deadlock() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();
    let tenant_id = TenantId::new();
    let store_id = StoreId::new();
    let agent_id = AgentId::new();
    let key = AgentSigningKey::generate();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    registry
        .register_key(
            &AgentKeyLookup::new(&tenant_id, &agent_id, AgentKeyId::default()),
            AgentKeyEntry::new(key.public_key_bytes()),
        )
        .await
        .unwrap();
    let ves = Arc::new(VesSequencer::new(pool, registry));

    let mk = |round: usize, tag: &str, cmd: Uuid| {
        VesEventEnvelope::new_plaintext(
            tenant_id.clone(),
            store_id.clone(),
            agent_id.clone(),
            AgentKeyId::default(),
            EntityType::order(),
            format!("ord-{round}-{tag}"),
            EventType::new("order.updated"),
            json!({ "round": round, "tag": tag }),
            &key,
        )
        .with_command_id(cmd)
    };

    for round in 0..30 {
        let cmds: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
        let a: Vec<_> = cmds
            .iter()
            .enumerate()
            .map(|(i, c)| mk(round, &format!("a{i}"), *c))
            .collect();
        let b: Vec<_> = cmds
            .iter()
            .rev()
            .enumerate()
            .map(|(i, c)| mk(round, &format!("b{i}"), *c))
            .collect();
        let barrier = Arc::new(Barrier::new(2));
        let hs: Vec<_> = [a, b]
            .into_iter()
            .map(|events| {
                let ves = ves.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    ves.ingest(events).await
                })
            })
            .collect();
        let mut accepted = 0u32;
        for h in hs {
            let r = h
                .await
                .unwrap()
                .unwrap_or_else(|e| panic!("round {round}: ingest failed: {e}"));
            accepted += r.events_accepted;
        }
        assert_eq!(
            accepted, 6,
            "round {round}: each command must be honoured exactly once"
        );
    }
}

/// Randomised concurrent ingest. The product invariant is that per stream the
/// sequence is contiguous from 1, every accepted event has exactly one
/// sequence number, exact replays return the original receipt rather than a
/// new number, and a command_id is honoured exactly once -- under *any*
/// interleaving of batches. The fixed-shape test above checks one
/// interleaving; this one draws batch sizes, stream choice, replay duplicates
/// and command_id collisions from a seeded RNG so a failure reproduces.
///
/// Reproduce a failure with `SEQ_TEST_SEED=<printed seed>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn postgres_ves_concurrent_ingest_randomized_preserves_sequence_invariants() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use stateset_sequencer::infra::VesRejectionReason;
    use std::collections::{HashMap, HashSet};

    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let seed: u64 = std::env::var("SEQ_TEST_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(rand::random);
    eprintln!("SEQ_TEST_SEED={seed}");
    let mut rng = StdRng::seed_from_u64(seed);

    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves = Arc::new(VesSequencer::new(pool.clone(), registry.clone()));

    // Three independent streams, each with its own registered signing key.
    struct Stream {
        tenant_id: TenantId,
        store_id: StoreId,
        agent_id: AgentId,
        key: AgentSigningKey,
    }
    let mut streams = Vec::new();
    for _ in 0..3 {
        let tenant_id = TenantId::new();
        let store_id = StoreId::new();
        let agent_id = AgentId::new();
        let key = AgentSigningKey::generate();
        registry
            .register_key(
                &AgentKeyLookup::new(&tenant_id, &agent_id, AgentKeyId::default()),
                AgentKeyEntry::new(key.public_key_bytes()),
            )
            .await
            .unwrap();
        streams.push(Stream {
            tenant_id,
            store_id,
            agent_id,
            key,
        });
    }

    // Build batches. Each event is fresh, a replay of an event in an earlier
    // batch (same envelope), or a *different* event reusing an earlier
    // command_id (must lose the dedupe race).
    let batches_n = 16;
    let mut batches: Vec<(usize, Vec<VesEventEnvelope>)> = Vec::new();
    let mut fresh_by_stream: Vec<Vec<VesEventEnvelope>> = vec![Vec::new(); streams.len()];
    let mut used_commands_by_stream: Vec<Vec<Uuid>> = vec![Vec::new(); streams.len()];
    let mut replayed: HashSet<Uuid> = HashSet::new();
    let mut command_collisions: HashMap<Uuid, Vec<Uuid>> = HashMap::new(); // command -> event_ids
    for b in 0..batches_n {
        let si = rng.gen_range(0..streams.len());
        let st = &streams[si];
        let size = rng.gen_range(1..=20);
        let mut events = Vec::with_capacity(size);
        for i in 0..size {
            let roll: f64 = rng.gen();
            if roll < 0.15 && !fresh_by_stream[si].is_empty() {
                let idx = rng.gen_range(0..fresh_by_stream[si].len());
                let e = fresh_by_stream[si][idx].clone();
                replayed.insert(e.event_id);
                events.push(e);
                continue;
            }
            let command_id = if roll < 0.30 && !used_commands_by_stream[si].is_empty() {
                let idx = rng.gen_range(0..used_commands_by_stream[si].len());
                used_commands_by_stream[si][idx]
            } else {
                Uuid::new_v4()
            };
            let e = VesEventEnvelope::new_plaintext(
                st.tenant_id.clone(),
                st.store_id.clone(),
                st.agent_id.clone(),
                AgentKeyId::default(),
                EntityType::order(),
                format!("ord-{b}-{i}"),
                EventType::new("order.updated"),
                json!({ "b": b, "i": i, "seed": seed }),
                &st.key,
            )
            .with_command_id(command_id);
            command_collisions
                .entry(command_id)
                .or_default()
                .push(e.event_id);
            used_commands_by_stream[si].push(command_id);
            fresh_by_stream[si].push(e.clone());
            events.push(e);
        }
        batches.push((si, events));
    }

    // Fire everything at once.
    let barrier = Arc::new(Barrier::new(batches.len()));
    let mut handles = Vec::new();
    for (si, events) in batches.clone() {
        let ves = ves.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            (si, ves.ingest(events).await.unwrap())
        }));
    }

    let mut seq_of: HashMap<Uuid, u64> = HashMap::new();
    let mut accepted_by_stream: Vec<HashSet<Uuid>> = vec![HashSet::new(); streams.len()];
    let mut ranges_by_stream: Vec<Vec<(u64, u64)>> = vec![Vec::new(); streams.len()];
    let mut rejected: HashMap<Uuid, VesRejectionReason> = HashMap::new();
    for h in handles {
        let (si, r) = h.await.unwrap();
        // A receipt must give one and only one sequence number per event id.
        for rc in &r.receipts {
            if let Some(prev) = seq_of.insert(rc.event_id, rc.sequence_number) {
                assert_eq!(
                    prev, rc.sequence_number,
                    "event {} got two sequence numbers",
                    rc.event_id
                );
            }
        }
        if let (Some(s), Some(e)) = (r.assigned_sequence_start, r.assigned_sequence_end) {
            assert!(s <= e, "seed {seed}: inverted assigned range {s}..={e}");
            assert_eq!(
                (e - s + 1) as u32,
                r.events_accepted,
                "seed {seed}: assigned range must be exactly the accepted count"
            );
            ranges_by_stream[si].push((s, e));
        } else {
            assert_eq!(
                r.events_accepted, 0,
                "seed {seed}: accepted events without a range"
            );
        }
        for rj in &r.events_rejected {
            rejected.insert(rj.event_id, rj.reason.clone());
        }
        // Everything in a receipt that is not rejected was accepted (or replayed).
        for rc in &r.receipts {
            accepted_by_stream[si].insert(rc.event_id);
        }
    }

    for (si, st) in streams.iter().enumerate() {
        let head = ves.head(&st.tenant_id, &st.store_id).await.unwrap();
        let stored = ves
            .read_range(&st.tenant_id, &st.store_id, 1, head.max(1))
            .await
            .unwrap();
        // Contiguous from 1, no gaps, no duplicates.
        assert_eq!(
            stored.len() as u64,
            head,
            "seed {seed}: stream {si} head/rows mismatch"
        );
        for (i, ev) in stored.iter().enumerate() {
            assert_eq!(
                ev.sequence_number(),
                i as u64 + 1,
                "seed {seed}: stream {si} gap at {i}"
            );
        }
        let ids: HashSet<Uuid> = stored.iter().map(|e| e.event_id()).collect();
        assert_eq!(
            ids.len(),
            stored.len(),
            "seed {seed}: duplicate event stored in stream {si}"
        );
        // Accepted batch ranges are disjoint and tile 1..=head exactly.
        let mut rs = ranges_by_stream[si].clone();
        rs.sort_unstable();
        let mut expect = 1u64;
        for (s, e) in &rs {
            assert_eq!(
                *s, expect,
                "seed {seed}: stream {si} ranges do not tile: {rs:?}"
            );
            expect = e + 1;
        }
        assert_eq!(
            expect - 1,
            head,
            "seed {seed}: stream {si} ranges do not reach head: {rs:?}"
        );
        // Every stored event has a receipt with the matching number.
        for ev in &stored {
            assert_eq!(
                seq_of.get(&ev.event_id()),
                Some(&ev.sequence_number()),
                "seed {seed}"
            );
        }
    }

    // Command-id collisions: exactly one event per command is stored; the rest
    // were rejected as DuplicateCommandId (never silently dropped).
    let stored_ids: HashSet<Uuid> = seq_of.keys().copied().collect();
    for (cmd, ids) in command_collisions.iter().filter(|(_, v)| v.len() > 1) {
        let winners: Vec<_> = ids.iter().filter(|id| stored_ids.contains(id)).collect();
        assert_eq!(
            winners.len(),
            1,
            "seed {seed}: command {cmd} should win exactly once, got {ids:?}"
        );
        for id in ids.iter().filter(|id| !stored_ids.contains(id)) {
            assert_eq!(
                rejected.get(id),
                Some(&VesRejectionReason::DuplicateCommandId),
                "seed {seed}: loser {id} of command {cmd} must be rejected as DuplicateCommandId"
            );
        }
    }
    eprintln!(
        "seed {seed}: {} replays, {} command collisions, all invariants held",
        replayed.len(),
        command_collisions.values().filter(|v| v.len() > 1).count()
    );
}

#[cfg(feature = "stark")]
#[tokio::test]
#[ignore]
async fn postgres_ves_compliance_proofs_rest_flow() {
    let Some(pool) = connect_db().await else {
        eprintln!("DATABASE_URL not set; skipping");
        return;
    };

    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let tenant_id = Uuid::new_v4();
    let store_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    // Plaintext event carrying a canonical integer minor-unit amount.
    //
    // A STARK compliance proof commits to an amount; the sequencer
    // independently re-derives that amount from the payload it stored at
    // ingest and rejects proofs committing to a different one. An encrypted
    // payload cannot be re-extracted (the plain hash is salted), so it is
    // refused unless VES_STARK_ALLOW_UNVERIFIED_AMOUNT_BINDING is set. Both
    // branches are unit-tested in api::handlers::ves::amount_binding; this
    // test drives the full REST flow over the strong path, where the binding
    // is genuinely verified.
    let payload = json!({ "total_amount": 5_000u64 });
    // Exercise real V2 ingestion through STARK production and REST verification,
    // rather than seeding synthetic hashes/signatures directly in the database.
    let key = AgentSigningKey::generate();
    let tenant = TenantId::from_uuid(tenant_id);
    let agent = AgentId::from_uuid(agent_id);
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    registry
        .register_key(
            &AgentKeyLookup::new(&tenant, &agent, AgentKeyId::default()),
            AgentKeyEntry::new(key.public_key_bytes()),
        )
        .await
        .unwrap();
    let mut event = VesEventEnvelope::new_plaintext(
        tenant,
        StoreId::from_uuid(store_id),
        agent,
        AgentKeyId::default(),
        EntityType::order(),
        "ord-1",
        EventType::new("order.created"),
        payload,
        &key,
    )
    .with_command_id(Uuid::new_v4())
    .with_base_version(0);
    event.sign_execution_controls(&key);
    let event_id = event.event_id;
    let ingested = VesSequencer::new(pool.clone(), registry)
        .with_required_execution_binding(true)
        .ingest(vec![event])
        .await
        .unwrap();
    assert_eq!(ingested.events_accepted, 1);

    let payload_encryption_events = Arc::new(PayloadEncryption::disabled());
    let payload_encryption_proofs = Arc::new(PayloadEncryption::new(
        PayloadEncryptionMode::Required,
        Arc::new(StaticKeyManager::new([7u8; 32])),
    ));

    let sequencer = Arc::new(PgSequencer::new(
        pool.clone(),
        payload_encryption_events.clone(),
    ));
    let event_store = Arc::new(PgEventStore::new(pool.clone(), payload_encryption_events));
    let commitment_engine = Arc::new(PgCommitmentEngine::new(pool.clone()));
    let commitment_reader = Arc::new(PgCommitmentEngine::new(pool.clone()));
    let ves_commitment_engine = Arc::new(PgVesCommitmentEngine::new(pool.clone()));
    let ves_commitment_reader = Arc::new(PgVesCommitmentEngine::new(pool.clone()));
    let ves_validity_proof_store = Arc::new(PgVesValidityProofStore::new(
        pool.clone(),
        payload_encryption_proofs.clone(),
    ));
    let ves_compliance_proof_store = Arc::new(PgVesComplianceProofStore::new(
        pool.clone(),
        payload_encryption_proofs,
    ));

    let cache_manager = Arc::new(stateset_sequencer::infra::CacheManager::new());
    let agent_key_registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let ves_sequencer = Arc::new(VesSequencer::new(pool.clone(), agent_key_registry.clone()));
    let ves_sequencer_reader =
        Arc::new(VesSequencer::new(pool.clone(), agent_key_registry.clone()));
    let schema_store = Arc::new(stateset_sequencer::infra::PgSchemaStore::new(pool.clone()));
    let x402_repository = Arc::new(stateset_sequencer::infra::PgX402Repository::new(
        pool.clone(),
    ));

    let metrics = Arc::new(stateset_sequencer::metrics::MetricsRegistry::new());
    let api_key_validator = Arc::new(ApiKeyValidator::new());
    let api_key_store = Arc::new(stateset_sequencer::auth::PgApiKeyStore::new(pool.clone()));

    let state = AppState {
        read_pool: pool.clone(),
        sequencer,
        event_store,
        commitment_engine,
        commitment_reader,
        ves_commitment_engine,
        ves_commitment_reader,
        ves_validity_proof_store,
        ves_compliance_proof_store,
        anchor_service: None,
        ves_sequencer,
        ves_sequencer_reader,
        agent_key_registry,
        schema_store,
        metrics,
        cache_manager,
        x402_repository,
        schema_validation_mode: SchemaValidationMode::Disabled,
        request_limits: RequestLimits::default(),
        pool_monitor: None,
        circuit_breaker_registry: None,
        api_key_validator: api_key_validator.clone(),
        api_key_store,
        public_registration_enabled: true,
        public_registration_limiter: None,
        trust_proxy_headers: false,
        audit_logger: None,
    };

    let authenticator = Arc::new(Authenticator::new(api_key_validator));
    let auth_state = AuthMiddlewareState {
        authenticator,
        require_auth: false,
        rate_limiter: None,
        credential_rate_limiter: Arc::new(RateLimiter::new(1000)),
        pool_monitor: None,
    };

    let api = stateset_sequencer::api::router().layer(axum::middleware::from_fn_with_state(
        auth_state,
        stateset_sequencer::auth::auth_middleware,
    ));
    let app = axum::Router::new()
        .nest("/api", api)
        .with_state::<()>(state);

    async fn send(app: &axum::Router<()>, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = app
            .clone()
            .into_service::<Body>()
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, bytes)
    }

    let inputs_body = json!({
        "policyId": "aml.threshold",
        "policyParams": { "threshold": 10000 }
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/compliance/{event_id}/inputs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&inputs_body).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );

    let inputs_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(inputs_json["public_inputs_hash"].as_str().is_some());

    let public_inputs: ves_stark_primitives::public_inputs::CompliancePublicInputs =
        serde_json::from_value(inputs_json["public_inputs"].clone()).unwrap();
    let witness = ves_stark_prover::ComplianceWitness::new(5000, public_inputs);

    let prover = ves_stark_prover::ComplianceProver::with_policy(
        ves_stark_prover::Policy::aml_threshold(10000),
    );
    let proof = prover.prove(&witness).unwrap();

    let proof_bytes = proof.proof_bytes.clone();
    let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof_bytes);

    let submit_body = json!({
        "proofType": "stark",
        "proofVersion": ves_stark_verifier::PROOF_VERSION,
        "policyId": "aml.threshold",
        "policyParams": { "threshold": 10000 },
        "proofB64": proof_b64,
        "witnessCommitment": proof.witness_commitment,
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/compliance/{event_id}/proofs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&submit_body).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );

    let submit_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let proof_id = Uuid::parse_str(submit_json["proof_id"].as_str().unwrap()).unwrap();

    let (ciphertext,): (Vec<u8>,) =
        sqlx::query_as("SELECT proof FROM ves_compliance_proofs WHERE proof_id = $1")
            .bind(proof_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(is_payload_at_rest_encrypted(&ciphertext));

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/compliance/{event_id}/proofs"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );
    let list_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list_json["count"].as_u64().unwrap(), 1);

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/compliance/proofs/{proof_id}"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );
    let proof_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let roundtrip = base64::engine::general_purpose::STANDARD
        .decode(proof_json["proof_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(roundtrip, proof_bytes);

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/ves/compliance/proofs/{proof_id}/verify"))
            .body(Body::from(Vec::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(verify_json["valid"].as_bool().unwrap());
    assert!(verify_json["public_inputs_match"].as_bool().unwrap());

    // Re-submitting the identical proof is idempotent, not a conflict.
    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/compliance/{event_id}/proofs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&submit_body).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "resubmitting the same proof should be idempotent: body={}",
        String::from_utf8_lossy(&body)
    );
    let replay_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        replay_json["proof_id"].as_str().unwrap(),
        proof_id.to_string(),
        "idempotent resubmit must return the original proof_id"
    );

    // Soundness: a prover committing to a different amount than the stored
    // payload holds must be rejected outright, not merely recorded. This is
    // the mechanism that stops a 50_000 payment being proved as 5_000 to duck
    // a reporting threshold: the sequencer re-extracts the amount from the
    // payload it stored at ingest and compares it against the submitted
    // witness commitment, before the proof is verified or persisted.
    //
    // (This replaces an older assertion that submitted a second *valid* proof
    // for a different amount to force a 409. Public inputs are now bound to
    // the payload amount, so such a witness can no longer be constructed at
    // all -- the fraud is refused a layer earlier than it used to be.)
    let mismatched_commitment =
        ves_stark_primitives::payload_amount::amount_witness_commitment(4_000);
    let mismatched_body = json!({
        "proofType": "stark",
        "proofVersion": ves_stark_verifier::PROOF_VERSION,
        "policyId": "aml.threshold",
        "policyParams": { "threshold": 10000 },
        "proofB64": proof_b64,
        "witnessCommitment": mismatched_commitment,
    });

    let (status, body) = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/ves/compliance/{event_id}/proofs"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&mismatched_body).unwrap()))
            .unwrap(),
    )
    .await;
    let body_text = String::from_utf8_lossy(&body);
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a witness commitment disagreeing with the payload amount must be rejected: \
         body={body_text}"
    );
    assert!(
        body_text.contains("Payload amount binding rejected"),
        "rejection should name the amount binding: body={body_text}"
    );
}

/// A payload encrypted by the stateset-icommerce client with ML-KEM-1024 and
/// HKDF-SHA384 is ingested, stored, and read back with every recipient field
/// intact. The event is signed with Ed25519 under the default profile; the
/// profile rules for the wrap are covered by the unit tests.
#[tokio::test]
#[ignore]
async fn postgres_ves_ingests_client_ml_kem_encrypted_payload_and_returns_it_unchanged() {
    use stateset_sequencer::domain::PayloadKind;

    let pool = connect_db().await.expect("test database is required");
    stateset_sequencer::migrations::run_postgres(&pool)
        .await
        .unwrap();

    let doc: serde_json::Value =
        serde_json::from_str(include_str!("vectors/ves_enc_kem_client_vectors.json")).unwrap();
    let uuid = |key: &str| uuid::Uuid::parse_str(doc[key].as_str().unwrap()).unwrap();
    let hash32 = |value: &serde_json::Value| -> [u8; 32] {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let vector = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == "mlkem1024-cnsa2")
        .unwrap();

    // The vector fixes the tenant, agent and event ids (they are bound into
    // the ciphertext), so the key is fixed too and a rerun replays the event.
    let tenant_id = TenantId::from_uuid(uuid("tenant_id"));
    let store_id = StoreId::from_uuid(uuid("store_id"));
    let agent_id = AgentId::from_uuid(uuid("source_agent_id"));
    let key_id = AgentKeyId::new(doc["agent_key_id"].as_u64().unwrap() as u32);
    let key = AgentSigningKey::from_bytes(&[0x5a; 32]).unwrap();
    let registry = Arc::new(PgAgentKeyRegistry::new(pool.clone()));
    let lookup = AgentKeyLookup::new(&tenant_id, &agent_id, key_id);
    if registry.get_key(&lookup).await.is_err() {
        registry
            .register_key(&lookup, AgentKeyEntry::new(key.public_key_bytes()))
            .await
            .unwrap();
    }

    let mut event = VesEventEnvelope::new_plaintext(
        tenant_id.clone(),
        store_id.clone(),
        agent_id,
        key_id,
        EntityType::order(),
        doc["entity_id"].as_str().unwrap().to_string(),
        EventType::new(doc["event_type"].as_str().unwrap()),
        json!({}),
        &key,
    );
    event.event_id = uuid("event_id");
    event.created_at = doc["created_at"].as_str().unwrap().to_string();
    event.payload_kind = PayloadKind::Encrypted;
    event.payload = None;
    event.payload_encrypted =
        Some(serde_json::from_value(vector["payload_encrypted"].clone()).unwrap());
    event.payload_plain_hash = hash32(&vector["payload_plain_hash"]);
    event.payload_cipher_hash = hash32(&vector["payload_cipher_hash"]);
    event.agent_signature = key.sign(&event.compute_signing_hash());

    let sequencer = VesSequencer::new(pool.clone(), registry);
    let receipt = sequencer.ingest(vec![event.clone()]).await.unwrap();
    assert!(
        receipt.events_rejected.is_empty(),
        "rejected: {:?}",
        receipt.events_rejected
    );

    let stored = sequencer
        .read_range(&tenant_id, &store_id, 1, receipt.head_sequence)
        .await
        .unwrap()
        .into_iter()
        .find(|stored| stored.envelope.event_id == event.event_id)
        .expect("event should be stored");
    assert_eq!(
        serde_json::to_value(stored.envelope.payload_encrypted.as_ref().unwrap()).unwrap(),
        vector["payload_encrypted"]
    );
    assert_eq!(
        stored.envelope.payload_cipher_hash,
        event.payload_cipher_hash
    );

    // The same payload with one recipient's ML-KEM ciphertext altered no
    // longer matches the signed cipher hash.
    let mut tampered = event.clone();
    tampered.event_id = uuid::Uuid::new_v4();
    let recipient = &mut tampered.payload_encrypted.as_mut().unwrap().recipients[0];
    let other = vector["payload_encrypted"]["recipients"][1]["mlkem_ct_b64u"]
        .as_str()
        .unwrap()
        .to_string();
    recipient.mlkem_ct_b64u = Some(other);
    tampered.agent_signature = key.sign(&tampered.compute_signing_hash());
    let rejected = sequencer.ingest(vec![tampered]).await.unwrap();
    assert_eq!(rejected.events_accepted, 0);
    assert_eq!(rejected.events_rejected.len(), 1);
}
