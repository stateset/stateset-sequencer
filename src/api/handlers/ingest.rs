//! Event ingestion handlers for the VES v1.0 sequencer.
//!
//! This module provides HTTP handlers for ingesting events into the sequencer.
//! It supports both legacy event formats and VES v1.0 compliant event envelopes.
//!
//! # Ingestion Flow
//!
//! 1. **Authentication**: Verify API key or JWT, extract tenant context
//! 2. **Rate Limiting**: Check per-tenant request limits
//! 3. **Schema Validation**: Validate payloads against registered JSON schemas
//! 4. **Deduplication**: Check event_id and command_id for duplicates
//! 5. **Signature Verification**: Verify agent Ed25519 signatures (VES events)
//! 6. **Sequencing**: Assign monotonic sequence numbers atomically
//! 7. **Persistence**: Store events in append-only log
//! 8. **Receipt Generation**: Return signed sequencer receipts
//!
//! # Validation Modes
//!
//! Schema validation can be configured via `SCHEMA_VALIDATION_MODE`:
//! - `disabled`: No validation, all payloads accepted
//! - `warn`: Log validation failures but accept events
//! - `strict`: Reject events that fail schema validation
//!
//! # Error Handling
//!
//! Invalid events are not silently dropped. They are returned in the response
//! with detailed rejection reasons for debugging.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::Json;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

use crate::api::auth_helpers::ensure_write;
use crate::api::error::ApiError;
use crate::api::types::{
    IngestRequest, IngestResponse, RejectionInfo, VesIngestRequest, VesIngestResponse,
    VesReceiptResponse,
};
use crate::api::utils::map_sequencer_error;
use crate::auth::{AuthContextExt, RequestLimits};
use crate::domain::{
    AgentId, EventBatch, EventEnvelope, RejectedEvent, RejectionReason, StoreId, TenantId,
    VesEventEnvelope,
};
use crate::infra::{IngestService, SchemaStore, SchemaValidationMode, Sequencer};
use crate::metrics::{metric_names, TimerGuard};
use crate::server::AppState;

/// Shared schema validation outcome for a single event's payload.
///
/// Evaluates the `SchemaValidationResult` against the configured mode and
/// returns `Ok(())` if the event should be accepted, or `Err(message)` if it
/// should be rejected.
fn evaluate_validation_result(
    event_id: Uuid,
    event_type: &str,
    validation_result: &crate::domain::SchemaValidationResult,
    validation_mode: SchemaValidationMode,
) -> Result<(), String> {
    // No schema registered
    if validation_result.schema_id.is_none() {
        if validation_mode.should_reject_missing_schema() {
            return Err(format!(
                "No schema registered for event type '{}'",
                event_type
            ));
        }

        if matches!(validation_mode, SchemaValidationMode::WarnOnly) {
            tracing::warn!(
                event_id = %event_id,
                event_type = %event_type,
                "No schema registered for event type"
            );
        }

        return Ok(());
    }

    // Schema exists — check result
    if validation_result.valid {
        return Ok(());
    }

    let error_messages: Vec<String> = validation_result
        .errors
        .iter()
        .map(|e| format!("{}: {}", e.path, e.message))
        .collect();

    let message = format!(
        "Schema validation failed for event type '{}': {}",
        event_type,
        error_messages.join("; ")
    );

    if validation_mode.should_reject_on_failure() {
        Err(message)
    } else {
        tracing::warn!(
            event_id = %event_id,
            event_type = %event_type,
            errors = ?error_messages,
            "Schema validation failed (warn mode)"
        );
        Ok(())
    }
}

/// Handle schema store errors uniformly.  Returns `Ok(None)` when the event
/// should be accepted despite the error, or `Err(message)` when it should be
/// rejected.
fn handle_schema_store_error(
    event_id: Uuid,
    event_type: &str,
    error: &dyn std::fmt::Display,
    validation_mode: SchemaValidationMode,
) -> Result<(), String> {
    tracing::warn!(
        event_id = %event_id,
        event_type = %event_type,
        error = %error,
        "Schema validation error"
    );

    if validation_mode.should_reject_missing_schema() {
        Err(format!("Schema validation error: {}", error))
    } else {
        Ok(())
    }
}

/// Validate events against registered schemas.
///
/// Returns (valid_events, rejected_events) based on schema validation results.
#[instrument(skip(schema_store, events), fields(event_count = events.len()))]
async fn validate_events_against_schemas(
    schema_store: &dyn SchemaStore,
    validation_mode: SchemaValidationMode,
    events: Vec<EventEnvelope>,
) -> (Vec<EventEnvelope>, Vec<RejectedEvent>) {
    debug!("Validating {} events against schemas", events.len());

    if !validation_mode.should_validate() {
        return (events, Vec::new());
    }

    let mut valid_events = Vec::new();
    let mut rejected_events = Vec::new();

    for event in events {
        let tenant_id = TenantId::from_uuid(event.tenant_id.0);

        let validation_result = match schema_store
            .validate(&tenant_id, &event.event_type, &event.payload)
            .await
        {
            Ok(result) => result,
            Err(e) => {
                match handle_schema_store_error(
                    event.event_id,
                    event.event_type.as_str(),
                    &e,
                    validation_mode,
                ) {
                    Ok(()) => {
                        valid_events.push(event);
                        continue;
                    }
                    Err(msg) => {
                        rejected_events.push(RejectedEvent {
                            event_id: event.event_id,
                            reason: RejectionReason::SchemaValidation,
                            message: msg,
                        });
                        continue;
                    }
                }
            }
        };

        match evaluate_validation_result(
            event.event_id,
            event.event_type.as_str(),
            &validation_result,
            validation_mode,
        ) {
            Ok(()) => valid_events.push(event),
            Err(msg) => rejected_events.push(RejectedEvent {
                event_id: event.event_id,
                reason: RejectionReason::SchemaValidation,
                message: msg,
            }),
        }
    }

    (valid_events, rejected_events)
}

/// Validate VES events against registered schemas.
///
/// Returns (valid_events, rejected_events) based on schema validation results.
#[instrument(skip(schema_store, events), fields(event_count = events.len()))]
async fn validate_ves_events_against_schemas(
    schema_store: &dyn SchemaStore,
    validation_mode: SchemaValidationMode,
    events: Vec<VesEventEnvelope>,
) -> (Vec<VesEventEnvelope>, Vec<RejectionInfo>) {
    debug!("Validating {} VES events against schemas", events.len());

    if !validation_mode.should_validate() {
        return (events, Vec::new());
    }

    let mut valid_events = Vec::new();
    let mut rejected_events = Vec::new();

    for event in events {
        // Encrypted events can't be schema-validated; check schema existence only.
        if event.is_encrypted() {
            if matches!(
                validation_mode,
                SchemaValidationMode::WarnOnly | SchemaValidationMode::Required
            ) {
                match schema_store
                    .get_latest(&event.tenant_id, &event.event_type)
                    .await
                {
                    Ok(Some(_)) => {
                        valid_events.push(event);
                        continue;
                    }
                    Ok(None) => {
                        if validation_mode.should_reject_missing_schema() {
                            rejected_events.push(RejectionInfo {
                                event_id: event.event_id,
                                reason: "schema_validation".to_string(),
                                message: format!(
                                    "No schema registered for event type '{}'",
                                    event.event_type.as_str()
                                ),
                            });
                            continue;
                        }

                        tracing::warn!(
                            event_id = %event.event_id,
                            event_type = %event.event_type,
                            "No schema registered for event type"
                        );
                    }
                    Err(e) => {
                        match handle_schema_store_error(
                            event.event_id,
                            event.event_type.as_str(),
                            &e,
                            validation_mode,
                        ) {
                            Ok(()) => {}
                            Err(msg) => {
                                rejected_events.push(RejectionInfo {
                                    event_id: event.event_id,
                                    reason: "schema_validation".to_string(),
                                    message: msg,
                                });
                                continue;
                            }
                        }
                    }
                }
            }

            debug!(
                event_id = %event.event_id,
                event_type = %event.event_type,
                "Schema validation skipped for encrypted VES payload"
            );
            valid_events.push(event);
            continue;
        }

        let payload = match event.payload.as_ref() {
            Some(payload) => payload,
            None => {
                rejected_events.push(RejectionInfo {
                    event_id: event.event_id,
                    reason: "schema_validation".to_string(),
                    message: "Missing payload for plaintext VES event".to_string(),
                });
                continue;
            }
        };

        let validation_result = match schema_store
            .validate(&event.tenant_id, &event.event_type, payload)
            .await
        {
            Ok(result) => result,
            Err(e) => {
                match handle_schema_store_error(
                    event.event_id,
                    event.event_type.as_str(),
                    &e,
                    validation_mode,
                ) {
                    Ok(()) => {
                        valid_events.push(event);
                        continue;
                    }
                    Err(msg) => {
                        rejected_events.push(RejectionInfo {
                            event_id: event.event_id,
                            reason: "schema_validation".to_string(),
                            message: msg,
                        });
                        continue;
                    }
                }
            }
        };

        match evaluate_validation_result(
            event.event_id,
            event.event_type.as_str(),
            &validation_result,
            validation_mode,
        ) {
            Ok(()) => valid_events.push(event),
            Err(msg) => rejected_events.push(RejectionInfo {
                event_id: event.event_id,
                reason: "schema_validation".to_string(),
                message: msg,
            }),
        }
    }

    (valid_events, rejected_events)
}

/// Maximum length for entity_type strings.
const MAX_ENTITY_TYPE_LEN: usize = 128;
/// Maximum length for entity_id strings.
const MAX_ENTITY_ID_LEN: usize = 512;
/// Maximum length for event_type strings.
const MAX_EVENT_TYPE_LEN: usize = 256;

fn enforce_batch_limit(
    limits: &RequestLimits,
    events_len: usize,
) -> Result<(), (StatusCode, String)> {
    if events_len > limits.max_events_per_batch {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Batch exceeds max_events_per_batch ({} > {})",
                events_len, limits.max_events_per_batch
            ),
        ));
    }
    Ok(())
}

fn enforce_payload_limit(
    limits: &RequestLimits,
    event_id: Uuid,
    payload_len: usize,
) -> Result<(), (StatusCode, String)> {
    if payload_len > limits.max_event_payload_size {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Event {} payload exceeds max_event_payload_size ({} > {})",
                event_id, payload_len, limits.max_event_payload_size
            ),
        ));
    }
    Ok(())
}

fn enforce_string_field_limits(
    event_id: Uuid,
    entity_type: &str,
    entity_id: &str,
    event_type: &str,
) -> Result<(), (StatusCode, String)> {
    if entity_type.is_empty() || entity_type.len() > MAX_ENTITY_TYPE_LEN {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Event {} entity_type must be between 1 and {} characters",
                event_id, MAX_ENTITY_TYPE_LEN
            ),
        ));
    }
    if entity_id.is_empty() || entity_id.len() > MAX_ENTITY_ID_LEN {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Event {} entity_id must be between 1 and {} characters",
                event_id, MAX_ENTITY_ID_LEN
            ),
        ));
    }
    if event_type.is_empty() || event_type.len() > MAX_EVENT_TYPE_LEN {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Event {} event_type must be between 1 and {} characters",
                event_id, MAX_EVENT_TYPE_LEN
            ),
        ));
    }
    Ok(())
}

fn enforce_legacy_limits(
    limits: &RequestLimits,
    events: &[EventEnvelope],
) -> Result<(), (StatusCode, String)> {
    if events.is_empty() {
        return Ok(());
    }

    enforce_batch_limit(limits, events.len())?;

    for event in events {
        enforce_string_field_limits(
            event.event_id,
            event.entity_type.as_str(),
            &event.entity_id,
            event.event_type.as_str(),
        )?;

        let payload_len = serde_json::to_vec(&event.payload)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Event {} payload serialization failed: {}",
                        event.event_id, e
                    ),
                )
            })?
            .len();
        enforce_payload_limit(limits, event.event_id, payload_len)?;
    }

    Ok(())
}

fn enforce_ves_limits(
    limits: &RequestLimits,
    events: &[VesEventEnvelope],
) -> Result<(), (StatusCode, String)> {
    if events.is_empty() {
        return Ok(());
    }

    enforce_batch_limit(limits, events.len())?;

    for event in events {
        enforce_string_field_limits(
            event.event_id,
            event.entity_type.as_str(),
            &event.entity_id,
            event.event_type.as_str(),
        )?;

        let payload_bytes = if event.is_plaintext() {
            let payload = event.payload.as_ref().ok_or((
                StatusCode::BAD_REQUEST,
                format!(
                    "Event {} missing payload for plaintext payload_kind",
                    event.event_id
                ),
            ))?;
            serde_json::to_vec(payload)
        } else if event.is_encrypted() {
            let payload = event.payload_encrypted.as_ref().ok_or((
                StatusCode::BAD_REQUEST,
                format!(
                    "Event {} missing payload_encrypted for encrypted payload_kind",
                    event.event_id
                ),
            ))?;
            serde_json::to_vec(payload)
        } else {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Event {} has unsupported payload_kind", event.event_id),
            ));
        };

        let payload_bytes = payload_bytes.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!(
                    "Event {} payload serialization failed: {}",
                    event.event_id, e
                ),
            )
        })?;

        enforce_payload_limit(limits, event.event_id, payload_bytes.len())?;
    }

    Ok(())
}

fn ensure_legacy_source_agents_match_request_agent(
    events: &[EventEnvelope],
    request_agent_id: Uuid,
) -> Result<(), (StatusCode, String)> {
    for event in events {
        if event.source_agent.0 != request_agent_id {
            return Err((
                StatusCode::BAD_REQUEST,
                "event source_agent must match request agent_id".to_string(),
            ));
        }
    }

    Ok(())
}

fn ensure_ves_source_agents_match_request_agent(
    events: &[VesEventEnvelope],
    request_agent_id: Uuid,
) -> Result<(), (StatusCode, String)> {
    for event in events {
        if event.source_agent_id.0 != request_agent_id {
            return Err((
                StatusCode::BAD_REQUEST,
                "event source_agent_id must match request agent_id".to_string(),
            ));
        }
    }

    Ok(())
}

/// POST /api/v1/events/ingest - Ingest events (legacy API).
#[instrument(skip(state, auth, request), fields(
    event_count = request.events.len(),
    agent_id = %request.agent_id
))]
pub async fn ingest_events(
    State(state): State<AppState>,
    Extension(AuthContextExt(auth)): Extension<AuthContextExt>,
    Json(request): Json<IngestRequest>,
) -> Result<Json<IngestResponse>, ApiError> {
    let _timer = TimerGuard::new(state.metrics.clone(), metric_names::INGEST_LATENCY);
    info!("Ingesting {} events via legacy API", request.events.len());
    state
        .metrics
        .observe_histogram(metric_names::EVENTS_PER_BATCH, request.events.len() as f64)
        .await;
    // Require tenant/store consistency and authorization.
    let (tenant_id, store_id) = request
        .events
        .first()
        .map(|e| (e.tenant_id.0, e.store_id.0))
        .unwrap_or((Uuid::nil(), Uuid::nil()));

    if !request.events.is_empty() {
        for e in &request.events {
            if e.tenant_id.0 != tenant_id || e.store_id.0 != store_id {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "All events in a batch must share the same tenant_id and store_id".to_string(),
                )
                    .into());
            }
        }

        // If auth is scoped to an agent, require it matches the request agent_id.
        if let Some(agent_id) = auth.agent_id {
            if agent_id != request.agent_id {
                return Err((StatusCode::FORBIDDEN, "Agent mismatch".to_string()).into());
            }
        }

        ensure_legacy_source_agents_match_request_agent(&request.events, request.agent_id)?;

        ensure_write(&auth, tenant_id, store_id)?;
    }

    enforce_legacy_limits(&state.request_limits, &request.events)?;

    // Perform schema validation before sequencing
    let (valid_events, schema_rejections) = validate_events_against_schemas(
        state.schema_store.as_ref(),
        state.schema_validation_mode,
        request.events,
    )
    .await;
    if !schema_rejections.is_empty() {
        state
            .metrics
            .add_counter(
                metric_names::SCHEMA_VALIDATION_ERRORS,
                schema_rejections.len() as u64,
            )
            .await;
        state
            .metrics
            .add_counter(
                metric_names::EVENTS_REJECTED,
                schema_rejections.len() as u64,
            )
            .await;
    }

    // If all events were rejected by schema validation, return early
    if valid_events.is_empty() && !schema_rejections.is_empty() {
        let head = match state
            .sequencer
            .head(
                &TenantId::from_uuid(tenant_id),
                &crate::domain::StoreId::from_uuid(store_id),
            )
            .await
        {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to read head sequence: {}", e);
                0
            }
        };

        let rejections: Vec<RejectionInfo> = schema_rejections
            .iter()
            .map(|r| RejectionInfo {
                event_id: r.event_id,
                reason: format!("{:?}", r.reason),
                message: r.message.clone(),
            })
            .collect();

        return Ok(Json(IngestResponse {
            batch_id: Uuid::new_v4(),
            events_accepted: 0,
            events_rejected: schema_rejections.len() as u32,
            assigned_sequence_start: None,
            assigned_sequence_end: None,
            head_sequence: head,
            rejections,
        }));
    }

    let batch = EventBatch::new(AgentId::from_uuid(request.agent_id), valid_events);

    match state.sequencer.ingest(batch).await {
        Ok(receipt) => {
            state
                .metrics
                .add_counter(
                    metric_names::EVENTS_INGESTED,
                    receipt.events_accepted as u64,
                )
                .await;
            state
                .metrics
                .add_counter(
                    metric_names::EVENTS_SEQUENCED,
                    receipt.events_accepted as u64,
                )
                .await;
            // Combine schema rejections with sequencer rejections
            let mut all_rejections: Vec<RejectionInfo> = schema_rejections
                .iter()
                .map(|r| RejectionInfo {
                    event_id: r.event_id,
                    reason: format!("{:?}", r.reason),
                    message: r.message.clone(),
                })
                .collect();

            all_rejections.extend(receipt.events_rejected.iter().map(|r| RejectionInfo {
                event_id: r.event_id,
                reason: format!("{:?}", r.reason),
                message: r.message.clone(),
            }));
            if !receipt.events_rejected.is_empty() {
                state
                    .metrics
                    .add_counter(
                        metric_names::EVENTS_REJECTED,
                        receipt.events_rejected.len() as u64,
                    )
                    .await;
            }

            Ok(Json(IngestResponse {
                batch_id: receipt.batch_id,
                events_accepted: receipt.events_accepted,
                events_rejected: all_rejections.len() as u32,
                assigned_sequence_start: receipt.assigned_sequence_start,
                assigned_sequence_end: receipt.assigned_sequence_end,
                head_sequence: receipt.head_sequence,
                rejections: all_rejections,
            }))
        }
        Err(e) => {
            state
                .metrics
                .inc_counter(metric_names::DATABASE_ERRORS)
                .await;
            Err(map_sequencer_error(e).into())
        }
    }
}

/// POST /api/v1/ves/events/ingest - Ingest VES events with signature verification.
#[instrument(skip(state, auth, request), fields(
    event_count = request.events.len(),
    agent_id = %request.agent_id
))]
pub async fn ingest_ves_events(
    State(state): State<AppState>,
    Extension(AuthContextExt(auth)): Extension<AuthContextExt>,
    Json(request): Json<VesIngestRequest>,
) -> Result<Json<VesIngestResponse>, ApiError> {
    let _timer = TimerGuard::new(state.metrics.clone(), metric_names::INGEST_LATENCY);
    info!("Ingesting {} VES events", request.events.len());
    state
        .metrics
        .observe_histogram(metric_names::EVENTS_PER_BATCH, request.events.len() as f64)
        .await;
    state
        .metrics
        .add_counter(
            metric_names::VES_EVENTS_RECEIVED,
            request.events.len() as u64,
        )
        .await;

    if request.events.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "events must not be empty".to_string(),
        )
            .into());
    }

    let first = &request.events[0];
    let tenant_id = first.tenant_id.0;
    let store_id = first.store_id.0;

    for e in &request.events {
        if e.tenant_id.0 != tenant_id || e.store_id.0 != store_id {
            return Err((
                StatusCode::BAD_REQUEST,
                "All events in a batch must share the same tenantId and storeId".to_string(),
            )
                .into());
        }
    }

    // If auth is scoped to an agent, require it matches the request.
    if let Some(agent_id) = auth.agent_id {
        if agent_id != request.agent_id {
            return Err((StatusCode::FORBIDDEN, "Agent mismatch".to_string()).into());
        }
    }

    ensure_ves_source_agents_match_request_agent(&request.events, request.agent_id)?;

    ensure_write(&auth, tenant_id, store_id)?;

    enforce_ves_limits(&state.request_limits, &request.events)?;

    let (valid_events, schema_rejections) = validate_ves_events_against_schemas(
        state.schema_store.as_ref(),
        state.schema_validation_mode,
        request.events,
    )
    .await;
    if !schema_rejections.is_empty() {
        state
            .metrics
            .add_counter(
                metric_names::SCHEMA_VALIDATION_ERRORS,
                schema_rejections.len() as u64,
            )
            .await;
        state
            .metrics
            .add_counter(
                metric_names::EVENTS_REJECTED,
                schema_rejections.len() as u64,
            )
            .await;
    }

    if valid_events.is_empty() && !schema_rejections.is_empty() {
        let head = match state
            .ves_sequencer
            .head(
                &TenantId::from_uuid(tenant_id),
                &StoreId::from_uuid(store_id),
            )
            .await
        {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to read VES head sequence: {}", e);
                0
            }
        };

        return Ok(Json(VesIngestResponse {
            batch_id: Uuid::new_v4(),
            events_accepted: 0,
            events_rejected: schema_rejections.len() as u32,
            sequence_start: None,
            sequence_end: None,
            head_sequence: head,
            rejections: schema_rejections,
            receipts: Vec::new(),
        }));
    }

    match state.ves_sequencer.ingest(valid_events).await {
        Ok(receipt) => {
            state
                .metrics
                .add_counter(
                    metric_names::EVENTS_INGESTED,
                    receipt.events_accepted as u64,
                )
                .await;
            state
                .metrics
                .add_counter(
                    metric_names::VES_EVENTS_VERIFIED,
                    receipt.events_accepted as u64,
                )
                .await;
            state
                .metrics
                .add_counter(
                    metric_names::EVENTS_SEQUENCED,
                    receipt.events_accepted as u64,
                )
                .await;
            let mut rejections: Vec<RejectionInfo> = schema_rejections;
            rejections.extend(receipt.events_rejected.iter().map(|r| RejectionInfo {
                event_id: r.event_id,
                reason: r.reason.to_string(),
                message: r.message.clone(),
            }));
            if !receipt.events_rejected.is_empty() {
                state
                    .metrics
                    .add_counter(
                        metric_names::EVENTS_REJECTED,
                        receipt.events_rejected.len() as u64,
                    )
                    .await;
            }

            let receipts: Vec<VesReceiptResponse> = receipt
                .receipts
                .iter()
                .map(|r| VesReceiptResponse {
                    sequencer_id: r.sequencer_id,
                    event_id: r.event_id,
                    sequence_number: r.sequence_number,
                    sequenced_at: r.sequenced_at.to_rfc3339(),
                    receipt_hash: hex::encode(r.receipt_hash),
                    signature_alg: r.signature_alg.clone(),
                    sequencer_signature: r
                        .sequencer_signature
                        .as_ref()
                        .map(hex::encode)
                        .unwrap_or_default(),
                    sequencer_key_version: r.sequencer_key_version,
                    receipt_signature_scheme: if r.receipt_signature_scheme != 0 {
                        Some(r.receipt_signature_scheme)
                    } else {
                        None
                    },
                    receipt_signature_bundle: r
                        .receipt_signature_bundle
                        .as_ref()
                        .map(|b| serde_json::to_value(b).unwrap_or_default()),
                })
                .collect();

            Ok(Json(VesIngestResponse {
                batch_id: receipt.batch_id,
                events_accepted: receipt.events_accepted,
                events_rejected: rejections.len() as u32,
                sequence_start: receipt.assigned_sequence_start,
                sequence_end: receipt.assigned_sequence_end,
                head_sequence: receipt.head_sequence,
                rejections,
                receipts,
            }))
        }
        Err(e) => {
            state
                .metrics
                .inc_counter(metric_names::DATABASE_ERRORS)
                .await;
            Err(map_sequencer_error(e).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        base64_url_encode, AgentSigningKey, HpkeParams, PayloadEncrypted, Recipient, NONCE_SIZE,
        TAG_SIZE,
    };
    use crate::domain::{
        AgentId, AgentKeyId, EntityType, EventEnvelope, EventType, PayloadKind, SchemaId,
        SchemaValidationError, SchemaValidationResult, StoreId, TenantId, VesEventEnvelope,
    };
    use crate::infra::{MockSchemaStore, SchemaValidationMode};
    use serde_json::json;

    fn build_plaintext_event(signing_key: &AgentSigningKey) -> VesEventEnvelope {
        VesEventEnvelope::new_plaintext(
            TenantId::new(),
            StoreId::new(),
            AgentId::new(),
            AgentKeyId::default(),
            EntityType::order(),
            "order-123",
            EventType::from(EventType::ORDER_CREATED),
            json!({ "amount": 100 }),
            signing_key,
        )
    }

    fn build_payload_encrypted() -> PayloadEncrypted {
        PayloadEncrypted {
            enc_version: 1,
            aead: "AES-256-GCM".to_string(),
            nonce_b64u: base64_url_encode(&[0u8; NONCE_SIZE]),
            ciphertext_b64u: base64_url_encode(&[1u8]),
            tag_b64u: base64_url_encode(&[2u8; TAG_SIZE]),
            hpke: HpkeParams::default(),
            recipients: vec![Recipient {
                recipient_kid: 1,
                enc_b64u: base64_url_encode(&[3u8; 32]),
                ct_b64u: base64_url_encode(&[4u8; 48]),
                ..Recipient::default()
            }],
            extra: Default::default(),
        }
    }

    fn build_encrypted_event(signing_key: &AgentSigningKey) -> VesEventEnvelope {
        let mut event = build_plaintext_event(signing_key);
        event.payload_kind = PayloadKind::Encrypted;
        event.payload = None;
        event.payload_encrypted = Some(build_payload_encrypted());
        event.payload_plain_hash = [1u8; 32];
        event.payload_cipher_hash = [2u8; 32];
        event
    }

    #[tokio::test]
    async fn validate_ves_schema_enforce_rejects_invalid_payload() {
        let mut schema_store = MockSchemaStore::new();
        schema_store
            .expect_validate()
            .times(1)
            .returning(|_, _, _| {
                Ok(SchemaValidationResult::invalid(
                    SchemaId::new(),
                    1,
                    vec![SchemaValidationError::new("$.amount", "must be >= 0")],
                ))
            });

        let signing_key = AgentSigningKey::generate();
        let event = build_plaintext_event(&signing_key);

        let (valid, rejected) = validate_ves_events_against_schemas(
            &schema_store,
            SchemaValidationMode::Enforce,
            vec![event],
        )
        .await;

        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].reason, "schema_validation");
        assert!(rejected[0].message.contains("$.amount"));
    }

    #[tokio::test]
    async fn validate_ves_schema_warn_accepts_invalid_payload() {
        let mut schema_store = MockSchemaStore::new();
        schema_store
            .expect_validate()
            .times(1)
            .returning(|_, _, _| {
                Ok(SchemaValidationResult::invalid(
                    SchemaId::new(),
                    1,
                    vec![SchemaValidationError::new("$.amount", "must be >= 0")],
                ))
            });

        let signing_key = AgentSigningKey::generate();
        let event = build_plaintext_event(&signing_key);

        let (valid, rejected) = validate_ves_events_against_schemas(
            &schema_store,
            SchemaValidationMode::WarnOnly,
            vec![event],
        )
        .await;

        assert_eq!(valid.len(), 1);
        assert!(rejected.is_empty());
    }

    #[tokio::test]
    async fn validate_ves_schema_required_rejects_missing_schema() {
        let mut schema_store = MockSchemaStore::new();
        schema_store
            .expect_validate()
            .times(1)
            .returning(|_, _, _| Ok(SchemaValidationResult::no_schema()));

        let signing_key = AgentSigningKey::generate();
        let event = build_plaintext_event(&signing_key);

        let (valid, rejected) = validate_ves_events_against_schemas(
            &schema_store,
            SchemaValidationMode::Required,
            vec![event],
        )
        .await;

        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert!(rejected[0]
            .message
            .contains("No schema registered for event type"));
    }

    #[tokio::test]
    async fn validate_ves_schema_required_rejects_missing_schema_for_encrypted() {
        let mut schema_store = MockSchemaStore::new();
        schema_store
            .expect_get_latest()
            .times(1)
            .returning(|_, _| Ok(None));

        let signing_key = AgentSigningKey::generate();
        let event = build_encrypted_event(&signing_key);

        let (valid, rejected) = validate_ves_events_against_schemas(
            &schema_store,
            SchemaValidationMode::Required,
            vec![event],
        )
        .await;

        assert!(valid.is_empty());
        assert_eq!(rejected.len(), 1);
        assert!(rejected[0]
            .message
            .contains("No schema registered for event type"));
    }

    #[tokio::test]
    async fn validate_ves_schema_warn_accepts_missing_schema_for_encrypted() {
        let mut schema_store = MockSchemaStore::new();
        schema_store
            .expect_get_latest()
            .times(1)
            .returning(|_, _| Ok(None));

        let signing_key = AgentSigningKey::generate();
        let event = build_encrypted_event(&signing_key);

        let (valid, rejected) = validate_ves_events_against_schemas(
            &schema_store,
            SchemaValidationMode::WarnOnly,
            vec![event],
        )
        .await;

        assert_eq!(valid.len(), 1);
        assert!(rejected.is_empty());
    }

    #[test]
    fn legacy_source_agent_must_match_request_agent() {
        let request_agent_id = Uuid::new_v4();
        let event = EventEnvelope::new(
            TenantId::new(),
            StoreId::new(),
            EntityType::order(),
            "order-123",
            EventType::from(EventType::ORDER_CREATED),
            json!({ "amount": 100 }),
            AgentId::new(),
        );

        let err = ensure_legacy_source_agents_match_request_agent(&[event], request_agent_id)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("source_agent"));
    }

    #[test]
    fn ves_source_agent_must_match_request_agent() {
        let request_agent_id = Uuid::new_v4();
        let signing_key = AgentSigningKey::generate();
        let event = build_plaintext_event(&signing_key);

        let err =
            ensure_ves_source_agents_match_request_agent(&[event], request_agent_id).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("source_agent_id"));
    }

    #[test]
    fn batch_limit_accepts_up_to_max_and_rejects_over() {
        let limits = RequestLimits {
            max_events_per_batch: 2,
            ..RequestLimits::default()
        };
        assert!(enforce_batch_limit(&limits, 0).is_ok());
        assert!(enforce_batch_limit(&limits, 2).is_ok());
        let err = enforce_batch_limit(&limits, 3).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(err.1.contains("max_events_per_batch"));
    }

    #[test]
    fn payload_limit_accepts_up_to_max_and_rejects_over() {
        let limits = RequestLimits {
            max_event_payload_size: 8,
            ..RequestLimits::default()
        };
        let event_id = Uuid::new_v4();
        assert!(enforce_payload_limit(&limits, event_id, 8).is_ok());
        let err = enforce_payload_limit(&limits, event_id, 9).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(err.1.contains("max_event_payload_size"));
    }

    #[test]
    fn string_field_limits_accept_valid_fields() {
        assert!(
            enforce_string_field_limits(Uuid::new_v4(), "order", "order-123", "order.created")
                .is_ok()
        );
    }

    #[test]
    fn string_field_limits_reject_empty_or_overlong() {
        let err = enforce_string_field_limits(Uuid::new_v4(), "", "order-123", "order.created")
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("entity_type"));

        let err =
            enforce_string_field_limits(Uuid::new_v4(), "order", &"x".repeat(513), "order.created")
                .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("entity_id"));

        let err =
            enforce_string_field_limits(Uuid::new_v4(), "order", "order-123", "").unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("event_type"));
    }

    fn legacy_event_for_agent(agent_id: Uuid) -> EventEnvelope {
        EventEnvelope::new(
            TenantId::new(),
            StoreId::new(),
            EntityType::order(),
            "order-123",
            EventType::from(EventType::ORDER_CREATED),
            json!({ "amount": 100 }),
            AgentId(agent_id),
        )
    }

    #[test]
    fn legacy_limits_accept_empty_and_single_event() {
        let limits = RequestLimits::default();
        assert!(enforce_legacy_limits(&limits, &[]).is_ok());
        let event = legacy_event_for_agent(Uuid::new_v4());
        assert!(enforce_legacy_limits(&limits, &[event]).is_ok());
    }

    #[test]
    fn legacy_limits_reject_over_batch_and_bad_fields() {
        let tight = RequestLimits {
            max_events_per_batch: 2,
            ..RequestLimits::default()
        };
        let events = vec![
            legacy_event_for_agent(Uuid::new_v4()),
            legacy_event_for_agent(Uuid::new_v4()),
            legacy_event_for_agent(Uuid::new_v4()),
        ];
        let err = enforce_legacy_limits(&tight, &events).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);

        let tiny = RequestLimits {
            max_event_payload_size: 1,
            ..RequestLimits::default()
        };
        let err =
            enforce_legacy_limits(&tiny, &[legacy_event_for_agent(Uuid::new_v4())]).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);

        let bad = EventEnvelope::new(
            TenantId::new(),
            StoreId::new(),
            EntityType::order(),
            "",
            EventType::from(EventType::ORDER_CREATED),
            json!({ "amount": 100 }),
            AgentId(Uuid::new_v4()),
        );
        let err = enforce_legacy_limits(&RequestLimits::default(), &[bad]).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn ves_limits_accept_empty_and_plaintext() {
        let limits = RequestLimits::default();
        assert!(enforce_ves_limits(&limits, &[]).is_ok());
        let signing_key = AgentSigningKey::generate();
        let event = build_plaintext_event(&signing_key);
        assert!(enforce_ves_limits(&limits, &[event]).is_ok());
    }

    #[test]
    fn ves_limits_reject_missing_plaintext_payload() {
        let signing_key = AgentSigningKey::generate();
        let mut event = build_plaintext_event(&signing_key);
        event.payload = None;
        let err = enforce_ves_limits(&RequestLimits::default(), &[event]).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("missing payload for plaintext"));
    }

    #[test]
    fn ves_limits_accept_encrypted() {
        let signing_key = AgentSigningKey::generate();
        let event = build_encrypted_event(&signing_key);
        assert!(enforce_ves_limits(&RequestLimits::default(), &[event]).is_ok());
    }

    #[test]
    fn ves_limits_reject_missing_encrypted_payload() {
        let signing_key = AgentSigningKey::generate();
        let mut event = build_encrypted_event(&signing_key);
        event.payload_encrypted = None;
        let err = enforce_ves_limits(&RequestLimits::default(), &[event]).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("missing payload_encrypted"));
    }

    #[test]
    fn ves_limits_reject_over_batch() {
        let signing_key = AgentSigningKey::generate();
        let events = vec![
            build_plaintext_event(&signing_key),
            build_plaintext_event(&signing_key),
        ];
        let tight = RequestLimits {
            max_events_per_batch: 1,
            ..RequestLimits::default()
        };
        let err = enforce_ves_limits(&tight, &events).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn matching_source_agents_are_accepted() {
        let agent_id = Uuid::new_v4();
        let event = legacy_event_for_agent(agent_id);
        assert!(ensure_legacy_source_agents_match_request_agent(&[event], agent_id).is_ok());
        assert!(ensure_legacy_source_agents_match_request_agent(&[], agent_id).is_ok());

        let signing_key = AgentSigningKey::generate();
        let mut ves_event = build_plaintext_event(&signing_key);
        ves_event.source_agent_id = AgentId(agent_id);
        assert!(ensure_ves_source_agents_match_request_agent(&[ves_event], agent_id).is_ok());
        assert!(ensure_ves_source_agents_match_request_agent(&[], agent_id).is_ok());
    }
}
