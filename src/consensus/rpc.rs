//! Validator control API. Submission is explicitly pending until Marshal delivers.
use super::Scheme;
use super::{
    application::App,
    block::{Proof, VesBlock, MAX_BODY},
    checkpoint::Control,
    inbox::{AdmissionError, Inbox, MAX_PENDING},
    replication::{Client, ReplicationRequest, MAX_REQUEST},
    snapshot::Anchor,
    store::Store,
    BatchProof, EpochProof, Header, Outcome, StreamUpdate,
};
use crate::{api::types::VesIngestRequest, infra::ves_commitment::merkle, VesEventEnvelope};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use commonware_codec::Encode;
use commonware_consensus::{
    marshal::{core::Mailbox, standard::Standard},
    types::Height,
};
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Arc};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Clone)]
struct Api {
    app: App,
    peer_settings: super::timing::PeerSettings,
    store: Arc<Store>,
    marshal: Mailbox<Scheme, Standard<VesBlock>>,
    admission: Admission,
    checkpoint: Control,
    restored: Option<Arc<Anchor>>,
}

#[derive(Clone)]
pub(super) struct Admission {
    pub relay: mpsc::Sender<Vec<u8>>,
    pub inbox: Inbox,
    pub replication: Client,
}

pub(super) fn router(
    app: App,
    store: Arc<Store>,
    marshal: Mailbox<Scheme, Standard<VesBlock>>,
    admission: Admission,
    checkpoint: Control,
    restored: Option<Arc<Anchor>>,
    peer_settings: super::timing::PeerSettings,
) -> Router {
    Router::new()
        .route("/v1/head", get(head))
        .route("/v1/status", get(status))
        .route("/v1/finality", get(certified_tip))
        .route("/v1/epochs/:epoch", get(epoch_proof))
        .route("/v1/checkpoint", post(checkpoint_now))
        .route("/v1/compliance/:id", get(compliance))
        .route("/v1/anchors/:id", get(anchor_status))
        .route("/v1/commitments/:id", get(commitment))
        .route("/v1/events", post(submit))
        .route("/v1/membership", get(roster).post(membership))
        .route("/v1/batches", post(submit_batch))
        .route("/v1/receipts", get(receipts))
        .route("/v1/receipts/:id", get(receipt))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .route(
            "/v1/replicate",
            post(replicate).layer(DefaultBodyLimit::max(MAX_REQUEST)),
        )
        .with_state(Api {
            app,
            peer_settings,
            store,
            marshal,
            admission,
            checkpoint,
            restored,
        })
}

async fn head(State(api): State<Api>) -> Json<Header> {
    Json(api.app.state.read().await.tip.clone())
}

async fn checkpoint_now(State(api): State<Api>) -> Result<Json<Value>, StatusCode> {
    let height = api.checkpoint.force().await.map_err(|error| {
        tracing::warn!(%error,"cannot create checkpoint");
        StatusCode::SERVICE_UNAVAILABLE
    })?;
    Ok(Json(json!({"height":height})))
}

async fn status(State(api): State<Api>) -> Json<Value> {
    let state = api.app.state.read().await;
    Json(json!({
        "network":hex::encode(state.tip.network),
        "simplex":api.app.profile.status(),
        "peerTransport":api.peer_settings,
        "votingEpoch":api.app.genesis.epoch(state.tip.height.saturating_add(1)).get(),
        "committee":api.app.registry.status(),
        "pendingChange":state.change.as_ref().map(|v| &v.request),
        "lastChange": state.ledger.membership.changes.last(),
        "restoredHeight":api.restored.as_ref().map(|anchor| anchor.header.height),
        "archivedThrough":api.store.history.through,
        "height":state.tip.height,
        "pending":state.pending.len(),
        "executionIndex":state.ledger.index_status(),
        "capacity":MAX_PENDING,
        "checkpointHeight":api.checkpoint.latest.load(std::sync::atomic::Ordering::Relaxed),
        "loadedCheckpointHeight":api.checkpoint.loaded,
        "recovery":api.checkpoint.recovery,
    }))
}

type Submission = Result<(StatusCode, Json<Value>), (StatusCode, String)>;

async fn roster(State(api): State<Api>) -> Result<Json<Value>, StatusCode> {
    let genesis = &api.app.genesis;
    if !genesis.rotation.as_ref().is_some_and(|r| r.governed) {
        return Err(StatusCode::NOT_FOUND);
    }
    // Use one snapshot of the durable projection. The asynchronous
    // registry may already be installing the next signing scheme.
    let state = api.app.state.read().await;
    let epoch = genesis.epoch(state.tip.height.saturating_add(1));
    let history = &state.ledger.membership;
    let roster =
        super::epoch::Schedule::roster_at(genesis, history, epoch).map_err(storage_error)?;
    let next = history
        .changes
        .last()
        .map(|change| change.activation())
        .transpose()
        .map_err(storage_error)?
        .unwrap_or(0)
        .max(epoch.get());
    Ok(Json(json!({
        "network":hex::encode(state.tip.network),
        "height":state.tip.height,
        "votingEpoch":epoch.get(),
        "voters":history.voters(genesis),
        "roster":roster,
        "threshold":super::membership::threshold(genesis),
        "nextEligibleEpoch":next,
        "pendingChange":state.change.as_ref().map(|c| &c.request),
        "lastChange":history.changes.last(),
    })))
}

fn submission_error(e: AdmissionError, conflict: &str) -> (StatusCode, String) {
    match e {
        AdmissionError::Invalid(reason) => (StatusCode::UNPROCESSABLE_ENTITY, reason),
        AdmissionError::Conflict => (StatusCode::CONFLICT, conflict.into()),
        AdmissionError::Full => (StatusCode::TOO_MANY_REQUESTS, "admission queue full".into()),
        AdmissionError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "admission unavailable".into(),
        ),
    }
}

async fn membership(
    State(api): State<Api>,
    Json(change): Json<super::membership::Change>,
) -> Submission {
    let bytes =
        serde_json::to_vec(&change).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let activation = change
        .request
        .activation()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let epoch = change.request.epoch;
    api.admission
        .inbox
        .membership(change)
        .await
        .map_err(|e| submission_error(e, "another membership change is pending"))?;
    let _ = api.admission.relay.try_send(bytes);
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"status":"pending","boundaryEpoch":epoch+1,"activationEpoch":activation})),
    ))
}

async fn submit(State(api): State<Api>, Json(event): Json<VesEventEnvelope>) -> Submission {
    let id = event.event_id;
    enqueue(api, vec![event], json!({"eventId":id})).await
}

async fn replicate(
    State(api): State<Api>,
    Json(request): Json<ReplicationRequest>,
) -> Result<Response, (StatusCode, String)> {
    let height = api.app.state.read().await.tip.height;
    let epoch = api.app.genesis.epoch(height.saturating_add(1)).get();
    if request.epoch != epoch {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "wrong voting epoch".into(),
        ));
    }
    let boundary = if epoch > 0 {
        let Json(proof) = epoch_proof(State(api.clone()), Path(epoch))
            .await
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "epoch proof unavailable".into(),
                )
            })?;
        Some(proof)
    } else {
        None
    };
    let (proof, [validation, writer, quorum]) = api
        .admission
        .replication
        .replicate(&api.app, &api.admission.inbox, request, boundary)
        .await
        .map_err(|err| match err {
            AdmissionError::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "quorum unavailable, events may already be stored".into(),
            ),
            err => submission_error(err, "event ID collision"),
        })?;
    // This unauthenticated diagnostic is outside the signed proof. A client
    // must verify the proof independently even if the header is absent.
    let timings = format!(
        "{},{},{}",
        validation.as_micros(),
        writer.as_micros(),
        quorum.as_micros()
    );
    Ok((
        StatusCode::ACCEPTED,
        [(super::replication::ADMISSION_TIMING, timings)],
        Json(proof),
    )
        .into_response())
}

async fn submit_batch(State(api): State<Api>, Json(batch): Json<VesIngestRequest>) -> Submission {
    if batch
        .events
        .iter()
        .any(|e| e.source_agent_id.0 != batch.agent_id)
    {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "agent mismatch".into()));
    }
    let ids = batch.events.iter().map(|e| e.event_id).collect::<Vec<_>>();
    enqueue(api, batch.events, json!({"eventIds":ids})).await
}

async fn enqueue(api: Api, events: Vec<VesEventEnvelope>, mut response: Value) -> Submission {
    let wire = serde_json::to_vec(&events).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if wire.len() > MAX_BODY {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "encoded batch too large".into(),
        ));
    }
    let done = api
        .admission
        .inbox
        .submit(events)
        .await
        .map_err(|e| submission_error(e, "event ID collision"))?;
    let (code, status) = if done {
        (StatusCode::OK, "finalized")
    } else {
        // If the relay is busy the events stay eligible for this node's next proposal.
        let _ = api.admission.relay.try_send(wire);
        (StatusCode::ACCEPTED, "pending")
    };
    response["status"] = json!(status);
    Ok((code, Json(response)))
}

fn storage_error(e: anyhow::Error) -> StatusCode {
    tracing::error!(error=%e,"reading finalized ledger");
    StatusCode::INTERNAL_SERVER_ERROR
}

pub(super) const MAX_RECEIPTS: usize = 32;
pub(super) const AWAITING_CERTIFICATE: &str = "x-ves-awaiting-certificate";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReceiptQuery {
    ids: String,
    #[serde(default)]
    wait_ms: u64,
}

impl ReceiptQuery {
    fn parse(&self) -> Result<HashSet<Uuid>, StatusCode> {
        if self.wait_ms > 500 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut ids = HashSet::new();
        for value in self.ids.split(',') {
            let id = value.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
            if ids.len() == MAX_RECEIPTS || !ids.insert(id) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(ids)
    }
}

async fn receipts(
    State(api): State<Api>,
    Query(query): Query<ReceiptQuery>,
) -> Result<Response, StatusCode> {
    let ids = query.parse()?;
    if query.wait_ms > 0 {
        // Wait without holding a SQL connection or state lock. The durable
        // ledger is a readiness hint. Proofs still come from finalized rows.
        let ready = async {
            loop {
                let delivered = api.app.delivered.notified();
                tokio::pin!(delivered);
                delivered.as_mut().enable();
                let index = {
                    let state = api.app.state.read().await;
                    if ids.iter().any(|id| state.ledger.seen.contains_key(id)) {
                        return;
                    }
                    state.ledger.index.as_ref().map(|_| state.ledger.clone())
                };
                if let Some(ledger) = index {
                    let requested = ids.clone();
                    // On an index error, fall through to the authoritative
                    // SQL lookup rather than reporting an absent receipt.
                    if tokio::task::spawn_blocking(move || {
                        requested
                            .into_iter()
                            .any(|id| !matches!(ledger.event_hash(id), Ok(None)))
                    })
                    .await
                    .unwrap_or(true)
                    {
                        return;
                    }
                }
                delivered.await;
            }
        };
        let wait = std::time::Duration::from_millis(query.wait_ms);
        if tokio::time::timeout(wait, ready).await.is_err() {
            return Ok(Json(Vec::<Proof>::new()).into_response());
        }
    }
    let (proofs, waiting) = lookup(&api, ids, true).await?;
    let mut response = Json(proofs).into_response();
    if waiting {
        // Diagnostic only. A committed row may still be waiting for its
        // descendant's certificate. Never return a proof without one.
        response.headers_mut().insert(
            AWAITING_CERTIFICATE,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    Ok(response)
}

async fn receipt(State(api): State<Api>, Path(id): Path<Uuid>) -> Result<Json<Proof>, StatusCode> {
    lookup(&api, HashSet::from([id]), false)
        .await?
        .0
        .pop()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

// One lookup for the requested IDs, then one Merkle tree and finalization
// per distinct block. A group can span blocks with different delivery times.
async fn lookup(
    api: &Api,
    mut ids: HashSet<Uuid>,
    partial: bool,
) -> Result<(Vec<Proof>, bool), StatusCode> {
    let requested = ids.iter().copied().collect::<Vec<_>>();
    let heights = api
        .store
        .outcome_heights(&requested)
        .await
        .map_err(storage_error)?;
    let mut proofs = Vec::with_capacity(ids.len());
    let mut waiting = false;
    for height in heights {
        let (headers, certificate) = match finality(api, height).await {
            Err(StatusCode::SERVICE_UNAVAILABLE) if partial => {
                waiting = true;
                continue;
            }
            result => result?,
        };
        let outcomes = api.store.outcomes_at(height).await.map_err(storage_error)?;
        let indices = outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| ids.remove(&outcome.event_id).then_some(index))
            .collect::<Vec<_>>();
        let leaves: Vec<_> = outcomes.iter().map(Outcome::leaf).collect();
        let paths =
            merkle::prove_inclusions(&indices, &leaves).map_err(|e| storage_error(e.into()))?;
        for inclusion in paths {
            proofs.push(Proof {
                outcome: outcomes[inclusion.leaf_index].clone(),
                inclusion,
                headers: headers.clone(),
                certificate: certificate.clone(),
            });
        }
    }
    Ok((proofs, waiting))
}

async fn certificate(api: &Api, height: u64) -> Option<String> {
    if let Some(anchor) = &api.restored {
        if anchor.header.height == height {
            return Some(anchor.certificate.clone());
        }
    }
    api.marshal
        .get_finalization(Height::new(height))
        .await
        .map(|cert| hex::encode(cert.encode()))
}

async fn certified_tip(State(api): State<Api>) -> Result<Json<Anchor>, StatusCode> {
    let tip = api.app.state.read().await.tip.height;
    // A delivered block may be an implicitly finalized ancestor. Bound the
    // lookup while the projection catches up to the next direct certificate.
    for height in (1..=tip).rev().take(128) {
        if let Some(certificate) = certificate(&api, height).await {
            let header = api.store.header(height).await.map_err(storage_error)?;
            return Ok(Json(Anchor {
                header,
                certificate,
            }));
        }
    }
    Err(StatusCode::SERVICE_UNAVAILABLE)
}

async fn epoch_proof(
    State(api): State<Api>,
    Path(epoch): Path<u64>,
) -> Result<Json<EpochProof>, StatusCode> {
    let height =
        EpochProof::height(&api.app.genesis, epoch).map_err(|_| StatusCode::BAD_REQUEST)?;
    if height > api.app.state.read().await.tip.height {
        return Err(StatusCode::NOT_FOUND);
    }
    let (headers, certificate) = finality(&api, height).await?;
    let block = api.store.block(height).await.map_err(storage_error)?;
    Ok(Json(
        EpochProof::new(&block, headers, certificate).map_err(storage_error)?,
    ))
}

async fn finality(api: &Api, height: u64) -> Result<(Vec<Header>, String), StatusCode> {
    let mut headers = Vec::new();
    let tip = api.app.state.read().await.tip.height;
    for h in height..=tip {
        headers.push(api.store.header(h).await.map_err(storage_error)?);
        if let Some(cert) = certificate(api, h).await {
            return Ok((headers, cert));
        }
    }
    // An implicitly finalized ancestor can be delivered before its descendant.
    Err(StatusCode::SERVICE_UNAVAILABLE)
}

/// Local job metadata only. Neither a proof opening nor a private error
/// containing the event amount should be returned to HTTP clients.
async fn compliance(
    State(api): State<Api>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, StatusCode> {
    let jobs = sqlx::query_as::<_, (Vec<u8>, String, i32)>(
        "SELECT j.policy_hash,j.status,j.attempts FROM ves_proof_jobs j
         WHERE j.event_id=$1 ORDER BY j.policy_hash LIMIT 64",
    )
    .bind(id)
    .fetch_all(&api.store.pool)
    .await
    .map_err(|error| storage_error(error.into()))?;
    let jobs = jobs
        .into_iter()
        .map(|(hash, status, attempts)| {
            json!({
                "policyHash":hex::encode(hash),"status":status,"attempts":attempts,
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({"eventId":id, "jobs":jobs})))
}

/// Local L2 observations are deliberately separate from the Simplex proof.
async fn anchor_status(
    State(api): State<Api>,
    Path(event_id): Path<Uuid>,
) -> Result<Json<Value>, StatusCode> {
    let record = sqlx::query_scalar::<_,Value>(
        "SELECT json_build_object('batchId',c.batch_id,'chainId',c.chain_id,
                  'transactionHash',encode(c.chain_tx_hash,'hex'),'blockNumber',c.chain_block_number,
                  'anchoredAt',c.anchored_at)
         FROM ves_events e JOIN ves_commitments c USING(tenant_id,store_id)
         WHERE e.event_id=$1 AND e.sequence_number BETWEEN c.sequence_start AND c.sequence_end"
    ).bind(event_id).fetch_optional(&api.store.pool).await.map_err(|e|storage_error(e.into()))?;
    Ok(Json(record.ok_or(StatusCode::NOT_FOUND)?))
}

async fn commitment(
    State(api): State<Api>,
    Path(id): Path<Uuid>,
) -> Result<Json<BatchProof>, StatusCode> {
    let pool = &api.store.pool;
    let batch = crate::infra::PgVesCommitmentEngine::new(pool.clone())
        .get_commitment(id)
        .await
        .map_err(|e| storage_error(e.into()))?
        .ok_or(StatusCode::NOT_FOUND)?;
    let height: i64 = sqlx::query_scalar(
        "SELECT o.height FROM ves_events e JOIN ves_consensus_outcomes o USING(event_id)
         WHERE e.tenant_id=$1 AND e.store_id=$2 AND e.sequence_number=$3",
    )
    .bind(batch.tenant_id.0)
    .bind(batch.store_id.0)
    .bind(batch.sequence_range.1 as i64)
    .fetch_one(pool)
    .await
    .map_err(|e| storage_error(e.into()))?;
    // Exactly one last accepted event per touched stream. UUID byte ordering
    // agrees with the BTreeMap order used by the deterministic transition.
    let roots = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT c.new_state_root FROM ves_consensus_outcomes o
         JOIN ves_events e USING(event_id)
         JOIN ves_commitments c USING(tenant_id,store_id)
         WHERE o.height=$1 AND e.sequence_number=c.sequence_end
         ORDER BY c.tenant_id,c.store_id LIMIT $2",
    )
    .bind(height)
    .bind(super::block::MAX_EVENTS as i64 + 1)
    .fetch_all(pool)
    .await
    .map_err(|e| storage_error(e.into()))?
    .into_iter()
    .map(|bytes| {
        bytes
            .try_into()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    })
    .collect::<Result<Vec<_>, _>>()?;
    let height = u64::try_from(height).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let previous = api
        .store
        .header(
            height
                .checked_sub(1)
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
        )
        .await
        .map_err(storage_error)?;
    let (headers, certificate) = finality(&api, height).await?;
    Ok(Json(BatchProof {
        batch: StreamUpdate::from(&batch),
        previous,
        roots,
        headers,
        certificate,
    }))
}
