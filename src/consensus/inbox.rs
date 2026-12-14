//! Clients and peers feed one bounded writer. Dropping a client request cannot
//! cancel a PostgreSQL commit halfway through publishing it to the proposer.
use super::{
    application::State,
    block::{MAX_BODY, MAX_EVENTS},
    signatures::VerifiedSignatures,
    Genesis,
};
use crate::VesEventEnvelope;
use anyhow::{ensure, Result};
use std::{collections::HashSet, sync::Arc};
use tokio::sync::{mpsc, oneshot};

pub(super) const MAX_PENDING: usize = 512;

#[derive(Debug)]
pub(super) enum AdmissionError {
    Invalid(String),
    Conflict,
    Full,
    Unavailable,
}

pub(super) enum Submission {
    Events {
        events: Vec<VesEventEnvelope>,
        reply: oneshot::Sender<Result<bool, AdmissionError>>,
    },
    Membership {
        change: super::membership::Change,
        reply: oneshot::Sender<Result<(), AdmissionError>>,
    },
}

#[derive(Clone)]
pub(super) struct Inbox {
    genesis: Arc<Genesis>,
    verified: Option<Arc<VerifiedSignatures>>,
    tx: mpsc::Sender<Submission>,
}

impl Inbox {
    pub fn channel(
        genesis: Arc<Genesis>,
        verified: Option<Arc<VerifiedSignatures>>,
    ) -> (Self, mpsc::Receiver<Submission>) {
        let (tx, rx) = mpsc::channel(16);
        (
            Self {
                genesis,
                verified,
                tx,
            },
            rx,
        )
    }

    fn reserve(&self) -> Result<mpsc::Permit<'_, Submission>, AdmissionError> {
        self.tx.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => AdmissionError::Full,
            mpsc::error::TrySendError::Closed(_) => AdmissionError::Unavailable,
        })
    }

    pub async fn membership(
        &self,
        change: super::membership::Change,
    ) -> Result<(), AdmissionError> {
        let slot = self.reserve()?;
        let genesis = self.genesis.clone();
        let change = tokio::task::spawn_blocking(move || {
            change.quorum(&genesis, change.request.epoch)?;
            Ok::<_, anyhow::Error>(change)
        })
        .await
        .map_err(|_| AdmissionError::Unavailable)?
        .map_err(|e| AdmissionError::Invalid(e.to_string()))?;
        let (reply, response) = oneshot::channel();
        slot.send(Submission::Membership { change, reply });
        response.await.map_err(|_| AdmissionError::Unavailable)?
    }

    pub async fn submit(&self, events: Vec<VesEventEnvelope>) -> Result<bool, AdmissionError> {
        Ok(self.submit_timed(events).await?.0)
    }

    pub(super) async fn submit_timed(
        &self,
        events: Vec<VesEventEnvelope>,
    ) -> Result<(bool, std::time::Duration), AdmissionError> {
        let slot = self.reserve()?;
        let genesis = self.genesis.clone();
        let verified = self.verified.clone();
        let events = tokio::task::spawn_blocking(move || {
            validate_with_cache(&genesis, &events, verified.as_deref())?;
            Ok::<_, anyhow::Error>(events)
        })
        .await
        .map_err(|_| AdmissionError::Unavailable)?
        .map_err(|e| AdmissionError::Invalid(e.to_string()))?;
        let (reply, response) = oneshot::channel();
        let queued = std::time::Instant::now();
        slot.send(Submission::Events { events, reply });
        let done = response.await.map_err(|_| AdmissionError::Unavailable)??;
        Ok((done, queued.elapsed()))
    }
}

pub(super) fn validate_batch(genesis: &Genesis, events: &[VesEventEnvelope]) -> Result<()> {
    validate_with_cache(genesis, events, None)
}

fn validate_with_cache(
    genesis: &Genesis,
    events: &[VesEventEnvelope],
    verified: Option<&VerifiedSignatures>,
) -> Result<()> {
    ensure!(
        !events.is_empty() && events.len() <= MAX_EVENTS,
        "invalid batch size"
    );
    ensure!(
        serde_json::to_vec(events)?.len() <= MAX_BODY,
        "batch too large"
    );
    let mut ids = HashSet::new();
    let first = &events[0];
    for event in events {
        ensure!(
            event.tenant_id == first.tenant_id
                && event.store_id == first.store_id
                && event.source_agent_id == first.source_agent_id,
            "mixed batch scope"
        );
        ensure!(ids.insert(event.event_id), "duplicate event ID in batch");
        genesis.validated_hash(event, verified)?;
    }
    Ok(())
}

impl State {
    /// Only the writer calls this. No changes become visible until the
    /// entire batch has passed collision checks and is durable.
    pub fn stage(
        &self,
        events: Vec<VesEventEnvelope>,
    ) -> Result<(bool, Vec<VesEventEnvelope>), AdmissionError> {
        let mut new = Vec::new();
        let mut finalized = true;
        for event in events {
            if let Some(hash) = self.ledger.event_hash(event.event_id).map_err(|error| {
                tracing::error!(%error, "cannot check event index");
                AdmissionError::Unavailable
            })? {
                if hash != event.compute_signing_hash() {
                    return Err(AdmissionError::Conflict);
                }
                continue;
            }
            finalized = false;
            if let Some(queued) = self.pending.iter().find(|e| e.event_id == event.event_id) {
                if queued.compute_signing_hash() != event.compute_signing_hash() {
                    return Err(AdmissionError::Conflict);
                }
            } else {
                new.push(event);
            }
        }
        if self.pending.len() + new.len() > MAX_PENDING {
            return Err(AdmissionError::Full);
        }
        Ok((finalized, new))
    }

    /// Retry a rotating slice so a validator coming back online also learns
    /// submissions made during a partition. Honor the original scope limits.
    pub fn relay_batch(&self, offset: &mut usize) -> Result<Option<Vec<u8>>> {
        if self.pending.is_empty() {
            *offset = 0;
            return Ok(None);
        }
        *offset %= self.pending.len();
        let first = &self.pending[*offset];
        let mut size = 2;
        let mut batch = Vec::new();
        for e in self.pending.iter().skip(*offset).take(MAX_EVENTS) {
            if (e.tenant_id, e.store_id, e.source_agent_id)
                != (first.tenant_id, first.store_id, first.source_agent_id)
            {
                break;
            }
            size += serde_json::to_vec(e)?.len() + usize::from(!batch.is_empty());
            if size > MAX_BODY {
                break;
            }
            batch.push(e);
        }
        ensure!(!batch.is_empty(), "oversized queued event");
        *offset += batch.len();
        Ok(Some(serde_json::to_vec(&batch)?))
    }
}
