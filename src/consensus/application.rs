use super::Scheme;
use super::{
    block::{VesBlock, MAX_BODY, MAX_EVENTS},
    execution::{Ledger, Transition},
    inbox::{AdmissionError, Submission},
    store::Store,
    Genesis, Header,
};
use crate::VesEventEnvelope;
use anyhow::{ensure, Result};
use commonware_actor::Feedback;
use commonware_consensus::{
    marshal::{ancestry::Ancestry, Update},
    simplex::types::Context,
    Application, Reporter,
};
use commonware_cryptography::{ed25519::PublicKey, sha256::Digest, Digested};
use commonware_parallel::Sequential;
use commonware_runtime::tokio::Context as Runtime;
use commonware_utils::Acknowledgement;
use futures::StreamExt;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{mpsc, Notify, RwLock};

pub(super) const IDLE_INTERVAL: Duration = Duration::from_millis(350);

pub(super) struct State {
    pub tip: Header,
    pub last_advance: Option<std::time::Instant>,
    pub ledger: Ledger,
    pub pending: VecDeque<VesEventEnvelope>,
    pub change: Option<super::membership::Change>,
}

#[derive(Clone)]
pub(super) struct App {
    pub genesis: Arc<Genesis>,
    pub profile: super::SimplexProfile,
    pub highest_tip: Arc<AtomicU64>,
    pub peers: Option<Arc<super::discovery::CertifiedPeers>>,
    pub registry: super::epoch::Registry,
    pub state: Arc<RwLock<State>>,
    pub queued: Arc<Notify>,
    pub delivered: Arc<Notify>,
}

impl App {
    // A page miss must not block the runtime that handles consensus traffic.
    async fn replay_block(
        &self,
        ledger: Ledger,
        parent: &Header,
        block: &VesBlock,
    ) -> Result<Transition> {
        if ledger.index.is_none() {
            return ledger.replay(&self.genesis, parent, block);
        }
        let genesis = self.genesis.clone();
        let parent = parent.clone();
        let block = block.clone();
        tokio::task::spawn_blocking(move || ledger.replay(&genesis, &parent, &block)).await?
    }

    /// Simplex can build on a notarized parent before Marshal has delivered it.
    /// Evaluate that exact ancestry on a private snapshot, never a sibling's state.
    async fn parent(&self, mut ancestors: impl Ancestry<VesBlock>) -> Option<(Header, Ledger)> {
        let parent = ancestors.next().await?;
        // During backfill, wait for the durable checkpoint to catch up before
        // collecting a potentially long path in memory. Simplex can cancel.
        let (mut tip, mut ledger) = loop {
            let s = self.state.read().await;
            if parent.inner().header.height <= s.tip.height.saturating_add(32) {
                break (s.tip.clone(), s.ledger.clone());
            }
            drop(s);
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let mut path = Vec::new();
        let mut cursor = parent;
        while cursor.inner().header.height > tip.height {
            let height = cursor.inner().header.height;
            path.push(cursor);
            cursor = ancestors.next().await?;
            if cursor.inner().header.height.checked_add(1) != Some(height) {
                return None;
            }
        }
        if cursor.inner().header != tip {
            return None;
        }
        for ancestor in path.into_iter().rev() {
            let step = self
                .replay_block(ledger, &tip, ancestor.inner())
                .await
                .ok()?;
            tip = step.block.header;
            ledger = step.state;
        }
        Some((tip, ledger))
    }

    // The durable inbox and the finalized projection have a single
    // writer. A disconnected HTTP client cannot cancel a committed change.
    async fn stage(&self, store: &Store, submission: Submission) -> Result<()> {
        match submission {
            Submission::Membership { change, reply } => {
                let state = self.state.read().await;
                let epoch = self.genesis.epoch(state.tip.height.saturating_add(1)).get();
                let result = if let Some(existing) = &state.change {
                    if existing == &change {
                        Ok(())
                    } else {
                        Err(AdmissionError::Conflict)
                    }
                } else if let Err(e) =
                    state
                        .ledger
                        .membership
                        .eligible(&self.genesis, epoch, &change)
                {
                    Err(AdmissionError::Invalid(e.to_string()))
                } else {
                    drop(state);
                    store.enqueue_change(&change).await?;
                    self.state.write().await.change = Some(change);
                    Ok(())
                };
                let _ = reply.send(result);
            }
            Submission::Events { events, reply } => {
                let state = self.state.clone();
                let staged =
                    tokio::task::spawn_blocking(move || state.blocking_read().stage(events))
                        .await?;
                let result = match staged {
                    Ok((done, new)) => {
                        if !new.is_empty() {
                            store.enqueue(&new).await?;
                            self.state.write().await.pending.extend(new);
                            self.queued.notify_waiters();
                        }
                        Ok(done)
                    }
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
            }
        }
        Ok(())
    }

    pub async fn persist(
        &self,
        store: &Store,
        mut updates: mpsc::Receiver<Update<VesBlock>>,
        mut submissions: mpsc::Receiver<Submission>,
    ) -> Result<()> {
        loop {
            let update = tokio::select! {
                biased;
                update = updates.recv() => update.ok_or_else(|| anyhow::anyhow!("marshal stopped"))?,
                Some(submission) = submissions.recv() => {
                    self.stage(store, submission).await?;
                    continue;
                }
            };
            let Update::Block(block, ack) = update else {
                continue;
            };
            let block = block.inner();
            let (tip, ledger) = {
                let s = self.state.read().await;
                (s.tip.clone(), s.ledger.clone())
            };
            if block.header.height <= tip.height {
                ensure!(
                    store.block(block.header.height).await? == *block,
                    "conflicting redelivery"
                );
            } else {
                let transition = self.replay_block(ledger, &tip, block).await?;
                let finalized: std::collections::HashSet<_> =
                    transition.outcomes.iter().map(|o| o.event_id).collect();
                let closing = self.genesis.epoch(block.header.height.saturating_add(1))
                    != self.genesis.epoch(block.header.height);
                let (tip, mut ledger) = store.commit(transition, closing).await?;
                if ledger.needs_spill() {
                    ledger = tokio::task::spawn_blocking(move || {
                        ledger.spill_if_full()?;
                        Ok::<_, anyhow::Error>(ledger)
                    })
                    .await??;
                }
                let mut state = self.state.write().await;
                state
                    .pending
                    .retain(|event| !finalized.contains(&event.event_id));
                if closing {
                    state.change = None;
                }
                state.tip = tip;
                state.last_advance = Some(std::time::Instant::now());
                state.ledger = ledger;
                drop(state);
                if block.header.count > 0 {
                    self.delivered.notify_waiters();
                }
            }
            ack.acknowledge();
        }
    }
}

// A notarized ancestor may already contain pending events that have not
// reached the durable projection. Only wake for work new to this parent.
// Admission excludes finalized IDs. Speculative branches never spill,
// so checking the in-memory overlay suffices here and during selection.
async fn wait_for_events(state: &RwLock<State>, queued: &Notify, ledger: &Ledger) {
    loop {
        // Register before checking so a concurrent enqueue cannot be lost.
        let ready = queued.notified();
        tokio::pin!(ready);
        ready.as_mut().enable();
        if state
            .read()
            .await
            .pending
            .iter()
            .any(|e| !ledger.seen.contains_key(&e.event_id))
        {
            return;
        }
        ready.await;
    }
}

impl App {
    async fn build(
        &self,
        ancestors: impl Ancestry<VesBlock>,
        extra: Option<(super::epoch::Proposal, Option<super::epoch::Data>)>,
    ) -> Option<Digested<VesBlock>> {
        let (parent, ledger) = self.parent(ancestors).await?;
        // Preserve idle progress for empty blocks and epoch transitions.
        // When events arrive, allow concurrent submissions to coalesce
        // without waiting for the entire idle interval.
        let _ = tokio::time::timeout(IDLE_INTERVAL, async {
            wait_for_events(&self.state, &self.queued, &ledger).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;
        let mut events = Vec::new();
        let mut size = 2;
        {
            let state = self.state.read().await;
            for event in &state.pending {
                if ledger.seen.contains_key(&event.event_id) {
                    continue;
                }
                size += serde_json::to_vec(event).ok()?.len() + usize::from(!events.is_empty());
                if size > MAX_BODY || events.len() == MAX_EVENTS {
                    break;
                }
                events.push(event.clone());
            }
        }
        let now = chrono::Utc::now()
            .timestamp_millis()
            .max(parent.time_ms.checked_add(1)?);
        let body = serde_json::to_vec(&events).ok()?;
        let body = match extra {
            Some((context, payload)) => {
                let change = if matches!(payload, Some(super::epoch::Data::EpochInfo(_))) {
                    self.state
                        .read()
                        .await
                        .change
                        .clone()
                        .filter(|v| v.request.epoch == context.round.epoch().get())
                } else {
                    None
                };
                super::epoch::wrap(context, payload, change.as_ref(), &body).ok()?
            }
            None => body,
        };
        let tx = if ledger.index.is_some() && !events.is_empty() {
            let genesis = self.genesis.clone();
            tokio::task::spawn_blocking(move || ledger.execute(&genesis, &parent, now, body))
                .await
                .ok()?
                .ok()?
        } else {
            ledger.execute(&self.genesis, &parent, now, body).ok()?
        };
        Some(Digested::compute(tx.block, &Sequential).await)
    }

    async fn check(
        &self,
        mut ancestry: impl Ancestry<VesBlock>,
        expected: Option<super::epoch::Proposal>,
    ) -> bool {
        let Some(block) = ancestry.next().await else {
            return false;
        };
        if let Some(context) = expected {
            use commonware_consensus::CertifiableBlock;
            if block.inner().context() != Some(context) {
                return false;
            }
        }
        let Some((parent, ledger)) = self.parent(ancestry).await else {
            return false;
        };
        // Clock skew may delay a vote, never produce a permanent invalidity verdict.
        while block.inner().header.time_ms > chrono::Utc::now().timestamp_millis() + 2000 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.replay_block(ledger, &parent, block.inner())
            .await
            .is_ok()
    }
}

impl Application<Runtime> for App {
    type Block = VesBlock;
    type Context = Context<Digest, PublicKey>;
    type Input = ();
    type SigningScheme = Scheme;

    async fn propose(
        &mut self,
        _: (Runtime, Self::Context),
        ancestry: impl Ancestry<VesBlock>,
        _: (),
    ) -> Option<Digested<VesBlock>> {
        self.build(ancestry, None).await
    }
    async fn verify(
        &mut self,
        _: (Runtime, Self::Context),
        ancestry: impl Ancestry<VesBlock>,
    ) -> bool {
        self.check(ancestry, None).await
    }
}

#[derive(Clone)]
pub(super) struct Rotating(pub App);
impl Application<Runtime> for Rotating {
    type Block = VesBlock;
    type Context = Context<Digest, PublicKey>;
    type Input = commonware_glue::dkg::reshare::Input<
        (),
        commonware_cryptography::bls12381::primitives::variant::MinSig,
        commonware_cryptography::ed25519::PrivateKey,
        commonware_glue::dkg::network::Addresses<PublicKey>,
    >;
    type SigningScheme = Scheme;

    async fn propose(
        &mut self,
        (_, context): (Runtime, Self::Context),
        ancestry: impl Ancestry<VesBlock>,
        input: Self::Input,
    ) -> Option<Digested<VesBlock>> {
        self.0.build(ancestry, Some((context, input.payload))).await
    }
    async fn verify(
        &mut self,
        (_, context): (Runtime, Self::Context),
        ancestry: impl Ancestry<VesBlock>,
    ) -> bool {
        self.0.check(ancestry, Some(context)).await
    }
}

#[derive(Clone)]
pub(super) struct Delivery {
    pub blocks: mpsc::Sender<Update<VesBlock>>,
    pub highest_tip: Arc<AtomicU64>,
}
impl Reporter for Delivery {
    type Activity = Update<VesBlock>;
    fn report(&mut self, update: Self::Activity) -> Feedback {
        match update {
            // This is advisory. Never advance the ledger or acknowledge a
            // delivery based on the highest tip that Marshal has seen.
            Update::Tip(_, height, _) => {
                self.highest_tip.fetch_max(height.get(), Ordering::Relaxed);
            }
            // max_pending_acks = 1, so only a block needs space in the queue.
            Update::Block(..) => {
                if self.blocks.try_send(update).is_err() {
                    return Feedback::Closed;
                }
            }
        }
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tests::{event, fixture};

    #[tokio::test]
    async fn proposals_wake_only_for_work_missing_from_the_parent() -> Result<()> {
        let (genesis, signer) = fixture();
        let update = event(&genesis.agents[0], &signer, 0, uuid::Uuid::new_v4());
        let mut parent = Ledger::default();
        parent
            .seen
            .insert(update.event_id, update.compute_signing_hash());
        let state = RwLock::new(State {
            tip: VesBlock::genesis(genesis.id()?).header,
            last_advance: None,
            ledger: Ledger::default(),
            pending: VecDeque::from([update]),
            change: None,
        });
        let queued = Notify::new();
        let ready = wait_for_events(&state, &queued, &parent);
        tokio::pin!(ready);
        assert!(futures::poll!(&mut ready).is_pending());
        queued.notify_waiters();
        assert!(futures::poll!(&mut ready).is_pending());
        state.write().await.pending.push_back(event(
            &genesis.agents[0],
            &signer,
            1,
            uuid::Uuid::new_v4(),
        ));
        queued.notify_waiters();
        assert!(futures::poll!(&mut ready).is_ready());
        // A recovered durable inbox needs no fresh notification.
        let recovered = wait_for_events(&state, &queued, &parent);
        tokio::pin!(recovered);
        assert!(futures::poll!(&mut recovered).is_ready());
        Ok(())
    }
}
