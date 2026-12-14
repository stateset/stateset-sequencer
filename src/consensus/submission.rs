//! Submit a pinned request and recover independently verifiable receipts.
//! Only caller-supplied local or private addresses are contacted. A reply is usable
//! only after verification against the caller's committee and signed events.
mod epochs;
use super::{recovery, Decision, Genesis, Proof, ReplicationProof, ReplicationRequest};
use anyhow::{bail, ensure, Context, Result};
use epochs::Attempt;
use futures::{stream, StreamExt};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::time::{sleep, timeout_at, Instant};
use uuid::Uuid;

const MAX_PROOF: usize = 4 * 1024 * 1024;
const RETRY: Duration = Duration::from_millis(300);
const FIRST_RETRY: Duration = Duration::from_millis(50);
const HEAD_START: Duration = Duration::from_millis(150);
const GROUP_WAIT: Duration = Duration::from_millis(120);
const ADMISSION: &str = "replication.json";

// Move the retry interval into the validator's interruptible wait. Older
// servers can reply immediately, so keep a minimum interval between polls.
fn group_wait(delay: Duration) -> Duration {
    if delay == FIRST_RETRY {
        GROUP_WAIT
    } else {
        GROUP_WAIT + delay
    }
}

/// Write a new client challenge before contacting a validator. The request
/// file contains the original signed events and must be kept private.
pub fn prepare(
    genesis: &Genesis,
    epoch: u64,
    events: Vec<crate::VesEventEnvelope>,
    path: &Path,
) -> Result<()> {
    let request = ReplicationRequest::new(genesis, epoch, events)?;
    recovery::publish(path, &serde_json::to_vec(&request)?)
}

/// A complete set of verified final decisions in the original request order.
/// Individual decisions can reject an event even though it has finalized.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizedSubmission {
    status: &'static str,
    pub replication_verified: bool,
    pub replication_epoch: Option<u64>,
    pub events: Vec<FinalizedEvent>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizedEvent {
    pub event_id: Uuid,
    pub height: u64,
    pub index: usize,
    pub decision: Decision,
}

impl FinalizedEvent {
    fn from_verified(proof: Proof) -> Result<Self> {
        Ok(Self {
            event_id: proof.outcome.event_id,
            height: proof
                .headers
                .first()
                .context("missing event header")?
                .height,
            index: proof.inclusion.leaf_index,
            decision: proof.outcome.decision,
        })
    }
}

fn receipt_path(dir: &Path, id: Uuid) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn cached<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(meta) => ensure!(meta.is_file(), "expected a regular proof file"),
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PROOF as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_PROOF, "oversized proof file");
    Ok(Some(
        serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", path.display()))?,
    ))
}

fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= MAX_PROOF, "oversized proof");
    Ok(bytes)
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = encoded(value)?;
    recovery::publish(path, &bytes).with_context(|| format!("saving {}", path.display()))
}

// Only called for a fully verified response (at most MAX_RECEIPTS files).
// Stage all writes before the first flush so the filesystem can coalesce
// work. Each proof still has its own data sync and no-clobber rename.
fn save_group<'a, T: Serialize + 'a>(
    dir: &Path,
    proofs: impl Iterator<Item = (Uuid, &'a T)>,
) -> Result<()> {
    let mut staged = Vec::new();
    for (id, proof) in proofs {
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&encoded(proof)?)?;
        staged.push((temp, receipt_path(dir, id)));
    }
    if staged.is_empty() {
        return Ok(());
    }
    for (temp, _) in &staged {
        temp.as_file().sync_all()?;
    }
    let parent = File::open(dir)?;
    let result = staged.into_iter().try_for_each(|(temp, path)| {
        temp.persist_noclobber(&path)
            .with_context(|| format!("saving {}", path.display()))?;
        Ok(())
    });
    // Also flush any published prefix if a concurrent creator won a race.
    // Resume re-verifies every file and fetches any missing receipts.
    parent.sync_all()?;
    result
}

/// An existing file is never trusted or overwritten, including on resume.
struct Progress<'a> {
    attempt: Attempt<'a>,
    replicated: bool,
    events: Vec<Option<FinalizedEvent>>,
}

impl<'a> Progress<'a> {
    fn load(
        genesis: &'a Genesis,
        request: &'a ReplicationRequest,
        dir: &Path,
        ceiling: Option<u64>,
    ) -> Result<Self> {
        let attempt = Attempt::load(genesis, request, dir, ceiling)?;
        let admission = cached::<ReplicationProof>(&dir.join(ADMISSION))?;
        if let Some(proof) = &admission {
            attempt
                .verify_admission(proof)
                .context("invalid saved replication proof")?;
        }
        let mut events = Vec::with_capacity(request.events.len());
        let mut verifier = attempt.verifier();
        for (i, event) in request.events.iter().enumerate() {
            let path = receipt_path(dir, event.event_id);
            let saved = if let Some(proof) = cached::<Proof>(&path)? {
                verifier
                    .verify(i, &proof)
                    .with_context(|| format!("invalid saved receipt for {}", event.event_id))?;
                Some(FinalizedEvent::from_verified(proof)?)
            } else {
                None
            };
            events.push(saved);
        }
        Ok(Self {
            attempt,
            replicated: admission.is_some(),
            events,
        })
    }

    fn complete(self) -> Result<FinalizedSubmission> {
        Ok(FinalizedSubmission {
            status: "finalized",
            replication_verified: self.replicated,
            replication_epoch: self.replicated.then_some(self.attempt.request().epoch),
            events: self
                .events
                .into_iter()
                .collect::<Option<_>>()
                .context("missing finality receipts")?,
        })
    }
}

/// Check the quorum acknowledgment and every finality proof offline.
/// Results follow request order. Height and index give actual chain order.
pub fn verify(
    genesis: &Genesis,
    request: &ReplicationRequest,
    dir: &Path,
) -> Result<FinalizedSubmission> {
    verify_through(genesis, request, dir, request.epoch)
}

/// Verify a submission that was allowed to advance through `limit`. The
/// ceiling comes from the caller, never from the saved proof directory.
pub fn verify_through(
    genesis: &Genesis,
    request: &ReplicationRequest,
    dir: &Path,
    limit: u64,
) -> Result<FinalizedSubmission> {
    let progress = Progress::load(genesis, request, dir, Some(limit))?;
    ensure!(progress.replicated, "missing replication proof");
    progress.complete()
}

/// Durations include local verification and durable proof publication.
/// The receipt interval also includes polling and waiting for finality.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Timings {
    pub preparation_ms: f64,
    pub directory_ms: f64,
    pub admission_ms: f64,
    pub admission_stages: AdmissionStages,
    pub receipts_ms: f64,
    pub total_ms: f64,
    pub receipt_stages: ReceiptStages,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdmissionStages {
    pub client_setup_ms: f64,
    pub refresh_and_encode_ms: f64,
    pub requests_ms: f64,
    pub verification_ms: f64,
    pub backoff_ms: f64,
    pub publication_ms: f64,
    pub rounds: usize,
    pub winning_request: Option<AdmissionRequest>,
}

/// One winning HTTP probe. Its subintervals are observations, not
/// additional time to add to the wall clock across concurrent attempts.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdmissionRequest {
    pub elapsed_ms: f64,
    pub connect_ms: Option<f64>,
    pub server: Option<ServerAdmission>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerAdmission {
    pub validation_ms: f64,
    pub writer_ms: f64,
    pub quorum_ms: f64,
}

impl ServerAdmission {
    // Peer-reported times are diagnostic only. An invalid extension must
    // never turn a valid quorum proof into a failure or vice versa.
    fn parse(headers: &reqwest::header::HeaderMap, elapsed: Duration) -> Option<Self> {
        let mut values = headers.get_all(super::replication::ADMISSION_TIMING).iter();
        let raw = values.next()?.to_str().ok()?;
        if values.next().is_some() || raw.len() > 62 {
            return None;
        }
        let mut fields = raw.split(',');
        let mut next = || {
            let text = fields.next()?;
            text.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| text.parse::<u64>().ok())
                .flatten()
        };
        let (validation, writer, quorum) = (next()?, next()?, next()?);
        let total = validation.checked_add(writer)?.checked_add(quorum)?;
        if fields.next().is_some() || u128::from(total) > elapsed.as_micros() {
            return None;
        }
        Some(Self {
            validation_ms: validation as f64 / 1000.,
            writer_ms: writer as f64 / 1000.,
            quorum_ms: quorum as f64 / 1000.,
        })
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptStages {
    pub lookup_ms: f64,
    pub verification_ms: f64,
    pub publication_ms: f64,
    pub backoff_ms: f64,
    pub grouped_lookups: usize,
    pub individual_lookups: usize,
    pub empty_groups: usize,
    pub awaiting_certificate_responses: usize,
    pub published_files: usize,
    pub publication_batches: usize,
}

#[derive(Debug, Serialize)]
pub struct TimedSubmission {
    pub report: FinalizedSubmission,
    pub timings: Timings,
}

struct Pool {
    network: crate::Hash256,
    http: tokio::sync::OnceCell<Arc<super::access::Http>>,
    next: AtomicUsize,
}

#[derive(Clone)]
pub struct Client {
    addresses: Vec<SocketAddr>,
    pool: Option<Arc<Pool>>,
    ceiling: Option<u64>,
}

impl Client {
    pub fn new(addresses: Vec<SocketAddr>) -> Result<Self> {
        super::access::validate_addresses(&addresses)?;
        Ok(Self {
            addresses,
            pool: None,
            ceiling: None,
        })
    }

    /// Share authenticated connections across clones for this network.
    /// Credentials are read on first use. Recreate the pool after rotation.
    pub fn pooled(mut self, genesis: &Genesis) -> Result<Self> {
        self.pool = Some(Arc::new(Pool {
            network: genesis.id()?,
            http: tokio::sync::OnceCell::new(),
            next: AtomicUsize::new(0),
        }));
        Ok(self)
    }

    async fn session(&self, genesis: &Genesis) -> Result<Session> {
        let mut addresses = self.addresses.clone();
        let connect = || super::access::Http::new(genesis, &self.addresses).map(Arc::new);
        let http = if let Some(pool) = &self.pool {
            ensure!(
                genesis.id()? == pool.network,
                "wrong submission pool network"
            );
            let offset = pool.next.fetch_add(1, Ordering::Relaxed) % addresses.len();
            addresses.rotate_left(offset);
            pool.http
                .get_or_try_init(|| async { connect() })
                .await?
                .clone()
        } else {
            connect()?
        };
        Ok(Session {
            http,
            addresses,
            verification_ns: AtomicU64::new(0),
            awaiting_certificate: AtomicUsize::new(0),
        })
    }

    /// Allow admission at a later, certified voting epoch up to this limit.
    /// Without this option submissions are pinned to the original request.
    pub fn through_epoch(mut self, limit: u64) -> Self {
        self.ceiling = Some(limit);
        self
    }

    /// Require a verified acknowledgment before collecting receipts. Resuming
    /// with a saved acknowledgment never sends the batch again.
    pub async fn submit(
        &self,
        genesis: &Genesis,
        request: &ReplicationRequest,
        dir: &Path,
        timeout: Duration,
    ) -> Result<FinalizedSubmission> {
        Ok(self
            .submit_timed(genesis, request, dir, timeout)
            .await?
            .report)
    }

    /// Submit with client-side stage timings, including any retries.
    pub async fn submit_timed(
        &self,
        genesis: &Genesis,
        request: &ReplicationRequest,
        dir: &Path,
        timeout: Duration,
    ) -> Result<TimedSubmission> {
        self.collect(genesis, request, dir, timeout, true).await
    }

    /// GET only. Use after an ambiguous write or an epoch change. The
    /// finality proofs bind individual events independently of admission.
    pub async fn wait_receipts(
        &self,
        genesis: &Genesis,
        request: &ReplicationRequest,
        dir: &Path,
        timeout: Duration,
    ) -> Result<FinalizedSubmission> {
        Ok(self
            .wait_receipts_timed(genesis, request, dir, timeout)
            .await?
            .report)
    }

    /// GET-only receipt recovery with the same timings as submit_timed.
    pub async fn wait_receipts_timed(
        &self,
        genesis: &Genesis,
        request: &ReplicationRequest,
        dir: &Path,
        timeout: Duration,
    ) -> Result<TimedSubmission> {
        self.collect(genesis, request, dir, timeout, false).await
    }

    async fn collect(
        &self,
        genesis: &Genesis,
        request: &ReplicationRequest,
        dir: &Path,
        timeout: Duration,
        submit: bool,
    ) -> Result<TimedSubmission> {
        ensure!(!timeout.is_zero(), "timeout must be positive");
        let started = Instant::now();
        let deadline = started.checked_add(timeout).context("invalid timeout")?;
        let mut progress = Progress::load(genesis, request, dir, self.ceiling)?;
        let directory = Instant::now();
        if !dir.try_exists()? {
            recovery::create_private_directory(dir)?;
        }
        let prepared = Instant::now();
        let mut admitted = prepared;
        let mut admission_stages = AdmissionStages::default();
        let mut stages = ReceiptStages::default();
        if (submit && !progress.replicated) || progress.events.iter().any(Option::is_none) {
            let mut session = self.session(genesis).await?;
            if submit && !progress.replicated {
                admission_stages.client_setup_ms = ms(prepared.elapsed());
                let admission = session
                    .admit(&mut progress.attempt, dir, deadline, &mut admission_stages)
                    .await?;
                let publish = Instant::now();
                save(&dir.join(ADMISSION), &admission)?;
                progress.replicated = true;
                admitted = Instant::now();
                admission_stages.publication_ms = ms(admitted - publish);
            }
            session
                .receipts(dir, deadline, &mut progress, &mut stages)
                .await?;
            stages.verification_ms = session.verification_ns.into_inner() as f64 / 1_000_000.0;
            stages.awaiting_certificate_responses = session.awaiting_certificate.into_inner();
        }
        let report = progress.complete()?;
        let finished = Instant::now();
        let admission_ms = ms(admitted - prepared);
        admission_stages.requests_ms = (admission_ms
            - admission_stages.client_setup_ms
            - admission_stages.refresh_and_encode_ms
            - admission_stages.verification_ms
            - admission_stages.backoff_ms
            - admission_stages.publication_ms)
            .max(0.);
        let receipts_ms = ms(finished - admitted);
        // Concurrent probes share one wall clock. Subtract only synchronous
        // work and explicit sleeps, never sum overlapping HTTP durations.
        stages.lookup_ms =
            (receipts_ms - stages.verification_ms - stages.publication_ms - stages.backoff_ms)
                .max(0.);
        Ok(TimedSubmission {
            report,
            timings: Timings {
                preparation_ms: ms(prepared - started),
                directory_ms: ms(prepared - directory),
                admission_ms,
                admission_stages,
                receipts_ms,
                total_ms: ms(finished - started),
                receipt_stages: stages,
            },
        })
    }
}

struct Session {
    http: Arc<super::access::Http>,
    addresses: Vec<SocketAddr>,
    // Per submission, including losing or invalid probes. Never shared
    // between jobs in the connection pool.
    verification_ns: AtomicU64,
    awaiting_certificate: AtomicUsize,
}

// While the preferred server has a head start, a failed admission releases
// just one waiting probe. A permit also covers failure before the next poll.
struct HeadStart {
    until: Instant,
    failed: tokio::sync::Notify,
}

impl HeadStart {
    async fn wait(&self) {
        if Instant::now() < self.until {
            tokio::select! {
                _ = self.failed.notified() => {},
                _ = tokio::time::sleep_until(self.until) => {},
            }
        }
    }
}

impl Session {
    fn check_receipt(&self, verify: impl FnOnce() -> Result<()>) -> Result<()> {
        let start = Instant::now();
        let result = verify();
        self.verification_ns
            .fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        result
    }

    // Reserve time for queued addresses even if every active socket stalls.
    // Client::new requires at least one address.
    fn probe_budget(&self, deadline: Instant, concurrency: usize) -> Result<Duration> {
        let groups = u32::try_from(self.addresses.len().div_ceil(concurrency))?;
        Ok(deadline.saturating_duration_since(Instant::now()) / groups)
    }

    async fn fetch<T: DeserializeOwned>(
        &self,
        address: SocketAddr,
        path: &str,
        body: Option<&[u8]>,
        budget: Duration,
    ) -> Result<(T, Option<AdmissionRequest>)> {
        let (request, expected) = match body {
            Some(bytes) => (
                self.http
                    .request(address, reqwest::Method::POST, path)
                    .header("Content-Type", "application/json")
                    .body(bytes.to_vec())
                    .timeout(budget.min(Duration::from_secs(5))),
                StatusCode::ACCEPTED,
            ),
            None => (
                self.http
                    .request(address, reqwest::Method::GET, path)
                    .timeout(budget.min(Duration::from_secs(2))),
                StatusCode::OK,
            ),
        };
        let started = Instant::now();
        let (mut response, connect) = if body.is_some() {
            super::access::send_timed(request).await?
        } else {
            (request.send().await?, None)
        };
        ensure!(response.status() == expected, "HTTP {}", response.status());
        if path.starts_with("receipts?")
            && response
                .headers()
                .get(super::rpc::AWAITING_CERTIFICATE)
                .is_some_and(|v| v == "1")
        {
            self.awaiting_certificate.fetch_add(1, Ordering::Relaxed);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_PROOF,
                "oversized proof response"
            );
            bytes.extend_from_slice(&chunk);
        }
        let value = serde_json::from_slice(&bytes)?;
        let timing = body.map(|_| {
            let elapsed = started.elapsed();
            AdmissionRequest {
                elapsed_ms: ms(elapsed),
                connect_ms: connect.map(ms),
                server: ServerAdmission::parse(response.headers(), elapsed),
            }
        });
        Ok((value, timing))
    }

    // Give the first server a head start. A slow or faulty server cannot
    // dictate which proof wins. At most two requests race for each proof.
    async fn first<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&[u8]>,
        deadline: Instant,
        head_start: Duration,
        mut check: impl FnMut(&T) -> Result<()>,
    ) -> Result<(SocketAddr, T, Option<AdmissionRequest>)> {
        const CONCURRENCY: usize = 2;
        let budget = self.probe_budget(deadline, CONCURRENCY)?;
        let head_start = &HeadStart {
            until: Instant::now() + head_start.min(budget / 2),
            failed: tokio::sync::Notify::new(),
        };
        let mut replies = stream::iter(self.addresses.iter().copied().enumerate())
            .map(|(i, addr)| async move {
                if i != 0 {
                    head_start.wait().await;
                }
                // The last pair can use all remaining time if earlier
                // endpoints failed fast.
                let allowance = if i + CONCURRENCY < self.addresses.len() {
                    budget
                } else {
                    deadline.saturating_duration_since(Instant::now())
                };
                (addr, self.fetch::<T>(addr, path, body, allowance).await)
            })
            .buffer_unordered(CONCURRENCY);
        let mut last = None;
        while let Some((addr, result)) = replies.next().await {
            match result.and_then(|(value, timing)| {
                check(&value)?;
                Ok((value, timing))
            }) {
                Ok((value, timing)) => return Ok((addr, value, timing)),
                Err(err) => {
                    // A single 404 can mean a pending receipt. Grouped
                    // reads signal pending work with a valid empty list.
                    if body.is_some() || path.starts_with("receipts?") {
                        head_start.failed.notify_one();
                    }
                    last = Some(err.context(format!("validator {addr}")));
                }
            }
        }
        Err(last.context("no validators")?)
    }

    async fn admit(
        &mut self,
        attempt: &mut Attempt<'_>,
        dir: &Path,
        deadline: Instant,
        stages: &mut AdmissionStages,
    ) -> Result<ReplicationProof> {
        let mut last = String::from("no response");
        let attempts = async {
            loop {
                let refresh = Instant::now();
                attempt.refresh(self, dir, deadline).await?;
                let wire = serde_json::to_vec(attempt.request())?;
                stages.refresh_and_encode_ms += ms(refresh.elapsed());
                stages.rounds += 1;
                let result = self
                    .first(
                        "replicate",
                        Some(&wire),
                        deadline,
                        HEAD_START,
                        |p: &ReplicationProof| {
                            let check = Instant::now();
                            let result = attempt.verify_admission(p);
                            stages.verification_ms += ms(check.elapsed());
                            result
                        },
                    )
                    .await;
                match result {
                    Ok((addr, proof, timing)) => {
                        stages.winning_request = timing;
                        // Start receipt recovery with a known responsive peer.
                        self.addresses.sort_by_key(|a| *a != addr);
                        return Ok(proof);
                    }
                    Err(err) => last = format!("{err:#}"),
                }
                let backoff = Instant::now();
                sleep(RETRY).await;
                stages.backoff_ms += ms(backoff.elapsed());
            }
        };
        match timeout_at(deadline, attempts).await {
            Ok(result) => result,
            Err(_) => bail!(
                "no verified replication proof before timeout ({last}). Events may already be stored. \
                 Use wait-receipts to check without resubmitting"
            ),
        }
    }

    async fn group(
        &self,
        attempt: &Attempt<'_>,
        indices: &[usize],
        deadline: Instant,
        wait: Duration,
    ) -> Result<Vec<(usize, Proof)>> {
        let events = &attempt.request().events;
        if let [i] = indices {
            let path = format!("receipts/{}", events[*i].event_id);
            let (_, proof, _) = self
                .first(&path, None, deadline, HEAD_START, |p: &Proof| {
                    self.check_receipt(|| attempt.verifier().verify(*i, p))
                })
                .await?;
            return Ok(vec![(*i, proof)]);
        }
        let expected = indices
            .iter()
            .map(|&i| (events[i].event_id, i))
            .collect::<BTreeMap<_, _>>();
        let ids = expected
            .keys()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",");
        // Leave the same 30 ms for a long poll to return before hedging.
        let path = format!("receipts?ids={ids}&waitMs={}", wait.as_millis());
        let hedge = wait + (HEAD_START - GROUP_WAIT);
        let (_, proofs, _) = self
            .first(&path, None, deadline, hedge, |proofs: &Vec<Proof>| {
                self.check_receipt(|| check_group(attempt, &expected, proofs))
            })
            .await?;
        Ok(proofs
            .into_iter()
            .map(|proof| (expected[&proof.outcome.event_id], proof))
            .collect())
    }

    async fn receipts(
        &mut self,
        dir: &Path,
        deadline: Instant,
        progress: &mut Progress<'_>,
        stages: &mut ReceiptStages,
    ) -> Result<()> {
        let mut last = String::from("no response");
        let mut width = super::rpc::MAX_RECEIPTS;
        // A legacy peer may be the only responsive endpoint. Keep half of
        // the receipt budget for the individual API even when other peers
        // silently stall or repeatedly return empty groups.
        let now = Instant::now();
        let grouped_until = now + deadline.saturating_duration_since(now) / 2;
        let mut empty = 0;
        let mut delay = FIRST_RETRY;
        let result = timeout_at(deadline, async {
            loop {
                let missing = progress
                    .events
                    .iter()
                    .enumerate()
                    .filter_map(|(i, event)| event.is_none().then_some(i))
                    .collect::<Vec<_>>();
                if missing.is_empty() {
                    return Ok::<_, anyhow::Error>(());
                }
                let mut saved = 0;
                if missing.len() == 1 || Instant::now() >= grouped_until {
                    width = 1;
                }
                let grouped = width > 1;
                let until = if grouped { grouped_until } else { deadline };
                // A slow finalization can produce several valid empty lists.
                // Probe the individual API with one ID alongside the remaining
                // groups before fanning out to every missing ID.
                let probe = grouped && empty >= self.addresses.len().max(3);
                let (single, rest) = missing.split_at(usize::from(probe));
                let mut single_saved = false;
                let round_start = Instant::now();
                let wait = group_wait(delay);
                let groups = single
                    .chunks(width)
                    .chain(rest.chunks(width))
                    .map(|chunk| {
                        if chunk.len() == 1 {
                            stages.individual_lookups += 1;
                        } else {
                            stages.grouped_lookups += 1;
                        }
                        let response = self.group(&progress.attempt, chunk, until, wait);
                        async move { (chunk.len() == 1, response.await) }
                    })
                    .collect::<Vec<_>>();
                let mut replies = stream::iter(groups).buffer_unordered(4);
                while let Ok(Some((individual, result))) = timeout_at(until, replies.next()).await {
                    match result {
                        Ok(group) => {
                            if group.is_empty() {
                                stages.empty_groups += 1;
                                continue;
                            }
                            single_saved |= individual;
                            let start = Instant::now();
                            save_group(
                                dir,
                                group
                                    .iter()
                                    .map(|(_, proof)| (proof.outcome.event_id, proof)),
                            )?;
                            stages.publication_ms += start.elapsed().as_secs_f64() * 1000.;
                            stages.published_files += group.len();
                            stages.publication_batches += 1;
                            for (i, proof) in group {
                                progress.events[i] = Some(FinalizedEvent::from_verified(proof)?);
                                saved += 1;
                            }
                        }
                        Err(err) => {
                            last = format!("{err:#}");
                            // A missing single receipt says nothing about group support.
                            if !individual {
                                width = 1;
                            }
                        }
                    }
                }
                drop(replies);
                if saved == missing.len() {
                    return Ok(());
                }
                if probe && single_saved && saved == 1 {
                    width = 1;
                }
                if grouped && (width == 1 || Instant::now() >= grouped_until) {
                    width = 1;
                    continue;
                }
                // Rotate on a miss and count consecutive empty rounds only.
                if saved == 0 && width > 1 {
                    self.addresses.rotate_left(1);
                    empty = if probe { 0 } else { empty + 1 };
                } else {
                    empty = 0;
                }
                if saved > 0 {
                    delay = FIRST_RETRY;
                }
                let pause = if grouped {
                    delay.saturating_sub(round_start.elapsed())
                } else {
                    delay
                };
                if !pause.is_zero() {
                    let start = Instant::now();
                    sleep(pause.min(until.saturating_duration_since(start))).await;
                    stages.backoff_ms += ms(start.elapsed());
                }
                if saved == 0 {
                    delay = (delay * 2).min(RETRY);
                }
            }
        })
        .await;
        if let Ok(done) = result {
            return done;
        }
        let remaining = progress.events.iter().filter(|p| p.is_none()).count();
        bail!(
            "timeout with {remaining} of {} receipts unverified ({last}). \
             Verified files are saved. Retry with the same request and directory",
            progress.events.len()
        )
    }
}

// The server may omit pending IDs and respond in block order. Verify the
// complete response before publishing anything, including on partial replies.
fn check_group(
    attempt: &Attempt<'_>,
    expected: &BTreeMap<Uuid, usize>,
    proofs: &[Proof],
) -> Result<()> {
    let mut remaining = expected.clone();
    let mut verifier = attempt.verifier();
    for proof in proofs {
        let index = remaining
            .remove(&proof.outcome.event_id)
            .context("duplicate or unsolicited receipt")?;
        verifier.verify(index, proof)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tests::{event, fixture, governed_committee};

    #[test]
    fn long_poll_keeps_initial_hedge_and_stays_within_server_limit() {
        let mut delay = FIRST_RETRY;
        for expected in [120, 220, 320, 420, 420] {
            assert_eq!(group_wait(delay).as_millis(), expected);
            delay = (delay * 2).min(RETRY);
        }
        assert!(group_wait(RETRY) <= Duration::from_millis(500));
    }

    #[tokio::test]
    async fn each_failed_admission_releases_only_one_fallback_before_the_deadline() {
        use futures::FutureExt;

        let delay = HeadStart {
            until: Instant::now() + Duration::from_secs(60),
            failed: tokio::sync::Notify::new(),
        };
        // Failure before the second endpoint has been polled.
        delay.failed.notify_one();
        assert!(delay.wait().now_or_never().is_some());
        let mut next = std::pin::pin!(delay.wait());
        assert!(futures::poll!(&mut next).is_pending());
        // Failure while a fallback is already waiting.
        delay.failed.notify_one();
        assert!(futures::poll!(&mut next).is_ready());
        assert!(delay.wait().now_or_never().is_none());

        let elapsed = HeadStart {
            until: Instant::now(),
            failed: tokio::sync::Notify::new(),
        };
        assert!(elapsed.wait().now_or_never().is_some());
        assert!(elapsed.wait().now_or_never().is_some());
    }

    #[test]
    fn admission_diagnostics_are_optional_and_bounded_by_the_http_request() {
        use crate::consensus::replication::ADMISSION_TIMING;
        use reqwest::header::{HeaderMap, HeaderValue};

        let mut headers = HeaderMap::new();
        let elapsed = Duration::from_millis(6);
        assert!(ServerAdmission::parse(&headers, elapsed).is_none());
        for invalid in [
            "1,2",
            "1,2,3,4",
            "1,,2",
            "-1,2,3",
            "0,6001,0",
            "18446744073709551615,1,0",
            "nan,0,1",
        ] {
            headers.insert(ADMISSION_TIMING, HeaderValue::from_static(invalid));
            assert!(ServerAdmission::parse(&headers, elapsed).is_none());
        }
        headers.insert(ADMISSION_TIMING, HeaderValue::from_static("1000,2000,3000"));
        let times = ServerAdmission::parse(&headers, elapsed).unwrap();
        assert_eq!(
            (times.validation_ms, times.writer_ms, times.quorum_ms),
            (1., 2., 3.)
        );
        headers.append(ADMISSION_TIMING, HeaderValue::from_static("1,2,3"));
        assert!(ServerAdmission::parse(&headers, elapsed).is_none());
    }

    #[test]
    fn requests_are_pinned_to_a_bootstrapped_network_and_fresh_challenge() -> Result<()> {
        let (mut genesis, _) = governed_committee()?;
        let (base, signer) = fixture();
        let update = event(&base.agents[0], &signer, 0, Uuid::new_v4());
        assert!(ReplicationRequest::new(&base, 0, vec![update.clone()]).is_err());
        genesis.agents = base.agents;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("request.json");
        prepare(&genesis, 1, vec![update.clone()], &path)?;
        let original = fs::read(&path)?;
        let saved: ReplicationRequest = serde_json::from_slice(&original)?;
        assert_eq!(saved.network, hex::encode(genesis.id()?));
        assert_eq!(saved.epoch, 1);
        assert!(!saved.challenge.is_nil());
        let fresh = ReplicationRequest::new(&genesis, 1, vec![update.clone()])?;
        assert_ne!(saved.challenge, fresh.challenge);
        assert!(prepare(&genesis, 1, vec![update.clone()], &path).is_err());
        assert_eq!(fs::read(path)?, original);
        genesis.rotation = None;
        assert!(ReplicationRequest::new(&genesis, 1, vec![update.clone()]).is_err());
        assert!(ReplicationRequest::new(&genesis, 0, vec![update.clone(), update]).is_err());
        Ok(())
    }

    #[test]
    fn client_accepts_only_distinct_private_or_loopback_sockets() -> Result<()> {
        let local = "127.0.0.1:18300".parse()?;
        assert!(Client::new(vec![]).is_err());
        assert!(Client::new(vec![local, local]).is_err());
        assert!(Client::new(vec!["127.0.0.1:0".parse()?]).is_err());
        assert!(Client::new(vec![local, "192.0.2.1:18300".parse()?]).is_err());
        Client::new(vec!["10.0.0.1:18300".parse()?, "[fd00::2]:18301".parse()?])?;
        Client::new(vec![local, "[::1]:18301".parse()?])?;
        Ok(())
    }

    #[tokio::test]
    async fn a_pool_is_pinned_to_its_original_network() -> Result<()> {
        let (mut genesis, _) = governed_committee()?;
        let pool = Client::new(vec!["127.0.0.1:18300".parse()?])?.pooled(&genesis)?;
        genesis.chain_id.push_str("-changed");
        let error = pool
            .session(&genesis)
            .await
            .err()
            .context("accepted wrong network")?;
        assert!(error.to_string().contains("wrong submission pool network"));
        Ok(())
    }

    #[test]
    fn grouped_publication_preserves_existing_receipts_and_cleans_up_on_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let value = "new".to_owned();
        let first = receipt_path(dir.path(), ids[0]);
        let second = receipt_path(dir.path(), ids[1]);
        let third = receipt_path(dir.path(), ids[2]);
        save(&second, &"original")?;
        assert!(save_group(dir.path(), ids.iter().map(|id| (*id, &value))).is_err());
        assert_eq!(cached::<String>(&first)?.as_deref(), Some("new"));
        assert_eq!(cached::<String>(&second)?.as_deref(), Some("original"));
        assert!(!third.exists());
        assert_eq!(dir.path().read_dir()?.count(), 2);
        save_group(dir.path(), std::iter::once((ids[2], &value)))?;
        assert_eq!(cached::<String>(&third)?, Some(value));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(first.metadata()?.permissions().mode() & 0o077, 0);
        }
        Ok(())
    }

    #[test]
    fn staging_failure_exposes_no_receipts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let values = ["ready".to_owned(), "x".repeat(MAX_PROOF)];
        let error = save_group(dir.path(), values.iter().map(|s| (Uuid::new_v4(), s))).unwrap_err();
        assert_eq!(error.to_string(), "oversized proof");
        assert_eq!(dir.path().read_dir()?.count(), 0);
        Ok(())
    }

    #[test]
    fn corrupted_or_oversized_cached_files_do_not_become_cache_misses() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(ADMISSION);
        assert!(cached::<ReplicationProof>(&path)?.is_none());
        fs::write(&path, b"{}")?;
        assert!(cached::<ReplicationProof>(&path).is_err());
        File::create(&path)?.set_len(MAX_PROOF as u64 + 1)?;
        assert!(cached::<ReplicationProof>(&path).is_err());
        assert!(cached::<Proof>(dir.path()).is_err());
        Ok(())
    }
}
