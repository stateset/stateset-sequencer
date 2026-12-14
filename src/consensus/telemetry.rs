//! Node-local progress. Only a new durable Marshal delivery starts the
//! readiness clock. Boot, historical replay and duplicate delivery do not.
use super::application::App;
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use commonware_runtime::{
    telemetry::metrics::{Gauge, GaugeExt, MetricsExt},
    tokio::Context,
    Metrics,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

const STALL_AFTER: Duration = Duration::from_secs(15);

/// Startup observations only. No field controls readiness or consensus.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Recovery {
    pub checkpoint: Option<super::checkpoint::LoadStats>,
    pub database_init_ms: u128,
    pub replay_ms: u128,
    pub replayed_blocks: u64,
    pub replayed_events: u64,
    pub recovered_height: u64,
    pub archive_restore_ms: Option<u128>,
    pub startup_ms: u128,
}

struct Progress {
    height: u64,
    known: u64,
    epoch: u64,
    pending: usize,
    age: Option<Duration>,
}

impl Progress {
    async fn capture(app: &App) -> Self {
        let state = app.state.read().await;
        Self {
            height: state.tip.height,
            known: app
                .highest_tip
                .load(std::sync::atomic::Ordering::Relaxed)
                .max(state.tip.height),
            epoch: app.genesis.epoch(state.tip.height).get(),
            pending: state.pending.len(),
            age: state.last_advance.map(|instant| instant.elapsed()),
        }
    }

    fn lag(&self) -> u64 {
        self.known.saturating_sub(self.height)
    }

    fn status(&self) -> (StatusCode, &'static str) {
        match self.age {
            None => (StatusCode::SERVICE_UNAVAILABLE, "starting"),
            Some(age) if age >= STALL_AFTER => (StatusCode::SERVICE_UNAVAILABLE, "stalled"),
            // One in-flight commit is expected while the next block is delivered.
            Some(_) if self.lag() > 1 => (StatusCode::SERVICE_UNAVAILABLE, "catching_up"),
            Some(_) => (StatusCode::OK, "advancing"),
        }
    }
}

struct Exporter {
    ctx: Context,
    height: Gauge,
    known: Gauge,
    lag: Gauge,
    epoch: Gauge,
    pending: Gauge,
    ready: Gauge,
    age: Gauge,
}

impl Exporter {
    fn new(ctx: Context) -> Self {
        Self {
            height: ctx.gauge(
                "finalized_height",
                "Last finalized block committed to PostgreSQL",
            ),
            known: ctx.gauge(
                "known_height",
                "Highest finalized height observed by this node",
            ),
            lag: ctx.gauge(
                "projection_lag_blocks",
                "Known finalized blocks still to commit",
            ),
            epoch: ctx.gauge("finalized_epoch", "Epoch of the last committed block"),
            pending: ctx.gauge("pending_events", "Events in the durable local inbox"),
            ready: ctx.gauge(
                "ready",
                "One when recently advancing and within one block of the known tip",
            ),
            age: ctx.gauge(
                "last_advance_age_ms",
                "Milliseconds since the last advance or -1 before the first",
            ),
            ctx,
        }
    }

    fn encode(&self, progress: Progress) -> String {
        let _ = self.height.try_set(progress.height);
        let _ = self.known.try_set(progress.known);
        let _ = self.lag.try_set(progress.lag());
        let _ = self.epoch.try_set(progress.epoch);
        let _ = self.pending.try_set(progress.pending);
        self.ready
            .set(i32::from(progress.status().0.is_success()).into());
        let _ = self
            .age
            .try_set(progress.age.map_or(-1, |age| age.as_millis() as i128));
        self.ctx.encode()
    }
}

#[derive(Clone)]
struct Monitor {
    app: App,
    exporter: Arc<Mutex<Exporter>>,
}

pub(super) fn router(ctx: Context, app: App) -> Router {
    Router::new()
        .route("/v1/ready", get(ready))
        .route("/metrics", get(metrics))
        .with_state(Monitor {
            app,
            exporter: Arc::new(Mutex::new(Exporter::new(ctx))),
        })
}

async fn ready(State(monitor): State<Monitor>) -> impl IntoResponse {
    let progress = Progress::capture(&monitor.app).await;
    let (code, state) = progress.status();
    (
        code,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "status": state,
            "height": progress.height,
            "knownHeight": progress.known,
            "lagBlocks": progress.lag(),
            "epoch": progress.epoch,
            "pending": progress.pending,
            "lastAdvanceAgeMs": progress.age.map(|age| age.as_millis()),
            "stallAfterMs": STALL_AFTER.as_millis(),
        })),
    )
}

async fn metrics(State(monitor): State<Monitor>) -> Result<impl IntoResponse, StatusCode> {
    // Encode at most one potentially large runtime registry at a time,
    // outside the async workers and without holding the application's lock.
    let exporter = monitor
        .exporter
        .try_lock_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let progress = Progress::capture(&monitor.app).await;
    let body = tokio::task::spawn_blocking(move || exporter.encode(progress))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_needs_recent_progress_even_at_a_recovered_height() {
        let mut progress = Progress {
            height: 230,
            known: 231,
            epoch: 7,
            pending: 1,
            age: None,
        };
        assert_eq!(
            progress.status(),
            (StatusCode::SERVICE_UNAVAILABLE, "starting")
        );
        progress.age = Some(STALL_AFTER - Duration::from_millis(1));
        assert_eq!(progress.status(), (StatusCode::OK, "advancing"));
        progress.age = Some(STALL_AFTER);
        assert_eq!(
            progress.status(),
            (StatusCode::SERVICE_UNAVAILABLE, "stalled")
        );
        progress.age = Some(Duration::ZERO);
        assert_eq!(progress.status(), (StatusCode::OK, "advancing"));
        progress.known = 240;
        assert_eq!(progress.lag(), 10);
        assert_eq!(
            progress.status(),
            (StatusCode::SERVICE_UNAVAILABLE, "catching_up")
        );
        progress.height = 240;
        assert_eq!(progress.status(), (StatusCode::OK, "advancing"));
    }
}
