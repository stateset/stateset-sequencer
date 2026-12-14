//! A bounded queue of independent submissions sharing one network and HTTP pool.
use anyhow::{ensure, Context, Result};
use futures::{stream, StreamExt};
use serde::Deserialize;
use serde_json::json;
use stateset_sequencer::consensus::{submission::Client, Genesis};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Job {
    request: PathBuf,
    proof_dir: PathBuf,
}

fn load<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected regular file");
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "oversized input");
    Ok(serde_json::from_slice(&bytes)?)
}

fn jobs(manifest: &Path) -> Result<Vec<Job>> {
    let jobs: Vec<Job> = load(manifest, 4 * 1024 * 1024)?;
    ensure!((1..=8192).contains(&jobs.len()), "expected 1 to 8192 jobs");
    // Check aliases before starting any submission, including directories
    // that do not exist yet beneath a symlinked parent.
    let mut seen = HashSet::new();
    for job in &jobs {
        let dir = &job.proof_dir;
        let target = if dir.try_exists()? {
            ensure!(dir.symlink_metadata()?.is_dir(), "expected proof directory");
            dir.canonicalize()?
        } else {
            let parent = dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            parent
                .canonicalize()?
                .join(dir.file_name().context("invalid proof directory")?)
        };
        ensure!(seen.insert(target), "duplicate proof directory");
    }
    Ok(jobs)
}

pub(super) fn run(
    client: Client,
    genesis: Genesis,
    manifest: &Path,
    timeout: Duration,
    concurrency: usize,
) -> Result<()> {
    ensure!(
        (1..=16).contains(&concurrency),
        "expected concurrency of 1 to 16"
    );
    ensure!(!timeout.is_zero(), "timeout must be positive");
    let jobs = jobs(manifest)?;
    let genesis = Arc::new(genesis);
    let client = client.pooled(&genesis)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(concurrency.min(4))
        .enable_all()
        .build()?;
    let mut results = runtime.block_on(async {
        stream::iter(jobs.into_iter().enumerate())
            .map(|(index, job)| {
                let client = client.clone();
                let genesis = genesis.clone();
                async move {
                    // Start the deadline only when this job has a slot. Keep other
                    // jobs running and their proof directories intact on failure.
                    let result = tokio::spawn(async move {
                        let request = load(&job.request, 1024 * 1024)?;
                        client
                            .submit_timed(&genesis, &request, &job.proof_dir, timeout)
                            .await
                    })
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r);
                    (index, result)
                }
            })
            .buffer_unordered(concurrency)
            .collect::<Vec<_>>()
            .await
    });
    results.sort_unstable_by_key(|(index, _)| *index);
    let failed = results.iter().filter(|(_, result)| result.is_err()).count();
    let rows: Vec<_> = results
        .into_iter()
        .map(|(index, result)| match result {
            Ok(done) => json!({"index": index, "report": done.report, "timings": done.timings}),
            Err(err) => json!({"index": index, "error": format!("{err:#}")}),
        })
        .collect();
    println!("{}", serde_json::to_string(&rows)?);
    ensure!(failed == 0, "{failed} submissions failed");
    Ok(())
}
