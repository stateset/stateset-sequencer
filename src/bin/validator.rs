//! Standalone entry point so consensus deployments cannot accidentally expose
//! the legacy direct-to-Postgres write paths.
#[path = "validator/pipeline.rs"]
mod pipeline;

use anyhow::{Context, Result};
use stateset_sequencer::{
    consensus::{self, history, membership, recovery, submission, Genesis, Proof},
    VesEventEnvelope,
};
use std::{env, fs, path::Path};

fn read<T: serde::de::DeserializeOwned>(path: &str) -> Result<T> {
    Ok(serde_json::from_slice(
        &fs::read(path).with_context(|| format!("reading {path}"))?,
    )?)
}

const USAGE: &str = "Usage
    ves-validator init-local NEW_DIR FIRST_P2P_PORT [--load-events N | --soak-batches BATCHES SIZE]
    ves-validator init-rotating NEW_DIR FIRST_P2P_PORT BLOCKS_PER_EPOCH [--protected | --governed]
    ves-validator identity-keygen CHAIN_ID P2P_ADDR NEW_DIR [--standby]
    ves-validator init-network CHAIN_ID GRANTS_JSON NEW_GENESIS [--rotating N | --governed N] PEER_JSON...
    ves-validator nominate COMMITTEE VOTING_EPOCH OUTGOING_ID P2P_ADDR NEW_DIR
    ves-validator approve-change COMMITTEE KEY_FILE CHANGE
    ves-validator join-admitted COMMITTEE KEY_FILE BOUNDARY_EPOCH EPOCH_PROOF NEW_STATE_DIR
    ves-validator join COMMITTEE KEY_FILE NEW_STATE_DIR
    ves-validator bootstrap GENESIS KEY_FILE STATE_DIR
    ves-validator api-keygen COMMITTEE NEW_DIR [--mtls] API_ADDR...
    ves-validator run COMMITTEE KEY_FILE STATE_DIR HTTP_ADDR [--peer-routes FILE] [--peer-profile standard|responsive|directed|directed-responsive] [--simplex-profile standard|lan|wan] [--recover-from FILE]... [--min-recovery-height N] [--history-archive FILE]
    ves-validator prepare-request COMMITTEE EPOCH NEW_REQUEST EVENT...
    ves-validator submit COMMITTEE REQUEST PROOF_DIR TIMEOUT_SECONDS [--timings] [--through-epoch N] HTTP_ADDR...
    ves-validator submit-many COMMITTEE MANIFEST TIMEOUT_SECONDS CONCURRENCY [--through-epoch N] HTTP_ADDR...
    ves-validator wait-receipts COMMITTEE REQUEST PROOF_DIR TIMEOUT_SECONDS [--timings] [--through-epoch N] HTTP_ADDR...
    ves-validator verify-submission COMMITTEE REQUEST PROOF_DIR [--through-epoch N]
    ves-validator verify COMMITTEE EVENT RECEIPT
    ves-validator verify-replication COMMITTEE REQUEST PROOF
    ves-validator verify-epoch COMMITTEE EPOCH EPOCH_PROOF
    ves-validator verify-batch COMMITTEE BATCH_PROOF
    ves-validator recovery-keygen NEW_DIR
    ves-validator backup-share COMMITTEE KEY_FILE STATE_DIR RECOVERY_PUBLIC NEW_BACKUP
    ves-validator verify-share-backup COMMITTEE RECOVERY_PRIVATE BACKUP
    ves-validator restore-share COMMITTEE KEY_FILE STATE_DIR RECOVERY_PRIVATE BACKUP
    ves-validator snapshot COMMITTEE HTTP_ADDR NEW_FILE [--history-archive FILE]
    ves-validator prune-history COMMITTEE FILE --keep-recent N [--dry-run]
    ves-validator rehydrate-history COMMITTEE FILE [--dry-run]
    ves-validator verify-snapshot COMMITTEE FILE
    ves-validator restore COMMITTEE FILE
    ves-validator anchor COMMITTEE HTTP_ADDR

With the stark feature
    ves-validator prove COMMITTEE
    ves-validator export-compliance COMMITTEE EVENT RECEIPT POLICY NEW_BUNDLE
    ves-validator verify-compliance COMMITTEE EVENT POLICY BUNDLE

Protected networks require a separate VES_EPOCH_KEYS_DIR per validator for bootstrap, join, join-admitted and run.
Set VES_VALIDATOR_API_POLICY to the validator policy file for run and VES_VALIDATOR_API_KEYS to a role directory for HTTP clients.
For mutual TLS set VES_VALIDATOR_API_TLS_DIR to a directory with ca.pem, cert.pem and key.pem on each side.
Set DATABASE_URL for run, snapshot, prune-history, rehydrate-history, restore, prove, anchor and export-compliance. See docs/COMMONWARE.md for a four-validator example.";

fn submission_client(addresses: &[String]) -> Result<submission::Client> {
    let (ceiling, addresses) = match addresses {
        [flag, limit, rest @ ..] if flag == "--through-epoch" => (Some(limit.parse()?), rest),
        _ => (None, addresses),
    };
    let addresses = addresses
        .iter()
        .map(|addr| addr.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let mut client = submission::Client::new(addresses)?;
    if let Some(limit) = ceiling {
        client = client.through_epoch(limit);
    }
    Ok(client)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,stateset_sequencer=info".into()),
        )
        .init();
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, dir, base, options @ ..] if cmd == "init-local" => {
            let load = match options {
                [] => None,
                [flag, n] if flag == "--load-events" => Some(Load::Independent(n.parse()?)),
                [flag, n, size] if flag == "--soak-batches" => Some(Load::Mixed {
                    batches: n.parse()?,
                    size: size.parse()?,
                }),
                _ => anyhow::bail!("{USAGE}"),
            };
            init_local(Path::new(dir), base.parse()?, None, None, load)
        }
        [cmd, name, addr, dir, options @ ..] if cmd == "identity-keygen" => {
            let standby = match options {
                [] => false,
                [flag] if flag == "--standby" => true,
                _ => anyhow::bail!("{USAGE}"),
            };
            consensus::network::identity(name, addr.parse()?, standby, Path::new(dir))
        }
        [cmd, name, grants, output, options @ ..] if cmd == "init-network" => {
            let (rotation, files) = match options {
                [flag, size, rest @ ..] if matches!(flag.as_str(), "--rotating" | "--governed") => {
                    (Some((size.parse()?, flag == "--governed")), rest)
                }
                _ => (None, options),
            };
            let peers = files.iter().map(|file| read(file)).collect::<Result<_>>()?;
            consensus::network::assemble(
                name.clone(),
                read(grants)?,
                peers,
                rotation,
                Path::new(output),
            )
        }
        [cmd, dir, base, blocks] if cmd == "init-rotating" => init_local(
            Path::new(dir),
            base.parse()?,
            Some(blocks.parse()?),
            None,
            None,
        ),
        [cmd, dir, base, blocks, flag]
            if cmd == "init-rotating" && matches!(flag.as_str(), "--protected" | "--governed") =>
        {
            init_local(
                Path::new(dir),
                base.parse()?,
                Some(blocks.parse()?),
                Some(flag),
                None,
            )
        }
        [cmd, committee, epoch, replace, address, dir] if cmd == "nominate" => {
            let change = membership::nominate(
                &read(committee)?,
                epoch.parse()?,
                replace.clone(),
                address.parse()?,
                Path::new(dir),
            )?;
            println!("{}", serde_json::to_string(&change)?);
            Ok(())
        }
        [cmd, committee, key, file] if cmd == "approve-change" => {
            let mut change: membership::Change = read(file)?;
            change.approve(
                &read(committee)?,
                &zeroize::Zeroizing::new(fs::read_to_string(key)?),
            )?;
            println!("{}", serde_json::to_string(&change)?);
            Ok(())
        }
        [cmd, committee, key, epoch, proof, dir] if cmd == "join-admitted" => membership::join(
            &read(committee)?,
            &zeroize::Zeroizing::new(fs::read_to_string(key)?),
            epoch.parse()?,
            read(proof)?,
            Path::new(dir),
        ),
        [cmd, committee, key, dir] if cmd == "join" => consensus::join(
            &read(committee)?,
            &zeroize::Zeroizing::new(fs::read_to_string(key)?),
            Path::new(dir),
        ),
        [cmd, genesis, key, dir] if cmd == "bootstrap" => consensus::bootstrap(
            read(genesis)?,
            &zeroize::Zeroizing::new(fs::read_to_string(key)?),
            Path::new(dir),
        ),
        [cmd, genesis, key, dir, http, options @ ..] if cmd == "run" => {
            let mut routes = None;
            let mut profile = None;
            let mut peer_profile = None;
            let mut history_archive = None;
            let mut recover_from = Vec::new();
            let mut min_recovery_height = None;
            for option in options.chunks(2) {
                match option {
                    [flag, file] if flag == "--peer-routes" && routes.is_none() => {
                        routes = Some(read(file)?)
                    }
                    [flag, name] if flag == "--simplex-profile" && profile.is_none() => {
                        profile = Some(name.parse()?)
                    }
                    [flag, name] if flag == "--peer-profile" && peer_profile.is_none() => {
                        peer_profile = Some(name.parse()?)
                    }
                    [flag, file] if flag == "--recover-from" => recover_from.push(file.into()),
                    [flag, file] if flag == "--history-archive" && history_archive.is_none() => {
                        history_archive = Some(file.into());
                    }
                    [flag, height]
                        if flag == "--min-recovery-height" && min_recovery_height.is_none() =>
                    {
                        min_recovery_height = Some(height.parse()?);
                    }
                    _ => anyhow::bail!("{USAGE}"),
                }
            }
            consensus::run_with_options(
                read(genesis)?,
                &zeroize::Zeroizing::new(fs::read_to_string(key)?),
                Path::new(dir),
                http.parse()?,
                &env::var("DATABASE_URL")?,
                consensus::ValidatorOptions {
                    routes: routes.unwrap_or_default(),
                    profile: profile.unwrap_or_default(),
                    peer_profile: peer_profile.unwrap_or_default(),
                    history_archive,
                    recover_from,
                    min_recovery_height,
                },
            )
        }
        [cmd, committee, dir, addresses @ ..] if cmd == "api-keygen" => {
            let (mtls, addresses) = match addresses {
                [flag, rest @ ..] if flag == "--mtls" => (true, rest),
                _ => (false, addresses),
            };
            let addresses = addresses
                .iter()
                .map(|addr| addr.parse())
                .collect::<Result<Vec<_>, _>>()?;
            let keygen = if mtls {
                consensus::api_keygen_mtls
            } else {
                consensus::api_keygen
            };
            keygen(&read(committee)?, Path::new(dir), &addresses)
        }
        [cmd, dir] if cmd == "recovery-keygen" => {
            println!("{}", recovery::keygen(Path::new(dir))?);
            Ok(())
        }
        [cmd, committee, key, dir, recovery_key, backup]
            if cmd == "backup-share" || cmd == "restore-share" =>
        {
            let action = if cmd == "backup-share" {
                recovery::backup
            } else {
                recovery::restore
            };
            let identity = zeroize::Zeroizing::new(fs::read_to_string(key)?);
            let binding = action(
                &read(committee)?,
                &identity,
                Path::new(dir),
                Path::new(recovery_key),
                Path::new(backup),
            )?;
            println!("{}", serde_json::to_string(&binding)?);
            Ok(())
        }
        [cmd, committee, key, backup] if cmd == "verify-share-backup" => {
            let binding = recovery::verify(&read(committee)?, Path::new(key), Path::new(backup))?;
            println!("{}", serde_json::to_string(&binding)?);
            Ok(())
        }
        [cmd, committee, address, output, options @ ..] if cmd == "snapshot" => {
            let archive = match options {
                [] => None,
                [flag, file] if flag == "--history-archive" => Some(Path::new(file)),
                _ => anyhow::bail!("{USAGE}"),
            };
            let header = tokio::runtime::Runtime::new()?.block_on(
                consensus::snapshot::export_with_history(
                    &read(committee)?,
                    &env::var("DATABASE_URL")?,
                    address.parse()?,
                    Path::new(output),
                    archive,
                ),
            )?;
            println!("{}", serde_json::to_string(&header)?);
            Ok(())
        }
        [cmd, committee, file, options @ ..]
            if cmd == "prune-history" || cmd == "rehydrate-history" =>
        {
            let (options, dry_run) = match options {
                [args @ .., flag] if flag == "--dry-run" => (args, true),
                args => (args, false),
            };
            let retention = match (cmd.as_str(), options) {
                ("prune-history", [flag, count]) if flag == "--keep-recent" => {
                    history::Retention::KeepRecent(count.parse()?)
                }
                ("rehydrate-history", []) => history::Retention::Rehydrate,
                _ => anyhow::bail!("{USAGE}"),
            };
            let report = tokio::runtime::Runtime::new()?.block_on(history::maintain(
                &read(committee)?,
                &env::var("DATABASE_URL")?,
                Path::new(file),
                retention,
                dry_run,
            ))?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(())
        }
        [cmd, committee, file] if cmd == "verify-snapshot" || cmd == "restore" => {
            let genesis = read(committee)?;
            let path = Path::new(file);
            let runtime = tokio::runtime::Runtime::new()?;
            let header = if cmd == "restore" {
                runtime.block_on(consensus::snapshot::restore(
                    &genesis,
                    &env::var("DATABASE_URL")?,
                    path,
                ))?
            } else {
                runtime.block_on(consensus::snapshot::verify(&genesis, path))?
            };
            println!("{}", serde_json::to_string(&header)?);
            Ok(())
        }
        [cmd, committee, epoch, proof] if cmd == "verify-epoch" => {
            let proof: consensus::EpochProof = read(proof)?;
            println!(
                "{}",
                serde_json::to_string(&proof.verify(&read(committee)?, epoch.parse()?)?)?
            );
            Ok(())
        }
        [cmd, committee, proof] if cmd == "verify-batch" => {
            let proof: consensus::BatchProof = read(proof)?;
            proof.verify(&read(committee)?)?;
            println!("{}", serde_json::to_string(&proof.batch)?);
            Ok(())
        }
        [cmd, committee, address] if cmd == "anchor" => {
            tokio::runtime::Runtime::new()?.block_on(consensus::anchor(
                read(committee)?,
                &env::var("DATABASE_URL")?,
                address.parse()?,
            ))
        }
        [cmd, committee, epoch, output, events @ ..] if cmd == "prepare-request" => {
            let events = events
                .iter()
                .map(|path| read(path))
                .collect::<Result<Vec<_>>>()?;
            submission::prepare(&read(committee)?, epoch.parse()?, events, Path::new(output))
        }
        [cmd, committee, manifest, seconds, concurrency, addresses @ ..]
            if cmd == "submit-many" =>
        {
            pipeline::run(
                submission_client(addresses)?,
                read(committee)?,
                Path::new(manifest),
                std::time::Duration::from_secs(seconds.parse()?),
                concurrency.parse()?,
            )
        }
        [cmd, committee, request, dir, seconds, addresses @ ..]
            if cmd == "submit" || cmd == "wait-receipts" =>
        {
            let genesis = read(committee)?;
            let request = read(request)?;
            let dir = Path::new(dir);
            let timeout = std::time::Duration::from_secs(seconds.parse()?);
            let (timed, addresses) = match addresses {
                [flag, rest @ ..] if flag == "--timings" => (true, rest),
                _ => (false, addresses),
            };
            let client = submission_client(addresses)?;
            let report = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    if cmd == "submit" {
                        client.submit_timed(&genesis, &request, dir, timeout).await
                    } else {
                        client
                            .wait_receipts_timed(&genesis, &request, dir, timeout)
                            .await
                    }
                })?;
            if timed {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{}", serde_json::to_string(&report.report)?);
            }
            Ok(())
        }
        [cmd, committee, request, dir, options @ ..] if cmd == "verify-submission" => {
            let genesis = read(committee)?;
            let request = read(request)?;
            let dir = Path::new(dir);
            let report = match options {
                [] => submission::verify(&genesis, &request, dir)?,
                [flag, limit] if flag == "--through-epoch" => {
                    submission::verify_through(&genesis, &request, dir, limit.parse()?)?
                }
                _ => anyhow::bail!("{USAGE}"),
            };
            println!("{}", serde_json::to_string(&report)?);
            Ok(())
        }
        [cmd, genesis, request, proof] if cmd == "verify-replication" => {
            let proof: consensus::ReplicationProof = read(proof)?;
            let request: consensus::ReplicationRequest = read(request)?;
            proof.verify(&read(genesis)?, &request)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "replicated", "epoch": request.epoch, "events": request.events.len()
                })
            );
            Ok(())
        }
        [cmd, genesis, event, proof] if cmd == "verify" => {
            let genesis: Genesis = read(genesis)?;
            let event: VesEventEnvelope = read(event)?;
            let proof: Proof = read(proof)?;
            proof.verify(&genesis, &event)?;
            println!("{}", serde_json::to_string(&proof.outcome)?);
            Ok(())
        }
        #[cfg(feature = "stark")]
        [cmd, committee] if cmd == "prove" => {
            let genesis = read(committee)?;
            let database = env::var("DATABASE_URL")?;
            tokio::runtime::Runtime::new()?
                .block_on(consensus::compliance::prove(&genesis, &database))
        }
        #[cfg(feature = "stark")]
        [cmd, committee, event, receipt, policy, output] if cmd == "export-compliance" => {
            let bundle =
                tokio::runtime::Runtime::new()?.block_on(consensus::compliance::export(
                    &read(committee)?,
                    &env::var("DATABASE_URL")?,
                    &read(event)?,
                    read(receipt)?,
                    &read(policy)?,
                ))?;
            let mut options = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.write(true).create_new(true).open(output)?;
            serde_json::to_writer(&mut file, &bundle)?;
            file.sync_all()?;
            Ok(())
        }
        #[cfg(feature = "stark")]
        [cmd, committee, event, policy, bundle] if cmd == "verify-compliance" => {
            let proof: consensus::compliance::ComplianceBundle = read(bundle)?;
            proof.verify(&read(committee)?, &read(event)?, &read(policy)?)?;
            println!("{}", serde_json::to_string(&proof.receipt.outcome)?);
            Ok(())
        }
        _ => anyhow::bail!("{USAGE}"),
    }
}

#[derive(Clone, Copy)]
enum Load {
    Independent(usize),
    Mixed { batches: usize, size: usize },
}

/// Local fixtures only. Every invocation creates new identities and a new network.
fn init_local(
    dir: &Path,
    base: u16,
    blocks: Option<u64>,
    mode: Option<&str>,
    load: Option<Load>,
) -> Result<()> {
    use stateset_sequencer::{
        consensus::Grant,
        crypto::AgentSigningKey,
        domain::{AgentKeyId, EntityType, EventType},
        infra::postgres::AgentEventPolicy,
        AgentId, StoreId, TenantId,
    };
    use std::io::Write;
    use uuid::Uuid;
    anyhow::ensure!((1024..=65532).contains(&base), "invalid initial port");
    match load {
        Some(Load::Independent(count)) => anyhow::ensure!(
            (1..=16384).contains(&count),
            "expected 1 to 16384 load events"
        ),
        Some(Load::Mixed { batches, size }) => anyhow::ensure!(
            (2..=64).contains(&size) && (10..=131072 / size).contains(&batches),
            "expected at least 10 batches of 2 to 64 events and at most 131072 events"
        ),
        None => {}
    }
    if let Some(len) = blocks {
        anyhow::ensure!(
            base <= 65531 && (16..=1_000_000).contains(&len),
            "invalid initial port or epoch length"
        );
    }
    fs::create_dir(dir)?;
    let mut validators = std::collections::BTreeMap::new();
    let mut rotation = None;
    for i in 0..(4 + u16::from(blocks.is_some())) {
        let key = AgentSigningKey::generate();
        let id = hex::encode(key.public_key_bytes());
        let address = ([127, 0, 0, 1], base + i).into();
        if i == 4 {
            rotation = Some(consensus::Rotation {
                blocks_per_epoch: blocks.context("missing epoch length")?,
                protected: mode.is_some(),
                governed: mode == Some("--governed"),
                standby: id,
                address,
                output: None,
            });
        } else {
            validators.insert(id, address);
        }
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{i}.key")))?
            .write_all(hex::encode(key.to_bytes()).as_bytes())?;
    }
    let key = AgentSigningKey::generate();
    let tenant = TenantId::new();
    let store = StoreId::new();
    let agent = AgentId::new();
    let mut genesis = Genesis {
        public_polynomial: None,
        rotation,
        chain_id: format!("local-{}", Uuid::new_v4()),
        validators,
        agents: vec![Grant {
            store_id: store.0,
            key_id: 1,
            public_key: hex::encode(key.public_key_bytes()),
            policy: AgentEventPolicy {
                tenant_id: tenant.0,
                agent_id: agent.0,
                allowed_event_types: vec!["order.*".into()],
                allowed_entity_types: vec!["order".into()],
                require_base_version: true,
                max_payload_bytes: Some(65536),
                enabled: true,
            },
        }],
    };
    let secondary = StoreId::new();
    if matches!(load, Some(Load::Mixed { .. })) {
        genesis.agents.push(Grant {
            store_id: secondary.0,
            ..genesis.agents[0].clone()
        });
    }
    fs::write(
        dir.join("genesis.json"),
        serde_json::to_vec_pretty(&genesis)?,
    )?;
    fs::write(
        dir.join("policy.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "policyId":"aml.threshold","policyParams":{"threshold":10000}
        }))?,
    )?;
    let signed = |i: usize, store, entity: String, version, command| {
        let mut event = VesEventEnvelope::new_plaintext(
            tenant,
            store,
            agent,
            AgentKeyId::new(1),
            EntityType::order(),
            entity,
            EventType::from("order.updated"),
            serde_json::json!({"change":i,"amount":if i == 2 {15000} else {2500}}),
            &key,
        );
        event.base_version = Some(version);
        event.command_id = Some(command);
        event.sign_execution_controls(&key);
        event
    };
    let versions = match load {
        Some(Load::Mixed { batches, size }) => {
            // Stream presigned batches without persisting the agent key. One
            // store gets four times the traffic. Two batches per ten race a
            // version or a command. The post-load pressure probe is conflict-free.
            let mut out = std::io::BufWriter::new(fs::File::create_new(dir.join("soak.jsonl"))?);
            let mut next = 0;
            for (batch, n) in std::iter::repeat_n(size, batches)
                .chain([256, 256, 2])
                .enumerate()
            {
                let timed = batch < batches;
                let target = if timed && batch % 5 == 4 {
                    secondary
                } else {
                    store
                };
                let shared = Uuid::new_v4();
                let mut events = Vec::with_capacity(n);
                for j in 0..n {
                    let entity = if timed && batch % 10 == 0 && j == 1 {
                        next - 1
                    } else {
                        next
                    };
                    let command = if timed && batch % 10 == 5 && j < 2 {
                        shared
                    } else {
                        Uuid::new_v4()
                    };
                    events.push(signed(next, target, format!("load-{entity}"), 0, command));
                    next += 1;
                }
                serde_json::to_writer(&mut out, &events)?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
            return Ok(());
        }
        Some(Load::Independent(count)) => vec![0; count],
        None => vec![0, 0, 1, 2, 2, 3],
    };
    let command = Uuid::new_v4();
    for (i, version) in versions.into_iter().enumerate() {
        let entity = if load.is_some() {
            format!("load-{i}")
        } else {
            "order-123".to_owned()
        };
        let id = if load.is_none() && (i == 0 || i == 3) {
            command
        } else {
            Uuid::new_v4()
        };
        let event = signed(i, store, entity, version, id);
        fs::write(
            dir.join(format!("event-{i}.json")),
            serde_json::to_vec_pretty(&event)?,
        )?;
    }
    Ok(())
}
