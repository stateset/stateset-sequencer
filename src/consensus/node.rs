//! One validator per process, with fixed, scheduled or governed membership.
use super::Scheme;
use super::{
    application::{App, Delivery, State},
    block::{VesBlock, MAX_BODY},
    checkpoint,
    discovery::{directed_links, PeerRoute, Routes, Transport},
    dkg::Secrets,
    epoch::{Boundary, LiveSchedule, Registry, Schedule},
    execution::key_bytes,
    inbox::Inbox,
    recovery,
    store::Store,
    vault::Origin,
    Genesis, PeerProfile, SimplexProfile,
};
use anyhow::{ensure, Context as _, Result};
use commonware_broadcast::{buffered, Broadcaster};
use commonware_codec::{Copying, DecodeExt};
use commonware_consensus::{
    marshal::{
        self,
        core::Actor,
        resolver::p2p as backfill,
        standard::{Inline, Standard},
    },
    simplex::{
        self,
        elector::{Random, RandomVersion},
        types::Finalization,
        ForwardPolicy,
    },
    types::{Epoch, FixedEpocher, ViewDelta},
};
use commonware_consensus::{simplex::elector::RoundRobin, Reporters};
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::Reveal,
        primitives::{
            sharing::{Mode, ModeVersion},
            variant::MinSig,
        },
    },
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest,
    ChaCha20Poly1305, Digested, Digestible, Sha256, Signer,
};
use commonware_glue::dkg::{
    self, fence::Fence, network::AddressableManager as EpochManager, orchestrator, reshare,
    state_sync,
};
use commonware_p2p::{
    authenticated::{self, lookup},
    utils::StaticProvider,
    Address, AddressableManager, Receiver, Recipients, Sender,
};
use commonware_parallel::Sequential;
use commonware_runtime::{buffer::paged::CacheRef, tokio as rt, Quota, Runner, Supervisor};
use commonware_storage::{archive::prunable, translator::TwoCap};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{ordered::Map, NZDuration, NZUsize, NZU16, NZU32, NZU64};
use std::{
    fs,
    net::SocketAddr,
    num::NonZeroUsize,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, RwLock};

const MAIL: NonZeroUsize = NZUsize!(256);
const IO: NonZeroUsize = NZUsize!(65536);

fn archive<C>(name: &str, cache: CacheRef, codec_config: C) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{name}-meta"),
        key_partition: format!("{name}-keys"),
        value_partition: format!("{name}-values"),
        key_page_cache: cache,
        compression: None,
        codec_config,
        items_per_section: NZU64!(4096),
        key_write_buffer: IO,
        value_write_buffer: IO,
        replay_buffer: IO,
    }
}

struct Startup {
    started: Instant,
    peer_profile: PeerProfile,
    scheme: Scheme,
    access: Option<super::access::Access>,
    routes: Routes,
    material: Option<(std::num::NonZeroU64, Secrets)>,
    restored: Option<(VesBlock, Finalization<Scheme, Digest>)>,
    observer: Option<Boundary>,
}

/// Retain the original vote journal even when restoring the database from certified history.
pub fn run(
    genesis: Genesis,
    secret: &str,
    dir: &Path,
    listen: SocketAddr,
    database: &str,
) -> Result<()> {
    run_with_routes(genesis, secret, dir, listen, database, Vec::new())
}

/// Use node-local TCP forwarders for selected outbound connections.
pub fn run_with_routes(
    genesis: Genesis,
    secret: &str,
    dir: &Path,
    listen: SocketAddr,
    database: &str,
    routes: Vec<PeerRoute>,
) -> Result<()> {
    run_with_profile(
        genesis,
        secret,
        dir,
        listen,
        database,
        routes,
        SimplexProfile::default(),
    )
}

/// Start a validator with explicit, node-local Simplex timing.
pub fn run_with_profile(
    genesis: Genesis,
    secret: &str,
    dir: &Path,
    listen: SocketAddr,
    database: &str,
    routes: Vec<PeerRoute>,
    profile: SimplexProfile,
) -> Result<()> {
    run_with_options(
        genesis,
        secret,
        dir,
        listen,
        database,
        ValidatorOptions {
            routes,
            profile,
            ..Default::default()
        },
    )
}

#[derive(Default)]
pub struct ValidatorOptions {
    pub routes: Vec<PeerRoute>,
    pub profile: SimplexProfile,
    pub peer_profile: PeerProfile,
    /// Read pruned block bodies from this operator-provided certified archive.
    pub history_archive: Option<std::path::PathBuf>,
    /// Opt in to restoring a replacement database using the original journal.
    pub recover_from: Vec<std::path::PathBuf>,
    pub min_recovery_height: Option<u64>,
}

pub fn run_with_options(
    genesis: Genesis,
    secret: &str,
    dir: &Path,
    listen: SocketAddr,
    database: &str,
    options: ValidatorOptions,
) -> Result<()> {
    let started = Instant::now();
    let ValidatorOptions {
        routes,
        profile,
        peer_profile,
        history_archive,
        recover_from,
        min_recovery_height,
    } = options;
    ensure!(
        !peer_profile.directed() || genesis.rotation.is_none(),
        "directed peer dialing requires a fixed committee"
    );
    if let Some(height) = min_recovery_height {
        ensure!(
            !recover_from.is_empty() && (1..=i64::MAX as u64).contains(&height),
            "a positive minimum recovery height requires --recover-from"
        );
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    lock.try_lock().context("validator directory is in use")?;
    let signer = recovery::identity(&genesis, secret, dir)?;
    let access = super::access::Access::load(&genesis, listen, dir)?;
    let routes = Routes::new(&signer.public_key(), routes)?;
    let peers = super::membership::admission(&genesis, &signer.public_key(), dir)?;
    let observer = peers.is_some()
        || genesis
            .rotation
            .as_ref()
            .is_some_and(|r| r.standby == hex::encode(signer.public_key().as_ref()));
    let scheme = if genesis.rotation.is_some() {
        Scheme::verifier(
            &genesis.namespace()?,
            genesis.committee()?,
            genesis.sharing(genesis.validators.len())?,
        )
    } else {
        recovery::scheme(&genesis, &signer.public_key(), recovery::read_share(dir)?)?
    };
    let marker = dir.join("identity");
    let identity = recovery::marker(&genesis, &signer.public_key())?;
    if marker.exists() {
        ensure!(
            fs::read_to_string(&marker)? == identity,
            "journal identity mismatch"
        );
    } else {
        ensure!(!dir.join("journal").exists(), "unidentified journal");
    }
    let mut material = if let Some(r) = &genesis.rotation {
        genesis.root()?;
        let secrets = Secrets::rotating(&genesis, &signer, dir, observer)?;
        Some((NZU64!(r.blocks_per_epoch), secrets))
    } else {
        None
    };
    if !marker.try_exists()? {
        super::dkg::write_atomic(&marker, identity.as_bytes())?;
    }
    let has_votes = if material.is_some() {
        dir.join("journal/marshal-application-metadata").is_dir()
    } else {
        recovery::vote_view(dir)?.is_some()
    };
    let cfg = rt::Config::new()
        .with_worker_threads(3)
        .with_storage_directory(dir.join("journal"));
    rt::Runner::new(cfg).start(|ctx| async move {
        let mut recovery = super::telemetry::Recovery::default();
        let database_start = Instant::now();
        let (pool, _exclusive) = super::store::exclusive_pool(database).await?;
        recovery.database_init_ms = database_start.elapsed().as_millis();
        let cache = if has_votes {
            checkpoint::load(dir, &signer.public_key(), genesis.id()?).unwrap_or_else(|error| {
                tracing::warn!(%error, "ignoring invalid checkpoint, replaying from genesis");
                None
            })
        } else {
            None
        };
        let cache = cache.map(|(tip, ledger, stats)| {
            recovery.checkpoint = Some(stats);
            (tip, ledger)
        });
        let preparing = Instant::now();
        let (store, tip, mut ledger, loaded) = if !recover_from.is_empty()
            && super::snapshot::empty(&pool).await?
        {
            ensure!(
                has_votes,
                "automatic recovery requires the original vote journal"
            );
            let minimum = min_recovery_height
                .unwrap_or(1)
                .max(cache.as_ref().map_or(0, |(tip, _)| tip.height));
            drop(cache);
            recovery.database_init_ms += preparing.elapsed().as_millis();
            let restoring = Instant::now();
            let (store, tip, ledger) =
                super::snapshot::recover_empty(&genesis, pool, &recover_from, minimum).await?;
            recovery.archive_restore_ms = Some(restoring.elapsed().as_millis());
            (store, tip, ledger, 0)
        } else {
            if !recover_from.is_empty() {
                // Do not migrate unrelated databases or continue over the
                // genesis-only residue of an interrupted restore.
                let valid: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT FROM ves_consensus_blocks WHERE height=0 AND digest=$1)
                     AND EXISTS(SELECT FROM ves_consensus_blocks WHERE height >= $2)",
                )
                .bind(genesis.root()?.header.hash().as_slice())
                .bind(i64::try_from(min_recovery_height.unwrap_or(1))?)
                .fetch_one(&pool)
                .await
                .context("expected an empty database or existing validator history")?;
                ensure!(valid, "wrong or incomplete validator database");
            }
            let (mut store, initial) = Store::initialize(pool, &genesis).await?;
            store.history =
                super::history::History::open(&genesis, &store.pool, history_archive.as_deref())
                    .await?;
            recovery.database_init_ms += preparing.elapsed().as_millis();
            let replay = Instant::now();
            let (tip, ledger, loaded, events) = store.recover(&genesis, initial, cache).await?;
            recovery.replay_ms = replay.elapsed().as_millis();
            recovery.replayed_blocks = tip.height - loaded;
            recovery.replayed_events = events;
            (store, tip, ledger, loaded)
        };
        recovery.recovered_height = tip.height;
        let (worker, mut control) = checkpoint::Worker::new(dir, signer.clone(), loaded);
        control.recovery = recovery;
        let restored = super::snapshot::restored(&store, &genesis).await?;
        let origin = material.as_ref().and_then(|(_, secrets)| secrets.origin());
        let fresh = tip.height > 0 && !has_votes;
        let pinned = restored
            .as_ref()
            .is_some_and(|(block, _)| Some(block.header.hash()) == origin.map(|o| o.anchor));
        ensure!(
            has_votes || origin.is_none() || pinned,
            "missing observer startup archive"
        );
        let observer = if fresh || pinned {
            let peers = peers
                .as_ref()
                .context("missing vote journal for an active validator")?;
            let (block, _) = restored
                .as_ref()
                .context("missing certified observer archive")?;
            ensure!(
                !fresh || block.header == tip,
                "missing vote journal for an active validator"
            );
            let (info, boundary) = peers
                .observer_boundary(
                    &genesis,
                    &store,
                    &ledger.membership,
                    block.header.height,
                    &signer.public_key(),
                )
                .await?;
            let start = Origin {
                anchor: block.header.hash(),
                boundary,
            };
            if fresh {
                let (_, secrets) = material.as_mut().context("missing observer vault")?;
                secrets.pin_origin(start)?;
            } else {
                ensure!(origin == Some(start), "observer epoch boundary changed");
            }
            Some(info)
        } else {
            None
        };
        ledger.verified = Some(Arc::default());
        let pending = store.pending(&genesis, &ledger).await?;
        let change = store.pending_change(&genesis, &tip, &ledger).await?;
        let app = App {
            profile,
            queued: Arc::default(),
            delivered: Arc::default(),
            highest_tip: Arc::new(std::sync::atomic::AtomicU64::new(tip.height)),
            peers: peers.map(Arc::new),
            registry: Registry::new(&genesis, scheme.clone())?,
            genesis: Arc::new(genesis),
            state: Arc::new(RwLock::new(State {
                tip,
                last_advance: None,
                ledger,
                pending,
                change,
            })),
        };
        start(
            ctx,
            app,
            Arc::new(store),
            signer,
            Startup {
                started,
                peer_profile,
                scheme,
                access,
                routes,
                material,
                restored,
                observer,
            },
            listen,
            (worker, control),
        )
        .await
    })
}

async fn start(
    ctx: rt::Context,
    app: App,
    store: Arc<Store>,
    signer: PrivateKey,
    Startup {
        started,
        peer_profile,
        scheme,
        access,
        routes,
        material,
        restored,
        observer,
    }: Startup,
    http: SocketAddr,
    checkpoints: (checkpoint::Worker, checkpoint::Control),
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(http).await?;
    let timing = app.profile.timing();
    let genesis = &app.genesis;
    let me = signer.public_key();
    let committee = genesis.committee()?;
    let n = committee.len() as u32;
    let size = commonware_p2p::max_message_size([
        super::replication::MAX_REQUEST,
        orchestrator::max_payload_size::<Scheme, Digest>(n),
        dkg::max_payload_size::<MinSig, PublicKey>(NZU32!(n)),
        marshal::max_payload_size::<Standard<VesBlock>, Scheme>(n, &()),
    ]);
    let admitted_addr = app.peers.as_ref().map(|peers| peers.admission.address);
    let PeerNetwork {
        mut net,
        oracle,
        peers,
        settings,
    } = connect(
        &ctx,
        genesis,
        signer.clone(),
        size,
        admitted_addr,
        peer_profile,
    )?;
    let mut transport = Transport {
        oracle: oracle.clone(),
        hints: app.peers.clone(),
        routes,
        fixed: None,
    };
    if peer_profile.directed() {
        transport.fixed = Some(StaticProvider::new(0, peers.keys().clone()));
        transport.track(0, directed_links(&me, peers)?);
    } else if material.is_none() {
        transport.track(0, peers);
    }
    let rate = Quota::per_second(NZU32!(64));
    let votes = net.register(0, rate);
    let certs = net.register(1, rate);
    let repair = net.register(2, rate);
    let sync = net.register(3, rate);
    let broadcast = net.register(4, rate);
    let (mut outbound, mut inbound) = net.register(5, Quota::per_second(NZU32!(16)));
    let dealings = material.as_ref().map(|_| net.register(6, rate));
    let requests = net.register(7, Quota::per_second(NZU32!(16)));
    let acknowledgments = net.register(8, Quota::per_second(NZU32!(16)));
    let (replication, service) = super::replication::channel(signer.clone());
    let network = net.start();
    let resolver = backfill::init(
        ctx.child("backfill"),
        backfill::Config {
            public_key: me.clone(),
            peer_provider: transport.clone(),
            blocker: oracle.clone(),
            mailbox_size: MAIL,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(200),
            priority_requests: false,
            priority_responses: false,
        },
        sync,
    );
    let (broadcaster, buffer) = buffered::Engine::new(
        ctx.child("broadcast"),
        buffered::Config {
            public_key: me,
            mailbox_size: MAIL,
            deque_size: 16,
            priority: false,
            codec_config: (),
            peer_provider: transport.clone(),
            blocker: oracle.clone(),
            strategy: Sequential,
        },
    );
    let broadcasting = broadcaster.start(broadcast);
    let cache = CacheRef::new(NZU16!(4096), NZUsize!(512));
    let certificates = prunable::Archive::init(
        ctx.child("certificates"),
        archive("certificates", cache.clone(), ()),
    )
    .await?;
    let blocks =
        prunable::Archive::init(ctx.child("blocks"), archive("blocks", cache.clone(), ())).await?;
    let root: Digested<VesBlock> = Digested::compute(genesis.root()?, &Sequential).await;
    // Seed Marshal's local buffer so the imported anchor remains available
    // even if peers have pruned its block. No network recipients are needed.
    let mut sync_material = None;
    let (start, consensus_floor, anchor) = match restored {
        Some((block, cert)) => {
            if let Some(info) = observer {
                app.registry.install_verifier(&info);
                sync_material = Some(state_sync::StateSync {
                    info,
                    floor: cert.clone(),
                });
            }
            let anchor = super::snapshot::Anchor {
                header: block.header.clone(),
                certificate: hex::encode(commonware_codec::Encode::encode(&cert)),
            };
            let block = Digested::compute(block, &Sequential).await;
            let _ = buffer.broadcast(Recipients::Some(vec![]), block);
            (
                marshal::Start::Floor(cert.clone()),
                simplex::Floor::Finalized(cert),
                Some(Arc::new(anchor)),
            )
        }
        None => (
            marshal::Start::Genesis(root.clone()),
            simplex::Floor::Genesis(root.digest()),
            None,
        ),
    };
    // Existing voters must resume their own DKG journal, even when the
    // restored database is newer. Only a pinned observer has a sync floor.
    let start = if material.is_some() && sync_material.is_none() {
        marshal::Start::Genesis(root.clone())
    } else {
        start
    };
    let epocher = FixedEpocher::new(material.as_ref().map_or(NZU64!(1_000_000_000_000), |x| x.0));
    let (actor, mailbox, floor) = Actor::<_, Standard<VesBlock>, _, _, _, _, _>::init(
        ctx.child("marshal"),
        certificates,
        blocks,
        marshal::Config {
            provider: app.registry.clone(),
            epocher: epocher.clone(),
            start,
            partition_prefix: "marshal".into(),
            mailbox_size: MAIL,
            view_retention: ViewDelta::new(32),
            prunable_items_per_section: NZU64!(4096),
            page_cache: cache.clone(),
            replay_buffer: IO,
            key_write_buffer: IO,
            value_write_buffer: IO,
            block_codec_config: (),
            max_repair: NZUsize!(16),
            max_pending_acks: NZUsize!(1),
            strategy: Sequential,
        },
    )
    .await;
    let height = app.state.read().await.tip.height;
    ensure!(
        floor.processed().map_or(0, |p| p.height().get()) <= height,
        "database is behind acknowledged journal"
    );
    if let Some((length, secrets)) = &material {
        let processed = floor.processed().map_or(0, |p| p.height().get());
        let observer_start = if sync_material.is_some() {
            let initial = anchor
                .as_ref()
                .context("missing observer origin")?
                .header
                .height;
            ensure!(
                processed >= initial || (floor.processed().is_none() && height == initial),
                "observer journal does not cover its archive"
            );
            (height == initial).then_some(initial)
        } else {
            None
        };
        secrets.check_history(processed, length.get(), observer_start)?;
    }
    let (send, recv) = mpsc::channel(1);
    let monitor = super::faults::Monitor::start(ctx.child("ves_faults"), app.registry.clone());
    let reporter = Delivery {
        blocks: send,
        highest_tip: app.highest_tip.clone(),
    };
    let (delivery, consensus, resharing) = if let Some((length, secrets)) = material {
        let plan = state_sync::Plan::<Scheme, Standard<VesBlock>>::init(
            ctx.child("epoch_plan"),
            state_sync::Config {
                partition_prefix: "epochs".into(),
                max_participants: NZU32!(64),
                max_supported_mode: ModeVersion::v0(),
                block_codec_config: (),
            },
            // A restart loads the persisted plan. Never reset its progress.
            if floor.processed().is_none() {
                sync_material
            } else {
                None
            },
        )
        .await;
        let (fence, gate) = Fence::new();
        let manager = EpochManager::new(transport);
        let (protocol, records) = reshare::Actor::new(
            ctx.child("resharing"),
            reshare::Config {
                signer,
                manager: manager.clone(),
                blocker: oracle.clone(),
                participants_provider: LiveSchedule {
                    initial: Schedule::new(genesis)?,
                    state: app.state.clone(),
                    length: length.get(),
                },
                secret_store: secrets,
                strategy: Sequential,
                registrar: app.registry.clone(),
                marshal: mailbox.clone(),
                state_sync: plan.clone(),
                fence,
                namespace: [b"STATESET_VES_RESHARE_V1".as_slice(), &genesis.id()?]
                    .concat()
                    .leak(),
                sharing_mode: Mode::NonZeroCounter,
                reveal: Reveal::V1,
                mailbox_size: MAIL,
                partition_prefix: "reshare".into(),
                page_cache: cache.clone(),
                write_buffer: IO,
                replay_buffer: IO,
                max_participants: NZU32!(64),
                blocks_per_epoch: length,
            },
        );
        let handling = protocol.start(dealings.context("missing reshare channel")?);
        let wrapped = reshare::Application::new(
            super::application::Rotating(app.clone()),
            records.clone(),
            length,
        );
        let inline = Inline::new(ctx.child("application"), wrapped, mailbox.clone(), epocher);
        let (driver, changes) = orchestrator::Actor::new(
            ctx.child("epochs"),
            orchestrator::Config {
                manager,
                oracle,
                provider: app.registry.clone(),
                marshal: mailbox.clone(),
                application: monitor.observe(inline),
                strategy: Sequential,
                gate,
                state_sync: plan,
                blocks_per_epoch: length,
                mailbox_size: MAIL,
                partition_prefix: "epochs".into(),
                simplex: orchestrator::SimplexConfig {
                    elector: RoundRobin::<Sha256>::default(),
                    mailbox_size: MAIL,
                    replay_buffer: IO,
                    write_buffer: IO,
                    page_cache: cache,
                    leader_timeout: timing.leader,
                    certification_timeout: timing.certification,
                    timeout_retry: timing.retry,
                    view_retention: ViewDelta::new(32),
                    skip: timing.skip,
                    fetch_timeout: NZDuration!(Duration::from_secs(2)),
                    fetch_retry_delay: Duration::from_millis(200),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            },
        );
        let consensus = driver.start(votes, certs, repair);
        let delivery = actor.start(
            Reporters::from((reporter, Reporters::from((changes, records)))),
            buffer,
            resolver,
        );
        (delivery, consensus, Some(handling))
    } else {
        let inline = Inline::new(
            ctx.child("application"),
            app.clone(),
            mailbox.clone(),
            epocher,
        );
        let delivery = actor.start(reporter, buffer, resolver);
        let engine = simplex::Engine::new(
            ctx.child("simplex"),
            fixed_config(
                scheme,
                oracle,
                monitor.observe(inline),
                "votes".into(),
                consensus_floor,
                cache,
                timing,
            ),
        );
        let consensus = engine.start(votes, certs, repair);
        (delivery, consensus, None)
    };
    let reshare_task = async {
        match resharing {
            Some(handle) => {
                let _ = handle.await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let (relay, mut queue) = mpsc::channel::<Vec<u8>>(64);
    let verified = app.state.read().await.ledger.verified.clone();
    let (inbox, submissions) = Inbox::channel(app.genesis.clone(), verified);
    let (worker, mut checkpoint) = checkpoints;
    checkpoint.recovery.startup_ms = started.elapsed().as_millis();
    tracing::info!(recovery = ?checkpoint.recovery, "validator recovery complete");
    let router = super::rpc::router(
        app.clone(),
        store.clone(),
        mailbox,
        super::rpc::Admission {
            relay,
            inbox: inbox.clone(),
            replication,
        },
        checkpoint,
        anchor,
        settings,
    )
    .merge(super::telemetry::router(ctx.child("ves"), app.clone()));
    let gossip = async {
        let mut offset = 0;
        let mut retry = tokio::time::interval(Duration::from_secs(2));
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = retry.tick() => {
                    let state = app.state.read().await;
                    if let Some(change) = &state.change {
                        outbound.send(Recipients::All, serde_json::to_vec(change)?, false);
                    }
                    let batch = state.relay_batch(&mut offset)?;
                    if let Some(bytes) = batch {
                        outbound.send(Recipients::All, bytes, false);
                    }
                }
                Some(bytes) = queue.recv() => { outbound.send(Recipients::All, bytes, false); }
                msg = inbound.recv() => {
                    let (_, data) = match msg {
                        Ok(value) => value,
                        Err(err) => break Err::<(), anyhow::Error>(err.into()),
                    };
                    if data.len() <= super::membership::MAX_CHANGE && data.as_ref().first() == Some(&b'{') {
                        if let Ok(change) = serde_json::from_slice(data.as_ref()) {
                            if app.state.read().await.change.as_ref() != Some(&change) {
                                let _ = inbox.membership(change).await;
                            }
                        }
                    } else if data.len() <= MAX_BODY {
                        if let Ok(events) = serde_json::from_slice(data.as_ref()) {
                            let _ = inbox.submit(events).await;
                        }
                    }
                }
            }
        }
    };
    tracing::info!(%http, height, simplex = %app.profile.status(), peers = ?settings, "validator started");
    tokio::select! {
        result = super::access::serve(listener, router, access) => result?,
        result = app.persist(&store, recv, submissions) => result?,
        result = worker.run(app.clone()) => result?,
        result = gossip => result?,
        result = service.run(&app, &inbox, requests, acknowledgments) => result?,
        _ = reshare_task => anyhow::bail!("reshare actor exited"),
        _ = consensus => anyhow::bail!("simplex exited"),
        _ = network => anyhow::bail!("network exited"),
        _ = delivery => anyhow::bail!("marshal exited"),
        _ = broadcasting => anyhow::bail!("broadcast exited"),
        result = tokio::signal::ctrl_c() => result?,
    }
    Ok(())
}

/// Shared by the fixed validator and the in-process fault simulations.
pub(super) fn fixed_config<B, A>(
    scheme: Scheme,
    blocker: B,
    application: A,
    partition: String,
    floor: simplex::Floor<Scheme, Digest>,
    page_cache: CacheRef,
    timing: super::timing::Timing,
) -> simplex::Config<Scheme, Random<Sha256>, B, Digest, A, A, A, Sequential>
where
    B: commonware_p2p::Blocker<PublicKey = PublicKey>,
    A: commonware_consensus::CertifiableAutomaton<
            Context = simplex::types::Context<Digest, PublicKey>,
            Digest = Digest,
        > + commonware_consensus::Relay<
            Digest = Digest,
            PublicKey = PublicKey,
            Plan = simplex::Plan<PublicKey>,
        > + commonware_consensus::Reporter<Activity = simplex::types::Activity<Scheme, Digest>>,
{
    simplex::Config {
        scheme,
        elector: Random::<Sha256>::new(RandomVersion::V1),
        blocker,
        automaton: application.clone(),
        relay: application.clone(),
        reporter: application,
        strategy: Sequential,
        partition,
        mailbox_size: MAIL,
        epoch: Epoch::zero(),
        floor,
        replay_buffer: IO,
        write_buffer: IO,
        page_cache,
        leader_timeout: timing.leader,
        certification_timeout: timing.certification,
        timeout_retry: timing.retry,
        view_retention: ViewDelta::new(32),
        skip: timing.skip,
        fetch_timeout: NZDuration!(Duration::from_secs(2)),
        fetch_retry_delay: Duration::from_millis(200),
        forward: ForwardPolicy::Disabled,
        track_historical_votes: false,
    }
}

type Network = lookup::Network<rt::Context, Cups<Sake<PrivateKey>, ChaCha20Poly1305>>;
pub(super) struct PeerNetwork {
    pub net: Network,
    pub oracle: lookup::Oracle<PublicKey>,
    pub peers: Map<PublicKey, Address>,
    pub settings: super::timing::PeerSettings,
}

pub(super) fn connect(
    ctx: &rt::Context,
    genesis: &Genesis,
    signer: PrivateKey,
    size: u32,
    admitted_addr: Option<SocketAddr>,
    peer_profile: PeerProfile,
) -> Result<PeerNetwork> {
    let me = signer.public_key();
    let committee = genesis.committee()?;
    let mut endpoints = genesis.validators.clone();
    if let Some(r) = &genesis.rotation {
        if genesis.public_polynomial.is_some() {
            endpoints.insert(r.standby.clone(), r.address);
        }
    }
    let peers = endpoints
        .iter()
        .map(|(k, addr)| {
            Ok((
                PublicKey::decode(Copying(&key_bytes(k)?))?,
                Address::from(*addr),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let peers = Map::try_from(peers).map_err(|_| anyhow::anyhow!("invalid peers"))?;
    let address = admitted_addr
        .or_else(|| endpoints.get(&hex::encode(me.as_ref())).copied())
        .context("unknown validator identity")?;
    let limit = if genesis.rotation.as_ref().is_some_and(|r| r.governed) {
        // Dealers, players, next players, one independently certified
        // committee for catch-up, and this node may all be disjoint.
        NZUsize!(4 * committee.len() + 1)
    } else {
        authenticated::peer_set_limit(&committee, &me).max(NZUsize!(endpoints.len()))
    };
    let handshake = Cups::<_, ChaCha20Poly1305>::new(
        Sake {
            signer,
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(10),
            version: sake::Version::V1,
        },
        cups::Version::V1,
    );
    let profile = if address.ip().is_loopback() {
        lookup::Config::local
    } else {
        lookup::Config::recommended
    };
    let mut net_cfg = profile(
        handshake,
        &[genesis.namespace()?, b"_P2P".to_vec()].concat(),
        address,
        limit,
        size,
        MAIL,
    );
    net_cfg.allow_private_ips = true;
    net_cfg.allow_dns = false;
    let settings = peer_profile.configure(&mut net_cfg);
    let (net, oracle) = lookup::Network::new(ctx.child("network"), net_cfg);
    Ok(PeerNetwork {
        net,
        oracle,
        peers,
        settings,
    })
}
