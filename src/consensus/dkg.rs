//! Bootstrap the initial committee on an independent Ed25519-authenticated
//! Simplex log. Rotating networks also retain the public DKG output in genesis.
use super::{
    execution::key_bytes,
    node::{connect, PeerNetwork},
    recovery,
    vault::{Origin, Vault},
    Genesis,
};
use anyhow::{ensure, Context as _, Result};
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::{DealerPrivMsg, DealerPubMsg, Reveal},
        primitives::{
            group::Share,
            sharing::{Mode, ModeVersion, Sharing},
            variant::{MinSig, Variant},
        },
    },
    ed25519::{PrivateKey, PublicKey},
    transcript::Summary,
    Hasher, Sha256, Signer,
};
use commonware_glue::dkg::{
    bootstrap as ceremony,
    network::{AddressableManager, Addresses},
    SecretStore,
};
use commonware_parallel::Sequential;
use commonware_runtime::{buffer::paged::CacheRef, tokio as rt, Quota, Runner, Supervisor};
use commonware_utils::{NZDuration, NZUsize, NZU16, NZU32, NZU64};
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

impl Genesis {
    pub(super) fn sharing(&self, n: usize) -> Result<Sharing<MinSig>> {
        let bytes = hex::decode(
            self.public_polynomial
                .as_ref()
                .context("run bootstrap first")?,
        )?;
        let public = Sharing::decode_cfg(Copying(&bytes), &(NZU32!(64), ModeVersion::v0()))?;
        ensure!(
            public.total().get() as usize == n && public.required() as usize == 2 * (n / 3) + 1,
            "invalid threshold"
        );
        Ok(public)
    }
}

pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Clone)]
pub(super) struct Secrets {
    path: PathBuf,
    vault: Option<Vault>,
}

impl Secrets {
    pub fn rotating(
        genesis: &Genesis,
        signer: &PrivateKey,
        dir: &Path,
        observer: bool,
    ) -> Result<Self> {
        let protected = genesis
            .rotation
            .as_ref()
            .context("missing rotation")?
            .protected;
        let path = dir.join("reshare-secrets");
        let mut vault = if protected {
            Some(Vault::open(dir, signer)?)
        } else {
            None
        };
        if !path.try_exists()? {
            ensure!(
                !dir.join("journal").try_exists()?,
                "missing reshare secrets for existing journal"
            );
            recovery::create_private_directory(&path)?;
        }
        ensure!(
            path.symlink_metadata()?.is_dir(),
            "invalid reshare secrets directory"
        );
        if let Some(v) = vault.as_mut() {
            if !v.active() {
                ensure!(
                    !observer && !dir.join("journal").try_exists()?,
                    "invalid bootstrap handoff"
                );
                let mut original = genesis.clone();
                original.public_polynomial = None;
                original
                    .rotation
                    .as_mut()
                    .context("missing rotation")?
                    .output = None;
                v.check_network(&original)?;
                let source = dir.join("secrets");
                v.validate(&source)?;
                let raw = v
                    .read(&source, "share-0")?
                    .context("missing bootstrap share")?;
                recovery::scheme(genesis, &signer.public_key(), Share::decode(Copying(&raw))?)?;
                v.activate(genesis)?;
                v.validate(&path)?;
                v.put(&path, "share-0", &raw)?;
                v.cleanup(dir)?;
            } else {
                v.check_network(genesis)?;
                v.cleanup(dir)?;
            }
            v.validate(&path)?;
            if !observer && v.floor() == 0 {
                let raw = v
                    .read(&path, "share-0")?
                    .context("missing epoch-zero share")?;
                recovery::scheme(genesis, &signer.public_key(), Share::decode(Copying(&raw))?)?;
            }
        } else if !observer {
            recovery::scheme(genesis, &signer.public_key(), recovery::read_share(dir)?)?;
            if !path.join("share-0").try_exists()? {
                let raw = recovery::read_bounded(&dir.join("secrets/share-0"), 128)?;
                write_atomic(&path.join("share-0"), &raw)?;
            }
        }
        Ok(Self { path, vault })
    }

    pub(super) fn origin(&self) -> Option<Origin> {
        self.vault.as_ref().and_then(Vault::origin)
    }

    pub(super) fn pin_origin(&mut self, origin: Origin) -> Result<()> {
        self.vault
            .as_mut()
            .context("missing observer vault")?
            .pin_origin(origin)
    }

    /// The rotating network uses a separate vote partition per Simplex
    /// epoch. A missing dealer seed must never be replaced after a restart.
    pub(super) fn check_history(
        &self,
        processed: u64,
        length: u64,
        observer_start: Option<u64>,
    ) -> Result<()> {
        // At a certified observer's initial block the orchestrator can open
        // Simplex before the reshare actor writes its first seed. The node
        // can neither sign nor deal in this epoch. Vault::validate has already
        // authenticated every record ever published and not yet retired.
        let initializing = observer_start.map(|height| height / length);
        let floor = self.vault.as_ref().map_or(0, Vault::floor);
        ensure!(
            floor <= initializing.unwrap_or(processed / length),
            "journal predates retained DKG secrets"
        );
        let journal = self
            .path
            .parent()
            .context("invalid state directory")?
            .join("journal");
        for entry in fs::read_dir(&journal)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(epoch) = name
                .to_str()
                .and_then(|s| s.strip_prefix("epochs_consensus_"))
            else {
                continue;
            };
            let epoch = epoch.parse::<u64>()?;
            ensure!(
                epoch < floor
                    || initializing == Some(epoch)
                    || self.load::<Summary>(&format!("seed-{epoch}"))?.is_some(),
                "missing dealer seed for epoch {epoch}"
            );
        }
        if processed > 0 && initializing.is_none() {
            let epoch = processed / length;
            let partition = journal.join(format!("epochs_consensus_{epoch}"));
            ensure!(
                super::recovery::partition_view(&partition)?.is_some(),
                "missing vote journal for epoch {epoch}"
            );
        }
        Ok(())
    }

    // SecretStore has no error return. Failing closed is essential: treating
    // corruption as absence could regenerate a different dealer seed on restart.
    fn put(&mut self, name: String, item: impl Encode) {
        let mut bytes = Zeroizing::new(Vec::with_capacity(item.encode_size()));
        item.write(&mut *bytes);
        let result = match &mut self.vault {
            Some(vault) => vault.put(&self.path, &name, &bytes),
            None => write_atomic(&self.path.join(name), &bytes),
        };
        if let Err(e) = result {
            panic!("DKG secret persistence failed: {e}");
        }
    }

    fn load<T: DecodeExt<()>>(&self, name: &str) -> Result<Option<T>> {
        let bytes = match &self.vault {
            Some(vault) => vault.read(&self.path, name)?,
            None => {
                let path = self.path.join(name);
                if !path.try_exists()? {
                    return Ok(None);
                }
                Some(recovery::read_bounded(&path, 4096)?)
            }
        };
        bytes
            .map(|b| T::decode(Copying(&b)).context("corrupt DKG material"))
            .transpose()
    }

    fn get<T: DecodeExt<()>>(&self, name: String) -> Option<T> {
        self.load(&name)
            .unwrap_or_else(|e| panic!("DKG read failed: {e}"))
    }
}

fn dealing<V: Variant, P: commonware_cryptography::PublicKey>(
    epoch: Epoch,
    peer: &P,
    public: &DealerPubMsg<V>,
) -> String {
    format!(
        "dealing-{}-{}",
        epoch.get(),
        hex::encode(Sha256::hash(&[peer.as_ref(), &public.encode()]))
    )
}

impl SecretStore for Secrets {
    async fn put_share(&mut self, epoch: Epoch, share: Share) {
        self.put(format!("share-{}", epoch.get()), share)
    }
    async fn get_share(&mut self, epoch: Epoch) -> Option<Share> {
        self.get(format!("share-{}", epoch.get()))
    }
    async fn put_seed(&mut self, epoch: Epoch, seed: Summary) {
        self.put(format!("seed-{}", epoch.get()), seed)
    }
    async fn get_seed(&mut self, epoch: Epoch) -> Option<Summary> {
        self.get(format!("seed-{}", epoch.get()))
    }
    async fn put_dealing<V: Variant, P: commonware_cryptography::PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: P,
        public: &DealerPubMsg<V>,
        private: DealerPrivMsg,
    ) {
        self.put(dealing(epoch, &dealer, public), private)
    }
    async fn get_dealing<V: Variant, P: commonware_cryptography::PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> Option<DealerPrivMsg> {
        self.get(dealing(epoch, dealer, public))
    }
    async fn prune(&mut self, min: Epoch) {
        if let Some(vault) = &mut self.vault {
            let dir = self
                .path
                .parent()
                .unwrap_or_else(|| panic!("missing DKG parent"));
            vault
                .prune(dir, min.get())
                .unwrap_or_else(|e| panic!("DKG retirement failed: {e}"));
        }
    }
}

/// Stay online after completion so peers that are still syncing can finish.
pub fn bootstrap(mut genesis: Genesis, secret: &str, dir: &Path) -> Result<()> {
    ensure!(
        genesis.public_polynomial.is_none(),
        "expected pre-ceremony genesis"
    );
    let participants = genesis.committee()?;
    let signer = PrivateKey::decode(Copying(&key_bytes(secret.trim())?))?;
    ensure!(
        participants.iter().any(|pk| *pk == signer.public_key()),
        "unknown validator"
    );
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir.join("secrets"))?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("lock"))?;
    lock.try_lock()?;
    ensure!(
        !dir.join("identity").exists(),
        "validator already initialized"
    );
    let marker = dir.join("bootstrap-id");
    let id = format!("{}:{}", hex::encode(genesis.id()?), signer.public_key());
    let path = dir.join("secrets");
    let vault = if genesis.rotation.as_ref().is_some_and(|r| r.protected) {
        let mut vault = if marker.try_exists()? || dir.join("epoch-vault").try_exists()? {
            Vault::open(dir, &signer)?
        } else {
            ensure!(
                !dir.join("bootstrap").try_exists()? && fs::read_dir(&path)?.next().is_none(),
                "missing bootstrap vault"
            );
            Vault::initialize(dir, &genesis, &signer)?
        };
        vault.check_network(&genesis)?;
        vault.validate(&path)?;
        Some(vault)
    } else {
        None
    };
    let mut secrets = Secrets { path, vault };
    if marker.exists() {
        ensure!(fs::read_to_string(&marker)? == id, "different ceremony");
    } else {
        write_atomic(&marker, id.as_bytes())?;
    }
    let cfg = rt::Config::new()
        .with_worker_threads(3)
        .with_storage_directory(dir.join("bootstrap"));
    rt::Runner::new(cfg).start(|ctx| async move {
        let max = ceremony::max_payload_size::<MinSig, Addresses<PublicKey>>(
            NZU32!(participants.len() as u32),
            ModeVersion::v0(),
        );
        let PeerNetwork { mut net, oracle, peers, .. } = connect(
            &ctx, &genesis, signer.clone(), commonware_p2p::max_message_size([max]), None,
            super::PeerProfile::Standard,
        )?;
        let rate = Quota::per_second(NZU32!(256));
        let [votes, certs, repair, backfill, broadcast, dkg] =
            std::array::from_fn(|i| net.register(i as u64, rate));
        // The engine requires a process-lifetime namespace. This command runs
        // exactly one ceremony per process, scoped to the complete manifest.
        let namespace = [b"STATESET_VES_DKG_V1".as_slice(), &genesis.id()?].concat().leak();
        let config = ceremony::Config {
            signer,
            manager: AddressableManager::new(oracle.clone()),
            blocker: oracle,
            secret_store: secrets.clone(),
            strategy: Sequential,
            namespace,
            sharing_mode: Mode::NonZeroCounter,
            reveal: Reveal::V1,
            max_supported_mode: ModeVersion::v0(),
            partition_prefix: "dkg".into(),
            page_cache: CacheRef::new(NZU16!(4096), NZUsize!(512)),
            write_buffer: NZUsize!(65536),
            replay_buffer: NZUsize!(65536),
            mailbox_size: NZUsize!(256),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(150),
            items_per_section: NZU64!(128),
            participants,
            directory: Addresses::from(peers),
            blocks_per_epoch: NZU64!(64),
        };
        let engine = ceremony::Engine::<_, MinSig, _, _, _, _, _>::new(ctx.child("bootstrap"), config);
        let network = net.start();
        let (handle, completion) = engine.start(votes, certs, repair, backfill, broadcast, dkg);
        let info = completion.await.context("ceremony stopped")?.info.context("DKG failed")?;
        ensure!(secrets.get_share(Epoch::zero()).await.is_some(), "missing DKG share");
        genesis.public_polynomial = Some(hex::encode(info.output.public().encode()));
        if let Some(rotation) = &mut genesis.rotation {
            rotation.output = Some(hex::encode(info.output.encode()));
            genesis.root()?;
        }
        write_atomic(&dir.join("committee.json"), &serde_json::to_vec_pretty(&genesis)?)?;
        tracing::info!(network = %hex::encode(genesis.id()?), "DKG complete, serving remaining validators");
        tokio::select! {
            _ = network => anyhow::bail!("network stopped"),
            _ = handle => anyhow::bail!("ceremony stopped"),
            result = tokio::signal::ctrl_c() => result?,
        }
        Ok(())
    })
}
