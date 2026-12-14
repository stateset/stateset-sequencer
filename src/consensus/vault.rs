//! File-backed custody for protected rotating networks. The state directory
//! holds ciphertext. An independently mounted private directory holds one
//! random key per immutable DKG record and the signed retirement boundary.
use super::{recovery, Genesis};
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{
    ed25519::{PrivateKey, Signature},
    Signer, Verifier,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"STATESET_VES_EPOCH_VAULT_V1";
const MAGIC: &[u8] = b"VESDKG01";
const MAX_RECORD: usize = 4096;
const MAX_CONTROL: usize = 512 * 1024;

/// A local checkpoint can skip replaying the original epoch boundary.
/// Bind that block as well as the certified tip on the very first replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin {
    pub anchor: crate::Hash256,
    pub boundary: crate::Hash256,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    id: Uuid,
    network: String,
    active: bool,
    records: BTreeSet<String>,
    floor: u64,
    // Only a fresh, admitted observer can start at a non-genesis block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<Origin>,
}

#[derive(Clone)]
pub(super) struct Vault {
    keys: PathBuf,
    signer: PrivateKey,
    control: Control,
}

fn key_dir() -> Result<PathBuf> {
    let path = std::env::var_os("VES_EPOCH_KEYS_DIR")
        .context("protected network requires VES_EPOCH_KEYS_DIR")?;
    ensure!(!path.is_empty(), "empty VES_EPOCH_KEYS_DIR");
    Ok(path.into())
}

fn private(path: &Path, directory: bool) -> Result<()> {
    let m = path.symlink_metadata()?;
    ensure!(
        if directory { m.is_dir() } else { m.is_file() },
        "invalid vault path"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(m.mode() & 0o077 == 0, "vault permissions are too broad");
        ensure!(directory || m.nlink() == 1, "linked vault record");
    }
    Ok(())
}

fn epoch_of(name: &str) -> Option<u64> {
    let (kind, rest) = name.split_once('-')?;
    let value = match kind {
        "share" | "seed" => rest,
        "dealing" => {
            let (epoch, digest) = rest.split_once('-')?;
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            epoch
        }
        _ => return None,
    };
    let epoch = value.parse::<u64>().ok()?;
    (epoch.to_string() == value).then_some(epoch)
}

impl Vault {
    pub fn initialize(dir: &Path, genesis: &Genesis, signer: &PrivateKey) -> Result<Self> {
        Self::create(
            dir,
            key_dir()?,
            signer,
            genesis.id()?,
            genesis.public_polynomial.is_some(),
        )
    }

    fn create(
        dir: &Path,
        keys: PathBuf,
        signer: &PrivateKey,
        network: [u8; 32],
        active: bool,
    ) -> Result<Self> {
        let parent = keys
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(
            !parent.canonicalize()?.starts_with(dir.canonicalize()?),
            "epoch keys must be outside validator state"
        );
        recovery::create_private_directory(&keys)?;
        let vault = Self {
            keys,
            signer: signer.clone(),
            control: Control {
                id: Uuid::new_v4(),
                network: hex::encode(network),
                active,
                records: BTreeSet::new(),
                floor: 0,
                origin: None,
            },
        };
        vault.commit()?;
        recovery::publish(&dir.join("epoch-vault"), vault.control.id.as_bytes())?;
        Ok(vault)
    }

    pub fn open(dir: &Path, signer: &PrivateKey) -> Result<Self> {
        Self::load(dir, key_dir()?, signer)
    }

    fn load(dir: &Path, keys: PathBuf, signer: &PrivateKey) -> Result<Self> {
        private(&keys, true)?;
        let state = dir.canonicalize()?;
        let external = keys.canonicalize()?;
        ensure!(
            !external.starts_with(&state) && !state.starts_with(&external),
            "overlapping epoch keys and state"
        );
        let path = keys.join("control");
        private(&path, false)?;
        let bytes = recovery::read_bounded(&path, MAX_CONTROL)?;
        let (sig, data) = bytes
            .split_at_checked(64)
            .context("truncated vault control")?;
        let sig = Signature::decode(Copying(sig))?;
        ensure!(
            signer.public_key().verify(DOMAIN, data, &sig),
            "invalid vault signature or validator"
        );
        let control: Control = serde_json::from_slice(data)?;
        ensure!(
            recovery::read_bounded(&dir.join("epoch-vault"), 16)?.as_slice()
                == control.id.as_bytes(),
            "wrong epoch key directory"
        );
        Ok(Self {
            keys,
            signer: signer.clone(),
            control,
        })
    }

    fn commit(&self) -> Result<()> {
        let data = serde_json::to_vec(&self.control)?;
        ensure!(data.len() + 64 <= MAX_CONTROL, "oversized vault inventory");
        let sig = self.signer.sign(DOMAIN, &data);
        super::dkg::write_atomic(&self.keys.join("control"), &[sig.as_ref(), &data].concat())
    }

    pub fn active(&self) -> bool {
        self.control.active
    }
    pub fn floor(&self) -> u64 {
        self.control.floor
    }

    pub fn origin(&self) -> Option<Origin> {
        self.control.origin
    }

    pub fn pin_origin(&mut self, start: Origin) -> Result<()> {
        ensure!(
            self.active() && self.floor() == 0 && self.control.records.is_empty(),
            "cannot initialize an observer from a used vault"
        );
        if let Some(origin) = self.origin() {
            ensure!(origin == start, "observer archive changed during startup");
            return Ok(());
        }
        self.control.origin = Some(start);
        self.commit()
    }

    pub fn check_network(&self, genesis: &Genesis) -> Result<()> {
        ensure!(
            self.control.network == hex::encode(genesis.id()?)
                && self.active() == genesis.public_polynomial.is_some(),
            "wrong epoch vault network or phase"
        );
        Ok(())
    }

    /// Prepare the new record under a separate key and domain. Only commit
    /// this phase after the initial share is durable and validated.
    pub fn activate(&mut self, genesis: &Genesis) -> Result<()> {
        ensure!(!self.active() && self.floor() == 0, "already active");
        self.control.active = true;
        self.control.records.clear();
        self.control.network = hex::encode(genesis.id()?);
        Ok(())
    }

    fn prefix(&self) -> &'static str {
        if self.active() {
            "reshare"
        } else {
            "bootstrap"
        }
    }

    fn aad(&self, name: &str) -> Vec<u8> {
        format!(
            "VESDKG01/{}/{}/{}/{}/{}",
            self.control.id,
            self.control.network,
            self.signer.public_key(),
            self.prefix(),
            name
        )
        .into_bytes()
    }

    fn key(&self, name: &str) -> PathBuf {
        self.keys.join(format!("{}-{name}.key", self.prefix()))
    }

    fn cipher(path: &Path) -> Result<Aes256Gcm> {
        private(path, false)?;
        let key = recovery::read_bounded(path, 32)?;
        Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow::anyhow!("invalid epoch key length"))
    }

    /// A pending key with no ciphertext is an interrupted first write.
    /// After publishing the ciphertext, recovery can finish the same write.
    /// A committed key or ciphertext missing its counterpart is always fatal.
    pub fn read(&self, path: &Path, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let epoch = epoch_of(name).context("invalid DKG record")?;
        if epoch < self.floor() {
            return Ok(None);
        }
        let file = path.join(name);
        let key = self.key(name);
        let pending = key.with_extension("pending");
        let committed = key.try_exists()?;
        if !file.try_exists()? {
            ensure!(
                !committed && !self.control.records.contains(name),
                "missing protected DKG record {name}"
            );
            return Ok(None);
        }
        private(&file, false)?;
        let cipher = if committed {
            ensure!(!pending.try_exists()?, "conflicting epoch keys");
            Self::cipher(&key)?
        } else {
            Self::cipher(&pending).context("missing or invalid epoch key")?
        };
        let data = recovery::read_bounded(&file, MAX_RECORD)?;
        let (nonce, encrypted) = data
            .strip_prefix(MAGIC)
            .and_then(|b| b.split_at_checked(12))
            .context("invalid encrypted DKG record")?;
        let mut bytes = Zeroizing::new(encrypted.to_vec());
        cipher
            .decrypt_in_place(Nonce::from_slice(nonce), &self.aad(name), &mut *bytes)
            .map_err(|_| anyhow::anyhow!("DKG record authentication failed"))?;
        if !committed {
            fs::rename(pending, key)?;
            fs::File::open(&self.keys)?.sync_all()?;
        }
        Ok(Some(bytes))
    }

    fn remember(&mut self, name: &str) -> Result<()> {
        if self.control.records.insert(name.to_owned()) {
            self.commit()?;
        }
        Ok(())
    }

    pub fn put(&mut self, path: &Path, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(
            epoch_of(name).context("invalid DKG record")? >= self.floor(),
            "retired DKG epoch"
        );
        if let Some(old) = self.read(path, name)? {
            ensure!(old.as_slice() == bytes, "conflicting immutable DKG record");
            return self.remember(name);
        }
        let key = self.key(name);
        let pending = key.with_extension("pending");
        // Write directly to the managed staging name. A crash must never
        // leave raw keys in anonymous temporary files outside retirement.
        if pending.try_exists()? {
            private(&pending, false)?;
            // Neither ciphertext nor an acknowledged write exists here.
            // Replace even a partial key left by an interrupted first write.
            fs::remove_file(&pending)?;
        }
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        {
            let mut raw = Zeroizing::new([0u8; 32]);
            OsRng.try_fill_bytes(&mut *raw)?;
            let mut file = options.create_new(true).write(true).open(&pending)?;
            file.write_all(&raw[..])?;
            file.sync_all()?;
            fs::File::open(&self.keys)?.sync_all()?;
        }
        let mut nonce = [0u8; 12];
        OsRng.try_fill_bytes(&mut nonce)?;
        let mut encrypted = Zeroizing::new(Vec::with_capacity(bytes.len() + 16));
        encrypted.extend_from_slice(bytes);
        Self::cipher(&pending)?
            .encrypt_in_place(Nonce::from_slice(&nonce), &self.aad(name), &mut *encrypted)
            .map_err(|_| anyhow::anyhow!("encrypting DKG record"))?;
        let record = [MAGIC, &nonce, &encrypted].concat();
        ensure!(record.len() <= MAX_RECORD, "oversized DKG record");
        recovery::publish(&path.join(name), &record)?;
        fs::rename(pending, key)?;
        fs::File::open(&self.keys)?.sync_all()?;
        self.remember(name)
    }

    /// Authenticate every remaining record in both directions, including
    /// shares Commonware might otherwise treat as an optional missing share.
    pub fn validate(&mut self, path: &Path) -> Result<()> {
        private(path, true)?;
        let prefix = format!("{}-", self.prefix());
        let mut names = self.control.records.clone();
        for entry in fs::read_dir(&self.keys)? {
            let name = entry?.file_name();
            if let Some(name) = name
                .to_str()
                .and_then(|s| s.strip_prefix(&prefix))
                .and_then(|s| s.strip_suffix(".key"))
            {
                names.insert(name.to_owned());
            }
        }
        for entry in fs::read_dir(path)? {
            let name = entry?.file_name();
            if let Some(name) = name.to_str().filter(|s| epoch_of(s).is_some()) {
                names.insert(name.to_owned());
            }
        }
        for name in &names {
            self.read(path, name)?.context("missing DKG record")?;
        }
        // A crash after publishing a pair but before updating the inventory
        // is safe to resume only after both sides have authenticated.
        if names != self.control.records {
            self.control.records = names;
            self.commit()?;
        }
        Ok(())
    }

    pub fn prune(&mut self, dir: &Path, floor: u64) -> Result<()> {
        if !self.active() || floor <= self.floor() {
            return Ok(());
        }
        // Publish the boundary before unlinking anything. A restart finishes
        // any interrupted cleanup and never creates keys below the boundary.
        self.advance(floor)?;
        self.cleanup(dir)
    }

    fn advance(&mut self, floor: u64) -> Result<()> {
        self.control.floor = floor;
        self.control
            .records
            .retain(|name| epoch_of(name).is_some_and(|epoch| epoch >= floor));
        self.commit()
    }

    pub fn cleanup(&self, dir: &Path) -> Result<()> {
        if !self.active() {
            return Ok(());
        }
        // Limit removal to canonical protocol names. Never touch vote journals.
        for (label, folder, min) in [
            ("bootstrap-", "secrets", 1),
            ("reshare-", "reshare-secrets", self.floor()),
        ] {
            let path = dir.join(folder);
            if min == 0 {
                continue;
            }
            for entry in fs::read_dir(&self.keys)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name
                    .to_str()
                    .and_then(|s| s.strip_prefix(label))
                    .and_then(|s| {
                        s.strip_suffix(".key")
                            .or_else(|| s.strip_suffix(".pending"))
                    })
                else {
                    continue;
                };
                if epoch_of(name).is_some_and(|e| e < min) {
                    private(&entry.path(), false)?;
                    fs::remove_file(entry.path())?;
                }
            }
            fs::File::open(&self.keys)?.sync_all()?;
            if !path.try_exists()? {
                continue;
            }
            private(&path, true)?;
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .and_then(epoch_of)
                    .is_some_and(|e| e < min)
                {
                    private(&entry.path(), false)?;
                    fs::remove_file(entry.path())?;
                }
            }
            fs::File::open(path)?.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Result<(tempfile::TempDir, PathBuf, Vault)> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        let keys = root.path().join("keys");
        let signer = PrivateKey::decode(Copying(&[1u8; 32]))?;
        recovery::create_private_directory(&state)?;
        let records = state.join("reshare-secrets");
        recovery::create_private_directory(&records)?;
        let vault = Vault::create(&state, keys, &signer, [5; 32], true)?;
        Ok((root, records, vault))
    }

    #[test]
    fn observer_can_pin_only_one_starting_block_before_any_dkg_activity() -> Result<()> {
        let (root, path, mut vault) = setup()?;
        let origin = Origin {
            anchor: [1; 32],
            boundary: [2; 32],
        };
        vault.pin_origin(origin)?;
        let mut vault = Vault::load(&root.path().join("state"), vault.keys, &vault.signer)?;
        assert_eq!(vault.origin(), Some(origin));
        vault.pin_origin(origin)?;
        assert!(vault
            .pin_origin(Origin {
                boundary: [3; 32],
                ..origin
            })
            .is_err());
        assert!(vault
            .pin_origin(Origin {
                anchor: [3; 32],
                ..origin
            })
            .is_err());
        vault.put(&path, "seed-1", &[42; 32])?;
        assert!(vault.pin_origin(origin).is_err());
        vault.advance(2)?;
        assert!(vault.pin_origin(origin).is_err());
        Ok(())
    }

    #[test]
    fn binds_key_ciphertext_and_name_and_refuses_conflicting_rewrites() -> Result<()> {
        let (_root, path, mut vault) = setup()?;
        let clear = [23; 32];
        vault.put(&path, "seed-1", &clear)?;
        let first = fs::read(path.join("seed-1"))?;
        assert!(!first.windows(clear.len()).any(|part| part == clear));
        vault.put(&path, "seed-1", &clear)?;
        assert!(vault.put(&path, "seed-1", &[24; 32]).is_err());
        assert_eq!(first, fs::read(path.join("seed-1"))?);
        // Even moving both files cannot transplant a record across purposes,
        // dealer identities or epochs.
        for name in [
            "share-1",
            "seed-2",
            &format!("dealing-1-{}", "a".repeat(64)),
        ] {
            fs::copy(path.join("seed-1"), path.join(name))?;
            fs::copy(vault.key("seed-1"), vault.key(name))?;
            assert!(vault.read(&path, name).is_err());
        }
        let mut other = vault.clone();
        other.control.network = hex::encode([7; 32]);
        assert!(other.read(&path, "seed-1").is_err());
        assert!(vault.validate(&path).is_err());
        Ok(())
    }

    #[test]
    fn resumes_key_publication_and_detects_incomplete_pairs() -> Result<()> {
        let (root, path, mut vault) = setup()?;
        let key = vault.key("seed-3");
        let pending = key.with_extension("pending");
        recovery::publish(&pending, &[6; 32])?;
        assert!(vault.read(&path, "seed-3")?.is_none());
        vault.put(&path, "seed-3", &[5; 32])?;
        fs::rename(&key, &pending)?;
        vault.validate(&path)?;
        assert!(key.exists() && !pending.exists());
        assert_eq!(vault.read(&path, "seed-3")?.unwrap().as_slice(), &[5; 32]);
        fs::rename(&key, vault.keys.join("saved"))?;
        assert!(vault.validate(&path).is_err());
        assert!(vault.put(&path, "seed-3", &[6; 32]).is_err());
        assert!(!key.exists() && !pending.exists());
        fs::rename(vault.keys.join("saved"), &key)?;
        fs::rename(path.join("seed-3"), path.join("saved"))?;
        assert!(vault.validate(&path).is_err());
        assert!(vault.put(&path, "seed-3", &[6; 32]).is_err());
        assert!(!path.join("seed-3").exists());
        fs::rename(&key, vault.keys.join("saved"))?;
        let mut reopened = Vault::load(
            &root.path().join("state"),
            vault.keys.clone(),
            &vault.signer,
        )?;
        assert!(reopened.validate(&path).is_err());
        assert!(reopened.put(&path, "seed-3", &[9; 32]).is_err());
        Ok(())
    }

    #[test]
    fn resumes_retirement_after_control_commit_and_preserves_the_floor() -> Result<()> {
        let (root, path, mut vault) = setup()?;
        let state = root.path().join("state");
        let dealing = format!("dealing-0-{}", "b".repeat(64));
        for name in ["seed-0", "share-0", &dealing, "seed-1", "seed-2"] {
            vault.put(&path, name, &[8; 32])?;
        }
        fs::write(path.join("seed-0.notes"), b"unrelated")?;
        vault.advance(1)?;
        let mut reopened = Vault::load(&state, vault.keys.clone(), &vault.signer)?;
        reopened.cleanup(&state)?;
        reopened.prune(&state, 0)?;
        assert_eq!(reopened.floor(), 1);
        for name in ["seed-0", "share-0", &dealing] {
            assert!(!path.join(name).exists() && !vault.key(name).exists());
            assert!(reopened.read(&path, name)?.is_none());
            assert!(reopened.put(&path, name, &[9; 32]).is_err());
        }
        assert!(path.join("seed-0.notes").exists());
        reopened.validate(&path)?;
        assert!(reopened.read(&path, "seed-1")?.is_some());
        reopened.prune(&state, 2)?;
        assert!(reopened.read(&path, "seed-1")?.is_none());
        assert!(reopened.read(&path, "seed-2")?.is_some());
        Ok(())
    }

    #[test]
    fn rejects_foreign_state_and_modified_retirement_boundary() -> Result<()> {
        let (root, _, vault) = setup()?;
        let state = root.path().join("state");
        let other = PrivateKey::decode(Copying(&[2u8; 32]))?;
        assert!(Vault::create(&state, state.join("keys"), &other, [5; 32], true).is_err());
        assert!(Vault::load(&state, vault.keys.clone(), &other).is_err());
        let file = vault.keys.join("control");
        let mut bytes = fs::read(&file)?;
        let i = bytes.len() - 2;
        bytes[i] = b'9';
        fs::write(file, bytes)?;
        assert!(Vault::load(&state, vault.keys.clone(), &vault.signer).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_weak_permissions_links_and_aliases() -> Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, path, mut vault) = setup()?;
        vault.put(&path, "seed-1", b"secret")?;
        let key = vault.key("seed-1");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644))?;
        assert!(vault.validate(&path).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        let alias = root.path().join("alias");
        fs::hard_link(&key, &alias)?;
        assert!(vault.validate(&path).is_err());
        fs::remove_file(&key)?;
        symlink(&alias, &key)?;
        assert!(vault.validate(&path).is_err());
        Ok(())
    }
}
