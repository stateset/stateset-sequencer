//! Offline escrow for one participant's epoch-zero share. The recovery key
//! belongs to that participant alone. No operation exports the voting journal,
//! the validator's Ed25519 key, or other dealers' private messages.
use super::{execution::key_bytes, Genesis, Scheme};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt, Encode, Write as _};
use commonware_cryptography::{
    bls12381::primitives::group::Share,
    ed25519::{PrivateKey, PublicKey, Signature},
    Signer, Verifier,
};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem, Deserializable,
    Kem as KemTrait, OpModeR, OpModeS, Serializable,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

const INFO: &[u8] = b"STATESET_VES_BLS_SHARE_HPKE_V1";
const SIGNATURE: &[u8] = b"STATESET_VES_BLS_SHARE_BACKUP_V1";
const SHARE: &str = "secrets/share-0";
// Distinguish keys even if the operator mixes up filenames. X25519 public
// and private keys have the same length.
const PRIVATE: &[u8; 8] = b"VESRSEC1";
const PUBLIC: &[u8; 8] = b"VESRPUB1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    network: String,
    validator: String,
    recipient: String,
    epoch: u64,
    minimum_vote_view: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    binding: Binding,
    encapsulated_key: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    version: u8,
    envelope: Envelope,
    signature: String,
}

pub(super) fn read_bounded(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(limit + 1));
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected regular file");
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= limit, "oversized recovery input");
    Ok(data)
}

// Never truncate an existing key, backup or share, even on a concurrent create.
// NamedTempFile creates mode 0600 files on Unix.
pub(super) fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn identity(genesis: &Genesis, secret: &str, dir: &Path) -> Result<PrivateKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(secret.trim(), &mut key[..]).context("invalid validator key")?;
    let signer = PrivateKey::decode(Copying(&key[..]))?;
    let saved: Genesis = serde_json::from_slice(&fs::read(dir.join("committee.json"))?)?;
    ensure!(
        saved.id()? == genesis.id()?,
        "committee differs from bootstrap output"
    );
    Ok(signer)
}

pub(super) fn marker(genesis: &Genesis, validator: &PublicKey) -> Result<String> {
    Ok(format!("{}:{}", hex::encode(genesis.id()?), validator))
}

// Simplex stores each view in a journal section identified by its big-endian
// u64. Commonware's Tokio storage encodes the section name in lowercase hex.
// This is only a lower bound. The runtime owns artifact validation and replay.
pub(super) fn vote_view(dir: &Path) -> Result<Option<u64>> {
    partition_view(&dir.join("journal/votes"))
}

pub(super) fn partition_view(votes: &Path) -> Result<Option<u64>> {
    let entries = match fs::read_dir(votes) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        votes.symlink_metadata()?.is_dir(),
        "invalid vote journal directory"
    );
    let mut latest = None;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("invalid vote section")?;
        let view = u64::from_str_radix(name, 16).context("invalid vote section")?;
        ensure!(
            name == format!("{view:016x}") && entry.file_type()?.is_file(),
            "invalid vote section"
        );
        // An online backup can race creation or pruning. A failed scan can
        // be retried. Never use an empty section as evidence of a vote.
        if view > 0 && entry.metadata()?.len() > 0 {
            latest = latest.max(Some(view));
        }
    }
    Ok(latest)
}

fn existing_validator(genesis: &Genesis, secret: &str, dir: &Path) -> Result<(PrivateKey, u64)> {
    ensure!(
        genesis.rotation.is_none(),
        "rotating networks require the complete epoch secret store"
    );
    let signer = identity(genesis, secret, dir)?;
    ensure!(
        fs::read_to_string(dir.join("identity"))? == marker(genesis, &signer.public_key())?,
        "journal identity mismatch"
    );
    let view = vote_view(dir)?.context("missing vote journal or no recorded votes")?;
    Ok((signer, view))
}

pub(super) fn read_share(dir: &Path) -> Result<Share> {
    Ok(Share::decode(Copying(&read_bounded(
        &dir.join(SHARE),
        128,
    )?))?)
}

/// Use exactly the startup checks for both export and offline recovery.
/// Commonware verifies the secret against the indexed public polynomial.
pub(super) fn scheme(genesis: &Genesis, id: &PublicKey, share: Share) -> Result<Scheme> {
    let committee = genesis.committee()?;
    ensure!(
        committee.get(usize::from(share.index)) == Some(id),
        "wrong validator share index"
    );
    let sharing = genesis.sharing(committee.len())?;
    Scheme::signer(&genesis.namespace()?, committee, sharing, share)
        .context("invalid validator share")
}

pub(super) fn create_private_directory(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Generate on an offline machine. Only recovery.pub is needed to seal shares.
pub fn keygen(dir: &Path) -> Result<String> {
    create_private_directory(dir)?;
    let (secret, public) = Kem::gen_keypair(&mut OsRng);
    let mut raw = secret.to_bytes();
    let private = Zeroizing::new([PRIVATE.as_slice(), &raw[..]].concat());
    raw.as_mut_slice().zeroize();
    publish(&dir.join("recovery.key"), &private)?;
    let public = public.to_bytes();
    publish(
        &dir.join("recovery.pub"),
        &[PUBLIC.as_slice(), &public[..]].concat(),
    )?;
    Ok(hex::encode(public))
}

/// The completed ceremony's share is immutable, so export can run while voting.
pub fn backup(
    genesis: &Genesis,
    secret: &str,
    dir: &Path,
    public_key: &Path,
    output: &Path,
) -> Result<Binding> {
    let (signer, minimum_vote_view) = existing_validator(genesis, secret, dir)?;
    let share = read_share(dir)?;
    scheme(genesis, &signer.public_key(), share.clone())?;
    let bytes = read_bounded(public_key, 40)?;
    let raw = bytes
        .strip_prefix(PUBLIC)
        .context("expected recovery public key")?;
    let recipient = <Kem as KemTrait>::PublicKey::from_bytes(raw)
        .map_err(|_| anyhow::anyhow!("invalid recovery public key"))?;
    let binding = Binding {
        network: hex::encode(genesis.id()?),
        validator: hex::encode(signer.public_key().as_ref()),
        recipient: hex::encode(raw),
        epoch: 0,
        minimum_vote_view,
    };
    let mut clear = Zeroizing::new(Vec::with_capacity(128));
    share.write(&mut *clear);
    let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &recipient,
        INFO,
        &clear,
        &serde_json::to_vec(&binding)?,
        &mut OsRng,
    )
    .map_err(|_| anyhow::anyhow!("could not encrypt validator share"))?;
    let envelope = Envelope {
        binding,
        encapsulated_key: hex::encode(enc.to_bytes()),
        ciphertext: hex::encode(ciphertext),
    };
    let signature = signer.sign(SIGNATURE, &serde_json::to_vec(&envelope)?);
    let backup = Backup {
        version: 1,
        envelope,
        signature: hex::encode(signature.encode()),
    };
    publish(output, &serde_json::to_vec_pretty(&backup)?)?;
    Ok(backup.envelope.binding)
}

fn open(genesis: &Genesis, key: &Path, path: &Path) -> Result<(Binding, Zeroizing<Vec<u8>>)> {
    let backup: Backup = serde_json::from_slice(&read_bounded(path, 4096)?)?;
    let envelope = backup.envelope;
    let binding = &envelope.binding;
    ensure!(
        backup.version == 1
            && binding.epoch == 0
            && binding.minimum_vote_view > 0
            && binding.network == hex::encode(genesis.id()?),
        "unsupported backup or wrong network"
    );
    let id = PublicKey::decode(Copying(&key_bytes(&binding.validator)?))?;
    ensure!(
        genesis.validators.contains_key(&binding.validator),
        "unknown validator"
    );
    let signature = Signature::decode(Copying(&hex::decode(backup.signature)?))?;
    ensure!(
        id.verify(SIGNATURE, &serde_json::to_vec(&envelope)?, &signature),
        "invalid backup signature"
    );
    let bytes = read_bounded(key, 40)?;
    let raw = bytes
        .strip_prefix(PRIVATE)
        .context("expected recovery private key")?;
    let secret = <Kem as KemTrait>::PrivateKey::from_bytes(raw)
        .map_err(|_| anyhow::anyhow!("invalid recovery private key"))?;
    ensure!(
        binding.recipient == hex::encode(Kem::sk_to_pk(&secret).to_bytes()),
        "wrong recovery key"
    );
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&hex::decode(envelope.encapsulated_key)?)
        .map_err(|_| anyhow::anyhow!("invalid encapsulated key"))?;
    let clear = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            &secret,
            &enc,
            INFO,
            &hex::decode(envelope.ciphertext)?,
            &serde_json::to_vec(binding)?,
        )
        .map_err(|_| anyhow::anyhow!("share decryption failed"))?,
    );
    scheme(genesis, &id, Share::decode(Copying(&clear))?)?;
    Ok((envelope.binding, clear))
}

/// Verify independently of the validator, database, and peer network.
pub fn verify(genesis: &Genesis, key: &Path, path: &Path) -> Result<Binding> {
    Ok(open(genesis, key, path)?.0)
}

/// Install only a missing share in a stopped, previously activated validator.
pub fn restore(
    genesis: &Genesis,
    secret: &str,
    dir: &Path,
    key: &Path,
    path: &Path,
) -> Result<Binding> {
    let lock = fs::OpenOptions::new().write(true).open(dir.join("lock"))?;
    lock.try_lock().context("validator directory is in use")?;
    let (signer, latest) = existing_validator(genesis, secret, dir)?;
    let target = dir.join(SHARE);
    ensure!(!target.try_exists()?, "validator share already exists");
    let (binding, clear) = open(genesis, key, path)?;
    ensure!(
        binding.validator == hex::encode(signer.public_key().as_ref()),
        "backup belongs to another validator"
    );
    ensure!(
        latest >= binding.minimum_vote_view,
        "vote journal predates this backup"
    );
    let secrets = dir.join("secrets");
    match secrets.symlink_metadata() {
        Ok(meta) => ensure!(meta.is_dir(), "invalid secrets directory"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_directory(&secrets)?,
        Err(e) => return Err(e.into()),
    }
    publish(&target, &clear)?;
    Ok(binding)
}
