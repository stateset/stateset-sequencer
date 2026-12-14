//! Access control for the validator API. These credentials
//! never authorize consensus votes, membership changes or event signatures.
mod tls;
use super::{execution::key_bytes, recovery, Genesis};
use crate::{crypto::sha256, Hash256};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    Router,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    env, fs,
    future::Future,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const POLICY: &str = "VES_VALIDATOR_API_POLICY";
const KEYS: &str = "VES_VALIDATOR_API_KEYS";
const PREFIX: &[u8] = b"Authorization: Bearer ";
const ROLES: [&str; 3] = ["read", "submit", "admin"];

pub(super) fn private_endpoint(address: SocketAddr) -> bool {
    address.port() != 0
        && match address.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            std::net::IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
        }
}

pub(super) fn validate_addresses(addresses: &[SocketAddr]) -> Result<()> {
    ensure!(!addresses.is_empty(), "supply at least one validator");
    let mut unique = BTreeSet::new();
    for addr in addresses {
        ensure!(
            private_endpoint(*addr),
            "expected private or loopback validator address"
        );
        ensure!(unique.insert(*addr), "duplicate validator address");
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    network: String,
    address: SocketAddr,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    mtls: bool,
    read: String,
    submit: String,
    admin: String,
}

/// Create independent 256-bit secrets for every role at every endpoint.
/// Only the policy file with the token hashes goes to the validator.
pub fn keygen(genesis: &Genesis, dir: &Path, addresses: &[SocketAddr]) -> Result<()> {
    generate(genesis, dir, addresses, false)
}

pub fn keygen_mtls(genesis: &Genesis, dir: &Path, addresses: &[SocketAddr]) -> Result<()> {
    generate(genesis, dir, addresses, true)
}

fn generate(genesis: &Genesis, dir: &Path, addresses: &[SocketAddr], mtls: bool) -> Result<()> {
    validate_addresses(addresses)?;
    ensure!(
        mtls || addresses.iter().all(|a| a.ip().is_loopback()),
        "private API addresses require --mtls"
    );
    genesis.sharing(genesis.committee()?.len())?;
    let network = hex::encode(genesis.id()?);
    // Older clients must reject TLS credentials instead of sending them in cleartext.
    let binding = if mtls {
        format!("https:{network}")
    } else {
        network.clone()
    };
    recovery::create_private_directory(dir)?;
    recovery::create_private_directory(&dir.join("policy"))?;
    for role in ROLES {
        let path = dir.join(role);
        recovery::create_private_directory(&path)?;
        recovery::publish(&path.join("network"), binding.as_bytes())?;
    }
    for &address in addresses {
        let generate = |role: &str| -> Result<String> {
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng.try_fill_bytes(&mut key[..])?;
            let mut line = Zeroizing::new(vec![0; PREFIX.len() + 64 + 1]);
            line[..PREFIX.len()].copy_from_slice(PREFIX);
            let token = &mut line[PREFIX.len()..PREFIX.len() + 64];
            hex::encode_to_slice(&key[..], &mut *token)?;
            let digest = hex::encode(sha256(token));
            line[PREFIX.len() + 64] = b'\n';
            recovery::publish(&dir.join(role).join(format!("{address}.header")), &line)?;
            Ok(digest)
        };
        let policy = Policy {
            network: network.clone(),
            address,
            mtls,
            read: generate("read")?,
            submit: generate("submit")?,
            admin: generate("admin")?,
        };
        let path = dir.join("policy").join(format!("{address}.json"));
        recovery::publish(&path, &serde_json::to_vec(&policy)?)?;
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Access {
    tls: Option<tokio_rustls::TlsAcceptor>,
    read: Hash256,
    submit: Hash256,
    admin: Hash256,
}

impl Access {
    pub fn load(genesis: &Genesis, address: SocketAddr, dir: &Path) -> Result<Option<Self>> {
        validate_addresses(&[address])?;
        let path = env::var_os(POLICY);
        Self::configure(genesis.id()?, address, dir, path.as_deref().map(Path::new))
    }

    // Called under the validator directory lock. Remember the requirement
    // across restarts, but allow operators to replace the policy to rotate keys.
    fn configure(
        network: Hash256,
        address: SocketAddr,
        dir: &Path,
        path: Option<&Path>,
    ) -> Result<Option<Self>> {
        let marker = dir.join("api-required");
        let required = match fs::symlink_metadata(&marker) {
            Ok(meta) => {
                ensure!(meta.is_file(), "invalid API access marker");
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let Some(path) = path else {
            ensure!(!required, "{POLICY} is required for this validator");
            ensure!(
                address.ip().is_loopback() && tls::directory().is_none(),
                "private or TLS listeners require {POLICY}"
            );
            return Ok(None);
        };
        let raw = recovery::read_bounded(path, 4096)?;
        let policy: Policy = serde_json::from_slice(&raw).context("invalid API policy")?;
        ensure!(
            policy.network == hex::encode(network),
            "wrong API policy network"
        );
        ensure!(policy.address == address, "wrong API policy address");
        let tls_dir = tls::directory();
        let tls = if policy.mtls {
            Some(tls::Identity::load(tls_dir.as_deref())?.server(address.ip())?)
        } else {
            ensure!(
                address.ip().is_loopback() && tls_dir.is_none(),
                "expected a mutual TLS API policy"
            );
            None
        };
        let access = Self {
            tls,
            read: key_bytes(&policy.read)?,
            submit: key_bytes(&policy.submit)?,
            admin: key_bytes(&policy.admin)?,
        };
        ensure!(
            access.read != access.submit
                && access.submit != access.admin
                && access.read != access.admin,
            "API roles require distinct keys"
        );
        if required {
            let previous = recovery::read_bounded(&marker, 8)?;
            ensure!(
                matches!(previous.as_slice(), b"1\n" | b"mtls\n"),
                "invalid API access marker"
            );
            ensure!(
                previous.as_slice() != b"mtls\n" || policy.mtls,
                "mutual TLS is required for this validator"
            );
            if policy.mtls && previous.as_slice() == b"1\n" {
                super::dkg::write_atomic(&marker, b"mtls\n")?;
            }
        } else {
            recovery::publish(&marker, if policy.mtls { b"mtls\n" } else { b"1\n" })?;
        }
        Ok(Some(access))
    }

    fn authorize(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<(), StatusCode> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = values
            .next()
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
            .filter(|t| t.len() == 64 && values.next().is_none())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let digest = sha256(token);
        let admin = digest.ct_eq(&self.admin);
        let submit = admin | digest.ct_eq(&self.submit);
        let read = submit | digest.ct_eq(&self.read);
        if !bool::from(read) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let allowed = match (method, path) {
            (&Method::GET | &Method::HEAD, _) => read,
            (&Method::POST, "/v1/events" | "/v1/batches" | "/v1/replicate") => submit,
            // Checkpoints, governance, and any future writes default to admin.
            _ => admin,
        };
        bool::from(allowed)
            .then_some(())
            .ok_or(StatusCode::FORBIDDEN)
    }

    pub fn protect(self, router: Router) -> Router {
        router.layer(middleware::from_fn(
            move |mut request: Request, next: Next| {
                let result =
                    self.authorize(request.method(), request.uri().path(), request.headers());
                request.headers_mut().remove(header::AUTHORIZATION);
                async move {
                    match result {
                        Ok(()) => next.run(request).await,
                        Err(StatusCode::UNAUTHORIZED) => (
                            StatusCode::UNAUTHORIZED,
                            [(header::WWW_AUTHENTICATE, "Bearer")],
                        )
                            .into_response(),
                        Err(status) => status.into_response(),
                    }
                }
            },
        ))
    }
}

pub(super) async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    access: Option<Access>,
) -> Result<()> {
    let router = match access {
        Some(mut access) => {
            let tls = access.tls.take();
            let router = access.protect(router);
            if let Some(acceptor) = tls {
                return tls::serve(listener, router, acceptor).await;
            }
            router
        }
        None => {
            tracing::warn!("validator loopback API is running without authentication");
            router
        }
    };
    Ok(axum::serve(listener, router).await?)
}

tokio::task_local! {
    // Each concurrent probe has its own scope, even on a shared connection pool.
    static CONNECT_TIME: Cell<Option<Duration>>;
}

async fn time_connect<F: Future>(connect: F) -> F::Output {
    let start = Instant::now();
    let result = connect.await;
    let _ = CONNECT_TIME.try_with(|time| time.set(Some(start.elapsed())));
    result
}

pub(super) async fn send_timed(
    request: reqwest::RequestBuilder,
) -> reqwest::Result<(reqwest::Response, Option<Duration>)> {
    CONNECT_TIME
        .scope(Cell::new(None), async move {
            let response = request.send().await?;
            Ok((response, CONNECT_TIME.with(Cell::get)))
        })
        .await
}

// Only attach a credential to its exact socket. All HTTP users share
// the same network check, redirect policy and proxy exclusions.
pub(super) struct Http {
    scheme: &'static str,
    client: reqwest::Client,
    headers: BTreeMap<SocketAddr, HeaderValue>,
}

impl Http {
    pub fn new(genesis: &Genesis, addresses: &[SocketAddr]) -> Result<Self> {
        let dir = env::var_os(KEYS);
        Self::with_keys(genesis, addresses, dir.as_deref().map(Path::new))
    }

    fn with_keys(genesis: &Genesis, addresses: &[SocketAddr], dir: Option<&Path>) -> Result<Self> {
        validate_addresses(addresses)?;
        let mut headers = BTreeMap::new();
        let mut mtls = false;
        if let Some(dir) = dir {
            ensure!(
                !dir.as_os_str().is_empty() && dir.symlink_metadata()?.is_dir(),
                "{KEYS} must name a role directory"
            );
            let network = recovery::read_bounded(&dir.join("network"), 70)?;
            let binding = network.strip_prefix(b"https:");
            mtls = binding.is_some();
            ensure!(
                binding.unwrap_or(&network) == hex::encode(genesis.id()?).as_bytes(),
                "wrong API credential network"
            );
            for &addr in addresses {
                let file = dir.join(format!("{addr}.header"));
                let value =
                    read_header(&file).with_context(|| format!("loading API key for {addr}"))?;
                headers.insert(addr, value);
            }
        }
        let tls_dir = tls::directory();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .connector_layer(tower::util::MapFutureLayer::new(time_connect))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1));
        let scheme = if mtls {
            let config = tls::Identity::load(tls_dir.as_deref())?.client()?;
            builder = builder.https_only(true).use_preconfigured_tls(config);
            "https"
        } else {
            ensure!(
                tls_dir.is_none() && addresses.iter().all(|a| a.ip().is_loopback()),
                "private or TLS clients require mutual TLS credentials in {KEYS}"
            );
            "http"
        };
        Ok(Self {
            scheme,
            client: builder.build()?,
            headers,
        })
    }

    pub fn request(&self, addr: SocketAddr, method: Method, path: &str) -> reqwest::RequestBuilder {
        let request = self
            .client
            .request(method, format!("{}://{addr}/v1/{path}", self.scheme));
        match self.headers.get(&addr) {
            Some(value) => request.header(header::AUTHORIZATION, value.clone()),
            None => request,
        }
    }
}

fn private_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file(), "expected regular API credential file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o077 == 0 && meta.nlink() == 1,
            "API credentials must be private"
        );
    }
    Ok(())
}

fn read_header(path: &Path) -> Result<HeaderValue> {
    private_file(path)?;
    let bytes = recovery::read_bounded(path, PREFIX.len() + 65)?;
    let token = bytes
        .strip_prefix(PREFIX)
        .and_then(|t| t.strip_suffix(b"\n"))
        .context("invalid API credential file")?;
    ensure!(
        token.len() == 64 && token.iter().all(u8::is_ascii_hexdigit),
        "invalid API credential"
    );
    let mut value = HeaderValue::from_bytes(&bytes[b"Authorization: ".len()..bytes.len() - 1])?;
    value.set_sensitive(true);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tests::governed_committee;

    #[test]
    fn private_sockets_require_mutual_tls_and_reject_cleartext_credentials() -> Result<()> {
        let (genesis, _) = governed_committee()?;
        let dir = tempfile::tempdir()?;
        let addresses = ["10.1.2.3:18300".parse()?, "[fd32::1]:18300".parse()?];
        let out = dir.path().join("keys");
        assert!(keygen(&genesis, &out, &addresses).is_err());
        assert!(!out.exists());
        assert!(Http::with_keys(&genesis, &addresses, None).is_err());
        assert!(Access::configure(genesis.id()?, addresses[0], dir.path(), None).is_err());
        keygen_mtls(&genesis, &out, &addresses)?;
        let binding = fs::read_to_string(out.join("read/network"))?;
        assert_eq!(binding, format!("https:{}", hex::encode(genesis.id()?)));
        let path = out.join("policy").join(format!("{}.json", addresses[0]));
        let mut policy: Policy = serde_json::from_slice(&fs::read(&path)?)?;
        assert!(policy.mtls);
        policy.mtls = false;
        fs::write(&path, serde_json::to_vec(&policy)?)?;
        assert!(Access::configure(genesis.id()?, addresses[0], dir.path(), Some(&path)).is_err());
        assert!(!dir.path().join("api-required").exists());
        for address in [
            "0.0.0.0:1",
            "192.0.2.1:1",
            "10.0.0.1:0",
            "[::]:1",
            "[2001:db8::1]:1",
        ] {
            assert!(!private_endpoint(address.parse()?));
        }
        Ok(())
    }

    #[test]
    fn policies_are_bound_to_the_committee_and_endpoint() -> Result<()> {
        let (genesis, _) = governed_committee()?;
        let state = tempfile::tempdir()?;
        let dir = state.path().join("api");
        let a = "127.0.0.1:18300".parse()?;
        let b = "[::1]:18301".parse()?;
        let network = genesis.id()?;
        keygen(&genesis, &dir, &[a, b])?;
        assert!(keygen(&genesis, &dir, &[a, b]).is_err());
        let file = dir.join("policy").join(format!("{a}.json"));
        let policy = Some(file.as_path());
        let state = state.path();
        assert!(Access::configure([0; 32], a, state, policy).is_err());
        assert!(Access::configure(network, b, state, policy).is_err());
        assert!(Access::configure(network, a, state, None)?.is_none());
        let access = Access::configure(network, a, state, policy)?.unwrap();
        assert!(Access::configure(network, a, state, None).is_err());

        let mut hashes = BTreeSet::new();
        for role in ROLES {
            let keys = dir.join(role);
            let http = Http::with_keys(&genesis, &[a, b], Some(&keys))?;
            for addr in [a, b] {
                let request = http.request(addr, Method::GET, "head").build()?;
                let value = &request.headers()[header::AUTHORIZATION];
                assert!(value.is_sensitive());
                let token = value.as_bytes().strip_prefix(b"Bearer ").unwrap();
                assert!(hashes.insert(sha256(token)));
                assert!(!fs::read_to_string(&file)?.contains(std::str::from_utf8(token)?));
                assert_eq!(
                    access
                        .authorize(&Method::GET, "/v1/head", request.headers())
                        .is_ok(),
                    addr == a
                );
            }
        }
        let mut invalid: Policy = serde_json::from_slice(&fs::read(&file)?)?;
        invalid.admin.clone_from(&invalid.submit);
        fs::write(&file, serde_json::to_vec(&invalid)?)?;
        assert!(Access::configure(network, a, state, policy).is_err());
        Ok(())
    }

    #[test]
    fn ambiguous_credentials_and_unprivileged_writes_are_rejected() {
        let access = Access {
            tls: None,
            read: sha256(&[b'a'; 64]),
            submit: sha256(&[b'b'; 64]),
            admin: sha256(&[b'c'; 64]),
        };
        let mut headers = HeaderMap::new();
        let token = |s: &str| HeaderValue::from_str(&format!("Bearer {}", s.repeat(64))).unwrap();
        for wrong in ["", "Bearer", "Bearer xyz", "Basic invalid"] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(wrong).unwrap());
            assert_eq!(
                access.authorize(&Method::GET, "/metrics", &headers),
                Err(StatusCode::UNAUTHORIZED)
            );
        }
        headers.insert(header::AUTHORIZATION, token("a"));
        assert!(access
            .authorize(&Method::HEAD, "/metrics", &headers)
            .is_ok());
        assert_eq!(
            access.authorize(&Method::POST, "/v1/events", &headers),
            Err(StatusCode::FORBIDDEN)
        );
        headers.insert(header::AUTHORIZATION, token("b"));
        for path in ["/v1/events", "/v1/batches", "/v1/replicate"] {
            assert!(access.authorize(&Method::POST, path, &headers).is_ok());
        }
        for path in ["/v1/events/other", "/v1/checkpoint", "/v1/membership"] {
            assert_eq!(
                access.authorize(&Method::POST, path, &headers),
                Err(StatusCode::FORBIDDEN)
            );
        }
        headers.append(header::AUTHORIZATION, token("c"));
        assert_eq!(
            access.authorize(&Method::GET, "/metrics", &headers),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn missing_foreign_or_malformed_credentials_never_fall_back_to_anonymous() -> Result<()> {
        let (mut genesis, _) = governed_committee()?;
        let dir = tempfile::tempdir()?;
        let api = dir.path().join("api");
        let a = "127.0.0.1:18300".parse()?;
        let b = "127.0.0.1:18301".parse()?;
        keygen(&genesis, &api, &[a])?;
        let role = api.join("read");
        assert!(Http::with_keys(&genesis, &[a, b], Some(&role)).is_err());
        let path = role.join(format!("{a}.header"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            assert!(read_header(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let alias = role.join("link");
            symlink(&path, &alias)?;
            assert!(read_header(&alias).is_err());
        }
        genesis.chain_id.push_str("-different");
        assert!(Http::with_keys(&genesis, &[a], Some(&role)).is_err());
        fs::write(&path, b"Authorization: Bearer incomplete\n")?;
        assert!(read_header(&path).is_err());
        Ok(())
    }
}
