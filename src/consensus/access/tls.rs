//! Dedicated trust roots and mutually authenticated TLS for the control API.
//! Consensus uses Commonware's separate authenticated peer transport.
use super::{private_file, recovery};
use anyhow::{ensure, Context, Result};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::{
    env,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::{
    rustls::{
        crypto::aws_lc_rs,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
        version::TLS13,
        ClientConfig, RootCertStore, ServerConfig,
    },
    TlsAcceptor,
};

pub(super) const DIR: &str = "VES_VALIDATOR_API_TLS_DIR";
const PEM_LIMIT: usize = 128 * 1024;

pub(super) fn directory() -> Option<PathBuf> {
    env::var_os(DIR).map(PathBuf::from)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = recovery::read_bounded(path, PEM_LIMIT)?;
    let certs = CertificateDer::pem_slice_iter(&data).collect::<Result<Vec<_>, _>>()?;
    ensure!(
        !certs.is_empty(),
        "empty certificate list in {}",
        path.display()
    );
    Ok(certs)
}

pub(super) struct Identity {
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn load(dir: Option<&Path>) -> Result<Self> {
        let dir = dir.context("mutual TLS requires VES_VALIDATOR_API_TLS_DIR")?;
        ensure!(
            !dir.as_os_str().is_empty() && dir.is_dir(),
            "invalid TLS directory"
        );
        let mut roots = RootCertStore::empty();
        for cert in certificates(&dir.join("ca.pem"))? {
            roots.add(cert)?;
        }
        let chain = certificates(&dir.join("cert.pem"))?;
        let file = dir.join("key.pem");
        private_file(&file)?;
        let bytes = recovery::read_bounded(&file, PEM_LIMIT)?;
        let mut keys = PrivateKeyDer::pem_slice_iter(&bytes);
        let key = keys.next().context("missing TLS private key")??;
        ensure!(keys.next().is_none(), "multiple TLS private keys");
        Ok(Self { roots, chain, key })
    }

    pub fn server(self, address: std::net::IpAddr) -> Result<TlsAcceptor> {
        let leaf = tokio_rustls::rustls::server::ParsedCertificate::try_from(&self.chain[0])?;
        tokio_rustls::rustls::client::verify_server_name(&leaf, &address.into())
            .context("server certificate does not cover the validator API IP")?;
        // Reqwest also enables ring. Select the validator API provider
        // explicitly without changing the process-wide TLS configuration.
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(self.roots.into(), provider.clone())
                .build()?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain, self.key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    pub fn client(self) -> Result<ClientConfig> {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&TLS13])?
                .with_root_certificates(self.roots)
                .with_client_auth_cert(self.chain, self.key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

// Keep incomplete handshakes and slow readers bounded. Dropping this task
// also cancels its connections if the validator stops serving.
pub(super) async fn serve(
    listener: TcpListener,
    router: Router,
    acceptor: TlsAcceptor,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if result.is_err() {
                    tracing::warn!("TLS connection task failed");
                }
            }
            result = listener.accept(), if connections.len() < 128 => {
                let (socket, _) = match result {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::warn!(%error, "cannot accept validator API connection");
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                };
                // Small HTTP/1.1 acknowledgments can follow the last TLS
                // handshake record before the client ACKs it.
                if let Err(error) = socket.set_nodelay(true) {
                    tracing::warn!(%error, "cannot enable TCP_NODELAY on validator API connection");
                }
                let tls = acceptor.clone();
                let service = TowerToHyperService::new(router.clone());
                connections.spawn(async move {
                    let Ok(Ok(stream)) = timeout(Duration::from_secs(5), tls.accept(socket)).await else {
                        return;
                    };
                    let connection = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(TokioIo::new(stream), service);
                    let _ = timeout(Duration::from_secs(120), connection).await;
                });
            }
        }
    }
}
