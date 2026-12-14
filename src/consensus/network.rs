//! Assemble a genesis manifest from public records generated on each host.
use super::{access::private_endpoint, membership, recovery, Genesis, Grant, Rotation};
use anyhow::{ensure, Result};
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{ed25519::PrivateKey, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, path::Path};
use zeroize::Zeroizing;

const ENROLL: &[u8] = b"STATESET_VES_GENESIS_PEER_V1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    chain_id: String,
    identity: String,
    address: SocketAddr,
    standby: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    record: Record,
    signature: String,
}

/// The identity key stays on the participant's own host. Only peer.json
/// should be transferred to the operator assembling the manifest.
pub fn identity(chain_id: &str, address: SocketAddr, standby: bool, dir: &Path) -> Result<()> {
    ensure!(!chain_id.trim().is_empty(), "missing network name");
    ensure!(private_endpoint(address), "expected private peer address");
    let raw = Zeroizing::new(crate::crypto::AgentSigningKey::generate().to_bytes());
    let signer = PrivateKey::decode(Copying(&raw[..]))?;
    let record = Record {
        chain_id: chain_id.to_owned(),
        identity: hex::encode(signer.public_key().as_ref()),
        address,
        standby,
    };
    let signature = signer.sign(ENROLL, &serde_json::to_vec(&record)?);
    let peer = Peer {
        record,
        signature: hex::encode(signature.as_ref()),
    };
    recovery::create_private_directory(dir)?;
    let secret = Zeroizing::new(hex::encode(&raw[..]));
    recovery::publish(&dir.join("identity.key"), secret.as_bytes())?;
    recovery::publish(&dir.join("peer.json"), &serde_json::to_vec_pretty(&peer)?)
}

/// An operator must independently confirm the identities on the roster.
/// A record proves control of a key and consent to a role, not authorization.
pub fn assemble(
    chain_id: String,
    agents: Vec<Grant>,
    peers: Vec<Peer>,
    rotation: Option<(u64, bool)>,
    output: &Path,
) -> Result<()> {
    ensure!(!chain_id.trim().is_empty(), "missing network name");
    let mut validators = BTreeMap::new();
    let mut standby = None;
    let mut local = None;
    for Peer { record, signature } in peers {
        ensure!(record.chain_id == chain_id, "wrong peer network");
        let key = membership::public(&record.identity)?;
        ensure!(
            key.verify(
                ENROLL,
                &serde_json::to_vec(&record)?,
                &membership::signature(&signature)?
            ),
            "invalid signed peer record"
        );
        ensure!(
            private_endpoint(record.address),
            "expected private peer address"
        );
        let loopback = record.address.ip().is_loopback();
        ensure!(
            *local.get_or_insert(loopback) == loopback,
            "cannot mix private and loopback peers"
        );
        if record.standby {
            ensure!(standby.is_none(), "multiple standby records");
            standby = Some(record);
        } else {
            ensure!(
                validators.insert(record.identity, record.address).is_none(),
                "duplicate voting identity"
            );
        }
    }
    let rotation = match (rotation, standby) {
        (None, None) => None,
        (Some((blocks_per_epoch, governed)), Some(record)) => Some(Rotation {
            blocks_per_epoch,
            governed,
            protected: true,
            standby: record.identity,
            address: record.address,
            output: None,
        }),
        _ => anyhow::bail!(
            "a rotating network needs exactly one standby and a fixed network needs none"
        ),
    };
    let genesis = Genesis {
        chain_id,
        agents,
        validators,
        rotation,
        public_polynomial: None,
    };
    genesis.committee()?;
    recovery::publish(output, &serde_json::to_vec_pretty(&genesis)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tests::fixture;
    use std::fs;

    fn record(dir: &Path, index: u8, address: &str, standby: bool) -> Result<Peer> {
        let host = dir.join(index.to_string());
        identity("private-1", address.parse()?, standby, &host)?;
        Ok(serde_json::from_slice(&fs::read(host.join("peer.json"))?)?)
    }

    #[test]
    fn private_roster_requires_valid_signatures_and_consistent_roles() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let agents = fixture().0.agents;
        let output = dir.join("genesis.json");
        let assemble_peers = |peers, rotation| {
            assemble("private-1".into(), agents.clone(), peers, rotation, &output)
        };
        let mut peers = (1..=4)
            .map(|i| record(dir, i, &format!("10.20.0.{i}:18100"), false))
            .collect::<Result<Vec<_>>>()?;
        let encoded = serde_json::to_vec(&peers)?;
        let voters = || serde_json::from_slice::<Vec<Peer>>(&encoded).unwrap();
        peers[0].record.standby = true;
        assert!(assemble_peers(peers, None).is_err());
        let mut peers = voters();
        peers[0].record.chain_id.push('2');
        assert!(assemble_peers(peers, None).is_err());
        let mut peers = voters();
        peers[2] = voters().remove(0);
        assert!(assemble_peers(peers, None).is_err());
        let mut peers = voters();
        peers[3] = record(dir, 6, "10.20.0.1:18100", false)?;
        assert!(assemble_peers(peers, None).is_err());
        let mut peers = voters();
        peers[0] = record(dir, 7, "127.0.0.1:18100", false)?;
        assert!(assemble_peers(peers, None).is_err());
        assert!(assemble_peers(voters(), Some((32, true))).is_err());
        assert!(!output.exists());
        let mut peers = voters();
        peers.push(record(dir, 5, "10.20.0.5:18100", true)?);
        assemble_peers(peers, Some((32, true)))?;
        let genesis: Genesis = serde_json::from_slice(&fs::read(&output)?)?;
        assert_eq!(genesis.committee()?.len(), 4);
        let rotation = genesis.rotation.unwrap();
        assert!(rotation.protected && rotation.governed);
        assert!(assemble_peers(voters(), None).is_err());
        Ok(())
    }
}
