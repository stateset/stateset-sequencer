//! Dial the voters authenticated by a later epoch proof while replaying
//! earlier epochs. Only the transport receives these extra peers. The
//! participant provider, epoch artifacts and signing schemes stay unchanged.
use super::{
    epoch::{Boundary, Data},
    membership::{History, Request},
    store::Store,
    EpochProof, Genesis,
};
use anyhow::{ensure, Context, Result};
use commonware_actor::Feedback;
use commonware_consensus::types::Epoch;
use commonware_cryptography::ed25519::PublicKey;
use commonware_glue::dkg::ReshareBlock;
use commonware_p2p::{
    authenticated::lookup, utils::StaticProvider, Address, AddressableManager,
    AddressableTrackedPeers, PeerSetSubscription, Provider, TrackedPeers,
};
use commonware_utils::ordered::Map;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};

/// Local TCP forwarder for dialing one authenticated peer. Routes do not
/// enter the certified directory, proposals or DKG transcripts.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRoute {
    pub peer: String,
    pub via: SocketAddr,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Routes(Arc<BTreeMap<PublicKey, SocketAddr>>);

impl Routes {
    pub fn new(local: &PublicKey, routes: Vec<PeerRoute>) -> Result<Self> {
        let mut by_key = BTreeMap::new();
        let mut endpoints = BTreeSet::new();
        for route in routes {
            let key = super::membership::public(&route.peer)?;
            ensure!(key != *local, "cannot route the local identity");
            ensure!(
                route.via.ip().is_loopback() && route.via.port() != 0,
                "peer forwarder must be a loopback socket with a nonzero port"
            );
            ensure!(
                endpoints.insert(route.via) && by_key.insert(key, route.via).is_none(),
                "duplicate peer route or forwarder"
            );
        }
        Ok(Self(Arc::new(by_key)))
    }

    fn apply(&self, peers: &mut Map<PublicKey, Address>) {
        if self.0.is_empty() {
            return;
        }
        for (key, address) in peers.iter_pairs_mut() {
            if let Some(via) = self.0.get(key) {
                *address = Address::Asymmetric {
                    ingress: (*via).into(),
                    egress: address.egress(),
                };
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct CertifiedPeers {
    pub admission: Request,
    voters: Map<PublicKey, Address>,
}

impl CertifiedPeers {
    pub(super) fn from_verified(info: &Boundary, size: usize, admission: Request) -> Result<Self> {
        ensure!(
            admission.epoch.checked_add(1) == Some(info.epoch.get()),
            "wrong admission epoch"
        );
        let voters = info
            .output
            .players()
            .iter()
            .map(|pk| {
                let addr = info
                    .directory
                    .get(pk)
                    .context("missing certified voter endpoint")?;
                Ok((pk.clone(), addr.clone()))
            })
            .collect::<Result<Vec<_>>>()?;
        let voters = Map::from_iter_dedup(voters);
        ensure!(voters.len() == size, "wrong certified committee size");
        Ok(Self { admission, voters })
    }

    /// Only start from history replayed through this exact admission, before
    /// its first possible dealing. A snapshot cannot stand in for a DKG journal.
    fn observer_epoch(&self, genesis: &Genesis, history: &History, height: u64) -> Result<Epoch> {
        let epoch = genesis.epoch(height);
        ensure!(
            epoch.get() > self.admission.epoch
                && epoch.get() < self.admission.activation()? - 1
                && genesis.epoch(height.saturating_add(1)) == epoch,
            "observer archive must end before dealing, inside epoch E+1 or E+2"
        );
        ensure!(
            history.changes.contains(&self.admission),
            "archive does not contain this admission"
        );
        Ok(epoch)
    }

    pub(super) async fn observer_boundary(
        &self,
        genesis: &Genesis,
        store: &Store,
        history: &History,
        height: u64,
        identity: &PublicKey,
    ) -> Result<(Boundary, crate::Hash256)> {
        let epoch = self.observer_epoch(genesis, history, height)?;
        let boundary = store
            .block(EpochProof::height(genesis, epoch.get())?)
            .await?;
        let Some(Data::EpochInfo(info)) = boundary.payload() else {
            anyhow::bail!("missing observer epoch information")
        };
        ensure!(
            info.epoch == epoch
                && info.output.players().position(identity).is_none()
                && info.players.position(identity).is_none(),
            "archive does not establish an observer epoch"
        );
        Ok((info, boundary.header.hash()))
    }

    fn extend(&self, epoch: u64, peers: &mut AddressableTrackedPeers<PublicKey>) {
        if epoch > self.admission.epoch {
            return;
        }
        // Lookup actively dials transport primaries. Secondary-only peers
        // merely accept inbound connections, which cannot connect two
        // observers. Prefer an epoch's own address on any overlap.
        peers.primary = Map::from_iter_dedup(
            peers
                .primary
                .iter_pairs()
                .map(|(k, v)| (k.clone(), v.clone()))
                .chain(
                    self.voters
                        .iter_pairs()
                        .filter(|(key, _)| peers.primary.get_value(key).is_none())
                        .map(|(key, addr)| {
                            (
                                key.clone(),
                                peers.secondary.get_value(key).unwrap_or(addr).clone(),
                            )
                        }),
                ),
        );
    }
}

#[derive(Clone, Debug)]
pub(super) struct Transport {
    pub oracle: lookup::Oracle<PublicKey>,
    pub hints: Option<Arc<CertifiedPeers>>,
    pub routes: Routes,
    // Lookup dials primaries only. Broadcast and backfill still need every
    // voter as a primary, including the ones that initiate inbound links.
    pub fixed: Option<StaticProvider<PublicKey>>,
}

/// Assign the shorter clockwise path in sorted identity order. For an
/// antipodal pair the lower index dials. The local key stays primary.
pub(super) fn directed_links(
    me: &PublicKey,
    peers: Map<PublicKey, Address>,
) -> Result<AddressableTrackedPeers<PublicKey>> {
    let local = peers
        .position(me)
        .context("local voter missing from fixed roster")?;
    let count = peers.len();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for (index, entry) in peers.into_iter().enumerate() {
        let distance = (index + count - local) % count;
        if distance < count - distance || (distance == count - distance && local < index) {
            primary.push(entry);
        } else {
            secondary.push(entry);
        }
    }
    Ok(AddressableTrackedPeers::new(
        Map::from_iter_dedup(primary),
        Map::from_iter_dedup(secondary),
    ))
}

impl Provider for Transport {
    type PublicKey = PublicKey;
    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<PublicKey>> {
        match &mut self.fixed {
            Some(provider) if id == 0 => provider.peer_set(id).await,
            Some(_) => None,
            None => self.oracle.peer_set(id).await,
        }
    }
    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        match &mut self.fixed {
            Some(provider) => provider.subscribe().await,
            None => self.oracle.subscribe().await,
        }
    }
}

impl AddressableManager for Transport {
    fn track<R: Into<AddressableTrackedPeers<PublicKey>> + Send>(
        &mut self,
        id: u64,
        peers: R,
    ) -> Feedback {
        let mut peers = peers.into();
        if let Some(hints) = &self.hints {
            hints.extend(id, &mut peers);
        }
        self.routes.apply(&mut peers.primary);
        self.routes.apply(&mut peers.secondary);
        self.oracle.track(id, peers)
    }

    fn overwrite(&mut self, mut peers: Map<PublicKey, Address>) -> Feedback {
        self.routes.apply(&mut peers);
        self.oracle.overwrite(peers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{membership, tests::governed_committee};
    use std::net::SocketAddr;

    #[test]
    fn directed_dialing_preserves_roster_and_assigns_every_pair_once() -> Result<()> {
        use commonware_cryptography::{ed25519::PrivateKey, Signer};

        for size in [1, 2, 3, 4, 7, 10, 31, 64] {
            let roster = Map::from_iter_dedup((0..size).rev().map(|i| {
                let key = PrivateKey::from_seed(i as u64).public_key();
                let socket = SocketAddr::from(([10, 0, 0, i + 1], 18200));
                (key, Address::from(socket))
            }));
            let mut directions = BTreeSet::new();
            for me in roster.keys() {
                let links = directed_links(me, roster.clone())?;
                assert_eq!(links.primary.len() + links.secondary.len(), roster.len());
                assert!(links.primary.position(me).is_some());
                let outbound = links.primary.len() - 1;
                assert!(((roster.len() - 1) / 2..=roster.len() / 2).contains(&outbound));
                for (peer, address) in &roster {
                    let outbound = links.primary.get_value(peer);
                    let inbound = links.secondary.get_value(peer);
                    assert_ne!(outbound.is_some(), inbound.is_some());
                    assert_eq!(outbound.or(inbound), Some(address));
                    if outbound.is_some() && me != peer {
                        assert!(directions.insert((me.min(peer), me.max(peer))));
                    }
                }
            }
            assert_eq!(directions.len(), roster.len() * (roster.len() - 1) / 2);
            let outsider = PrivateKey::from_seed(999).public_key();
            assert!(directed_links(&outsider, roster).is_err());
        }
        Ok(())
    }

    #[test]
    fn directed_dialing_rejects_rotating_rosters_before_opening_state() -> Result<()> {
        use crate::consensus::{run_with_options, PeerProfile, ValidatorOptions};
        for peer_profile in [PeerProfile::Directed, PeerProfile::DirectedResponsive] {
            let (genesis, _) = governed_committee()?;
            let dir = tempfile::tempdir()?;
            let options = ValidatorOptions {
                peer_profile,
                ..Default::default()
            };
            let error = run_with_options(
                genesis,
                "",
                dir.path(),
                "127.0.0.1:18200".parse()?,
                "",
                options,
            )
            .unwrap_err();
            assert!(error.to_string().contains("fixed committee"));
            assert!(!dir.path().join("lock").exists());
        }
        Ok(())
    }

    fn fixture() -> Result<(Genesis, CertifiedPeers)> {
        let (genesis, keys) = governed_committee()?;
        let Some(Data::EpochInfo(mut info)) = genesis.root()?.payload() else {
            anyhow::bail!("no initial directory")
        };
        info.epoch = Epoch::new(5);
        let dir = tempfile::tempdir()?;
        let request = membership::nominate(
            &genesis,
            4,
            hex::encode(keys[0].public_key_bytes()),
            ([127, 0, 0, 1], 19100).into(),
            &dir.path().join("new"),
        )?
        .request;
        let peers = CertifiedPeers::from_verified(&info, 4, request)?;
        Ok((genesis, peers))
    }

    #[test]
    fn routes_preserve_membership_and_authenticated_source_addresses() -> Result<()> {
        use commonware_cryptography::{ed25519::PrivateKey, Signer};
        let key = |id| PrivateKey::from_seed(id).public_key();
        let local = key(1);
        let target = key(2);
        let other = key(3);
        let inactive = key(4);
        let address = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let route = |pk: &PublicKey, port| PeerRoute {
            peer: hex::encode(pk.as_ref()),
            via: address(port),
        };
        let via = 19101;
        let source = SocketAddr::from(([192, 0, 2, 1], 19200));
        let mut peers = Map::from_iter_dedup([
            (target.clone(), Address::from(source)),
            (other.clone(), Address::from(address(19201))),
        ]);
        let routes = Routes::new(&local, vec![route(&target, via), route(&inactive, 19102)])?;
        routes.apply(&mut peers);
        routes.apply(&mut peers);
        assert_eq!(peers.len(), 2);
        let routed = peers.get_value(&target).unwrap();
        assert_eq!(routed.ingress(), address(via).into());
        assert_eq!(routed.egress(), source);
        assert_eq!(
            peers.get_value(&other),
            Some(&Address::from(address(19201)))
        );
        assert!(peers.get_value(&inactive).is_none());
        for invalid in [
            vec![route(&local, via)],
            vec![route(&target, 0)],
            vec![route(&target, via), route(&other, via)],
            vec![route(&target, via), route(&target, 19102)],
            vec![PeerRoute {
                via: source,
                ..route(&target, via)
            }],
            vec![PeerRoute {
                peer: "bad-key".into(),
                via: address(via),
            }],
        ] {
            assert!(Routes::new(&local, invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn hints_only_dial_certified_voters_for_earlier_epochs() -> Result<()> {
        let (g, hints) = fixture()?;
        let voters = g.committee()?;
        let mut keys = voters.iter();
        let primary = keys.next().unwrap();
        let secondary = keys.next().unwrap();
        let standby = membership::public(&g.rotation.unwrap().standby)?;
        let address = |port| Address::from(SocketAddr::from(([127, 0, 0, 1], port)));
        let mut peers = AddressableTrackedPeers::new(
            Map::from_iter_dedup([(primary.clone(), address(19200))]),
            Map::from_iter_dedup([(secondary.clone(), address(19201))]),
        );
        hints.extend(5, &mut peers);
        assert_eq!(peers.primary.len(), 1);
        hints.extend(4, &mut peers);
        assert_eq!(peers.primary.len(), 4);
        assert_eq!(peers.primary.get_value(primary), Some(&address(19200)));
        assert_eq!(peers.primary.get_value(secondary), Some(&address(19201)));
        assert!(peers.primary.get_value(&standby).is_none());
        for other in keys {
            assert_eq!(
                peers.primary.get_value(other),
                hints.voters.get_value(other)
            );
        }
        Ok(())
    }

    #[test]
    fn archive_requires_matching_admission_before_dealing() -> Result<()> {
        let (g, hints) = fixture()?;
        let mut history = History::default();
        assert!(hints.observer_epoch(&g, &history, 160).is_err());
        history.changes.push(hints.admission.clone());
        for h in [0, 159, 191, 223, 224, 256] {
            assert!(hints.observer_epoch(&g, &history, h).is_err());
        }
        for h in [160, 190, 192, 222] {
            assert_eq!(hints.observer_epoch(&g, &history, h)?, g.epoch(h));
        }
        history.changes[0].address.set_port(19101);
        assert!(hints.observer_epoch(&g, &history, 192).is_err());
        Ok(())
    }
}
