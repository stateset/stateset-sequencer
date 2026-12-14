//! Permissioned VES sequencing with Commonware Simplex.
mod access;
pub(crate) mod anchoring;
mod application;
mod block;
mod checkpoint;
#[cfg(feature = "stark")]
pub mod compliance;
mod discovery;
mod dkg;
mod epoch;
mod execution;
mod faults;
pub mod history;
mod inbox;
mod index;
pub mod membership;
pub mod network;
mod node;
pub mod recovery;
mod replication;
mod rpc;
mod signatures;
pub mod snapshot;
mod store;
pub mod submission;
mod telemetry;
#[cfg(test)]
mod tests;
mod timing;
mod vault;

pub use access::{keygen as api_keygen, keygen_mtls as api_keygen_mtls};
pub use anchoring::{anchor, BatchProof, StreamUpdate};
pub use block::{Header, Proof};
pub use discovery::PeerRoute;
pub use dkg::bootstrap;
pub use epoch::{join, EpochProof, Rotation};
pub use execution::{Decision, Genesis, Grant, Outcome};
pub use node::{run, run_with_options, run_with_profile, run_with_routes, ValidatorOptions};
pub use replication::{ReplicationProof, ReplicationRequest};
pub use timing::{PeerProfile, SimplexProfile};

type Scheme = commonware_consensus::simplex::scheme::bls12381_threshold::vrf::Scheme<
    commonware_cryptography::ed25519::PublicKey,
    commonware_cryptography::bls12381::primitives::variant::MinSig,
>;
