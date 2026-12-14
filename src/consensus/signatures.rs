//! Validator-local cache of strict Ed25519 verification. The complete input
//! tuple is public and immutable. A miss always runs the strict check.
use crate::Hash256;
use anyhow::Result;
use ed25519_dalek::{Signature, VerifyingKey};
use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
};

// Enough for a full inbox plus the previous inbox during delivery.
const LIMIT: usize = super::inbox::MAX_PENDING * 2;
type Input = ([u8; 32], Hash256, [u8; 64]);

#[derive(Default)]
struct Entries {
    set: HashSet<Input>,
    fifo: VecDeque<Input>,
}

impl Entries {
    fn remember(&mut self, input: Input) {
        // Another thread may have finished verification concurrently.
        if self.set.contains(&input) {
            return;
        }
        if self.fifo.len() == LIMIT {
            if let Some(oldest) = self.fifo.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.fifo.push_back(input);
        self.set.insert(input);
    }
}

#[derive(Default)]
pub(super) struct VerifiedSignatures(Mutex<Entries>);

impl VerifiedSignatures {
    pub fn verify(
        cache: Option<&Self>,
        key: [u8; 32],
        hash: Hash256,
        signature: [u8; 64],
    ) -> Result<()> {
        let input = (key, hash, signature);
        if let Some(cache) = cache {
            if cache
                .0
                .lock()
                .is_ok_and(|entries| entries.set.contains(&input))
            {
                return Ok(());
            }
        }
        // Never hold the lock across a cryptographic operation. A poisoned
        // cache simply disables the optimization for the rest of this run.
        VerifyingKey::from_bytes(&key)?.verify_strict(&hash, &Signature::from_bytes(&signature))?;
        if let Some(cache) = cache {
            if let Ok(mut entries) = cache.0.lock() {
                entries.remember(input);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        consensus::{
            execution::Ledger,
            tests::{event, fixture},
        },
        crypto::AgentSigningKey,
    };
    use std::sync::Arc;
    use uuid::Uuid;

    #[test]
    fn cache_binds_every_signature_input_and_rechecks_policy() -> Result<()> {
        let (mut genesis, key) = fixture();
        let original = event(&genesis.agents[0], &key, 0, Uuid::new_v4());
        let cache = VerifiedSignatures::default();
        for _ in 0..2 {
            assert_eq!(
                genesis.validated_hash(&original, Some(&cache))?,
                original.compute_signing_hash()
            );
        }
        let mut bad = original.clone();
        bad.agent_signature[0] ^= 1;
        assert!(genesis.validated_hash(&bad, Some(&cache)).is_err());
        bad = original.clone();
        bad.base_version = Some(1);
        assert!(genesis.validated_hash(&bad, Some(&cache)).is_err());
        bad = original.clone();
        bad.payload = Some(serde_json::json!({"amount":42}));
        assert!(genesis.validated_hash(&bad, Some(&cache)).is_err());
        genesis.agents[0].public_key = hex::encode(AgentSigningKey::generate().public_key_bytes());
        assert!(genesis.validated_hash(&original, Some(&cache)).is_err());
        genesis.agents[0].public_key = hex::encode(key.public_key_bytes());
        genesis.agents[0].policy.allowed_event_types = vec!["cart.*".into()];
        assert!(genesis.validated_hash(&original, Some(&cache)).is_err());
        let entries = cache.0.lock().unwrap();
        assert_eq!(entries.set.len(), 1);
        assert_eq!(entries.fifo.len(), 1);
        Ok(())
    }

    #[test]
    fn eviction_is_bounded_even_with_duplicate_completions() {
        let mut entries = Entries::default();
        for i in 0..=LIMIT {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let input = ([1; 32], hash, [2; 64]);
            entries.remember(input);
            entries.remember(input);
        }
        assert_eq!(entries.fifo.len(), LIMIT);
        assert_eq!(entries.set.len(), LIMIT);
        assert!(!entries.set.contains(&([1; 32], [0; 32], [2; 64])));
        assert!(entries.fifo.iter().all(|entry| entries.set.contains(entry)));
    }

    #[test]
    fn cached_and_uncached_execution_agree_and_still_reject_replay() -> Result<()> {
        let (genesis, key) = fixture();
        let root = genesis.root()?;
        let first = event(&genesis.agents[0], &key, 0, Uuid::new_v4());
        let second = event(&genesis.agents[0], &key, 0, Uuid::new_v4());
        let events = [first, second];
        let wire = serde_json::to_vec(&events)?;
        let cache = Arc::new(VerifiedSignatures::default());
        for signed in &events {
            genesis.validated_hash(signed, Some(&cache))?;
        }
        let ledger = Ledger {
            verified: Some(cache),
            ..Default::default()
        };
        let reference = Ledger::default().execute(&genesis, &root.header, 1, wire.clone())?;
        let cached = ledger.execute(&genesis, &root.header, 1, wire.clone())?;
        assert_eq!(reference.block, cached.block);
        assert_eq!(reference.outcomes, cached.outcomes);
        assert!(cached
            .state
            .execute(&genesis, &reference.block.header, 2, wire)
            .is_err());
        Ok(())
    }
}
