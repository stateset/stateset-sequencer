//! Exact, spillable indexes derived solely from executed blocks. Only the
//! finalized writer (or a private linear replay) publishes a new generation.
//! Read-only tables pin one immutable view for forks and checkpoint writers.
use super::{
    checkpoint::Record,
    execution::{Entity, Ledger, Stream},
};
use crate::Hash256;
use anyhow::{ensure, Result};
use redb::{Database, ReadOnlyTable, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::sync::Arc;
use uuid::Uuid;

pub(super) const LIMIT: usize = 1024;
const CACHE_BYTES: usize = 8 * 1024 * 1024;
// Limit the dirty pages held by each private checkpoint import transaction.
pub(super) const RESTORE_BATCH: usize = 16 * LIMIT;
type CommandKey = (u128, u128, u128);
type EntityKey = (u128, u128, &'static str, &'static str);
const EVENTS: TableDefinition<u128, &'static Hash256> = TableDefinition::new("events");
const COMMANDS: TableDefinition<CommandKey, ()> = TableDefinition::new("commands");
const VERSIONS: TableDefinition<EntityKey, u64> = TableDefinition::new("versions");
const GENERATION: TableDefinition<(), u64> = TableDefinition::new("generation");

pub(super) struct Index {
    events: ReadOnlyTable<u128, &'static Hash256>,
    commands: ReadOnlyTable<CommandKey, ()>,
    versions: ReadOnlyTable<EntityKey, u64>,
    event_count: u64,
    generation: u64,
    db: Arc<Database>,
}

impl Index {
    fn open(db: Arc<Database>, generation: u64) -> Result<Arc<Self>> {
        let read = db.begin_read()?;
        let events = read.open_table(EVENTS)?;
        Ok(Arc::new(Self {
            event_count: events.len()?,
            events,
            commands: read.open_table(COMMANDS)?,
            versions: read.open_table(VERSIONS)?,
            generation,
            db,
        }))
    }
}

impl Ledger {
    pub fn event_hash(&self, id: Uuid) -> Result<Option<Hash256>> {
        if let Some(hash) = self.seen.get(&id) {
            return Ok(Some(*hash));
        }
        match &self.index {
            None => Ok(None),
            Some(index) => Ok(index.events.get(id.as_u128())?.map(|v| *v.value())),
        }
    }

    pub fn has_command(&self, stream: Stream, id: Uuid) -> Result<bool> {
        if self.commands.contains(&(stream, id)) {
            return Ok(true);
        }
        let key = (stream.0.as_u128(), stream.1.as_u128(), id.as_u128());
        match &self.index {
            None => Ok(false),
            Some(index) => Ok(index.commands.get(key)?.is_some()),
        }
    }

    pub fn entity_version(&self, entity: &Entity) -> Result<Option<u64>> {
        if let Some(&version) = self.versions.get(entity) {
            return Ok(Some(version));
        }
        let ((tenant, store), kind, id) = entity;
        let key = (
            tenant.as_u128(),
            store.as_u128(),
            kind.as_str(),
            id.as_str(),
        );
        match &self.index {
            None => Ok(None),
            Some(index) => Ok(index.versions.get(key)?.map(|v| v.value())),
        }
    }

    pub fn index_status(&self) -> serde_json::Value {
        serde_json::json!({
            "bufferLimit":LIMIT,
            "bufferedEvents":self.seen.len(),
            "bufferedCommands":self.commands.len(),
            "bufferedEntities":self.versions.len(),
            "indexedEvents":self.index.as_ref().map_or(0, |i| i.event_count),
            "cacheBytes":CACHE_BYTES,
        })
    }

    pub fn needs_spill(&self) -> bool {
        self.seen.len() >= LIMIT || self.commands.len() >= LIMIT || self.versions.len() >= LIMIT
    }

    pub fn spill_if_full(&mut self) -> Result<()> {
        if self.needs_spill() {
            self.spill()?;
        }
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        let (db, generation) = self.write_buffer()?;
        self.install_index(db, generation)
    }

    fn write_buffer(&self) -> Result<(Arc<Database>, u64)> {
        let (db, generation) = match &self.index {
            Some(index) => (index.db.clone(), index.generation),
            None => {
                // Anonymous scratch file. Never reopen it on startup, even
                // after an unclean shutdown. PostgreSQL remains authoritative.
                let db = Database::builder()
                    .set_cache_size(CACHE_BYTES)
                    .create_file(tempfile::tempfile()?)?;
                (Arc::new(db), 0)
            }
        };
        let write = db.begin_write()?;
        {
            let mut meta = write.open_table(GENERATION)?;
            let old = meta.insert((), generation + 1)?;
            ensure!(
                old.map_or(0, |v| v.value()) == generation,
                "stale index writer"
            );
            let mut events = write.open_table(EVENTS)?;
            let mut commands = write.open_table(COMMANDS)?;
            let mut versions = write.open_table(VERSIONS)?;
            for (id, hash) in &self.seen {
                ensure!(
                    events.insert(id.as_u128(), hash)?.is_none(),
                    "duplicate indexed event"
                );
            }
            for ((tenant, store), id) in &self.commands {
                let key = (tenant.as_u128(), store.as_u128(), id.as_u128());
                ensure!(
                    commands.insert(key, ())?.is_none(),
                    "duplicate indexed command"
                );
            }
            for (((tenant, store), kind, id), version) in &self.versions {
                let key = (
                    tenant.as_u128(),
                    store.as_u128(),
                    kind.as_str(),
                    id.as_str(),
                );
                versions.insert(key, *version)?;
            }
        }
        write.commit()?;
        Ok((db, generation + 1))
    }

    fn install_index(&mut self, db: Arc<Database>, generation: u64) -> Result<()> {
        self.index = Some(Index::open(db, generation)?);
        self.seen.clear();
        self.commands.clear();
        self.versions.clear();
        Ok(())
    }

    /// Only for an unpublished ledger during checkpoint load. Hold no read
    /// views while importing. Each insert checks the old value for duplicates
    /// across the initial buffer and all subsequent batches. A failed import
    /// drops the anonymous file before any generation is published.
    pub(super) fn restore_index(
        &mut self,
        records: impl Iterator<Item = serde_json::Result<Record>>,
    ) -> Result<()> {
        ensure!(self.index.is_none(), "checkpoint index already initialized");
        let (db, generation) = self.write_buffer()?;
        let mut records = records.peekable();
        while records.peek().is_some() {
            let write = db.begin_write()?;
            {
                let mut events = write.open_table(EVENTS)?;
                let mut commands = write.open_table(COMMANDS)?;
                let mut versions = write.open_table(VERSIONS)?;
                for record in records.by_ref().take(RESTORE_BATCH) {
                    let new = match record? {
                        Record::Seen(id, hash) => events.insert(id.as_u128(), &hash)?.is_none(),
                        Record::Command((tenant, store), id) => {
                            let key = (tenant.as_u128(), store.as_u128(), id.as_u128());
                            commands.insert(key, ())?.is_none()
                        }
                        Record::Version(((tenant, store), kind, id), version) => {
                            let key = (
                                tenant.as_u128(),
                                store.as_u128(),
                                kind.as_str(),
                                id.as_str(),
                            );
                            versions.insert(key, version)?.is_none()
                        }
                        metadata => self.restore_metadata(metadata)?,
                    };
                    ensure!(new, "duplicate checkpoint record");
                }
            }
            write.commit()?;
        }
        self.install_index(db, generation)
    }

    // Preserve the checkpoint wire format. A buffered version supersedes
    // its older value on disk. Commands and event IDs are insert-only.
    pub fn indexed_records(&self, mut emit: impl FnMut(Record) -> Result<()>) -> Result<()> {
        let Some(index) = &self.index else {
            return Ok(());
        };
        for entry in index.events.iter()? {
            let (id, hash) = entry?;
            emit(Record::Seen(Uuid::from_u128(id.value()), *hash.value()))?;
        }
        for entry in index.commands.iter()? {
            let (key, _) = entry?;
            let (tenant, store, id) = key.value();
            emit(Record::Command(
                (Uuid::from_u128(tenant), Uuid::from_u128(store)),
                Uuid::from_u128(id),
            ))?;
        }
        for entry in index.versions.iter()? {
            let (key, value) = entry?;
            let (tenant, store, kind, id) = key.value();
            let entity = (
                (Uuid::from_u128(tenant), Uuid::from_u128(store)),
                kind.to_owned(),
                id.to_owned(),
            );
            if !self.versions.contains_key(&entity) {
                emit(Record::Version(entity, value.value()))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        block::VesBlock,
        tests::{event, fixture},
        Decision,
    };

    #[test]
    fn disk_and_memory_agree_and_forks_keep_their_parent() -> Result<()> {
        let (genesis, key) = fixture();
        let root = VesBlock::genesis(genesis.id()?);
        let grant = &genesis.agents[0];
        let stream = (grant.policy.tenant_id, grant.store_id);
        let command = Uuid::new_v4();
        let first = event(grant, &key, 0, command);
        let first_wire = serde_json::to_vec(&[&first])?;
        let tx = Ledger::default().execute(&genesis, &root.header, 1, first_wire.clone())?;
        let mut indexed = tx.state.clone();
        indexed.spill()?;
        let parent = indexed.clone();
        let header = &tx.block.header;
        let retry = Uuid::new_v4();
        let next = event(grant, &key, 1, retry);
        let batch = serde_json::to_vec(&[
            event(grant, &key, 1, command),
            event(grant, &key, 0, retry),
            next.clone(),
            event(&genesis.agents[1], &key, 0, command),
        ])?;
        let memory = tx.state.execute(&genesis, header, 2, batch.clone())?;
        let mut child = indexed.execute(&genesis, header, 2, batch.clone())?;
        assert_eq!(memory.block, child.block);
        assert_eq!(memory.outcomes, child.outcomes);
        assert_eq!(child.outcomes[0].decision, Decision::DuplicateCommand);
        assert_eq!(
            child.outcomes[1].decision,
            Decision::VersionConflict { actual: 1 }
        );
        assert_eq!(
            child.outcomes[2].decision,
            Decision::Accepted { sequence: 2 }
        );
        child.state.spill()?;
        assert_eq!(
            child.state.event_hash(next.event_id)?,
            Some(next.compute_signing_hash())
        );
        assert_eq!(parent.event_hash(next.event_id)?, None);
        assert!(!parent.has_command(stream, retry)?);
        assert!(child.state.has_command(stream, retry)?);
        assert!(child
            .state
            .clone()
            .execute(&genesis, &child.block.header, 3, first_wire)
            .is_err());
        let mut sibling = parent.execute(&genesis, header, 2, batch)?;
        assert_eq!(sibling.block, child.block);
        assert!(
            sibling.state.spill().is_err(),
            "old snapshot overwrote a newer generation"
        );
        Ok(())
    }
}
