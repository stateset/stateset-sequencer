//! Offline, reversible removal of duplicate finalized block bodies from SQL.
//! The operator supplies the archive. Never open paths read from the database.
use super::{
    block::{VesBlock, HEADER_SIZE},
    snapshot::{self, BlockFrame, Blocks},
    store::exclusive_pool,
    Genesis,
};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_consensus::BoundedBlock;
use futures::TryStreamExt;
use serde::Serialize;
use sqlx::{Connection, PgConnection, PgPool};
use std::{
    fs::File,
    io::{Seek, SeekFrom},
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(sqlx::FromRow)]
pub(super) struct StoredBlock {
    height: i64,
    digest: Vec<u8>,
    block: Vec<u8>,
    archive_offset: Option<i64>,
}

impl StoredBlock {
    fn check(&self, block: &VesBlock) -> Result<()> {
        ensure!(
            u64::try_from(self.height)? == block.header.height
                && self.digest == block.header.hash(),
            "corrupt block at height {}",
            self.height
        );
        Ok(())
    }

    fn matches(&self, frame: &BlockFrame, cold: bool) -> Result<()> {
        self.check(&frame.block)?;
        let valid = if cold {
            self.archive_offset == Some(frame.offset) && self.block == frame.block.header.bytes()
        } else {
            self.archive_offset.is_none() && self.block == frame.bytes
        };
        ensure!(
            valid,
            "archive disagrees with database at height {}",
            self.height
        );
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct History {
    pub through: u64,
    file: Option<Arc<Mutex<File>>>,
    start: u64,
}

fn open_file(path: &Path) -> Result<File> {
    ensure!(
        path.metadata()?.is_file(),
        "expected a regular history archive"
    );
    let file = File::open(path)?;
    file.try_lock_shared()
        .context("history archive is locked")?;
    Ok(file)
}

async fn archived_through(pool: &PgPool) -> Result<u64> {
    let last: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(height),0) FROM ves_consensus_blocks WHERE archive_offset IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    Ok(last.try_into()?)
}

impl History {
    pub async fn open(genesis: &Genesis, pool: &PgPool, path: Option<&Path>) -> Result<Self> {
        let through = archived_through(pool).await?;
        if through == 0 {
            return Ok(Self::default());
        }
        let mut file = open_file(path.context("pruned database requires --history-archive FILE")?)?;
        let mut blocks = Blocks::new(genesis, &mut file)?;
        let start = blocks.start;
        // Even a valid local checkpoint must not hide a missing or corrupt prefix.
        compare(pool, &mut blocks, through, through, None).await?;
        Ok(Self {
            through,
            start,
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    pub async fn resolve(&self, row: StoredBlock) -> Result<(Vec<u8>, VesBlock)> {
        let Some(offset) = row.archive_offset else {
            let block = VesBlock::decode(Copying(&row.block))?;
            row.check(&block)?;
            return Ok((row.block, block));
        };
        ensure!(
            u64::try_from(row.height)? <= self.through,
            "unexpected archived height"
        );
        let file = self.file.clone().context("missing history archive")?;
        let position = self
            .start
            .checked_add(u64::try_from(offset)?)
            .context("archive offset overflow")?;
        tokio::task::spawn_blocking(move || {
            let bytes = {
                let mut reader = file
                    .lock()
                    .map_err(|_| anyhow::anyhow!("archive lock poisoned"))?;
                reader.seek(SeekFrom::Start(position))?;
                snapshot::frame(&mut *reader, VesBlock::max_encode_size(&()))?
            };
            let block = VesBlock::decode(Copying(&bytes))?;
            row.check(&block)?;
            ensure!(row.block == block.header.bytes(), "stored header mismatch");
            Ok((bytes, block))
        })
        .await?
    }
}

/// Keep at least this many recent blocks in SQL, or restore every body.
#[derive(Clone, Copy)]
pub enum Retention {
    KeepRecent(std::num::NonZeroU64),
    Rehydrate,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub database_height: u64,
    pub certified_height: u64,
    pub previous_through: u64,
    pub archived_through: u64,
    pub changed_blocks: u64,
    pub body_bytes: u64,
    pub dry_run: bool,
}

// The streaming reader uses a separate connection under the writer's table
// lock. Bound parameter buffers even when rehydrating maximum-size blocks.
struct Updates<'a> {
    conn: &'a mut PgConnection,
    report: Report,
    heights: Vec<i64>,
    data: Vec<Vec<u8>>,
    offsets: Vec<Option<i64>>,
}

impl Updates<'_> {
    async fn stage(&mut self, row: StoredBlock, frame: BlockFrame) -> Result<()> {
        let cold = frame.block.header.height <= self.report.archived_through;
        if cold == row.archive_offset.is_some() {
            return Ok(());
        }
        self.report.changed_blocks += 1;
        self.report.body_bytes += u64::try_from(frame.bytes.len() - HEADER_SIZE)?;
        if !self.report.dry_run {
            self.heights.push(row.height);
            self.offsets.push(cold.then_some(frame.offset));
            self.data.push(if cold {
                frame.block.header.bytes()
            } else {
                frame.bytes
            });
            if self.heights.len() == 16 {
                self.flush().await?;
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<()> {
        if !self.heights.is_empty() {
            let result = sqlx::query(
                "UPDATE ves_consensus_blocks b SET block=u.data, archive_offset=u.pos
                 FROM unnest($1::bigint[], $2::bytea[], $3::bigint[]) AS u(height,data,pos)
                 WHERE b.height=u.height",
            )
            .bind(&self.heights)
            .bind(&self.data)
            .bind(&self.offsets)
            .execute(&mut *self.conn)
            .await?;
            ensure!(
                result.rows_affected() == self.heights.len() as u64,
                "incomplete history update"
            );
            self.heights.clear();
            self.data.clear();
            self.offsets.clear();
        }
        Ok(())
    }
}

/// Compare every referenced row, then walk any remaining archive frames all
/// the way to the signed descendant. Relative offsets survive anchor changes.
async fn compare(
    pool: &PgPool,
    blocks: &mut Blocks<'_>,
    previous: u64,
    through: u64,
    mut updates: Option<&mut Updates<'_>>,
) -> Result<()> {
    ensure!(
        blocks.anchor.header.height >= through,
        "history archive is too old"
    );
    let mut rows = sqlx::query_as::<_, StoredBlock>(
        "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks
         WHERE height BETWEEN 1 AND $1 ORDER BY height",
    )
    .bind(i64::try_from(through)?)
    .fetch(pool);
    while let Some(frame) = blocks.next()? {
        let height = frame.block.header.height;
        if height <= through {
            let row = rows.try_next().await?.context("missing history row")?;
            row.matches(&frame, height <= previous)?;
            if let Some(writer) = &mut updates {
                writer.stage(row, frame).await?;
            }
        }
    }
    ensure!(rows.try_next().await?.is_none(), "unexpected history row");
    Ok(())
}

/// Never edit the vote journal, Marshal archives, outcomes or projections.
/// A failed comparison rolls back every batch in the same SQL transaction.
pub async fn maintain(
    genesis: &Genesis,
    database: &str,
    path: &Path,
    retention: Retention,
    dry_run: bool,
) -> Result<Report> {
    let (pool, mut exclusive) = exclusive_pool(database).await?;
    let mut file = open_file(path)?;
    let metadata = file.metadata()?;
    // Re-execute before the first SQL update. The second pass checks the
    // exact certified header and the body/parent chain again under the lock.
    let tip = snapshot::replay(genesis, &mut file, None).await?.0;
    let mut tx = exclusive.begin().await?;
    sqlx::query("LOCK TABLE ves_consensus_blocks IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let initial = genesis.root()?;
    let root = sqlx::query_as::<_, StoredBlock>(
        "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks WHERE height=0",
    )
    .fetch_one(&mut *tx)
    .await?;
    root.check(&initial)?;
    ensure!(
        root.block == initial.encode().as_ref(),
        "database genesis mismatch"
    );
    let height: i64 = sqlx::query_scalar("SELECT MAX(height) FROM ves_consensus_blocks")
        .fetch_one(&mut *tx)
        .await?;
    let height = u64::try_from(height)?;
    let previous = archived_through(&pool).await?;
    let through = match retention {
        Retention::KeepRecent(keep) => {
            let target = height.saturating_sub(keep.get()).min(tip.height);
            ensure!(
                target >= previous,
                "retention would shrink the archived prefix, rehydrate first"
            );
            target
        }
        Retention::Rehydrate => 0,
    };
    let mut writer = Updates {
        conn: &mut tx,
        report: Report {
            database_height: height,
            certified_height: tip.height,
            previous_through: previous,
            archived_through: through,
            changed_blocks: 0,
            body_bytes: 0,
            dry_run,
        },
        heights: Vec::new(),
        data: Vec::new(),
        offsets: Vec::new(),
    };
    let mut blocks = Blocks::new(genesis, &mut file)?;
    ensure!(
        blocks.anchor.header == tip,
        "history archive changed after verification"
    );
    compare(
        &pool,
        &mut blocks,
        previous,
        previous.max(through),
        Some(&mut writer),
    )
    .await?;
    writer.flush().await?;
    let report = writer.report;
    if !dry_run && through > 0 {
        file.sync_all()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
        let current = path.metadata()?;
        ensure!(
            metadata.len() == current.len() && metadata.modified()? == current.modified()?,
            "history archive changed during pruning"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                metadata.dev() == current.dev() && metadata.ino() == current.ino(),
                "history archive replaced during pruning"
            );
        }
    }
    tx.commit().await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::Header;
    use std::io::Write;

    #[tokio::test]
    async fn random_reads_check_the_frame_body_and_database_binding() -> Result<()> {
        let mut first = VesBlock::genesis([23; 32]);
        first.header.height = 1;
        let mut second = first.clone();
        second.header.height = 2;
        second.header.parent = first.header.hash();
        let mut file = tempfile::tempfile()?;
        file.write_all(b"prefix")?;
        for block in [&first, &second] {
            let wire = block.encode();
            file.write_all(&u32::try_from(wire.len())?.to_be_bytes())?;
            file.write_all(&wire)?;
        }
        let mut damage = file.try_clone()?;
        let history = History {
            through: 2,
            start: 6,
            file: Some(Arc::new(Mutex::new(file))),
        };
        let offset = i64::try_from(first.encode().len() + 4)?;
        let row = |block: &VesBlock, pos| StoredBlock {
            height: block.header.height as i64,
            digest: block.header.hash().to_vec(),
            block: block.header.bytes(),
            archive_offset: Some(pos),
        };
        let (bytes, block) = history.resolve(row(&second, offset)).await?;
        assert_eq!(block, second);
        assert_eq!(
            Header::decode(Copying(&bytes[..HEADER_SIZE]))?,
            second.header
        );
        assert_eq!(history.resolve(row(&first, 0)).await?.1, first);
        assert!(history.resolve(row(&first, offset)).await.is_err());
        assert!(history.resolve(row(&first, -1)).await.is_err());
        let mut edited = row(&second, offset);
        edited.digest[0] ^= 1;
        assert!(history.resolve(edited).await.is_err());
        let mut edited = row(&first, 0);
        edited.block[0] ^= 1;
        assert!(history.resolve(edited).await.is_err());
        // Even after opening the archive, never trust a mutable backing file.
        damage.seek(SeekFrom::End(-1))?;
        damage.write_all(b"!")?;
        assert!(history.resolve(row(&second, offset)).await.is_err());
        damage.set_len(6 + 3)?;
        assert!(history.resolve(row(&first, 0)).await.is_err());
        Ok(())
    }
}
