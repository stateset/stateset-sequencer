//! Portable finalized history. A header's state root commits to a sequence of
//! transitions, so recipients must derive the ledger by executing those transitions.
use super::{
    block::{verify_tip, VesBlock},
    execution::Ledger,
    history::{History, StoredBlock},
    store::{exclusive_pool, worker_pool, Store},
    Genesis, Header, Scheme,
};
use anyhow::{ensure, Context, Result};
use commonware_codec::{Copying, DecodeExt};
use commonware_consensus::{simplex::types::Finalization, BoundedBlock};
use commonware_cryptography::sha256::Digest;
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

const MAGIC: &[u8; 8] = b"VESARCH1";
const MAX_ANCHOR: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Anchor {
    pub header: Header,
    pub certificate: String,
}

impl Anchor {
    pub(super) fn verify(&self, genesis: &Genesis) -> Result<()> {
        i64::try_from(self.header.height)?;
        verify_tip(genesis, &self.header, &self.certificate)?;
        Ok(())
    }
}

pub(super) async fn restored(
    store: &Store,
    genesis: &Genesis,
) -> Result<Option<(VesBlock, Finalization<Scheme, Digest>)>> {
    let row = sqlx::query_as::<_, (i64, String)>(
        "SELECT height,certificate FROM ves_consensus_restore WHERE singleton",
    )
    .fetch_optional(&store.pool)
    .await?;
    let Some((height, cert)) = row else {
        return Ok(None);
    };
    let block = store.block(height.try_into()?).await?;
    ensure!(
        block.header.height == height as u64,
        "restore height mismatch"
    );
    let finalization = verify_tip(genesis, &block.header, &cert)?;
    Ok(Some((block, finalization)))
}

async fn fetch_anchor(genesis: &Genesis, address: SocketAddr) -> Result<Anchor> {
    let mut response = super::access::Http::new(genesis, &[address])?
        .request(address, reqwest::Method::GET, "finality")
        .timeout(Duration::from_secs(10))
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= MAX_ANCHOR,
            "oversized finalization"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn frame(reader: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    reader.read_exact(&mut len)?;
    let size = u32::from_be_bytes(len) as usize;
    ensure!((1..=limit).contains(&size), "invalid snapshot frame length");
    let mut data = vec![0; size];
    reader.read_exact(&mut data)?;
    Ok(data)
}

fn write_frame(writer: &mut impl Write, data: &[u8]) -> Result<()> {
    writer.write_all(&u32::try_from(data.len())?.to_be_bytes())?;
    writer.write_all(data)?;
    Ok(())
}

/// Export from a running node. Only the finalization is fetched via HTTP.
/// The database stream is bounded by that fixed height while new blocks arrive.
pub async fn export(
    genesis: &Genesis,
    database: &str,
    address: SocketAddr,
    path: &Path,
) -> Result<Header> {
    export_with_history(genesis, database, address, path, None).await
}

pub async fn export_with_history(
    genesis: &Genesis,
    database: &str,
    address: SocketAddr,
    path: &Path,
    archive: Option<&Path>,
) -> Result<Header> {
    let pool = worker_pool(genesis, database).await?;
    let history = History::open(genesis, &pool, archive).await?;
    let anchor = fetch_anchor(genesis, address).await?;
    anchor.verify(genesis)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut out = BufWriter::new(temp.as_file_mut());
        out.write_all(MAGIC)?;
        write_frame(&mut out, &serde_json::to_vec(&anchor)?)?;
        let mut rows = sqlx::query_as::<_, StoredBlock>(
            "SELECT height,digest,block,archive_offset FROM ves_consensus_blocks
             WHERE height BETWEEN 1 AND $1 ORDER BY height",
        )
        .bind(i64::try_from(anchor.header.height)?)
        .fetch(&pool);
        while let Some(row) = rows.try_next().await? {
            let (bytes, _) = history.resolve(row).await?;
            write_frame(&mut out, &bytes)?;
        }
        out.flush()?;
    }
    temp.as_file().sync_all()?;
    let (tip, _) = replay(genesis, temp.as_file_mut(), None).await?;
    temp.persist_noclobber(path)?;
    File::open(parent)?.sync_all()?;
    Ok(tip)
}

fn read_anchor(genesis: &Genesis, reader: &mut impl Read) -> Result<Anchor> {
    let mut magic = [0; 8];
    reader.read_exact(&mut magic)?;
    ensure!(&magic == MAGIC, "unknown snapshot format");
    let anchor: Anchor = serde_json::from_slice(&frame(reader, MAX_ANCHOR)?)?;
    anchor.verify(genesis)?;
    Ok(anchor)
}

/// Shared framing and hash-chain checks for replay and archive-backed storage.
/// Exhaust the stream to authenticate the prefix against the signed tip.
pub(super) struct Blocks<'a> {
    reader: BufReader<&'a mut File>,
    pub anchor: Anchor,
    pub start: u64,
    offset: i64,
    parent: Header,
}

pub(super) struct BlockFrame {
    pub offset: i64,
    pub bytes: Vec<u8>,
    pub block: VesBlock,
}

impl<'a> Blocks<'a> {
    pub fn new(genesis: &Genesis, file: &'a mut File) -> Result<Self> {
        file.rewind()?;
        let mut reader = BufReader::new(file);
        let anchor = read_anchor(genesis, &mut reader)?;
        let start = reader.stream_position()?;
        Ok(Self {
            reader,
            anchor,
            start,
            offset: 0,
            parent: genesis.root()?.header,
        })
    }

    pub fn next(&mut self) -> Result<Option<BlockFrame>> {
        if self.parent.height == self.anchor.header.height {
            ensure!(
                self.parent == self.anchor.header,
                "snapshot does not reach certified tip"
            );
            ensure!(self.reader.read(&mut [0])? == 0, "trailing snapshot data");
            return Ok(None);
        }
        let offset = self.offset;
        let bytes = frame(&mut self.reader, VesBlock::max_encode_size(&()))?;
        self.offset = offset
            .checked_add(4 + i64::try_from(bytes.len())?)
            .context("archive offset overflow")?;
        let block = VesBlock::decode(Copying(&bytes))?;
        ensure!(
            block.header.height == self.parent.height + 1
                && block.header.network == self.parent.network
                && block.header.parent == self.parent.hash(),
            "disconnected snapshot block after height {}",
            self.parent.height
        );
        self.parent = block.header.clone();
        Ok(Some(BlockFrame {
            offset,
            bytes,
            block,
        }))
    }
}

/// Validate from genesis, optionally rebuilding the projection in one transaction.
/// Even a file changed after preflight must pass the same checks before commit.
pub(super) async fn replay(
    genesis: &Genesis,
    file: &mut File,
    target: Option<(&Store, &Header)>,
) -> Result<(Header, Ledger)> {
    let mut blocks = Blocks::new(genesis, file)?;
    let mut projection = if let Some((store, expected)) = target {
        ensure!(
            &blocks.anchor.header == expected,
            "snapshot changed after verification"
        );
        Some((store, store.pool.begin().await?))
    } else {
        None
    };
    let mut head = genesis.root()?.header;
    let mut ledger = Ledger::default();
    while let Some(BlockFrame { block, .. }) = blocks.next()? {
        let height = block.header.height;
        let transition = ledger
            .replay(genesis, &head, &block)
            .with_context(|| format!("invalid snapshot block {height}"))?;
        (head, ledger) = match &mut projection {
            Some((store, tx)) => store.project(tx, transition).await?,
            None => (block.header, transition.state),
        };
        ledger.spill_if_full()?;
    }
    if let Some((_, mut tx)) = projection {
        sqlx::query("INSERT INTO ves_consensus_restore(height,certificate) VALUES($1,$2)")
            .bind(i64::try_from(head.height)?)
            .bind(blocks.anchor.certificate)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok((head, ledger))
}

pub async fn verify(genesis: &Genesis, path: &Path) -> Result<Header> {
    Ok(replay(genesis, &mut File::open(path)?, None).await?.0)
}

pub(super) async fn empty(pool: &sqlx::PgPool) -> Result<bool> {
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
            AND c.relkind IN ('r','p','v','m','f','S'))",
    )
    .fetch_one(pool)
    .await?;
    Ok(!occupied)
}

/// Only called under the database advisory lock. Choose by certified height,
/// never by file name or modification time. A valid header is insufficient
/// until the complete body has been replayed through that exact tip.
pub(super) async fn recover_empty(
    genesis: &Genesis,
    pool: sqlx::PgPool,
    paths: &[PathBuf],
    minimum: u64,
) -> Result<(Store, Header, Ledger)> {
    let mut candidates = Vec::new();
    for path in paths {
        let header = (|| -> Result<Header> {
            ensure!(path.metadata()?.is_file(), "expected a regular archive");
            let anchor = read_anchor(genesis, &mut File::open(path)?)?;
            ensure!(
                anchor.header.height >= minimum,
                "archive below recovery height"
            );
            Ok(anchor.header)
        })();
        match header {
            Ok(header) => candidates.push((header, path)),
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "skipping recovery archive")
            }
        }
    }
    candidates.sort_by_key(|(header, _)| std::cmp::Reverse(header.height));
    for (header, path) in candidates {
        let verified = async {
            let mut file = File::open(path)?;
            let (tip, _) = replay(genesis, &mut file, None).await?;
            ensure!(tip == header, "archive changed during selection");
            Ok::<_, anyhow::Error>(file)
        }
        .await;
        let mut file = match verified {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "failed recovery preflight");
                continue;
            }
        };
        // Once projection starts, fail closed. Never fall back after a write.
        ensure!(empty(&pool).await?, "restore requires an empty database");
        let (store, _) = Store::initialize(pool, genesis).await?;
        let (tip, ledger) = replay(genesis, &mut file, Some((&store, &header))).await?;
        tracing::info!(height = tip.height, path = %path.display(), "restored certified history");
        return Ok((store, tip, ledger));
    }
    anyhow::bail!("no valid certified archive at or above recovery height {minimum}")
}

/// Recover only the finalized application database. Never install a key or
/// modify a validator's voting journal from an archive supplied by a peer.
pub async fn restore(genesis: &Genesis, database: &str, path: &Path) -> Result<Header> {
    let mut file = File::open(path)?;
    let (tip, _) = replay(genesis, &mut file, None).await?;
    let (pool, _exclusive) = exclusive_pool(database).await?;
    ensure!(empty(&pool).await?, "restore requires an empty database");
    let (store, _) = Store::initialize(pool, genesis).await?;
    Ok(replay(genesis, &mut file, Some((&store, &tip))).await?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_bounded_and_exact() -> Result<()> {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"abc")?;
        write_frame(&mut wire, b"d")?;
        let mut reader = wire.as_slice();
        assert_eq!(frame(&mut reader, 3)?, b"abc");
        assert_eq!(frame(&mut reader, 1)?, b"d");
        assert!(reader.is_empty());
        assert!(frame(&mut wire.as_slice(), 2).is_err());
        assert!(frame(&mut &wire[..6], 3).is_err());
        assert!(frame(&mut &[0; 4][..], 3).is_err());
        assert!(frame(&mut &[255; 4][..], MAX_ANCHOR).is_err());
        Ok(())
    }
}
