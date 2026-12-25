//! Content-addressed object store (DESIGN.md §3.1, §5.4 baseline).
//!
//! Objects live under `{data_root}/data/<sha256[0:2]>/<sha256[2:4]>/<sha256>`
//! as plain files, mode 0600, owned by the unprivileged service user. The
//! manifest maps `document_id → sha256`; location is metadata, never
//! implicit in the id (§3.1).
//!
//! Uploads stream to a temp file inside the data dir (same filesystem, so
//! the publish step is a rename) while the sha256 is computed — never fully
//! buffered (§2.4). The size cap is enforced per chunk while streaming
//! (§5.3: "again while streaming"; the Content-Length pre-check lives in the
//! HTTP layer). On completion the object is fsynced and renamed into place;
//! a crash between rename and manifest commit leaves at most an unreferenced
//! (benign, content-addressed) object.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::util;
use thiserror::Error;
use tokio::io::AsyncWriteExt;

/// Head size the HTTP layer needs for magic-byte sniffing (WebP's signature
/// reaches 12 bytes; the extra headroom covers container variants).
pub const SNIFF_HEAD_BYTES: usize = 64;

/// The §3.3 max age for abandoned in-flight uploads (1 hour — a wide margin
/// over the slowest honest capped upload). Both the startup sweep and the
/// GC sweep's lease phase use it.
pub const TEMP_PART_MAX_AGE_SECS: i64 = 3_600;

#[derive(Debug, Error)]
pub enum ObjectError {
    /// Upload exceeded the size cap while streaming (§5.3, §2.3).
    #[error("upload exceeds the size cap")]
    TooLarge,
    /// Upload carried no bytes.
    #[error("upload is empty")]
    Empty,
    /// Manifest references an object whose bytes are missing on disk.
    #[error("object missing")]
    Missing,
    /// Manifest-referenced sha256 is not a well-formed digest.
    #[error("invalid object digest")]
    InvalidDigest,
    #[error("object store IO failed: {0}")]
    Io(String),
}

impl From<std::io::Error> for ObjectError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

#[derive(Clone)]
pub struct ObjectStore {
    /// `{data_root}/data` (§7.2).
    data_dir: PathBuf,
}

/// Result of a completed streaming upload (§3.1).
#[derive(Debug)]
pub struct StoredObject {
    pub sha256: String,
    pub size: u64,
}

/// One object on disk, as the GC sweep's listing reports it (§3.1
/// content-addressed layout). `sha256` is the FILE NAME — validated lowercase
/// hex below, never derived from unvalidated input.
#[derive(Debug, Clone)]
pub struct ListedObject {
    pub sha256: String,
    pub size: u64,
}

impl ObjectStore {
    pub fn new(data_root: &Path) -> Self {
        Self {
            data_dir: data_root.join("data"),
        }
    }

    /// Physical path of a content-addressed object (§3.1). The digest is
    /// validated hex — the path is never derived from unvalidated input.
    pub fn object_path(&self, sha256_hex: &str) -> Result<PathBuf, ObjectError> {
        if sha256_hex.len() != 64 || !sha256_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ObjectError::InvalidDigest);
        }
        Ok(self
            .data_dir
            .join(&sha256_hex[0..2])
            .join(&sha256_hex[2..4])
            .join(sha256_hex))
    }

    /// Opens an object for reading and returns it with its on-disk length.
    /// The caller compares the length against the manifest row before
    /// serving (free integrity check, §3.1).
    pub async fn open(&self, sha256_hex: &str) -> Result<(tokio::fs::File, u64), ObjectError> {
        let path = self.object_path(sha256_hex)?;
        let file = tokio::fs::File::open(&path)
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => ObjectError::Missing,
                _ => ObjectError::Io(e.to_string()),
            })?;
        let len = file.metadata().await?.len();
        Ok((file, len))
    }

    /// Starts a streaming upload: temp file (0600) inside the data dir,
    /// cap enforced per chunk (§5.3).
    pub async fn writer(&self, max_bytes: u64) -> Result<ObjectWriter, ObjectError> {
        let tmp_dir = self.data_dir.join("tmp");
        tokio::fs::create_dir_all(&tmp_dir).await?;
        let tmp_path = tmp_dir.join(format!("{}.part", ulid::Ulid::generate()));
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .await?;
        Ok(ObjectWriter {
            inner: WriterInner {
                tmp_path,
                file,
                hasher: Sha256::new(),
                count: 0,
                max_bytes,
                consumed: false,
            },
            data_dir: self.data_dir.clone(),
        })
    }

    /// §3.3 temp sweep: removes `{data_dir}/tmp/*.part` files older than
    /// `max_age_secs` (mtime), returning the count. Abandoned uploads —
    /// crashes, client disconnects, SIGKILL — would otherwise accumulate
    /// forever: the GC's listing deliberately skips `tmp/` (in-flight
    /// staging is never an object), so this sweep is the only reclamation
    /// path. Called at startup (§3.3: "temp sweep at startup") and by the
    /// GC sweep's lease phase so a long-lived process converges too.
    ///
    /// Only `*.part` names are touched — never anything else the tmp dir
    /// might hold; an absent tmp dir is a clean no-op (nothing staged yet).
    pub async fn sweep_temp_files(&self, max_age_secs: i64) -> Result<usize, ObjectError> {
        let tmp_dir = self.data_dir.join("tmp");
        let mut entries = match tokio::fs::read_dir(&tmp_dir).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let cutoff = util::unix_now().saturating_sub(max_age_secs);
        let mut removed = 0usize;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("part") {
                continue;
            }
            let meta = match tokio::fs::metadata(&path).await {
                Ok(meta) => meta,
                Err(_) => continue, // raced away mid-walk — nothing to sweep
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(i64::MAX); // an unreadable clock is never "old"
            if mtime <= cutoff {
                tokio::fs::remove_file(&path).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Lists up to `max` objects from the content-addressed store (§3.1),
    /// walking `data/<aa>/<bb>/<sha256>` in sorted order so runs are
    /// deterministic. The GC sweep (§3.2 refcounted GC) consumes this and
    /// bounds itself with the cap: the caller passes bound+1 and treats a
    /// full page as "listing truncated" (the one-extra-row pattern). The
    /// walk stops at the cap, so a huge store cannot wedge a sweep.
    ///
    /// Conservative by construction: only REGULAR files whose name is exactly
    /// 64 lowercase hex characters are reported — the temp directory (`tmp/`,
    /// in-flight `*.part` uploads) is skipped, foreign or symlinked entries
    /// are never reported, and therefore never deleted, by the GC. An absent
    /// data dir is an empty store (nothing published yet), not a listing
    /// failure; missing fanout levels deeper in the tree stay errors — the
    /// sweep must see them, not silently skip half the store.
    pub async fn list_objects(&self, max: usize) -> Result<Vec<ListedObject>, ObjectError> {
        let mut out = Vec::new();
        if max == 0 {
            return Ok(out);
        }
        let top = match tokio::fs::read_dir(&self.data_dir).await {
            Ok(entries) => collect_sorted(entries, DirsOnly::Yes).await?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for fanout_a in top {
            if fanout_a == "tmp" {
                // In-flight upload staging (ObjectStore::writer) — never an
                // object, never GC-reachable.
                continue;
            }
            let level_a = self.data_dir.join(&fanout_a);
            let level_b =
                collect_sorted(tokio::fs::read_dir(&level_a).await?, DirsOnly::Yes).await?;
            for fanout_b in level_b {
                let leaf = level_a.join(&fanout_b);
                let mut names =
                    collect_sorted(tokio::fs::read_dir(&leaf).await?, DirsOnly::No).await?;
                names.retain(|name| is_object_digest(name));
                for name in names {
                    let meta = tokio::fs::metadata(leaf.join(&name)).await?;
                    if !meta.is_file() {
                        continue;
                    }
                    out.push(ListedObject {
                        sha256: name,
                        size: meta.len(),
                    });
                    if out.len() == max {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Entry-type filter for [`collect_sorted`]: the §3.1 fanout levels are
/// directories, the leaf level is regular files.
#[derive(Clone, Copy)]
enum DirsOnly {
    Yes,
    No,
}

/// Sorted entry names of one directory, filtered to directories or regular
/// files. `file_type` on a DirEntry never follows symlinks, so links stay
/// invisible to the walk either way.
async fn collect_sorted(
    mut entries: tokio::fs::ReadDir,
    dirs_only: DirsOnly,
) -> Result<Vec<String>, ObjectError> {
    let mut names: Vec<String> = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let want = match dirs_only {
            DirsOnly::Yes => entry.file_type().await?.is_dir(),
            DirsOnly::No => entry.file_type().await?.is_file(),
        };
        if want {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Exactly 64 lowercase hex characters — the on-disk object naming the
/// service itself produces (hex::encode of the digest, §3.1). Anything else
/// is foreign state and stays out of listings (and out of GC reach).
fn is_object_digest(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct WriterInner {
    tmp_path: PathBuf,
    file: tokio::fs::File,
    hasher: Sha256,
    count: u64,
    max_bytes: u64,
    /// Set once the temp file has been renamed into place (or removed on a
    /// handled error) so Drop skips its cleanup.
    consumed: bool,
}

impl WriterInner {
    /// Best-effort temp cleanup on every abandonment path (drop or finish
    /// error) — a failed upload must leave no partial object behind.
    fn cleanup(&mut self) {
        // Sync context: temp removal is best-effort (§5.5-style warn-only).
        if let Err(e) = std::fs::remove_file(&self.tmp_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.tmp_path.display(), error = %e, "temp cleanup failed");
        }
    }
}

/// Streaming upload handle. Dropping it removes the temp file unless the
/// upload was completed (renamed into place) or already cleaned up.
#[must_use]
pub struct ObjectWriter {
    inner: WriterInner,
    data_dir: PathBuf,
}

impl Drop for ObjectWriter {
    fn drop(&mut self) {
        if !self.inner.consumed {
            self.inner.cleanup();
        }
    }
}

impl ObjectWriter {
    /// Writes one chunk, enforcing the cap before touching disk (§5.3).
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), ObjectError> {
        if self.inner.count.saturating_add(chunk.len() as u64) > self.inner.max_bytes {
            return Err(ObjectError::TooLarge);
        }
        self.inner.hasher.update(chunk);
        self.inner.count += chunk.len() as u64;
        self.inner.file.write_all(chunk).await?;
        Ok(())
    }

    /// Completes the upload: flush, fsync, hash, rename into place. The
    /// rename overwrites any existing object with identical bytes
    /// (content-addressed paths — §3.1), so dedupe is inherent and the
    /// publish is atomic. Error paths clean up the temp file and mark the
    /// writer consumed so Drop neither repeats the cleanup nor recreates it.
    pub async fn finish(mut self) -> Result<StoredObject, ObjectError> {
        if self.inner.count == 0 {
            self.inner.cleanup();
            self.inner.consumed = true;
            return Err(ObjectError::Empty);
        }
        let result = self.publish().await;
        if result.is_err() {
            self.inner.cleanup();
        }
        self.inner.consumed = true;
        result
    }

    async fn publish(&mut self) -> Result<StoredObject, ObjectError> {
        self.inner.file.flush().await?;
        // Digest::finalize consumes the hasher; take it out of the writer
        // (the leftover default hasher is never used again).
        let hasher = std::mem::take(&mut self.inner.hasher);
        let sha256 = hex::encode(hasher.finalize());
        let fanout = self.data_dir.join(&sha256[0..2]).join(&sha256[2..4]);
        tokio::fs::create_dir_all(&fanout).await?;
        // Temp files are created 0600; set it explicitly anyway so the
        // published object is always mode 0600 (§3.1: "plain files, mode
        // 0600, owned by the unprivileged service user").
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(
                &self.inner.tmp_path,
                std::fs::Permissions::from_mode(0o600),
            )
            .await?;
        }
        self.inner.file.sync_all().await?;
        tokio::fs::rename(&self.inner.tmp_path, &fanout.join(&sha256)).await?;
        // R2-A2: rename durability requires fsyncing the containing
        // directory — without it a power loss can keep the rename volatile
        // while the manifest commit survives, leaving a live document row
        // pointing at missing bytes (permanent object_missing). The parent
        // fanout level is synced too: create_dir_all may have created both
        // levels, and a lost intermediate dirent would orphan the leaf.
        for dir in [&fanout, fanout.parent().expect("fanout has a parent")] {
            tokio::fs::File::open(dir).await?.sync_all().await?;
        }
        Ok(StoredObject {
            sha256,
            size: self.inner.count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    fn store(root: &Path) -> ObjectStore {
        ObjectStore::new(root)
    }

    async fn write_object(
        root: &Path,
        max: u64,
        chunks: &[&[u8]],
    ) -> Result<StoredObject, ObjectError> {
        let s = store(root);
        let mut w = s.writer(max).await.unwrap();
        for chunk in chunks {
            w.write(chunk).await?;
        }
        w.finish().await
    }

    /// Ages a file's mtime into the past (§3.3 sweep fixture; std-only).
    fn age_file(path: &Path, secs_ago: i64) {
        let mtime = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs((util::unix_now() - secs_ago).max(0) as u64);
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    #[tokio::test]
    async fn temp_sweep_removes_only_old_part_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let tmp = dir.path().join("data/tmp");
        std::fs::create_dir_all(&tmp).unwrap();

        let old = tmp.join("old.part");
        std::fs::write(&old, b"abandoned").unwrap();
        age_file(&old, 3_600); // exactly the boundary: old enough
        let fresh = tmp.join("fresh.part");
        std::fs::write(&fresh, b"in-flight").unwrap(); // now = not old
        let stray = tmp.join("keep-me.bin");
        std::fs::write(&stray, b"not a part file").unwrap();
        age_file(&stray, 9_999);

        let removed = s.sweep_temp_files(TEMP_PART_MAX_AGE_SECS).await.unwrap();
        assert_eq!(removed, 1, "the aged .part goes, everything else stays");
        assert!(!old.exists());
        assert!(fresh.exists(), "a fresh in-flight upload is never touched");
        assert!(stray.exists(), "only *.part names are swept");
        // An absent tmp dir is a clean no-op (nothing staged yet).
        std::fs::remove_dir_all(&tmp).unwrap();
        assert_eq!(s.sweep_temp_files(TEMP_PART_MAX_AGE_SECS).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn object_lands_at_content_addressed_path_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let stored = write_object(dir.path(), 1000, &[b"hello world"])
            .await
            .unwrap();
        let expected_sha = util::sha256_hex(b"hello world");
        assert_eq!(stored.sha256, expected_sha);
        assert_eq!(stored.size, 11);

        let s = store(dir.path());
        let path = s.object_path(&expected_sha).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), 11);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "mode 0600 (§3.1)");
        }
        // Fanout layout: data/<aa>/<bb>/<sha>.
        let relative = path.strip_prefix(dir.path().join("data")).unwrap();
        assert_eq!(
            relative.components().count(),
            3,
            "<aa>/<bb>/<sha> fanout (§3.1)"
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes, b"hello world");
    }

    #[tokio::test]
    async fn streaming_write_streams_and_hashes_chunkwise() {
        let dir = tempfile::tempdir().unwrap();
        let stored = write_object(dir.path(), 1000, &[b"abc", b"def", b"ghi"])
            .await
            .unwrap();
        assert_eq!(stored.sha256, util::sha256_hex(b"abcdefghi"));
        assert_eq!(stored.size, 9);
    }

    #[tokio::test]
    async fn cap_is_enforced_while_streaming() {
        let dir = tempfile::tempdir().unwrap();
        // Under the cap when declared chunks fit...
        let err = write_object(dir.path(), 5, &[b"abcdef"]).await.unwrap_err();
        assert!(matches!(err, ObjectError::TooLarge));
        // ...and across chunk boundaries too (§5.3 "again while streaming").
        let err = write_object(dir.path(), 5, &[b"abc", b"def"])
            .await
            .unwrap_err();
        assert!(matches!(err, ObjectError::TooLarge));
        // No partial object may survive a rejected upload.
        let data = dir.path().join("data");
        let leftovers: Vec<_> = std::fs::read_dir(data.join("tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up");
        // No object directories were created either.
        assert!(std::fs::read_dir(&data).unwrap().count() <= 1);
    }

    #[tokio::test]
    async fn empty_upload_is_rejected_and_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let w = s.writer(100).await.unwrap();
        let err = w.finish().await.unwrap_err();
        assert!(matches!(err, ObjectError::Empty));
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("data").join("tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty());
    }

    #[tokio::test]
    async fn abandoned_writer_removes_its_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        {
            let s = store(dir.path());
            let _w = s.writer(100).await.unwrap();
            // Dropped without finish: temp must vanish.
        }
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("data").join("tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty());
    }

    /// Same content twice publishes to the same path (§3.1 content
    /// addressing): the second rename overwrites with identical bytes.
    #[tokio::test]
    async fn identical_content_publishes_to_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let first = write_object(dir.path(), 100, &[b"same bytes"])
            .await
            .unwrap();
        let second = write_object(dir.path(), 100, &[b"same", b" bytes"])
            .await
            .unwrap();
        assert_eq!(first.sha256, second.sha256);
        let path = store(dir.path()).object_path(&first.sha256).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"same bytes");
    }

    #[tokio::test]
    async fn open_round_trips_and_reports_missing() {
        let dir = tempfile::tempdir().unwrap();
        let stored = write_object(dir.path(), 100, &[b"payload"]).await.unwrap();
        let s = store(dir.path());
        let (mut file, len) = s.open(&stored.sha256).await.unwrap();
        assert_eq!(len, 7);
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"payload");

        let err = s
            .open(&util::sha256_hex(b"never written"))
            .await
            .unwrap_err();
        assert!(matches!(err, ObjectError::Missing));
    }

    #[test]
    fn object_path_rejects_non_digest_input() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        for bad in ["", "aa", "zz", &"g".repeat(64), &"a".repeat(63)] {
            assert!(
                matches!(s.object_path(bad), Err(ObjectError::InvalidDigest)),
                "{bad:?} must not derive a path"
            );
        }
        let good = "a".repeat(64);
        assert_eq!(
            s.object_path(&good).unwrap(),
            dir.path().join("data").join("aa").join("aa").join(&good)
        );
    }

    /// Only 64-char lowercase hex names are object digests (§3.1); anything
    /// else on disk is foreign state the GC must never see.
    #[test]
    fn is_object_digest_accepts_only_service_produced_names() {
        assert!(is_object_digest(&"ab".repeat(32)));
        assert!(is_object_digest(&"0123456789abcdef".repeat(4)));
        assert!(!is_object_digest(&"AB".repeat(32)), "uppercase is foreign");
        assert!(!is_object_digest(&"g".repeat(64)));
        assert!(!is_object_digest("upload.part"));
        assert!(!is_object_digest(&"a".repeat(63)));
        assert!(!is_object_digest(""));
    }

    /// The GC's listing (§3.2): sorted, capped, and blind to anything that
    /// is not a published object — foreign files, in-flight temp uploads,
    /// and stray non-file entries never enter the purge path.
    #[tokio::test]
    async fn list_objects_lists_sorted_caps_and_skips_foreign_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mut shas = Vec::new();
        let mut sizes = std::collections::HashMap::new();
        for content in ["alpha", "beta", "gamma"] {
            let stored = write_object(dir.path(), 100, &[content.as_bytes()])
                .await
                .unwrap();
            shas.push(stored.sha256.clone());
            sizes.insert(stored.sha256, content.len());
        }
        // Foreign state that must stay invisible to listings.
        let foreign = dir.path().join("data").join("zz").join("not-a-digest");
        std::fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        std::fs::write(&foreign, b"foreign").unwrap();
        let upper = dir.path().join("data").join("zz").join("AB".repeat(32));
        std::fs::write(&upper, b"foreign too").unwrap();
        let tmp = dir.path().join("data").join("tmp").join("x.part");
        std::fs::create_dir_all(tmp.parent().unwrap()).unwrap();
        std::fs::write(&tmp, b"partial upload").unwrap();

        let s = store(dir.path());
        let mut listed = s.list_objects(100).await.unwrap();
        listed.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        let mut expected = shas.clone();
        expected.sort();
        assert_eq!(
            listed.iter().map(|o| o.sha256.clone()).collect::<Vec<_>>(),
            expected,
            "exactly the published objects, in sorted order"
        );
        assert!(listed.iter().all(|o| sizes[&o.sha256] == o.size as usize));

        // The cap truncates the walk (the sweep's bound).
        let capped = s.list_objects(2).await.unwrap();
        assert_eq!(capped.len(), 2);
        assert!(s.list_objects(0).await.unwrap().is_empty());
    }
}
