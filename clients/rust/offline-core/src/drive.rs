//! Drive byte plane (ARCH-017; spec §3.6 — locked signatures). Rust owns ONLY
//! dc_chunks bytes + streams; all metadata/sync/policy/pin DECISIONS stay TS via
//! the generic exec/query bridge. This module knowingly amends ARCH-012's
//! "no new Rust for future apps" — see the ADR; the mail-core lesson still holds:
//! no protocol, no sync engine, no app logic here.
//!
//! Key custody (load-bearing, ARCH-016 Model M): every function below operates
//! on an already-open, already-keyed `rusqlite::Connection` from `OfflineCore.
//! stores` — the SQLCipher key was applied as `PRAGMA key` in-process at
//! `open_store` time (lib.rs / store.rs). This module never receives, returns,
//! re-derives, or logs the key; it has no parameter or return path for key
//! material at all.
use crate::store::{classify_transport, OfflineError};
use crate::OfflineCore;
use rand::Rng;
use rusqlite::Connection;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap as StdHashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

pub(crate) const CHUNK: usize = 4 * 1024 * 1024;

/// Rust-owned DDL (bytes are Rust's). Idempotent; run on first touch so call
/// order vs the TS metadata migrations never matters.
const DC_CHUNKS_DDL: &str = "CREATE TABLE IF NOT EXISTS dc_chunks (
    sha256 TEXT NOT NULL PRIMARY KEY,
    size INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    pinned_at INTEGER,
    last_read INTEGER)";

/// One chunk reference inside a serve-grant manifest (§3.6).
#[derive(Deserialize, Clone)]
pub(crate) struct ChunkRef {
    pub sha256: String,
}

/// The byte-range shape handed to `drive_serve_grant` — reshaped by the TS/
/// napi caller from whatever it tracks; Rust only needs size/type/chunk order.
#[derive(Deserialize, Clone)]
pub(crate) struct Manifest {
    pub size: u64,
    #[serde(default)]
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,
    pub chunks: Vec<ChunkRef>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl OfflineCore {
    /// Run `f` against the open store for `app_key`, ensuring dc_chunks exists.
    /// Holds the stores lock for the duration of `f`. Fetch and serve lock per
    /// chunk. An import keeps the connection exclusive through verification so
    /// no other operation can observe or adopt its uncommitted chunks.
    pub(crate) fn with_drive_conn<T>(
        &self,
        app_key: &str,
        f: impl FnOnce(&Connection) -> Result<T, OfflineError>,
    ) -> Result<T, OfflineError> {
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        conn.execute(DC_CHUNKS_DDL, [])?;
        f(conn)
    }

    fn insert_chunk(conn: &Connection, sha256: &str, bytes: &[u8]) -> Result<(), OfflineError> {
        conn.execute(
            "INSERT OR IGNORE INTO dc_chunks (sha256, size, bytes, last_read) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![sha256, bytes.len() as i64, bytes, now_ms()],
        )?;
        Ok(())
    }

    /// Read one chunk's bytes from the vault (open connection only — see the
    /// module-level key-custody note). Bumps `last_read` for LRU eviction (the
    /// eviction POLICY itself is TS; this is just the bookkeeping write).
    pub(crate) fn read_chunk(&self, app_key: &str, sha256: &str) -> Result<Vec<u8>, OfflineError> {
        self.with_drive_conn(app_key, |conn| {
            let bytes: Vec<u8> = conn
                .query_row(
                    "SELECT bytes FROM dc_chunks WHERE sha256 = ?1",
                    [sha256],
                    |r| r.get(0),
                )
                .map_err(|_| OfflineError::Database(format!("chunk {sha256} not in vault")))?;
            conn.execute(
                "UPDATE dc_chunks SET last_read = ?1 WHERE sha256 = ?2",
                rusqlite::params![now_ms(), sha256],
            )?;
            Ok(bytes)
        })
    }
}

/// Shared HTTP agent — rustls + the OS platform verifier (locked, ARCH-017).
/// Built once: loading the platform verifier is not free.
/// GRILL G: a private on-prem CA MUST be installed in the OS trust store or every
/// vault transfer fails with OfflineError::Tls (deliberate — same contract as the
/// WebView; never bypass, never pin here).
fn http_agent() -> Result<&'static ureq::Agent, OfflineError> {
    static AGENT: OnceLock<Result<ureq::Agent, String>> = OnceLock::new();
    AGENT
        .get_or_init(|| {
            use rustls_platform_verifier::ConfigVerifierExt;
            // rustls-platform-verifier 0.7 made with_platform_verifier() fallible
            // (Result, not the plan draft's infallible 0.3 form) — a build/platform
            // init failure here is a programming/environment bug, not a per-request
            // transport error. It is surfaced as OfflineError::Tls on every vault
            // transfer instead of panicking across the FFI boundary (a native
            // abort is not observable to the shell as a typed failure); the
            // direction stays fail-closed: never downgrade transport security,
            // every transfer fails until the platform verifier initializes.
            match rustls::ClientConfig::with_platform_verifier() {
                Ok(tls) => Ok(ureq::AgentBuilder::new()
                    .tls_config(std::sync::Arc::new(tls))
                    .timeout(std::time::Duration::from_secs(120)) // one 4 MiB chunk, on-prem LAN
                    // Astra desktop-drive-bridge-unconfined item 5 (r2): ureq follows
                    // redirects by default (up to 5), and `ensure_chunk_url_transport_allowed`
                    // validates only the INITIAL URL — a compromised/approved-adjacent
                    // endpoint could 302 the credentialed GET/PUT to an unapproved
                    // origin or port. redirects(0) makes ureq return the 3xx response
                    // as-is instead of dialing ANY hop (unit.rs short-circuits before
                    // redirect processing), so the approved-origin allowlist bounds the
                    // actual destination. fetch treats a 3xx as the size/hash mismatch
                    // it is; push surfaces the 3xx status to the TS caller.
                    .redirects(0)
                    .build()),
                Err(e) => Err(format!(
                    "rustls platform verifier failed to initialize: {e}"
                )),
            }
        })
        .as_ref()
        .map_err(|msg| OfflineError::Tls(format!("drive transport unavailable: {msg}")))
}

fn map_ureq(e: ureq::Error) -> OfflineError {
    match e {
        ureq::Error::Status(code, _) => OfflineError::Http(format!("HTTP {code}")),
        ureq::Error::Transport(t) => classify_transport(&t.to_string(), true),
    }
}

// ── Native confinement floor (deep-scan package desktop-drive-bridge-────────
// unconfined). The Electron shell layer (`handlers/drive.ts`) owns the ORIGIN
// policy: import-root membership for `drive_import_file` and an approved-origin
// allowlist for chunk fetch/push. THIS layer owns a transport/path floor AND
// the trusted mirror-index policy that `desktop-native` inherits via
// `include!`, so the credentialed file/network sinks stay bounded even if a
// shell layer is ever bypassed or mis-wired:
//   - a chunk URL must be an absolute http(s) URL, and cleartext http is
//     loopback-only (the drive bearer must never leave the box unencrypted);
//     its parsed origin must additionally be in the TRUSTED approved-origin
//     allowlist installed by the shell (`drive_set_confinement`) — default
//     empty = deny all chunk network I/O (fail-closed);
//   - an import src_path must be absolute, traversal-free (`..` rejected
//     lexically — callers send resolved paths), must exist, must be a regular
//     file, and its FINAL component must not be a symlink. Trusted mirror
//     authorization (Astra item 2, r2) is bound to the REQUESTED FILE, not its
//     bytes: at least one import root MUST be installed (absent roots = deny —
//     the default policy is fail-closed, not "content-membership alone"), the
//     file's CANONICAL location must lie inside a trusted root, and the
//     mirror index (`dc_mirror` of the same SQLCipher store) must hold a row
//     for THAT path (root-relative) recorded with EXACTLY these bytes — a
//     duplicate-content copy at an unregistered path is rejected even though
//     its sha matches some registered row. Authorization and reading share
//     ONE confined file handle (Astra item 3, r2): the authorizing hash and
//     the imported bytes come from the same open file description, so a path
//     swap after authorization cannot substitute different bytes, and an
//     in-place rewrite between the hash and read passes is caught by the
//     final imported-content verification before commit. Default (no roots,
//     no matching row) = deny all imports.
// Rejections carry a stable "drive: ... rejected" message prefix.

/// Shell-installed confinement policy (Astra desktop-drive-bridge-unconfined
/// #1/#2). The composition root of each shell owns the trusted values — the
/// mirror base dir and the configured server origin — and installs them ONCE
/// via `drive_set_confinement`. The renderer cannot reach this seam: no
/// IPC/bridge channel forwards to it, and renderer-writable SQL (the db_exec
/// keyword allowlist) cannot alter it — it lives in native memory, not in a
/// table. Default is the empty policy: every import and every chunk
/// fetch/push is denied until the shell widens it (fail-closed, preserved per
/// the Astra adjudication).
#[derive(Debug, Default, Clone)]
pub struct DriveConfinement {
    /// Absolute directories a `drive_import_file` src_path must resolve
    /// inside. Empty = deny ALL imports (fail-closed; Astra item 2, r2 —
    /// absent roots no longer fall back to a content-membership gate).
    pub import_roots: Vec<String>,
    /// Exact http(s) origins (`scheme://host[:port]`) a chunk fetch/push URL
    /// must belong to. Empty = deny all chunk network I/O.
    pub approved_origins: Vec<String>,
}

static DRIVE_CONFINEMENT: OnceLock<Mutex<DriveConfinement>> = OnceLock::new();

fn drive_confinement_slot() -> &'static Mutex<DriveConfinement> {
    DRIVE_CONFINEMENT.get_or_init(|| Mutex::new(DriveConfinement::default()))
}

/// Install the TRUSTED shell confinement policy (replaces any previous
/// policy). Process-wide by design: each shell session owns exactly one
/// OfflineCore, and a static keeps this delta inside drive.rs (the struct's
/// fields live in lib.rs). Call it from the composition root — never from
/// anything renderer-reachable.
pub fn drive_set_confinement(import_roots: Vec<String>, approved_origins: Vec<String>) {
    let Ok(mut policy) = drive_confinement_slot().lock() else {
        // A poisoned policy already denies every confined operation.
        return;
    };
    policy.import_roots = import_roots;
    policy.approved_origins = approved_origins;
}

struct ChunkUrl {
    normalized: String,
    origin: String,
}

/// Use ureq's own url::Url::parse path without sending a request. Keep the
/// serialization and origin together so authorization and transport agree.
fn parse_http_origin(raw: &str) -> Result<ChunkUrl, OfflineError> {
    let invalid = || OfflineError::Http("drive: url rejected: not an absolute http(s) URL".into());
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(invalid());
    }
    let request_url = ureq::get(raw).request_url().map_err(|_| invalid())?;
    let url = request_url.as_url();
    let host = url.host_str().ok_or_else(invalid)?;
    // The parser normalizes away empty userinfo and surplus leading slashes.
    let rest = raw
        .get(url.scheme().len()..)
        .and_then(|s| s.strip_prefix("://"))
        .ok_or_else(invalid)?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if !matches!(url.scheme(), "http" | "https")
        || host.is_empty()
        || authority.is_empty()
        || authority.contains('@')
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid());
    }
    let loopback =
        matches!(host, "127.0.0.1" | "[::1]" | "localhost") || host.ends_with(".localhost");
    let literal_host = authority
        .get(..host.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(host))
        && matches!(authority.as_bytes().get(host.len()), None | Some(b':'));
    if url.scheme() == "http" && !(loopback && literal_host) {
        return Err(OfflineError::Http(
            "drive: url rejected: cleartext http is loopback-only".into(),
        ));
    }
    Ok(ChunkUrl {
        normalized: url.as_str().to_owned(),
        origin: url.origin().ascii_serialization(),
    })
}

/// Pure path floor for `drive_import_file`. See the module comment above for
/// the enforced shape and the division of labor with the shell layers.
fn ensure_import_path_constrained(src_path: &str) -> Result<(), OfflineError> {
    let reject = |why: String| OfflineError::Integrity(format!("drive: src_path rejected: {why}"));
    let path = std::path::Path::new(src_path);
    if !path.is_absolute() {
        return Err(reject("path is not absolute".into()));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(reject(
            "`..` traversal components are not accepted (send a resolved path)".into(),
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| reject(format!("cannot stat {src_path}: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(reject("final path component is a symlink".into()));
    }
    if !meta.is_file() {
        return Err(reject("not a regular file".into()));
    }
    Ok(())
}

/// Reject unapproved destinations before vault bookkeeping or DNS.
fn ensure_chunk_url_transport_allowed(raw: &str) -> Result<String, OfflineError> {
    let url = parse_http_origin(raw)?;
    let policy = drive_confinement_slot()
        .lock()
        .map_err(|_| OfflineError::Database("drive confinement lock poisoned".into()))?;
    if policy.approved_origins.is_empty() {
        return Err(OfflineError::Http(
            "drive: url rejected: no approved chunk origins are configured".into(),
        ));
    }
    if policy.approved_origins.iter().any(|allowed| {
        parse_http_origin(allowed).is_ok_and(|candidate| candidate.origin == url.origin)
    }) {
        return Ok(url.normalized);
    }
    Err(OfflineError::Http(format!(
        "drive: url rejected: origin {} is not approved",
        url.origin
    )))
}

/// Stream the whole-file SHA-256 from an ALREADY-OPEN handle (one chunk-sized
/// buffer, single pass). The import loop re-reads the SAME handle afterwards,
/// so an import costs two passes — acceptable: imports are rare, human-
/// initiated, and local disk reads. Hashing the handle (not the path) is the
/// TOCTOU half of Astra item 3, r2: the authorizing hash describes the file
/// description every later read of this import sees.
fn whole_handle_sha256(file: &mut std::fs::File) -> Result<String, OfflineError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| OfflineError::Database(format!("read: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Trusted mirror-INDEX membership at the native read boundary (Astra item 2,
/// r2): authorization is bound to the REQUESTED FILE — the mirror index must
/// hold a row for this path (root-relative, web-style separators) recorded
/// with EXACTLY these bytes: `dc_mirror.rel_path = ?1 AND disk_sha256 = ?2`
/// of the SAME store the import targets. Content equality alone is NOT
/// membership: an unindexed duplicate of a registered file's bytes is
/// rejected because its path has no row. `dc_mirror` is the disk-index the TS
/// mirror layer maintains (webmail sync schema.ts). A missing table means the
/// mirror layer never ran → nothing is registered → deny (fail-closed).
fn import_membership_registered(
    conn: &Connection,
    rel_path: &str,
    sha: &str,
) -> Result<bool, OfflineError> {
    match conn.query_row(
        "SELECT 1 FROM dc_mirror WHERE rel_path = ?1 AND disk_sha256 = ?2 LIMIT 1",
        [rel_path, sha],
        |_| Ok(()),
    ) {
        Ok(()) => Ok(true),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
        Err(e) if e.to_string().contains("no such table") => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Trusted import-root membership at the native read boundary (Astra item 2,
/// r2): at least one import root MUST be installed — absent roots are a
/// REJECTION, not a fallback (the default import policy is fail-closed
/// outright). When roots are installed, the file's CANONICAL location must
/// lie strictly inside one (canonicalize on BOTH sides, so a legal ancestor
/// symlink such as macOS /tmp → /private/tmp keeps working while a symlinked
/// ancestor escaping the root resolves outside and is rejected). Returns the
/// file's path relative to the matched root ('/'-separated) — the path half
/// of the mirror-index authorization.
fn trusted_import_rel_path(canonical: &std::path::Path) -> Result<String, OfflineError> {
    let policy = drive_confinement_slot()
        .lock()
        .map_err(|_| OfflineError::Database("drive confinement lock poisoned".into()))?;
    if policy.import_roots.is_empty() {
        return Err(OfflineError::Integrity(
            "drive: src_path rejected: no trusted import roots are configured (fail-closed)".into(),
        ));
    }
    for root in &policy.import_roots {
        if let Ok(real_root) = std::fs::canonicalize(root) {
            if canonical != real_root {
                if let Ok(rel) = canonical.strip_prefix(&real_root) {
                    let rel = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if !rel.is_empty() {
                        return Ok(rel);
                    }
                }
            }
        }
    }
    Err(OfflineError::Integrity(format!(
        "drive: src_path rejected: resolves outside every trusted import root: {}",
        canonical.display()
    )))
}

impl OfflineCore {
    /// Native GET → SHA-256/size verify → single-txn insert. Idempotent
    /// (existing row = Ok, no network). Hash/size mismatch ⇒ Integrity, nothing stored.
    pub fn drive_fetch_chunk(
        &self,
        app_key: String,
        url: String,
        bearer: String,
        sha256: String,
        size: u64,
    ) -> Result<(), OfflineError> {
        let url = ensure_chunk_url_transport_allowed(&url)?;
        if size as usize > CHUNK {
            return Err(OfflineError::Integrity(format!(
                "chunk size {size} exceeds 4 MiB"
            )));
        }
        if self.drive_has_chunk(app_key.clone(), sha256.clone())? {
            return Ok(()); // idempotent — spec §3.6
        }
        let resp = http_agent()?
            .get(url.as_str())
            .set("Authorization", &format!("Bearer {bearer}"))
            .call()
            .map_err(map_ureq)?;
        // stream into ONE chunk-sized buffer (peak memory = one chunk, R1)
        let mut body = Vec::with_capacity(size as usize);
        resp.into_reader()
            .take(size + 1) // +1 detects an oversized body without buffering it
            .read_to_end(&mut body)
            .map_err(|e| OfflineError::Http(format!("body read: {e}")))?;
        if body.len() as u64 != size {
            return Err(OfflineError::Integrity(format!(
                "size mismatch: expected {size}, got {}",
                body.len()
            )));
        }
        let got = hex::encode(Sha256::digest(&body));
        if got != sha256 {
            return Err(OfflineError::Integrity(format!(
                "sha256 mismatch for {url}"
            )));
        }
        self.with_drive_conn(&app_key, |conn| Self::insert_chunk(conn, &sha256, &body))
    }

    /// Native PUT of dc_chunks[sha256]. Returns the HTTP status (the caller/TS
    /// treats the gateway's idempotent re-PUT as success like the web path does).
    pub fn drive_push_chunk(
        &self,
        app_key: String,
        url: String,
        bearer: String,
        sha256: String,
    ) -> Result<u16, OfflineError> {
        let url = ensure_chunk_url_transport_allowed(&url)?;
        let bytes = self.read_chunk(&app_key, &sha256)?;
        match http_agent()?
            .put(url.as_str())
            .set("Authorization", &format!("Bearer {bearer}"))
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&bytes)
        {
            Ok(resp) => Ok(resp.status()),
            Err(ureq::Error::Status(code, _)) => Ok(code), // status IS the answer (spec: returns HTTP status)
            Err(e) => Err(map_ureq(e)),
        }
    }
}

impl OfflineCore {
    /// Import a local plaintext file: stream-read, split at 4 MiB, per-chunk
    /// SHA-256, INSERT OR IGNORE. Returns the manifest JSON (§3.6). Plaintext
    /// source deletion is the CALLER's decision — this function never deletes
    /// `src_path`.
    ///
    /// Native confinement floor (see `ensure_import_path_constrained` and the
    /// module comment): only absolute, traversal-free, regular, non-symlink
    /// files are readable here, AND the trusted mirror policy applies — at
    /// least one import root must be installed (Astra item 2, r2), the file
    /// must resolve inside one, and the mirror index must hold a row for its
    /// root-relative PATH recorded with exactly its bytes. Authorization and
    /// import read ONE confined handle (Astra item 3, r2), and the imported
    /// content is verified against the authorizing hash before the manifest
    /// is returned. The shell layers stack their own membership checks on top
    /// of this floor.
    pub fn drive_import_file(
        &self,
        app_key: String,
        src_path: String,
    ) -> Result<String, OfflineError> {
        ensure_import_path_constrained(&src_path)?;
        // Trusted import-root membership (Astra item 2, r2): roots are
        // REQUIRED (absent roots deny), and the matched root yields the
        // root-relative path that binds the mirror-index authorization to
        // THIS file — not merely to this content. Canonicalize on both sides
        // so a symlinked ANCESTOR escaping the root resolves outside and is
        // rejected.
        let canonical = std::fs::canonicalize(&src_path).map_err(|e| {
            OfflineError::Integrity(format!(
                "drive: src_path rejected: cannot resolve {src_path}: {e}"
            ))
        })?;
        let rel_path = trusted_import_rel_path(&canonical)?;
        // ONE confined handle for authorization AND import (Astra item 3,
        // r2): the authorizing hash and the imported bytes both come from this
        // open file description, so swapping the file at `src_path` after this
        // point cannot change what is read.
        let mut file = std::fs::File::open(&src_path)
            .map_err(|e| OfflineError::Database(format!("open {src_path}: {e}")))?;
        let authorized_sha = whole_handle_sha256(&mut file)?;
        let registered = self.with_drive_conn(&app_key, |conn| {
            import_membership_registered(conn, &rel_path, &authorized_sha)
        })?;
        if !registered {
            return Err(OfflineError::Integrity(format!(
                "drive: src_path rejected: not a registered mirrored file (mirror-index \
                 membership required): {src_path}"
            )));
        }
        self.drive_import_verified_from_handle(&app_key, &mut file, &authorized_sha)
    }

    pub fn drive_has_chunk(&self, app_key: String, sha256: String) -> Result<bool, OfflineError> {
        self.with_drive_conn(&app_key, |conn| {
            Ok(conn
                .query_row(
                    "SELECT 1 FROM dc_chunks WHERE sha256 = ?1",
                    [&sha256],
                    |_| Ok(()),
                )
                .is_ok())
        })
    }

    /// Eviction primitive — LRU/pin POLICY is TS; deletion is native (§3.6).
    pub fn drive_delete_chunks(
        &self,
        app_key: String,
        sha256s_json: String,
    ) -> Result<u64, OfflineError> {
        let shas: Vec<String> = serde_json::from_str(&sha256s_json)?;
        self.with_drive_conn(&app_key, |conn| {
            let mut n = 0u64;
            for sha in &shas {
                n += conn.execute("DELETE FROM dc_chunks WHERE sha256 = ?1", [sha])? as u64;
            }
            Ok(n)
        })
    }
}

impl OfflineCore {
    /// Second pass of the confined import (Astra item 3, r2): stream the
    /// ALREADY-AUTHORIZED open file handle into the vault, then VERIFY the
    /// imported content against the authorized hash before returning the
    /// manifest. Authorization (`drive_import_file`'s hash + mirror-index
    /// membership) and reading are bound to the SAME file description: a path
    /// swap after authorization cannot substitute different bytes, and an
    /// in-place rewrite between passes aborts the transaction. SQLite rolls
    /// back only this import's writes, including on read or insert errors.
    ///
    /// Deliberately NOT exported over the N-API bridge (a `File` parameter cannot cross
    /// the JS boundary): this is `pub` for the offline-core integration
    /// tests that pin the TOCTOU verification, not a binding surface.
    pub fn drive_import_verified_from_handle(
        &self,
        app_key: &str,
        file: &mut std::fs::File,
        authorized_sha256: &str,
    ) -> Result<String, OfflineError> {
        use std::io::Seek;
        file.rewind()
            .map_err(|e| OfflineError::Database(format!("rewind: {e}")))?;
        self.with_drive_conn(app_key, |conn| {
            let tx = conn.unchecked_transaction()?;
            let manifest = Self::import_chunks(&tx, file, authorized_sha256)?;
            tx.commit()?;
            Ok(manifest)
        })
    }

    fn import_chunks(
        tx: &rusqlite::Transaction<'_>,
        file: &mut impl Read,
        authorized_sha256: &str,
    ) -> Result<String, OfflineError> {
        let mut whole = Sha256::new();
        let mut total: u64 = 0;
        let mut chunks_json = Vec::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            // fill up to CHUNK (Read::read may return short counts on any source)
            let mut filled = 0;
            while filled < CHUNK {
                let n = file
                    .read(&mut buf[filled..])
                    .map_err(|e| OfflineError::Database(format!("read: {e}")))?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let chunk = &buf[..filled];
            whole.update(chunk);
            total += filled as u64;
            let sha = hex::encode(Sha256::digest(chunk));
            Self::insert_chunk(tx, &sha, chunk)?;
            chunks_json.push(serde_json::json!({ "sha256": sha, "size": filled }));
            if filled < CHUNK {
                break;
            }
        }
        let imported_sha = hex::encode(whole.finalize());
        if imported_sha != authorized_sha256 {
            return Err(OfflineError::Integrity(
                "drive: import rejected: file changed during import (imported content does \
                 not match the authorized hash)"
                    .into(),
            ));
        }
        Ok(serde_json::json!({
            "contentSha256": imported_sha,
            "size": total,
            "chunks": chunks_json,
        })
        .to_string())
    }
}

// ── Loopback render server (Range-capable, ticketed) ────────────────────────
//
// Binds 127.0.0.1 only, ephemeral port, 128-bit random tickets, single-manifest
// per ticket, `Cache-Control: no-store`. The ticket IS the capability — no auth
// cookie, no CORS header. One blocking thread per app_key (a viewer serves one
// user at a time — ADR-017).

pub(crate) struct ServeHandle {
    port: u16,
    tickets: Tickets,
    stop: Arc<AtomicBool>,
    server: Arc<tiny_http::Server>,
}

type Tickets = Arc<Mutex<StdHashMap<String, Grant>>>;

struct Grant {
    manifest: Manifest,
    // One response at a time. Revoke can release the decrypted chunk even
    // while tiny_http is blocked writing to a stalled viewer.
    cached: Option<(usize, Vec<u8>)>,
}

impl Drop for ServeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.server.unblock();
    }
}

// RFC 9110 §14.2 requires ignoring unknown range units.
fn byte_range_spec(header: &str) -> Option<&str> {
    let (unit, spec) = header.split_once('=')?;
    unit.eq_ignore_ascii_case("bytes").then_some(spec)
}

/// Parse one byte-range after the unit. Multi-range and unsatisfiable ranges return `None`
/// (caller maps that to 416, per the single-range scope of this server).
fn parse_range(spec: &str, total: u64) -> Option<(u64, u64)> {
    // RFC 9110 §14.1.2 uses unsigned decimal digits of unbounded length.
    // An oversized start is unsatisfiable, while ends and suffixes clamp.
    let decimal = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().unwrap_or(u64::MAX))
    };
    if let Some(n) = spec.strip_prefix('-') {
        let n = decimal(n)?;
        if n == 0 || total == 0 {
            return None;
        }
        return Some((total.saturating_sub(n), total - 1));
    }
    let (a, b) = spec.split_once('-')?;
    let start = decimal(a)?;
    if start >= total {
        return None;
    }
    let end = if b.is_empty() {
        total - 1
    } else {
        decimal(b)?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

/// Streams `[start, start+len)` of a manifest by walking chunks. Reads ONE chunk
/// from SQLCipher at a time (fixed 4 MiB ⇒ ordinal = pos / CHUNK, O(1) seek) and
/// serves slices from a small cache — peak memory: one chunk.
struct ManifestReader {
    core: Weak<OfflineCore>,
    app_key: String,
    tickets: Tickets,
    ticket: String,
    pos: u64,
    remaining: u64,
}

impl Drop for ManifestReader {
    fn drop(&mut self) {
        if let Ok(mut tickets) = self.tickets.lock() {
            if let Some(grant) = tickets.get_mut(&self.ticket) {
                grant.cached = None;
            }
        }
    }
}

impl Read for ManifestReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || out.is_empty() {
            return Ok(0);
        }
        let revoked =
            || std::io::Error::new(std::io::ErrorKind::PermissionDenied, "ticket revoked");
        let ordinal = (self.pos / CHUNK as u64) as usize;
        let offset = (self.pos % CHUNK as u64) as usize;
        // Serialize the copy with revoke, including cache hits. Never hold
        // the ticket lock over a store lookup or a socket write.
        let mut tickets = self.tickets.lock().map_err(|_| revoked())?;
        let grant = tickets.get_mut(&self.ticket).ok_or_else(revoked)?;
        if grant.cached.as_ref().map(|(o, _)| *o) != Some(ordinal) {
            grant.cached = None;
            let sha = grant
                .manifest
                .chunks
                .get(ordinal)
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "past manifest")
                })?
                .sha256
                .clone();
            drop(tickets);
            let bytes = self
                .core
                .upgrade()
                .ok_or_else(revoked)?
                .read_chunk(&self.app_key, &sha)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()))?;
            tickets = self.tickets.lock().map_err(|_| revoked())?;
            tickets.get_mut(&self.ticket).ok_or_else(revoked)?.cached = Some((ordinal, bytes));
        }
        let (_, chunk) = tickets
            .get(&self.ticket)
            .and_then(|grant| grant.cached.as_ref())
            .ok_or_else(revoked)?;
        let avail = chunk.len().saturating_sub(offset);
        let n = out.len().min(avail).min(self.remaining as usize);
        if n == 0 {
            return Ok(0);
        }
        out[..n].copy_from_slice(&chunk[offset..offset + n]);
        self.pos += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn streaming_media_type(value: &str) -> bool {
    let Some((kind, subtype)) = value.split_once('/') else {
        return false;
    };
    (kind.eq_ignore_ascii_case("audio") || kind.eq_ignore_ascii_case("video"))
        && subtype.len() <= 127
        && subtype
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
}

fn send_loopback<R: Read>(
    req: tiny_http::Request,
    response: tiny_http::Response<R>,
) -> Result<(), ()> {
    let response = response
        .with_header(tiny_http::Header::from_bytes(
            b"X-Content-Type-Options",
            b"nosniff",
        )?)
        .with_header(tiny_http::Header::from_bytes(
            b"Content-Security-Policy",
            b"default-src 'none'; sandbox",
        )?);
    req.respond(response).map_err(|_| ())
}

fn respond(
    req: tiny_http::Request,
    core: &Weak<OfflineCore>,
    app_key: &str,
    tickets: &Tickets,
) -> Result<(), ()> {
    let url = req.url().to_string();
    let Some(ticket) = url.strip_prefix("/t/") else {
        return send_loopback(req, tiny_http::Response::empty(404));
    };
    let Some((size, content_type)) = tickets.lock().ok().and_then(|t| {
        let m = &t.get(ticket)?.manifest;
        Some((m.size, m.content_type.clone()))
    }) else {
        return send_loopback(req, tiny_http::Response::empty(404));
    };
    let range = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Range"))
        .and_then(|h| byte_range_spec(h.value.as_str()));
    let hdr = |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes());
    let ct = content_type.unwrap_or_else(|| "application/octet-stream".into());
    let common = [
        hdr("Cache-Control", "no-store")?,
        hdr("Accept-Ranges", "bytes")?,
        hdr("Content-Type", &ct)?,
    ];
    let (status, start, len, extra) = match range.map(|r| parse_range(r, size)) {
        Some(Some((s, e))) => (
            206,
            s,
            e - s + 1,
            Some(hdr("Content-Range", &format!("bytes {s}-{e}/{size}"))?),
        ),
        Some(None) => {
            let mut resp = tiny_http::Response::empty(416)
                .with_header(hdr("Content-Range", &format!("bytes */{size}"))?);
            for h in common {
                resp.add_header(h);
            }
            return send_loopback(req, resp);
        }
        None => (200, 0, size, None),
    };
    let reader = ManifestReader {
        core: core.clone(),
        app_key: app_key.to_string(),
        tickets: tickets.clone(),
        ticket: ticket.to_owned(),
        pos: start,
        remaining: len,
    };
    let mut resp = tiny_http::Response::new(
        tiny_http::StatusCode(status),
        Vec::new(),
        reader,
        Some(len as usize),
        None,
    );
    for h in common {
        resp.add_header(h);
    }
    if let Some(h) = extra {
        resp.add_header(h);
    }
    send_loopback(req, resp)
}

impl OfflineCore {
    /// Bind 127.0.0.1 on an ephemeral port; one blocking thread (a viewer serves
    /// one user — ADR-017). Returns `{"port":N}`. Idempotent per app_key.
    ///
    /// OFFSTORE-SERVE-START-TOCTOU: the serves mutex is held across the
    /// idempotence check, the bind, the thread spawn, AND the insert. The old
    /// check-then-act (drop the lock between `get` and `insert`) let two
    /// concurrent starts for the same app_key each bind a listener, and the
    /// second `insert` orphan the first — an unstoppable listener outside
    /// stop/revoke/wipe. The serve thread never takes the serves lock.
    pub fn drive_serve_start(self: Arc<Self>, app_key: String) -> Result<String, OfflineError> {
        let mut serves = self
            .serves
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        if let Some(h) = serves.get(&app_key) {
            return Ok(serde_json::json!({ "port": h.port }).to_string());
        }
        // Fail fast if the store isn't open (don't serve a vault that can't decrypt).
        self.with_drive_conn(&app_key, |_| Ok(()))?;
        let server = Arc::new(
            tiny_http::Server::http("127.0.0.1:0")
                .map_err(|e| OfflineError::Database(format!("loopback bind: {e}")))?,
        );
        let port = server
            .server_addr()
            .to_ip()
            .ok_or_else(|| OfflineError::Database("loopback: non-IP addr".into()))?
            .port();
        let tickets = Arc::new(Mutex::new(StdHashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (core, key, srv, tks, stp) = (
            Arc::downgrade(&self),
            app_key.clone(),
            Arc::downgrade(&server),
            tickets.clone(),
            stop.clone(),
        );
        // tiny_http cannot interrupt a blocked response write. Hold the
        // listener only during recv and the core only during chunk reads,
        // so stop can close the listener without joining a stalled writer.
        std::thread::Builder::new()
            .name(format!("drive-serve-{app_key}"))
            .spawn(move || {
                while !stp.load(Ordering::SeqCst) {
                    let Some(listener) = srv.upgrade() else { break };
                    let request = listener.recv();
                    drop(listener);
                    if stp.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(req) = request {
                        let _ = respond(req, &core, &key, &tks);
                    }
                }
            })
            .map_err(|e| OfflineError::Database(format!("serve thread: {e}")))?;
        serves.insert(
            app_key,
            ServeHandle {
                port,
                tickets,
                stop,
                server,
            },
        );
        Ok(serde_json::json!({ "port": port }).to_string())
    }

    /// Register a one-open ticket for a manifest. Returns "/t/<32-hex>". Fails at
    /// grant time (not first byte) if any referenced chunk is missing from the
    /// vault — every chunk must already be imported/fetched.
    pub fn drive_serve_grant(
        &self,
        app_key: String,
        manifest_json: String,
    ) -> Result<String, OfflineError> {
        let mut m: Manifest = serde_json::from_str(&manifest_json)?;
        if m.content_type.as_deref().is_some_and(|value| {
            value.trim().is_empty() || value.bytes().any(|b| !matches!(b, b'\t' | b' '..=b'~'))
        }) {
            return Err(OfflineError::Integrity("invalid content type".into()));
        }
        m.content_type = m.content_type.filter(|value| streaming_media_type(value));
        for c in &m.chunks {
            if !self.drive_has_chunk(app_key.clone(), c.sha256.clone())? {
                return Err(OfflineError::Database(format!(
                    "chunk {} not in vault",
                    c.sha256
                )));
            }
        }
        let mut b = [0u8; 16];
        rand::rng().fill_bytes(&mut b); // 128-bit random ticket (spec §3.6)
        let ticket = hex::encode(b);
        let serves = self
            .serves
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let h = serves
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database("serve not started".into()))?;
        h.tickets
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?
            .insert(
                ticket.clone(),
                Grant {
                    manifest: m,
                    cached: None,
                },
            );
        Ok(format!("/t/{ticket}"))
    }

    pub fn drive_serve_revoke(&self, app_key: String, ticket: String) -> Result<(), OfflineError> {
        let serves = self
            .serves
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        if let Some(h) = serves.get(&app_key) {
            h.tickets
                .lock()
                .map_err(|_| OfflineError::Database("lock poisoned".into()))?
                .remove(ticket.trim_start_matches("/t/"));
        }
        Ok(())
    }

    /// Stop the listener + revoke all tickets. Idempotent. Also called by `wipe()`
    /// (BEFORE it takes the stores lock — see the ordering note there).
    pub fn drive_serve_stop(&self, app_key: String) -> Result<(), OfflineError> {
        self.serves
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?
            .remove(&app_key);
        Ok(())
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    fn open(dir: &tempfile::TempDir) -> Arc<OfflineCore> {
        let guard = guard_core::GuardCore::new_with_key(":memory:".into(), [7; 32]).unwrap();
        let core = OfflineCore::new(guard);
        let path = dir.path().join("drive.db");
        core.open_store(
            "drive".into(),
            path.to_str().unwrap().into(),
            "standard".into(),
        )
        .unwrap();
        core
    }

    #[test]
    fn shell_drive_sql_protects_native_tables_and_releases_authorizer() {
        let guard = guard_core::GuardCore::new_with_key(":memory:".into(), [7; 32]).unwrap();
        let core = OfflineCore::for_shell(guard);
        core.open_store("drive".into(), ":memory:".into(), "standard".into())
            .unwrap();
        let exec = |sql: &str| core.exec("drive".into(), sql.into(), "[]".into());
        let mirror_exec = |sql: &str, params: &str| {
            core.exec(
                "drive".into(),
                sql.into(),
                format!(r#"{{"mirror":{params}}}"#),
            )
        };
        exec("CREATE TABLE local_state (v INTEGER)").unwrap();
        exec("INSERT INTO local_state VALUES (1)").unwrap();
        for table in ["dc_chunks", "dc_mirror", "dc_branch_mirror", "dc_outbound"] {
            let create = format!("CREATE TABLE {table} (v INTEGER)");
            assert!(exec(&create).is_err());
            assert!(core
                .exec_schema_init("drive".into(), create.clone())
                .is_err());
            if table == "dc_chunks" {
                assert!(mirror_exec(&create, "[]").is_err());
                core.with_drive_conn("drive", |_| Ok(())).unwrap();
                assert!(mirror_exec("DELETE FROM dc_chunks", "[]").is_err());
            } else {
                mirror_exec(&create, "[]").unwrap();
                let insert = format!("INSERT INTO {table} VALUES (?1)");
                assert_eq!(mirror_exec(&insert, "[1]").unwrap(), 1);
                assert!(core.exec("drive".into(), insert, "[1]".into()).is_err());
                let update = format!("UPDATE {table} SET v = ?1");
                assert_eq!(mirror_exec(&update, "[2]").unwrap(), 1);
                let delete = format!("DELETE FROM {table} WHERE v = ?1");
                assert_eq!(mirror_exec(&delete, "[2]").unwrap(), 1);
            }
            let column = if table == "dc_chunks" { "size" } else { "v" };
            let insert = if table == "dc_chunks" {
                "INSERT INTO dc_chunks (sha256, size, bytes) VALUES ('id', 1, x'78')".into()
            } else {
                format!("INSERT INTO {table} VALUES (1)")
            };
            for sql in [
                insert,
                format!("UPDATE {table} SET {column} = 2"),
                format!("DELETE FROM {}", table.to_ascii_uppercase()),
                format!("DROP TABLE {table}"),
            ] {
                assert!(exec(&sql).is_err(), "{sql}");
            }
            assert!(core
                .exec_schema_init(
                    "drive".into(),
                    format!("ALTER TABLE {table} ADD extra TEXT")
                )
                .is_err());
            core.query(
                "drive".into(),
                format!("SELECT * FROM {table}"),
                "[]".into(),
            )
            .unwrap();
        }
        core.exec_schema_init("drive".into(), "CREATE TABLE extra (v)".into())
            .unwrap();
        for table in ["dc_chunks", "dc_mirror", "dc_branch_mirror", "dc_outbound"] {
            let batch = serde_json::json!([
                {"sql": "DELETE FROM local_state"},
                {"sql": format!("DELETE FROM {table}")},
            ]);
            assert!(core
                .transaction_batch(
                    "drive".into(),
                    batch.to_string(),
                    r#"{"maxStatements":2,"maxParamBytes":256}"#.into(),
                )
                .is_err());
        }
        assert_eq!(exec("DELETE FROM local_state").unwrap(), 1);
        core.with_drive_conn("drive", |conn| OfflineCore::insert_chunk(conn, "id", b"x"))
            .unwrap();
        assert_eq!(core.read_chunk("drive", "id").unwrap(), b"x");
    }

    #[test]
    fn single_byte_ranges_require_digits_and_clamp_large_bounds() {
        assert_eq!(byte_range_spec("items=1-2"), None);
        assert_eq!(byte_range_spec("Bytes=1-2"), Some("1-2"));
        assert_eq!(parse_range("2-18446744073709551616", 4), Some((2, 3)));
        assert_eq!(parse_range("-18446744073709551616", 4), Some((0, 3)));
        for spec in ["18446744073709551616-", "+1-2", "1-+2", "-+2", "0-1,2-3"] {
            assert_eq!(parse_range(spec, 4), None, "{spec}");
        }
    }

    #[test]
    fn serve_grant_rejects_unrepresentable_content_type_headers() {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir);
        core.clone().drive_serve_start("drive".into()).unwrap();
        let valid = serde_json::json!({"size": 0, "chunks": [], "contentType": "text/plain"});
        core.drive_serve_grant("drive".into(), valid.to_string())
            .unwrap();
        for value in ["text/é", "text/plain\r\n", "text/\0plain"] {
            let manifest = serde_json::json!({"size": 0, "chunks": [], "contentType": value});
            assert!(matches!(
                core.drive_serve_grant("drive".into(), manifest.to_string()),
                Err(OfflineError::Integrity(_))
            ));
        }
    }

    #[test]
    fn loopback_restricts_media_and_sandboxes_success_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir);
        let path = grant(&core, b"x", 1);
        let port = core.serves.lock().unwrap()["drive"].port;
        let get = |path: &str, range: Option<&str>, status: u16| {
            let mut req = ureq::get(&format!("http://127.0.0.1:{port}{path}"))
                .timeout(Duration::from_secs(5));
            if let Some(range) = range {
                req = req.set("Range", range);
            }
            let resp = match req.call() {
                Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
                Err(e) => return Err(e),
            };
            assert_eq!(resp.status(), status);
            assert_eq!(resp.header("X-Content-Type-Options"), Some("nosniff"));
            assert_eq!(
                resp.header("Content-Security-Policy"),
                Some("default-src 'none'; sandbox")
            );
            Ok(resp.header("Content-Type").map(str::to_owned))
        };
        get("/missing", None, 404).unwrap();
        get("/t/unknown", None, 404).unwrap();
        get(&path, Some("bytes=5-"), 416).unwrap();
        get(&path, Some("bytes=0-0"), 206).unwrap();
        for (input, expected) in [
            ("audio/ogg", "audio/ogg"),
            ("video/mp4", "video/mp4"),
            ("text/html", "application/octet-stream"),
            ("image/svg+xml", "application/octet-stream"),
            ("video/mp4; text/html", "application/octet-stream"),
            ("audio/*", "application/octet-stream"),
        ] {
            let manifest = serde_json::json!({
                "size": 1, "contentType": input,
                "chunks": [{"sha256": hex::encode(Sha256::digest(b"x"))}],
            });
            let path = core
                .drive_serve_grant("drive".into(), manifest.to_string())
                .unwrap();
            assert_eq!(get(&path, None, 200).unwrap().as_deref(), Some(expected));
        }
    }

    #[test]
    fn overlapping_failed_import_preserves_successful_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir);
        let shared = vec![5; CHUNK];
        let authorized = hex::encode(Sha256::digest(&shared));
        let mut valid = tempfile::tempfile().unwrap();
        valid.write_all(&shared).unwrap();
        let mut changed = tempfile::tempfile().unwrap();
        changed.write_all(&shared).unwrap();
        changed.write_all(b"changed tail").unwrap();

        let ready = std::sync::Barrier::new(2);
        let manifest = std::thread::scope(|scope| {
            let failed = scope.spawn(|| {
                ready.wait();
                core.drive_import_verified_from_handle("drive", &mut changed, &authorized)
            });
            ready.wait();
            let result = core.drive_import_verified_from_handle("drive", &mut valid, &authorized);
            assert!(matches!(
                failed.join().unwrap(),
                Err(OfflineError::Integrity(_))
            ));
            result.unwrap()
        });
        let manifest: Manifest = serde_json::from_str(&manifest).unwrap();
        assert_eq!(manifest.chunks.len(), 1);
        assert_eq!(manifest.chunks[0].sha256, authorized);
        assert_eq!(core.read_chunk("drive", &authorized).unwrap(), shared);
        let tail = hex::encode(Sha256::digest(b"changed tail"));
        assert!(!core.drive_has_chunk("drive".into(), tail).unwrap());
    }

    fn grant(core: &Arc<OfflineCore>, bytes: &[u8], repeats: usize) -> String {
        let sha = hex::encode(Sha256::digest(bytes));
        core.with_drive_conn("drive", |conn| OfflineCore::insert_chunk(conn, &sha, bytes))
            .unwrap();
        core.clone().drive_serve_start("drive".into()).unwrap();
        let chunk = serde_json::json!({ "sha256": sha });
        let manifest = serde_json::json!({
            "size": bytes.len() * repeats,
            "chunks": vec![chunk; repeats],
        });
        core.drive_serve_grant("drive".into(), manifest.to_string())
            .unwrap()
    }

    #[test]
    fn revoke_and_stop_deny_the_next_cached_read() {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir);
        for stop in [false, true] {
            let path = grant(&core, b"document", 1);
            let tickets = core.serves.lock().unwrap()["drive"].tickets.clone();
            let mut reader = ManifestReader {
                core: Arc::downgrade(&core),
                app_key: "drive".into(),
                tickets,
                ticket: path.strip_prefix("/t/").unwrap().into(),
                pos: 0,
                remaining: 8,
            };
            let mut out = [0; 1];
            reader.read_exact(&mut out).unwrap();
            assert_eq!(&out, b"d");
            if stop {
                core.drive_serve_stop("drive".into()).unwrap();
            } else {
                core.drive_serve_revoke("drive".into(), path).unwrap();
            }
            assert_eq!(
                reader.read(&mut out).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert_eq!(&out, b"d");
        }
    }

    #[test]
    fn wipe_releases_listener_while_viewer_is_stalled() {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir);
        // Reuse a single vault row for a body much larger than the socket buffers.
        let path = grant(&core, &vec![9; CHUNK], 32);
        let (port, listener) = {
            let serves = core.serves.lock().unwrap();
            let handle = &serves["drive"];
            (handle.port, Arc::downgrade(&handle.server))
        };
        let host = std::net::Ipv4Addr::LOCALHOST;
        let mut body = ureq::get(&format!("http://{host}:{port}{path}"))
            .timeout(Duration::from_secs(10))
            .call()
            .unwrap()
            .into_reader();
        let mut first = [0; 1];
        body.read_exact(&mut first).unwrap();
        assert_eq!(first, [9]);

        let (done, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = done.send(core.wipe("drive".into()));
        });
        let result = wait.recv_timeout(Duration::from_secs(5));
        let released = listener.upgrade().is_none();
        drop(body);
        worker.join().unwrap();
        result.expect("wipe waited for the viewer").unwrap();
        assert!(released, "stalled response kept the listener alive");
    }
}

#[cfg(test)]
mod confinement_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn chunk_url_floor_accepts_https_anywhere_and_loopback_http() {
        for url in [
            "https://gateway.corp.example/api/drive/chunks/abc",
            "https://127.0.0.1:9/ch",
            "http://127.0.0.1:8080/ch",
            "http://localhost:5173/ch",
            "http://[::1]:9000/ch",
            "http://build.localhost/ch",
        ] {
            assert!(
                parse_http_origin(url).is_ok(),
                "must pass the transport floor: {url}"
            );
        }
    }

    #[test]
    fn chunk_url_floor_rejects_cleartext_nonloopback_and_non_http() {
        for url in [
            "http://gateway.corp.example/api/drive/chunks/abc", // cleartext off-box
            "http://external.example/ch",
            "http://127.0.0.1.evil.example/ch", // loopback lookalike is NOT loopback
            "http://0x7f000001/ch",
            "file:///etc/passwd",
            "ftp://gateway/ch",
            "data:text/plain,hi",
            "/api/drive/chunks/abc?space=1", // relative — would fail in ureq anyway
            "not a url",
            "https://", // empty host
        ] {
            assert!(
                parse_http_origin(url).is_err(),
                "must be rejected by the transport floor: {url}"
            );
        }
    }

    #[test]
    fn chunk_url_floor_rejects_userinfo_and_raw_backslashes() {
        for bad in [
            "http://user@127.0.0.1/ch",
            "https://@gw.example/ch",
            "https://user:pass@gw.example/ch",
            r"https://gw.example\other/ch",
            r"https://gw.example/ch?q=\",
        ] {
            assert!(parse_http_origin(bad).is_err(), "{bad}");
        }
        let url = parse_http_origin("https://gw.example/a@b?q=@").unwrap();
        assert_eq!(url.origin, "https://gw.example");
    }

    #[test]
    fn parse_http_origin_normalizes_scheme_host_and_effective_port() {
        let url = parse_http_origin("HTTPS://Gw.Example:443/a/../chunk?q=1").unwrap();
        assert_eq!(url.normalized, "https://gw.example/chunk?q=1");
        assert_eq!(url.origin, "https://gw.example");
        for (raw, expected) in [
            ("https://gw.example:8443/x", "https://gw.example:8443"),
            ("http://localhost:80/x", "http://localhost"),
            ("http://[::1]:9000/x", "http://[::1]:9000"),
        ] {
            assert_eq!(parse_http_origin(raw).unwrap().origin, expected);
        }
        for bad in [
            "https:///gw.example",
            "https://gw.example:notaport/x",
            "https://[::1/x",
            "http://[::2]:8080/ch",
        ] {
            assert!(parse_http_origin(bad).is_err(), "must not parse: {bad}");
        }
    }

    #[test]
    fn import_path_floor_accepts_plain_absolute_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("src.bin");
        std::fs::File::create(&p).unwrap().write_all(b"x").unwrap();
        let src = p.to_string_lossy().to_string();
        assert!(ensure_import_path_constrained(&src).is_ok());
    }

    #[test]
    fn import_path_floor_rejects_relative_traversal_and_missing() {
        assert!(ensure_import_path_constrained("relative/src.bin").is_err());
        assert!(ensure_import_path_constrained("/abs/../../etc/passwd").is_err());
        assert!(ensure_import_path_constrained("/definitely/missing/file.bin").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn import_path_floor_rejects_symlinked_file_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("src.bin");
        std::fs::File::create(&real)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ensure_import_path_constrained(&link.to_string_lossy()).is_err());
        // a directory is not a regular file
        assert!(ensure_import_path_constrained(&dir.path().to_string_lossy()).is_err());
    }
}
