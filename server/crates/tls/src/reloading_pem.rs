//! Pure-rustls, DoS-resistant, non-blocking PEM certificate hot-reloader (#559).
//!
//! `ReloadingPem` loads a PEM certificate chain and private key from disk at
//! startup (failing closed on missing, corrupt, oversized, non-regular, or
//! mismatched files) and watches for on-disk updates using subsecond file
//! metadata signatures (`std::fs::metadata`, which follows symlinks such as
//! `/etc/letsencrypt/live/...`).
//!
//! Concurrency and availability invariants:
//! - Disk I/O and PEM parsing NEVER run while holding the `RwLock` write lock.
//! - At most one thread reloads at a time (`reloading: Mutex<()>` via `try_lock`);
//!   concurrent handshakes immediately receive the last-known-good `Arc<CertifiedKey>`.
//! - Stat calls are debounced by `check_interval` (default `1s`).
//! - Repeated failures on the exact same `(cert_sig, key_sig)` pair are throttled
//!   by `failure_cooldown` (default `3s`), while ANY new `FileSig` on either file
//!   triggers an immediate reload attempt so two-file rotations recover on the very
//!   next handshake.
//! - Reads are verified against regular files (`metadata.is_file()`) and bounded
//!   to `1 MiB` (`Read::take((1 << 20) + 1)`) so misconfigured FIFOs, devices, or
//!   oversized files can never hang or OOM a handshake thread.

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    sign::CertifiedKey,
};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock, TryLockError,
    },
    time::{Duration, Instant},
};

/// Maximum accepted PEM file size (1 MiB). Reads take `(1 << 20) + 1` bytes so
/// files strictly larger than 1 MiB are detected and rejected without reading
/// unbounded data into memory.
const MAX_PEM_BYTES: usize = 1 << 20;

/// Default stat debounce window between metadata checks on active listeners.
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Default cooldown before retrying the exact same failing `(cert_sig, key_sig)`.
pub const DEFAULT_FAILURE_COOLDOWN: Duration = Duration::from_secs(3);

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSig {
    dev: u64,
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    len: u64,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSig {
    created: Option<std::time::SystemTime>,
    modified: Option<std::time::SystemTime>,
    len: u64,
}

impl FileSig {
    #[cfg(unix)]
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            len: meta.len(),
        }
    }

    #[cfg(not(unix))]
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            created: meta.created().ok(),
            modified: meta.modified().ok(),
            len: meta.len(),
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Ok(Self::from_metadata(&meta))
    }
}

fn read_bounded_pem(path: &Path, label: &str, expected: FileSig) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{label} {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} {}: not a regular file", path.display()));
    }
    let file = File::open(path).map_err(|e| format!("{label} {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{label} {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("{label} {}: not a regular file", path.display()));
    }
    if FileSig::from_metadata(&fmeta) != expected {
        return Err(format!("{label} {}: changed before read", path.display()));
    }
    let mut buf = Vec::new();
    file.take((1u64 << 20) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{label} {}: {e}", path.display()))?;
    if buf.len() > MAX_PEM_BYTES {
        return Err(format!(
            "{label} {}: exceeds {} byte limit",
            path.display(),
            MAX_PEM_BYTES
        ));
    }
    Ok(buf)
}

// PEM decoding only checks the envelope. CertifiedKey checks the leaf against
// the key, so parse the rest before publishing the chain. This does not verify trust.
fn validate_chain_encoding(chain: &[CertificateDer<'_>]) -> Result<(), String> {
    // Budget the complete TLS 1.3 Certificate against rustls's MAX_HANDSHAKE_SIZE:
    // handshake header, empty request context and certificate_list length.
    let mut remaining: usize = 0xffff - (4 + 1 + 3);
    for (index, cert) in chain.iter().enumerate() {
        remaining = remaining
            .checked_sub(3 + 2) // DER length and empty extensions length
            .and_then(|bytes| bytes.checked_sub(cert.len()))
            .ok_or_else(|| "TLS Certificate message exceeds 65535 bytes".to_owned())?;
        if index != 0 {
            rustls::server::ParsedCertificate::try_from(cert)
                .map_err(|_| "invalid certificate DER in chain".to_owned())?;
        }
    }
    Ok(())
}

fn parse_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, String> {
    let mut keys = PrivateKeyDer::pem_slice_iter(pem);
    let key = keys
        .next()
        .transpose()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no private key".to_owned())?;
    if keys.next().is_some() {
        return Err("additional private key or malformed trailing PEM".into());
    }
    Ok(key)
}

/// Validate a nonempty, parseable PEM chain and matching private key in memory (#322).
pub fn validate_pem_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>, String> {
    if cert_pem.len() > MAX_PEM_BYTES || key_pem.len() > MAX_PEM_BYTES {
        return Err(format!("TLS PEM input exceeds {MAX_PEM_BYTES} byte limit"));
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid certificate PEM: {e}"))?;
    if chain.is_empty() {
        return Err("certificate PEM contains no certificate".into());
    }
    validate_chain_encoding(&chain)?;
    let key = parse_private_key(key_pem).map_err(|e| format!("invalid private key PEM: {e}"))?;
    let certified = CertifiedKey::from_der(chain, key, &crate::policy::base_provider())
        .map_err(|e| format!("invalid certificate/key pair: {e}"))?;
    certified
        .keys_match()
        .map_err(|e| format!("certificate and private key do not match: {e}"))?;
    Ok(Arc::new(certified))
}

fn load_pair(
    cert_path: &Path,
    key_path: &Path,
    cert_sig: FileSig,
    key_sig: FileSig,
) -> Result<Arc<CertifiedKey>, String> {
    let cert_bytes = read_bounded_pem(cert_path, "TLS certificate", cert_sig)?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("TLS certificate {}: {e}", cert_path.display()))?;
    if chain.is_empty() {
        return Err(format!(
            "TLS certificate {}: no certificate",
            cert_path.display()
        ));
    }
    validate_chain_encoding(&chain)?;
    let key_bytes = read_bounded_pem(key_path, "TLS key", key_sig)?;
    let key = parse_private_key(&key_bytes)
        .map_err(|e| format!("TLS key {}: {e}", key_path.display()))?;
    let certified = CertifiedKey::from_der(chain, key, &crate::policy::base_provider())
        .map_err(|e| format!("TLS certificate/key pair: {e}"))?;
    certified
        .keys_match()
        .map_err(|e| format!("TLS certificate/key pair: {e}"))?;
    if FileSig::read(cert_path).ok() != Some(cert_sig)
        || FileSig::read(key_path).ok() != Some(key_sig)
    {
        return Err("TLS certificate/key pair changed during load".into());
    }
    Ok(Arc::new(certified))
}

struct State {
    certified: Arc<CertifiedKey>,
    cert_sig: FileSig,
    key_sig: FileSig,
    last_checked: Instant,
    last_failed: Option<(FileSig, FileSig, Instant)>,
}

/// Hot-reloading PEM server/client certificate resolver backed by pure `rustls`.
pub struct ReloadingPem {
    cert_path: PathBuf,
    key_path: PathBuf,
    check_interval: Duration,
    failure_cooldown: Duration,
    state: RwLock<State>,
    reloading: Mutex<()>,
    reload_attempts: AtomicU64,
}

impl std::fmt::Debug for ReloadingPem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadingPem")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("check_interval", &self.check_interval)
            .field("failure_cooldown", &self.failure_cooldown)
            .finish()
    }
}

impl ReloadingPem {
    /// Load and validate a certificate chain and private key with production
    /// debounce (`1s`) and failure cooldown (`3s`).
    pub fn load(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Result<Self, String> {
        Self::load_with_intervals(
            cert_path,
            key_path,
            DEFAULT_CHECK_INTERVAL,
            DEFAULT_FAILURE_COOLDOWN,
        )
    }

    /// Load and validate a certificate chain and private key with explicit
    /// stat-debounce and failure-cooldown intervals (e.g. `Duration::ZERO` in
    /// deterministic tests).
    pub fn load_with_intervals(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        check_interval: Duration,
        failure_cooldown: Duration,
    ) -> Result<Self, String> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let cert_sig = FileSig::read(&cert_path)
            .map_err(|e| format!("TLS certificate {}: {e}", cert_path.display()))?;
        let key_sig =
            FileSig::read(&key_path).map_err(|e| format!("TLS key {}: {e}", key_path.display()))?;
        let certified = load_pair(&cert_path, &key_path, cert_sig, key_sig)?;
        Ok(Self {
            cert_path,
            key_path,
            check_interval,
            failure_cooldown,
            state: RwLock::new(State {
                certified,
                cert_sig,
                key_sig,
                last_checked: Instant::now(),
                last_failed: None,
            }),
            reloading: Mutex::new(()),
            reload_attempts: AtomicU64::new(0),
        })
    }

    /// Return the currently active `CertifiedKey`, transparently reloading from
    /// disk when the debounce window has elapsed and either file's metadata
    /// signature changed. Never blocks concurrent callers on disk I/O and
    /// always retains the last-known-good key on transient or corrupt updates.
    pub fn current(&self) -> Arc<CertifiedKey> {
        let now = Instant::now();
        let fallback = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            if now.duration_since(guard.last_checked) < self.check_interval {
                return Arc::clone(&guard.certified);
            }
            Arc::clone(&guard.certified)
        };

        let _reload_guard = match self.reloading.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => return fallback,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        };

        let now = Instant::now();
        let (cur_cert_sig, cur_key_sig, last_failed) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            if now.duration_since(guard.last_checked) < self.check_interval {
                return Arc::clone(&guard.certified);
            }
            (guard.cert_sig, guard.key_sig, guard.last_failed)
        };

        let (Ok(new_cert_sig), Ok(new_key_sig)) = (
            FileSig::read(&self.cert_path),
            FileSig::read(&self.key_path),
        ) else {
            let mut w = self.state.write().unwrap_or_else(|e| e.into_inner());
            w.last_checked = Instant::now();
            return Arc::clone(&w.certified);
        };

        if new_cert_sig == cur_cert_sig && new_key_sig == cur_key_sig {
            let mut w = self.state.write().unwrap_or_else(|e| e.into_inner());
            w.last_checked = Instant::now();
            return Arc::clone(&w.certified);
        }

        if let Some((fail_c, fail_k, fail_at)) = last_failed {
            if fail_c == new_cert_sig
                && fail_k == new_key_sig
                && now.duration_since(fail_at) < self.failure_cooldown
            {
                let mut w = self.state.write().unwrap_or_else(|e| e.into_inner());
                w.last_checked = Instant::now();
                return Arc::clone(&w.certified);
            }
        }

        self.reload_attempts.fetch_add(1, Ordering::Relaxed);
        match load_pair(&self.cert_path, &self.key_path, new_cert_sig, new_key_sig) {
            Ok(new_certified) => {
                let mut w = self.state.write().unwrap_or_else(|e| e.into_inner());
                w.certified = Arc::clone(&new_certified);
                w.cert_sig = new_cert_sig;
                w.key_sig = new_key_sig;
                w.last_checked = Instant::now();
                w.last_failed = None;
                new_certified
            }
            Err(err) => {
                eprintln!(
                    "setjoin-tls: PEM hot-reload failed, retaining previous certificate: {err}"
                );
                let mut w = self.state.write().unwrap_or_else(|e| e.into_inner());
                let failed_at = Instant::now();
                w.last_checked = failed_at;
                w.last_failed = Some((new_cert_sig, new_key_sig, failed_at));
                Arc::clone(&w.certified)
            }
        }
    }

    /// The currently served certificate chain (including any rotated leaf).
    pub fn served_chain(&self) -> Vec<CertificateDer<'static>> {
        self.current().cert.clone()
    }

    /// Number of disk reload attempts performed since startup (diagnostics / tests).
    pub fn reload_attempts(&self) -> u64 {
        self.reload_attempts.load(Ordering::Relaxed)
    }
}

impl rustls::server::ResolvesServerCert for ReloadingPem {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

impl rustls::client::ResolvesClientCert for ReloadingPem {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let key = self.current();
        key.key.choose_scheme(sigschemes).map(|_| key)
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{load_pair, validate_chain_encoding, validate_pem_pair, CertificateDer, FileSig};

    #[test]
    fn tls13_certificate_budget_includes_handshake_and_list_framing() {
        let pair = rcgen::generate_simple_self_signed(["mail.example.test".to_owned()]).unwrap();
        let issuer = pair.cert.der();
        // Only CertifiedKey parses the leaf, so vary its length independently of DER.
        let max_leaf = 65_535 - 8 - 2 * 5 - issuer.len();
        let chain = |len| [CertificateDer::from(vec![0; len]), issuer.clone()];
        assert!(validate_chain_encoding(&chain(max_leaf)).is_ok());
        assert!(validate_chain_encoding(&chain(max_leaf + 1)).is_err());
    }

    #[test]
    fn valid_pair_cannot_be_loaded_under_stale_file_signatures() {
        use std::fs;

        let pair = rcgen::generate_simple_self_signed(["mail.example.test".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!("setjoin-tls-sigs-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        fs::write(&cert, pair.cert.pem()).unwrap();
        fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
        let old_cert = FileSig::read(&cert).unwrap();
        let old_key = FileSig::read(&key).unwrap();

        // Change both lengths between stat and open without invalidating either PEM.
        fs::write(&cert, format!("{}\n", pair.cert.pem())).unwrap();
        fs::write(&key, format!("{}\n", pair.signing_key.serialize_pem())).unwrap();
        let new_cert = FileSig::read(&cert).unwrap();
        let new_key = FileSig::read(&key).unwrap();
        let stale_cert = load_pair(&cert, &key, old_cert, new_key);
        let stale_key = load_pair(&cert, &key, new_cert, old_key);
        let current = load_pair(&cert, &key, new_cert, new_key);
        fs::remove_file(cert).unwrap();
        fs::remove_file(key).unwrap();
        fs::remove_dir(dir).unwrap();

        assert!(stale_cert.is_err());
        assert!(stale_key.is_err());
        assert_eq!(current.unwrap().cert[0], *pair.cert.der());
    }

    #[test]
    fn validate_pem_pair_enforces_the_file_limit_per_input() {
        let pair = rcgen::generate_simple_self_signed(["mail.example.test".to_owned()]).unwrap();
        let padded = |pem: String| {
            let mut bytes = pem.into_bytes();
            bytes.push(b'\n');
            bytes.resize(super::MAX_PEM_BYTES, b' ');
            bytes
        };
        let mut cert = padded(pair.cert.pem());
        let mut key = padded(pair.signing_key.serialize_pem());
        assert!(validate_pem_pair(&cert, &key).is_ok());
        cert.push(b'\n');
        assert!(validate_pem_pair(&cert, &key).is_err());
        cert.pop();
        key.push(b'\n');
        assert!(validate_pem_pair(&cert, &key).is_err());
    }

    #[test]
    fn validate_pem_pair_checks_cert_key_and_matching_pair() {
        let cert_a = rcgen::generate_simple_self_signed(["a.example.test".to_owned()]).unwrap();
        let cert_b = rcgen::generate_simple_self_signed(["b.example.test".to_owned()]).unwrap();
        let pem_a = cert_a.cert.pem();
        let key_a = cert_a.signing_key.serialize_pem();
        let key_b = cert_b.signing_key.serialize_pem();

        assert!(validate_pem_pair(pem_a.as_bytes(), key_a.as_bytes()).is_ok());
        assert!(validate_pem_pair(b"", key_a.as_bytes()).is_err());
        assert!(validate_pem_pair(pem_a.as_bytes(), b"").is_err());
        assert!(validate_pem_pair(b"not a pem", key_a.as_bytes()).is_err());
        assert!(validate_pem_pair(pem_a.as_bytes(), b"not a key").is_err());
        assert!(
            validate_pem_pair(pem_a.as_bytes(), key_b.as_bytes()).is_err(),
            "mismatched cert/key pair must be rejected"
        );
    }
}
