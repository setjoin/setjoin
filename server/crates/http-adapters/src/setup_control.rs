//! The unix setup control socket (#305): `POST /setup/preflight` and `POST /setup/restore`,
//! gated by the one-time `X-Setup-Token`, exactly as frozen Go's `startSetupControlSocket`.
//! The socket is born 0700 (umask) and chmod 0600, its directory is held to 0750, and the public
//! mux never registers these routes. Rust starts it only with `RUST_WORKERS_ON=setup-control`
//! plus `GO_WORKERS_OFF=setup-control`.
use bytes::Bytes;
use http_body_util::Full;
use hyper::{body::Incoming, Request, Response};
use setjoin_backup::{restore, store::Store};
use setjoin_pg::WorkerPool;
use setjoin_platform::setup_control::{BoxFuture, SetupControlRunner, SetupControlStore};
pub use setjoin_platform::setup_control::{DEFAULT_SOCKET, NAME};
use std::{
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::net::UnixListener;

pub struct Control {
    pub pool: WorkerPool,
    /// The primary blob store restore writes to; `None` answers 503 like Go's nil driver.
    pub primary: Option<Store>,
    pub token: String,
}

struct GatewaySetupControlStore<'a>(&'a WorkerPool);

impl SetupControlStore for GatewaySetupControlStore<'_> {
    fn user_count(&self) -> BoxFuture<'_, Result<i64, String>> {
        Box::pin(async move { restore::user_count(self.0).await })
    }
    fn domain_count(&self) -> BoxFuture<'_, i64> {
        Box::pin(async move { restore::domain_count(self.0).await.unwrap_or(0) })
    }
    fn start_job<'a>(&'a self, kind: &'a str) -> BoxFuture<'a, Result<i64, String>> {
        Box::pin(async move { restore::start_job(self.0, kind).await })
    }
    fn restore_config<'a>(&'a self, backup: &'a Store) -> BoxFuture<'a, Result<i64, String>> {
        Box::pin(async move { restore::restore_config(self.0, backup).await })
    }
    fn resolve_blob_target_key<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async move {
            if !restore::valid_hash(hash) {
                return format!("blobs/{hash}");
            }
            match self.0.begin_repeatable_read_only().await {
                Ok(mut tx) => {
                    let res = tx
                        .query(
                            "SELECT minio_ref FROM public.blobs WHERE sha256 = $1",
                            &[(&hash, setjoin_pg::Type::TEXT)],
                        )
                        .await;
                    match res {
                        Ok(rows) => {
                            if let Err(e) = tx.commit().await {
                                eprintln!("setup-control: source_key commit failed: {}", e.message);
                            }
                            rows.first()
                                .and_then(|r| r.try_get::<_, String>(0).ok())
                                .map(|mref| {
                                    setjoin_backup::worker::resolve_primary_source_key(hash, &mref)
                                })
                                .unwrap_or_else(|| format!("blobs/{hash}"))
                        }
                        Err(_) => {
                            let _ = tx.rollback().await;
                            format!("blobs/{hash}")
                        }
                    }
                }
                Err(_) => format!("blobs/{hash}"),
            }
        })
    }
    fn finish_job<'a>(
        &'a self,
        job: i64,
        outcome: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { restore::finish_job(self.0, job, outcome).await })
    }
}

impl Control {
    pub async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        SetupControlRunner::new(
            &GatewaySetupControlStore(&self.pool),
            self.primary.as_ref(),
            &self.token,
        )
        .handle(req)
        .await
    }
}

/// Go's `storage.NewDriver` for `cfg.S3*` (primary store of the setup handler).
pub fn primary_from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Store, String> {
    let value = |name: &str, legacy: &str, default: &str| {
        get(name)
            .filter(|s| !s.is_empty())
            .or_else(|| get(legacy).filter(|s| !s.is_empty()))
            .unwrap_or_else(|| default.into())
    };
    let secure = match value("S3_SECURE", "MINIO_SECURE", "false").as_str() {
        "true" | "True" | "TRUE" | "1" | "t" | "T" => true,
        "false" | "False" | "FALSE" | "0" | "f" | "F" => false,
        _ => return Err("S3_SECURE must be a boolean".into()),
    };
    let endpoint = value("S3_ENDPOINT", "MINIO_ENDPOINT", "127.0.0.1:9000");
    let endpoint = if endpoint.contains("://") {
        endpoint
    } else {
        format!(
            "{}://{}",
            if secure { "https" } else { "http" },
            endpoint.trim()
        )
    };
    Store::driver(
        "s3",
        &endpoint,
        "",
        &value("S3_BUCKET", "MINIO_BUCKET", "mailblobs"),
        &value("S3_ACCESS_KEY", "MINIO_ACCESS_KEY", ""),
        &value("S3_SECRET_KEY", "MINIO_SECRET_KEY", ""),
    )
}

/// Go's bind sequence for the socket; returns the listener or Go's error text.
pub fn bind(socket: &Path) -> Result<UnixListener, String> {
    if !socket.is_absolute() {
        return Err("setup control socket must be an absolute path".into());
    }
    let dir = socket.parent().unwrap_or(Path::new("/"));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)
            .map_err(|e| format!("create setup control directory: {e}"))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        let perm = meta.permissions().mode() & 0o777;
        if meta.is_dir() && perm & 0o027 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
                .map_err(|e| format!("tighten setup control directory permissions: {e}"))?;
            eprintln!(
                "setjoin-gateway: tightened setup control directory permissions dir={} old={perm}",
                dir.display()
            );
        }
    }
    match std::fs::symlink_metadata(socket) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err("setup control path exists and is not a socket".into());
            }
            if std::os::unix::net::UnixStream::connect(socket).is_ok() {
                return Err("setup control socket is already active".into());
            }
            std::fs::remove_file(socket)
                .map_err(|e| format!("remove stale setup control socket: {e}"))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect setup control socket: {e}")),
    }
    // Born 0700 so no local process connects between listen(2) and the chmod (CWE-368).
    let old = unsafe { libc::umask(0o077) };
    let listener = std::os::unix::net::UnixListener::bind(socket);
    unsafe { libc::umask(old) };
    let listener = listener.map_err(|e| format!("listen on setup control socket: {e}"))?;
    if let Err(e) = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(socket);
        return Err(format!("secure setup control socket: {e}"));
    }
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    UnixListener::from_std(listener).map_err(|e| e.to_string())
}

/// Serve until `stop` resolves, then remove the socket (as Go's shutdown goroutine does).
pub async fn serve(
    listener: UnixListener,
    path: PathBuf,
    control: Arc<Control>,
    stop: impl std::future::Future<Output = ()>,
) {
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioIo, TokioTimer};
    tokio::pin!(stop);
    loop {
        let accepted = tokio::select! {biased; () = &mut stop => break, r = listener.accept() => r};
        let Ok((stream, _)) = accepted else { continue };
        let control = control.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let control = control.clone();
                async move { Ok::<_, std::convert::Infallible>(control.handle(req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
    drop(listener);
    let _ = std::fs::remove_file(path);
}
