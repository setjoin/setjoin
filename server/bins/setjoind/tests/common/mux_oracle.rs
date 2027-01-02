//! Test the real root mux with a disposable database, optional operator webmail
//! build and a loopback listener that counts unexpected identity requests.
use super::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[path = "../catchall_oracle/assets.rs"]
pub(crate) mod catchall_oracle;
#[path = "../static_assets/reply.rs"]
pub(crate) mod reply;
use reply::Expected;

#[derive(Clone, Copy)]
pub enum Outcome {
    Missing,
    Page,
    Redirect(&'static str),
}

pub type Website = Option<Arc<setjoin_static::website::Website>>;

pub struct MuxCase {
    pub name: &'static str,
    pub method: &'static str,
    pub uri: &'static str,
    /// Send a valid first-party member token for a fixture account.
    pub bearer: bool,
    /// Serve the operator webmail build.
    pub website: bool,
    pub expected: Outcome,
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl MuxCase {
    fn expected(&self, site: Option<&catchall_oracle::Website>) -> Result<Expected, BoxError> {
        Ok(match self.expected {
            Outcome::Missing => {
                let missing = Expected::bytes(
                    404,
                    Some("text/plain; charset=utf-8"),
                    "404 page not found\n",
                );
                if self.method == "HEAD" {
                    missing.into_head()
                } else {
                    missing
                }
            }
            Outcome::Page => {
                let site = site.ok_or("expected an operator website")?;
                let bytes = std::fs::read(site.0.join("index.html"))?;
                let etag = format!("\"sha256-{:x}\"", Sha256::digest(&bytes));
                Expected::bytes(200, Some("text/html; charset=utf-8"), bytes)
                    .cache("no-cache")
                    .with("etag", etag)
                    .with("accept-ranges", "bytes")
                    .with("vary", "Accept-Encoding")
                    .with("last-modified", "Tue, 14 Nov 2023 22:13:20 GMT")
            }
            Outcome::Redirect(url) => {
                let media = Some("text/html; charset=utf-8");
                let reply = match self.method {
                    "GET" => Expected::bytes(
                        307,
                        media,
                        format!("<a href=\"{url}\">Temporary Redirect</a>.\n\n"),
                    ),
                    "HEAD" => Expected::bytes(307, media, vec![]).head(None),
                    _ => Expected::empty(307),
                };
                reply.with("location", url)
            }
        })
    }
}

pub async fn run(
    case: &MuxCase,
    table: &dyn Fn(setjoin_pg::AppPool, Website) -> RouteTable,
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case(case.name).ok_or("missing disposable root mux database")?;
    let owner = db.connect().await?;
    let actor = fixture::account(&owner, "mux-actor").await?;
    let foreign = fixture::account(&owner, "mux-foreign").await?;
    let result = std::panic::AssertUnwindSafe(async {
        let before = fixture::snapshot(&owner, actor.mailbox).await?;
        let other = fixture::snapshot(&owner, foreign.mailbox).await?;
        let floor: i64 = owner.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut alerts = db.listen("admin:alert").await?;
        let mut messages = db.listen(&format!("tag:{}", actor.mailbox)).await?;
        let mut other_messages = db.listen(&format!("tag:{}", foreign.mailbox)).await?;
        observe(case, table, &db, case.bearer.then_some(actor.user)).await?;
        if before != fixture::snapshot(&owner, actor.mailbox).await? || other != fixture::snapshot(&owner, foreign.mailbox).await? {
            return Err("root fallback changed mailbox state".into());
        }
        let users = [actor.user, foreign.user];
        let count: i64 = owner
            .query_one("SELECT count(*) FROM admin_audit_log WHERE id>$1 AND (user_id=ANY($2) OR user_id IS NULL)", &[&floor, &&users[..]])
            .await?
            .get(0);
        if count != 0 || !alerts.drain(&owner).await?.is_empty() || !messages.drain(&owner).await?.is_empty() || !other_messages.drain(&owner).await?.is_empty() {
            return Err("unexpected audit entries or notifications".into());
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &foreign).await?;
    fixture::remove(&owner, &actor).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn observe(
    case: &MuxCase,
    table: &dyn Fn(setjoin_pg::AppPool, Website) -> RouteTable,
    db: &Db,
    user: Option<i64>,
) -> Result<(), BoxError> {
    let site = case
        .website
        .then(|| catchall_oracle::website(case.name))
        .transpose()?;
    let expected = case.expected(site.as_ref())?;
    let website = site
        .as_ref()
        .map(|site| setjoin_static::website::Website::load(&site.0).map(Arc::new))
        .transpose()?;
    let exec = super::patient_exec(db.app_dsn(), 2)?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    let listener = super::fake_upstream(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        async { hyper::Response::new(super::full("unexpected identity request")) }
    })
    .await;
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        table(exec, website),
    )?;
    let gateway = super::with_auth_probe(gateway, Some(listener));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut request = Request::builder()
        .method(case.method)
        .uri(case.uri)
        .header("host", "mail.test")
        .header("x-request-id", case.name);
    if let Some(user) = user {
        request = request.header(
            "authorization",
            format!("Bearer {}", super::recovery_token(user)),
        );
    }
    let request = request.body(super::full(""))?;
    let metrics = Request::get("/_gateway/metrics").body(super::full(""))?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(gateway.serve_until(listener, async {
        let _ = stopped.await;
    }));
    let response = super::send(addr, request).await;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = super::body_bytes_unchecked(response).await;
    let metrics = super::send(addr, metrics).await;
    let metrics_status = metrics.status();
    let metrics = super::body_bytes(metrics).await;
    let _ = stop.send(());
    task.await?;
    if metrics_status != 200 || !setjoin_conformance::active_metrics(std::str::from_utf8(&metrics)?)
    {
        return Err("missing gateway metrics".into());
    }
    if hits.load(Ordering::SeqCst) != 0 {
        return Err("unexpected identity request".into());
    }
    expected.verify(case.name, status, &headers, &bytes)
}
