//! Calendar subscription sync worker (#684).
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use setjoin_calendar_format as ics;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const TICK: Duration = Duration::from_secs(15 * 60);
pub const JITTER_MAX: Duration = Duration::from_secs(3 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FETCH_BYTES: usize = 5 << 20;
const MAX_REDIRECTS: usize = 5;
pub const BATCH: i32 = 20;
const COULD_NOT_REACH: &str = "couldn't reach that URL";

pub trait SubscriptionKick: Send + Sync + 'static {
    fn kick(&self, subscription: i64, calendar: i64, url: String);
}

#[derive(Clone)]
pub struct DueSubscription {
    pub id: i64,
    pub calendar: i64,
    pub url: String,
    pub etag: String,
    pub last_modified: String,
}

pub trait SubscriptionSyncStore: Send + Sync {
    fn claim_due(&self, batch: i32) -> BoxFuture<'_, Result<Vec<DueSubscription>, String>>;

    #[allow(clippy::too_many_arguments)]
    fn apply_refresh<'a>(
        &'a self,
        id: i64,
        calendar: i64,
        events_json: &'a str,
        status: &'a str,
        message: &'a str,
        etag: &'a [u8],
        last_modified: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>>;

    fn record_status<'a>(
        &'a self,
        id: i64,
        status: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| !setjoin_authz::ssrf::blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err("URL is not allowed (must be http/https to a public host)".into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

enum Fetched {
    NotModified,
    Feed {
        events: Vec<ics::Event>,
        parse_errors: usize,
        etag: Option<Vec<u8>>,
        last_modified: Option<Vec<u8>>,
    },
}

enum FetchError {
    CouldNotReach,
    NoEvents(usize),
}

impl FetchError {
    fn text(&self) -> String {
        match self {
            Self::CouldNotReach => COULD_NOT_REACH.into(),
            Self::NoEvents(n) => format!("no events could be parsed ({n} errors)"),
        }
    }
}

pub struct SubscriptionSyncRunner {
    store: Arc<dyn SubscriptionSyncStore>,
    client: reqwest::Client,
    guard_literal_ips: bool,
}

impl SubscriptionSyncRunner {
    pub fn new(store: Arc<dyn SubscriptionSyncStore>) -> Result<Self, reqwest::Error> {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicOnly))
            .connect_timeout(Duration::from_secs(10))
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self {
            store,
            client,
            guard_literal_ips: true,
        })
    }

    pub fn unguarded_for_tests(
        store: Arc<dyn SubscriptionSyncStore>,
    ) -> Result<Self, reqwest::Error> {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self {
            store,
            client,
            guard_literal_ips: false,
        })
    }

    pub async fn tick(&self) {
        let due = match self.store.claim_due(BATCH).await {
            Ok(due) => due,
            Err(e) => {
                eprintln!("calendarsync: claim failed: {e}");
                return;
            }
        };
        for sub in due {
            self.refresh_one(sub).await;
        }
    }

    pub async fn refresh_now(&self, subscription: i64, calendar: i64, url: String) {
        self.refresh_one(DueSubscription {
            id: subscription,
            calendar,
            url,
            etag: String::new(),
            last_modified: String::new(),
        })
        .await;
    }

    async fn refresh_one(&self, sub: DueSubscription) {
        let fetched = match tokio::time::timeout(
            FETCH_TIMEOUT,
            self.fetch(&sub.url, &sub.etag, &sub.last_modified),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(FetchError::CouldNotReach),
        };
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err(e) => {
                self.record_status_logged(sub.id, "error", &e.text()).await;
                return;
            }
        };
        let (events, parse_errors, etag, last_modified) = match fetched {
            Fetched::NotModified => {
                self.record_status_logged(sub.id, "ok", "").await;
                return;
            }
            Fetched::Feed {
                events,
                parse_errors,
                etag,
                last_modified,
            } => (events, parse_errors, etag, last_modified),
        };
        let json = ics::events_to_json(&events);
        let (status, message) = if parse_errors > 0 {
            (
                "partial",
                format!(
                    "{} of {} events synced",
                    events.len(),
                    events.len() + parse_errors
                ),
            )
        } else {
            ("ok", String::new())
        };
        if let Err(e) = self
            .store
            .apply_refresh(
                sub.id,
                sub.calendar,
                &json,
                status,
                &message,
                etag.as_deref().unwrap_or(&[]),
                last_modified.as_deref().unwrap_or(&[]),
            )
            .await
        {
            eprintln!(
                "calendarsync: refresh reducer failed subscription_id={} error={e}",
                sub.id
            );
            self.record_status_logged(
                sub.id,
                "error",
                "sync failed \u{2014} will retry next cycle",
            )
            .await;
        }
    }

    async fn record_status_logged(&self, id: i64, status: &str, message: &str) {
        if let Err(e) = self.store.record_status(id, status, message).await {
            eprintln!("calendarsync: status bookkeeping failed subscription_id={id}: {e}");
        }
    }

    fn refused(&self, url: &reqwest::Url) -> bool {
        self.guard_literal_ips
            && match url.host() {
                Some(url::Host::Ipv4(ip)) => setjoin_authz::ssrf::blocked(IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => setjoin_authz::ssrf::blocked(IpAddr::V6(ip)),
                _ => false,
            }
    }

    async fn fetch(
        &self,
        raw: &str,
        etag: &str,
        last_modified: &str,
    ) -> Result<Fetched, FetchError> {
        let mut current = normalize_webcal(raw);
        for hop in 0..=MAX_REDIRECTS {
            let url = reqwest::Url::parse(&current).map_err(|_| FetchError::CouldNotReach)?;
            if self.refused(&url) {
                return Err(FetchError::CouldNotReach);
            }
            let mut request = self
                .client
                .get(url)
                .header("Accept", "text/calendar, */*")
                .header("User-Agent", "setjoin-calendarsync/1");
            if hop == 0 {
                if !etag.is_empty() {
                    request = request.header("If-None-Match", etag);
                }
                if !last_modified.is_empty() {
                    request = request.header("If-Modified-Since", last_modified);
                }
            }
            let mut response = request
                .send()
                .await
                .map_err(|_| FetchError::CouldNotReach)?;
            let status = response.status().as_u16();
            match status {
                304 => return Ok(Fetched::NotModified),
                300..=399 => {
                    let location = response
                        .headers()
                        .get("location")
                        .map(|v| v.as_bytes().to_vec())
                        .unwrap_or_default();
                    if location.is_empty() {
                        return Err(FetchError::CouldNotReach);
                    }
                    let location =
                        String::from_utf8(location).map_err(|_| FetchError::CouldNotReach)?;
                    let base =
                        reqwest::Url::parse(&current).map_err(|_| FetchError::CouldNotReach)?;
                    let next = base
                        .join(&location)
                        .map_err(|_| FetchError::CouldNotReach)?;
                    let next = normalize_webcal(next.as_str());
                    if !setjoin_authz::ssrf::valid_url(&next) {
                        return Err(FetchError::CouldNotReach);
                    }
                    current = next;
                }
                200 => {
                    let mut body = Vec::new();
                    while let Some(chunk) = response
                        .chunk()
                        .await
                        .map_err(|_| FetchError::CouldNotReach)?
                    {
                        body.extend_from_slice(&chunk);
                        if body.len() > MAX_FETCH_BYTES {
                            return Err(FetchError::CouldNotReach);
                        }
                    }
                    let calendar = complete_feed(&body).ok_or(FetchError::NoEvents(1))?;
                    let (events, parse_errors) = ics::split_and_parse(calendar.as_bytes());
                    if events.is_empty() && parse_errors > 0 {
                        return Err(FetchError::NoEvents(parse_errors));
                    }
                    let validator = |name: &str| {
                        response
                            .headers()
                            .get(name)
                            .map(|v| v.as_bytes().to_vec())
                            .filter(|v| valid_validator(v))
                            .filter(|v| !v.is_empty())
                    };
                    return Ok(Fetched::Feed {
                        events,
                        parse_errors,
                        etag: validator("etag"),
                        last_modified: validator("last-modified"),
                    });
                }
                _ => return Err(FetchError::CouldNotReach),
            }
        }
        Err(FetchError::CouldNotReach)
    }

    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        loop {
            let jitter = rand_jitter();
            tokio::select! {biased; _ = &mut stop => return, _ = tokio::time::sleep(TICK + jitter) => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }
}

fn rand_jitter() -> Duration {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    Duration::from_nanos(u64::from_le_bytes(b) % JITTER_MAX.as_nanos() as u64)
}

/// Refresh replaces the previous snapshot, so an empty event list is meaningful
/// only inside a complete calendar. A partial document may contain valid events.
fn complete_feed(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut stack = Vec::new();
    let mut found = false;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if stack.is_empty() {
            if line != "BEGIN:VCALENDAR" {
                return None;
            }
            found = true;
            stack.push("VCALENDAR");
        } else if let Some(kind) = line.strip_prefix("BEGIN:") {
            if kind.is_empty() || kind == "VCALENDAR" {
                return None;
            }
            stack.push(kind);
        } else if let Some(kind) = line.strip_prefix("END:") {
            if stack.pop() != Some(kind) {
                return None;
            }
        }
    }
    (found && stack.is_empty()).then_some(text)
}

pub fn valid_validator(value: &[u8]) -> bool {
    value
        .iter()
        .all(|b| !(*b < b' ' || *b == 0x7f) || *b == b' ' || *b == b'\t')
}

pub fn normalize_webcal(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("webcal://") {
        format!("https://{rest}")
    } else if let Some(rest) = raw.strip_prefix("webcals://") {
        format!("https://{rest}")
    } else {
        raw.to_owned()
    }
}
