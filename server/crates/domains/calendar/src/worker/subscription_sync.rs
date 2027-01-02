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
    pub owner: i64,
    pub mailbox: i64,
    /// Opaque claim stamp. A later kick or scheduled poll supersedes it.
    pub claimed_at: String,
    pub url: String,
    pub etag: String,
    pub last_modified: String,
}

pub trait SubscriptionSyncStore: Send + Sync {
    fn claim_due(&self, batch: i32) -> BoxFuture<'_, Result<Vec<DueSubscription>, String>>;

    fn claim_now<'a>(
        &'a self,
        id: i64,
        calendar: i64,
        url: &'a str,
    ) -> BoxFuture<'a, Result<Option<DueSubscription>, String>>;

    fn apply_refresh<'a>(
        &'a self,
        sub: &'a DueSubscription,
        events_json: &'a str,
        etag: &'a [u8],
        last_modified: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>>;

    fn record_status<'a>(
        &'a self,
        sub: &'a DueSubscription,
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
        etag: Option<Vec<u8>>,
        last_modified: Option<Vec<u8>>,
    },
}

enum FetchError {
    CouldNotReach,
    NoEvents(usize),
    Incomplete,
}

impl FetchError {
    fn text(&self) -> String {
        match self {
            Self::CouldNotReach => COULD_NOT_REACH.into(),
            Self::NoEvents(n) => format!("no events could be parsed ({n} errors)"),
            Self::Incomplete => "incomplete calendar — previous snapshot kept".into(),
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
        match self.store.claim_now(subscription, calendar, &url).await {
            Ok(Some(sub)) => self.refresh_one(sub).await,
            Ok(None) => {}
            Err(e) => eprintln!("calendarsync: immediate claim failed: {e}"),
        }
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
                self.record_status_logged(&sub, "error", &e.text()).await;
                return;
            }
        };
        let (events, etag, last_modified) = match fetched {
            Fetched::NotModified => {
                self.record_status_logged(&sub, "ok", "").await;
                return;
            }
            Fetched::Feed {
                events,
                etag,
                last_modified,
            } => (events, etag, last_modified),
        };
        let json = ics::events_to_json(&events);
        if let Err(e) = self
            .store
            .apply_refresh(
                &sub,
                &json,
                etag.as_deref().unwrap_or(&[]),
                last_modified.as_deref().unwrap_or(&[]),
            )
            .await
        {
            eprintln!(
                "calendarsync: refresh reducer failed subscription_id={} error={e}",
                sub.id
            );
            self.record_status_logged(&sub, "error", "sync failed \u{2014} will retry next cycle")
                .await;
        }
    }

    async fn record_status_logged(&self, sub: &DueSubscription, status: &str, message: &str) {
        if let Err(e) = self.store.record_status(sub, status, message).await {
            eprintln!(
                "calendarsync: status bookkeeping failed subscription_id={}: {e}",
                sub.id
            );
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
                304 if hop == 0 && (!etag.is_empty() || !last_modified.is_empty()) => {
                    return Ok(Fetched::NotModified)
                }
                304 => return Err(FetchError::CouldNotReach),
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
                    current = validated_feed_url(next.as_str()).ok_or(FetchError::CouldNotReach)?;
                }
                200 => {
                    let mut body = Vec::new();
                    while let Some(chunk) = response
                        .chunk()
                        .await
                        .map_err(|_| FetchError::CouldNotReach)?
                    {
                        if chunk.len() > MAX_FETCH_BYTES - body.len() {
                            return Err(FetchError::CouldNotReach);
                        }
                        body.extend_from_slice(&chunk);
                    }
                    let events = parse_feed(&body)?;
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

/// The shared importer tolerates individual component failures. A snapshot
/// cannot: a lost component or EXDATE would delete a resource or undo a move.
fn parse_feed(body: &[u8]) -> Result<Vec<ics::Event>, FetchError> {
    let invalid = || FetchError::NoEvents(1);
    let text = std::str::from_utf8(body).map_err(|_| invalid())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut stack = Vec::<String>::new();
    let (mut started, mut components, mut exclusions) = (false, 0, 0);
    let (mut uid, mut rule) = (false, false);
    let mut lines = text.lines().peekable();
    while let Some(raw) = lines.next() {
        if raw.is_empty() {
            continue;
        }
        let mut line = std::borrow::Cow::Borrowed(raw);
        while let Some(continuation) = lines.next_if(|line| line.starts_with([' ', '\t'])) {
            // Match ics::unfold. Only the first ASCII byte marks the fold.
            line.to_mut().push_str(&continuation[1..]);
        }
        let (head, value) = line.split_once(':').ok_or_else(invalid)?;
        let name = head.split(';').next().ok_or_else(invalid)?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(invalid());
        }
        let parent = stack.last().map(String::as_str);
        match head {
            "BEGIN" => {
                match (parent, value) {
                    (None, "VCALENDAR") if !started => started = true,
                    (Some("VCALENDAR"), "VEVENT" | "VTODO" | "VJOURNAL") => {
                        components += 1;
                        uid = false;
                        rule = false;
                    }
                    (Some("VCALENDAR"), "VTIMEZONE")
                    | (Some("VTIMEZONE"), "STANDARD" | "DAYLIGHT")
                    | (Some("VEVENT" | "VTODO"), "VALARM") => {}
                    _ => return Err(invalid()),
                }
                stack.push(value.to_owned());
            }
            "END" => {
                if stack.pop().as_deref() != Some(value) {
                    return Err(invalid());
                }
            }
            _ if parent.is_none()
                || name.eq_ignore_ascii_case("begin")
                || name.eq_ignore_ascii_case("end") =>
            {
                return Err(invalid())
            }
            _ if parent == Some("VCALENDAR") => {
                // A dropped component marker must not turn its body into
                // calendar metadata and an apparently empty replacement.
                if (name.eq_ignore_ascii_case("VERSION") && value != "2.0")
                    || [
                        "DTSTART",
                        "DTEND",
                        "DUE",
                        "RRULE",
                        "RDATE",
                        "EXDATE",
                        "RECURRENCE-ID",
                    ]
                    .iter()
                    .any(|key| name.eq_ignore_ascii_case(key))
                {
                    return Err(invalid());
                }
            }
            _ if matches!(parent, Some("VEVENT" | "VTODO" | "VJOURNAL")) => {
                if name.eq_ignore_ascii_case("UID") {
                    if uid {
                        return Err(invalid());
                    }
                    uid = true;
                } else if name.eq_ignore_ascii_case("RRULE") {
                    if rule || value.trim().is_empty() {
                        return Err(invalid());
                    }
                    rule = true;
                } else if name.eq_ignore_ascii_case("EXDATE") {
                    exclusions += value.split(',').count();
                }
            }
            _ => {}
        }
    }
    if !started || !stack.is_empty() {
        return Err(invalid());
    }
    let (events, errors) = ics::split_and_parse(text.as_bytes());
    if errors != 0 {
        return Err(if events.is_empty() {
            FetchError::NoEvents(errors)
        } else {
            FetchError::Incomplete
        });
    }
    let mut parsed_components = events.len();
    let mut parsed_exclusions = 0;
    for event in &events {
        if let Some(detached) = &event.detached {
            parsed_components += detached.len();
            parsed_exclusions += event.exdates.len();
        }
    }
    if components != parsed_components || exclusions != parsed_exclusions {
        return Err(invalid());
    }
    Ok(events)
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

/// Subscription creation and resolved redirects must admit the same feed URLs.
pub(crate) fn validated_feed_url(raw: &str) -> Option<String> {
    let feed = normalize_webcal(raw);
    setjoin_authz::ssrf::valid_url(&feed).then_some(feed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_urls_preserve_http_and_upgrade_both_webcal_schemes() {
        for (scheme, expected) in [
            ("http", "http"),
            ("https", "https"),
            ("webcal", "https"),
            ("webcals", "https"),
        ] {
            let feed = "calendar.example.test/team%20events.ics?view=week";
            assert_eq!(
                validated_feed_url(&format!("{scheme}://{feed}")),
                Some(format!("{expected}://{feed}"))
            );
        }
    }

    #[test]
    fn subscription_urls_reject_blocked_literals_after_webcal_normalization() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let loopback = Ipv4Addr::LOCALHOST;
        for host in [
            loopback.to_string(),
            format!("[{}]", Ipv6Addr::LOCALHOST),
            format!("[{}]", loopback.to_ipv6_mapped()),
        ] {
            for scheme in ["http", "https", "webcal", "webcals"] {
                let raw = format!("{scheme}://{host}/calendar.ics");
                assert_eq!(validated_feed_url(&raw), None, "{raw}");
            }
        }
    }

    #[test]
    fn subscription_urls_reject_non_http_schemes_and_malformed_feeds() {
        for raw in [
            "ftp://calendar.example.test/team.ics",
            "file:///team.ics",
            "webcal://",
            "webcals://calendar.example.test/bad%zz.ics",
            "https://calendar.example.test/team\n.ics",
        ] {
            assert_eq!(validated_feed_url(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn subscription_unfolds_one_marker_and_checks_roles_before_projection() {
        let body = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:one\r\n\
            DTSTART:20260701T090000Z\r\nSUMMARY:Team\r\n  meeting\r\n\
            ATTENDEE:mailto:guest@example.test\r\n\
            ATTENDEE;ROLE=NON-\r\n\tPARTICIPANT:mailto:room@example.test\r\n\
            END:VEVENT\r\nEND:VCALENDAR\r\n";
        let events = parse_feed(body.as_bytes()).map_err(|e| e.text()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].title, "Team meeting");
        assert_eq!(events[0].attendees[0]["role"], "required");
        assert_eq!(events[0].attendees[1]["role"], "resource");
        let json = ics::events_to_json(&events);
        assert!(!json.contains("attendees") && !json.contains("@example.test"));
        for bad in [
            body.replace("VERSION:2.0", "VERSION:2.\r\n  0"),
            body.replace("\tPARTICIPANT", "\t PARTICIPANT"),
            body.replace("ATTENDEE:", "ATTENDEE;ROLE=ORGANIZER:"),
        ] {
            assert!(parse_feed(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_complete_snapshots_can_replace_a_calendar() {
        let wrap =
            |body: &str| format!("\u{feff}BEGIN:VCALENDAR\nVERSION:2.0\n{body}END:VCALENDAR\n");
        assert!(parse_feed(wrap("").as_bytes()).is_ok_and(|rows| rows.is_empty()));
        for broken in [
            "BEGIN:VEVENT\nUID:unfinished\n",
            "BEGIN:VEVENT\nUID:one\nUID:two\nEND:VEVENT\n",
            "BEGIN:VEVENT\nUID:one\nBEGIN:VEVENT\nUID:two\nEND:VEVENT\nEND:VEVENT\n",
            "BEGIN:VEVENT\nUID:one\nEND:VEVENT\nBEGIN:VEVENT\nSUMMARY:no uid\nEND:VEVENT\n",
            "BEGIN:VEVENT\nUID:one\nRRULE:FREQ=DAILY\nEXDATE:20260701T090000Z,\n broken\nEND:VEVENT\n",
            "BEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20260701T090000Z\nEND:VEVENT\n",
            "BEGIN:VEVENT\nUID:one\nRDATE:20260701T090000Z\nEND:VEVENT\nBEGIN:VEVENT\nUID:one\nRECURRENCE-ID:20260701T090000Z\nSTATUS:CANCELLED\nEND:VEVENT\n",
            "DTSTART:20260701T090000Z\n",
            "UID:task\ndue;VALUE=DATE:20260701\n",
            "UID:series\nRDATE:20260701T090000Z\n",
            "BEGIN:VEEVENT\nUID:typo\nEND:VEEVENT\n",
            "END:VCALENDAR\nBEGIN:VCALENDAR\n",
            "<html>not an empty calendar</html>\n",
        ] {
            assert!(parse_feed(wrap(broken).as_bytes()).is_err(), "{broken:?}");
        }
    }
}
