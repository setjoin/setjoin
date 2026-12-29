//! Frozen Graph/OAuth source session (#446). No Microsoft SDK is required at runtime.
use super::{
    ews::{bounded, empty},
    microsoft::{mail_state, validate_id, validate_mail, Folder, FolderTree, MAX_FOLDERS},
    Batch, Change, Checkpoint, ItemKind, SourceItem,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use jiff::{
    civil::{Date, DateTime},
    tz::TimeZone,
};
use serde_json::{json, Value};
use setjoin_contracts::json::parse_json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::{Duration, Instant},
};

pub type M365Config = setjoin_mailboxes::migration::M365;
const MAIL_FIELDS: &str =
    "id,changeKey,parentFolderId,isRead,flag,categories,receivedDateTime,sentDateTime";
const EVENT_FIELDS: &str = "id,changeKey,subject,iCalUId,start,end,body,location,isCancelled,isAllDay,type,recurrence,originalStartTimeZone";

// /events and China /contacts are listings. Their continuation URLs are valid
// only within this scan. The checkpoint reducer stores a string, so keep a
// distinct local snapshot format that can never be used as a request URL.
const MAX_SNAPSHOT_BYTES: usize = 16 << 20;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    collection: String,
    versions: BTreeMap<String, String>,
}

#[derive(Default)]
struct Scan {
    missing: BTreeSet<String>,
    pages: HashSet<[u8; 32]>,
}

impl Scan {
    fn check_delta_next(&mut self, current: &str, next: &str) -> Result<(), String> {
        let candidate: [u8; 32] = Sha256::digest(next).into();
        if next == current || self.pages.contains(&candidate) || self.pages.len() >= 100_000 {
            return Err("invalid Graph delta continuation".into());
        }
        self.pages.insert(Sha256::digest(current).into());
        Ok(())
    }
}

impl Snapshot {
    fn begin_page(&self, scan: &mut Scan, link: &str) -> Result<(), String> {
        // Only the initial URL is ours. Graph may switch to users('id') on a pinned nextLink.
        if link.len() > 16 * 1024
            || (scan.pages.is_empty()
                && !link
                    .strip_prefix(self.collection.as_str())
                    .is_some_and(|q| q.starts_with('?')))
            || scan.pages.len() >= 100_000
            || !scan.pages.insert(Sha256::digest(link.as_bytes()).into())
        {
            return Err("invalid Graph listing continuation, cycle or page limit".into());
        }
        if scan.pages.len() == 1 {
            scan.missing = self.versions.keys().cloned().collect();
        }
        Ok(())
    }

    fn checkpoint(&self) -> Result<String, String> {
        let value = serde_json::to_string(self).map_err(|_| "invalid Graph inventory")?;
        if value.len() > MAX_SNAPSHOT_BYTES {
            return Err("Graph inventory exceeds checkpoint limit".into());
        }
        Ok(value)
    }

    fn observe(&mut self, scan: &mut Scan, items: &[SourceItem]) -> Result<(), String> {
        if items.iter().any(|item| item.change == Change::Delete) {
            return Err("unexpected removal in Graph listing".into());
        }
        for item in items {
            scan.missing.remove(&item.object_id);
            self.versions
                .insert(item.object_id.clone(), item.version.clone());
        }
        Ok(())
    }

    fn confirmed_delete(&mut self, kind: ItemKind, id: String) -> Result<SourceItem, String> {
        let mut item = empty(kind);
        item.version = self
            .versions
            .remove(&id)
            .ok_or("unknown Graph inventory item")?;
        item.object_id = id;
        item.change = Change::Delete;
        Ok(item)
    }
}

pub struct M365Connector {
    cfg: M365Config,
    client: reqwest::Client,
    token: Option<(String, Instant)>,
    links: BTreeMap<String, String>,
    snapshots: BTreeMap<String, Snapshot>,
    scan: Scan,
    folders: BTreeMap<String, Folder>,
    categories: Option<Vec<String>>,
    category: usize,
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}
fn path(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
        .replace("%3A", ":")
        .replace("%40", "@")
        .replace("%26", "&")
        .replace("%3D", "=")
        .replace("%2B", "+")
        .replace("%24", "$")
}
fn form(s: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("", s)
        .finish()
        .trim_start_matches('=')
        .into()
}
impl M365Connector {
    pub fn new(cfg: M365Config) -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self::with_client(cfg, client))
    }
    pub fn with_client(cfg: M365Config, client: reqwest::Client) -> Self {
        Self {
            cfg,
            client,
            token: None,
            links: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            scan: Scan::default(),
            folders: BTreeMap::new(),
            categories: None,
            category: 0,
        }
    }
    fn auth_base(&self) -> &'static str {
        if self.cfg.cloud == "china" {
            "https://login.chinacloudapi.cn"
        } else {
            "https://login.microsoftonline.com"
        }
    }
    fn graph_base(&self) -> &'static str {
        if self.cfg.cloud == "china" {
            "https://microsoftgraph.chinacloudapi.cn"
        } else {
            "https://graph.microsoft.com"
        }
    }
    async fn access_token(&mut self) -> Result<String, String> {
        if let Some((token, until)) = &self.token {
            if *until > Instant::now() + Duration::from_secs(10) {
                return Ok(token.clone());
            }
        }
        let url = format!(
            "{}/{}/oauth2/v2.0/token",
            self.auth_base(),
            self.cfg.tenant_id
        );
        let scope = format!("{}/.default", self.graph_base());
        let mut last = String::new();
        // oauth2/clientcredentials discovers the server's client authentication style.
        for in_body in [false, true] {
            let mut pairs = vec![
                ("grant_type", "client_credentials"),
                ("scope", scope.as_str()),
            ];
            if in_body {
                pairs.extend([
                    ("client_id", self.cfg.client_id.as_str()),
                    ("client_secret", self.cfg.client_secret.as_str()),
                ]);
            }
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish();
            let mut request = self
                .client
                .post(&url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body);
            if !in_body {
                request = request.header(
                    "authorization",
                    format!(
                        "Basic {}",
                        STANDARD.encode(format!(
                            "{}:{}",
                            form(&self.cfg.client_id),
                            form(&self.cfg.client_secret)
                        ))
                    ),
                );
            }
            let response = request.send().await.map_err(|e| e.to_string())?;
            let status = response.status();
            let text = String::from_utf8(
                bounded(response, 1 << 20, "oauth2: token response exceeds limit").await?,
            )
            .map_err(|_| "invalid OAuth response encoding")?;
            if !status.is_success() {
                last = format!(
                    "oauth2: cannot fetch token: {} {}\nResponse: {text}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("")
                );
                continue;
            }
            let v: Value = parse_json(text.as_bytes())
                .map_err(|e| format!("oauth2: cannot parse json: {e}"))?;
            let token = s(&v, "access_token");
            if token.is_empty() {
                return Err("oauth2: server response missing access_token".into());
            }
            let expires = v["expires_in"]
                .as_u64()
                .or_else(|| v["expires_in"].as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(3600);
            self.token = Some((
                token.into(),
                Instant::now() + Duration::from_secs(expires.min(315360000)),
            ));
            return Ok(token.into());
        }
        Err(last)
    }
    pub async fn test_connection(&mut self) -> Result<(), String> {
        let bytes = self
            .get(
                &format!("{}/v1.0/users?$top=1", self.graph_base()),
                "application/json",
                false,
            )
            .await
            .map_err(|e| {
                format!(
                    "graph test connection: {}",
                    e.strip_prefix("Graph token: ")
                        .map(|e| format!("m365 token: {e}"))
                        .unwrap_or(e)
                )
            })?;
        check_users_page(&bytes)
    }
    async fn user(&mut self) -> Result<String, String> {
        if !self.cfg.source_user_id.trim().is_empty() {
            return Ok(self.cfg.source_user_id.trim().into());
        }
        let selector = self.cfg.source_email.trim();
        if selector.is_empty() {
            return Err("M365 source mailbox selector is required".into());
        }
        let url = format!(
            "{}/v1.0/users/{}?$select=id,mail,userPrincipalName",
            self.graph_base(),
            url::form_urlencoded::byte_serialize(selector.as_bytes())
                .collect::<String>()
                .replace('+', "%20")
        );
        let bytes = self
            .get(&url, "application/json", false)
            .await
            .map_err(|e| {
                format!(
                    "resolve M365 source mailbox {}: {e}",
                    super::imap::go_quote(&self.cfg.source_email)
                )
            })?;
        let value: Value = parse_json(&bytes).map_err(|e| e.to_string())?;
        let user = s(&value, "id");
        if user.is_empty() {
            return Err("resolved M365 source mailbox has no immutable user id".into());
        }
        self.cfg.source_user_id = user.into();
        Ok(user.into())
    }
    pub async fn identity(&mut self) -> Result<(String, String), String> {
        let user = self.user().await?;
        let selector = self.cfg.source_email.trim().to_lowercase();
        let selector = if selector.is_empty() {
            &user
        } else {
            &selector
        };
        Ok((
            format!("m365:{user}"),
            super::imap::hex(&Sha256::digest(format!("m365\0{selector}"))),
        ))
    }
    pub fn restore(
        &mut self,
        legacy: &BTreeMap<String, String>,
        durable: &[(String, String, Value)],
    ) -> Result<(), String> {
        let mut links = BTreeMap::new();
        let mut snapshots = BTreeMap::new();
        let mut restore = |scope: &str, value: &str| -> Result<(), String> {
            if scope == "events" || (scope == "contacts" && self.cfg.cloud == "china") {
                if value.starts_with('{') && value.len() <= MAX_SNAPSHOT_BYTES {
                    let snapshot: Snapshot = parse_json(value.as_bytes())
                        .map_err(|_| "invalid Graph inventory checkpoint")?;
                    self.pinned(&snapshot.collection)?;
                    for (id, version) in &snapshot.versions {
                        validate_id(id)?;
                        validate_id(version)?;
                    }
                    snapshots.insert(scope.to_owned(), snapshot);
                } else {
                    // Validate even obsolete last-page and mid-scan links, but
                    // never let one skip the beginning of a fresh listing.
                    self.pinned(value)?;
                    snapshots.remove(scope);
                }
            } else {
                self.pinned(value)?;
                links.insert(scope.to_owned(), value.to_owned());
            }
            Ok(())
        };
        for (scope, link) in legacy {
            if !link.is_empty() {
                restore(scope, link)?;
            }
        }
        for (scope, kind, v) in durable {
            if kind != "m365_delta_link" {
                return Err(format!(
                    "restore source checkpoint {}: kind {} is not \"m365_delta_link\"",
                    super::imap::go_quote(scope),
                    super::imap::go_quote(kind)
                ));
            }
            let value = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                format!(
                    "restore M365 checkpoint {}: invalid delta link",
                    super::imap::go_quote(scope)
                )
            })?;
            restore(scope, value).map_err(|e| {
                format!(
                    "restore M365 checkpoint {}: {e}",
                    super::imap::go_quote(scope)
                )
            })?;
        }
        self.links = links;
        self.snapshots = snapshots;
        self.scan = Scan::default();
        self.categories = None;
        self.category = 0;
        Ok(())
    }
    /// #536 (owner-approved divergence from frozen Go, which sent the bearer token to any
    /// `@odata.nextLink`): every Graph request, continuation and restored delta link must be
    /// https, on the Graph host of the configured cloud, on the default port, without userinfo.
    fn pinned(&self, link: &str) -> Result<(), String> {
        let base = url::Url::parse(self.graph_base()).map_err(|e| e.to_string())?;
        let refuse = |why: &str| {
            Err(format!(
                "refusing Graph link: {why} (links must stay on https://{})",
                base.host_str().unwrap_or_default()
            ))
        };
        let Ok(parsed) = url::Url::parse(link) else {
            return refuse("not an absolute URL");
        };
        if parsed.scheme() != "https" {
            return refuse("scheme is not https");
        }

        if parsed.host_str() != base.host_str() {
            return refuse("host is not the Graph host");
        }
        if parsed.port().is_some() {
            return refuse("port is not the default port");
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return refuse("link carries userinfo");
        }
        if !super::delta_checkpoint::valid_graph_escapes(link) {
            return refuse("invalid percent escape");
        }
        Ok(())
    }
    async fn get(&mut self, url: &str, accept: &str, immutable: bool) -> Result<Vec<u8>, String> {
        self.fetch(url, accept, immutable)
            .await?
            .ok_or_else(|| "Graph returned 404: item not found".into())
    }

    async fn fetch(
        &mut self,
        url: &str,
        accept: &str,
        immutable: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        self.pinned(url)?;
        for attempt in 0..5 {
            let token = self
                .access_token()
                .await
                .map_err(|e| format!("Graph token: {e}"))?;
            let mut req = self
                .client
                .get(url)
                .bearer_auth(token)
                .header("accept", accept);
            if immutable {
                req = req.header("Prefer", "IdType=\"ImmutableId\"");
                if url
                    .split('?')
                    .next()
                    .is_some_and(|path| path.split('/').any(|segment| segment == "events"))
                {
                    req = req.header("Prefer", "outlook.body-content-type=\"text\"");
                }
            }
            let response = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempt == 4 {
                        return Err(e.to_string());
                    }
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                    continue;
                }
            };
            let status = response.status().as_u16();
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|s| s.to_str().ok())
                .map(|s| s.to_owned());
            let max = if accept == "text/plain" {
                50 << 20
            } else {
                64 << 20
            };
            let body = bounded(
                response,
                max,
                &format!("Graph response exceeds {max}-byte limit"),
            )
            .await?;
            if (200..300).contains(&status) {
                return Ok(Some(body));
            }
            if item_not_found(status, &body) {
                return Ok(None);
            }
            if !matches!(status, 429 | 503 | 504) {
                return Err(format!(
                    "Graph returned {status}: {}",
                    String::from_utf8_lossy(&body[..body.len().min(500)]).trim()
                ));
            }
            if attempt == 4 {
                return Err(format!(
                    "Graph retry budget exhausted after status {status}"
                ));
            }
            let delay = delay
                .as_deref()
                .and_then(|s| {
                    s.trim()
                        .parse::<u64>()
                        .ok()
                        .map(Duration::from_secs)
                        .or_else(|| {
                            httpdate::parse_http_date(s).ok().map(|t| {
                                t.duration_since(std::time::SystemTime::now())
                                    .unwrap_or_default()
                            })
                        })
                })
                .unwrap_or(Duration::from_secs(1 << attempt))
                .min(Duration::from_secs(30));
            tokio::time::sleep(delay).await;
        }
        unreachable!()
    }
    async fn discover(&mut self, base: &str, kind: ItemKind) -> Result<Vec<Folder>, String> {
        let (collection, select) = match kind {
            ItemKind::Mail => (
                "mailFolders",
                "id,displayName,parentFolderId,childFolderCount",
            ),
            ItemKind::Contact => ("contactFolders", "id,displayName,parentFolderId"),
            ItemKind::Calendar => return Err("unsupported Graph folder type".into()),
        };
        let mut tree = FolderTree::default();
        let mut parent: Option<Folder> = None;
        let mut pages = HashSet::new();
        loop {
            let children = parent
                .as_ref()
                .map(|f| format!("/{}/childFolders", path(&f.id)))
                .unwrap_or_default();
            let mut link = format!("{base}/{collection}{children}?$select={select}&$top=100");
            loop {
                if link.len() > 16 * 1024
                    || pages.len() >= 2 * MAX_FOLDERS
                    || !pages.insert(link.clone())
                {
                    return Err("Graph folder pagination cycle or page limit".into());
                }
                let raw = self.get(&link, "application/json", true).await?;
                let page = graph_page(&raw)?;
                add_folders(&mut tree, parent.as_ref(), kind, &page)?;
                let Some(next) = optional_str(&page, "@odata.nextLink")? else {
                    break;
                };
                self.pinned(next)?;
                link = next.into();
            }
            parent = tree.next_parent();
            if parent.is_none() {
                return Ok(tree.folders);
            }
        }
    }

    async fn initialize(&mut self) -> Result<(), String> {
        let user = self.user().await?;
        validate_id(&user)?;
        let base = format!("{}/v1.0/users/{}", self.graph_base(), path(&user));
        // Rebuild paths on resume. A partially checkpointed job also needs
        // unvisited folders and folders created since the previous session.
        let mut links: BTreeMap<String, String> = BTreeMap::new();
        let mut folders = BTreeMap::new();
        let select = "id,changeKey,displayName,givenName,surname,companyName,jobTitle,businessPhones,mobilePhone,homePhones,emailAddresses";
        if self.cfg.cloud == "china" {
            links.insert(
                "contacts".into(),
                format!("{base}/contacts?$select={select}&$top=100"),
            );
        } else {
            for folder in self.discover(&base, ItemKind::Contact).await? {
                let scope = format!("contacts:{}", folder.id);
                links.insert(
                    scope.clone(),
                    format!(
                        "{base}/contactFolders/{}/contacts/delta?$select={select}&$top=100",
                        path(&folder.id)
                    ),
                );
                folders.insert(scope, folder);
            }
        }
        links.insert(
            "events".into(),
            format!("{base}/events?$select={EVENT_FIELDS}&$top=100"),
        );
        for folder in self.discover(&base, ItemKind::Mail).await? {
            let scope = format!("messages:{}", folder.id);
            links.insert(
                scope.clone(),
                format!(
                    "{base}/mailFolders/{}/messages/delta?$select={MAIL_FIELDS}&$top=100",
                    path(&folder.id)
                ),
            );
            folders.insert(scope, folder);
        }
        for (scope, link) in &mut links {
            if !folders.contains_key(scope) {
                let collection = format!("{base}/{scope}");
                let snapshot = self
                    .snapshots
                    .entry(scope.clone())
                    .or_insert_with(|| Snapshot {
                        collection: collection.clone(),
                        versions: BTreeMap::new(),
                    });
                if snapshot.collection != collection {
                    return Err("Graph inventory mailbox or collection mismatch".into());
                }
            } else if let Some(saved) = self.links.get(scope) {
                *link = saved.clone();
            }
        }
        self.folders = folders;
        self.categories = Some(links.keys().cloned().collect());
        self.links = links;
        Ok(())
    }
    pub async fn next_batch(&mut self) -> Result<Option<Batch>, String> {
        if self.categories.is_none() {
            self.initialize().await?;
        }
        let Some(category) = self
            .categories
            .as_ref()
            .and_then(|c| c.get(self.category))
            .cloned()
        else {
            return Ok(None);
        };
        let Some(link) = self.links.get(&category).cloned() else {
            return self.reconcile_missing(&category).await.map(Some);
        };
        if let Some(snapshot) = self.snapshots.get(&category) {
            snapshot.begin_page(&mut self.scan, &link)?;
        }
        let raw = self
            .get(&link, "application/json", true)
            .await
            .map_err(|e| format!("delta request: {e}"))?;
        let page = graph_page(&raw)?;
        let next = optional_str(&page, "@odata.nextLink")?.unwrap_or_default();
        let delta = optional_str(&page, "@odata.deltaLink")?.unwrap_or_default();
        if !next.is_empty() && (!delta.is_empty() || next == link) {
            return Err("invalid Graph delta continuation".into());
        }
        for link in [next, delta].into_iter().filter(|l| !l.is_empty()) {
            self.pinned(link)
                .map_err(|e| format!("delta response: {e}"))?;
        }
        let mut items = vec![];
        let mut calendar_bytes = 0;
        for v in page["value"].as_array().ok_or("invalid Graph page")? {
            let kind = if category == "events" {
                ItemKind::Calendar
            } else if category == "contacts" {
                ItemKind::Contact
            } else {
                self.folders
                    .get(&category)
                    .ok_or("unknown Graph delta folder")?
                    .kind
            };
            let series;
            let v = if kind == ItemKind::Calendar
                && v.get("@removed").is_none()
                && (s(v, "type") == "seriesMaster" || !v["recurrence"].is_null())
            {
                series = self.series_master(v).await?;
                &series
            } else {
                v
            };
            let mut item = graph_item(v, kind)?;
            // Individual series reads are bounded, as is the assembled page.
            calendar_bytes += item.ics.len();
            if calendar_bytes > 64 << 20 {
                return Err("Graph calendar page exceeds byte limit".into());
            }
            if let Some(folder) = self.folders.get(&category) {
                if optional_str(v, "parentFolderId")?.is_some_and(|id| id != folder.id) {
                    return Err("Graph item folder mismatch".into());
                }
                folder.assign(&mut item)?;
            }
            if kind == ItemKind::Mail && item.change != Change::Delete {
                let user = path(&self.user().await?);
                let url = format!(
                    "{}/v1.0/users/{user}/messages/{}/$value",
                    self.graph_base(),
                    path(&item.object_id)
                );
                item.raw = self.get(&url, "text/plain", true).await.map_err(|e| {
                    format!(
                        "download delta message {}: {e}",
                        super::imap::go_quote(&item.object_id)
                    )
                })?;
                validate_mail(&item.raw)?;
            }
            items.push(item);
        }
        if let Some(snapshot) = self.snapshots.get_mut(&category) {
            snapshot.observe(&mut self.scan, &items)?;
            let checkpoint = snapshot.checkpoint()?;
            if next.is_empty() {
                self.links.remove(&category);
                if self.scan.missing.is_empty() {
                    self.snapshots.remove(&category);
                    self.finish_scan();
                }
            } else {
                self.links.insert(category.clone(), next.into());
            }
            return Ok(Some(batch(&category, items, checkpoint)));
        }
        let checkpoint = if next.is_empty() {
            delta
        } else {
            self.scan.check_delta_next(&link, next)?;
            next
        };
        if checkpoint.is_empty() {
            return Err(format!(
                "M365 delta page {} omitted continuation",
                super::imap::go_quote(&category)
            ));
        }
        self.links.insert(category.clone(), checkpoint.into());
        if !delta.is_empty() {
            self.finish_scan();
        }
        Ok(Some(batch(&category, items, checkpoint.into())))
    }

    // The list response doesn't include the exceptions. Read them against
    // the same immutable master and change key before closing its page.
    async fn series_master(&mut self, listed: &Value) -> Result<Value, String> {
        let id = s(listed, "id");
        validate_id(id)?;
        validate_id(s(listed, "changeKey"))?;
        let user = path(&self.user().await?);
        let url = format!(
            "{}/v1.0/users/{user}/events/{}?$select={EVENT_FIELDS},cancelledOccurrences,exceptionOccurrences&$expand=exceptionOccurrences($select={EVENT_FIELDS},seriesMasterId,originalStart)",
            self.graph_base(), path(id)
        );
        let raw = self.get(&url, "application/json", true).await?;
        let master: Value = parse_json(&raw).map_err(|_| "invalid Graph series master")?;
        if master.get("error").is_some()
            || s(&master, "id") != id
            || master["changeKey"] != listed["changeKey"]
            || s(&master, "type") != "seriesMaster"
            || master.get("exceptionOccurrences@odata.nextLink").is_some()
            || master.get("@odata.nextLink").is_some()
            || !master["exceptionOccurrences"].is_array()
            || !master["cancelledOccurrences"].is_array()
        {
            return Err("incomplete or changed Graph series master".into());
        }
        Ok(master)
    }

    fn finish_scan(&mut self) {
        self.scan = Scan::default();
        self.category += 1;
    }

    // Ordinary pagination isn't a consistent snapshot. A shifted page can
    // omit a live item, so only an explicit item-level Graph 404 can delete it.
    async fn reconcile_missing(&mut self, category: &str) -> Result<Batch, String> {
        let kind = match category {
            "events" => ItemKind::Calendar,
            "contacts" => ItemKind::Contact,
            _ => return Err("missing Graph delta link".into()),
        };
        let mut snapshot = self
            .snapshots
            .remove(category)
            .ok_or("missing Graph inventory")?;
        let mut items = Vec::new();
        while items.len() < 100 {
            let Some(id) = self.scan.missing.pop_first() else {
                break;
            };
            let url = format!("{}/{}?$select=id", snapshot.collection, path(&id));
            if self.fetch(&url, "application/json", true).await?.is_some() {
                return Err("Graph listing omitted a live item, rescan required".into());
            }
            items.push(snapshot.confirmed_delete(kind, id)?);
        }
        let checkpoint = snapshot.checkpoint()?;
        if self.scan.missing.is_empty() {
            self.finish_scan();
        } else {
            self.snapshots.insert(category.into(), snapshot);
        }
        Ok(batch(category, items, checkpoint))
    }
}

fn item_not_found(status: u16, body: &[u8]) -> bool {
    status == 404
        && parse_json::<Value>(body).is_ok_and(|v| {
            v.get("value").is_none() && s(&v["error"], "code") == "ErrorItemNotFound"
        })
}

fn batch(category: &str, items: Vec<SourceItem>, checkpoint: String) -> Batch {
    Batch {
        items,
        checkpoint: Checkpoint::Delta {
            scope: category.into(),
            legacy_scope: category.into(),
            kind: "m365_delta_link",
            value: json!(checkpoint),
            legacy: json!({"delta":{category:checkpoint}}),
        },
    }
}
fn optional_str<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    v.get(key)
        .map(|field| {
            field
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| format!("invalid Graph {key}"))
        })
        .transpose()
}

fn graph_page(raw: &[u8]) -> Result<Value, String> {
    let page: Value = parse_json(raw).map_err(|e| format!("parse Graph page: {e}"))?;
    let values = page["value"]
        .as_array()
        .ok_or("Graph page omitted value array")?;
    if page.get("error").is_some() || values.len() > 100 {
        return Err("invalid or oversized Graph page".into());
    }
    Ok(page)
}

fn check_users_page(raw: &[u8]) -> Result<(), String> {
    let page = graph_page(raw).map_err(|e| format!("graph test connection: {e}"))?;
    let users = page["value"].as_array().ok_or("invalid Graph users page")?;
    match users.as_slice() {
        [] => Err("no users found in tenant — verify permissions".into()),
        [user] => validate_id(s(user, "id")),
        _ => Err("invalid Graph users page".into()),
    }
}

fn add_folders(
    tree: &mut FolderTree,
    parent: Option<&Folder>,
    kind: ItemKind,
    page: &Value,
) -> Result<(), String> {
    for entry in page["value"]
        .as_array()
        .ok_or("invalid Graph folder page")?
    {
        let id = s(entry, "id");
        let parent_id = optional_str(entry, "parentFolderId")?;
        if parent_id == Some(id) || parent.is_some_and(|p| parent_id.is_some_and(|v| v != p.id)) {
            return Err("Graph folder parent mismatch".into());
        }
        // The contactFolder resource has no childFolderCount.
        let children = kind == ItemKind::Contact
            || entry["childFolderCount"]
                .as_u64()
                .ok_or("invalid Graph childFolderCount")?
                > 0;
        tree.add(parent, id, s(entry, "displayName"), Some(kind), children)?;
    }
    Ok(())
}

fn graph_item(v: &Value, kind: ItemKind) -> Result<SourceItem, String> {
    let mut item = empty(kind);
    let id = s(v, "id");
    validate_id(id)?;
    item.object_id = id.into();
    item.version = optional_str(v, "changeKey")?.unwrap_or_default().into();
    if let Some(removed) = v.get("@removed") {
        if !item.version.is_empty() {
            validate_id(&item.version)?;
        }
        if !matches!(s(removed, "reason"), "deleted" | "changed") {
            return Err("invalid Graph removal".into());
        }
        item.change = Change::Delete;
        return Ok(item);
    }
    validate_id(&item.version)?;
    let enriched = match kind {
        ItemKind::Mail => {
            validate_id(s(v, "parentFolderId"))?;
            let is_read = v["isRead"].as_bool().ok_or("invalid Graph isRead")?;
            let flagged = match s(&v["flag"], "flagStatus") {
                "flagged" => true,
                "notFlagged" | "complete" => false,
                _ => return Err("invalid Graph flagStatus".into()),
            };
            let categories = v["categories"]
                .as_array()
                .ok_or("invalid Graph categories")?;
            mail_state(
                &mut item,
                is_read,
                flagged,
                optional_str(v, "receivedDateTime")?,
                optional_str(v, "sentDateTime")?,
                categories
                    .iter()
                    .map(|c| c.as_str().ok_or_else(|| "invalid Graph category".into())),
            )?;
            false
        }
        ItemKind::Calendar => {
            item.ics = event_ics(v)?;
            !v["recurrence"].is_null()
                || v["isCancelled"] == true
                || v["isAllDay"] == true
                || !s(&v["body"], "content").is_empty()
                || !s(&v["location"], "displayName").is_empty()
        }
        ItemKind::Contact => {
            item.vcf = contact_vcf(v);
            !s(v, "companyName").trim().is_empty()
                || !s(v, "mobilePhone").trim().is_empty()
                || v["homePhones"].as_array().is_some_and(|phones| {
                    phones
                        .iter()
                        .any(|p| p.as_str().is_some_and(|s| !s.trim().is_empty()))
                })
        }
    };
    // The operation ledger rejects a changed payload for a previously
    // committed version. Distinguish enriched projections on old jobs.
    if kind == ItemKind::Contact && surname_only(v) {
        item.version = format!("graph-v3:{}", item.version);
        validate_id(&item.version)?;
    } else if enriched {
        item.version = format!("graph-v2:{}", item.version);
        validate_id(&item.version)?;
    }
    Ok(item)
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
        .replace('\r', "")
}
fn weekday(day: &str) -> Result<&'static str, String> {
    match day {
        "sunday" => Ok("SU"),
        "monday" => Ok("MO"),
        "tuesday" => Ok("TU"),
        "wednesday" => Ok("WE"),
        "thursday" => Ok("TH"),
        "friday" => Ok("FR"),
        "saturday" => Ok("SA"),
        _ => Err("invalid Graph recurrence weekday".into()),
    }
}

fn recurrence_rule(recurrence: &Value, zone: &TimeZone, all_day: bool) -> Result<String, String> {
    let pattern = &recurrence["pattern"];
    let range = &recurrence["range"];
    let kind = s(pattern, "type");
    let freq = match kind {
        "daily" => "DAILY",
        "weekly" => "WEEKLY",
        "absoluteMonthly" | "relativeMonthly" => "MONTHLY",
        "absoluteYearly" | "relativeYearly" => "YEARLY",
        _ => return Err("unsupported Graph recurrence pattern".into()),
    };
    let positive = |v: &Value, max: u64| {
        v.as_u64()
            .filter(|n| (1..=max).contains(n))
            .ok_or("invalid Graph recurrence number")
    };
    let interval = positive(&pattern["interval"], i32::MAX as u64)?;
    let mut rule = format!("FREQ={freq};INTERVAL={interval}");
    if freq == "YEARLY" {
        let month = positive(&pattern["month"], 12)?;
        rule.push_str(&format!(";BYMONTH={month}"));
    }
    if kind.starts_with("absolute") {
        let day = positive(&pattern["dayOfMonth"], 31)?;
        rule.push_str(&format!(";BYMONTHDAY={day}"));
    } else if kind == "weekly" || kind.starts_with("relative") {
        let days = pattern["daysOfWeek"]
            .as_array()
            .filter(|days| (1..=7).contains(&days.len()))
            .ok_or("missing Graph recurrence days")?;
        let days = days
            .iter()
            .map(|d| weekday(d.as_str().unwrap_or_default()))
            .collect::<Result<Vec<_>, _>>()?;
        rule.push_str(&format!(";BYDAY={}", days.join(",")));
        if kind == "weekly" {
            let first = pattern["firstDayOfWeek"].as_str().unwrap_or("sunday");
            rule.push_str(&format!(";WKST={}", weekday(first)?));
        } else {
            let index = match s(pattern, "index") {
                "first" => 1,
                "second" => 2,
                "third" => 3,
                "fourth" => 4,
                "last" => -1,
                _ => return Err("invalid Graph recurrence index".into()),
            };
            rule.push_str(&format!(";BYSETPOS={index}"));
        }
    }
    match s(range, "type") {
        "noEnd" => {}
        "numbered" => {
            let count = positive(&range["numberOfOccurrences"], i32::MAX as u64)?;
            rule.push_str(&format!(";COUNT={count}"));
        }
        "endDate" => {
            let date = graph_date(s(range, "endDate"))?;
            if all_day {
                rule.push_str(&format!(";UNTIL={}", date.strftime("%Y%m%d")));
            } else {
                // Graph's end date is inclusive in the recurrence zone.
                let end = zone
                    .to_ambiguous_timestamp(date.at(23, 59, 59, 0))
                    .unambiguous()
                    .map_err(|_| "invalid Graph recurrence end")?;
                rule.push_str(&format!(
                    ";UNTIL={}Z",
                    TimeZone::UTC.to_datetime(end).strftime("%Y%m%dT%H%M%S")
                ));
            }
        }
        _ => return Err("invalid Graph recurrence range".into()),
    }
    Ok(rule)
}

fn graph_date(raw: &str) -> Result<Date, String> {
    raw.parse::<Date>()
        .ok()
        .filter(|d| d.year() > 0 && d.to_string() == raw)
        .ok_or_else(|| "invalid Graph recurrence date".into())
}

fn graph_zone(name: &str) -> Result<TimeZone, String> {
    // Graph returns UTC instants by default, but a series follows the
    // original wall clock. Never silently substitute UTC for an unknown zone.
    let name = match name {
        "UTC" => return Ok(TimeZone::UTC),
        "Pacific Standard Time" => "America/Los_Angeles",
        "Mountain Standard Time" => "America/Denver",
        "Central Standard Time" => "America/Chicago",
        "Eastern Standard Time" => "America/New_York",
        "GMT Standard Time" => "Europe/London",
        "W. Europe Standard Time" => "Europe/Berlin",
        "China Standard Time" => "Asia/Shanghai",
        "Tokyo Standard Time" => "Asia/Tokyo",
        other => other,
    };
    if !name.contains('/')
        || name.split('/').any(|p| {
            p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
    {
        return Err("invalid Graph event timeZone".into());
    }
    TimeZone::get(name)
        .ok()
        .filter(|zone| zone.iana_name().is_some())
        .ok_or_else(|| "unknown Graph event timeZone".into())
}

fn wall_time(v: &Value, zone: &TimeZone) -> Result<DateTime, String> {
    let t = s(v, "dateTime")
        .parse::<DateTime>()
        .map_err(|_| "invalid Graph event dateTime")?;
    let instant = graph_zone(s(v, "timeZone"))?
        .to_ambiguous_timestamp(t)
        .unambiguous()
        .map_err(|_| "ambiguous Graph event dateTime")?;
    let wall = zone.to_datetime(instant);
    if zone.to_ambiguous_timestamp(wall).unambiguous().ok() != Some(instant) {
        return Err("ambiguous Graph local time".into());
    }
    Ok(wall)
}

fn datetime(time: DateTime, zone: &TimeZone, all_day: bool) -> Result<String, String> {
    if all_day {
        if time.time() != jiff::civil::Time::midnight() {
            return Err("invalid Graph all-day boundary".into());
        }
        return Ok(format!(";VALUE=DATE:{}", time.strftime("%Y%m%d")));
    }
    let value = time.strftime("%Y%m%dT%H%M%S");
    match zone.iana_name() {
        Some("UTC") => Ok(format!(":{value}Z")),
        Some(name) => Ok(format!(";TZID={name}:{value}")),
        None => Err("invalid Graph time zone".into()),
    }
}

fn event_lines(
    lines: &mut Vec<String>,
    v: &Value,
    zone: &TimeZone,
    all_day: bool,
) -> Result<DateTime, String> {
    if v["subject"].is_string() {
        lines.push(format!("SUMMARY:{}", escape(s(v, "subject"))));
    }
    let start = wall_time(&v["start"], zone)?;
    let end = wall_time(&v["end"], zone)?;
    let dtstart = datetime(start, zone, all_day)?;
    let dtend = datetime(end, zone, all_day)?;
    if end <= start || dtend == dtstart {
        return Err("invalid Graph event range".into());
    }
    lines.push(format!("DTSTART{dtstart}"));
    lines.push(format!("DTEND{dtend}"));
    if graph_bool(v, "isCancelled")? {
        lines.push("STATUS:CANCELLED".into());
    }
    for (key, field, prop) in [
        ("body", "content", "DESCRIPTION"),
        ("location", "displayName", "LOCATION"),
    ] {
        let value = s(&v[key], field);
        if !value.is_empty() {
            lines.push(format!("{prop}:{}", escape(value)));
        }
    }
    Ok(start)
}

fn graph_bool(v: &Value, key: &str) -> Result<bool, String> {
    match v.get(key) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("invalid Graph {key}")),
    }
}

fn event_ics(v: &Value) -> Result<String, String> {
    let recurring = !v["recurrence"].is_null();
    match s(v, "type") {
        "seriesMaster" if recurring => {}
        "singleInstance" if !recurring => {}
        "" if v.get("type").is_none() => {}
        _ => return Err("invalid or detached Graph event".into()),
    }
    let all_day = graph_bool(v, "isAllDay")?;
    let zone = [
        s(&v["recurrence"]["range"], "recurrenceTimeZone"),
        s(v, "originalStartTimeZone"),
        s(&v["start"], "timeZone"),
    ];
    let zone = if recurring || all_day {
        graph_zone(
            zone.into_iter()
                .find(|name| !name.is_empty())
                .unwrap_or_default(),
        )?
    } else {
        graph_zone(s(&v["start"], "timeZone"))?
    };
    let uid = if s(v, "iCalUId").is_empty() {
        s(v, "id")
    } else {
        s(v, "iCalUId")
    };
    validate_id(uid)?;
    let uid = escape(uid);
    let mut lines = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Mailserver//Migration//EN".into(),
        "BEGIN:VEVENT".into(),
        format!("UID:{uid}"),
    ];
    let start = event_lines(&mut lines, v, &zone, all_day)?;
    if recurring {
        let rule = recurrence_rule(&v["recurrence"], &zone, all_day)?;
        lines.push(format!("RRULE:{rule}"));
        let changes = v["exceptionOccurrences"]
            .as_array()
            .ok_or("missing Graph exceptions")?;
        let cancelled = v["cancelledOccurrences"]
            .as_array()
            .ok_or("missing Graph cancellations")?;
        if changes.len() + cancelled.len() > 4096 {
            return Err("Graph exception limit exceeded".into());
        }
        // A moved instance has its own iCalUId. Bind it to the master's
        // UID and identify the old slot using originalStart, never start.
        for change in changes {
            if s(change, "seriesMasterId") != s(v, "id") || s(change, "type") != "exception" {
                return Err("Graph exception master mismatch".into());
            }
            let original = s(change, "originalStart");
            setjoin_contracts::rfc3339::parse_strict(original)
                .ok_or("invalid Graph originalStart")?;
            let instant = original
                .parse::<jiff::Timestamp>()
                .map_err(|_| "invalid Graph originalStart")?;
            let slot = datetime(zone.to_datetime(instant), &zone, all_day)?;
            lines.extend([
                "END:VEVENT".into(),
                "BEGIN:VEVENT".into(),
                format!("UID:{uid}"),
                format!("RECURRENCE-ID{slot}"),
            ]);
            event_lines(&mut lines, change, &zone, graph_bool(change, "isAllDay")?)?;
        }
        // Graph uses OID.<series identifier>.<original local date>. Keep
        // cancellations as detached components too: the single-event import
        // path discards EXDATE and must never resurrect an occurrence.
        for occurrence in cancelled {
            let (series, date) = occurrence
                .as_str()
                .and_then(|id| id.strip_prefix("OID."))
                .and_then(|id| id.rsplit_once('.'))
                .ok_or("invalid Graph cancelled occurrence")?;
            validate_id(series)?;
            let slot = datetime(graph_date(date)?.to_datetime(start.time()), &zone, all_day)?;
            lines.extend([
                "END:VEVENT".into(),
                "BEGIN:VEVENT".into(),
                format!("UID:{uid}"),
                format!("RECURRENCE-ID{slot}"),
                format!("DTSTART{slot}"),
                "STATUS:CANCELLED".into(),
            ]);
        }
    }
    lines.extend(["END:VEVENT".into(), "END:VCALENDAR".into(), String::new()]);
    let data = lines.join("\r\n");
    if recurring {
        super::ews_series::parse(&data).map_err(|_| "invalid Graph meeting series")?;
    }
    Ok(data)
}

fn surname_only(v: &Value) -> bool {
    v["givenName"].is_null() && !s(v, "surname").trim().is_empty()
}

fn contact_vcf(v: &Value) -> String {
    let mut lines = vec!["BEGIN:VCARD".into(), "VERSION:3.0".into()];
    let uid = s(v, "id");
    if !uid.is_empty() {
        lines.push(format!("UID:{}", escape(uid)));
    }
    if !s(v, "displayName").is_empty() {
        lines.push(format!("FN:{}", escape(s(v, "displayName"))));
    }
    if v["givenName"].is_string() || surname_only(v) {
        lines.push(format!(
            "N:{};{};;;",
            escape(s(v, "surname")),
            escape(s(v, "givenName"))
        ));
    }
    for value in v["emailAddresses"].as_array().into_iter().flatten() {
        if !s(value, "address").is_empty() {
            lines.push(format!("EMAIL:{}", escape(s(value, "address"))));
        }
    }
    for (key, kind) in [("businessPhones", "WORK"), ("homePhones", "HOME")] {
        for value in v[key].as_array().into_iter().flatten() {
            if let Some(phone) = value.as_str().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("TEL;TYPE={kind}:{}", escape(phone)));
            }
        }
    }
    for (key, property) in [("mobilePhone", "TEL;TYPE=CELL"), ("companyName", "ORG")] {
        let value = s(v, key);
        if !value.trim().is_empty() {
            lines.push(format!("{property}:{}", escape(value)));
        }
    }
    if !s(v, "jobTitle").is_empty() {
        lines.push(format!("TITLE:{}", escape(s(v, "jobTitle"))));
    }
    lines.extend(["END:VCARD".into(), String::new()]);
    lines.join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_requires_one_graph_user_with_an_id() -> Result<(), String> {
        check_users_page(br#"{"value":[{"id":"user-1"}]}"#)?;
        for page in [
            r#"{"value":[]}"#,
            r#"{"value":[null]}"#,
            r#"{"value":[{"id":" "}]}"#,
            r#"{"value":[{"id":"user-1"},{"id":"user-2"}]}"#,
            r#"{"value":[{"id":"user-1"}],"error":{}}"#,
        ] {
            assert!(check_users_page(page.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn delta_next_rejects_cycles_before_checkpointing() -> Result<(), String> {
        let mut scan = Scan::default();
        scan.check_delta_next("first", "second")?;
        scan.check_delta_next("first", "second")?;
        assert!(scan.check_delta_next("second", "first").is_err());
        scan.check_delta_next("second", "third")?;
        assert!(scan.check_delta_next("third", "second").is_err());
        scan.check_delta_next("third", "fourth")?;
        Ok(())
    }

    #[test]
    fn listing_accepts_odata_entity_keys_after_the_initial_page() -> Result<(), String> {
        let snapshot = Snapshot {
            collection: "https://graph.microsoft.com/v1.0/users/source/events".into(),
            versions: BTreeMap::new(),
        };
        let first = format!("{}?$top=100", snapshot.collection);
        let next = "https://graph.microsoft.com/v1.0/users('source')/events?$skiptoken=page2";
        let mut scan = Scan::default();
        assert!(snapshot.begin_page(&mut scan, next).is_err());
        snapshot.begin_page(&mut scan, &first)?;
        snapshot.begin_page(&mut scan, next)?;
        assert!(snapshot.begin_page(&mut scan, next).is_err());
        Ok(())
    }

    #[test]
    fn listings_restart_and_reconcile_earlier_pages() -> Result<(), String> {
        for (cloud, scope) in [("global", "events"), ("china", "contacts")] {
            let kind = if scope == "events" {
                ItemKind::Calendar
            } else {
                ItemKind::Contact
            };
            let mut source = M365Connector::new(M365Config {
                client_id: String::new(),
                client_secret: String::new(),
                tenant_id: String::new(),
                cloud: cloud.into(),
                source_email: String::new(),
                source_user_id: "source".into(),
            })?;
            let collection = format!("{}/v1.0/users/source/{scope}", source.graph_base());
            let first = format!("{collection}?$top=100");
            let last = format!("{collection}?$skip=100");
            let legacy = BTreeMap::from([(scope.to_owned(), last.clone())]);
            source.restore(
                &legacy,
                &[(scope.into(), "m365_delta_link".into(), json!(last))],
            )?;
            assert!(!source.links.contains_key(scope));
            assert!(source
                .restore(&BTreeMap::from([(scope.into(), "/relative".into())]), &[])
                .is_err());
            let malformed = format!("{collection}?$skiptoken=page%2");
            assert!(source
                .restore(&BTreeMap::from([(scope.into(), malformed)]), &[])
                .is_err());

            let mut snapshot = Snapshot {
                collection,
                versions: BTreeMap::new(),
            };
            let mut scan = Scan::default();
            let mut items = (0..101)
                .map(|n| {
                    let mut item = empty(kind);
                    item.object_id = format!("item-{n}");
                    item.version = "v1".into();
                    item
                })
                .collect::<Vec<_>>();
            snapshot.begin_page(&mut scan, &first)?;
            snapshot.observe(&mut scan, &items[..100])?;
            snapshot.begin_page(&mut scan, &last)?;
            snapshot.observe(&mut scan, &items[100..])?;
            assert!(snapshot.begin_page(&mut scan, &first).is_err());
            let checkpoint = batch(scope, vec![], snapshot.checkpoint()?).checkpoint;
            let (key, _, cursor_kind, value) = checkpoint.candidate();
            source.restore(&legacy, &[(key, cursor_kind, value)])?;
            assert!(source.links.is_empty());
            let snapshot = source.snapshots.get_mut(scope).ok_or("missing inventory")?;
            assert_eq!(snapshot.versions.len(), 101);
            let mut resumed = Scan::default();
            snapshot.begin_page(&mut resumed, &first)?;
            items[0].version = "v2".into();
            items.remove(1);
            snapshot.observe(&mut resumed, &items)?;
            assert_eq!(snapshot.versions["item-0"], "v2");
            assert_eq!(resumed.missing, BTreeSet::from(["item-1".to_owned()]));
            // Retain an unconfirmed absence across another pause.
            assert_eq!(snapshot.versions["item-1"], "v1");
            let deleted = snapshot.confirmed_delete(kind, "item-1".into())?;
            assert_eq!(deleted.change, Change::Delete);
            assert_eq!(deleted.kind, kind);
            assert_eq!(deleted.version, "v1");
            assert!(!snapshot.versions.contains_key("item-1"));
        }
        Ok(())
    }

    #[test]
    fn listings_reject_delta_removals_before_updating_inventory() -> Result<(), String> {
        for kind in [ItemKind::Calendar, ItemKind::Contact] {
            let mut snapshot = Snapshot {
                collection: "collection".into(),
                versions: BTreeMap::from([("existing".into(), "v1".into())]),
            };
            let mut scan = Scan::default();
            snapshot.begin_page(&mut scan, "collection?$top=100")?;
            let before = snapshot.checkpoint()?;
            let mut first = empty(kind);
            first.object_id = "new".into();
            first.version = "v2".into();
            for reason in ["deleted", "changed"] {
                let row = json!({"id":"existing","@removed":{"reason":reason}});
                let removal = graph_item(&row, kind)?;
                assert_eq!(removal.change, Change::Delete);
                assert!(snapshot
                    .observe(&mut scan, &[first.clone(), removal])
                    .is_err());
                assert_eq!(snapshot.checkpoint()?, before);
                assert_eq!(scan.missing, BTreeSet::from(["existing".to_owned()]));
            }
        }
        Ok(())
    }

    #[test]
    fn only_a_specific_graph_item_error_confirms_an_absence() {
        let missing = br#"{"error":{"code":"ErrorItemNotFound"}}"#;
        assert!(item_not_found(404, missing));
        assert!(!item_not_found(403, missing));
        assert!(!item_not_found(
            404,
            br#"{"error":{"code":"ResourceNotFound"}}"#
        ));
        assert!(!item_not_found(
            404,
            br#"{"error":{"code":"ErrorItemNotFound"},"value":[]}"#
        ));
        assert!(!item_not_found(404, b""));
    }

    #[test]
    fn weekly_meeting_preserves_original_slots_and_details() -> Result<(), String> {
        let mut master = json!({
            "id":"master","changeKey":"v1","iCalUId":"meeting","type":"seriesMaster",
            "subject":"Standup","body":{"content":"Plan\nReview"},"location":{"displayName":"East, 2"},
            "start":{"dateTime":"2026-03-02T09:00:00","timeZone":"UTC"},
            "end":{"dateTime":"2026-03-02T10:00:00","timeZone":"UTC"},
            "recurrence":{"pattern":{"type":"weekly","interval":1,"daysOfWeek":["monday"],"firstDayOfWeek":"monday"},
                "range":{"type":"numbered","numberOfOccurrences":4,"recurrenceTimeZone":"UTC"}},
            "cancelledOccurrences":["OID.master.2026-03-16"],
            "exceptionOccurrences":[{"type":"exception","seriesMasterId":"master","iCalUId":"different",
                "originalStart":"2026-03-09T09:00:00Z","location":{"displayName":"West"},
                "start":{"dateTime":"2026-03-10T11:00:00","timeZone":"UTC"},
                "end":{"dateTime":"2026-03-10T12:00:00","timeZone":"UTC"}}]
        });
        for key in ["body", "location", "isCancelled", "recurrence", "type"] {
            assert!(EVENT_FIELDS.split(',').any(|k| k == key));
        }
        let item = graph_item(&master, ItemKind::Calendar)?;
        let checkpoint = batch("events", vec![], "inventory".into()).checkpoint;
        let series = item
            .meeting_series(&checkpoint)?
            .ok_or("Graph exceptions routed to single-event import")?;
        assert_eq!(
            series.master.rrule,
            "FREQ=WEEKLY;INTERVAL=1;BYDAY=MO;WKST=MO;COUNT=4"
        );
        assert_eq!(series.master.description, "Plan\nReview");
        assert_eq!(series.master.location, "East, 2");
        let first = series.master.start.ok_or("missing master start")?;
        let moved = series.exceptions[&(first + 7 * 86400)]
            .as_ref()
            .ok_or("missing move")?;
        assert_eq!(moved.uid, "meeting");
        assert_eq!(moved.location, "West");
        assert_eq!(moved.start, Some(first + 8 * 86400 + 7200));
        assert!(series.exceptions[&(first + 14 * 86400)].is_none());
        master["exceptionOccurrences"][0]["seriesMasterId"] = json!("other");
        assert!(event_ics(&master).is_err());
        master["exceptionOccurrences"] = json!([]);
        master["cancelledOccurrences"] = json!([]);
        master["isCancelled"] = json!(true);
        assert!(graph_item(&master, ItemKind::Calendar)?
            .meeting_series(&checkpoint)?
            .is_none());
        let event = crate::ics::parse_component(&event_ics(&master)?)?;
        let projected: Value = parse_json(crate::ics::events_to_json(&[event]).as_bytes())
            .map_err(|_| "invalid projected meeting")?;
        assert_eq!(projected[0]["status"], "cancelled");
        assert_eq!(projected[0]["location"], "East, 2");
        assert_eq!(projected[0]["recurrenceRule"], series.master.rrule);
        master["recurrence"]["pattern"]["interval"] = json!(0);
        assert!(event_ics(&master).is_err());
        Ok(())
    }

    #[test]
    fn surname_without_given_name_gets_a_distinct_contact_projection() -> Result<(), String> {
        let contact = json!({"id":"contact","changeKey":"v1",
            "displayName":"Dr Smith","surname":"Smith"});
        let mut enriched = contact.clone();
        enriched["givenName"] = Value::Null;
        enriched["companyName"] = json!("Shop");
        for input in [&contact, &enriched] {
            let item = graph_item(input, ItemKind::Contact)?;
            let card = crate::contacts_vcard::parse(&item.vcf)?;
            assert_eq!(json!(crate::contacts_vcard::last_name(&card.n)), "Smith");
            assert_eq!(item.version, "graph-v3:v1");
        }
        enriched["givenName"] = json!("Alex");
        let item = graph_item(&enriched, ItemKind::Contact)?;
        assert_eq!(item.version, "graph-v2:v1");
        assert!(item.vcf.contains("N:Smith;Alex;;;"));
        Ok(())
    }

    #[test]
    fn contact_without_a_name_keeps_company_and_phones() -> Result<(), String> {
        let contact = json!({"id":"contact","changeKey":"v1","companyName":"Shop, Inc.; East",
            "mobilePhone":"+123","homePhones":["456","","789"]});
        let item = graph_item(&contact, ItemKind::Contact)?;
        let card = crate::contacts_vcard::parse(&item.vcf)?;
        assert_eq!(card.uid, "contact");
        assert_eq!(card.org, "Shop, Inc.; East");
        assert_eq!(
            card.phones
                .iter()
                .map(|p| (p.kind.as_str(), p.value.as_str()))
                .collect::<Vec<_>>(),
            [("home", "456"), ("home", "789"), ("cell", "+123")]
        );
        Ok(())
    }

    fn folder(id: &str, name: &str, children: u32) -> Value {
        json!({"value":[{"id":id,"displayName":name,"childFolderCount":children}]})
    }

    fn mail() -> Value {
        json!({
            "id":"mail-id","parentFolderId":"child","changeKey":"key",
            "isRead":true,"flag":{"flagStatus":"flagged"},
            "categories":["Blue","R&D"],
            "receivedDateTime":"2025-04-01T00:01:02.1234567Z",
            "sentDateTime":"2025-04-01T01:00:00+01:00"
        })
    }

    #[test]
    fn nested_folders_keep_their_scopes_and_reject_cycles() {
        let mut tree = FolderTree::default();
        let kind = ItemKind::Mail;
        add_folders(&mut tree, None, kind, &folder("a/b", "Work", 1)).unwrap();
        let parent = tree.next_parent().unwrap();
        assert_eq!(path(&parent.id), "a%2Fb");
        let mut entry = folder("child", "Reviews", 1);
        entry["value"][0]["parentFolderId"] = json!("a/b");
        add_folders(&mut tree, Some(&parent), kind, &entry).unwrap();
        let child = tree.next_parent().unwrap();
        let mut item = graph_item(&mail(), kind).unwrap();
        child.assign(&mut item).unwrap();
        assert_eq!(item.folder_id, "child");
        assert_eq!(item.folder_path, ["Work", "Reviews"]);
        assert_eq!(item.tags, ["Reviews", "Blue", "R&D"]);
        assert!(add_folders(&mut tree, Some(&child), kind, &folder("a/b", "Work", 1)).is_err());
        entry["value"][0]["id"] = json!("other");
        assert!(add_folders(&mut tree, Some(&child), kind, &entry).is_err());
    }

    #[test]
    fn graph_projection_keeps_two_independent_instants_and_flag_state() {
        let mut v = mail();
        for key in v.as_object().unwrap().keys() {
            assert!(MAIL_FIELDS.split(',').any(|field| field == key.as_str()));
        }
        let item = graph_item(&v, ItemKind::Mail).unwrap();
        assert_eq!(item.object_id, "mail-id");
        assert_eq!(item.version, "key");
        assert!(item.flags.is_read && item.flags.is_flagged);
        assert_eq!(
            item.flags.received_at.unwrap().to_string(),
            "2025-04-01T00:01:02.1234567Z"
        );
        assert_eq!(
            item.flags.sent_at.unwrap().to_string(),
            "2025-04-01T00:00:00Z"
        );
        v["isRead"] = json!(false);
        v.as_object_mut().unwrap().remove("receivedDateTime");
        v["categories"] = json!([]);
        for status in ["notFlagged", "complete"] {
            v["flag"]["flagStatus"] = json!(status);
            let item = graph_item(&v, ItemKind::Mail).unwrap();
            assert!(!item.flags.is_read && !item.flags.is_flagged);
            assert!(item.flags.received_at.is_none() && item.flags.sent_at.is_some());
            assert!(item.tags.is_empty());
        }
    }

    #[test]
    fn invalid_graph_mail_is_rejected_even_when_the_other_date_is_valid() {
        for (field, bad) in [
            ("receivedDateTime", json!("2024-02-30T00:00:00Z")),
            ("sentDateTime", json!("2024-01-01 12:30:00Z")),
            ("sentDateTime", json!("2024-01-01T12:30:00+25:00")),
            ("sentDateTime", json!("2024-01-01T12:30:00.1234567890Z")),
            ("sentDateTime", Value::Null),
            ("receivedDateTime", json!(10)),
            ("flag", json!({"flagStatus":"pending"})),
            ("isRead", json!("true")),
            ("categories", json!([2])),
            ("categories", json!([""])),
            ("categories", json!("Blue")),
            ("id", json!("..")),
            ("parentFolderId", json!("")),
            ("changeKey", Value::Null),
            ("@removed", json!(false)),
        ] {
            let mut item = mail();
            item[field] = bad;
            assert!(graph_item(&item, ItemKind::Mail).is_err(), "{field}");
        }
        let mut item = mail();
        for key in ["receivedDateTime", "sentDateTime"] {
            item.as_object_mut().unwrap().remove(key);
        }
        assert!(graph_item(&item, ItemKind::Mail).is_err());
    }

    #[test]
    fn event_range_must_remain_positive_at_icalendar_precision() -> Result<(), String> {
        let mut event = json!({"id":"entry","changeKey":"v1",
            "start":{"dateTime":"2025-03-01T12:00:00.1000000","timeZone":"UTC"},
            "end":{"dateTime":"2025-03-01T12:00:00.9000000","timeZone":"UTC"}});
        assert_eq!(event_ics(&event), Err("invalid Graph event range".into()));
        event["end"]["dateTime"] = json!("2025-03-01T12:00:01.0000000");
        let item = graph_item(&event, ItemKind::Calendar)?;
        assert!(item.ics.contains("DTEND:20250301T120001Z"));
        Ok(())
    }

    #[test]
    fn invalid_event_dates_cannot_be_dropped_from_the_projection() {
        let mut event = json!({"id":"entry", "changeKey":"v1",
            "start":{"dateTime":"2025-03-01T12:00:00.0000000", "timeZone":"UTC"},
            "end":{"dateTime":"2025-03-01T13:00:00", "timeZone":"UTC"}});
        let item = graph_item(&event, ItemKind::Calendar).unwrap();
        assert!(item.ics.contains("DTSTART:20250301T120000Z"));
        event["start"]["dateTime"] = json!("2025-02-29T12:00:00");
        assert!(graph_item(&event, ItemKind::Calendar).is_err());
    }

    #[test]
    fn graph_removal_validates_supplied_change_keys() -> Result<(), String> {
        let mut row = json!({"id":"x","@removed":{"reason":"deleted"}});
        assert!(graph_item(&row, ItemKind::Mail)?.version.is_empty());
        row["changeKey"] = json!("v1");
        assert_eq!(graph_item(&row, ItemKind::Mail)?.version, "v1");
        for key in ["", " v1", "v\n1", ".."] {
            row["changeKey"] = json!(key);
            assert!(graph_item(&row, ItemKind::Mail).is_err());
        }
        Ok(())
    }

    #[test]
    fn removal_needs_no_mime_or_dates_and_keeps_its_source_folder() {
        let mut item = graph_item(
            &json!({"id":"x","@removed":{"reason":"deleted"}}),
            ItemKind::Mail,
        )
        .unwrap();
        Folder {
            id: "old".into(),
            kind: ItemKind::Mail,
            path: vec!["Old".into()],
        }
        .assign(&mut item)
        .unwrap();
        assert_eq!(item.change, Change::Delete);
        assert_eq!(item.folder_id, "old");
        assert!(item.raw.is_empty() && item.tags.is_empty());
        assert_eq!(item.flags, Default::default());
    }

    #[test]
    fn malformed_pages_and_folder_records_cannot_look_empty() {
        for page in [
            r#"{}"#,
            r#"{"value":{}}"#,
            r#"{"value":[],"error":{}}"#,
            r#"{"value":[],"value":[]}"#,
            r#"{"value":[]} {}"#,
        ] {
            assert!(graph_page(page.as_bytes()).is_err());
        }
        let mut tree = FolderTree::default();
        let mut entry = folder("id", "Team", 1);
        entry["value"][0]["childFolderCount"] = json!(-1);
        assert!(add_folders(&mut tree, None, ItemKind::Mail, &entry).is_err());
        assert!(add_folders(&mut tree, None, ItemKind::Mail, &folder("", "Team", 0)).is_err());
        assert!(add_folders(&mut tree, None, ItemKind::Mail, &folder("id", " ", 0)).is_err());
    }
}
