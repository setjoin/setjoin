//! Frozen Graph/OAuth source session (#446). No Microsoft SDK is required at runtime.
use super::{
    ews::{bounded, empty},
    microsoft::{mail_state, validate_id, validate_mail, Folder, FolderTree, MAX_FOLDERS},
    Batch, Change, Checkpoint, ItemKind, SourceItem,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_contracts::json::parse_json;
use std::{
    collections::{BTreeMap, HashSet},
    time::{Duration, Instant},
};

pub type M365Config = setjoin_mailboxes::migration::M365;
const MAIL_FIELDS: &str =
    "id,changeKey,parentFolderId,isRead,flag,categories,receivedDateTime,sentDateTime";
pub struct M365Connector {
    cfg: M365Config,
    client: reqwest::Client,
    token: Option<(String, Instant)>,
    links: BTreeMap<String, String>,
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
        let page: Value = parse_json(&bytes).map_err(|e| format!("graph test connection: {e}"))?;
        if page["value"].as_array().is_none_or(Vec::is_empty) {
            return Err("no users found in tenant — verify permissions".into());
        }
        Ok(())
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
        use sha2::{Digest, Sha256};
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
        for (scope, link) in legacy {
            if !link.is_empty() {
                self.pinned(link).map_err(|e| {
                    format!(
                        "restore M365 checkpoint {}: {e}",
                        super::imap::go_quote(scope)
                    )
                })?;
            }
        }
        self.links = legacy.clone();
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
            self.pinned(value).map_err(|e| {
                format!(
                    "restore M365 checkpoint {}: {e}",
                    super::imap::go_quote(scope)
                )
            })?;
            self.links.insert(scope.clone(), value.into());
        }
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
        Ok(())
    }
    async fn get(&mut self, url: &str, accept: &str, immutable: bool) -> Result<Vec<u8>, String> {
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
                return Ok(body);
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
            format!("{base}/events?$select=id,changeKey,subject,iCalUId,start,end&$top=100"),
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
        // Old well-known-name cursors selected only IDs. Start those folders
        // with the expanded projection, keeping current ID-scoped cursors.
        for (scope, link) in &mut links {
            if let Some(saved) = self.links.get(scope).filter(|v| !v.is_empty()) {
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
        let link = self
            .links
            .get(&category)
            .ok_or("missing Graph delta link")?
            .clone();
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
        let mut items = vec![];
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
            let mut item = graph_item(v, kind)?;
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
        for link in [next, delta].into_iter().filter(|l| !l.is_empty()) {
            self.pinned(link)
                .map_err(|e| format!("delta response: {e}"))?;
        }
        let ordinary = next.is_empty()
            && delta.is_empty()
            && (category == "events" || (self.cfg.cloud == "china" && category == "contacts"));
        let checkpoint = if !delta.is_empty() {
            delta
        } else if !next.is_empty() {
            next
        } else if ordinary {
            &link
        } else {
            return Err(format!(
                "M365 delta page {} omitted continuation",
                super::imap::go_quote(&category)
            ));
        };
        let checkpoint = checkpoint.to_owned();
        self.links.insert(category.clone(), checkpoint.clone());
        if !delta.is_empty() || ordinary {
            self.category += 1;
        }
        Ok(Some(Batch {
            items,
            checkpoint: Checkpoint::Delta {
                scope: category.clone(),
                legacy_scope: category.clone(),
                kind: "m365_delta_link",
                value: json!(checkpoint),
                legacy: json!({"delta":{category:checkpoint}}),
            },
        }))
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
        if !matches!(s(removed, "reason"), "deleted" | "changed") {
            return Err("invalid Graph removal".into());
        }
        item.change = Change::Delete;
        return Ok(item);
    }
    validate_id(&item.version)?;
    match kind {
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
        }
        ItemKind::Calendar => item.ics = event_ics(v)?,
        ItemKind::Contact => item.vcf = contact_vcf(v),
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
fn datetime(v: &Value) -> Result<String, String> {
    let input = s(v, "dateTime");
    let t = input
        .parse::<jiff::civil::DateTime>()
        .map_err(|_| "invalid Graph event dateTime")?;
    let time = t.strftime("%Y%m%dT%H%M%S");
    let zone = s(v, "timeZone");
    if zone == "UTC" {
        Ok(format!(":{time}Z"))
    } else if zone.is_empty() || zone.contains(char::is_control) || zone.contains([';', ':', '"']) {
        Err("invalid Graph event timeZone".into())
    } else {
        Ok(format!(";TZID={zone}:{time}"))
    }
}
fn event_ics(v: &Value) -> Result<String, String> {
    let mut lines = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Mailserver//Migration//EN".into(),
        "BEGIN:VEVENT".into(),
    ];
    let uid = if s(v, "iCalUId").is_empty() {
        s(v, "id")
    } else {
        s(v, "iCalUId")
    };
    if !uid.is_empty() {
        lines.push(format!("UID:{}", escape(uid)));
    }
    if v["subject"].is_string() {
        lines.push(format!("SUMMARY:{}", escape(s(v, "subject"))));
    }
    for (key, prop) in [("start", "DTSTART"), ("end", "DTEND")] {
        lines.push(format!("{prop}{}", datetime(&v[key])?));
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
    lines.extend(["END:VEVENT".into(), "END:VCALENDAR".into(), String::new()]);
    Ok(lines.join("\r\n"))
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
    if v["givenName"].is_string() {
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
    for value in v["businessPhones"].as_array().into_iter().flatten() {
        if let Some(s) = value.as_str().filter(|s| !s.is_empty()) {
            lines.push(format!("TEL;TYPE=WORK:{}", escape(s)));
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
