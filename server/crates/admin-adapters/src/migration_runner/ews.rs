//! Exchange Web Services: bounded SOAP pages and NTLMv2 over HTTP/1.1 (#446).
use super::{
    ews_xml::{messages, single, Element},
    microsoft::{mail_state, validate_id, validate_mail, Folder, FolderTree},
    Batch, Change, Checkpoint, ItemKind, SourceItem, UNSAFE,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_mailboxes::private_policy::is_blocked_ip;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
    time::Duration,
};

const SOAP_LIMIT: usize = 16 << 20;
const SOAP_TOO_LARGE: &str = "EWS response exceeds 16 MiB limit";
const RESYNC_REQUIRED: &str = "EWS SyncState is invalid or expired; full resync required";

enum SoapBody {
    Xml(String),
    TooLarge,
}

#[derive(Clone, Default)]
pub struct EwsConfig {
    pub server_url: String,
    pub username: String,
    pub password: String,
    pub impersonate_as: String,
    pub insecure_skip_verify: bool,
    pub private_hosts: Vec<String>,
    pub private_cidrs: Vec<String>,
}
struct PolicyResolver {
    hosts: Vec<String>,
    cidrs: Vec<String>,
}
impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let (host, hosts, cidrs) = (
            name.as_str().to_owned(),
            self.hosts.clone(),
            self.cidrs.clone(),
        );
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addresses.is_empty()
                || addresses.iter().any(|a| {
                    !setjoin_mailboxes::private_policy::dial_allowed(&hosts, &cidrs, &host, a.ip())
                })
            {
                return Err(std::io::Error::other(UNSAFE).into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

// Literal addresses bypass PolicyResolver. Check the exact URL passed to reqwest.
fn ews_target(raw: &str) -> Result<reqwest::Url, &'static str> {
    let url = reqwest::Url::parse(raw).map_err(|_| UNSAFE)?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err(UNSAFE);
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) if is_blocked_ip(ip.into()) => Err(UNSAFE),
        Some(url::Host::Ipv6(ip)) if is_blocked_ip(ip.into()) => Err(UNSAFE),
        None => Err(UNSAFE),
        _ => Ok(url),
    }
}

pub struct EwsConnector {
    cfg: EwsConfig,
    client: reqwest::Client,
    folders: Option<Vec<Folder>>,
    folder: usize,
    states: BTreeMap<String, String>,
    legacy: BTreeMap<String, String>,
    seen_states: BTreeSet<[u8; 32]>,
    resync_required: bool,
}
impl EwsConnector {
    fn validate(cfg: &EwsConfig) -> Result<(), String> {
        setjoin_mailboxes::private_policy::compile_private_policy(
            &cfg.private_hosts,
            &cfg.private_cidrs,
        )
        .map_err(|e| format!("invalid EWS source policy: {e}"))?;
        setjoin_mailboxes::private_policy::validate_ews_url(&cfg.server_url, &cfg.private_hosts)
            .map_err(|e| format!("invalid EWS server URL: {e}"))
    }
    pub fn new(cfg: EwsConfig) -> Result<Self, String> {
        Self::validate(&cfg)?;
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(1)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(300))
            .connect_timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(cfg.insecure_skip_verify)
            .dns_resolver(Arc::new(PolicyResolver {
                hosts: cfg.private_hosts.clone(),
                cidrs: cfg.private_cidrs.clone(),
            }))
            .build()
            .map_err(|e| e.to_string())?;
        Self::with_client(cfg, client)
    }
    /// Inject a trusted transport (the oracle supplies its private CA and DNS).
    pub fn with_client(cfg: EwsConfig, client: reqwest::Client) -> Result<Self, String> {
        Self::validate(&cfg)?;
        Ok(Self {
            cfg,
            client,
            folders: None,
            folder: 0,
            states: BTreeMap::new(),
            legacy: BTreeMap::new(),
            seen_states: BTreeSet::new(),
            resync_required: false,
        })
    }
    pub fn identity(&self) -> Result<(String, String), String> {
        let mut selector = self.cfg.impersonate_as.trim();
        if selector.is_empty() {
            selector = self.cfg.username.trim();
        }
        if selector.is_empty() {
            return Err("EWS source mailbox selector is required".into());
        }
        let digest = super::imap::hex(&Sha256::digest(format!(
            "ews\0{}\0{}",
            self.cfg.server_url.to_lowercase(),
            selector.to_lowercase()
        )));
        Ok((format!("ews:{digest}"), digest))
    }
    pub fn restore(
        &mut self,
        legacy: &BTreeMap<String, String>,
        durable: &[(String, String, Value)],
    ) -> Result<(), String> {
        if self.folders.is_some() {
            return Err("cannot restore EWS checkpoints after discovery".into());
        }
        if !legacy.values().all(|state| valid_state(state)) {
            return Err("invalid legacy EWS sync state".into());
        }
        let mut states = BTreeMap::new();
        for (scope, kind, v) in durable {
            if kind != "ews_sync_state" {
                return Err(format!(
                    "restore source checkpoint {}: kind {} is not \"ews_sync_state\"",
                    super::imap::go_quote(scope),
                    super::imap::go_quote(kind)
                ));
            }
            let value = v.as_str().filter(|s| valid_state(s)).ok_or_else(|| {
                format!(
                    "restore EWS checkpoint {}: invalid sync state",
                    super::imap::go_quote(scope)
                )
            })?;
            validate_id(scope)?;
            if states.insert(scope.clone(), value.into()).is_some() {
                return Err("duplicate EWS checkpoint".into());
            }
        }
        self.states = states;
        self.legacy = legacy.clone();
        Ok(())
    }
    fn envelope(&self, body: &str) -> String {
        let impersonation = if self.cfg.impersonate_as.is_empty() {
            String::new()
        } else {
            format!("<t:ExchangeImpersonation><t:ConnectingSID><t:PrimarySmtpAddress>{}</t:PrimarySmtpAddress></t:ConnectingSID></t:ExchangeImpersonation>",escape(&self.cfg.impersonate_as))
        };
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\" xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\"><soap:Header><t:RequestServerVersion Version=\"Exchange2016\"/>{impersonation}</soap:Header><soap:Body>{body}</soap:Body></soap:Envelope>")
    }
    fn folder_body(name: &str) -> String {
        format!("<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape><m:FolderIds><t:DistinguishedFolderId Id=\"{name}\"/></m:FolderIds></m:GetFolder>")
    }
    pub async fn test_connection(&self) -> Result<(), String> {
        let response = self.soap(&Self::folder_body("inbox")).await?;
        check_inbox(&response)
    }
    async fn send(&self, body: &str, authorization: &str) -> Result<reqwest::Response, String> {
        let url = ews_target(&self.cfg.server_url)?;
        let mut request = self
            .client
            .post(url)
            .header("content-type", "text/xml; charset=utf-8")
            .body(self.envelope(body));
        if !authorization.is_empty() {
            request = request.header("authorization", authorization);
        }
        if !self.cfg.impersonate_as.is_empty() {
            request = request.header("X-AnchorMailbox", &self.cfg.impersonate_as);
        }
        request
            .send()
            .await
            .map_err(|e| format!("ews request: {e}"))
    }
    async fn soap(&self, body: &str) -> Result<String, String> {
        match self.soap_body(body).await? {
            SoapBody::Xml(xml) => Ok(xml),
            SoapBody::TooLarge => Err(SOAP_TOO_LARGE.into()),
        }
    }
    async fn soap_body(&self, body: &str) -> Result<SoapBody, String> {
        let mut response = self.send(body, "").await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            let has_scheme = |resp: &reqwest::Response, scheme: &str| {
                resp.headers().get_all("www-authenticate").iter().any(|v| {
                    v.to_str().unwrap_or("").split(',').any(|s| {
                        s.split_whitespace()
                            .next()
                            .is_some_and(|tok| tok.eq_ignore_ascii_case(scheme))
                    })
                })
            };
            let offers_basic = has_scheme(&response, "Basic");
            let scheme = if has_scheme(&response, "Negotiate") {
                Some("Negotiate")
            } else if has_scheme(&response, "NTLM") {
                Some("NTLM")
            } else {
                None
            };
            let basic_header = || {
                format!(
                    "Basic {}",
                    STANDARD.encode(format!("{}:{}", self.cfg.username, self.cfg.password))
                )
            };
            // #317 item 5: Basic authentication fallback over HTTPS when offered by
            // WWW-Authenticate (either directly or after Negotiate/NTLM fails or returns 401).
            response = if let Some(scheme) = scheme {
                let _ = bounded(response, SOAP_LIMIT, SOAP_TOO_LARGE).await?;
                match self.ntlm_handshake(body, scheme).await {
                    Ok(resp) => {
                        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
                            && (offers_basic || has_scheme(&resp, "Basic"))
                            && !self.cfg.username.is_empty()
                        {
                            let _ = bounded(resp, SOAP_LIMIT, SOAP_TOO_LARGE).await?;
                            self.send(body, &basic_header()).await?
                        } else {
                            resp
                        }
                    }
                    Err(_) if offers_basic && !self.cfg.username.is_empty() => {
                        self.send(body, &basic_header()).await?
                    }
                    Err(e) => return Err(e),
                }
            } else if offers_basic && !self.cfg.username.is_empty() {
                let _ = bounded(response, SOAP_LIMIT, SOAP_TOO_LARGE).await?;
                self.send(body, &basic_header()).await?
            } else {
                response
            };
        }
        soap_response(response).await
    }
    async fn ntlm_handshake(&self, body: &str, scheme: &str) -> Result<reqwest::Response, String> {
        use negotiate_auth::{Entropy, Handshake, Identity, Scheme};
        let mut nonce = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "random")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
        let entropy = Entropy::from_unix_time(nonce, now);
        let mut handshake = Handshake::new(
            Scheme::Ntlm,
            Identity::new(&self.cfg.username, self.cfg.password.clone()),
            entropy,
        );
        let initial = handshake.initial().map_err(|e| e.to_string())?;
        let token = initial
            .strip_prefix("NTLM ")
            .ok_or("NTLM negotiate token missing")?;
        let challenge = self.send(body, &format!("{scheme} {token}")).await?;
        let header = challenge
            .headers()
            .get_all("www-authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .find_map(|v| {
                let (tok, rest) = v.trim().split_once(char::is_whitespace)?;
                let rest = rest.trim();
                (tok.eq_ignore_ascii_case(scheme) && !rest.is_empty()).then_some(rest)
            })
            .ok_or("NTLM challenge missing")?
            .to_owned();
        let _ = bounded(challenge, SOAP_LIMIT, SOAP_TOO_LARGE).await?;
        let bytes = STANDARD.decode(&header).map_err(|e| e.to_string())?;
        // Go infers the challenge target for an unqualified account name.
        if !self.cfg.username.contains(['\\', '@']) {
            if let Some(domain) = challenge_target(&bytes) {
                handshake = Handshake::new(
                    Scheme::Ntlm,
                    Identity::with_domain(domain, &self.cfg.username, self.cfg.password.clone()),
                    entropy,
                );
                handshake.initial().map_err(|e| e.to_string())?;
            }
        }
        let reply = handshake
            .advance(&format!("NTLM {header}"))
            .map_err(|e| e.to_string())?;
        let reply = reply
            .strip_prefix("NTLM ")
            .ok_or("NTLM authentication token missing")?;
        self.send(body, &format!("{scheme} {reply}")).await
    }
    async fn discover(&self) -> Result<Vec<Folder>, String> {
        let mut tree = FolderTree::default();
        let mut parent: Option<Folder> = None;
        loop {
            let mut offset = 0;
            loop {
                let body = find_folders(parent.as_ref(), offset);
                let response = self
                    .soap(&body)
                    .await
                    .map_err(|e| format!("discover EWS folders: {e}"))?;
                let Some(next) = folder_page(&response, &mut tree, parent.as_ref(), offset)? else {
                    break;
                };
                offset = next;
            }
            parent = tree.next_parent();
            if parent.is_none() {
                return Ok(tree.folders);
            }
        }
    }

    async fn restore_folders(&mut self, folders: &[Folder]) -> Result<(), String> {
        // Only historical checkpoints used distinguished names. Resolve
        // those IDs explicitly so localization cannot target a different folder.
        for name in [
            "inbox",
            "sentitems",
            "drafts",
            "deleteditems",
            "junkemail",
            "calendar",
            "contacts",
        ] {
            let Some(state) = self.legacy.get(name) else {
                continue;
            };
            let response = match self.soap(&Self::folder_body(name)).await {
                Ok(body) => body,
                Err(e) if e == "EWS HTTP 404" => continue,
                Err(e) => return Err(e),
            };
            let message = single(&response, "GetFolder")?;
            if message.attr("ResponseClass")? == "Error"
                && matches!(
                    message.value("m:ResponseCode")?,
                    "ErrorFolderNotFound" | "ErrorItemNotFound"
                )
            {
                continue;
            }
            message.success()?;
            let [folder] = message.child("m:Folders")?.children.as_slice() else {
                return Err("invalid EWS GetFolder response".into());
            };
            let id = folder.child("t:FolderId")?.attr("Id")?;
            if !folders.iter().any(|f| f.id == id) {
                return Err("EWS legacy checkpoint folder missing from discovery".into());
            }
            let scope = format!("folder:{id}");
            if !self.legacy.contains_key(&scope) {
                if self.states.get(id).is_some_and(|s| s != state) {
                    return Err("EWS durable and legacy checkpoints disagree".into());
                }
                self.states.insert(id.into(), state.clone());
            }
        }
        for folder in folders {
            if let Some(state) = self.legacy.get(&format!("folder:{}", folder.id)) {
                if self.states.get(&folder.id).is_some_and(|s| s != state) {
                    return Err("EWS durable and legacy checkpoints disagree".into());
                }
                self.states.insert(folder.id.clone(), state.clone());
            }
        }
        Ok(())
    }

    pub async fn next_batch(&mut self) -> Result<Option<Batch>, String> {
        if self.resync_required {
            return Err(RESYNC_REQUIRED.into());
        }
        if self.folders.is_none() {
            let folders = self.discover().await?;
            self.restore_folders(&folders).await?;
            self.folders = Some(folders);
        }
        let Some(folder) = self
            .folders
            .as_ref()
            .and_then(|f| f.get(self.folder))
            .cloned()
        else {
            return Ok(None);
        };
        {
            let previous = self
                .states
                .get(&folder.id)
                .map(String::as_str)
                .unwrap_or_default();
            let cursor = if previous.is_empty() {
                String::new()
            } else {
                format!("<m:SyncState>{}</m:SyncState>", escape(previous))
            };
            let body = format!(
                "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
                 <m:SyncFolderId><t:FolderId Id=\"{}\"/></m:SyncFolderId>{cursor}\
                 <m:MaxChangesReturned>100</m:MaxChangesReturned></m:SyncFolderItems>",
                escape(&folder.id)
            );
            let response = self
                .soap(&body)
                .await
                .map_err(|e| format!("SyncFolderItems: {e}"))?;
            let message = single(&response, "SyncFolderItems")?;
            if message.attr("ResponseClass")? == "Error"
                && matches!(
                    message.value("m:ResponseCode")?,
                    "ErrorInvalidSyncStateData" | "ErrorInvalidWatermark"
                )
            {
                // Keep the last good checkpoint. Only a new session may resync.
                self.resync_required = true;
                return Err(RESYNC_REQUIRED.into());
            }
            message.success()?;
            let state = message.value("m:SyncState")?.to_owned();
            let last = boolean(message.value("m:IncludesLastItemInRange")?)?;
            check_page_state(&mut self.seen_states, previous, &state, last)?;
            let changes = sync_changes(&message)?;
            let fetch: Vec<_> = changes
                .iter()
                .filter(|c| !c.2)
                .map(|c| c.0.as_str())
                .collect();
            let mut fetched = Vec::with_capacity(fetch.len());
            let connector = &*self;
            for ids in fetch.chunks(50) {
                let request = |body: String| async move { connector.soap_body(&body).await };
                fetched.extend(fetch_items(ids, request).await?);
            }
            let mut fetched = fetched.into_iter();
            let mut items = Vec::with_capacity(changes.len());
            for (id, version, delete) in changes {
                let mut item = if delete {
                    SourceItem {
                        change: Change::Delete,
                        object_id: id,
                        version,
                        ..empty(folder.kind)
                    }
                } else {
                    fetched.next().ok_or("missing EWS GetItem result")?
                };
                folder.assign(&mut item)?;
                items.push(item);
            }
            self.states.insert(folder.id.clone(), state.clone());
            if last {
                self.seen_states.clear();
                self.folder += 1;
            }
            let legacy_scope = format!("folder:{}", folder.id);
            Ok(Some(Batch {
                items,
                checkpoint: Checkpoint::Delta {
                    scope: folder.id,
                    legacy_scope: legacy_scope.clone(),
                    kind: "ews_sync_state",
                    value: json!(state),
                    legacy: json!({"delta": {legacy_scope: state}}),
                },
            }))
        }
    }
}

async fn fetch_items<F, Fut>(ids: &[&str], mut request: F) -> Result<Vec<SourceItem>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<SoapBody, String>> + Send,
{
    let mut slots = vec![None; ids.len()];
    let mut batches = vec![(0..ids.len(), 0)];
    while let Some((range, attempt)) = batches.pop() {
        let pending: Vec<_> = range.clone().filter(|&i| slots[i].is_none()).collect();
        if pending.is_empty() {
            continue;
        }
        let requested: Vec<_> = pending.iter().map(|&i| ids[i]).collect();
        let response = request(get_items(&requested))
            .await
            .map_err(|e| format!("GetItem delta: {e}"))?;
        let SoapBody::Xml(xml) = response else {
            if pending.len() == 1 {
                return Err(format!("GetItem delta: {SOAP_TOO_LARGE}"));
            }
            // Splitting a response spends no item retries. Keep completed slots
            // and process the left half first, even when IDs repeat.
            let mid = pending[pending.len() / 2];
            batches.push((mid..range.end, attempt));
            batches.push((range.start..mid, attempt));
            continue;
        };
        let results = &mut slots[range.clone()];
        let hint = merge_items(&ids[range.clone()], results, &xml)?;
        drop(xml);
        if results.iter().any(Option::is_none) {
            if attempt == 2 {
                return Err("EWS GetItem retry budget exhausted".into());
            }
            tokio::time::sleep(Duration::from_secs(1 << attempt).max(hint)).await;
            batches.push((range, attempt + 1));
        }
    }
    slots
        .into_iter()
        .collect::<Option<_>>()
        .ok_or_else(|| "missing EWS GetItem result".into())
}

pub(super) fn check_page_state(
    seen: &mut BTreeSet<[u8; 32]>,
    previous: &str,
    state: &str,
    last: bool,
) -> Result<(), String> {
    if !valid_state(state) {
        return Err("invalid EWS SyncState".into());
    }
    if last && state == previous {
        return Ok(());
    }
    // Remember the input, including a restored cursor. The candidate
    // remains retryable if GetItem fails before this page is delivered.
    if !last && !previous.is_empty() {
        seen.insert(Sha256::digest(previous).into());
    }
    let next: [u8; 32] = Sha256::digest(state).into();
    if seen.contains(&next) {
        return Err("EWS sync page did not advance".into());
    }
    if !last && seen.len() >= 100_000 {
        return Err("EWS folder sync page limit exceeded".into());
    }
    Ok(())
}

fn valid_state(state: &str) -> bool {
    !state.is_empty()
        && state.len() <= super::delta_checkpoint::MAX_CURSOR_BYTES
        && state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
}

async fn soap_response(response: reqwest::Response) -> Result<SoapBody, String> {
    let status = response.status();
    if !status.is_success() {
        let _ = bounded(response, SOAP_LIMIT, SOAP_TOO_LARGE).await?;
        return Err(format!("EWS HTTP {}", status.as_u16()));
    }
    match read_bounded(response, SOAP_LIMIT).await? {
        Some(bytes) => String::from_utf8(bytes)
            .map(SoapBody::Xml)
            .map_err(|_| "invalid EWS response encoding".into()),
        None => Ok(SoapBody::TooLarge),
    }
}

pub(super) async fn bounded(
    response: reqwest::Response,
    max: usize,
    message: &str,
) -> Result<Vec<u8>, String> {
    read_bounded(response, max)
        .await?
        .ok_or_else(|| message.into())
}

/// None means the advertised or streamed body exceeded the limit. Never return a prefix.
async fn read_bounded(
    mut response: reqwest::Response,
    max: usize,
) -> Result<Option<Vec<u8>>, String> {
    if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
        return Err("unexpected partial Microsoft response".into());
    }
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Ok(None);
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("ews read body: {e}"))?
    {
        if chunk.len() > max.saturating_sub(out.len()) {
            return Ok(None);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}
use setjoin_http_wire::xml_escape as escape;
pub(super) fn empty(kind: ItemKind) -> SourceItem {
    SourceItem {
        kind,
        change: Change::Upsert,
        object_id: String::new(),
        version: String::new(),
        folder_id: String::new(),
        raw: vec![],
        ics: String::new(),
        vcf: String::new(),
        folder_path: vec![],
        tags: vec![],
        flags: Default::default(),
        uid: 0,
        uid_validity: 0,
    }
}
fn boolean(s: &str) -> Result<bool, String> {
    match s {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err("invalid EWS boolean".into()),
    }
}

fn check_inbox(response: &str) -> Result<(), String> {
    let message = single(response, "GetFolder")?;
    message.success()?;
    let [folder] = message.child("m:Folders")?.children.as_slice() else {
        return Err("invalid EWS GetFolder response".into());
    };
    if folder.name != "t:Folder" {
        return Err("invalid EWS inbox folder".into());
    }
    validate_id(folder.child("t:FolderId")?.attr("Id")?)
}

fn find_folders(parent: Option<&Folder>, offset: u32) -> String {
    let id = match parent {
        Some(folder) => format!("<t:FolderId Id=\"{}\"/>", escape(&folder.id)),
        None => "<t:DistinguishedFolderId Id=\"msgfolderroot\"/>".into(),
    };
    format!(
        "<m:FindFolder Traversal=\"Shallow\"><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
         <t:AdditionalProperties><t:FieldURI FieldURI=\"folder:DisplayName\"/>\
         <t:FieldURI FieldURI=\"folder:ParentFolderId\"/><t:FieldURI FieldURI=\"folder:FolderClass\"/>\
         <t:FieldURI FieldURI=\"folder:ChildFolderCount\"/></t:AdditionalProperties></m:FolderShape>\
         <m:IndexedPageFolderView MaxEntriesReturned=\"100\" Offset=\"{offset}\" BasePoint=\"Beginning\"/>\
         <m:ParentFolderIds>{id}</m:ParentFolderIds></m:FindFolder>"
    )
}

fn folder_page(
    response: &str,
    tree: &mut FolderTree,
    parent: Option<&Folder>,
    offset: u32,
) -> Result<Option<u32>, String> {
    let message = single(response, "FindFolder")?;
    message.success()?;
    let root = message.child("m:RootFolder")?;
    let folders = &root.child("t:Folders")?.children;
    if folders.len() > 100 {
        return Err("oversized EWS folder page".into());
    }
    for entry in folders {
        let id = entry.child("t:FolderId")?.attr("Id")?;
        if let Some(field) = entry.optional("t:ParentFolderId")? {
            let owner = field.attr("Id")?;
            if owner == id || parent.is_some_and(|p| p.id != owner) {
                return Err("EWS folder parent mismatch".into());
            }
        }
        let class = entry
            .optional("t:FolderClass")?
            .map(Element::scalar)
            .transpose()?;
        let kind = match entry.name.as_str() {
            "t:CalendarFolder" => Some(ItemKind::Calendar),
            "t:ContactsFolder" => Some(ItemKind::Contact),
            "t:Folder" => match class {
                None | Some("IPF.Note") => Some(ItemKind::Mail),
                Some("IPF.Appointment") => Some(ItemKind::Calendar),
                Some("IPF.Contact") => Some(ItemKind::Contact),
                Some(other) if other.starts_with("IPF.Note.") => Some(ItemKind::Mail),
                _ => None,
            },
            "t:SearchFolder" | "t:TasksFolder" => None,
            _ => return Err("unexpected EWS folder type".into()),
        };
        let count = entry
            .value("t:ChildFolderCount")?
            .parse::<u32>()
            .map_err(|_| "invalid EWS child count")?;
        tree.add(parent, id, entry.value("t:DisplayName")?, kind, count > 0)?;
    }
    if boolean(root.attr("IncludesLastItemInRange")?)? {
        return Ok(None);
    }
    let next = root
        .attr("IndexedPagingOffset")?
        .parse::<u32>()
        .map_err(|_| "invalid EWS page offset")?;
    if folders.is_empty() || next <= offset {
        return Err("EWS folder page did not advance".into());
    }
    Ok(Some(next))
}

fn sync_changes(message: &Element) -> Result<Vec<(String, String, bool)>, String> {
    let changes = &message.child("m:Changes")?.children;
    if changes.len() > 100 {
        return Err("oversized EWS sync page".into());
    }
    let mut result = Vec::new();
    for change in changes {
        let field = match change.name.as_str() {
            "t:Create" | "t:Update" => {
                let [object] = change.children.as_slice() else {
                    return Err("invalid EWS sync object".into());
                };
                object.child("t:ItemId")?
            }
            "t:Delete" if change.children.len() == 1 => change.child("t:ItemId")?,
            "t:ReadFlagChange" if change.children.len() == 2 => {
                boolean(change.value("t:IsRead")?)?;
                change.child("t:ItemId")?
            }
            _ => return Err("unknown EWS change".into()),
        };
        let id = field.attr("Id")?;
        validate_id(id)?;
        let version = field.optional_attr("ChangeKey");
        if let Some(key) = version {
            validate_id(key)?;
        }
        result.push((
            id.into(),
            version.unwrap_or_default().into(),
            change.name == "t:Delete",
        ));
    }
    Ok(result)
}

fn get_items(ids: &[&str]) -> String {
    let xml = ids
        .iter()
        .map(|id| format!("<t:ItemId Id=\"{}\"/>", escape(id)))
        .collect::<String>();
    // SyncFolderItems can return a generic t:Item even in a mixed folder.
    // Request the fields needed to validate each concrete GetItem result.
    format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
         <t:IncludeMimeContent>true</t:IncludeMimeContent><t:AdditionalProperties>\
         <t:FieldURI FieldURI=\"item:MimeContent\"/><t:FieldURI FieldURI=\"calendar:UID\"/>\
         <t:FieldURI FieldURI=\"message:IsRead\"/><t:FieldURI FieldURI=\"item:Flag\"/>\
         <t:FieldURI FieldURI=\"item:Categories\"/><t:FieldURI FieldURI=\"item:DateTimeReceived\"/>\
         <t:FieldURI FieldURI=\"item:DateTimeSent\"/></t:AdditionalProperties></m:ItemShape>\
         <m:ItemIds>{xml}</m:ItemIds></m:GetItem>"
    )
}

fn mail_properties(item: &mut SourceItem, node: &Element) -> Result<(), String> {
    let read = boolean(node.value("t:IsRead")?)?;
    let flagged = match node.optional("t:Flag")? {
        None => false,
        Some(flag) => match flag.value("t:FlagStatus")? {
            "Flagged" => true,
            "NotFlagged" | "Complete" => false,
            _ => return Err("invalid EWS FlagStatus".into()),
        },
    };
    let categories = node
        .optional("t:Categories")?
        .into_iter()
        .flat_map(|c| &c.children);
    mail_state(
        item,
        read,
        flagged,
        node.optional("t:DateTimeReceived")?
            .map(Element::scalar)
            .transpose()?,
        node.optional("t:DateTimeSent")?
            .map(Element::scalar)
            .transpose()?,
        categories.map(|c| {
            if c.name != "t:String" {
                return Err("invalid EWS category".into());
            }
            c.scalar()
        }),
    )
}

fn merge_items(
    ids: &[&str],
    slots: &mut [Option<SourceItem>],
    response: &str,
) -> Result<Duration, String> {
    let mut backoff = Duration::ZERO;
    let replies = messages(response, "GetItem")?;
    if ids.len() != slots.len()
        || replies.len() != slots.iter().filter(|item| item.is_none()).count()
    {
        return Err("unexpected EWS GetItem response count".into());
    }
    for ((id, slot), message) in ids
        .iter()
        .zip(slots)
        .filter(|(_, slot)| slot.is_none())
        .zip(replies)
    {
        if message.attr("ResponseClass")? == "Error" {
            match message.value("m:ResponseCode")? {
                "ErrorInternalServerTransientError"
                | "ErrorTimeoutExpired"
                | "ErrorMailboxStoreUnavailable" => continue,
                "ErrorServerBusy" => {
                    if let Some(xml) = message.optional("m:MessageXml")? {
                        for value in &xml.children {
                            if value.name == "t:Value"
                                && value.attr("Name")? == "BackOffMilliseconds"
                            {
                                let millis = value
                                    .scalar()?
                                    .parse::<u64>()
                                    .map_err(|_| "invalid EWS backoff")?;
                                if millis > 30_000 {
                                    return Err("EWS backoff exceeds retry budget".into());
                                }
                                backoff = backoff.max(Duration::from_millis(millis));
                            }
                        }
                    }
                    continue;
                }
                _ => return Err("EWS GetItem failed".into()),
            }
        }
        let item = parse_item(message)?;
        if item.object_id != *id {
            return Err("EWS GetItem id mismatch".into());
        }
        *slot = Some(item);
    }
    Ok(backoff)
}

#[cfg(test)]
fn parse_items(response: &str) -> Result<Vec<SourceItem>, String> {
    messages(response, "GetItem")?
        .into_iter()
        .map(parse_item)
        .collect()
}

fn parse_item(message: Element) -> Result<SourceItem, String> {
    message.success()?;
    let [node] = message.child("m:Items")?.children.as_slice() else {
        return Err("invalid EWS item count".into());
    };
    let kind = match node.name.as_str() {
        "t:Message"
        | "t:MeetingMessage"
        | "t:MeetingRequest"
        | "t:MeetingResponse"
        | "t:MeetingCancellation"
        | "t:PostItem" => ItemKind::Mail,
        "t:CalendarItem" => ItemKind::Calendar,
        "t:Contact" => ItemKind::Contact,
        _ => return Err("invalid EWS item type".into()),
    };
    let mut item = empty(kind);
    let field = node.child("t:ItemId")?;
    let id = field.attr("Id")?;
    validate_id(id)?;
    item.object_id = id.into();
    item.version = field.attr("ChangeKey")?.into();
    validate_id(&item.version)?;
    let payload = node.value("t:MimeContent")?;
    let compact: Vec<_> = payload
        .bytes()
        .filter(|&b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .collect();
    let raw = STANDARD
        .decode(compact)
        .map_err(|_| "invalid EWS MIME base64")?;
    match kind {
        ItemKind::Mail => {
            validate_mail(&raw)?;
            mail_properties(&mut item, node)?;
            item.raw = raw;
        }
        ItemKind::Calendar => {
            item.ics = String::from_utf8(raw).map_err(|_| "invalid EWS calendar encoding")?;
            if node.value("t:UID")? != super::ews_series::parse(&item.ics)?.master.uid {
                return Err("EWS calendar UID mismatch".into());
            }
        }
        ItemKind::Contact => {
            item.vcf = String::from_utf8(raw).map_err(|_| "invalid EWS contact encoding")?
        }
    }
    Ok(item)
}

fn challenge_target(bytes: &[u8]) -> Option<String> {
    if bytes.get(..12)? != b"NTLMSSP\0\x02\0\0\0" {
        return None;
    }
    let length = u16::from_le_bytes(bytes.get(12..14)?.try_into().ok()?) as usize;
    let offset = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?) as usize;
    if length % 2 != 0 {
        return None;
    }
    let value = bytes.get(offset..offset.checked_add(length)?)?;
    let value = String::from_utf16(
        &value
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>(),
    )
    .ok()?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    #[test]
    fn ews_target_checks_canonical_literals_before_post() {
        for host in [
            "2130706433",
            "2852039166",
            "127.1",
            "0x7f000001",
            "0177.0.0.1",
            "[2001:db8::1]",
        ] {
            let raw = format!("https://{host}/EWS/Exchange.asmx");
            assert_eq!(ews_target(&raw), Err(UNSAFE), "{host}");
        }
        assert!(ews_target("https://mail.example.com/EWS/Exchange.asmx").is_ok());
        assert!(ews_target("https://8.8.8.8/").is_ok());
    }

    fn soap_messages(op: &str, messages: &str) -> String {
        format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"
            xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
            <s:Body><m:{op}Response><m:ResponseMessages>{messages}</m:ResponseMessages></m:{op}Response>
            </s:Body></s:Envelope>"#
        )
    }

    fn soap(op: &str, content: &str) -> String {
        soap_messages(
            op,
            &format!(
                r#"<m:{op}ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>
            {content}</m:{op}ResponseMessage>"#
            ),
        )
    }

    #[test]
    fn connection_requires_one_inbox_folder_with_an_id() -> Result<(), String> {
        let folder = r#"<t:Folder><t:FolderId Id="opaque"/></t:Folder>"#;
        let reply = |rows: &str| soap("GetFolder", &format!("<m:Folders>{rows}</m:Folders>"));
        check_inbox(&reply(folder))?;
        assert!(check_inbox(&soap("GetFolder", "")).is_err());
        assert!(check_inbox(&reply("")).is_err());
        assert!(check_inbox(&reply(&folder.repeat(2))).is_err());
        assert!(check_inbox(&reply(&folder.replace("opaque", " "))).is_err());
        assert!(check_inbox(&reply(&folder.replace("t:Folder>", "t:CalendarFolder>"))).is_err());
        Ok(())
    }

    fn folder(id: &str, name: &str, count: usize, last: bool) -> String {
        soap(
            "FindFolder",
            &format!(
                r#"<m:RootFolder IncludesLastItemInRange="{last}" IndexedPagingOffset="1">
            <t:Folders><t:Folder><t:FolderId Id="{id}"/><t:DisplayName>{name}</t:DisplayName>
            <t:ChildFolderCount>{count}</t:ChildFolderCount></t:Folder></t:Folders></m:RootFolder>"#
            ),
        )
    }

    #[test]
    fn folder_identifiers_reject_text_and_nested_elements() -> Result<(), String> {
        let valid = folder("c", "Work", 0, true).replace(
            r#"<t:FolderId Id="c"/>"#,
            r#"<t:FolderId Id="c"></t:FolderId><t:ParentFolderId Id="p"></t:ParentFolderId>"#,
        );
        assert_eq!(
            folder_page(&valid, &mut FolderTree::default(), None, 0)?,
            None
        );
        for field in ["FolderId", "ParentFolderId"] {
            let close = format!("</t:{field}>");
            for content in ["junk", r#"<t:FolderId Id="inner"/>"#] {
                let page = valid.replace(&close, &format!("{content}{close}"));
                assert_eq!(
                    folder_page(&page, &mut FolderTree::default(), None, 0),
                    Err(format!("invalid EWS {field} content"))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn walk_uses_opaque_ids_and_keeps_the_nested_path_across_pages() {
        let mut tree = FolderTree::default();
        assert!(find_folders(None, 0).contains("msgfolderroot"));
        let first = folder("a&amp;b", "Sent Items", 1, false);
        assert_eq!(folder_page(&first, &mut tree, None, 0).unwrap(), Some(1));
        assert_eq!(
            folder_page(&folder("b", "Work", 0, true), &mut tree, None, 1).unwrap(),
            None
        );
        let parent = tree.next_parent().unwrap();
        assert_eq!(parent.id, "a&b");
        assert!(find_folders(Some(&parent), 0).contains(r#"Id="a&amp;b""#));
        folder_page(
            &folder("c", "R&amp;D", 1, true),
            &mut tree,
            Some(&parent),
            0,
        )
        .unwrap();
        let child = tree.next_parent().unwrap();
        assert_eq!(child.path, ["Sent", "R&D"]);
        assert!(folder_page(&first, &mut tree, Some(&child), 0).is_err());
        assert!(folder_page(&first, &mut FolderTree::default(), None, 1).is_err());
    }

    fn mail(raw: &[u8]) -> String {
        let payload = STANDARD.encode(raw);
        soap(
            "GetItem",
            &format!(
                r#"<m:Items><t:Message>
            <t:ItemId Id="m&amp;1" ChangeKey="v1"/>
            <t:MimeContent CharacterSet="UTF-8">{payload}</t:MimeContent>
            <t:IsRead>false</t:IsRead><t:Flag><t:FlagStatus>Flagged</t:FlagStatus></t:Flag>
            <t:Categories><t:String>A &amp; B</t:String><t:String>Finance</t:String></t:Categories>
            <t:DateTimeReceived>2024-02-29T10:31:45.125+02:30</t:DateTimeReceived>
            <t:DateTimeSent>2024-02-29T08:00:00Z</t:DateTimeSent>
            </t:Message></m:Items>"#
            ),
        )
    }

    const RAW: &[u8] = b"Subject: example\r\n\r\nbody";

    fn combine_items(replies: &[String]) -> String {
        let mut combined = String::new();
        for reply in replies {
            let (_, body) = reply.split_once("<m:ResponseMessages>").unwrap();
            combined.push_str(body.split_once("</m:ResponseMessages>").unwrap().0);
        }
        soap_messages("GetItem", &combined)
    }

    #[tokio::test]
    async fn partial_content_cannot_pass_as_a_complete_graph_message() -> Result<(), String> {
        let prefix = &RAW[..RAW.len() - 2];
        validate_mail(prefix)?;
        let mut response = hyper::Response::new(prefix.to_vec());
        *response.status_mut() = hyper::StatusCode::PARTIAL_CONTENT;
        let result = bounded(response.into(), RAW.len(), "oversized").await;
        assert!(result.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn streamed_body_limit_counts_across_chunks() -> Result<(), String> {
        let response = || {
            let chunks = ["abc", "def"].map(|part| {
                let data = bytes::Bytes::copy_from_slice(part.as_bytes());
                Ok::<_, std::io::Error>(hyper::body::Frame::data(data))
            });
            let stream = http_body_util::StreamBody::new(futures_util::stream::iter(chunks));
            reqwest::Response::from(hyper::Response::new(reqwest::Body::wrap(stream)))
        };
        assert_eq!(response().content_length(), None);
        assert_eq!(read_bounded(response(), 5).await?, None);
        assert_eq!(read_bounded(response(), 6).await?, Some(b"abcdef".to_vec()));
        Ok(())
    }

    #[tokio::test]
    async fn oversized_get_item_splits_and_preserves_wire_order() -> Result<(), String> {
        let names: Vec<_> = (0..50).map(|n| format!("id-{n}")).collect();
        let ids: Vec<_> = names.iter().map(String::as_str).collect();
        let mut expected = [ids.as_slice(), &ids[..25], &ids[25..]].into_iter();
        let items = fetch_items(&ids, |body| {
            let requested = expected.next();
            async move {
                let requested = requested.ok_or("unexpected GetItem retry")?;
                assert_eq!(body, get_items(requested));
                if requested.len() == 50 {
                    // Base64 alone costs 400 KiB per 300 KiB message.
                    let response = hyper::Response::new(vec![0u8; 50 * 400 * 1024]);
                    return soap_response(response.into()).await;
                }
                let replies: Vec<_> = requested
                    .iter()
                    .map(|id| mail(RAW).replace("m&amp;1", id))
                    .collect();
                Ok(SoapBody::Xml(combine_items(&replies)))
            }
        })
        .await?;
        assert!(expected.next().is_none());
        assert!(items
            .iter()
            .map(|item| item.object_id.as_str())
            .eq(ids.iter().copied()));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn split_after_transients_only_retries_pending_items() -> Result<(), String> {
        let ids = ["m&1", "a", "b"];
        let partial = mail(RAW).replace(
            "</m:ResponseMessages>",
            r#"<m:GetItemResponseMessage ResponseClass="Error">
               <m:ResponseCode>ErrorTimeoutExpired</m:ResponseCode></m:GetItemResponseMessage>
               <m:GetItemResponseMessage ResponseClass="Error">
               <m:ResponseCode>ErrorTimeoutExpired</m:ResponseCode></m:GetItemResponseMessage>
               </m:ResponseMessages>"#,
        );
        let mut replies = [
            SoapBody::Xml(partial),
            SoapBody::TooLarge,
            SoapBody::Xml(mail(RAW).replace("m&amp;1", "a")),
            SoapBody::Xml(mail(RAW).replace("m&amp;1", "b")),
        ]
        .into_iter();
        let mut sent = Vec::new();
        let items = fetch_items(&ids, |body| {
            sent.push(body);
            ready(replies.next().ok_or_else(|| "unexpected retry".into()))
        })
        .await?;
        assert_eq!(
            sent,
            [
                get_items(&ids),
                get_items(&ids[1..]),
                get_items(&["a"]),
                get_items(&["b"])
            ]
        );
        assert!(items.iter().map(|item| item.object_id.as_str()).eq(ids));
        Ok(())
    }

    #[tokio::test]
    async fn oversized_single_item_and_transport_errors_are_terminal() {
        let err = fetch_items(&["one"], |_| ready(Ok(SoapBody::TooLarge)))
            .await
            .unwrap_err();
        assert_eq!(err, format!("GetItem delta: {SOAP_TOO_LARGE}"));
        let mut calls = 0;
        let result = fetch_items(&["one", "two"], |_| {
            calls += 1;
            // An oversized authentication challenge is a transport failure.
            ready(Err(SOAP_TOO_LARGE.into()))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn partial_get_item_retry_keeps_first_success_and_rejects_replacement() -> Result<(), String> {
        let ids = ["m&1", "second"];
        let mut slots = [None, None];
        let partial = mail(RAW).replace(
            "</m:ResponseMessages>",
            r#"
            <m:GetItemResponseMessage ResponseClass="Error">
              <m:ResponseCode>ErrorTimeoutExpired</m:ResponseCode>
            </m:GetItemResponseMessage></m:ResponseMessages>"#,
        );
        let busy = partial.replace("ErrorTimeoutExpired</m:ResponseCode>",
            r#"ErrorServerBusy</m:ResponseCode><m:MessageXml><t:Value Name="BackOffMilliseconds">4700</t:Value></m:MessageXml>"#);
        assert_eq!(
            merge_items(&ids, &mut slots, &busy)?,
            Duration::from_millis(4700)
        );
        assert!(matches!(&slots, [Some(_), None]));
        assert!(merge_items(&ids, &mut slots, &mail(RAW)).is_err());
        let other = b"Subject: other\r\n\r\nother";
        let retry = mail(other).replace("m&amp;1", "second");
        merge_items(&ids, &mut slots, &retry)?;
        assert!(matches!(&slots, [Some(a), Some(b)] if a.raw == RAW && b.raw == other.as_slice()));
        assert!(merge_items(&ids, &mut slots, &retry).is_err());
        Ok(())
    }

    #[test]
    fn sync_states_reject_cycles_but_allow_fetch_retry_and_final_echo() -> Result<(), String> {
        let mut seen = BTreeSet::new();
        check_page_state(&mut seen, "A", "B", false)?;
        check_page_state(&mut seen, "A", "B", false)?;
        assert!(check_page_state(&mut seen, "B", "A", false).is_err());
        assert!(check_page_state(&mut seen, "B", "B", false).is_err());
        check_page_state(&mut seen, "B", "C", false)?;
        assert!(check_page_state(&mut seen, "C", "A", false).is_err());
        assert!(check_page_state(&mut seen, "C", "A", true).is_err());
        assert!(check_page_state(&mut seen, "C", "B", true).is_err());
        check_page_state(&mut seen, "C", "C", true)?;
        check_page_state(&mut seen, "C", "D", true)?;
        Ok(())
    }

    fn calendar() -> String {
        let raw="BEGIN:VEVENT\r\nUID:source@example\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\n";
        soap(
            "GetItem",
            &format!(
                r#"<m:Items><t:CalendarItem>
            <t:ItemId Id="opaque" ChangeKey="1"/><t:UID>source@example</t:UID>
            <t:MimeContent>{}</t:MimeContent></t:CalendarItem></m:Items>"#,
                STANDARD.encode(raw)
            ),
        )
    }

    #[test]
    fn mixed_folder_uses_each_returned_class_and_validates_its_fields() -> Result<(), String> {
        let vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Test\r\nEND:VCARD\r\n";
        let contact = soap(
            "GetItem",
            &format!(
                r#"<m:Items><t:Contact><t:ItemId Id="person" ChangeKey="v1"/>
            <t:MimeContent>{}</t:MimeContent></t:Contact></m:Items>"#,
                STANDARD.encode(vcf)
            ),
        );
        let ids = ["m&1", "opaque", "person"];
        let request = get_items(&ids);
        assert!(request.contains("calendar:UID") && request.contains("message:IsRead"));
        let reply = combine_items(&[mail(RAW), calendar(), contact]);
        let mut slots = [None, None, None];
        merge_items(&ids, &mut slots, &reply)?;
        let folder = Folder {
            id: "deleted".into(),
            kind: ItemKind::Mail,
            path: vec!["Trash".into()],
        };
        let mut items = slots.map(Option::unwrap);
        for item in &mut items {
            folder.assign(item)?;
            assert_eq!(item.folder_id, folder.id);
        }
        assert_eq!(items[0].kind, ItemKind::Mail);
        assert_eq!(items[0].tags[0], "Trash");
        assert_eq!(items[1].kind, ItemKind::Calendar);
        assert!(items[1].tags.is_empty() && items[1].ics.contains("UID:source@example"));
        assert_eq!(items[2].kind, ItemKind::Contact);
        assert!(items[2].tags.is_empty());
        assert_eq!(items[2].vcf, vcf);
        assert!(parse_items(&reply.replace("<t:UID>source@example</t:UID>", "")).is_err());
        assert!(parse_items(&reply.replace("t:Contact", "t:Task")).is_err());
        Ok(())
    }

    #[test]
    fn calendar_item_checks_ews_uid_against_icalendar() {
        let response = calendar();
        assert!(get_items(&["opaque"]).contains("calendar:UID"));
        assert!(parse_items(&response).is_ok());
        assert!(parse_items(&response.replace("<t:UID>source@example</t:UID>", "")).is_err());
        assert!(parse_items(&response.replace("source@example", "different")).is_err());
    }

    #[test]
    fn get_item_preserves_read_flag_labels_and_both_dates() {
        let request = get_items(&["m&1"]);
        for field in [
            "message:IsRead",
            "item:Flag",
            "item:Categories",
            "item:DateTimeReceived",
            "item:DateTimeSent",
            "m&amp;1",
        ] {
            assert!(request.contains(field));
        }
        let mut items = parse_items(&mail(RAW)).unwrap();
        assert_eq!(items.len(), 1);
        let item = &mut items[0];
        Folder {
            id: "f".into(),
            path: vec!["Work".into(), "Team".into()],
            kind: ItemKind::Mail,
        }
        .assign(item)
        .unwrap();
        assert_eq!(item.object_id, "m&1");
        assert_eq!(item.version, "v1");
        assert_eq!(item.raw, RAW);
        assert!(!item.flags.is_read && item.flags.is_flagged);
        assert_eq!(item.tags, ["Team", "A & B", "Finance"]);
        assert_eq!(
            item.flags.received_at.unwrap().to_string(),
            "2024-02-29T08:01:45.125Z"
        );
        assert_eq!(
            item.flags.sent_at.unwrap().to_string(),
            "2024-02-29T08:00:00Z"
        );
        let read = mail(RAW)
            .replace("false", "true")
            .replace("Flagged", "Complete");
        let items = parse_items(&read).unwrap();
        assert!(items[0].flags.is_read && !items[0].flags.is_flagged);
    }

    #[test]
    fn mime_larger_than_the_xml_structure_budget_round_trips() {
        let mut raw = RAW.to_vec();
        raw.resize(1 << 20, b'a');
        let items = parse_items(&mail(&raw)).unwrap();
        assert_eq!(items[0].raw, raw);
    }

    #[test]
    fn malformed_xml_items_and_bad_base64_never_fall_back_to_raw_text() {
        let source = mail(RAW);
        for bad in [
            source.replace(&STANDARD.encode(RAW), "not-base64!"),
            mail(b"not a message"),
            source.replace("2024-02-29", "2023-02-29"),
            source.replace("08:00:00Z", "08:00:00"),
            source.replace("false", "yes"),
            source.replace("Flagged", "Unknown"),
            source.replace("Finance", " "),
            source.replace("t:String", "t:Other"),
            source.replace("m&amp;1", ""),
            source.replace("</t:IsRead>", "</t:IsRead><t:IsRead>true</t:IsRead>"),
            source.replace("</t:Message>", ""),
            source.replace("Success", "Error"),
            source.replace("services/2006/types", "other"),
            format!("{source}{source}"),
        ] {
            assert!(parse_items(&bad).is_err());
        }
    }

    #[test]
    fn sync_delete_distinguishes_missing_and_invalid_change_keys() -> Result<(), String> {
        let parse = |attr: &str| {
            let changes =
                format!(r#"<m:Changes><t:Delete><t:ItemId Id="id"{attr}/></t:Delete></m:Changes>"#);
            let reply = soap("SyncFolderItems", &changes);
            sync_changes(&single(&reply, "SyncFolderItems")?)
        };
        assert!(parse("")?[0].1.is_empty());
        assert_eq!(parse(r#" ChangeKey="v1""#)?[0].1, "v1");
        for key in ["", " ", " v1", ".."] {
            assert!(parse(&format!(r#" ChangeKey="{key}""#)).is_err());
        }
        Ok(())
    }

    #[test]
    fn sync_rejects_ambiguous_delete_and_read_flag_changes() {
        let parse = |change: &str| {
            let changes = format!("<m:Changes>{change}</m:Changes>");
            let reply = soap("SyncFolderItems", &changes);
            sync_changes(&single(&reply, "SyncFolderItems")?)
        };
        for change in [
            r#"<t:Delete><t:ItemId Id="one"/><t:Message><t:ItemId Id="two"/></t:Message></t:Delete>"#,
            r#"<t:Delete><t:ItemId Id="one"><t:ItemId Id="two"/></t:ItemId></t:Delete>"#,
            r#"<t:Delete><t:ItemId Id="one">two</t:ItemId></t:Delete>"#,
            r#"<t:ReadFlagChange><t:ItemId Id="one"/><t:IsRead>true</t:IsRead><t:Delete/></t:ReadFlagChange>"#,
        ] {
            assert!(parse(change).is_err());
        }
    }

    #[test]
    fn sync_keeps_read_changes_and_rejects_incomplete_changes() {
        let content = r#"<m:Changes>
            <t:Create><t:Message><t:ItemId Id="one"/></t:Message></t:Create>
            <t:ReadFlagChange><t:ItemId Id="two"/><t:IsRead>true</t:IsRead></t:ReadFlagChange>
            <t:Delete><t:ItemId Id="three"/></t:Delete></m:Changes>"#;
        let parse =
            |s: &str| sync_changes(&single(&soap("SyncFolderItems", s), "SyncFolderItems")?);
        let changes = parse(content).unwrap();
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[1], ("two".into(), String::new(), false));
        assert_eq!(changes[2], ("three".into(), String::new(), true));
        assert!(parse(&content.replace("true", "bad")).is_err());
        assert!(parse(&content.replace("t:ItemId", "t:FolderId")).is_err());
    }
}
