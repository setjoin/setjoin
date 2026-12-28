//! Exchange Web Services: bounded SOAP pages and NTLMv2 over HTTP/1.1 (#446).
use super::{
    ews_xml::{messages, single, Element},
    microsoft::{mail_state, validate_id, validate_mail, Folder, FolderTree},
    Batch, Change, Checkpoint, ItemKind, SourceItem,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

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
                return Err(std::io::Error::other(super::UNSAFE).into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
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
        single(&response, "GetFolder")?.success()
    }
    async fn send(&self, body: &str, authorization: &str) -> Result<reqwest::Response, String> {
        let mut request = self
            .client
            .post(&self.cfg.server_url)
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
                let _ = bounded(response, 16 << 20, "EWS response exceeds 16 MiB limit").await?;
                match self.ntlm_handshake(body, scheme).await {
                    Ok(resp) => {
                        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
                            && (offers_basic || has_scheme(&resp, "Basic"))
                            && !self.cfg.username.is_empty()
                        {
                            let _ = bounded(resp, 16 << 20, "EWS response exceeds 16 MiB limit")
                                .await?;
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
                let _ = bounded(response, 16 << 20, "EWS response exceeds 16 MiB limit").await?;
                self.send(body, &basic_header()).await?
            } else {
                response
            };
        }
        let status = response.status().as_u16();
        let bytes = bounded(response, 16 << 20, "EWS response exceeds 16 MiB limit").await?;
        if !(200..300).contains(&status) {
            return Err(format!("EWS HTTP {status}"));
        }
        String::from_utf8(bytes).map_err(|_| "invalid EWS response encoding".into())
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
        let _ = bounded(challenge, 16 << 20, "EWS response exceeds 16 MiB limit").await?;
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
                return Err("EWS SyncState is invalid or expired; full resync required".into());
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
            for ids in fetch.chunks(50) {
                fetched.extend(self.fetch_items(ids, folder.kind).await?);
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

    async fn fetch_items(&self, ids: &[&str], kind: ItemKind) -> Result<Vec<SourceItem>, String> {
        let mut slots: Vec<Option<SourceItem>> = ids.iter().map(|_| None).collect();
        for attempt in 0..3 {
            let pending: Vec<_> = ids
                .iter()
                .zip(&slots)
                .filter_map(|(&id, item)| item.is_none().then_some(id))
                .collect();
            let response = self
                .soap(&get_items(&pending, kind))
                .await
                .map_err(|e| format!("GetItem delta: {e}"))?;
            let hint = merge_items(ids, &mut slots, &response, kind)?;
            if slots.iter().all(Option::is_some) {
                return Ok(slots.into_iter().flatten().collect());
            }
            if attempt < 2 {
                let delay = Duration::from_secs(1 << attempt).max(hint);
                tokio::time::sleep(delay).await;
            }
        }
        Err("EWS GetItem retry budget exhausted".into())
    }
}

fn check_page_state(
    seen: &mut BTreeSet<[u8; 32]>,
    previous: &str,
    state: &str,
    last: bool,
) -> Result<(), String> {
    if !valid_state(state) {
        return Err("invalid EWS SyncState".into());
    }
    if !last {
        // Remember the input, including a restored cursor. The candidate
        // remains retryable if GetItem fails before this page is delivered.
        if !previous.is_empty() {
            seen.insert(Sha256::digest(previous).into());
        }
        let next: [u8; 32] = Sha256::digest(state).into();
        if seen.contains(&next) {
            return Err("EWS sync page did not advance".into());
        }
        if seen.len() >= 100_000 {
            return Err("EWS folder sync page limit exceeded".into());
        }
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
pub(super) async fn bounded(
    mut response: reqwest::Response,
    max: usize,
    message: &str,
) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(message.into());
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("ews read body: {e}"))?
    {
        if chunk.len() > max.saturating_sub(out.len()) {
            return Err(message.into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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
            "t:Delete" => change.child("t:ItemId")?,
            "t:ReadFlagChange" => {
                boolean(change.value("t:IsRead")?)?;
                change.child("t:ItemId")?
            }
            _ => return Err("unknown EWS change".into()),
        };
        let id = field.attr("Id")?;
        validate_id(id)?;
        result.push((
            id.into(),
            field.attr("ChangeKey").unwrap_or_default().into(),
            change.name == "t:Delete",
        ));
    }
    Ok(result)
}

fn get_items(ids: &[&str], kind: ItemKind) -> String {
    let xml = ids
        .iter()
        .map(|id| format!("<t:ItemId Id=\"{}\"/>", escape(id)))
        .collect::<String>();
    let mail = if kind == ItemKind::Mail {
        "<t:FieldURI FieldURI=\"message:IsRead\"/><t:FieldURI FieldURI=\"item:Flag\"/>\
         <t:FieldURI FieldURI=\"item:Categories\"/><t:FieldURI FieldURI=\"item:DateTimeReceived\"/>\
         <t:FieldURI FieldURI=\"item:DateTimeSent\"/>"
    } else if kind == ItemKind::Calendar {
        r#"<t:FieldURI FieldURI="calendar:UID"/>"#
    } else {
        ""
    };
    format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
         <t:IncludeMimeContent>true</t:IncludeMimeContent><t:AdditionalProperties>\
         <t:FieldURI FieldURI=\"item:MimeContent\"/>{mail}</t:AdditionalProperties></m:ItemShape>\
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
    kind: ItemKind,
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
        let item = parse_item(message, kind)?;
        if item.object_id != *id {
            return Err("EWS GetItem id mismatch".into());
        }
        *slot = Some(item);
    }
    Ok(backoff)
}

#[cfg(test)]
fn parse_items(response: &str, kind: ItemKind) -> Result<Vec<SourceItem>, String> {
    messages(response, "GetItem")?
        .into_iter()
        .map(|m| parse_item(m, kind))
        .collect()
}

fn parse_item(message: Element, kind: ItemKind) -> Result<SourceItem, String> {
    message.success()?;
    let [node] = message.child("m:Items")?.children.as_slice() else {
        return Err("invalid EWS item count".into());
    };
    let actual = match node.name.as_str() {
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
    if actual != kind {
        return Err("EWS item type disagrees with folder".into());
    }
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
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soap(op: &str, content: &str) -> String {
        format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"
            xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
            <s:Body><m:{op}Response><m:ResponseMessages>
            <m:{op}ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>
            {content}</m:{op}ResponseMessage></m:ResponseMessages></m:{op}Response>
            </s:Body></s:Envelope>"#
        )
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
            merge_items(&ids, &mut slots, &busy, ItemKind::Mail)?,
            Duration::from_millis(4700)
        );
        assert!(matches!(&slots, [Some(_), None]));
        assert!(merge_items(&ids, &mut slots, &mail(RAW), ItemKind::Mail).is_err());
        let other = b"Subject: other\r\n\r\nother";
        let retry = mail(other).replace("m&amp;1", "second");
        merge_items(&ids, &mut slots, &retry, ItemKind::Mail)?;
        assert!(matches!(&slots, [Some(a), Some(b)] if a.raw == RAW && b.raw == other.as_slice()));
        assert!(merge_items(&ids, &mut slots, &retry, ItemKind::Mail).is_err());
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
        check_page_state(&mut seen, "C", "C", true)?;
        Ok(())
    }

    #[test]
    fn calendar_item_checks_ews_uid_against_icalendar() {
        let raw="BEGIN:VEVENT\r\nUID:source@example\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\n";
        let response = soap(
            "GetItem",
            &format!(
                r#"<m:Items><t:CalendarItem>
            <t:ItemId Id="opaque" ChangeKey="1"/><t:UID>source@example</t:UID>
            <t:MimeContent>{}</t:MimeContent></t:CalendarItem></m:Items>"#,
                STANDARD.encode(raw)
            ),
        );
        assert!(get_items(&["opaque"], ItemKind::Calendar).contains("calendar:UID"));
        assert!(parse_items(&response, ItemKind::Calendar).is_ok());
        assert!(parse_items(
            &response.replace("<t:UID>source@example</t:UID>", ""),
            ItemKind::Calendar
        )
        .is_err());
        assert!(parse_items(
            &response.replace("source@example", "different"),
            ItemKind::Calendar
        )
        .is_err());
    }

    #[test]
    fn get_item_preserves_read_flag_labels_and_both_dates() {
        let request = get_items(&["m&1"], ItemKind::Mail);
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
        let mut items = parse_items(&mail(RAW), ItemKind::Mail).unwrap();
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
        let items = parse_items(&read, ItemKind::Mail).unwrap();
        assert!(items[0].flags.is_read && !items[0].flags.is_flagged);
    }

    #[test]
    fn mime_larger_than_the_xml_structure_budget_round_trips() {
        let mut raw = RAW.to_vec();
        raw.resize(1 << 20, b'a');
        let items = parse_items(&mail(&raw), ItemKind::Mail).unwrap();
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
            assert!(parse_items(&bad, ItemKind::Mail).is_err());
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
