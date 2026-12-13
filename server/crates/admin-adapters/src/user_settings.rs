//! HTTP adapter for mail preferences, account settings and profile (F19).
//! Member admission supplies the principal for every user-scoped operation.
//! Path, query and body values can only specify targets.
use crate::mailboxes::unknown_outcome;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use serde::de::Visitor;
use setjoin_authz::token::KeySource;
use setjoin_http_wire::input::{read_json_body, read_json_object};
use setjoin_pg::{AppPool, CommandOutcome, WorkerPool};
use setjoin_user_settings::{prefs, profile, security, settings as db, sync};
use std::fmt;
use std::sync::Arc;

pub struct UserSettingsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    tx_factory: setjoin_authz::principals::TxFactory,
}

impl<K: KeySource + 'static> UserSettingsRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            worker: None,
            keys,
            issuer,
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        self.tx_factory = crate::routes::with_admin_worker(&self.tx_factory, &worker);
        self.worker = Some(worker);
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    ImapGet,
    ImapPut,
    ViewGet,
    ViewPut,
    UndoGet,
    UndoPut,
    NewsletterGet,
    NewsletterPut,
    SignatureList,
    SignaturePut,
    SignatureDelete,
    NotificationGet,
    NotificationPut,
    VipGet,
    VipPut,
    VacationGet,
    VacationPut,
    DelegationGet,
    DelegationPut,
    SyncPut,
    SessionsList,
    SessionRevoke,
    SessionsRevokeAll,
    DevicesList,
    LoginHistory,
    SecureAccount,
    SecurityScore,
    ProfileUpdate,
    QuotaGet,
}

/// Method/pattern table; the first column is the method predicate. Later slices append rows.
pub(crate) fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let put = *method == Method::PUT;
    let table: [(bool, &str, Action); 29] = [
        (reads, "/api/settings/imap", Action::ImapGet),
        (put, "/api/settings/imap", Action::ImapPut),
        (reads, "/api/settings/view", Action::ViewGet),
        (put, "/api/settings/view", Action::ViewPut),
        (reads, "/api/settings/undo-send", Action::UndoGet),
        (put, "/api/settings/undo-send", Action::UndoPut),
        (
            reads,
            "/api/settings/newsletter-bundles",
            Action::NewsletterGet,
        ),
        (
            put,
            "/api/settings/newsletter-bundles",
            Action::NewsletterPut,
        ),
        (
            reads,
            "/api/settings/signatures-list",
            Action::SignatureList,
        ),
        (put, "/api/settings/signatures", Action::SignaturePut),
        (
            *method == Method::DELETE,
            "/api/settings/signatures/{id}",
            Action::SignatureDelete,
        ),
        (
            reads,
            "/api/user/notification-preferences",
            Action::NotificationGet,
        ),
        (
            put,
            "/api/user/notification-preferences",
            Action::NotificationPut,
        ),
        (reads, "/api/user/vip-senders", Action::VipGet),
        (put, "/api/user/vip-senders", Action::VipPut),
        (reads, "/api/user/automatic-replies", Action::VacationGet),
        (put, "/api/user/automatic-replies", Action::VacationPut),
        (
            reads,
            "/api/user/approval-delegation",
            Action::DelegationGet,
        ),
        (put, "/api/user/approval-delegation", Action::DelegationPut),
        (put, "/api/user/offline/sync-preferences", Action::SyncPut),
        (reads, "/api/user/sessions", Action::SessionsList),
        (
            *method == Method::DELETE,
            "/api/user/sessions/{id}",
            Action::SessionRevoke,
        ),
        (
            *method == Method::POST,
            "/api/user/sessions/revoke-all",
            Action::SessionsRevokeAll,
        ),
        (reads, "/api/user/devices", Action::DevicesList),
        (reads, "/api/user/login-history", Action::LoginHistory),
        (
            *method == Method::POST,
            "/api/user/sign-ins/secure-account",
            Action::SecureAccount,
        ),
        (reads, "/api/user/security-score", Action::SecurityScore),
        (
            *method == Method::POST,
            "/api/user/profile",
            Action::ProfileUpdate,
        ),
        (reads, "/api/user/quota", Action::QuotaGet),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

/// Decode one segment of the full request path.
fn segment(path: &str, index: usize) -> String {
    setjoin_http_wire::query::path_text(path.split('/').nth(index).unwrap_or(""))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImapBody {
    expose_all: Option<bool>,
    show_subscribed_only: Option<bool>,
    exposed_tag_ids: Option<Vec<i64>>,
    folder_separator: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DelayBody {
    undo_send_delay: i64,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NewsletterBody {
    bundle_newsletters: Option<bool>,
    opted_out_lists: Option<Vec<String>>,
}
/// `is_default`: accepts both JSON booleans (`true`/`false`) and legacy JSON strings
/// (`"true"`/`"false"`) (Issue #232).
#[derive(Default)]
struct BoolOrString(bool);
impl<'de> serde::Deserialize<'de> for BoolOrString {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = BoolOrString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a boolean or boolean string")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<BoolOrString, E> {
                Ok(BoolOrString(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<BoolOrString, E> {
                match v {
                    "true" => Ok(BoolOrString(true)),
                    "false" => Ok(BoolOrString(false)),
                    _ => Err(E::custom("expected true or false")),
                }
            }
        }
        decoder.deserialize_any(V)
    }
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SignatureBody {
    alias_email: String,
    signature_html: String,
    signature_text: String,
    is_default: BoolOrString,
    default_for: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileBody {
    display_name: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefsBody {
    push_enabled: bool,
    push_sound: String,
    #[serde(default)]
    stop_push_when_desktop_online: bool,
    dnd_start: Option<String>,
    dnd_end: Option<String>,
    dnd_days: i64,
    mail_notifications: String,
    calendar_reminders: bool,
    task_reminders: bool,
    #[serde(default)]
    read_receipt_policy: String,
    #[serde(default)]
    chat_notifications: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationBody {
    device_fingerprint: Option<String>,
    preferences: setjoin_http_wire::input::Object<PrefsBody>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VipBody {
    email: String,
    #[serde(default)]
    vip: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VacationBody {
    enabled: Option<bool>,
    subject: String,
    body_internal: String,
    body_internal_html: String,
    body_external: String,
    body_external_html: String,
    start_date: Option<String>,
    end_date: Option<String>,
    external_audience: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegationBody {
    enabled: bool,
    delegate_user_id: i64,
    // The settings form echoes display metadata. Only the ID selects the delegate.
    #[serde(default, rename = "delegate_name")]
    _name: String,
    #[serde(default, rename = "delegate_email")]
    _email: String,
    starts_at: Option<String>,
    ends_at: Option<String>,
}

/// Sync preferences require one bounded object with documented fields.
async fn sync_body(r: &mut Request<Body>) -> Option<sync::SyncPut> {
    let map = read_json_object::<serde_json::Map<String, serde_json::Value>>(r, 4096)
        .await
        .ok()?;
    let mut out = sync::SyncPut::default();
    for (key, value) in map {
        match key.as_str() {
            "optIn" => out.opt_in = Some(value.as_bool()?),
            "windowDays" => out.window_days = Some(value.as_i64()?),
            "backgroundSyncEnabled" => out.background = Some(value.as_bool()?),
            "automaticNetwork" => out.network = Some(value.as_str()?.to_owned()),
            "attachmentPrefetch" => out.prefetch = Some(value.as_str()?.to_owned()),
            _ => return None,
        }
    }
    if out.opt_in.is_some() && out.window_days.is_some() {
        // The original full form defaults an omitted boolean to false.
        out.background.get_or_insert(false);
    }
    out.valid().then_some(out)
}

/// The directory join uses the read-only worker contract. The verified
/// delegator is its only parameter and the transaction must close cleanly.
async fn delegation_get(
    worker: &WorkerPool,
    user: &setjoin_authz::principals::UserPrincipal,
) -> Result<String, setjoin_pg::StatementFailure> {
    let uid = user.user().get();
    let mut tx = worker.begin_repeatable_read_only().await?;
    let rows = tx
        .query_contract(&setjoin_user_settings::sql::DELEGATION_GET, &[&uid])
        .await;
    tx.rollback().await?;
    prefs::parse_delegation_get(&rows?)
}

fn status_body(status: &str) -> String {
    setjoin_user_settings::done(format!(
        "{{\"status\":{}}}",
        setjoin_user_settings::s(status)
    ))
}

/// Request size is bounded by the front door.
const SETTINGS_BODY: usize = 16 << 20;
const SIGNATURE_BODY: usize = 128 << 10;

impl<K: KeySource + 'static> Intercept for UserSettingsRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, worker, keys, issuer, factory) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let what = action(r.method(), r.uri().path()).expect("matched route");
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                return c.problem(503, "service unavailable", "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return c.problem(500, "database error", &id);
            };
            let json =
                |body: String| crate::jmap::reply::response(body, c.identity.proto, id.clone());
            let loaded = |result: Result<String, setjoin_pg::StatementFailure>| match result {
                Ok(body) => json(body),
                Err(_) => c.problem(500, "database error", &id),
            };
            // The four settings acknowledgements use a text/plain media type.
            let raw_ok = || {
                let mut response = json(db::ok_body());
                response.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                response
            };
            let failed = |e: CommandOutcome<(), setjoin_pg::StatementFailure>| match e {
                CommandOutcome::Committed(()) => raw_ok(),
                CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                CommandOutcome::Unknown { operation } => unknown_outcome(operation, &c, &id),
            };
            let path = r.uri().path().to_owned();
            // Known reducer validation failures carry a route-specific detail.
            let saved = |outcome: CommandOutcome<(), setjoin_pg::StatementFailure>,
                         business: Option<(&[&str], &str)>| match outcome {
                CommandOutcome::Committed(()) => json(prefs::saved_body()),
                CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
                    if business.is_some_and(|(codes, _)| {
                        e.sqlstate.as_deref().is_some_and(|c| codes.contains(&c))
                    }) =>
                {
                    c.problem(400, business.map_or("", |b| b.1), &id)
                }
                CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                CommandOutcome::Unknown { operation } => unknown_outcome(operation, &c, &id),
            };
            match what {
                Action::ImapGet => loaded(db::imap_get(&factory, &user).await),
                Action::ImapPut => {
                    let Ok(body) = read_json_object::<ImapBody>(&mut r, SETTINGS_BODY).await else {
                        return c.problem(400, "invalid json", &id);
                    };
                    let body = db::ImapPut {
                        expose_all: body.expose_all,
                        show_subscribed_only: body.show_subscribed_only,
                        exposed_tag_ids: body.exposed_tag_ids,
                        folder_separator: body.folder_separator,
                    };
                    failed(db::imap_put(&factory, &user, &body, operation).await)
                }
                Action::ViewGet => loaded(db::view_get(&factory, &user).await),
                Action::ViewPut => {
                    let Ok(raw) =
                        read_json_body::<Box<serde_json::value::RawValue>>(&mut r, SETTINGS_BODY)
                            .await
                    else {
                        return c.problem(400, "invalid json", &id);
                    };
                    // The view document is an extensible object or a null reset.
                    let value = match serde_json::from_str::<serde_json::Value>(raw.get()) {
                        Ok(v @ (serde_json::Value::Object(_) | serde_json::Value::Null)) => v,
                        _ => return c.problem(400, "invalid json", &id),
                    };
                    if let Some(window) = value.get("offlineWindow") {
                        if !window.as_str().is_some_and(db::valid_offline_window) {
                            return c.problem(400, "invalid offlineWindow", &id);
                        }
                    }
                    // This document is open to extensions. Preserve their exact numeric
                    // literals when passing the validated document to jsonb.
                    failed(db::view_put(&factory, &user, raw.get(), operation).await)
                }
                Action::UndoGet => loaded(db::undo_get(&factory, &user).await),
                Action::UndoPut => {
                    let Ok(body) = read_json_object::<DelayBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid json", &id);
                    };
                    let delay = db::clamp_delay(body.undo_send_delay);
                    match db::undo_put(&factory, &user, delay, operation).await {
                        CommandOutcome::Committed(()) => json(db::undo_body(delay)),
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::NewsletterGet => loaded(db::newsletter_get(&factory, &user).await),
                Action::NewsletterPut => {
                    let Ok(body) = read_json_object::<NewsletterBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid json", &id);
                    };
                    let mut patch = serde_json::Map::new();
                    if let Some(bundle) = body.bundle_newsletters {
                        patch.insert("bundleNewsletters".into(), bundle.into());
                    }
                    if let Some(lists) = body.opted_out_lists {
                        patch.insert("newsletterOptouts".into(), lists.into());
                    }
                    let patch = serde_json::Value::Object(patch).to_string();
                    failed(db::newsletter_put(&factory, &user, &patch, operation).await)
                }
                Action::SignatureList => loaded(db::signature_list(&factory, &user).await),
                Action::SignaturePut => {
                    let Ok(body) = read_json_object::<SignatureBody>(&mut r, SIGNATURE_BODY).await
                    else {
                        return c.problem(400, "invalid json", &id);
                    };
                    if body.alias_email.is_empty() {
                        return c.problem(400, "alias_email is required", &id);
                    }
                    if body.alias_email.len() > 320 {
                        return c.problem(400, "alias_email is too long", &id);
                    }
                    if body.signature_html.len() > 64 << 10 {
                        return c.problem(400, "signature_html is too long", &id);
                    }
                    if body.signature_text.len() > 8 << 10 {
                        return c.problem(400, "signature_text is too long", &id);
                    }
                    match db::signature_others(&factory, &user, &body.alias_email).await {
                        Ok(others) if others >= db::MAX_SIGNATURES => {
                            return c.problem(400, "signature limit reached", &id);
                        }
                        Ok(_) => {}
                        Err(_) => return c.problem(500, "database error", &id),
                    }
                    let default_for = if body.default_for.is_empty() {
                        "none"
                    } else {
                        body.default_for.as_str()
                    };
                    if !matches!(default_for, "new" | "reply" | "both" | "none") {
                        return c.problem(400, "invalid default_for", &id);
                    }
                    match db::signature_put(
                        &factory,
                        &user,
                        &body.alias_email,
                        &body.signature_html,
                        &body.signature_text,
                        body.is_default.0,
                        default_for,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(true) => raw_ok(),
                        CommandOutcome::Committed(false) => {
                            c.problem(400, "signature limit reached", &id)
                        }
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::NotificationGet => loaded(prefs::notification_get(&factory, &user).await),
                Action::NotificationPut => {
                    let Ok(body) =
                        read_json_object::<NotificationBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    let fingerprint = match body.device_fingerprint.as_deref() {
                        Some(raw) if !raw.is_empty() => {
                            match setjoin_contracts::ids::parse_uuid(raw) {
                                Some(parsed) => Some(parsed),
                                None => return c.problem(400, "invalid device_fingerprint", &id),
                            }
                        }
                        _ => None,
                    };
                    let p = body.preferences.0;
                    if !p.read_receipt_policy.is_empty()
                        && !prefs::valid_read_receipt_policy(&p.read_receipt_policy)
                    {
                        return c.problem(400, "invalid read_receipt_policy", &id);
                    }
                    if !p.chat_notifications.is_empty()
                        && !prefs::valid_chat_notifications(&p.chat_notifications)
                    {
                        return c.problem(400, "invalid chat_notifications", &id);
                    }
                    let put = prefs::NotificationPut {
                        fingerprint,
                        push_enabled: p.push_enabled,
                        push_sound: p.push_sound,
                        stop_push_when_desktop_online: p.stop_push_when_desktop_online,
                        dnd_start: p.dnd_start,
                        dnd_end: p.dnd_end,
                        dnd_days: p.dnd_days,
                        mail_notifications: p.mail_notifications,
                        calendar_reminders: p.calendar_reminders,
                        task_reminders: p.task_reminders,
                        read_receipt_policy: p.read_receipt_policy,
                        chat_notifications: p.chat_notifications,
                    };
                    saved(
                        prefs::notification_put(&factory, &user, &put, operation).await,
                        None,
                    )
                }
                Action::VipGet => loaded(prefs::vip_get(&factory, &user).await),
                Action::VipPut => {
                    let Ok(body) = read_json_object::<VipBody>(&mut r, SETTINGS_BODY).await else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    if body.email.trim().is_empty() {
                        return c.problem(400, "email required", &id);
                    }
                    saved(
                        prefs::vip_put(&factory, &user, &body.email, body.vip, operation).await,
                        None,
                    )
                }
                Action::VacationGet => {
                    let Ok(primary) = prefs::primary_mailbox(&factory, &user).await else {
                        return c.problem(500, "database error", &id);
                    };
                    let Some(mb_id) =
                        primary.and_then(|n| setjoin_contracts::ids::MailboxId::new(n).ok())
                    else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    let Ok(mb_p) = factory
                        .mint_mailbox_from_authorized(&auth, mb_id, &client_ip)
                        .await
                    else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    let Ok(read_cap) = mb_p.require_read() else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    loaded(prefs::vacation_get(&factory, &read_cap).await)
                }
                Action::VacationPut => {
                    let Ok(mut body) =
                        read_json_object::<VacationBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    if body.external_audience.is_empty() {
                        body.external_audience = "all".into();
                    }
                    if !prefs::valid_external_audience(&body.external_audience) {
                        return c.problem(400, "invalid external_audience", &id);
                    }
                    let Some(enabled) = body.enabled else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    let Ok(primary) = prefs::primary_mailbox(&factory, &user).await else {
                        return c.problem(500, "database error", &id);
                    };
                    let Some(mb_id) =
                        primary.and_then(|n| setjoin_contracts::ids::MailboxId::new(n).ok())
                    else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    let Ok(mb_p) = factory
                        .mint_mailbox_from_authorized(&auth, mb_id, &client_ip)
                        .await
                    else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    let Ok(mutate_cap) = mb_p.require_mutate() else {
                        return c.problem(404, "mailbox not found", &id);
                    };
                    let put = prefs::VacationPut {
                        enabled,
                        subject: body.subject,
                        body_internal: body.body_internal,
                        body_internal_html: body.body_internal_html,
                        body_external: body.body_external,
                        body_external_html: body.body_external_html,
                        start_date: body.start_date,
                        end_date: body.end_date,
                        external_audience: body.external_audience,
                    };
                    saved(
                        prefs::vacation_put(&factory, &mutate_cap, &put, operation).await,
                        Some((
                            &["BZ046", "BZ047", "22007", "22008"],
                            "invalid automatic-reply settings",
                        )),
                    )
                }
                Action::DelegationGet => {
                    let Some(pool) = worker.as_ref() else {
                        return c.problem(500, "database error", &id);
                    };
                    loaded(delegation_get(pool, &user).await)
                }
                Action::DelegationPut => {
                    let Ok(body) = read_json_object::<DelegationBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    let (mut delegate, mut starts, mut ends) = (None, None, None);
                    if body.enabled && body.delegate_user_id != 0 {
                        delegate = Some(body.delegate_user_id);
                        starts = body.starts_at;
                        ends = body.ends_at;
                    }
                    saved(
                        prefs::delegation_put(&factory, &user, delegate, &starts, &ends, operation)
                            .await,
                        Some((
                            &["BZ119", "22007", "22008"],
                            "invalid approval-delegation settings",
                        )),
                    )
                }
                Action::SyncPut => {
                    let absent = || c.problem(404, "not found", &id);
                    let Ok(primary) = prefs::primary_mailbox(&factory, &user).await else {
                        return c.problem(500, "database error", &id);
                    };
                    let Some(mb_id) =
                        primary.and_then(|n| setjoin_contracts::ids::MailboxId::new(n).ok())
                    else {
                        return absent();
                    };
                    let Ok(mb_p) = factory
                        .mint_mailbox_from_authorized(&auth, mb_id, &client_ip)
                        .await
                    else {
                        return absent();
                    };
                    let (Ok(read_cap), Ok(mutate_cap)) =
                        (mb_p.require_read(), mb_p.require_mutate())
                    else {
                        return absent();
                    };
                    let device = match sync::device(&factory, &user, auth.device_id()).await {
                        Ok(Some(device)) => device,
                        Ok(None) => return absent(),
                        Err(_) => return c.problem(500, "database error", &id),
                    };
                    let Ok(unlock) = sync::unlock_methods(&factory).await else {
                        return c.problem(500, "database error", &id);
                    };
                    let Some(request) = sync_body(&mut r).await else {
                        return c.problem(400, "invalid sync preferences", &id);
                    };
                    if request
                        .window_days
                        .is_some_and(|days| days > i64::from(i32::MAX))
                    {
                        return c.problem(500, "sync preferences update failed", &id);
                    }
                    match sync::put(&factory, &mutate_cap, device, &request, operation).await {
                        CommandOutcome::Committed(()) => {
                            let Ok(refreshed) =
                                sync::capabilities(&factory, &read_cap, device, unlock).await
                            else {
                                return c.problem(500, "database error", &id);
                            };
                            let wrapped = serde_json::json!({ "effectiveCapabilities": refreshed });
                            json(setjoin_http_wire::json_line(&wrapped))
                        }
                        CommandOutcome::RolledBack(rejection) => {
                            let instance = path.strip_prefix("/api").unwrap_or(&path).to_owned();
                            crate::offline::classified(&rejection, &c, &id, &instance)
                                .unwrap_or_else(|| {
                                    c.problem(500, "sync preferences update failed", &id)
                                })
                        }
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::SessionsList => {
                    loaded(security::sessions_list(&factory, &user, auth.token_id()).await)
                }
                Action::DevicesList => loaded(security::devices_list(&factory, &user).await),
                Action::LoginHistory => {
                    // Invalid limits use the default page size. Bound offsets separately.
                    let uri = r.uri();
                    let number = |name: &str| {
                        crate::admin_identity_input::query(uri, name)
                            .map_or(0, |v| crate::admin_identity_input::atoi(&v))
                    };
                    let limit = match number("limit") {
                        n if n <= 0 || n > 200 => 50,
                        n => n,
                    };
                    let offset = number("offset").clamp(0, 1_000_000);
                    let outcome =
                        crate::admin_identity_input::query(uri, "outcome").unwrap_or_default();
                    loaded(
                        security::login_history(
                            &factory,
                            &user,
                            auth.token_id(),
                            &outcome,
                            limit,
                            offset,
                        )
                        .await,
                    )
                }
                Action::ProfileUpdate => {
                    let Ok(body) = read_json_object::<ProfileBody>(&mut r, SETTINGS_BODY).await
                    else {
                        return c.problem(400, "invalid JSON", &id);
                    };
                    let name = profile::trim(&body.display_name);
                    if name.is_empty() {
                        return c.problem(400, "display name is required", &id);
                    }
                    if name.chars().count() > profile::MAX_NAME_RUNES {
                        return c.problem(400, "display name is too long", &id);
                    }
                    match profile::profile_update(&factory, &user, name, operation).await {
                        CommandOutcome::Committed(()) => json(profile::updated_body(name)),
                        CommandOutcome::RolledBack(_) => {
                            c.problem(500, "failed to update profile", &id)
                        }
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::QuotaGet => match profile::quota_get(&factory, &user).await {
                    Some(body) => json(body),
                    None => c.problem(500, "database error", &id),
                },
                Action::SecurityScore => loaded(security::security_score(&factory, &user).await),
                Action::SessionRevoke => {
                    let target = segment(&path, 4);
                    if target.is_empty() {
                        return c.problem(400, "session id required", &id);
                    }
                    match security::session_revoke(&factory, &user, &target, operation).await {
                        CommandOutcome::Committed(security::Revoked::Revoked) => {
                            json(status_body("revoked"))
                        }
                        CommandOutcome::Committed(security::Revoked::NotFound) => {
                            c.problem(404, "not found", &id)
                        }
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::SessionsRevokeAll => {
                    match security::sessions_revoke_all(&factory, &user, operation).await {
                        CommandOutcome::Committed(()) => json(status_body("revoked-all")),
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::SecureAccount => {
                    match security::secure_account(&factory, &user, &client_ip, operation).await {
                        CommandOutcome::Committed(()) => json(status_body("secured")),
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
                Action::SignatureDelete => {
                    let Ok(target) = segment(&path, 4).parse::<i64>() else {
                        return c.problem(400, "invalid signature id", &id);
                    };
                    match db::signature_delete(&factory, &user, target, operation).await {
                        CommandOutcome::Committed(true) => {
                            setjoin_http_wire::response::no_content(c.identity.proto, &id)
                        }
                        CommandOutcome::Committed(false) => {
                            c.problem(404, "signature not found", &id)
                        }
                        CommandOutcome::RolledBack(_) => c.problem(500, "database error", &id),
                        CommandOutcome::Unknown { operation } => {
                            unknown_outcome(operation, &c, &id)
                        }
                    }
                }
            }
        })
    }
}
