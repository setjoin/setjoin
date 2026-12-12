//! F08 Platform HTTP handlers, decoders, and routing (#684).
pub mod admission;
pub mod airgap;
pub mod deploy;
pub mod input;
pub mod jobs;
pub mod office_response;
pub mod recovery_admin;
pub mod terms;
pub mod updates;
pub mod upgrades;
pub mod webhooks;

use crate::{config, features, health, system as db, welcome};
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::query_param;
use setjoin_http_wire::response::{
    accept_language as language, render_problem as render, status_problem, unknown_outcome,
};
use setjoin_pg::{CommandOutcome, StatementFailure};

pub use setjoin_http_wire::response::{Body, BoxError, BoxFuture, RequestContext};

pub trait PlatformInfraPort: Send + Sync {
    fn reload_config(&self) -> BoxFuture<'_, Result<(), String>>;
    fn has_configuration(&self) -> bool;
    fn health_verdict<'a>(
        &'a self,
        factory: &'a TxFactory,
        admin: &'a AdminPermissionProof,
    ) -> BoxFuture<'a, health::Verdict>;
    fn welcome_test_send<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        actor_id: i64,
        subject: &'a str,
        body_text: &'a str,
        body_html: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<(), StatementFailure>, ()>>;
}

pub(crate) use setjoin_http_wire::response::random_operation;

pub use setjoin_http_wire::query::{segment, segment_path};

use setjoin_http_wire::input::read_json_object as json_body;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Reload,
    Version,
    SchemaVersion,
    Status,
    Health,
    BackupList,
    BackupEnqueue,
    BackupDownload,
    BackupDelete,
    ConfigList,
    ConfigGet,
    ConfigExport,
    ConfigSet,
    ConfigImport,
    AdminHealth,
    SwitchesList,
    SwitchUpdate,
    FeaturesList,
    FeatureMode,
    FeatureSet,
    FeatureDelete,
    SodGet,
    SodSet,
    WelcomeGet,
    WelcomePut,
    WelcomeTest,
    JitGet,
    JitPut,
    AuthList,
    AuthUpdate,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let (post, delete) = (*method == Method::POST, *method == Method::DELETE);
    let put = *method == Method::PUT;
    let table: [(bool, &str, Action); 30] = [
        (post, "/api/admin/reload", Action::Reload),
        (reads, "/api/admin/system/version", Action::Version),
        (
            reads,
            "/api/admin/system/schema-version",
            Action::SchemaVersion,
        ),
        (reads, "/api/admin/system/status", Action::Status),
        (reads, "/api/admin/system/health", Action::Health),
        (reads, "/api/admin/system/backup/list", Action::BackupList),
        (post, "/api/admin/system/backup", Action::BackupEnqueue),
        (
            reads,
            "/api/admin/system/backup/download",
            Action::BackupDownload,
        ),
        (delete, "/api/admin/system/backup", Action::BackupDelete),
        (reads, "/api/admin/system/config", Action::ConfigList),
        (reads, "/api/admin/system/config/{key}", Action::ConfigGet),
        (put, "/api/admin/system/config/{key}", Action::ConfigSet),
        (
            reads,
            "/api/admin/system/config/export",
            Action::ConfigExport,
        ),
        (
            post,
            "/api/admin/system/config/import",
            Action::ConfigImport,
        ),
        (reads, "/api/admin/health", Action::AdminHealth),
        (reads, "/api/admin/features", Action::FeaturesList),
        (reads, "/api/admin/switches", Action::SwitchesList),
        (put, "/api/admin/switches/{key}", Action::SwitchUpdate),
        (
            put,
            "/api/admin/features/registry-mode",
            Action::FeatureMode,
        ),
        (put, "/api/admin/features/{key}", Action::FeatureSet),
        (delete, "/api/admin/features/{key}", Action::FeatureDelete),
        (reads, "/api/admin/dengbao/sod-mode", Action::SodGet),
        (put, "/api/admin/dengbao/sod-mode", Action::SodSet),
        (reads, "/api/admin/system/welcome-email", Action::WelcomeGet),
        (put, "/api/admin/system/welcome-email", Action::WelcomePut),
        (
            post,
            "/api/admin/system/welcome-email/test",
            Action::WelcomeTest,
        ),
        (reads, "/api/admin/system/jit-defaults", Action::JitGet),
        (put, "/api/admin/system/jit-defaults", Action::JitPut),
        (reads, "/api/admin/auth/methods", Action::AuthList),
        (put, "/api/admin/auth/methods/{slug}", Action::AuthUpdate),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| {
            *ok && setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| setjoin_edge_contract::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

pub fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::BackupEnqueue | Action::BackupDelete => &crate::BACKUP_WRITE,
        Action::Reload
        | Action::ConfigSet
        | Action::ConfigImport
        | Action::FeatureMode
        | Action::FeatureSet
        | Action::SwitchUpdate
        | Action::FeatureDelete
        | Action::WelcomePut
        | Action::WelcomeTest => &crate::SYSTEM_CONFIG,
        Action::AdminHealth => &crate::MAIL_CONSOLE,
        Action::SodGet | Action::SodSet => &crate::SECURITY_WRITE,
        Action::JitGet | Action::JitPut => &crate::ROLES_MANAGE,
        Action::AuthList => &crate::AUTH_CONSOLE,
        Action::AuthUpdate => &crate::IDENTITY_WRITE,
        _ => &crate::SYSTEM_CONSOLE,
    }
}

pub fn reason_area(what: Action) -> Option<(&'static str, &'static str)> {
    match what {
        Action::FeatureMode | Action::FeatureSet | Action::FeatureDelete => {
            Some(("system", "system.config"))
        }
        Action::SodSet => Some(("security", "security.write")),
        _ => None,
    }
}

fn is_group_b(what: Action) -> bool {
    matches!(
        what,
        Action::AdminHealth
            | Action::SwitchesList
            | Action::FeaturesList
            | Action::FeatureMode
            | Action::FeatureSet
            | Action::SwitchUpdate
            | Action::FeatureDelete
            | Action::SodGet
            | Action::SodSet
            | Action::WelcomeGet
            | Action::WelcomePut
            | Action::WelcomeTest
            | Action::JitGet
            | Action::JitPut
            | Action::AuthList
            | Action::AuthUpdate
    )
}

#[derive(Default)]
struct SetBody {
    value: Option<String>,
    encrypted: bool,
}

impl<'de> serde::Deserialize<'de> for SetBody {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = SetBody;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<SetBody, E> {
                Ok(SetBody::default())
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<SetBody, M::Error> {
                let mut body = SetBody::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "value" => {
                            let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                            body.value = Some(raw.get().to_owned());
                        }
                        "encrypted" => {
                            if let Some(flag) = map.next_value::<Option<bool>>()? {
                                body.encrypted = flag;
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(body)
            }
        }
        decoder.deserialize_any(Fields)
    }
}

const IMPORT_BYTES: usize = 4 << 20;
const IMPORT_ITEMS: usize = 512;

enum Import {
    Done { imported: i64, skipped: i64 },
    Refused(Response<Body>),
}

use setjoin_http_wire::input::read_capped;

fn skip_space(data: &[u8], mut at: usize) -> usize {
    while data
        .get(at)
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        at += 1;
    }
    at
}

#[allow(clippy::too_many_arguments)]
async fn run_import(
    factory: &TxFactory,
    user: &UserPrincipal,
    admin: &AdminPermissionProof,
    operation: [u8; 16],
    raw: &[u8],
    over: bool,
    c: &RequestContext<'_>,
    id: &str,
) -> Import {
    let ended = |over: bool| {
        if over {
            status_problem(413, "config payload too large", c.scheme, id)
        } else {
            status_problem(400, "invalid JSON", c.scheme, id)
        }
    };
    if over || setjoin_http_wire::input::json_text(raw).is_err() {
        return Import::Refused(ended(over));
    }
    let data = raw;
    let mut at = skip_space(data, 0);
    if at >= data.len() {
        return Import::Refused(ended(over));
    }
    if data[at] != b'[' {
        return Import::Refused(status_problem(400, "invalid JSON", c.scheme, id));
    }
    at += 1;
    let (mut imported, mut skipped, mut first) = (0i64, 0i64, true);
    loop {
        at = skip_space(data, at);
        match data.get(at) {
            None => return Import::Refused(ended(over)),
            Some(b']') => break,
            Some(_) => {}
        }
        if imported + skipped + 1 > IMPORT_ITEMS as i64 {
            return Import::Refused(status_problem(413, "too many config items", c.scheme, id));
        }
        if !first {
            if data[at] != b',' {
                return Import::Refused(status_problem(400, "invalid JSON", c.scheme, id));
            }
            at = skip_space(data, at + 1);
        }
        first = false;
        let mut stream =
            serde_json::Deserializer::from_slice(&data[at..]).into_iter::<serde_json::Value>();
        let item = match stream.next() {
            Some(Ok(item)) => item,
            None => return Import::Refused(ended(over)),
            Some(Err(e)) if e.is_eof() => return Import::Refused(ended(over)),
            Some(Err(_)) => {
                return Import::Refused(status_problem(400, "invalid JSON", c.scheme, id))
            }
        };
        at += stream.byte_offset();
        let object = match &item {
            serde_json::Value::Object(map) => map,
            serde_json::Value::Null => continue,
            _ => return Import::Refused(status_problem(400, "invalid JSON", c.scheme, id)),
        };
        let key = object.get("key").and_then(|v| v.as_str()).unwrap_or("");
        if key.is_empty() {
            continue;
        }
        if !config::WRITABLE.contains(&key) {
            let body = crate::done(format!(
                "{{\"error\":{}}}",
                serde_json::Value::String(format!(
                    "config key {} cannot be imported",
                    setjoin_contracts::go_quote::quote(key.as_bytes())
                ))
            ));
            return Import::Refused(setjoin_http_wire::response::json_response(
                body,
                hyper::StatusCode::FORBIDDEN,
                c.scheme,
                id,
            ));
        }
        let Some(raw_value) = object.get("value") else {
            eprintln!("setjoin-gateway: config import skipped key={key:?} reason=missing_value");
            skipped += 1;
            continue;
        };
        let Some(value) = raw_value.as_str() else {
            eprintln!("setjoin-gateway: config import skipped key={key:?} reason=non_string_value");
            skipped += 1;
            continue;
        };
        if value == config::REDACTED {
            eprintln!(
                "setjoin-gateway: config import skipped key={key:?} reason=redacted_placeholder"
            );
            skipped += 1;
            continue;
        }
        let description = match object.get("description") {
            None | Some(serde_json::Value::Null) => Some(None),
            Some(serde_json::Value::String(text)) => Some(Some(text.as_str())),
            Some(_) => None,
        };
        let Some(description) = description else {
            eprintln!(
                "setjoin-gateway: config import skipped key={key:?} reason=non_string_description"
            );
            skipped += 1;
            continue;
        };
        let mut op = operation;
        op[14..16].copy_from_slice(&((imported + skipped) as u16).to_be_bytes());
        match config::import_item(factory, user, admin, key, value, description, op).await {
            CommandOutcome::Committed(()) => imported += 1,
            CommandOutcome::RolledBack(rejection) => {
                let reason = match &rejection {
                    setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => {
                        format!(
                            "sqlstate={} message={}",
                            e.sqlstate.as_deref().unwrap_or("none"),
                            e.message
                        )
                    }
                    other => format!("{other:?}"),
                };
                eprintln!(
                    "setjoin-gateway: config import skipped key={key:?} reason=db_rejected ({reason})"
                );
                skipped += 1;
            }
            CommandOutcome::Unknown { operation } => {
                return Import::Refused(unknown_outcome(
                    &setjoin_pg::operation_hex(operation),
                    c.scheme,
                    id,
                ))
            }
        }
    }
    Import::Done { imported, skipped }
}

fn memory_mb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib / 1024)
}

struct Call<'a> {
    factory: &'a TxFactory,
    infra: &'a dyn PlatformInfraPort,
    user: &'a UserPrincipal,
    admin: &'a AdminPermissionProof,
    operation: [u8; 16],
    c: &'a RequestContext<'a>,
    id: &'a str,
    path: &'a str,
    lang: &'a str,
    ip: &'a str,
    head: bool,
}

impl Call<'_> {
    async fn update_switch(
        &self,
        key: &str,
        enabled: bool,
        reason: &str,
        require_registered: bool,
    ) -> Response<Body> {
        match features::update_switch(
            self.factory,
            self.admin,
            key,
            enabled,
            require_registered,
            self.ip,
            reason,
            self.operation,
        )
        .await
        {
            CommandOutcome::Committed(true) => {
                setjoin_http_wire::response::no_content(self.c.scheme, self.id)
            }
            CommandOutcome::Committed(false) => {
                let _ = crate::console_denied(
                    self.factory,
                    self.user,
                    self.path,
                    "system.config",
                    self.operation,
                )
                .await;
                self.error(403, "Forbidden")
            }
            CommandOutcome::RolledBack(rejection) => match rejection {
                setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => {
                    match features::reducer_problem(&e) {
                        Some(problem) => {
                            self.feature(problem.status, &problem.kind, problem.detail)
                        }
                        None => self.internal(),
                    }
                }
                _ => self.internal(),
            },
            CommandOutcome::Unknown { operation } => self.unknown(operation),
        }
    }

    fn json(&self, body: String, status: u16) -> Response<Body> {
        setjoin_http_wire::response::chunked_json_response(
            body,
            status,
            self.head,
            self.c.scheme,
            self.id,
        )
    }
    fn error(&self, status: u16, detail: &str) -> Response<Body> {
        status_problem(status, detail, self.c.scheme, self.id)
    }
    fn problem(&self, problem: Problem) -> Response<Body> {
        render(
            &problem.instance(self.path),
            Some(self.lang),
            self.c.scheme,
            self.id,
        )
    }
    fn detail(&self, status: u16, detail: &str) -> Response<Body> {
        self.problem(Problem::new(status, detail))
    }
    fn database(&self) -> Response<Body> {
        self.detail(500, "database error")
    }
    fn internal(&self) -> Response<Body> {
        self.problem(
            Problem::new(500, "An unexpected error occurred. Please try again.")
                .kind("https://setjoin.com/errors/internal-error"),
        )
    }
    fn feature(&self, status: u16, code: &str, detail: &str) -> Response<Body> {
        let kind = format!("https://setjoin.com/problems/feature-registry/{code}");
        self.problem(Problem::new(status, detail).kind(&kind).code(code))
    }
    fn unknown(&self, operation: OperationId) -> Response<Body> {
        unknown_outcome(
            &setjoin_pg::operation_hex(operation),
            self.c.scheme,
            self.id,
        )
    }
}

fn mapped<T, U, E>(outcome: CommandOutcome<T, E>, f: impl FnOnce(T) -> U) -> CommandOutcome<U, E> {
    match outcome {
        CommandOutcome::Committed(v) => CommandOutcome::Committed(f(v)),
        CommandOutcome::RolledBack(r) => CommandOutcome::RolledBack(r),
        CommandOutcome::Unknown { operation } => CommandOutcome::Unknown { operation },
    }
}

fn feature_reason(r: &Request<Body>) -> Result<String, (&'static str, &'static str)> {
    let raw = r
        .headers()
        .get("x-audit-reason")
        .map(|value| std::str::from_utf8(value.as_bytes()))
        .transpose()
        .map_err(|_| ("invalid_audit_reason", "audit reason must be valid UTF-8"))?
        .unwrap_or_default();
    let reason = raw.trim().to_owned();
    if reason.is_empty() {
        return Err(("reason_required", "X-Audit-Reason is required"));
    }
    if reason.len() > 1024 || reason.chars().any(|c| c.is_control()) {
        return Err((
            "invalid_audit_reason",
            "audit reason must be at most 1024 UTF-8 bytes and contain no control characters",
        ));
    }
    Ok(reason)
}

async fn serve_b(
    what: Action,
    mut r: Request<Body>,
    call: Call<'_>,
    overrides: &features::Overrides,
) -> Response<Body> {
    let factory = call.factory;
    let user = call.user;
    let admin = call.admin;
    let path = r.uri().path().to_owned();
    match what {
        Action::AdminHealth => match call.infra.health_verdict(factory, admin).await {
            health::Verdict::Json { status, body } => call.json(body, status),
            health::Verdict::Internal => {
                let mut response = call.json("internal error\n".into(), 500);
                let headers = response.headers_mut();
                headers.insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                headers.append(
                    "x-content-type-options",
                    hyper::header::HeaderValue::from_static("nosniff"),
                );
                response
            }
        },
        Action::SwitchesList => match features::switches(factory, admin, overrides).await {
            Ok(body) => call.json(body, 200),
            Err(_) => call.internal(),
        },
        Action::SwitchUpdate => {
            let key = segment(&path, 4);
            if features::lookup(&key).is_none() {
                return call.feature(404, "unknown_switch", "No registered switch has this key");
            }
            if key == features::SOD_MODE_KEY {
                return call.feature(
                    403,
                    "protected_feature_key",
                    "Use the dedicated SoD mode endpoint",
                );
            }
            let reason = match feature_reason(&r) {
                Ok(reason) => reason,
                Err((code, detail)) => return call.feature(400, code, detail),
            };
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Update {
                enabled: bool,
            }
            let body = match input::strict::<Update>(&mut r, 8 << 10).await {
                Ok(body) => body,
                Err(detail) => return call.feature(400, "invalid_request", detail),
            };
            call.update_switch(&key, body.enabled, &reason, true).await
        }
        Action::FeaturesList => match features::list(factory, admin, overrides).await {
            Ok(body) => call.json(body, 200),
            Err(_) => call.internal(),
        },
        Action::FeatureSet | Action::FeatureDelete | Action::FeatureMode => {
            let is_mode = what == Action::FeatureMode;
            let key = segment(&path, 4);
            if !is_mode {
                if what == Action::FeatureSet && key == "registry-mode" {
                    return call.feature(
                        400,
                        "invalid_feature_key",
                        "registry-mode has a dedicated endpoint",
                    );
                }
                if !features::valid_key(&key) {
                    return call.feature(
                        400,
                        "invalid_feature_key",
                        "feature key must use dotted lowercase segments",
                    );
                }
                if what == Action::FeatureSet && key == features::SOD_MODE_KEY {
                    return call.feature(
                        403,
                        "protected_feature_key",
                        "use the dedicated SoD mode endpoint",
                    );
                }
            }
            let reason = match feature_reason(&r) {
                Ok(reason) => reason,
                Err((code, detail)) => return call.feature(400, code, detail),
            };
            let outcome = match what {
                Action::FeatureSet => {
                    let body = match input::strict::<input::EnabledBody>(&mut r, 8 << 10).await {
                        Ok(body) => body,
                        Err(detail) => return call.feature(400, "invalid_request", detail),
                    };
                    let Some(enabled) = body.enabled else {
                        return call.feature(400, "invalid_request", "enabled is required");
                    };
                    return call.update_switch(&key, enabled, &reason, false).await;
                }
                Action::FeatureDelete => mapped(
                    features::delete_unknown(
                        factory,
                        user,
                        admin,
                        &key,
                        call.ip,
                        &reason,
                        call.operation,
                    )
                    .await,
                    |()| None,
                ),
                _ => {
                    let body = match input::strict::<input::ModeBody>(&mut r, 8 << 10).await {
                        Ok(body) => body,
                        Err(detail) => return call.feature(400, "invalid_request", detail),
                    };
                    if body.mode != "observe" && body.mode != "enforce" {
                        return call.feature(
                            400,
                            "invalid_registry_mode",
                            "mode must be observe or enforce",
                        );
                    }
                    mapped(
                        features::set_registry_mode(
                            factory,
                            user,
                            admin,
                            &body.mode,
                            call.ip,
                            &reason,
                            call.operation,
                        )
                        .await,
                        Some,
                    )
                }
            };
            match outcome {
                CommandOutcome::Committed(None) => {
                    setjoin_http_wire::response::no_content(call.c.scheme, call.id)
                }
                CommandOutcome::Committed(Some(result)) => {
                    call.json(crate::done(config::compact(&result)), 200)
                }
                CommandOutcome::RolledBack(rejection) => {
                    let failure = match &rejection {
                        setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => {
                            Some(e)
                        }
                        _ => None,
                    };
                    match failure.and_then(features::reducer_problem) {
                        Some(p) => call.feature(p.status, &p.kind, p.detail),
                        None => call.internal(),
                    }
                }
                CommandOutcome::Unknown { operation } => call.unknown(operation),
            }
        }
        Action::SodGet => match crate::sod::get(factory, admin).await {
            Ok(body) => call.json(body, 200),
            Err(_) => call.internal(),
        },
        Action::SodSet => {
            let Ok(body) =
                setjoin_http_wire::input::read_json_object::<input::Sod>(&mut r, 64 << 20).await
            else {
                return call.detail(400, "request body must be JSON with an 'enabled' boolean");
            };
            match crate::sod::put(factory, admin, body.enabled, call.ip, call.operation).await {
                CommandOutcome::Committed(crate::sod::Set::Enabled(enabled)) => {
                    call.json(crate::sod::enabled_body(enabled), 200)
                }
                CommandOutcome::Committed(crate::sod::Set::Violations(body)) => {
                    call.json(body, 409)
                }
                CommandOutcome::RolledBack(_) => call.internal(),
                CommandOutcome::Unknown { operation } => call.unknown(operation),
            }
        }
        Action::WelcomeGet => match welcome::get(factory, admin).await {
            Ok(welcome::Read::Stored(raw)) => call.json(raw, 200),
            Ok(welcome::Read::Shell(body)) => call.json(body, 200),
            Err(_) => call.error(500, "database error"),
        },
        Action::WelcomePut => {
            let Ok(body) = json_body::<input::WelcomeBody>(&mut r, 1 << 20).await else {
                return call.error(400, "invalid JSON");
            };
            let config = welcome::Config {
                enabled: body.enabled,
                default_locale: body.default_locale,
                locales: body.locales.map(|locales| {
                    locales
                        .into_iter()
                        .map(|(k, setjoin_http_wire::input::Object(l))| {
                            (
                                k,
                                welcome::Locale {
                                    subject: l.subject,
                                    body_text: l.body_text,
                                    body_html: l.body_html,
                                },
                            )
                        })
                        .collect()
                }),
            };
            if let Err(message) = welcome::validate(&config) {
                return call.error(400, &message);
            }
            match welcome::put(
                factory,
                user,
                admin,
                &welcome::marshal(&config),
                call.operation,
            )
            .await
            {
                CommandOutcome::Committed(()) => {
                    setjoin_http_wire::response::no_content(call.c.scheme, call.id)
                }
                CommandOutcome::RolledBack(_) => call.error(500, "database error"),
                CommandOutcome::Unknown { operation } => call.unknown(operation),
            }
        }
        Action::WelcomeTest => {
            let Ok(body) = json_body::<input::WelcomeTest>(&mut r, 1 << 20).await else {
                return call.error(400, "invalid JSON");
            };
            if body.subject.is_empty() || body.body_text.is_empty() {
                return call.error(400, "subject and plain-text body are required");
            }
            let actor_id = user.user().get();
            match call
                .infra
                .welcome_test_send(
                    admin,
                    actor_id,
                    &body.subject,
                    &body.body_text,
                    &body.body_html,
                    call.operation,
                )
                .await
            {
                Ok(CommandOutcome::Committed(())) => setjoin_http_wire::response::empty_response(
                    hyper::StatusCode::ACCEPTED,
                    call.c.scheme,
                    call.id,
                ),
                Ok(CommandOutcome::RolledBack(_)) | Err(()) => {
                    call.error(500, "failed to send test email")
                }
                Ok(CommandOutcome::Unknown { operation }) => call.unknown(operation),
            }
        }
        Action::JitGet => match crate::jit::get(factory, admin).await {
            Ok(body) => call.json(body, 200),
            Err(_) => call.database(),
        },
        Action::JitPut => {
            let Ok(body) = json_body::<input::Jit>(&mut r, 4096).await else {
                return call.detail(400, "invalid JSON");
            };
            if body.minutes <= 0 {
                return call.detail(400, "defaultMaxDurationMinutes must be positive");
            }
            match crate::jit::put(
                factory,
                user,
                admin,
                body.minutes,
                body.required,
                call.operation,
            )
            .await
            {
                CommandOutcome::Committed(text) => call.json(text, 200),
                CommandOutcome::RolledBack(_) => call.database(),
                CommandOutcome::Unknown { operation } => call.unknown(operation),
            }
        }
        Action::AuthList => match crate::auth_methods::list(factory, admin).await {
            Ok(body) => call.json(body, 200),
            Err(_) => call.error(500, "database error"),
        },
        Action::AuthUpdate => {
            let slug = segment(&path, 5);
            let Ok(body) = json_body::<input::AuthPatch>(&mut r, 1 << 20).await else {
                return call.error(400, "invalid JSON");
            };
            if body.enabled.is_none() && body.priority.is_none() && body.config.is_none() {
                return call.error(400, "no fields to update");
            }
            let patch = crate::auth_methods::Patch {
                enabled: body.enabled,
                priority: body.priority,
                config: body.config,
            };
            match crate::auth_methods::update(factory, user, admin, &slug, &patch, call.operation)
                .await
            {
                CommandOutcome::Committed(true) => {
                    setjoin_http_wire::response::no_content(call.c.scheme, call.id)
                }
                CommandOutcome::Committed(false) => call.error(404, "auth method not found"),
                CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(e))
                    if e.sqlstate.as_deref() == Some("22P02") =>
                {
                    call.error(400, "invalid JSON in config")
                }
                CommandOutcome::RolledBack(_) => call.error(500, "database error"),
                CommandOutcome::Unknown { operation } => call.unknown(operation),
            }
        }
        _ => call.error(500, "database error"),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    what: Action,
    mut r: Request<Body>,
    c: RequestContext<'_>,
    factory: &TxFactory,
    infra: &dyn PlatformInfraPort,
    overrides: &features::Overrides,
    started: std::time::Instant,
    started_at: &str,
    user_principal: &UserPrincipal,
    admin_proof: &AdminPermissionProof,
    operation: [u8; 16],
    id: &str,
    go_path: &str,
) -> Response<Body> {
    let ip = c.client_ip.to_string();
    if what == Action::Reload {
        let (status, body) = match infra.reload_config().await {
            Ok(()) => (200, "{\"status\":\"reloaded\"}\n".to_owned()),
            Err(error) => (
                500,
                format!(
                    "{{\"error\":{}}}\n",
                    setjoin_http_wire::json_string(&format!("config reload failed: {error}"))
                ),
            ),
        };
        return setjoin_http_wire::response::json_response(
            body,
            hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
            c.scheme,
            id,
        );
    }
    if let Some((area, perm)) = reason_area(what) {
        if crate::reason_required(factory, admin_proof, area).await
            && r.headers()
                .get("x-audit-reason")
                .is_none_or(|v| v.as_bytes().is_empty())
        {
            crate::missing_reason(factory, user_principal, &ip, perm, operation).await;
            return status_problem(400, "reason_required", c.scheme, id);
        }
    }
    if is_group_b(what) {
        let lang = language(r.headers());
        let head = r.method() == Method::HEAD;
        let call = Call {
            factory,
            infra,
            user: user_principal,
            admin: admin_proof,
            operation,
            c: &c,
            id,
            path: go_path,
            lang: &lang,
            ip: &ip,
            head,
        };
        return serve_b(what, r, call, overrides).await;
    }
    let head = r.method() == Method::HEAD;
    let reply = |body: String, status: u16| {
        setjoin_http_wire::response::chunked_json_response(body, status, head, c.scheme, id)
    };
    let process = || db::Process {
        pid: std::process::id(),
        uptime_sec: started.elapsed().as_secs(),
        tasks: tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks() as u64,
        memory_mb: memory_mb(),
        started_at: started_at.to_owned(),
    };
    match what {
        Action::Reload => unreachable!("reload handled before command dispatch"),
        Action::Version => reply(db::version(), 200),
        Action::Status | Action::Health => reply(db::status(&process()), 200),
        Action::SchemaVersion => match db::schema_version(factory, admin_proof).await {
            Ok(body) => reply(body, 200),
            Err(e) => reply(
                crate::done(format!(
                    "{{\"error\":{}}}",
                    serde_json::Value::String(format!(
                        "schema-version query failed: {}",
                        e.message
                    ))
                )),
                500,
            ),
        },
        Action::BackupList => match db::backup_list(factory, admin_proof).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "failed to list backups", c.scheme, id),
        },
        Action::BackupEnqueue => {
            match db::backup_enqueue(factory, user_principal, admin_proof, operation).await {
                CommandOutcome::Committed(body) => reply(body, 202),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "failed to enqueue backup", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::ConfigList => {
            let prefix = query_param(r.uri().query(), "prefix").unwrap_or_default();
            match config::list(factory, admin_proof, &prefix).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::ConfigGet => {
            let key = segment(r.uri().path(), 5);
            match config::get(factory, admin_proof, &key).await {
                Ok(Some(body)) => reply(body, 200),
                Ok(None) => status_problem(404, "config key not found", c.scheme, id),
                Err(_) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::ConfigExport => match config::export(factory, admin_proof).await {
            Ok(body) => {
                let mut response = reply(body, 200);
                response.headers_mut().insert(
                    "content-disposition",
                    hyper::header::HeaderValue::from_static(
                        "attachment; filename=mailserver-config.json",
                    ),
                );
                response
            }
            Err(_) => status_problem(500, "query failed", c.scheme, id),
        },
        Action::ConfigSet => {
            let key = segment(r.uri().path(), 5);
            if !config::WRITABLE.contains(&key.as_str()) {
                return status_problem(403, "config key is not writable via API", c.scheme, id);
            }
            let Ok(body) = json_body::<SetBody>(&mut r, 1 << 20).await else {
                return status_problem(400, "invalid JSON", c.scheme, id);
            };
            if !config::valid_value(&key, body.value.as_deref().unwrap_or("")) {
                return status_problem(
                    400,
                    "config value must be a boolean: 1, true, 0 or false",
                    c.scheme,
                    id,
                );
            }
            match config::set(
                factory,
                user_principal,
                admin_proof,
                &key,
                body.value.as_deref(),
                body.encrypted,
                operation,
            )
            .await
            {
                CommandOutcome::Committed(()) => {
                    setjoin_http_wire::response::no_content(c.scheme, id)
                }
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::ConfigImport => {
            let Ok((raw, over)) = read_capped(&mut r, IMPORT_BYTES).await else {
                return status_problem(400, "invalid JSON", c.scheme, id);
            };
            match run_import(
                factory,
                user_principal,
                admin_proof,
                operation,
                &raw,
                over,
                &c,
                id,
            )
            .await
            {
                Import::Done { imported, skipped } => reply(
                    crate::done(format!("{{\"imported\":{imported},\"skipped\":{skipped}}}")),
                    200,
                ),
                Import::Refused(response) => response,
            }
        }
        Action::BackupDownload => status_problem(501, "download not yet implemented", c.scheme, id),
        Action::BackupDelete => status_problem(501, "delete not yet implemented", c.scheme, id),
        _ => status_problem(500, "database error", c.scheme, id),
    }
}
