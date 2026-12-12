//! F08 slice `terms-domains` HTTP handlers (#684).
mod alerts;
mod apps;
mod branding;
mod dns;
mod domains;
mod federation;
mod monitor;

use super::{bare, json_body, segment_path, unknown_outcome, Body, BoxFuture, RequestContext};
use crate::terms::{self, Document, Done};
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::CommandOutcome;

pub trait PlatformTermsLogoStore: Send + Sync {
    fn put_logo<'a>(
        &'a self,
        bytes: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

pub struct Env<'a> {
    pub factory: &'a TxFactory,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPermissionProof,
    pub domain_scope: i64,
    pub local_domain: &'a str,
    pub resolver: &'a crate::dns::Resolver,
    pub logo_store: Option<&'a dyn PlatformTermsLogoStore>,
    pub c: &'a RequestContext<'a>,
    pub id: &'a str,
    pub operation: [u8; 16],
    pub go_path: &'a str,
    pub raw_path: String,
    pub language: String,
    pub head: bool,
}

impl Env<'_> {
    pub fn reply(&self, body: String, status: u16) -> Response<Body> {
        setjoin_http_wire::response::chunked_json_response(
            body,
            status,
            self.head,
            self.c.scheme,
            self.id,
        )
    }

    pub fn no_content(&self) -> Response<Body> {
        setjoin_http_wire::response::no_content(self.c.scheme, self.id)
    }

    pub fn problem(&self, status: u16, detail: &str) -> Response<Body> {
        setjoin_http_wire::response::instance_problem(
            status,
            detail,
            self.go_path,
            Some(&self.language),
            self.c.scheme,
            self.id,
        )
    }

    pub fn bare(&self, status: u16, detail: &str) -> Response<Body> {
        bare(status, detail, self.c.scheme, self.id)
    }

    pub fn database(&self) -> Response<Body> {
        self.problem(500, "database error")
    }

    pub fn unknown(&self, operation: OperationId) -> Response<Body> {
        unknown_outcome(
            &setjoin_pg::operation_hex(operation),
            self.c.scheme,
            self.id,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    List,
    Create,
    Update,
    Delete,
    DomainList,
    DomainGet,
    DomainCreate,
    DomainUpdate,
    DomainDelete,
    AlertList,
    AlertAck,
    AlertUnsuppress,
    AlertConfigGet,
    AlertConfigSet,
    MonitorLive,
    ReportsSummary,
    AppList,
    AppRequest,
    AppRecover,
    PeerList,
    PeerUpsert,
    PeerDelete,
    DnsRecords,
    DnsVerify,
    BrandingGet,
    BrandingSet,
    SetupStatus,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    if reads && pinned_score("/setup/status", path) {
        return Some(Action::SetupStatus);
    }
    let table: [(bool, &str, Action); 26] = [
        (reads, "/api/admin/branding", Action::BrandingGet),
        (
            *method == Method::POST,
            "/api/admin/branding",
            Action::BrandingSet,
        ),
        (reads, "/api/admin/dns/records", Action::DnsRecords),
        (reads, "/api/admin/dns/verify", Action::DnsVerify),
        (reads, "/api/admin/federation/peers", Action::PeerList),
        (
            *method == Method::POST,
            "/api/admin/federation/peers",
            Action::PeerUpsert,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/federation/peers/{domain}",
            Action::PeerDelete,
        ),
        (reads, "/api/admin/apps", Action::AppList),
        (
            *method == Method::POST,
            "/api/admin/apps/{appId}/operations",
            Action::AppRequest,
        ),
        (
            *method == Method::POST,
            "/api/admin/apps/{appId}/operations/{operationId}/recover",
            Action::AppRecover,
        ),
        (reads, "/api/admin/monitor/live", Action::MonitorLive),
        (reads, "/api/admin/reports/summary", Action::ReportsSummary),
        (reads, "/api/admin/alerts", Action::AlertList),
        (
            *method == Method::POST,
            "/api/admin/alerts/ack",
            Action::AlertAck,
        ),
        (
            *method == Method::POST,
            "/api/admin/alerts/unsuppress",
            Action::AlertUnsuppress,
        ),
        (reads, "/api/admin/alerts/config", Action::AlertConfigGet),
        (
            *method == Method::PUT,
            "/api/admin/alerts/config",
            Action::AlertConfigSet,
        ),
        (reads, "/api/admin/domains", Action::DomainList),
        (reads, "/api/admin/domains/{id}", Action::DomainGet),
        (
            *method == Method::POST,
            "/api/admin/domains",
            Action::DomainCreate,
        ),
        (
            *method == Method::PUT,
            "/api/admin/domains/{id}",
            Action::DomainUpdate,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/domains/{id}",
            Action::DomainDelete,
        ),
        (reads, "/api/admin/terms-of-use", Action::List),
        (
            *method == Method::POST,
            "/api/admin/terms-of-use",
            Action::Create,
        ),
        (
            *method == Method::PUT,
            "/api/admin/terms-of-use/{id}",
            Action::Update,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/terms-of-use/{id}",
            Action::Delete,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| {
            *ok && setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| setjoin_edge_contract::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

fn is_domain(what: Action) -> bool {
    matches!(
        what,
        Action::DomainList
            | Action::DomainGet
            | Action::DomainCreate
            | Action::DomainUpdate
            | Action::DomainDelete
    )
}

fn path_id(path: &str, index: usize) -> Option<i64> {
    let text = setjoin_http_wire::query::segment(path, index);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(&text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

fn pinned_score(pattern: &str, path: &str) -> bool {
    setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        || path.strip_prefix("/api").is_some_and(|rest| {
            rest.starts_with('/')
                && setjoin_edge_contract::routes::path_score(pattern, rest).is_some()
        })
}

pub fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::List => &crate::ACCESS_POLICY_READ,
        Action::Create | Action::Update | Action::Delete => &crate::ACCESS_POLICY_WRITE,
        Action::DomainList
        | Action::DomainGet
        | Action::MonitorLive
        | Action::DnsRecords
        | Action::DnsVerify
        | Action::BrandingGet
        | Action::ReportsSummary => &crate::MAIL_CONSOLE,
        Action::DomainCreate | Action::DomainUpdate | Action::DomainDelete => &crate::DOMAINS_WRITE,
        Action::AlertList | Action::AlertConfigGet => &crate::LOGS_CONSOLE,
        Action::AlertAck | Action::AlertUnsuppress | Action::AlertConfigSet => {
            &crate::SECURITY_WRITE
        }
        Action::AppList => &crate::APPS_VIEW,
        Action::AppRequest | Action::AppRecover => &crate::APPS_MANAGE,
        Action::PeerList | Action::PeerUpsert | Action::PeerDelete => &crate::FEDERATION_MANAGE,
        Action::BrandingSet => &crate::MAIL_PIPELINE,
        Action::SetupStatus => &[],
    }
}

pub fn audit_reason_area(what: Action) -> Option<(&'static str, &'static str)> {
    match what {
        Action::AppRequest | Action::AppRecover => Some(("apps", "apps.manage")),
        _ => None,
    }
}

pub fn is_org_wide_only(what: Action) -> bool {
    matches!(
        what,
        Action::AlertList
            | Action::AlertAck
            | Action::AlertUnsuppress
            | Action::AlertConfigGet
            | Action::AlertConfigSet
            | Action::AppList
            | Action::AppRequest
            | Action::AppRecover
    )
}

pub fn setup_status_response(
    first_count: Option<i64>,
    second_count: Option<i64>,
    headers: &hyper::HeaderMap,
    c: &RequestContext<'_>,
) -> Option<Response<Body>> {
    if first_count != Some(0) {
        return None;
    }
    let initialized = second_count != Some(0);
    let id = setjoin_http_wire::response::request_id(
        headers.get("x-request-id"),
        super::random_operation().unwrap_or([0; 16]),
    );
    let body = if initialized {
        "{\"initialized\":true}\n"
    } else {
        "{\"initialized\":false}\n"
    };
    Some(setjoin_http_wire::response::json_response(
        body.into(),
        hyper::StatusCode::OK,
        c.scheme,
        &id,
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    what: Action,
    mut r: Request<Body>,
    c: RequestContext<'_>,
    factory: &TxFactory,
    user_principal: &UserPrincipal,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    local_domain: &str,
    resolver: &crate::dns::Resolver,
    logo_store: Option<&dyn PlatformTermsLogoStore>,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    let go_path = segment_path(r.uri().path());
    let head = r.method() == Method::HEAD;
    let language = super::language(r.headers());
    let env = Env {
        factory,
        user: user_principal,
        admin,
        domain_scope,
        local_domain,
        resolver,
        logo_store,
        c: &c,
        id,
        operation,
        go_path: &go_path,
        raw_path: r.uri().path().to_owned(),
        language,
        head,
    };
    match what {
        Action::AlertList
        | Action::AlertAck
        | Action::AlertUnsuppress
        | Action::AlertConfigGet
        | Action::AlertConfigSet => return alerts::run(what, r, &env).await,
        Action::MonitorLive | Action::ReportsSummary => return monitor::run(what, r, &env).await,
        Action::AppList | Action::AppRequest | Action::AppRecover => {
            return apps::run(what, r, &env).await
        }
        Action::PeerList | Action::PeerUpsert | Action::PeerDelete => {
            return federation::run(what, r, &env).await
        }
        Action::DnsRecords | Action::DnsVerify => return dns::run(what, r, &env).await,
        Action::BrandingGet | Action::BrandingSet => return branding::run(what, r, &env).await,
        _ if is_domain(what) => return domains::run(what, r, &env).await,
        _ => {}
    }
    let ip = c.client_ip.to_string();
    let reply = |body: String, status: u16| env.reply(body, status);
    let no_content = || env.no_content();
    match what {
        Action::DomainList
        | Action::DomainGet
        | Action::DomainCreate
        | Action::DomainUpdate
        | Action::DomainDelete
        | Action::AlertList
        | Action::AlertAck
        | Action::AlertUnsuppress
        | Action::AlertConfigGet
        | Action::AlertConfigSet
        | Action::MonitorLive
        | Action::ReportsSummary
        | Action::AppList
        | Action::AppRequest
        | Action::AppRecover
        | Action::PeerList
        | Action::PeerUpsert
        | Action::PeerDelete
        | Action::DnsRecords
        | Action::DnsVerify
        | Action::BrandingGet
        | Action::BrandingSet
        | Action::SetupStatus => unreachable!("handled by the group above"),
        Action::List => {
            let limit = terms::limit(
                setjoin_http_wire::query::query_param(r.uri().query(), "limit").as_deref(),
            );
            match terms::list(factory, admin, limit).await {
                Ok(body) => reply(body, 200),
                Err(_) => bare(500, "database error", c.scheme, id),
            }
        }
        Action::Create => {
            let Ok(body) = json_body::<TouBody>(&mut r, 1 << 20).await else {
                return bare(400, "invalid JSON", c.scheme, id);
            };
            let doc = body.0;
            if !doc.valid() {
                return bare(
                    400,
                    "name, body_md, and version >= 1 are required",
                    c.scheme,
                    id,
                );
            }
            match terms::create(factory, admin, &doc, &ip, operation).await {
                CommandOutcome::Committed(Done::Created(new)) => {
                    reply(crate::done(format!("{{\"id\":{new}}}")), 201)
                }
                CommandOutcome::Committed(_) | CommandOutcome::RolledBack(_) => {
                    bare(500, "request failed", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::Update => {
            let Some(target) = path_id(r.uri().path(), 4) else {
                return bare(400, "invalid ToU ID", c.scheme, id);
            };
            let Ok(body) = json_body::<TouBody>(&mut r, 1 << 20).await else {
                return bare(400, "invalid JSON", c.scheme, id);
            };
            let doc = body.0;
            if !doc.valid() {
                return bare(
                    400,
                    "name, body_md, and version >= 1 are required",
                    c.scheme,
                    id,
                );
            }
            match terms::update(factory, admin, target, &doc, &ip, operation).await {
                CommandOutcome::Committed(Done::Updated) => no_content(),
                CommandOutcome::Committed(Done::NotFound) => {
                    bare(404, "terms_of_use not found", c.scheme, id)
                }
                CommandOutcome::Committed(_) | CommandOutcome::RolledBack(_) => {
                    bare(500, "request failed", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::Delete => {
            let Some(target) = path_id(r.uri().path(), 4) else {
                return bare(400, "invalid ToU ID", c.scheme, id);
            };
            match terms::delete(factory, admin, target, &ip, operation).await {
                CommandOutcome::Committed(Done::Updated) => no_content(),
                CommandOutcome::Committed(Done::NotFound) => {
                    bare(404, "terms_of_use not found", c.scheme, id)
                }
                CommandOutcome::Committed(_) | CommandOutcome::RolledBack(_) => {
                    bare(500, "request failed", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
    }
}

struct TouBody(Document);
impl<'de> serde::Deserialize<'de> for TouBody {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        fn zero() -> Document {
            Document {
                name: String::new(),
                version: 0,
                body_md: String::new(),
                lang: String::new(),
                require_scroll: false,
                enabled: false,
            }
        }
        impl<'de> Visitor<'de> for Fields {
            type Value = TouBody;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<TouBody, E> {
                Ok(TouBody(zero()))
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<TouBody, M::Error> {
                let mut doc = zero();
                while let Some(key) = map.next_key::<String>()? {
                    match setjoin_http_wire::input::fold(&key).as_str() {
                        "name" => {
                            if let Some(v) = map.next_value::<Option<String>>()? {
                                doc.name = v;
                            }
                        }
                        "body_md" => {
                            if let Some(v) = map.next_value::<Option<String>>()? {
                                doc.body_md = v;
                            }
                        }
                        "lang" => {
                            if let Some(v) = map.next_value::<Option<String>>()? {
                                doc.lang = v;
                            }
                        }
                        "version" => {
                            if let Some(n) = map.next_value::<Option<serde_json::Number>>()? {
                                doc.version = n
                                    .as_i64()
                                    .ok_or_else(|| serde::de::Error::custom("not an integer"))?;
                            }
                        }
                        "require_scroll" => {
                            if let Some(v) = map.next_value::<Option<bool>>()? {
                                doc.require_scroll = v;
                            }
                        }
                        "enabled" => {
                            if let Some(v) = map.next_value::<Option<bool>>()? {
                                doc.enabled = v;
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(TouBody(doc))
            }
        }
        decoder.deserialize_any(Fields)
    }
}
