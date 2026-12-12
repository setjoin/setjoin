//! Reports, configuration, user risk and simulation for the conditional access console.
//! The simulator uses the same evaluator as live authorization with a fresh snapshot.
use crate::admin_identity_input::{first, query};
use crate::mailboxes::unknown_outcome;
use crate::{Body, RequestContext};
use hyper::{Method, Request, Response};
use serde::Deserialize;
use serde_json::value::RawValue;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_conditional_access as ca;
use setjoin_conditional_access::policies::{project, project_rejection, Projected};
use setjoin_http_wire::input::Object;
use setjoin_pg::{AppPool, CommandOutcome, WorkerPool};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum More {
    Simulate,
    LocationList,
    LocationCreate,
    LocationUpdate,
    LocationDelete,
    LocationRestore,
    StrengthList,
    StrengthCreate,
    StrengthUpdate,
    StrengthDelete,
    Principals,
    BreakGlassGet,
    BreakGlassSet,
    SigninLog,
    SessionRevoke,
    SessionsLog,
    TemplatesList,
    TemplateInstantiate,
    Why,
    Impact,
    Coverage,
    Doctor,
    Export,
    Import,
    Diff,
    RiskList,
    RiskReset,
}

impl More {
    /// The simulator and document comparison are read-only POST requests.
    pub(crate) fn reads(self) -> bool {
        use More::*;
        matches!(
            self,
            Simulate
                | LocationList
                | StrengthList
                | Principals
                | BreakGlassGet
                | SigninLog
                | SessionsLog
                | TemplatesList
                | Why
                | Impact
                | Coverage
                | Doctor
                | Export
                | Diff
                | RiskList
        )
    }
}

const BASE: &str = "/api/admin/conditional-access";

pub(crate) fn action(method: &Method, path: &str) -> Option<More> {
    use More::*;
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let (post, put, delete) = (
        *method == Method::POST,
        *method == Method::PUT,
        *method == Method::DELETE,
    );
    let rows: [(bool, String, More); 27] = [
        (reads, format!("{BASE}/named-locations"), LocationList),
        (post, format!("{BASE}/named-locations"), LocationCreate),
        (
            put,
            format!("{BASE}/named-locations/{{id}}"),
            LocationUpdate,
        ),
        (
            delete,
            format!("{BASE}/named-locations/{{id}}"),
            LocationDelete,
        ),
        (
            post,
            format!("{BASE}/named-locations/{{id}}/restore"),
            LocationRestore,
        ),
        (reads, format!("{BASE}/auth-strengths-list"), StrengthList),
        (post, format!("{BASE}/auth-strengths"), StrengthCreate),
        (put, format!("{BASE}/auth-strengths/{{id}}"), StrengthUpdate),
        (
            delete,
            format!("{BASE}/auth-strengths/{{id}}"),
            StrengthDelete,
        ),
        (reads, format!("{BASE}/resolve-principals"), Principals),
        (reads, format!("{BASE}/break-glass"), BreakGlassGet),
        (put, format!("{BASE}/break-glass"), BreakGlassSet),
        (reads, format!("{BASE}/signin-log"), SigninLog),
        (
            post,
            format!("{BASE}/sessions/{{userId}}/revoke"),
            SessionRevoke,
        ),
        (reads, format!("{BASE}/sessions/log"), SessionsLog),
        (reads, format!("{BASE}/templates-list"), TemplatesList),
        (
            post,
            format!("{BASE}/templates/{{slug}}/instantiate"),
            TemplateInstantiate,
        ),
        (reads, format!("{BASE}/why-lookup"), Why),
        (reads, format!("{BASE}/policies/{{id}}/impact"), Impact),
        (reads, format!("{BASE}/coverage"), Coverage),
        (reads, format!("{BASE}/doctor"), Doctor),
        (reads, format!("{BASE}/export"), Export),
        (post, format!("{BASE}/import"), Import),
        (post, format!("{BASE}/diff"), Diff),
        (reads, "/api/admin/user-risk".to_string(), RiskList),
        (
            post,
            "/api/admin/user-risk/{id}/reset".to_string(),
            RiskReset,
        ),
        // Placeholder keeping the table a fixed size; never matches a real path.
        (post, format!("{BASE}/simulate"), Simulate),
    ];
    rows.iter()
        .filter(|(ok, pattern, _)| {
            *ok && !pattern.is_empty() && crate::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, what)| *what)
}

/// What a handler needs from the front door.
pub(crate) struct Ctx<'a> {
    pub exec: &'a AppPool,
    pub worker: Option<&'a WorkerPool>,
    pub factory: &'a TxFactory,
    pub admin: &'a AdminPermissionProof,
    pub c: &'a RequestContext,
    pub id: &'a str,
    pub operation: [u8; 16],
    pub ip: &'a str,
    pub path: &'a str,
    pub head: bool,
}

impl Ctx<'_> {
    fn json(&self, body: String, status: u16) -> Response<Body> {
        setjoin_http_wire::response::chunked_json_response(
            body,
            status,
            self.head,
            self.c.identity.proto,
            self.id,
        )
    }
    fn no_content(&self) -> Response<Body> {
        setjoin_http_wire::response::no_content(self.c.identity.proto, self.id)
    }
    fn failed(&self, p: Projected) -> Response<Body> {
        self.c.problem(p.status, &p.detail, self.id)
    }
    fn database(&self) -> Response<Body> {
        self.c.problem(500, "database error", self.id)
    }
    fn unknown(&self, operation: setjoin_contracts::ids::OperationId) -> Response<Body> {
        unknown_outcome(operation, self.c, self.id)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LocationBody {
    name: String,
    description: String,
    cidrs: Vec<String>,
    countries: Vec<String>,
    is_trusted: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StrengthBody {
    slug: String,
    name: String,
    #[serde(deserialize_with = "combinations")]
    combinations: Option<String>,
    min_acr: String,
}
// In this API explicit null clears the combinations. Omitting the field
// preserves the policy on an update. Every non-null item must be a method list.
fn combinations<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<String>, D::Error> {
    let values = Option::<Vec<Vec<String>>>::deserialize(decoder)?;
    serde_json::to_string(&values)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

// Retain raw embedded documents for PostgreSQL numeric precision. They must
// be objects, even if the comparison only accesses the policy name.
fn policy_object<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Box<RawValue>>, D::Error> {
    let raw = Box::<RawValue>::deserialize(decoder)?;
    if !raw.get().starts_with('{') {
        return Err(serde::de::Error::custom("expected a policy object"));
    }
    Ok(Some(raw))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocPolicy {
    name: String,
    #[serde(default, deserialize_with = "policy_object")]
    conditions: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "policy_object")]
    actions: Option<Box<RawValue>>,
    #[serde(default, rename = "description")]
    _description: String,
    #[serde(default, rename = "scope_type")]
    _scope_type: String,
    #[serde(default, rename = "scope_target")]
    _scope_target: String,
    #[serde(default, rename = "priority")]
    _priority: i32,
    #[serde(default, rename = "exclude_users")]
    _exclude_users: Vec<i64>,
    #[serde(default, rename = "exclude_groups")]
    _exclude_groups: Vec<i64>,
    #[serde(default, rename = "location_slug")]
    _location_slug: String,
    #[serde(default, rename = "strength_slug")]
    _strength_slug: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    policies: Vec<Object<DocPolicy>>,
    #[serde(default, rename = "schemaVersion")]
    _schema_version: i32,
    #[serde(default, rename = "generatedBy")]
    _generator: String,
    #[serde(default, rename = "named_locations")]
    _locations: Vec<Object<serde::de::IgnoredAny>>,
    #[serde(default, rename = "auth_strengths")]
    _strengths: Vec<Object<serde::de::IgnoredAny>>,
}

fn rejection(what: More, error: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>) -> Projected {
    use setjoin_pg::Rejection;
    use More::*;
    let mut failure = project_rejection(error);
    let (Rejection::Statement(e) | Rejection::Body(e)) = error else {
        return failure;
    };
    let detail = match (what, e.sqlstate.as_deref().unwrap_or_default()) {
        (LocationCreate | LocationUpdate, "BZ085") => {
            "cidrs must contain valid CIDR ranges (e.g. 10.0.0.0/8)"
        }
        (LocationRestore | LocationDelete | LocationUpdate, "BZ081") => "location not found",
        (StrengthUpdate | StrengthDelete, "BZ081") => "authentication strength not found",
        (StrengthUpdate, "BZ094") => "built-in auth strengths cannot be modified",
        (StrengthDelete, "BZ094") => "built-in auth strengths cannot be deleted",
        _ => return failure,
    };
    failure.detail = detail.to_owned();
    failure
}

fn parse_ids(text: &str) -> Vec<i64> {
    text.split(',')
        .filter_map(|part| part.trim().parse::<i64>().ok())
        .collect()
}

fn some_ids(list: Vec<String>) -> Option<Vec<String>> {
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

/// Default missing or invalid optional integer query arguments to zero.
fn atoi(text: &str) -> i64 {
    crate::admin_identity_input::atoi(text)
}

pub(crate) async fn serve(what: More, r: &mut Request<Body>, x: &Ctx<'_>) -> Response<Body> {
    use More::*;
    let (factory, admin, ip, operation) = (x.factory, x.admin, x.ip, x.operation);
    let seg = |index: usize| crate::mail_security::segment(x.path, index);
    let path_id = |index: usize| seg(index).parse::<i64>().ok();
    // Owner-approved security fix 2026-11-05 (#467, #510): organization-wide CA objects (named
    // locations, auth strengths, break-glass) and the analysis reads over every policy need an
    // organization-wide access.policy grant.
    let org_wide = match what {
        LocationCreate | LocationUpdate | LocationDelete | LocationRestore | StrengthCreate
        | StrengthUpdate | StrengthDelete | BreakGlassSet => Some(false),
        Simulate | Why | Coverage | BreakGlassGet => Some(true),
        // #529: the object lists, the doctor report and principal resolution answer for every
        // organization-wide CA object / user.
        LocationList | StrengthList | TemplatesList | Doctor | Principals
            if !setjoin_contracts::mutants::on("ca-list-reads-any-grant") =>
        {
            Some(true)
        }
        _ => None,
    };
    if let Some(read) = org_wide {
        if let Some(refused) = org_wide_only(x, read).await {
            return refused;
        }
    }
    match what {
        Simulate => simulate(r, x).await,
        LocationList => {
            let include = query(r.uri(), "include_deleted").as_deref() == Some("1");
            match ca::locations::list(factory, admin, include).await {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        LocationCreate | LocationUpdate => {
            let update = what == LocationUpdate;
            let id = if update {
                let Some(id) = path_id(5) else {
                    return x.c.problem(400, "invalid location ID", x.id);
                };
                id
            } else {
                0
            };
            let Ok(body) = first::<LocationBody>(r, 1 << 16).await else {
                return x.c.problem(400, "invalid JSON", x.id);
            };
            if body.name.is_empty() {
                return x.c.problem(400, "name is required", x.id);
            }
            let (cidrs, countries) = (some_ids(body.cidrs), some_ids(body.countries));
            let location = ca::locations::Location {
                name: &body.name,
                description: &body.description,
                cidrs: cidrs.as_deref(),
                countries: countries.as_deref(),
                trusted: body.is_trusted,
            };
            match ca::locations::save(factory, admin, ip, id, &location, operation).await {
                CommandOutcome::Committed(id) => x.json(ca::done(format!("{{\"id\":{id}}}")), 200),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        LocationDelete => {
            let Some(id) = path_id(5) else {
                return x.c.problem(400, "invalid location ID", x.id);
            };
            match ca::locations::soft_delete(factory, admin, ip, id, operation).await {
                CommandOutcome::Committed(()) => x.no_content(),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        LocationRestore => {
            let Some(id) = path_id(5) else {
                return x.c.problem(400, "invalid location ID", x.id);
            };
            match ca::locations::restore(factory, admin, ip, id, operation).await {
                CommandOutcome::Committed(id) => x.json(ca::done(format!("{{\"id\":{id}}}")), 200),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        StrengthList => match ca::strengths::list(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        StrengthCreate | StrengthUpdate => {
            let update = what == StrengthUpdate;
            let id = if update {
                let Some(id) = path_id(5) else {
                    return x.c.problem(400, "invalid strength ID", x.id);
                };
                id
            } else {
                0
            };
            let Ok(body) = first::<StrengthBody>(r, 1 << 16).await else {
                return x.c.problem(400, "invalid JSON", x.id);
            };
            if !update {
                if body.slug.is_empty() {
                    return x.c.problem(400, "slug is required", x.id);
                }
                if body.name.is_empty() {
                    return x.c.problem(400, "name is required", x.id);
                }
            }
            let strength = ca::strengths::Strength {
                slug: &body.slug,
                name: &body.name,
                combinations: body.combinations.as_deref(),
                min_acr: &body.min_acr,
            };
            match ca::strengths::save(factory, admin, ip, id, &strength, operation).await {
                CommandOutcome::Committed(id) => x.json(ca::done(format!("{{\"id\":{id}}}")), 200),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        StrengthDelete => {
            let Some(id) = path_id(5) else {
                return x.c.problem(400, "invalid strength ID", x.id);
            };
            match ca::strengths::delete(factory, admin, ip, id, operation).await {
                CommandOutcome::Committed(()) => x.no_content(),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        Principals => {
            let users = query(r.uri(), "users")
                .map(|t| parse_ids(&t))
                .unwrap_or_default();
            let groups = query(r.uri(), "groups")
                .map(|t| parse_ids(&t))
                .unwrap_or_default();
            match ca::console::principals(factory, admin, &users, &groups).await {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        BreakGlassGet => match ca::console::break_glass(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        BreakGlassSet => {
            let Ok(ids) = setjoin_http_wire::input::read_json_body::<Vec<i64>>(r, 1 << 16).await
            else {
                return x
                    .c
                    .problem(400, "invalid JSON: expected array of user IDs", x.id);
            };
            if ids.is_empty() {
                return x.c.problem(400, "at least one user ID required", x.id);
            }
            match ca::console::set_break_glass(factory, admin, ip, &ids, operation).await {
                CommandOutcome::Committed(()) => x.no_content(),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        SigninLog => {
            let limit = atoi(&query(r.uri(), "limit").unwrap_or_default());
            let limit = if limit <= 0 || limit > 500 { 50 } else { limit };
            let corr = query(r.uri(), "correlation_id").unwrap_or_default();
            let user = query(r.uri(), "user_id")
                .unwrap_or_default()
                .parse::<i64>()
                .ok();
            if corr.is_empty() && user.is_none() {
                return x.c.problem(400, "user_id or correlation_id required", x.id);
            }
            // A correlation-id lookup spans every user: org-wide grant; a user lookup: reach.
            if !corr.is_empty() {
                if let Some(refused) = org_wide_only(x, true).await {
                    return refused;
                }
            } else if let Some(user) = user {
                match ca::policies::user_in_reach(factory, admin, user).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return x.c.problem(
                            403,
                            "target user is outside your administrative scope",
                            x.id,
                        )
                    }
                    Err(_) => return x.database(),
                }
            }
            match ca::console::signin_log(
                factory,
                admin,
                (!corr.is_empty()).then_some(corr.as_str()),
                user,
                limit,
            )
            .await
            {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        SessionRevoke => {
            let Some(target) = path_id(5) else {
                return x.c.problem(400, "invalid user id", x.id);
            };
            match ca::console::can_reach(factory, admin, target).await {
                Err(_) => return x.database(),
                Ok(false) => {
                    return x.c.problem(
                        403,
                        "target user is outside your administrative scope",
                        x.id,
                    );
                }
                Ok(true) => {}
            }
            match ca::console::revoke_sessions(factory, admin, target, operation).await {
                CommandOutcome::Committed(id) => {
                    x.json(ca::done(format!("{{\"revocation_id\":{id}}}")), 200)
                }
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        SessionsLog => match ca::console::sessions_log(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        TemplatesList => match ca::console::templates(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        TemplateInstantiate => {
            let slug = seg(5);
            if slug.is_empty() {
                return x.c.problem(400, "slug is required", x.id);
            }
            if let Some(refused) = org_wide_only(x, false).await {
                return refused;
            }
            match ca::console::instantiate(factory, admin, &slug, operation).await {
                CommandOutcome::Committed(id) => {
                    match ca::console::instantiated(factory, admin, id).await {
                        Ok(body) => x.json(body, 201),
                        Err(_) => x.c.problem(500, "policy created but read failed", x.id),
                    }
                }
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        Why => {
            let user = query(r.uri(), "user").unwrap_or_default();
            let corr = query(r.uri(), "correlation_id").unwrap_or_default();
            let since = query(r.uri(), "since").unwrap_or_default();
            if user.is_empty() && corr.is_empty() {
                return x.c.problem(400, "user or correlation_id is required", x.id);
            }
            let seconds = match since.as_str() {
                "" | "7d" => 7 * 86400,
                "24h" => 86400,
                "30d" => 30 * 86400,
                _ => return x.c.problem(400, "since must be one of: 24h, 7d, 30d", x.id),
            };
            match ca::console::why(factory, admin, &user, &corr, seconds).await {
                Ok(ca::console::Why::NotFound) => x.c.problem(404, "user not found", x.id),
                Ok(ca::console::Why::Found(body)) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        Impact => {
            let Some(policy) = path_id(5) else {
                return x.c.problem(400, "invalid policy ID", x.id);
            };
            let window = query(r.uri(), "window")
                .filter(|w| !w.is_empty())
                .unwrap_or("7d".into());
            let list = query(r.uri(), "list").filter(|l| !l.is_empty());
            // Owner-approved security fix 2026-11-05 (#467): only a policy in the caller's reach.
            match ca::policies::gate(factory, admin, Some(policy), None, None, true).await {
                Ok(ca::policies::Gate::Allowed) => {}
                Ok(_) => return x.failed(ca::policies::not_found()),
                Err(_) => return x.database(),
            }
            match ca::console::impact(factory, admin, policy, &window, list.as_deref()).await {
                Ok(body) => x.json(body, 200),
                Err(e) => {
                    // 22023 (bad window or list) is a 400 whose detail is the generic text.
                    if e.sqlstate.as_deref() == Some("22023") {
                        x.c.problem(400, "request failed", x.id)
                    } else {
                        x.failed(project(&e))
                    }
                }
            }
        }
        Coverage => match ca::console::coverage(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        Doctor => match ca::console::doctor(factory, admin).await {
            Ok(body) => x.json(body, 200),
            Err(_) => x.database(),
        },
        Export => {
            if let Some(refused) = org_wide_only(x, true).await {
                return refused;
            }
            match ca::exchange::export(factory, admin).await {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        Import => {
            let Ok(document) =
                setjoin_http_wire::input::read_json_body::<Box<RawValue>>(r, 4 << 20).await
            else {
                return x.c.problem(400, "invalid JSON", x.id);
            };
            if serde_json::from_str::<Object<Doc>>(document.get()).is_err() {
                return x.c.problem(400, "invalid JSON", x.id);
            }
            if let Some(refused) = org_wide_only(x, false).await {
                return refused;
            }
            let mode = query(r.uri(), "mode")
                .filter(|m| !m.is_empty())
                .unwrap_or("merge".into());
            match ca::console::import(factory, admin, document.get(), &mode, operation).await {
                CommandOutcome::Committed(body) => x.json(body, 200),
                CommandOutcome::RolledBack(e) => x.failed(rejection(what, &e)),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
        Diff => {
            let Ok(doc) = first::<Doc>(r, 4 << 20).await else {
                return x.c.problem(400, "invalid JSON", x.id);
            };
            if let Some(refused) = org_wide_only(x, true).await {
                return refused;
            }
            let policies: Vec<ca::exchange::DocPolicy> = doc
                .policies
                .into_iter()
                .map(|Object(p)| ca::exchange::DocPolicy {
                    name: p.name,
                    conditions: p.conditions.map(|c| c.get().to_owned()),
                    actions: p.actions.map(|a| a.get().to_owned()),
                })
                .collect();
            match ca::exchange::diff(factory, admin, &policies).await {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        RiskList => {
            let limit = match query(r.uri(), "limit").filter(|v| !v.is_empty()) {
                Some(v) => match v.parse::<i64>() {
                    Ok(n) if n > 0 => n.min(500),
                    _ => 100,
                },
                None => 100,
            };
            match ca::risk::list(factory, admin, limit).await {
                Ok(body) => x.json(body, 200),
                Err(_) => x.database(),
            }
        }
        RiskReset => {
            let Some(user) = path_id(4) else {
                return x.c.problem(400, "invalid user id", x.id);
            };
            match ca::risk::reset(factory, admin, ip, user, operation).await {
                CommandOutcome::Committed(true) => x.no_content(),
                CommandOutcome::Committed(false) => x.c.problem(404, "user_risk not found", x.id),
                CommandOutcome::RolledBack(_) => x.database(),
                CommandOutcome::Unknown { operation } => x.unknown(operation),
            }
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SimulateBody {
    from_signin: Option<i64>,
    user_id: Option<i64>,
    is_guest: Option<bool>,
    ip: String,
    client_type: String,
    protocol: String,
    country: String,
    device_fp: String,
    auth_method: String,
    device_trust: String,
    user_agent: String,
}
async fn simulate(r: &mut Request<Body>, x: &Ctx<'_>) -> Response<Body> {
    use ca::policy::{
        eval::{simulate_json, Context, Snapshot},
        store,
    };
    use setjoin_pg::Type;
    let Ok(b) = first::<SimulateBody>(r, 1 << 16).await else {
        return x.c.problem(400, "invalid JSON", x.id);
    };
    let mut c = Context::default();
    if let Some(id) = b.from_signin {
        let rows=x.exec.run_public_read_pipelined("SELECT user_id,host(source_ip),protocol,client_type,country FROM ca_signin_log WHERE id=$1",&[(&id,Type::INT8)]).await;
        let Ok(rows) = rows else {
            return x
                .c
                .problem(400, "from_signin: row not found or invalid", x.id);
        };
        let Some(row) = rows.first() else {
            return x
                .c
                .problem(400, "from_signin: row not found or invalid", x.id);
        };
        c.user_id = row.get::<_, Option<i64>>(0).unwrap_or(0);
        c.source_ip = row.get::<_, Option<String>>(1).unwrap_or_default();
        c.protocol = row.get::<_, Option<String>>(2).unwrap_or_default();
        c.client_type = row.get::<_, Option<String>>(3).unwrap_or_default();
        c.country = row.get::<_, Option<String>>(4).unwrap_or_default();
    }
    if let Some(user) = b.user_id {
        c.user_id = user;
    }
    let pool = x.factory.app_pool();
    if c.user_id != 0 {
        // The frozen simulator drops membership lookup errors, unlike live eval.
        (c.group_ids, c.role_group_ids) = store::resolve_scope(pool, c.user_id)
            .await
            .unwrap_or_default();
        let rows = match x.worker {
            Some(wp) => {
                wp.run_read_only_pipelined(
                    None,
                    None,
                    "SELECT is_guest_account($1)",
                    &[(&c.user_id, Type::INT8)],
                )
                .await
            }
            None => {
                x.exec
                    .run_public_read_pipelined(
                        "SELECT is_guest_account($1)",
                        &[(&c.user_id, Type::INT8)],
                    )
                    .await
            }
        };
        let Ok(rows) = rows else {
            return x.database();
        };
        c.is_guest = rows
            .first()
            .and_then(|r| r.try_get(0).ok())
            .unwrap_or(false);
    } else {
        c.is_guest = b.is_guest.unwrap_or(false);
    }
    for (target, value) in [
        (&mut c.source_ip, b.ip),
        (&mut c.client_type, b.client_type),
        (&mut c.protocol, b.protocol),
        (&mut c.country, b.country),
        (&mut c.device_fp, b.device_fp),
        (&mut c.auth_method, b.auth_method),
        (&mut c.user_agent, b.user_agent),
    ] {
        if !value.is_empty() {
            *target = value;
        }
    }
    c.trust_tier = if b.device_trust.is_empty() {
        store::resolve_trust(pool, &c).await
    } else {
        b.device_trust
    };
    let Ok(geo) = store::resolve_geo(pool, &c.country).await else {
        return x.database();
    };
    c.geo_tier = geo;
    c.score_band = if matches!(c.geo_tier.as_str(), "high" | "critical") {
        "medium"
    } else {
        "low"
    }
    .into();
    let Ok(snapshot) = Snapshot::load(pool).await else {
        return x.database();
    };
    x.json(simulate_json(&snapshot, &c), 200)
}

/// Owner-approved security fix 2026-11-05 (#467): the bulk policy routes (export, diff,
/// import, template instantiate) read or create organization-wide policies, so a
/// domain-scoped admin needs an organization-wide `access.policy_*` grant for them.
async fn org_wide_only(x: &Ctx<'_>, read: bool) -> Option<Response<Body>> {
    match ca::policies::org_wide(x.factory, x.admin, read).await {
        Ok(true) => None,
        Ok(false) => Some(x.c.problem(403, "organization-wide access.policy grant required", x.id)),
        Err(_) => Some(x.database()),
    }
}
