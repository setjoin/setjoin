//! F08 recovery administration HTTP handlers (#684).
use super::{language, render, unknown_outcome, Body, BoxFuture, RequestContext};
use hyper::Response;
use setjoin_authz::AuthContext;
use setjoin_http_wire::Problem;
use setjoin_pg::{CommandOutcome, StatementFailure};

pub struct OpenIncidentParams<'a> {
    pub user: i64,
    pub incident: &'a str,
    pub mailboxes: &'a [i64],
    pub evidence_json: &'a str,
    pub minimum: i64,
    pub maximum: i64,
    pub expires_micros: i64,
    pub reason: &'a str,
    pub approval: bool,
    pub binding: &'a [u8],
    pub key: &'a str,
}

pub trait RecoveryAdminStore: Send + Sync {
    fn is_enabled(&self) -> bool;
    fn read_artifacts<'a>(
        &'a self,
        user: i64,
        incident: &'a str,
        limit: i32,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>>;
    fn read_signals(
        &self,
        user: i64,
        limit: i32,
    ) -> BoxFuture<'_, Result<Option<String>, StatementFailure>>;
    fn read_list<'a>(
        &'a self,
        user: i64,
        limit: i32,
        before: Option<&'a str>,
        status: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>>;
    fn approve_or_close<'a>(
        &'a self,
        actor: &'a AuthContext,
        approve: bool,
        incident: &'a str,
        reason: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>>;
    fn open<'a>(
        &'a self,
        actor: &'a AuthContext,
        params: OpenIncidentParams<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>>;
    fn accept<'a>(
        &'a self,
        actor: &'a AuthContext,
        artifact: &'a str,
        resolution: &'a str,
        reason: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>>;
}

pub struct NoopRecoveryAdminStore;

impl RecoveryAdminStore for NoopRecoveryAdminStore {
    fn is_enabled(&self) -> bool {
        false
    }
    fn read_artifacts<'a>(
        &'a self,
        _user: i64,
        _incident: &'a str,
        _limit: i32,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
        Box::pin(async { Ok(None) })
    }
    fn read_signals(
        &self,
        _user: i64,
        _limit: i32,
    ) -> BoxFuture<'_, Result<Option<String>, StatementFailure>> {
        Box::pin(async { Ok(None) })
    }
    fn read_list<'a>(
        &'a self,
        _user: i64,
        _limit: i32,
        _before: Option<&'a str>,
        _status: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
        Box::pin(async { Ok(None) })
    }
    fn approve_or_close<'a>(
        &'a self,
        _actor: &'a AuthContext,
        _approve: bool,
        _incident: &'a str,
        _reason: &'a str,
        _operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async {
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "recovery disabled".into(),
            }))
        })
    }
    fn open<'a>(
        &'a self,
        _actor: &'a AuthContext,
        _params: OpenIncidentParams<'a>,
        _operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async {
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "recovery disabled".into(),
            }))
        })
    }
    fn accept<'a>(
        &'a self,
        _actor: &'a AuthContext,
        _artifact: &'a str,
        _resolution: &'a str,
        _reason: &'a str,
        _operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async {
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "recovery disabled".into(),
            }))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    List,
    Signals,
    Artifacts,
    Approve,
    Close,
    Open,
    Accept,
}

pub fn problem(status: u16, detail: &str, c: &RequestContext<'_>, id: &str) -> Response<Body> {
    let mut response = setjoin_http_wire::json_response(
        Problem::new(status, detail).body(),
        hyper::StatusCode::from_u16(status).expect("fixed status"),
        c.scheme,
        id,
    );
    response
        .headers_mut()
        .insert("content-type", "application/problem+json".parse().unwrap());
    response
}

pub async fn serve(
    kind: Kind,
    service: Option<&dyn RecoveryAdminStore>,
    r: &mut hyper::Request<Body>,
    auth: &setjoin_authz::Authorized,
    c: &RequestContext<'_>,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    let Some(service) = service.filter(|s| s.is_enabled()) else {
        return problem(404, "client-assisted recovery is disabled", c, id);
    };
    if matches!(kind, Kind::Approve | Kind::Close) {
        return incident_mutation(kind, service, r, auth, c, operation, id).await;
    }
    if kind == Kind::Accept {
        return accept(service, r, auth, c, operation, id).await;
    }
    if kind == Kind::Open {
        return open(service, r, auth, c, operation, id).await;
    }
    let incident = if kind == Kind::Artifacts {
        let decoded = super::segment(r.uri().path(), 6);
        match identifier(&decoded) {
            Some(id) => Some(id),
            None => return problem(400, "invalid recovery identifier", c, id),
        }
    } else {
        None
    };
    let limit = match setjoin_http_wire::query_param(r.uri().query(), "limit").as_deref() {
        None | Some("") => {
            if kind != Kind::List {
                100i32
            } else {
                50i32
            }
        }
        Some(value) => match value.parse::<i32>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                return problem(
                    400,
                    match kind {
                        Kind::Signals => "invalid continuity signal limit",
                        Kind::Artifacts => "invalid recovery artifact limit",
                        Kind::List => "invalid recovery list limit",
                        Kind::Approve | Kind::Close | Kind::Open | Kind::Accept => {
                            unreachable!("writes served above")
                        }
                    },
                    c,
                    id,
                )
            }
        },
    };
    if let Some(incident) = incident {
        let user = auth.context().user_id();
        return match service.read_artifacts(user, &incident, limit).await {
            Ok(body) => setjoin_http_wire::json_response(
                body.unwrap_or_default(),
                hyper::StatusCode::OK,
                c.scheme,
                id,
            ),
            Err(error) => refused(&error, r, c, id),
        };
    }
    if kind == Kind::Signals {
        let user = auth.context().user_id();
        return match service.read_signals(user, limit).await {
            Ok(body) => setjoin_http_wire::json_response(
                body.unwrap_or_default(),
                hyper::StatusCode::OK,
                c.scheme,
                id,
            ),
            Err(error) => refused(&error, r, c, id),
        };
    }
    let before =
        match setjoin_http_wire::query_param(r.uri().query(), "before").filter(|v| !v.is_empty()) {
            None => None,
            Some(value) => match setjoin_http_wire::timestamp(&value) {
                Ok(value) => Some(value),
                Err(_) => return problem(400, "invalid recovery list cursor", c, id),
            },
        };
    let status =
        setjoin_http_wire::query_param(r.uri().query(), "status").filter(|v| !v.is_empty());
    if status
        .as_deref()
        .is_some_and(|s| !matches!(s, "open" | "closed" | "expired"))
    {
        return problem(400, "invalid recovery incident status", c, id);
    }
    let user = auth.context().user_id();
    match service
        .read_list(user, limit, before.as_deref(), status.as_deref())
        .await
    {
        Ok(body) => setjoin_http_wire::json_response(
            body.unwrap_or_default(),
            hyper::StatusCode::OK,
            c.scheme,
            id,
        ),
        Err(error) => refused(&error, r, c, id),
    }
}

macro_rules! strict_body {
    ($name:ident { $($field:ident: $ty:ty = $key:literal),+ $(,)? }) => {
        #[derive(Default)]
        struct $name { $($field: $ty),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                struct Fields;
                impl<'de> serde::de::Visitor<'de> for Fields {
                    type Value = $name;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a recovery request object")
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok($name::default())
                    }
                    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                        let mut body = $name::default();
                        while let Some(key) = map.next_key::<String>()? {
                            match setjoin_http_wire::fold(&key).as_str() {
                                $($key => { if let Some(value) = map.next_value::<Option<$ty>>()? { body.$field = value; } })+
                                _ => return Err(serde::de::Error::custom("unknown recovery request field")),
                            }
                        }
                        Ok(body)
                    }
                }
                decoder.deserialize_any(Fields)
            }
        }
    };
}
strict_body!(ReasonBody {
    reason: String = "reason"
});

async fn decode<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<Body>,
) -> Result<T, &'static str> {
    use http_body_util::BodyExt;
    const CAP: usize = 1 << 20;
    let mut bytes = Vec::new();
    let mut failed = false;
    while bytes.len() <= CAP {
        let Some(frame) = r.body_mut().frame().await else {
            break;
        };
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    bytes.extend_from_slice(&data[..data.len().min(CAP + 1 - bytes.len())]);
                }
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    let over = bytes.len() > CAP;
    bytes.truncate(CAP);
    let fixed = setjoin_http_wire::go_json_bytes(&bytes);
    let mut stream = serde_json::Deserializer::from_slice(&fixed).into_iter::<T>();
    let first = stream
        .next()
        .ok_or("invalid recovery request")?
        .map_err(|_| "invalid recovery request")?;
    if over || failed || stream.next().is_some() {
        return Err("recovery request must contain exactly one JSON object");
    }
    Ok(first)
}

const BAD_REASON: &str =
    "body reason must exactly match X-Audit-Reason and contain 8-1024 safe characters";
fn reason_ok(r: &hyper::Request<Body>, reason: &str) -> bool {
    let reason = reason.trim();
    (8..=1024).contains(&reason.len())
        && !reason.contains(['\r', '\n', '\0'])
        && r.headers()
            .get("x-audit-reason")
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .is_some_and(|header| header.trim() == reason)
}

async fn incident_mutation(
    kind: Kind,
    service: &dyn RecoveryAdminStore,
    r: &mut hyper::Request<Body>,
    auth: &setjoin_authz::Authorized,
    c: &RequestContext<'_>,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    let Some(incident) = identifier(&super::segment(r.uri().path(), 6)) else {
        return problem(400, "invalid recovery identifier", c, id);
    };
    let body = match decode::<ReasonBody>(r).await {
        Ok(body) => body,
        Err(detail) => return problem(400, detail, c, id),
    };
    if !reason_ok(r, &body.reason) {
        return problem(400, BAD_REASON, c, id);
    }
    let actor = auth.context();
    let reason = body.reason.trim();
    match service
        .approve_or_close(actor, kind == Kind::Approve, &incident, reason, operation)
        .await
    {
        CommandOutcome::Committed(body) => setjoin_http_wire::json_response(
            body.unwrap_or_default(),
            hyper::StatusCode::OK,
            c.scheme,
            id,
        ),
        CommandOutcome::RolledBack(
            setjoin_pg::Rejection::Statement(error) | setjoin_pg::Rejection::Body(error),
        ) => refused(&error, r, c, id),
        CommandOutcome::RolledBack(_) => problem(500, "recovery control operation failed", c, id),
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, c, id),
    }
}

fn identifier(value: &str) -> Option<String> {
    setjoin_contracts::ids::go_uuid(value).filter(|id| id != "00000000-0000-0000-0000-000000000000")
}

fn refused(
    error: &StatementFailure,
    r: &hyper::Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    let refusal = match error.sqlstate.as_deref() {
        Some("BZ002" | "BZ003") => Some(crate::upgrades::Refusal {
            status: 403,
            detail: "access denied",
            code: error.sqlstate.clone().expect("matched SQLSTATE"),
            remediation:
                "Complete the required authorization, approval, or recovery step before retrying."
                    .into(),
        }),
        Some("BZ251") => crate::upgrades::classify(error),
        _ => None,
    };
    let Some(refusal) = refusal else {
        return problem(500, "recovery control operation failed", c, id);
    };
    let path = setjoin_http_wire::go_utf8(&setjoin_http_wire::unescape_percent(
        r.uri()
            .path()
            .strip_prefix("/api")
            .unwrap_or(r.uri().path()),
    ));
    let kind = format!(
        "https://setjoin.com/problems/reducer/{}",
        refusal.code.to_ascii_lowercase()
    );
    render(
        Problem::new(refusal.status, refusal.detail)
            .kind(&kind)
            .instance(&path)
            .code(&refusal.code)
            .retryable(false)
            .remediation(&refusal.remediation),
        Some(&language(r)),
        c,
        id,
    )
}

#[derive(Default)]
struct OpenBody {
    incident: String,
    mailboxes: Vec<String>,
    evidence: std::collections::BTreeMap<String, String>,
    minimum: String,
    maximum: String,
    expires: Option<jiff::Timestamp>,
    reason: String,
    approval: bool,
    key: String,
}

impl<'de> serde::Deserialize<'de> for OpenBody {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = OpenBody;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a recovery incident request")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OpenBody::default())
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut fields: M,
            ) -> Result<Self::Value, M::Error> {
                let mut body = OpenBody::default();
                macro_rules! string {
                    ($field:ident) => {
                        if let Some(value) = fields.next_value::<Option<String>>()? {
                            body.$field = value;
                        }
                    };
                }
                while let Some(key) = fields.next_key::<String>()? {
                    match setjoin_http_wire::fold(&key).as_str() {
                        "incidentid" => { string!(incident); }
                        "minimumtimeline" => { string!(minimum); }
                        "maximumtimeline" => { string!(maximum); }
                        "reason" => { string!(reason); }
                        "idempotencykey" => { string!(key); }
                        "approvalrequired" => if let Some(value) = fields.next_value::<Option<bool>>()? { body.approval = value; },
                        "mailboxids" => {
                            body.mailboxes = fields.next_value::<Option<Vec<Option<String>>>>()?.unwrap_or_default().into_iter().map(Option::unwrap_or_default).collect();
                        }
                        "evidence" => match fields.next_value::<Option<std::collections::BTreeMap<String,Option<String>>>>()? {
                            None => body.evidence.clear(),
                            Some(values) => for (key,value) in values { body.evidence.insert(key,value.unwrap_or_default()); },
                        },
                        "expiresat" => if let Some(value) = fields.next_value::<Option<String>>()? {
                            body.expires = Some(setjoin_http_wire::parse_time(&value).map_err(|_| serde::de::Error::custom("invalid recovery time"))?);
                        },
                        _ => return Err(serde::de::Error::custom("unknown recovery request field")),
                    }
                }
                Ok(body)
            }
        }
        decoder.deserialize_any(Fields)
    }
}

fn positive(value: &str) -> Option<i64> {
    let id: i64 = value.parse().ok()?;
    (id > 0 && id.to_string() == value).then_some(id)
}

async fn open(
    service: &dyn RecoveryAdminStore,
    r: &mut hyper::Request<Body>,
    auth: &setjoin_authz::Authorized,
    c: &RequestContext<'_>,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    use sha2::{Digest, Sha256};
    let body = match decode::<OpenBody>(r).await {
        Ok(body) => body,
        Err(detail) => return problem(400, detail, c, id),
    };
    if !reason_ok(r, &body.reason) {
        return problem(400, BAD_REASON, c, id);
    }
    let incident = identifier(&body.incident);
    let header = r
        .headers()
        .get("idempotency-key")
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok());
    if body.key.is_empty() || header.map(str::trim) != Some(body.key.as_str()) {
        return problem(
            400,
            "body idempotencyKey must exactly match Idempotency-Key",
            c,
            id,
        );
    }
    let Some(key) = identifier(&body.key) else {
        return problem(400, "invalid recovery idempotency key", c, id);
    };
    let (Some(incident), Some(minimum), Some(maximum)) =
        (incident, positive(&body.minimum), positive(&body.maximum))
    else {
        return problem(400, "invalid recovery incident scope", c, id);
    };
    if maximum < minimum || !(1..=100).contains(&body.mailboxes.len()) {
        return problem(400, "invalid recovery incident scope", c, id);
    }
    let mut mailboxes = Vec::new();
    for mailbox in &body.mailboxes {
        let Some(mailbox) = positive(mailbox) else {
            return problem(400, "invalid recovery mailbox id", c, id);
        };
        mailboxes.push(mailbox);
    }
    let now = jiff::Timestamp::now();
    let Some(expires) = body.expires else {
        return problem(400, "invalid recovery incident evidence or expiry", c, id);
    };
    let mut seen = std::collections::BTreeSet::new();
    let evidence_ok = body.evidence.len() == mailboxes.len()
        && mailboxes.iter().all(|mailbox| {
            seen.insert(*mailbox)
                && body.evidence.get(&mailbox.to_string()).is_some_and(|hash| {
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                })
        });
    if !evidence_ok || expires <= now || expires > now + jiff::SignedDuration::from_hours(7 * 24) {
        return problem(400, "invalid recovery incident evidence or expiry", c, id);
    }
    if super::upgrades::step_up(auth, &incident).is_none() {
        return problem(
            403,
            "fresh AAL2 step-up with two verified factors is required",
            c,
            id,
        );
    }
    let actor = auth.context();
    let user = actor.user_id();
    let at = jiff::Timestamp::from_second(auth.issued_at())
        .expect("fresh AAL2 issued time")
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let binding = Sha256::digest(
        format!(
            "setjoin-mail-recovery-step-up-v1\n{user}\n{}\n{at}\n{incident}",
            auth.token_id()
        )
        .as_bytes(),
    )
    .to_vec();
    let evidence = serde_json::to_string(&body.evidence).expect("string evidence map");
    let expires_micros = i64::try_from(expires.as_microsecond()).unwrap_or(i64::MAX);
    let reason = body.reason.trim();
    match service
        .open(
            actor,
            OpenIncidentParams {
                user,
                incident: &incident,
                mailboxes: &mailboxes,
                evidence_json: &evidence,
                minimum,
                maximum,
                expires_micros,
                reason,
                approval: body.approval,
                binding: &binding,
                key: &key,
            },
            operation,
        )
        .await
    {
        CommandOutcome::Committed(body) => setjoin_http_wire::json_response(
            body.unwrap_or_default(),
            hyper::StatusCode::CREATED,
            c.scheme,
            id,
        ),
        CommandOutcome::RolledBack(
            setjoin_pg::Rejection::Statement(error) | setjoin_pg::Rejection::Body(error),
        ) => refused(&error, r, c, id),
        CommandOutcome::RolledBack(_) => problem(500, "recovery control operation failed", c, id),
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, c, id),
    }
}

strict_body!(AcceptBody {
    resolution: String = "resolution",
    reason: String = "reason"
});

async fn accept(
    service: &dyn RecoveryAdminStore,
    r: &mut hyper::Request<Body>,
    auth: &setjoin_authz::Authorized,
    c: &RequestContext<'_>,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    let Some(artifact) = identifier(&super::segment(r.uri().path(), 6)) else {
        return problem(400, "invalid recovery identifier", c, id);
    };
    let body = match decode::<AcceptBody>(r).await {
        Ok(body) => body,
        Err(detail) => return problem(400, detail, c, id),
    };
    if !reason_ok(r, &body.reason) {
        return problem(400, BAD_REASON, c, id);
    }
    if !matches!(body.resolution.as_str(), "accept" | "accept_fork") {
        return problem(400, "invalid recovery resolution", c, id);
    }
    let actor = auth.context();
    let reason = body.reason.trim();
    match service
        .accept(actor, &artifact, &body.resolution, reason, operation)
        .await
    {
        CommandOutcome::Committed(body) => setjoin_http_wire::json_response(
            body.unwrap_or_default(),
            hyper::StatusCode::OK,
            c.scheme,
            id,
        ),
        CommandOutcome::RolledBack(
            setjoin_pg::Rejection::Statement(error) | setjoin_pg::Rejection::Body(error),
        ) => refused(&error, r, c, id),
        CommandOutcome::RolledBack(_) => problem(500, "recovery control operation failed", c, id),
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, c, id),
    }
}
