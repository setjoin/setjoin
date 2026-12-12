//! Live JMAP family fixtures. Each request, including setup and repeats,
//! has its own HTTP or WebSocket response and transaction expectations.
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use http_body_util::BodyExt;
use hyper::Request;
use regex::Regex;
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    fixture::{self, Account},
    harness::{BoxError, Db},
};
use setjoin_http_adapters::jmap::family::ContinuitySigner;
use setjoin_http_adapters::jmap::push::WebSocketRoute;
use setjoin_http_adapters::jmap::{JmapCommands, JmapRoute, JmapServices};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio::net::TcpListener;
use tokio_postgres::{types::Type, Client};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

use crate::common;

use crate::{jmap_checks as wire, jmap_effects as effects};
use effects::{generated_id, rows, Effects, Scope};
mod expected;
use expected::{Call, Step};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub const CONTINUITY_KEY_ID: &str = "blobs1-test-continuity";
pub const CONTINUITY_SEED: [u8; 32] = [0x22; 32];
const BOOT: &str = "bba31885-d8f1-4c47-8753-56bf86e59807";
const REQUEST_ID: &str = "jmap-live";

type ResolveVariables = fn(&[String]) -> Result<Vec<(String, String)>, BoxError>;

/// Replace fixture references only when sending the request.
pub struct Case {
    pub family: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub method: &'static str,
    pub repeat: bool,
    pub toggles: &'static [(&'static str, bool)],
    /// Owner statements; a returned first column (i64) becomes `{seed.N}`.
    pub seed: &'static [&'static str],
    /// Requests (HTTP bodies or WS frames) before the observed one.
    pub setup: &'static [&'static str],
    pub vars: ResolveVariables,
    /// Owner SQL after setup and vars, before the observed request.
    pub between: &'static [&'static str],
    pub request: &'static str,
    /// Values that must not occur in the observed response body.
    pub absent: &'static [&'static str],
    pub notify: &'static [&'static str],
    pub restore_continuity: bool,
}
impl Case {
    /// A case with empty optional parts; fill the rest with struct update syntax.
    pub const fn new(
        family: &'static str,
        name: &'static str,
        kind: &'static str,
        method: &'static str,
        request: &'static str,
    ) -> Self {
        Self {
            family,
            name,
            kind,
            method,
            repeat: false,
            toggles: &[],
            seed: &[],
            setup: &[],
            vars: no_vars,
            between: &[],
            request,
            absent: &[],
            notify: &[],
            restore_continuity: false,
        }
    }
}

pub fn no_vars(_: &[String]) -> Result<Vec<(String, String)>, BoxError> {
    Ok(Vec::new())
}

struct Fx {
    a: Account,
    f: Account,
    seeds: Vec<i64>,
}

fn pattern(cell: &'static OnceLock<Regex>, source: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(source).expect("static pattern"))
}

fn placeholder() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    pattern(&CELL, r"\{(a|f|seed|var|resp)\.([^}]+)\}")
}

fn render(
    template: &str,
    fx: &Fx,
    prior: &[String],
    vars: &[(String, String)],
) -> Result<String, BoxError> {
    let mut out = String::with_capacity(template.len());
    let mut last = 0;
    for captures in placeholder().captures_iter(template) {
        let whole = captures.get(0).expect("whole match");
        out.push_str(&template[last..whole.start()]);
        let value = match (&captures[1], &captures[2]) {
            ("a", "mailbox") => fx.a.mailbox.to_string(),
            ("a", "user") => fx.a.user.to_string(),
            ("f", "mailbox") => fx.f.mailbox.to_string(),
            ("f", "user") => fx.f.user.to_string(),
            ("seed", index) => fx
                .seeds
                .get(index.parse::<usize>()?)
                .ok_or("seed index out of range")?
                .to_string(),
            ("var", name) => vars
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.clone())
                .ok_or_else(|| format!("unknown var {name}"))?,
            ("resp", spec) => {
                let (index, pointer) = spec
                    .split_once(':')
                    .ok_or("resp placeholder needs I:/pointer")?;
                let response: Value = serde_json::from_str(
                    prior
                        .get(index.parse::<usize>()?)
                        .ok_or("resp index out of range")?,
                )?;
                let value = response
                    .pointer(pointer)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("resp pointer {pointer} is not a string"))?;
                let encoded = serde_json::to_string(value)?;
                encoded[1..encoded.len() - 1].to_owned()
            }
            _ => return Err(format!("unknown placeholder {}", whole.as_str()).into()),
        };
        out.push_str(&value);
        last = whole.end();
    }
    out.push_str(&template[last..]);
    Ok(out)
}

fn contains_token(body: &str, value: &str) -> bool {
    if body.contains(&format!("\"{value}\"")) {
        return true;
    }
    value.bytes().all(|b| b.is_ascii_digit())
        && body
            .split(|c: char| !c.is_ascii_digit())
            .any(|run| run == value)
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn http(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<(u16, hyper::HeaderMap, String), BoxError> {
    let stream = tokio::net::TcpStream::connect(address).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json")
        .header("x-request-id", REQUEST_ID);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = sender
        .send_request(builder.body(common::full(body.to_owned()))?)
        .await?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await?.to_bytes();
    task.abort();
    Ok((status, headers, String::from_utf8(bytes.to_vec())?))
}

async fn ws_open(address: SocketAddr, token: &str) -> Result<Socket, BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);
    let (socket, response) = tokio_tungstenite::connect_async(request).await?;
    if response.status() != 101 {
        return Err("WebSocket upgrade failed".into());
    }
    check::header(response.headers(), "upgrade", Some("websocket"))?;
    Ok(socket)
}

async fn ws_send(socket: &mut Socket, frame: &str) -> Result<String, BoxError> {
    socket.send(Message::Text(frame.to_owned().into())).await?;
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await?
            .ok_or("socket ended")??;
        if let Message::Text(text) = message {
            let value: Value = serde_json::from_str(&text)?;
            if matches!(value["@type"].as_str(), Some("Response" | "RequestError")) {
                return Ok(text.to_string());
            }
        }
    }
}

type Continuity = (Option<String>, Option<String>, Option<String>);

async fn save_continuity(owner: &Client) -> Result<Continuity, BoxError> {
    let row = owner
        .query_one(
            "SELECT continuity_last_wall_clock::text, continuity_last_boot_epoch::text, \
             continuity_last_boot_at::text FROM upgrade_control_state WHERE singleton",
            &[],
        )
        .await?;
    owner
        .batch_execute(
            "UPDATE upgrade_control_state SET continuity_last_wall_clock=NULL, \
             continuity_last_boot_epoch=NULL, continuity_last_boot_at=NULL WHERE singleton",
        )
        .await?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

/// Keep account, mailbox and entity identifier spaces disjoint.
pub const FLOORS: &[(&str, i64)] = &[
    ("users", 1_000_000),
    ("mailboxes", 2_000_000),
    ("tags", 3_000_000),
    ("messages", 4_000_000),
    ("reminders", 11_000_000),
    ("addressbooks", 12_000_000),
    ("contacts", 13_000_000),
    ("contact_groups", 14_000_000),
    ("calendars", 15_000_000),
    ("calendar_events", 16_000_000),
    ("event_attendees", 17_000_000),
    ("departments", 18_000_000),
    ("tasks", 19_000_000),
    ("task_lists", 20_000_000),
    ("task_activity", 21_000_000),
    ("chat_channels", 22_000_000),
    ("quick_steps", 25_000_000),
    ("saved_searches", 26_000_000),
    ("email_templates", 27_000_000),
];

pub async fn run(case: &Case) -> Result<(), BoxError> {
    verify_journal(case, &[]).await
}

pub async fn verify_journal(case: &Case, datatypes: &[&str]) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case(case.name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    for (sequence, floor) in FLOORS {
        owner
            .batch_execute(&format!(
                "SELECT setval('{sequence}_id_seq', GREATEST((SELECT last_value FROM {sequence}_id_seq), {floor}))"
            ))
            .await?;
    }
    let a = fixture::account(&owner, &format!("fam-{}", case.family)).await?;
    let f = fixture::account(&owner, &format!("fam-{}-foreign", case.family)).await?;
    let mut toggles = Vec::new();
    for (key, _) in case.toggles {
        let rows = owner
            .query_typed(
                "SELECT enabled FROM feature_toggles WHERE key = $1",
                &[(key, Type::TEXT)],
            )
            .await?;
        toggles.push((*key, rows.first().map(|row| row.get::<_, bool>(0))));
    }
    let continuity = if case.restore_continuity {
        Some(save_continuity(&owner).await?)
    } else {
        None
    };
    let mut fx = Fx {
        a,
        f,
        seeds: Vec::new(),
    };

    let level: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .try_get(0)?;
    let audit = case.kind == "entitlement-denied"
        || matches!(case.method, "MailWork/set" | "MailWorkPolicy/set");
    if audit {
        owner
            .execute("UPDATE audit_policy SET level='full' WHERE id=1", &[])
            .await?;
    }
    let outcome = AssertUnwindSafe(execute(&db, &owner, &mut fx, case, datatypes))
        .catch_unwind()
        .await;
    if audit {
        owner
            .execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level])
            .await?;
    }
    let cleaned = cleanup(&owner, &fx, &toggles, continuity).await;
    match outcome {
        Ok(res) => res?,
        Err(e) => std::panic::resume_unwind(e),
    };
    cleaned
}

async fn execute(
    db: &Db,
    owner: &Client,
    fx: &mut Fx,
    case: &Case,
    datatypes: &[&str],
) -> Result<(), BoxError> {
    for (key, enabled) in case.toggles {
        owner
            .query_typed(
                "INSERT INTO feature_toggles (key, enabled) VALUES ($1, $2) \
                 ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled",
                &[(key, Type::TEXT), (enabled, Type::BOOL)],
            )
            .await?;
    }
    for template in case.seed {
        let sql = render(template, fx, &[], &[])?;
        let rows = owner.query(sql.as_str(), &[]).await?;
        if let Some(Ok(id)) = rows.first().map(|row| row.try_get::<_, i64>(0)) {
            fx.seeds.push(id);
        }
    }
    let mut services = JmapServices::new(
        common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?,
        "mail.test".into(),
        52428800,
    );
    services.continuity_boot = Some(BOOT.into());
    services.continuity_signer = Some(Arc::new(ContinuitySigner::new(
        CONTINUITY_KEY_ID.into(),
        ring::signature::Ed25519KeyPair::from_seed_unchecked(&CONTINUITY_SEED)
            .map_err(|_| "continuity key")?,
    )));
    let denylist = common::loaded_denylist(db).await?;
    let commands = Arc::new({
        let exec = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
        let worker = Some(common::patient_worker(
            db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
            1,
        )?);
        JmapCommands {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            services: Some(Arc::new(services)),
            worker,
            exec,
            keys: common::recovery_keys(),
            issuer: "mailserver".into(),
            denylist: Some(denylist),
        }
    });
    let routes = RouteTable::default()
        .with(JmapRoute::new(commands.clone()))
        .with(WebSocketRoute::new(commands, db.direct.clone()));
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: Duration::from_secs(30),
            edge_limit: None,
        },
        routes,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));

    let runner = Runner {
        db,
        owner,
        fx,
        case,
        address,
    };
    let outcome = AssertUnwindSafe(runner.observe(datatypes))
        .catch_unwind()
        .await;
    server.abort();
    let _ = server.await;
    match outcome {
        Ok(res) => res,
        Err(e) => std::panic::resume_unwind(e),
    }
}

struct Runner<'a> {
    db: &'a Db,
    owner: &'a Client,
    fx: &'a Fx,
    case: &'a Case,
    address: SocketAddr,
}
impl Runner<'_> {
    async fn scope(&self) -> Result<Scope, BoxError> {
        let fx = self.fx;
        let mut mailboxes = vec![fx.a.mailbox, fx.f.mailbox];
        for row in self
            .owner
            .query(
                "SELECT id FROM mailboxes WHERE domain_id=ANY($1) AND user_id IS NULL ORDER BY id",
                &[&vec![fx.a.domain, fx.f.domain]],
            )
            .await?
        {
            mailboxes.push(row.try_get(0)?);
        }
        let mut scope = Scope::new(mailboxes, vec![fx.a.user, fx.f.user]);
        scope.mailbox(&["mailbox_delegates"]);
        match self.case.family {
            "calendar" | "calendar_event" => {
                scope.mailbox(&["calendars"]);
                scope.include(
                    "calendar_events",
                    "calendar_id IN (SELECT id FROM calendars WHERE mailbox_id=ANY($1))",
                );
                scope.include("event_attendees","event_id IN (SELECT e.id FROM calendar_events e JOIN calendars c ON e.calendar_id=c.id WHERE c.mailbox_id=ANY($1))");
                scope.include(
                    "calendar_acls",
                    "calendar_id IN (SELECT id FROM calendars WHERE mailbox_id=ANY($1))",
                );
            }
            "contact_card" | "address_book" => {
                scope.mailbox(&["addressbooks", "contact_groups"]);
                scope.include(
                    "contacts",
                    "addressbook_id IN (SELECT id FROM addressbooks WHERE mailbox_id=ANY($1))",
                );
                scope.include(
                    "contact_group_members",
                    "group_id IN (SELECT id FROM contact_groups WHERE mailbox_id=ANY($1))",
                );
            }
            "tasks" => {
                scope.mailbox(&["tasks", "task_activity"]);
                scope.include("task_lists", "owner_user_id=ANY($2)");
                scope.include("task_list_members","user_id=ANY($2) OR list_id IN (SELECT id FROM task_lists WHERE owner_user_id=ANY($2))");
            }
            "mail-draft" | "mail_work" => {
                scope.mail();
                scope.mailbox(&[
                    "mail_draft_collaboration",
                    "mail_thread_comments",
                    "mail_thread_work",
                    "mail_thread_work_events",
                    "mail_work_changes",
                    "mail_work_operations",
                    "mail_work_sla_policies",
                    "mail_work_notification_preferences",
                    "mail_work_metric_daily",
                ]);
                scope.include(
                    "mail_thread_comment_mentions",
                    "comment_id IN (SELECT id FROM mail_thread_comments WHERE mailbox_id=ANY($1))",
                );
                scope.include("mail_draft_revisions","draft_session_id IN (SELECT draft_session_id FROM mail_draft_collaboration WHERE mailbox_id=ANY($1))");
                scope.include(
                    "mail_work_outbox",
                    "event_id IN (SELECT id FROM mail_thread_work_events WHERE mailbox_id=ANY($1))",
                );
            }
            "vendor-mail" => {
                scope.mail();
                scope.mailbox(&["saved_searches", "quick_steps", "email_templates"]);
            }
            "reminder" => scope.mailbox(&["reminders"]),
            "continuity" => {
                scope.mailbox(&[
                    "continuity_client_witnesses",
                    "calendars",
                    "tasks",
                    "addressbooks",
                ]);
                scope.include("upgrade_control_state", "singleton");
            }
            _ => return Err("missing family scope".into()),
        }
        Ok(scope)
    }
    async fn observe(&self, datatypes: &[&str]) -> Result<(), BoxError> {
        let fx = self.fx;
        let case = self.case;
        let mut ids = BTreeSet::from([fx.a.mailbox, fx.f.mailbox, fx.a.user, fx.f.user]);
        ids.extend(&fx.seeds);
        if ids.len() != 4 + fx.seeds.len() {
            return Err("fixture ids must be distinct".into());
        }
        let scope = self.scope().await?;
        let token = common::recovery_token(fx.a.user);
        let mut prior = vec![];
        for template in case.setup {
            let request = render(template, fx, &prior, &[])?;
            let result = self
                .request(&scope, &token, &request, Step::Setup, &[], None)
                .await?;
            prior.push(result.0);
        }
        let vars = (case.vars)(&prior)?;
        for template in case.between {
            self.owner
                .batch_execute(&render(template, fx, &prior, &vars)?)
                .await?;
        }
        let request = render(case.request, fx, &prior, &vars)?;
        let (response, quiet) = self
            .request(&scope, &token, &request, Step::First, datatypes, None)
            .await?;
        for template in case.absent {
            if contains_token(&response, &render(template, fx, &prior, &vars)?) {
                return Err(format!("{} contained excluded fixture data", case.name).into());
            }
        }
        if case.repeat {
            self.request(&scope, &token, &request, Step::Repeat, &[], None)
                .await?;
        }
        // Read-only cases and admission failures must also work over the
        // socket, with a separate audit window and subscription barrier.
        if quiet {
            let mut frame: Value = serde_json::from_str(&request)?;
            frame["@type"] = json!("Request");
            frame["id"] = json!("second-transport");
            self.request(
                &scope,
                &token,
                &frame.to_string(),
                Step::Socket,
                &[],
                Some("second-transport"),
            )
            .await?;
        }
        let (status, _, metrics) = http(self.address, "GET", "/_gateway/metrics", None, "").await?;
        if status != 200 || !setjoin_conformance::active_metrics(&metrics) {
            return Err("invalid host metrics".into());
        }
        Ok(())
    }

    async fn request(
        &self,
        scope: &Scope,
        token: &str,
        body: &str,
        step: Step,
        datatypes: &[&str],
        frame_id: Option<&str>,
    ) -> Result<(String, bool), BoxError> {
        let mut channels = BTreeSet::new();
        for template in self.case.notify {
            channels.insert(render(template, self.fx, &[], &[])?);
        }
        let prefix = match self.case.family {
            "calendar" | "calendar_event" => "calendar",
            "contact_card" | "address_book" => "contact",
            "tasks" => "task",
            _ => "tag",
        };
        for id in &scope.mailboxes {
            channels.insert(format!("{prefix}:{id}"));
        }
        if self.case.restore_continuity {
            channels.insert("continuity_signal_changed".to_owned());
        }
        let mut socket = if frame_id.is_some() {
            Some(ws_open(self.address, token).await?)
        } else {
            None
        };
        let state = wire::session(self.owner, self.fx.a.user, self.fx.a.mailbox).await?;
        let receipts_before = if self.case.name == "contact-card-set-repeat" {
            Some(contact_set_receipts(self.owner).await?)
        } else {
            None
        };
        let watch = scope
            .watch(
                self.db,
                self.owner,
                &channels.into_iter().collect::<Vec<_>>(),
            )
            .await?;
        let text = if let Some(ws) = socket.as_mut() {
            let answer = ws_send(ws, body).await?;
            ws.close(None).await?;
            answer
        } else {
            let (status, headers, text) =
                http(self.address, "POST", "/jmap", Some(token), body).await?;
            check::reply(
                status,
                &headers,
                text.as_bytes(),
                200,
                Some("application/json"),
            )?;
            check::api_headers(&headers, REQUEST_ID, &[])?;
            text
        };
        if let Some(before) = receipts_before {
            if contact_set_receipts(self.owner).await? != before + 1 {
                return Err("missing-book contact creation must commit exactly one rejected batch per request".into());
            }
        }
        let mut effects = watch.finish(scope, self.owner).await?;
        let request: Value = serde_json::from_str(body)?;
        let actual: Value = serde_json::from_str(&text)?;
        let [tuple] = request["methodCalls"]
            .as_array()
            .ok_or("missing calls")?
            .as_slice()
        else {
            return Err("family case requires exactly one call per request".into());
        };
        let method = tuple[0].as_str().ok_or("missing method")?;
        if step != Step::Setup && self.case.method != method {
            return Err("method differs from case".into());
        }
        #[derive(serde::Deserialize)]
        struct RawRequest<'a> {
            #[serde(rename = "methodCalls", borrow)]
            calls: Vec<(&'a str, &'a serde_json::value::RawValue, &'a str)>,
        }
        let raw: RawRequest<'_> = serde_json::from_str(body)?;
        let call = Call {
            fx: self.fx,
            case: self.case,
            method,
            args: &tuple[1],
            step,
            raw_args: raw.calls[0].1.get(),
        };
        let (name, args, created) = call
            .expected(&mut effects, &actual)
            .map_err(|err| format!("{} {step:?} {method}: {err}", self.case.name))?;
        let want = wire::answer(&state, frame_id, json!([[name, args, tuple[2]]]), created);
        check::same(
            &format!("{} {step:?} response", self.case.name),
            &want,
            &actual,
        )?;
        effects
            .verify()
            .map_err(|err| format!("{} {step:?} {method} effects: {err}", self.case.name))?;
        for kind in datatypes {
            if !rows(&effects.wanted, "jmap_changes_journal")?
                .iter()
                .any(|row| {
                    row["datatype"] == *kind
                        && row["mailbox_id"] == self.fx.a.mailbox
                        && !effects.before["jmap_changes_journal"]
                            .as_array()
                            .unwrap()
                            .contains(row)
                })
            {
                return Err(format!("missing journal change for {kind}").into());
            }
        }
        let quiet = effects.unchanged()
            || self.case.kind == "entitlement-denied"
            || method == "Continuity/get"
            || (method == "Continuity/present" && self.case.kind == "invalid-input");
        Ok((text, quiet))
    }
}
async fn contact_set_receipts(owner: &Client) -> Result<i64, BoxError> {
    Ok(owner.query_one(
        "SELECT count(*) FROM rust_operation_receipts WHERE family='jmap' AND command='contact_card.set'",
        &[],
    ).await?.try_get(0)?)
}

async fn cleanup(
    owner: &Client,
    fx: &Fx,
    toggles: &[(&'static str, Option<bool>)],
    continuity: Option<Continuity>,
) -> Result<(), BoxError> {
    let users = vec![fx.a.user, fx.f.user];
    let mailboxes = vec![fx.a.mailbox, fx.f.mailbox];
    owner
        .query_typed(
            "UPDATE mailboxes SET enabled = true WHERE id = ANY($1) AND NOT enabled",
            &[(&mailboxes, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "UPDATE mailbox_lifecycle SET access_state = 'active', generation = generation + 1, \
             updated_at = statement_timestamp() \
             WHERE mailbox_id = ANY($1) AND access_state = 'suspended'",
            &[(&mailboxes, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1) OR user_id = ANY($2)",
            &[(&mailboxes, Type::INT8_ARRAY), (&users, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM user_app_entitlements WHERE user_id = ANY($1)",
            &[(&users, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM continuity_client_witnesses WHERE mailbox_id IN ({},{}); \
             DELETE FROM admin_audit_log WHERE user_id IN ({},{}); COMMIT;",
            fx.a.mailbox, fx.f.mailbox, fx.a.user, fx.f.user
        ))
        .await?;
    for (key, value) in toggles {
        match value {
            Some(enabled) => {
                owner
                    .query_typed(
                        "UPDATE feature_toggles SET enabled = $2 WHERE key = $1",
                        &[(key, Type::TEXT), (enabled, Type::BOOL)],
                    )
                    .await?;
            }
            None => {
                owner
                    .query_typed(
                        "DELETE FROM feature_toggles WHERE key = $1",
                        &[(key, Type::TEXT)],
                    )
                    .await?;
            }
        }
    }
    if let Some((wall, boot, boot_at)) = continuity {
        owner
            .query_typed(
                "UPDATE upgrade_control_state SET continuity_last_wall_clock = $1::text::timestamptz, \
                 continuity_last_boot_epoch = $2::text::uuid, \
                 continuity_last_boot_at = $3::text::timestamptz WHERE singleton",
                &[(&wall, Type::TEXT), (&boot, Type::TEXT), (&boot_at, Type::TEXT)],
            )
            .await?;
    }
    // Shared (user-less) mailboxes a case seeded in the fixtures' domains
    // (#372, #374): their mail-work operations pin the fixture users
    // (ON DELETE RESTRICT), so they go before the fixtures.
    let domains = vec![fx.a.domain, fx.f.domain];
    let shared: Vec<i64> = owner
        .query_typed(
            "SELECT id FROM mailboxes WHERE user_id IS NULL AND domain_id = ANY($1)",
            &[(&domains, Type::INT8_ARRAY)],
        )
        .await?
        .iter()
        .map(|row| row.get::<_, i64>(0))
        .collect();
    let every: Vec<i64> = mailboxes.iter().chain(shared.iter()).copied().collect();
    // Comment edits reference their original (replaces_comment_id, ON DELETE
    // RESTRICT): remove leaves first until none are left (#372).
    loop {
        let removed = owner
            .execute(
                "DELETE FROM mail_thread_comments c WHERE c.mailbox_id = ANY($1) \
                 AND NOT EXISTS (SELECT 1 FROM mail_thread_comments r WHERE r.replaces_comment_id = c.id)",
                &[&every],
            )
            .await?;
        if removed == 0 {
            break;
        }
    }
    // Calendars, contacts, addressbooks, and tasks journal into their mailbox
    // when deleted (trg_journal_calendar / V096 contact & addressbook / #373
    // task triggers), so they must go before jmap_changes_journal and
    // fixture::remove; a sharing default pins its creator (no cascade)
    // (#370, #371, #373, #375). Task activity author_user_id references
    // users(id) without CASCADE.
    owner
        .query_typed(
            "DELETE FROM contact_group_members m USING contact_groups g WHERE m.group_id = g.id AND g.mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM contact_groups WHERE mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM contacts c USING addressbooks ab WHERE c.addressbook_id = ab.id AND ab.mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM addressbooks WHERE mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM task_activity WHERE mailbox_id = ANY($1) OR author_user_id = ANY($2)",
            &[(&every, Type::INT8_ARRAY), (&users, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM tasks WHERE mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM task_lists WHERE owner_user_id = ANY($1)",
            &[(&users, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM calendars WHERE mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM jmap_changes_journal WHERE mailbox_id = ANY($1)",
            &[(&every, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .query_typed(
            "DELETE FROM sharing_defaults WHERE created_by = ANY($1)",
            &[(&users, Type::INT8_ARRAY)],
        )
        .await?;
    for mailbox in &shared {
        owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role=replica; \
                 DELETE FROM mailbox_audit_log WHERE mailbox_id={mailbox}; COMMIT;"
            ))
            .await?;
        owner
            .query_typed(
                "DELETE FROM messages WHERE mailbox_id = $1",
                &[(mailbox, Type::INT8)],
            )
            .await?;
        owner
            .query_typed(
                "DELETE FROM mailboxes WHERE id = $1",
                &[(mailbox, Type::INT8)],
            )
            .await?;
    }
    // Clear department references and seeded #370 test departments before
    // removing the fixture users.
    owner
        .query_typed(
            "UPDATE users SET department_id = NULL WHERE id = ANY($1) AND department_id IS NOT NULL",
            &[(&users, Type::INT8_ARRAY)],
        )
        .await?;
    owner
        .batch_execute("DELETE FROM departments WHERE path LIKE '/jmap370-%'")
        .await?;
    fixture::remove(owner, &fx.a).await?;
    fixture::remove(owner, &fx.f).await?;
    Ok(())
}

/// One floor per sequence, at least 1M apart, so no two sequences share a range.
#[test]
fn floors_are_distinct() {
    let mut names = std::collections::BTreeSet::new();
    let mut values: Vec<i64> = Vec::new();
    for (sequence, floor) in FLOORS {
        assert!(names.insert(*sequence), "{sequence} has exactly one floor");
        assert!(*floor >= 1_000_000, "{sequence}");
        values.push(*floor);
    }
    values.sort_unstable();
    for pair in values.windows(2) {
        assert!(pair[1] - pair[0] >= 1_000_000, "{pair:?}");
    }
}
