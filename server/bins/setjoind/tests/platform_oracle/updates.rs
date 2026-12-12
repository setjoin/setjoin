//! Live F08 update, recovery, offline distribution and deployment cases.
//! Each attempt gets its own transaction window, including the first request of a retry.
use super::{airgap, deploy, Effects, SERIAL};
use crate::common::{self, admin_cases as admin, commit::CommitCut, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::platform_updates::PlatformUpdatesRoute;
use setjoin_conformance::{
    check,
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::{Body, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::{sync::Arc, time::Duration};
use tokio_postgres::Client;

mod accept;
mod cases;
mod clients;
mod recovery;
mod upgrades;
mod wizard;
use cases::{specs, token, Case};
pub use upgrades::verify_schema;

struct Attempt<'a> {
    action: &'a str,
    label: &'a str,
    case: &'a Case,
    path: &'a str,
    body: &'a str,
    bearer: &'a str,
    actor: &'a Account,
    other: &'a Account,
    window: &'a admin::Window<'a>,
    reply: &'a admin::Reply,
    after: &'a Value,
    repeat: bool,
    fault: Option<&'a str>,
}

impl Attempt<'_> {
    /// A listener check alone cannot establish that each notification was
    /// durably enqueued once, or catch a duplicate coalesced at commit.
    async fn intents(&self, expected: &mut Value, effects: &Effects) -> Result<(), BoxError> {
        let Some(rows) = expected.get_mut("notify_intents") else {
            return Ok(());
        };
        let prior = rows.as_array_mut().ok_or("prior notification intents")?;
        let observed = self.after["notify_intents"]
            .as_array()
            .ok_or("notification intents")?;
        let mut ordered = effects.notify.clone();
        // Listeners are drained by channel. The reducer broadcasts the
        // incident result only after the mailbox transaction's state change.
        if self.action == "recovery-accept" && ordered.len() == 3 {
            ordered.rotate_left(1);
        }
        for event in ordered {
            let seen = observed
                .get(prior.len())
                .ok_or("missing durable notification intent")?;
            let id = seen["id"].as_i64().ok_or("intent ID")?;
            if id <= prior.last().and_then(|row| row["id"].as_i64()).unwrap_or(0) {
                return Err("notification intent ID did not advance".into());
            }
            let raw = seen["payload"].as_str().ok_or("missing intent payload")?;
            let payload = if event["payload"].is_string() {
                json!(raw)
            } else {
                setjoin_http_wire::input::parse_json::<Value>(raw.as_bytes())?
            };
            check::same("notification intent", &event["payload"], &payload)?;
            prior.push(json!({"id":id,"channel":event["channel"],"payload":raw,
                "created_at":self.window.timestamp(&seen["created_at"]).await?}));
        }
        Ok(())
    }

    async fn verify(&self, expected: &mut Value, effects: &mut Effects) -> Result<(), BoxError> {
        if self.case.query.contains("%zz") || self.label == "invalid-encoding" {
            return self
                .reply
                .problem(&check::problem(400, "", "invalid URL encoding"));
        }
        if self.label == "denied"
            || self.label == "scoped"
                && (self.action.starts_with("deploy-") || self.action == "airgap-upload")
        {
            let perm = match self.case.perm {
                "backup.read" => "system.config|system.upgrade|backup.read|mail.offline_policy",
                _ if self.label == "scoped" => "system.upgrade (organization-wide grant required)",
                p => p,
            };
            effects.denied(self.path, perm);
            return self.reply.problem(&check::problem(403, "", "Forbidden"));
        }
        match self.action.split_once('-').map(|(group, _)| group) {
            Some("recovery") => self.recovery(expected, effects).await,
            Some("deploy") => self.deployment(),
            Some("upgrades") => self.upgrades(expected, effects).await,
            // The offline fixture checks the reply and every file together.
            Some("airgap") => Ok(()),
            Some("retired") => self.retired(),
            Some("updates") => self.clients(expected, effects).await,
            _ => Err(format!("unhandled route {}", self.action).into()),
        }
    }
}

async fn snapshot(
    owner: &Client,
    action: &str,
    a: &Account,
    b: &Account,
) -> Result<Value, BoxError> {
    let mut tables = json!({});
    let mut queries = vec![(
        "upgrade_history",
        "SELECT to_jsonb(h)::text FROM upgrade_history h ORDER BY id".to_owned(),
    )];
    if action.starts_with("updates-") {
        queries.push((
            "devices",
            format!(
                "SELECT to_jsonb(d)::text FROM devices d WHERE user_id IN({},{}) ORDER BY id",
                a.user, b.user
            ),
        ));
        queries.push((
            "work_intents",
            "SELECT to_jsonb(w)::text FROM notify_intents w WHERE channel='work' ORDER BY id"
                .into(),
        ));
        queries.push(("work_items","SELECT to_jsonb(w)::text FROM work_items w WHERE kind='updates.push_notify' ORDER BY id".into()));
    }
    if action.starts_with("deploy-") {
        wizard::tables(&mut queries);
    }
    if action.starts_with("upgrades-") || action.starts_with("recovery-") {
        queries.push(("notify_intents",format!("SELECT to_jsonb(r)::text FROM notify_intents r WHERE channel IN ('mail_recovery_incident_changed','tag:{}','tag:{}','sync','upgrade_recovery_set_changed','upgrade_intent_changed','upgrade_changed') ORDER BY id",a.mailbox,b.mailbox)));
    }
    if action.starts_with("upgrades-") {
        upgrades::tables(&mut queries);
    }
    if action.starts_with("recovery-") {
        recovery::tables(&mut queries, a, b);
    }
    for (name, sql) in queries {
        tables[name] = json!(super::rows(owner, &sql)
            .await
            .map_err(|err| format!("reading {name}: {err}"))?);
    }
    if action == "recovery-accept" {
        accept::check_messages(&tables)?;
    }
    Ok(tables)
}

fn append_id<'a>(before: &Value, after: &'a Value, table: &str) -> Result<&'a Value, BoxError> {
    let last = before[table]
        .as_array()
        .ok_or("prior rows")?
        .last()
        .and_then(|r| r["id"].as_i64())
        .unwrap_or(0);
    let added = after[table]
        .as_array()
        .and_then(|rs| rs.last())
        .ok_or_else(|| format!("missing new {table} row"))?;
    if added["id"].as_i64().is_none_or(|n| n <= last) {
        return Err(format!("expected an increasing {table} ID").into());
    }
    Ok(added)
}

async fn pg_time(db: &Client, value: &str, offset: &str) -> Result<Value, BoxError> {
    let text: String = db
        .query_one(
            "SELECT to_jsonb($1::text::timestamptz + $2::text::interval)::text",
            &[&value, &offset],
        )
        .await?
        .get(0);
    Ok(serde_json::from_str(&text)?)
}

fn event(channel: &str, payload: impl serde::Serialize) -> Value {
    json!({"channel":channel,"payload":payload})
}

async fn receipts(owner: &Client) -> Result<Value, BoxError> {
    Ok(json!(super::rows(owner,"SELECT to_jsonb(r)::text FROM rust_operation_receipts r WHERE family='F08' ORDER BY operation_id").await?))
}

async fn verify_receipts(
    window: &admin::Window<'_>,
    before: &Value,
    effects: &mut Effects,
    operation: Option<&str>,
) -> Result<(), BoxError> {
    let current = receipts(window.db).await?;
    let old = before.as_array().ok_or("prior receipts")?;
    let mut retained = vec![];
    let mut added = vec![];
    for row in current.as_array().ok_or("command receipts")? {
        if old.iter().any(|r| r["operation_id"] == row["operation_id"]) {
            retained.push(row);
            continue;
        }
        let id = row["operation_id"].as_str().ok_or("operation ID")?;
        if id == "00000000-0000-0000-0000-000000000000"
            || operation.is_some_and(|op| id.replace('-', "") != op)
        {
            return Err("receipt does not identify the committed operation".into());
        }
        window.timestamp(&row["committed_at"]).await?;
        added.push(row["command"].as_str().ok_or("receipt command")?);
    }
    check::same("prior receipts", before, &json!(retained))?;
    added.sort();
    effects.commands.sort();
    if added != effects.commands {
        return Err(format!("expected receipts {:?}, found {added:?}", effects.commands).into());
    }
    Ok(())
}

type CommitTask = tokio::task::JoinHandle<std::io::Result<CommitCut>>;
async fn check_commit(
    reply: &admin::Reply,
    wire: &mut Option<CommitTask>,
    fault: Option<&str>,
) -> Result<Option<String>, BoxError> {
    let Some(cut) = wire.take() else {
        return Ok(None);
    };
    let actual = tokio::time::timeout(Duration::from_secs(10), cut).await???;
    if matches!(actual, CommitCut::AfterCommit) != (fault == Some("commit-after")) {
        return Err("commit cut on the wrong side of the transaction".into());
    }
    let op = reply
        .headers
        .get("x-operation-id")
        .ok_or("unknown result requires operation ID")?
        .to_str()?;
    if op.len() != 32 || !op.bytes().all(|v| v.is_ascii_hexdigit()) {
        return Err("invalid operation ID".into());
    }
    reply.with_headers(
        503,
        &check::problem(503, "", "operation outcome unknown"),
        &[("x-operation-id", op)],
    )?;
    Ok(Some(op.to_owned()))
}

struct Harness {
    address: std::net::SocketAddr,
    server: tokio::task::JoinHandle<()>,
    commit_wire: Option<CommitTask>,
}

impl Harness {
    async fn start(
        db: &Db,
        action: &str,
        peer: Option<&deploy::Peer>,
        airgap: Option<&airgap::Fixture>,
        fault: Option<&str>,
    ) -> Result<Self, BoxError> {
        let mut commit_wire = None;
        let worker = db.worker.as_deref().ok_or("DB_WORKER_DSN required")?;
        let exec =
            common::patient_exec(db.app_dsn(), 4)?.with_audit_keys("22".repeat(32), String::new());
        let mut adapter =
            PlatformUpdatesRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_worker(
                    common::patient_worker(worker, 4)?
                        .with_audit_keys("22".repeat(32), String::new()),
                );
        if action.starts_with("recovery-") {
            let dsn = if matches!(fault, Some("commit-before" | "commit-after")) {
                let cut = if fault == Some("commit-after") {
                    CommitCut::AfterCommit
                } else {
                    CommitCut::BeforeCommit
                };
                if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
                    use std::io::Write;
                    writeln!(std::fs::OpenOptions::new().append(true).open(path)?,"Owned in-process platform COMMIT test proxy ({cut:?}), joined or aborted after case")?;
                }
                let (dsn, task) = common::commit::commit_cut_proxy(worker, cut).await;
                commit_wire = Some(task);
                dsn
            } else {
                worker.to_owned()
            };
            adapter = adapter
                .with_recovery(
                    common::patient_worker(&dsn, if commit_wire.is_some() { 1 } else { 4 })?
                        .with_audit_keys("22".repeat(32), String::new()),
                    true,
                    Some(db.direct.clone()),
                )
                .await;
        }
        if action.starts_with("deploy-") {
            let pin = peer.map(|p| p.host_key.clone()).unwrap_or_default();
            adapter = adapter
                .with_deploy(
                    common::patient_worker(worker, 4)?,
                    setjoin_platform::deploy::Config::fixed(
                        pin,
                        "a".repeat(64),
                        ("test-access".into(), "test-secret".into()),
                    ),
                )
                .await;
        }
        if let Some(f) = airgap {
            adapter = adapter.with_airgap(Some(Arc::new(setjoin_platform::airgap::Store::load(
                f.root.join("store"),
                f.root.join("trust.json"),
            )?)));
        }
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        Ok(Self {
            address,
            server: tokio::spawn(gateway.serve(listener)),
            commit_wire,
        })
    }

    async fn close(mut self) {
        self.server.abort();
        let _ = (&mut self.server).await;
        if let Some(task) = self.commit_wire.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
        if let Some(task) = &self.commit_wire {
            task.abort();
        }
    }
}

struct Route<'a> {
    db: &'a Db,
    owner: &'a Client,
    action: &'a str,
    label: &'a str,
    fault: Option<&'a str>,
    case: &'a Case,
    actor: &'a Account,
    other: &'a Account,
    path: &'a str,
    body: &'a str,
    bearer: &'a str,
    airgap: Option<&'a airgap::Fixture>,
}

impl Route<'_> {
    fn request(&self) -> Result<Request<Body>, BoxError> {
        let (case, label, bearer, sent_body) = (self.case, self.label, self.bearer, self.body);
        let uri = format!("/api{}{}", self.path, case.query);
        let mut request = Request::builder()
            .method(case.method)
            .uri(uri)
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", case.content_type)
            .header("x-request-id", admin::REQUEST)
            .header("authorization", format!("Bearer {bearer}"));
        for (name, value) in &case.headers {
            request = request.header(*name, value.as_str());
        }
        let mut bytes = sent_body.as_bytes().to_vec();
        if label == "bad-utf8" {
            let at = bytes
                .iter()
                .position(|b| *b == b'~')
                .ok_or("missing non-UTF8 placeholder")?;
            bytes[at] = 0xff;
        }
        Ok(request.body(common::full(bytes))?)
    }

    async fn exercise(
        &self,
        gateway: &mut Harness,
        mut wizard: Option<&mut wizard::Wizard<'_>>,
        turn: usize,
    ) -> Result<(), BoxError> {
        let (db, owner, a, b) = (self.db, self.owner, self.actor, self.other);
        let (action, label, fault) = (self.action, self.label, self.fault);
        let prior = receipts(owner).await?;
        let mut before = snapshot(owner, action, a, b).await?;
        let prior_intents = before.get("notify_intents").cloned();
        let mut channels = Vec::<String>::new();
        if action.starts_with("updates-") {
            channels.extend(["update_available".into(), "work".into()]);
        }
        if action.starts_with("upgrades-") {
            channels.extend([
                "upgrade_recovery_set_changed".into(),
                "upgrade_changed".into(),
                "upgrade_intent_changed".into(),
            ]);
        }
        if action.starts_with("recovery-") {
            channels.extend([
                "mail_recovery_incident_changed".into(),
                format!("tag:{}", a.mailbox),
                format!("tag:{}", b.mailbox),
                "sync".into(),
            ]);
        }
        let mut listeners = vec![];
        for name in channels {
            listeners.push((name.clone(), db.listen(&name).await?));
        }
        let files = self.airgap.map(airgap::Fixture::snapshot).transpose()?;
        let started = jiff::Timestamp::now();
        let window = admin::Window::open(db, owner).await?;
        let request = self.request()?;
        let send = async { admin::Reply::read(common::send(gateway.address, request).await).await };
        let reply = if let Some((install, restore)) = clients::read_fault(action, label) {
            use futures_util::FutureExt;

            // Restore the test schema even when the HTTP helper panics on timeout.
            owner.batch_execute(install).await?;
            let result = std::panic::AssertUnwindSafe(send).catch_unwind().await;
            owner.batch_execute(restore).await?;
            result.map_err(|_| "HTTP request panicked during the read fault")??
        } else {
            send.await?
        };
        let operation = check_commit(&reply, &mut gateway.commit_wire, fault).await?;
        let persisted = if let Some(wizard) = wizard.as_deref_mut() {
            wizard.settle(started).await?
        } else {
            None
        };
        let after = snapshot(owner, action, a, b).await?;
        let observed = window.collect().await?;
        let mut seen = vec![];
        for (name, listener) in &mut listeners {
            for msg in listener.drain(owner).await? {
                seen.push(event(
                    name,
                    serde_json::from_str::<Value>(&msg).unwrap_or(json!(msg)),
                ));
            }
        }
        let mut effects = Effects::default();
        let attempt = Attempt {
            action,
            label,
            case: self.case,
            path: self.path,
            body: self.body,
            bearer: self.bearer,
            actor: a,
            other: b,
            window: &observed,
            reply: &reply,
            after: &after,
            repeat: turn > 0,
            fault,
        };
        attempt.verify(&mut before, &mut effects).await?;
        attempt.intents(&mut before, &effects).await?;
        if let Some(store) = self.airgap {
            store.verify(
                airgap::Request {
                    action,
                    label,
                    repeat: turn > 0,
                    reply: &reply,
                },
                files.as_ref().ok_or("missing offline files")?,
                started,
            )?;
        }
        if let (Some(wizard), Some(state)) = (wizard, persisted) {
            wizard
                .persisted(&state, &observed, &mut before, &after, &mut effects)
                .await?;
        }
        check::same("database", &before, &after)?;
        observed.verify(&effects.audit, &effects.alerts)?;
        check::same("notifications", &json!(effects.notify), &json!(seen))?;
        verify_receipts(&observed, &prior, &mut effects, operation.as_deref()).await?;
        if fault.is_some() && action.starts_with("recovery-") {
            let prior = receipts(owner).await?;
            // Listener::drain deletes only this attempt's new outbox rows.
            // Require every preexisting row to survive delivery unchanged.
            before["notify_intents"] = prior_intents.ok_or("prior recovery intents")?;
            let check_window = admin::Window::open(db, owner).await?;
            // The cut proxy is intentionally one-shot. A normal connection
            // must see precisely the result that survived COMMIT.
            let healthy = Harness::start(db, action, None, None, None).await?;
            recovery::after_failure(healthy.address, self.bearer, &before).await?;
            healthy.close().await;
            let observed = check_window.collect().await?;
            observed.verify(&[], &[])?;
            verify_receipts(&observed, &prior, &mut Effects::default(), None).await?;
            check::same(
                "post-failure read",
                &before,
                &snapshot(owner, action, a, b).await?,
            )?;
        }

        Ok(())
    }
}

pub async fn run(action: &str, label: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("platform-updates").ok_or("missing platform test database")?;
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat2-admin").await?;
    let b = fixture::account(&owner, "plat2-other").await?;
    let case = specs(action, label, a.user, b.user).ok_or("unknown updates action")?;
    let peer = if matches!(action, "deploy-start" | "deploy-cancel") {
        Some(
            deploy::Peer::start(if action == "deploy-cancel" {
                "hold"
            } else {
                label
            })
            .await?,
        )
    } else {
        None
    };
    let airgap = if action.starts_with("airgap-") {
        Some(airgap::Fixture::new(a.user, label)?)
    } else {
        None
    };
    let control = owner
        .query_opt(
            "SELECT installation_id::text,timeline_id::text FROM upgrade_control_state",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)));
    // Resolve `{{timeline}}` and `{{now[+-]Nh}}` in a request body.
    let mut sent_body = case.body.clone();
    sent_body = sent_body
        .replace("{{admin-mailbox}}", &a.mailbox.to_string())
        .replace("{{other-mailbox}}", &b.mailbox.to_string());
    if let Some((_, timeline)) = &control {
        sent_body = sent_body.replace("{{timeline}}", timeline);
    }
    while let Some(start) = sent_body.find("{{now") {
        let end = sent_body[start..].find("}}").ok_or("unterminated token")? + start;
        let offset = sent_body[start + 5..end].trim_end_matches('h').to_owned();
        let hours: i64 = if offset.is_empty() {
            0
        } else {
            offset.parse()?
        };
        let moment: String = owner
            .query_one(
                "SELECT to_char((now() + make_interval(hours => $1::int)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
                &[&(hours as i32)],
            )
            .await?
            .get(0);
        sent_body.replace_range(start..end + 2, &moment);
    }
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "scoped" => (vec![case.perm], Some(b.domain)),
        _ => (vec![case.perm], None),
    };
    let role = format!("plat2-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
            &[&role, &permissions, &scope],
        )
        .await?;
    owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2", &[&a.user, &role]).await?;
    // #542: the deploy and airgap-upload routes now need an organization-wide system.upgrade
    // grant, so the scoped cases observe the process state (and start the cancel fixture's
    // deployment) through a second, organization-wide admin: the other fixture user.
    let probe_role = format!("plat2-probe-{}", b.user);
    let probe_user = if matches!(label, "scoped" | "denied") && action.starts_with("deploy-") {
        owner
            .execute(
                "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
                &[&probe_role, &vec![case.perm]],
            )
            .await?;
        owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2", &[&b.user, &probe_role]).await?;
        b.user
    } else {
        a.user
    };
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();

    // Use local DB fixtures to abort exactly the last write, or prevent the
    // incident notification from becoming durable. Never replace a reducer.
    let failure = match fault {
        Some("statement-failure") => Some(("rust_operation_receipts", "NEW.family='F08'")),
        Some("no-notify") => Some((
            "notify_intents",
            "NEW.channel='mail_recovery_incident_changed'",
        )),
        _ => None,
    };
    let result = async {
        for statement in &case.boot_seed {
            owner.batch_execute(statement).await?;
        }
        if let Some(peer) = &peer {
            sent_body = peer.body(&sent_body)?;
        }
        if let Some(fixture) = &airgap {
            sent_body = sent_body.replace("{{offline-metadata}}", &fixture.upload_metadata);
        }
        let mut concrete = case.pattern.to_owned();
        for value in &case.fill {
            let start = concrete.find('{').ok_or("missing route placeholder")?;
            let end = start + concrete[start..].find('}').ok_or("unclosed route placeholder")?;
            concrete.replace_range(start..=end, value);
        }
        let mut gateway = Harness::start(&db, action, peer.as_ref(), airgap.as_ref(), fault).await?;
        let address = gateway.address;
        for statement in &case.seed {
            owner.batch_execute(statement).await?;
        }
        if let Some((table, condition)) = failure {
            let injection = format!(
                "CREATE FUNCTION test_update_write_failure() RETURNS trigger LANGUAGE plpgsql AS $$ \
                BEGIN RAISE EXCEPTION 'test late write failure'; END $$; \
                CREATE TRIGGER test_update_write_failure AFTER INSERT ON {table} \
                FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION test_update_write_failure()"
            );
            owner.batch_execute(&injection).await?;
        }
        let bearer = token(a.user, &case.claims);
        let request = Route {
            db: &db,
            owner: &owner,
            action,
            label,
            fault,
            case: &case,
            actor: &a,
            other: &b,
            path: &concrete,
            body: &sent_body,
            bearer: &bearer,
            airgap: airgap.as_ref(),
        };
        let mut wizard = if action.starts_with("deploy-") {
            let mut deployment = wizard::Wizard::new(address, peer.as_ref(), probe_user, action, label)?;
            deployment.before(&db, &owner).await?;
            Some(deployment)
        } else {
            None
        };
        for turn in 0..=usize::from(label == "repeat") {
            request.exercise(&mut gateway, wizard.as_mut(), turn).await?;
        }
        if clients::read_fault(action, label).is_some() {
            let mut head = specs(action, label, a.user, b.user).ok_or("HEAD read fixture")?;
            head.method = "HEAD";
            let probe = Route { case: &head, ..request };
            probe.exercise(&mut gateway, None, 0).await?;
            // The same gateway must read the complete seeded result after repair.
            let retry = Route { label: "success", ..request };
            retry.exercise(&mut gateway, None, 1).await?;
        }
        if label == "ignored-query" || (action == "deploy-status" && label == "invalid") {
            // The original malformed escape must stop at the URL decoder.
            // Well-formed extension fields must still reach the GET handler.
            let mut ordinary = specs(action, "success", a.user, b.user).ok_or("GET fixture")?;
            if ordinary.method != "GET" || ordinary.pattern != case.pattern {
                return Err("query control must exercise the same GET route".into());
            }
            ordinary.query = "?q=mail+test&x=%2B&x=%E2%9C%93".into();
            let control = Route { case: &ordinary, label: "success", ..request };
            control.exercise(&mut gateway, None, 0).await?;
        }
        if let Some(wizard) = &wizard {
            wizard.finish(&db, &owner, &a, &b).await?;
        }
        let metrics = Request::get("/_gateway/metrics").body(common::full(""))?;
        let response = common::send(address, metrics).await;
        let body = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&body) {
            return Err("missing native host metrics".into());
        }
        gateway.close().await;
        Ok::<_, BoxError>(())
    }.await;
    if let Some((table, _)) = failure {
        owner.batch_execute(&format!("DROP TRIGGER IF EXISTS test_update_write_failure ON {table}; DROP FUNCTION IF EXISTS test_update_write_failure()")).await?;
    }
    for statement in &case.cleanup {
        owner.batch_execute(statement).await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F08' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    if probe_user == b.user {
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id=$1",
                &[&b.user],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM admin_role_groups WHERE name=$1",
                &[&probe_role],
            )
            .await?;
    }
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;

    result.map_err(|err| format!("{action}/{label}: {err}").into())
}

#[test]
fn recovery_accept_checks_reply_and_submission_fields_on_every_message() -> Result<(), BoxError> {
    let row = json!({
        "id": 42, "raw_ref": "recovered", "reply_parent_id": null,
        "reply_parent_received_at": null, "submission_handed_off": null,
    });
    let snapshot = json!({"messages": [row]});
    accept::check_messages(&snapshot)?;
    assert_eq!(snapshot["messages"][0], row);

    for (column, value) in [
        ("reply_parent_id", json!(1)),
        ("reply_parent_received_at", json!("2026-10-01T00:00:00Z")),
        ("submission_handed_off", json!(false)),
    ] {
        let mut missing = json!({"messages":[row,row]});
        assert_eq!(
            missing["messages"][1]
                .as_object_mut()
                .ok_or("test message row")?
                .remove(column),
            Some(Value::Null)
        );
        let error = accept::check_messages(&missing).unwrap_err();
        assert!(error.to_string().contains(column));

        let mut unexpected = json!({"messages":[row,row]});
        unexpected["messages"][1][column] = value;
        let error = accept::check_messages(&unexpected).unwrap_err();
        assert!(error.to_string().contains(column));
    }
    Ok(())
}
