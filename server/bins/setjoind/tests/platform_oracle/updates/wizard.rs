//! The gateway owns the wizard. Observe it through authenticated HTTP and
//! confirm the matching committed rows and the ordered loopback peer trace.
use super::*;
use std::net::SocketAddr;

const STEPS: &str = "deployment_steps";
const FENCE: &str = "deploy_remote_fence";
const WITHHELD:&str="[withheld: persisted step detail removed at restore — pre-redaction rows cannot be verified secret-free; reconcile on the target host]";
const STAGES: [(&str, &str); 7] = [
    ("ssh_check", "SSH connectivity check"),
    (
        "install_packages",
        "Install PostgreSQL + Pgpool-II + SeaweedFS",
    ),
    ("configure_replication", "Configure streaming replication"),
    ("configure_pgpool", "Configure Pgpool-II + watchdog"),
    ("configure_seaweedfs", "Configure SeaweedFS 3-node Raft"),
    ("start_services", "Start all services"),
    ("verify", "Verify cluster health"),
];

pub(super) fn tables(queries: &mut Vec<(&'static str, String)>) {
    queries.push((
        STEPS,
        "SELECT to_jsonb(s)::text FROM deployment_steps s ORDER BY step_name".into(),
    ));
    queries.push((
        FENCE,
        "SELECT to_jsonb(f)::text FROM deploy_remote_fence f ORDER BY id".into(),
    ));
}

fn idle() -> Value {
    json!({"profile":0,"nodes":[],"steps":null,"status":"","log":null,"started_at":"0001-01-01T00:00:00Z"})
}

fn resumed() -> Value {
    let mut state = idle();
    state["status"] = json!("resumed");
    state["steps"] = json!([
        {"name":"gofree_plat2b_a","status":"failed","output":WITHHELD,"error":WITHHELD},
        {"name":"gofree_plat2b_b","status":"done","output":WITHHELD}
    ]);
    state
}

impl Attempt<'_> {
    pub(super) fn deployment(&self) -> Result<(), BoxError> {
        match (self.action, self.label) {
            ("deploy-status", "empty") => self.reply.expect(200, &idle()),
            ("deploy-status", "success") => self.reply.expect(200, &resumed()),
            ("deploy-start", "invalid") => self.reply.problem(&check::problem(
                400,
                "",
                "exactly 3 nodes required for HA deployment",
            )),
            (
                "deploy-start",
                "duplicate-nodes" | "unknown" | "array" | "trailing" | "node-extra" | "node-array"
                | "escaped-duplicate" | "bad-surrogate",
            ) => self
                .reply
                .problem(&check::problem(400, "", "invalid JSON body")),
            ("deploy-start", _) => self.reply.expect(202, &json!({"status":"deploying"})),
            ("deploy-cancel", _) => self.reply.empty(204),
            _ => Err("unhandled wizard request".into()),
        }
    }
}

pub(super) struct Wizard<'a> {
    address: SocketAddr,
    peer: Option<&'a deploy::Peer>,
    probe: String,
    user: i64,
    action: &'a str,
    label: &'a str,
    state: Value,
    payload: String,
    runs: usize,
    held: bool,
}

impl<'a> Wizard<'a> {
    pub(super) fn new(
        address: SocketAddr,
        peer: Option<&'a deploy::Peer>,
        user: i64,
        action: &'a str,
        label: &'a str,
    ) -> Result<Self, BoxError> {
        let state = if action == "deploy-status" && label != "empty" {
            resumed()
        } else {
            idle()
        };
        let payload = if let Some(peer) = peer {
            let case = specs("deploy-start", "success", user, user).ok_or("deployment fixture")?;
            peer.body(&case.body)?
        } else {
            String::new()
        };
        Ok(Self {
            address,
            peer,
            probe: token(user, &json!({})),
            user,
            action,
            label,
            state,
            payload,
            runs: 0,
            held: false,
        })
    }

    async fn probe(&self, route: &str) -> Result<admin::Reply, BoxError> {
        let builder = Request::builder()
            .method(if route == "status" { "GET" } else { "POST" })
            .uri(format!("/api/admin/deploy/{route}"))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("x-request-id", admin::REQUEST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", self.probe));
        let body = if route == "start" {
            self.payload.clone()
        } else {
            String::new()
        };
        let reply =
            admin::Reply::read(common::send(self.address, builder.body(common::full(body))?).await)
                .await?;
        let raw = std::str::from_utf8(&reply.bytes)?;
        if [
            "-----BEGIN",
            "gofree-plat2b-node-password",
            "unshared-secret",
            "legacy private output",
            "legacy secret",
            "legacy successful output",
        ]
        .iter()
        .any(|needle| raw.contains(needle))
        {
            return Err("unexpected private wizard data".into());
        }
        Ok(reply)
    }

    pub(super) async fn before(&mut self, db: &Db, owner: &Client) -> Result<(), BoxError> {
        self.probe("status").await?.expect(200, &self.state)?;
        if self.action != "deploy-cancel"
            || !matches!(self.label, "success" | "scoped" | "invalid" | "fence")
        {
            return Ok(());
        }
        let peer = self.peer.ok_or("missing cancel peer")?;
        let prior = receipts(owner).await?;
        let window = admin::Window::open(db, owner).await?;
        let started = jiff::Timestamp::now();
        self.probe("start")
            .await?
            .expect(202, &json!({"status":"deploying"}))?;
        tokio::time::timeout(Duration::from_secs(20), async {
            while peer.command_count() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "cancel fixture never received its first SSH request")?;
        self.held = true;
        peer.check_trace(0, true)?;
        let status = self.probe("status").await?;
        self.state = projection(peer, "held", &timestamp(&status, started)?)?;
        status.expect(200, &self.state)?;
        let observed = window.collect().await?;
        observed.verify(&[], &[])?;
        verify_receipts(&observed, &prior, &mut Effects::default(), None).await
    }

    /// Wait before taking the durable snapshot. The final step is persisted
    /// while the wizard holds its state lock.
    pub(super) async fn settle(
        &mut self,
        started: jiff::Timestamp,
    ) -> Result<Option<Value>, BoxError> {
        let Some(peer) = self.peer else {
            self.probe("status").await?.expect(200, &self.state)?;
            return Ok(None);
        };
        let mut written = None;
        if self.action == "deploy-start"
            && matches!(
                self.label,
                "success"
                    | "repeat"
                    | "rsa"
                    | "host-cert"
                    | "bad-key"
                    | "signal"
                    | "invalid-utf8"
                    | "truncated-utf8"
                    | "redact"
            )
        {
            let status = tokio::time::timeout(Duration::from_secs(45), async {
                loop {
                    let status = self.probe("status").await?;
                    if status.json()?["status"] != "deploying" {
                        return Ok::<_, BoxError>(status);
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .map_err(|_| "deployment never reached a terminal state")??;
            let time = timestamp(&status, started)?;
            if self.state["started_at"] == time {
                return Err("repeat start retained previous start timestamp".into());
            }
            self.state = projection(peer, self.label, &time)?;
            status.expect(200, &self.state)?;
            if self.state["status"] == "done" {
                self.runs += 1;
            }
            self.held = self.state["status"] == "failed" && self.label != "bad-key";
            written = Some(self.state.clone());
        } else if self.action == "deploy-cancel" && self.held && self.label != "scoped" {
            self.state = projection(peer, "cancelled", &self.state["started_at"])?;
            written = Some(self.state.clone());
        }
        self.probe("status").await?.expect(200, &self.state)?;
        peer.check_trace(self.runs, self.held)?;
        if self.label == "fence" {
            self.probe("start").await?.problem(&check::problem(
                500,
                "",
                "Deploy failed. Check the server logs for details.",
            ))?;
            self.probe("status").await?.expect(200, &idle())?;
            peer.check_trace(0, true)?;
        }
        Ok(written)
    }

    /// After proving that a scoped cancellation left the active run intact,
    /// drain it through the authorized admin before releasing the database.
    pub(super) async fn finish(
        &self,
        db: &Db,
        owner: &Client,
        a: &Account,
        b: &Account,
    ) -> Result<(), BoxError> {
        if self.label != "scoped" || self.action != "deploy-cancel" {
            return Ok(());
        }
        let peer = self.peer.ok_or("missing scoped cancel peer")?;
        let mut before = snapshot(owner, self.action, a, b).await?;
        let prior = receipts(owner).await?;
        let window = admin::Window::open(db, owner).await?;
        self.probe("cancel").await?.empty(204)?;
        let cancelled = projection(peer, "cancelled", &self.state["started_at"])?;
        self.probe("status").await?.expect(200, &cancelled)?;
        peer.check_trace(0, true)?;
        let after = snapshot(owner, self.action, a, b).await?;
        let observed = window.collect().await?;
        let mut effects = Effects::default();
        self.persisted(&cancelled, &observed, &mut before, &after, &mut effects)
            .await?;
        check::same("authorized cancellation", &before, &after)?;
        observed.verify(&[], &[])?;
        verify_receipts(&observed, &prior, &mut effects, None).await
    }

    pub(super) async fn persisted(
        &self,
        state: &Value,
        window: &admin::Window<'_>,
        before: &mut Value,
        after: &Value,
        effects: &mut Effects,
    ) -> Result<(), BoxError> {
        let rows = before[STEPS]
            .as_array_mut()
            .ok_or("missing prior deployment steps")?;
        let mut latest = None;
        for step in state["steps"].as_array().ok_or("missing step projection")? {
            let name = &step["name"];
            let found = after[STEPS]
                .as_array()
                .and_then(|steps| steps.iter().find(|row| row["step_name"] == *name))
                .ok_or("missing persisted step")?;
            let completed = window.timestamp(&found["completed_at"]).await?;
            let instant = completed
                .as_str()
                .ok_or("step time")?
                .parse::<jiff::Timestamp>()?;
            if latest.is_some_and(|t| t > instant) {
                return Err("deployment step order changed".into());
            }
            latest = Some(instant);
            let old = rows.iter().position(|row| row["step_name"] == *name);
            let started = if let Some(i) = old {
                rows.remove(i)["started_at"].clone()
            } else {
                completed.clone()
            };
            rows.push(json!({
                "step_name":name,"status":if step["status"]=="ok"{"done"}else{"failed"},
                "output":"","error":step["error"].as_str().unwrap_or_default(),
                "started_at":started,"completed_at":completed
            }));
            effects.commands.push("deployment_step_upsert");
        }
        rows.sort_by(|a, b| a["step_name"].as_str().cmp(&b["step_name"].as_str()));
        if self.action == "deploy-cancel" {
            if before[FENCE] != json!([]) {
                return Err("preexisting fence".into());
            }
            let fenced = window.timestamp(&after[FENCE][0]["fenced_at"]).await?;
            if latest.is_some_and(|t| {
                fenced
                    .as_str()
                    .and_then(|s| s.parse::<jiff::Timestamp>().ok())
                    .is_none_or(|f| f < t)
            }) {
                return Err("cancel fence predates final step".into());
            }
            before[FENCE] = json!([{
                "id":true,"actor_user_id":self.user,"fenced_at":fenced,
                "detail":"deployment cancelled with unconfirmed remote command termination"
            }]);
            effects.commands.push("deploy_fence_set");
        }
        Ok(())
    }
}

fn timestamp(status: &admin::Reply, started: jiff::Timestamp) -> Result<Value, BoxError> {
    let payload = status.json()?;
    let time = payload["started_at"]
        .as_str()
        .ok_or("missing deployment timestamp")?;
    let actual = time.parse::<jiff::Timestamp>()?;
    if actual < started
        || actual > jiff::Timestamp::now()
        || time.len() != 30
        || !time.ends_with('Z')
    {
        return Err("wizard timestamp outside the request window or wrong precision".into());
    }
    Ok(json!(time))
}

fn projection(peer: &deploy::Peer, mode: &str, started: &Value) -> Result<Value, BoxError> {
    let nodes = peer
        .addresses
        .iter()
        .enumerate()
        .map(|(i, host)| {
            let mut node =
                json!({"host":host,"role":if i==0{"primary"}else{"standby"},"ssh_user":"root"});
            if mode == "bad-key" {
                node["key_path"] = json!("gofree-plat2b-missing-key");
            } else {
                node["has_inline_key"] = json!(true);
            }
            node
        })
        .collect::<Vec<_>>();
    let host = &peer.addresses[0];
    let prefix = format!("SSH {host}: ");
    let error=match mode{
        "success"|"repeat"|"rsa"|"host-cert"|"held"=>None,
        "bad-key"=>Some(format!("{prefix}parse key: ssh: no key found — output: ")),
        "signal"=>Some(format!("{prefix}Process exited with status 143 from signal TERM. Reason was: gofree-plat2b signal — output: ok\n")),
        "invalid-utf8"|"truncated-utf8"=>Some("[withheld invalid diagnostic text]".to_string()),
        "redact"=>Some(format!("{prefix}Process exited with status 1 — output: [REDACTED]\n\n[REDACTED]\nhealth_check_password = '[REDACTED]'\n")),
        "cancelled"=>Some(format!("{prefix}deployment cancelled during {host} with unconfirmed remote termination (wait: remote command exited without exit status or exit signal): context canceled — output: ")),
        _=>return Err("unhandled deployment projection".into())
    };
    let status = if mode == "held" {
        "deploying"
    } else if error.is_some() {
        "failed"
    } else {
        "done"
    };
    let mut log = vec![];
    let mut steps = vec![];
    for (name, description) in STAGES {
        log.push(format!("[{name}] {description}"));
        if mode == "held" {
            steps.push(json!({"name":name,"status":"running"}));
            break;
        }
        if let Some(error) = &error {
            log.push(format!("[{name}] FAILED: {error}"));
            steps.push(json!({"name":name,"status":"failed","error":error}));
            break;
        }
        log.push(format!("[{name}] OK"));
        steps.push(json!({"name":name,"status":"ok"}));
    }
    Ok(
        json!({"profile":0,"nodes":nodes,"steps":steps,"status":status,"log":log,"started_at":started}),
    )
}
