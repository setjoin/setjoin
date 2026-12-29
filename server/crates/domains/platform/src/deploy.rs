//! Owned process-local HA deployment, mirroring frozen Go's SSH state machine.
mod commands;
mod ssh;
use serde::Serialize;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::{watch, Mutex};
use tokio_util::sync::CancellationToken;
const WITHHELD:&str="[withheld: persisted step detail removed at restore — pre-redaction rows cannot be verified secret-free; reconcile on the target host]";
#[derive(Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Node {
    pub host: String,
    pub role: String,
    pub ssh_user: String,
    pub ssh_key: String,
    pub password: String,
}
#[derive(Clone)]
pub struct Config {
    pub host_key: String,
    pub checksum: String,
    pub credentials: Arc<dyn Fn() -> (String, String) + Send + Sync>,
}
impl Config {
    pub fn fixed(host_key: String, checksum: String, pair: (String, String)) -> Self {
        Self {
            host_key,
            checksum,
            credentials: Arc::new(move || pair.clone()),
        }
    }
    pub fn environment() -> Self {
        Self {
            host_key: std::env::var("DEPLOY_HOST_KEY").unwrap_or_default(),
            checksum: std::env::var("DEPLOY_SEAWEEDFS_SHA256").unwrap_or_default(),
            credentials: Arc::new(|| {
                (
                    std::env::var("S3_ACCESS_KEY")
                        .ok()
                        .filter(|v| !v.is_empty())
                        .or_else(|| std::env::var("MINIO_ACCESS_KEY").ok())
                        .unwrap_or_default(),
                    std::env::var("S3_SECRET_KEY")
                        .ok()
                        .filter(|v| !v.is_empty())
                        .or_else(|| std::env::var("MINIO_SECRET_KEY").ok())
                        .unwrap_or_default(),
                )
            }),
        }
    }
}
/// An invalid byte sequence is not safe to expose as a fragment of a log.
fn diagnostic(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => text.to_owned(),
        _ => "[withheld invalid diagnostic text]".into(),
    }
}

#[derive(Clone, Serialize)]
struct Step {
    name: String,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    output: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}
#[derive(Clone)]
struct Run {
    cancel: CancellationToken,
    done: watch::Receiver<bool>,
    unknown: Arc<AtomicBool>,
}
struct State {
    nodes: Vec<Node>,
    steps: Vec<Step>,
    status: String,
    log: Vec<String>,
    started_at: String,
    run: Option<Run>,
    fenced: bool,
    /// The fence is also a `deploy_remote_fence` row (so an operator can clear it with SQL).
    fence_persisted: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            nodes: vec![],
            steps: vec![],
            status: String::new(),
            log: vec![],
            started_at: "0001-01-01T00:00:00Z".into(),
            run: None,
            fenced: false,
            fence_persisted: false,
        }
    }
}
struct Inner {
    state: Mutex<State>,
    factory: TxFactory,
    config: Config,
}
pub struct Wizard {
    inner: Arc<Inner>,
    stop: CancellationToken,
}
#[derive(Debug)]
pub enum StartError {
    Active,
    Fenced,
}
/// Strict node host (#542, owner-approved security fix 2026-11-05): a DNS hostname, an IPv4
/// literal or a bracketed IPv6 literal, with an optional `:port`. Frozen Go interpolated the
/// raw field into remote shell commands. Everything else (quotes, `;`, whitespace, newlines,
/// `$`, backticks) is refused before any command is built.
pub fn valid_host(host: &str) -> bool {
    // Test-only bug restoration (deploy-node-unvalidated).

    let (name, port) = split_host_port(host);
    if port.is_some_and(|p| {
        p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u32>().map_or(true, |n| n == 0 || n > 65535)
    }) {
        return false;
    }
    if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if name.is_empty() || name.len() > 253 || name.contains(':') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
/// Strict POSIX-style SSH user name.
pub fn valid_user(user: &str) -> bool {
    let mut chars = user.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && user.len() <= 32
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
/// The request-time check of every node field that reaches a command or a connection.
pub fn validate(nodes: &[Node]) -> Result<(), &'static str> {
    deployment_roles(nodes).map(|_| ())
}

fn deployment_roles(nodes: &[Node]) -> Result<(usize, Vec<usize>), &'static str> {
    let mut primary = None;
    let mut standbys = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if !valid_host(&node.host) {
            return Err("invalid node host");
        }
        if !valid_user(&node.ssh_user) {
            return Err("invalid ssh_user");
        }
        match node.role.as_str() {
            "primary" if primary.is_none() => primary = Some(index),
            "primary" => return Err("multiple primary nodes"),
            "standby" => standbys.push(index),
            _ => return Err("invalid node role"),
        }
    }
    Ok((primary.ok_or("no primary node found")?, standbys))
}

fn split_host_port(host: &str) -> (&str, Option<&str>) {
    match host.rsplit_once(':') {
        Some((name, port)) if name.ends_with(']') || !name.contains(':') => (name, Some(port)),
        _ => (host, None),
    }
}

fn service_host(host: &str) -> &str {
    split_host_port(host).0
}

/// Strip optional SSH `:port` (and IPv6 brackets) to yield a valid PostgreSQL host (#323).
pub fn host_only(host: &str) -> &str {
    let bare = service_host(host);
    bare.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(bare)
}

/// Validate `psql` replication/recovery verification output (#323).
fn verify_output(kind: commands::VerifyKind, output: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(output).map_err(|_| "invalid verification output".to_owned())?;
    let stdout = text.split("\n[stderr]\n").next().unwrap_or("");
    match kind {
        commands::VerifyKind::None => Ok(()),
        commands::VerifyKind::PrimaryReplication => {
            let streaming = stdout.lines().any(|line| {
                let fields: Vec<_> = line.split('|').map(str::trim).collect();
                match fields.as_slice() {
                    [_, state] | [_, _, .., state, _, _] => state.eq_ignore_ascii_case("streaming"),
                    _ => false,
                }
            });
            if stdout.contains("(0 rows)") || !streaming {
                Err("no active streaming replicas reported by pg_stat_replication".into())
            } else {
                Ok(())
            }
        }
        commands::VerifyKind::StandbyRecovery => {
            let in_recovery = stdout
                .lines()
                .any(|line| matches!(line.trim(), "t" | "true"));
            if in_recovery {
                Ok(())
            } else {
                Err("standby node is not in recovery (pg_is_in_recovery != true)".into())
            }
        }
    }
}

/// POSIX shell single-quoting. Strings made only of shell-safe characters stay as they are, so
/// every ordinary command keeps its reviewed bytes.
pub(crate) fn sh_quote(text: &str) -> String {
    if !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        })
    {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}
fn inline(key: &str) -> bool {
    key.trim().starts_with("-----")
}
fn secrets(nodes: &[Node]) -> Vec<String> {
    nodes
        .iter()
        .flat_map(|n| {
            [
                if inline(&n.ssh_key) {
                    n.ssh_key.trim().into()
                } else {
                    String::new()
                },
                n.password.clone(),
            ]
        })
        .filter(|v| !v.is_empty())
        .collect()
}
fn redact(text: &[u8], secrets: &[String]) -> Vec<u8> {
    let key = regex::bytes::RegexBuilder::new(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    )
    .unicode(false)
    .build()
    .unwrap();
    let pass = regex::bytes::RegexBuilder::new(r"(?i)(health_check_password\s*=\s*')[^']*(')")
        .unicode(false)
        .build()
        .unwrap();
    let text = key.replace_all(text, &b"[REDACTED]"[..]);
    let text = pass
        .replace_all(&text, &b"${1}[REDACTED]${2}"[..])
        .into_owned();
    let mut spans = vec![];
    for secret in secrets.iter().filter(|v| !v.is_empty()) {
        let mut from = 0;
        while let Some(i) = text[from..]
            .windows(secret.len())
            .position(|v| v == secret.as_bytes())
        {
            let start = from + i;
            spans.push((start, start + secret.len()));
            from = start + 1;
        }
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = vec![];
    for (a, b) in spans {
        if let Some(last) = merged.last_mut().filter(|last| a <= last.1) {
            last.1 = last.1.max(b);
        } else {
            merged.push((a, b));
        }
    }
    let mut out = Vec::new();
    let mut from = 0;
    for (a, b) in merged {
        out.extend_from_slice(&text[from..a]);
        out.extend_from_slice(b"[REDACTED]");
        from = b;
    }
    out.extend_from_slice(&text[from..]);
    if out.len() > 4096 {
        out.truncate(4096);
        out.extend_from_slice(b"\n...[truncated]");
    }
    out
}
impl Wizard {
    pub async fn load(factory: TxFactory, config: Config) -> Self {
        let mut state = State::default();
        if let Ok(rows) = factory
            .run_public_read_contract(&crate::sql::DEPLOY_STEPS_LOAD, &[])
            .await
        {
            for row in rows {
                let (Ok(name), Ok(mut status), Ok(output), Ok(error)) = (
                    row.try_get::<_, String>(0),
                    row.try_get::<_, String>(1),
                    row.try_get::<_, String>(2),
                    row.try_get::<_, String>(3),
                ) else {
                    continue;
                };
                if status == "running" {
                    status = "failed".into();
                }
                state.steps.push(Step {
                    name,
                    status,
                    output: if output.is_empty() {
                        String::new()
                    } else {
                        WITHHELD.into()
                    },
                    error: if error.is_empty() {
                        String::default()
                    } else {
                        WITHHELD.into()
                    },
                });
            }
            if !state.steps.is_empty() {
                state.status = "resumed".into();
            }
        }
        // #542 (owner-approved security fix 2026-11-05): the unresolved remote-command fence is
        // durable. Test-only bug restoration (deploy-fence-memory-only): ignore the row.
        {
            match factory
                .run_public_read_contract(&crate::sql::DEPLOY_FENCE_COUNT, &[])
                .await
                .ok()
                .and_then(|r| r.first().and_then(|r| r.try_get::<_, i64>(0).ok()))
            {
                Some(0) => {}
                Some(_) | None => {
                    state.fenced = true;
                    state.fence_persisted = true;
                }
            }
        }
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(state),
                factory,
                config,
            }),
            stop: CancellationToken::new(),
        }
    }
    pub fn shutdown(&self) {
        self.stop.cancel();
    }
    pub async fn reset(&self) {
        let run = {
            let mut state = self.inner.state.lock().await;
            if let Some(run) = &state.run {
                run.cancel.cancel();
                Some(run.clone())
            } else {
                let (fenced, persisted) = (state.fenced, state.fence_persisted);
                *state = State::default();
                state.fenced = fenced;
                state.fence_persisted = persisted;
                None
            }
        };
        if let Some(mut run) = run {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !*run.done.borrow() {
                    if run.done.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }
    }
    pub async fn begin(
        &self,
        nodes: Vec<Node>,
        user: UserPrincipal,
        _admin: &AdminPermissionProof,
    ) -> Result<(), StartError> {
        let mut state = self.inner.state.lock().await;
        // Keep admission and installation of the new run under the same lock.
        if state.run.is_some() {
            return Err(StartError::Active);
        }
        if state.fenced && state.fence_persisted && self.inner.fence_row_absent().await {
            // The operator resolved the fence (DELETE FROM deploy_remote_fence).
            state.fenced = false;
            state.fence_persisted = false;
        }
        if state.fenced && !state.fence_persisted && self.inner.persist_fence(&user).await {
            // A fence that could not be written earlier is retried before any run is admitted.
            state.fence_persisted = true;
        }
        if state.fenced {
            return Err(StartError::Fenced);
        }
        let (done_tx, done) = watch::channel(false);
        let run = Run {
            cancel: self.stop.child_token(),
            done,
            unknown: Arc::new(AtomicBool::new(false)),
        };
        *state = State {
            nodes: nodes.clone(),
            status: "deploying".into(),
            started_at: jiff::Timestamp::now()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%S%.9fZ")
                .to_string(),
            run: Some(run.clone()),
            ..State::default()
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            inner.execute(nodes, &user, run.clone()).await;
            let fence = run.cancel.is_cancelled() && run.unknown.load(Ordering::Acquire);
            // Durable before the run is reported finished.
            let persisted = fence && inner.persist_fence(&user).await;
            if fence && !persisted {
                eprintln!("deploy: FAILED to persist the remote-command fence; refusing new runs in this process until it is written");
            }
            let mut state = inner.state.lock().await;
            if fence {
                state.fenced = true;
                state.fence_persisted = persisted;
            }
            state.run = None;
            drop(state);
            let _ = done_tx.send(true);
        });
        Ok(())
    }
    pub async fn status(&self) -> String {
        #[derive(Serialize)]
        struct NodeStatus<'a> {
            host: &'a str,
            role: &'a str,
            ssh_user: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            key_path: Option<&'a str>,
            #[serde(skip_serializing_if = "is_false")]
            has_inline_key: bool,
        }
        fn is_false(v: &bool) -> bool {
            !*v
        }
        #[derive(Serialize)]
        struct Projection<'a> {
            profile: i32,
            nodes: Vec<NodeStatus<'a>>,
            steps: Option<&'a Vec<Step>>,
            status: &'a str,
            log: Option<&'a Vec<String>>,
            started_at: &'a str,
        }
        let state = self.inner.state.lock().await;
        let nodes = state
            .nodes
            .iter()
            .map(|n| NodeStatus {
                host: &n.host,
                role: &n.role,
                ssh_user: &n.ssh_user,
                key_path: (!inline(&n.ssh_key) && !n.ssh_key.is_empty())
                    .then_some(n.ssh_key.as_str()),
                has_inline_key: inline(&n.ssh_key),
            })
            .collect();
        serde_json::to_string(&Projection {
            profile: 0,
            nodes,
            steps: (!state.steps.is_empty()).then_some(&state.steps),
            status: &state.status,
            log: (!state.log.is_empty()).then_some(&state.log),
            started_at: &state.started_at,
        })
        .expect("deployment status contains only JSON fields")
            + "\n"
    }
}
impl Drop for Wizard {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl Inner {
    async fn fence_row_absent(&self) -> bool {
        self.factory
            .run_public_read_contract(&crate::sql::DEPLOY_FENCE_COUNT, &[])
            .await
            .ok()
            .and_then(|r| r.first().and_then(|r| r.try_get::<_, i64>(0).ok()))
            == Some(0)
    }
    async fn persist_fence(&self, user: &UserPrincipal) -> bool {
        let mut operation = [0; 16];
        if getrandom::getrandom(&mut operation).is_err() {
            return false;
        }
        let actor_id = user.user().get();
        let detail = "deployment cancelled with unconfirmed remote command termination";
        let env = crate::envelope(
            user.user(),
            user.generation(),
            operation,
            "deploy_fence_set",
        );
        matches!(
            self.factory
                .run_user_write_contract_pipelined(
                    user,
                    &env,
                    crate::deadline(),
                    &crate::sql::DEPLOY_FENCE_SET,
                    &[&actor_id, &detail],
                    |_| Ok(()),
                )
                .await,
            setjoin_pg::CommandOutcome::Committed(())
        )
    }
    async fn persist(&self, step: &Step, user: &UserPrincipal, nodes: &[Node]) {
        let secret = secrets(nodes);
        let output = diagnostic(&redact(step.output.as_bytes(), &secret)).into_bytes();
        let error = diagnostic(&redact(step.error.as_bytes(), &secret)).into_bytes();
        // #323: deployment_steps CHECK permits ('pending','running','done','failed'); map "ok" -> "done".
        let db_status = if step.status == "ok" {
            "done"
        } else {
            step.status.as_str()
        };
        let mut operation = [0; 16];
        if getrandom::getrandom(&mut operation).is_err() {
            return;
        }
        let env = crate::envelope(
            user.user(),
            user.generation(),
            operation,
            "deployment_step_upsert",
        );
        let _ = self
            .factory
            .run_user_write_contract_pipelined(
                user,
                &env,
                crate::deadline(),
                &crate::sql::DEPLOY_STEP_UPSERT,
                &[&step.name, &db_status, &output, &error],
                |_| Ok(()),
            )
            .await;
    }
    async fn execute(self: &Arc<Self>, nodes: Vec<Node>, user: &UserPrincipal, run: Run) {
        for (index, (name, description)) in commands::STAGES.iter().enumerate() {
            {
                let mut state = self.state.lock().await;
                state.steps.push(Step {
                    name: (*name).into(),
                    status: "running".into(),
                    output: String::new(),
                    error: String::default(),
                });
                state.log.push(format!("[{name}] {description}"));
            }
            let result = async {
                let jobs =
                    commands::build(index, &nodes, &self.config).map_err(String::into_bytes)?;
                for job in jobs {
                    let credentials = &nodes[job.credentials];
                    match ssh::call(
                        &nodes[job.node].host,
                        &credentials.ssh_user,
                        &credentials.ssh_key,
                        &job.command,
                        &self.config,
                        &run,
                    )
                    .await
                    {
                        Ok(output) => {
                            if let Err(error) = verify_output(job.verify, &output) {
                                let mut extra = secrets(&nodes);
                                extra.extend(job.secrets);
                                let error = redact(error.as_bytes(), &extra);
                                let output = redact(&output, &extra);
                                let mut detail = job.prefix.into_bytes();
                                detail.extend(error);
                                detail.extend_from_slice(job.divider.as_bytes());
                                detail.extend(output);
                                detail.extend_from_slice(job.suffix.as_bytes());
                                return Err(detail);
                            }
                        }
                        Err((error, output)) => {
                            let mut extra = secrets(&nodes);
                            extra.extend(job.secrets);
                            let error = redact(error.as_bytes(), &extra);
                            let output = redact(&output, &extra);
                            if job.nonfatal {
                                continue;
                            }
                            let mut detail = job.prefix.into_bytes();
                            detail.extend(error);
                            detail.extend_from_slice(job.divider.as_bytes());
                            detail.extend(output);
                            detail.extend_from_slice(job.suffix.as_bytes());
                            return Err(detail);
                        }
                    }
                }
                Ok::<_, Vec<u8>>(())
            }
            .await;
            let mut state = self.state.lock().await;
            let failed = result
                .err()
                .map(|error| diagnostic(&redact(&error, &secrets(&nodes))));
            let step = state.steps.last_mut().unwrap();
            step.status = if failed.is_some() { "failed" } else { "ok" }.into();
            if let Some(error) = &failed {
                step.error.clone_from(error);
            }
            self.persist(step, user, &nodes).await;
            state.log.push(if let Some(error) = &failed {
                format!("[{name}] FAILED: {error}")
            } else {
                format!("[{name}] OK")
            });
            if failed.is_some() {
                state.status = "failed".into();
                return;
            }
        }
        self.state.lock().await.status = "done".into();
    }
}

#[cfg(test)]
mod secfix11_tests {
    use super::*;
    #[test]
    fn diagnostics_preserve_text_or_withhold_the_entire_malformed_value() {
        assert_eq!(diagnostic("a<&>雪".as_bytes()), "a<&>雪");
        for bytes in [b"a\xffb".as_slice(), b"a\0b", b"a\xf0\x9f"] {
            assert_eq!(diagnostic(bytes), "[withheld invalid diagnostic text]");
        }
    }

    fn node(host: &str, role: &str) -> Node {
        Node {
            host: host.into(),
            role: role.into(),
            ssh_user: "root".into(),
            ssh_key: String::new(),
            password: String::new(),
        }
    }

    #[test]
    fn replication_requires_streaming_in_the_state_column() {
        let check = |output: &[u8]| verify_output(commands::VerifyKind::PrimaryReplication, output);
        for invalid in [
            "replicator | streaming | catchup | async | 0",
            "streaming | receiver | startup | async | 0",
            "replicator | receiver | not streaming | async | 0",
            "replicator | catchup\n[stderr]\nreplicator | streaming",
        ] {
            assert!(check(invalid.as_bytes()).is_err());
        }
        assert!(check(b"replicator | receiver | streaming | async | 0\n(1 row)").is_ok());
    }

    #[test]
    fn invalid_roles_are_rejected_before_the_first_deployment_job() {
        let config = Config::fixed(String::new(), String::new(), Default::default());
        for (first, second) in [
            ("standby", "standby"),
            ("primary", "primary"),
            ("primary", ""),
            ("primary", "standyb"),
        ] {
            let nodes = [
                node("a.example.test", first),
                node("b.example.test", second),
                node("c.example.test", "standby"),
            ];
            assert!(validate(&nodes).is_err());
            assert!(commands::build(0, &nodes, &config).is_err());
        }
        let short = [node("a.example.test", "primary")];
        assert!(commands::build(0, &short, &config).is_err());
    }

    #[test]
    fn pgpool_uses_the_declared_primary_and_service_hosts() -> Result<(), String> {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let mut public = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        public.push(0x58);
        public.extend([0x66; 31]);
        let pin = format!("ssh-ed25519 {}", STANDARD.encode(public));
        let config = Config::fixed(pin, String::new(), Default::default());
        let nodes = [
            node("a.example.test:2222", "standby"),
            node("b.example.test:2223", "primary"),
            node("[2001:db8::3]:2224", "standby"),
        ];
        let jobs = commands::build(3, &nodes, &config)?;
        assert_eq!(jobs.len(), 3);
        for job in jobs {
            assert!(job.command.contains("backend_hostname0 = 'b.example.test'"));
            assert!(job.command.contains("backend_hostname1 = 'a.example.test'"));
            assert!(job.command.contains("backend_hostname2 = '2001:db8::3'"));
            assert!(job.command.contains("b.example.test ssh-ed25519 "));
            for node in &nodes {
                assert!(!job.command.contains(&node.host));
            }
        }
        let verify = commands::build(6, &nodes, &config)?;
        assert_eq!(verify[0].node, 1);
        assert_eq!(verify[0].verify, commands::VerifyKind::PrimaryReplication);
        Ok(())
    }

    /// #542: only hostnames, IPv4 and bracketed IPv6 literals (optional port) and POSIX user
    /// names reach a command or a connection.
    #[test]
    fn hostile_node_fields_are_refused() {
        for host in [
            "10.0.0.1",
            "node-1.example.com",
            "127.0.0.1:2222",
            "localhost",
            "[::1]:22",
            "[2001:db8::1]",
        ] {
            assert!(valid_host(host), "{host} must be accepted");
        }
        for host in [
            "a;touch /tmp/x",
            "$(id)",
            "a b",
            "a\nb",
            "'x",
            "host:",
            "host:0",
            "host:99999",
            "-a.example",
            "",
            "a..b",
            "`id`",
            "a|b",
            "::1",
        ] {
            assert!(!valid_host(host), "{host:?} must be refused");
        }
        for user in ["root", "deploy_user", "_svc", "a.b-c"] {
            assert!(valid_user(user), "{user} must be accepted");
        }
        for user in ["", "-x", "a b", "x;y", "a\nb", "$(id)"] {
            assert!(!valid_user(user), "{user:?} must be refused");
        }
        let mut nodes = vec![node("10.0.0.1", "primary"), node("10.0.0.2", "standby")];
        assert_eq!(validate(&nodes), Ok(()));
        nodes[1].host = "10.0.0.2;reboot".into();
        assert_eq!(validate(&nodes), Err("invalid node host"));
        nodes[1].host = "10.0.0.2".into();
        nodes[1].ssh_user = "root; id".into();
        assert_eq!(validate(&nodes), Err("invalid ssh_user"));
    }
    /// Defence in depth: the command builder itself refuses a hostile host and single-quotes
    /// anything with shell syntax, so even a validated IPv6 literal is one shell word.
    #[test]
    fn commands_never_carry_an_unquoted_node_host() {
        let config = Config::fixed(String::new(), "a".repeat(64), ("a".into(), "b".into()));
        let hostile = vec![
            node("10.0.0.1;id", "primary"),
            node("10.0.0.2", "standby"),
            node("10.0.0.3", "standby"),
        ];
        assert!(commands::build(2, &hostile, &config).is_err());
        let nodes = vec![
            node("[::1]:2222", "primary"),
            node("10.0.0.2:2222", "standby"),
            node("10.0.0.3:2222", "standby"),
        ];
        let jobs = commands::build(2, &nodes, &config).expect("replication commands");
        assert!(
            jobs.iter()
                .any(|j| j.command.contains("pg_basebackup -h ::1 ")),
            "SSH port and IPv6 brackets must be stripped for PostgreSQL -h"
        );
        assert!(
            jobs.iter()
                .any(|j| j.command.contains("primary_conninfo = host=::1 port=5432")),
            "SSH port and IPv6 brackets must be stripped for primary_conninfo"
        );
        assert!(
            jobs.iter().all(|j| j.credentials == j.node),
            "standby commands must use each standby node's own credentials"
        );
        let stage4 = commands::build(4, &nodes, &config).expect("seaweedfs commands");
        for job in &stage4 {
            assert!(!job.command.contains(":2222:9333"));
        }
        assert!(stage4[0].command.contains("-master.peers=[::1]:9333,"));
        assert!(stage4
            .iter()
            .any(|j| j.command.contains("'http://[::1]:9333/cluster/status'")));
        assert!(
            stage4
                .iter()
                .any(|j| j.command.contains("'-master=[::1]:9333'")),
            "the primary host must be one quoted shell word"
        );
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(sh_quote("10.0.0.1:22"), "10.0.0.1:22");
        assert_eq!(host_only("10.0.0.1:2222"), "10.0.0.1");
        assert_eq!(host_only("[::1]:2222"), "::1");
        assert_eq!(host_only("[2001:db8::1]"), "2001:db8::1");
        assert!(verify_output(commands::VerifyKind::PrimaryReplication, b"(0 rows)\n").is_err());
        assert!(verify_output(
            commands::VerifyKind::PrimaryReplication,
            b" replicator | streaming \n"
        )
        .is_ok());
        assert!(verify_output(commands::VerifyKind::StandbyRecovery, b" f \n(1 row)\n").is_err());
        assert!(verify_output(commands::VerifyKind::StandbyRecovery, b" t \n(1 row)\n").is_ok());
    }
}
