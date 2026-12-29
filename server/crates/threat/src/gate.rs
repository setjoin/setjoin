//! Shared admission and refusal policy for protocol and HTTP requests.
use crate::Error;
use futures_util::future::BoxFuture;
use setjoin_authz::{
    geoip::CountryDb,
    policy::eval::{Context, Engine},
};
use setjoin_pg::{AppPool, Type, WorkerPool};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock, RwLock,
    },
    time::{Duration, Instant},
};

/// Monotonic process start used to timestamp rate-limited Gate stderr logs (#388).
fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// Lock-free rate-limited stderr logger (#388): allows at most one log line per
/// `window_ms` per failure category and reports how many intermediate occurrences
/// were suppressed, preventing attacker-controlled log floods.
struct RateLimitedLog {
    window_ms: u64,
    /// `0` means never emitted; otherwise `monotonic_ms().saturating_add(1)`.
    last_emit_ms: AtomicU64,
    suppressed: AtomicU64,
}

impl RateLimitedLog {
    const fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            last_emit_ms: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Returns `Some(suppressed_count)` when the caller should emit a log line,
    /// or `None` when throttled inside the current window.
    fn try_emit_at(&self, now_ms: u64) -> Option<u64> {
        let stamped = now_ms.saturating_add(1);
        let prev = self.last_emit_ms.load(Ordering::Relaxed);
        if prev != 0 && stamped.saturating_sub(prev) < self.window_ms {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .last_emit_ms
            .compare_exchange(prev, stamped, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            Some(self.suppressed.swap(0, Ordering::AcqRel))
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    fn emit(&self, msg: &str, sqlstate: &str) {
        self.emit_at(monotonic_ms(), std::io::stderr(), msg, sqlstate);
    }

    fn emit_at(&self, now_ms: u64, mut out: impl std::io::Write, msg: &str, sqlstate: &str) {
        let Some(suppressed) = self.try_emit_at(now_ms) else {
            return;
        };
        let written = if suppressed > 0 {
            writeln!(
                out,
                "threat gate: {msg} (sqlstate={sqlstate}, suppressed={suppressed})"
            )
        } else {
            writeln!(out, "threat gate: {msg} (sqlstate={sqlstate})")
        };
        if written.is_err() {
            self.suppressed
                .fetch_add(suppressed.saturating_add(1), Ordering::Relaxed);
        }
    }
}

const LOG_WINDOW_MS: u64 = 5_000;
static LOG_IP_RULES: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_LOCKOUT: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_SPRAY: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_CAPTCHA: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_RATE_LIMIT: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_LOCKOUT_CLEAR: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_LOCKOUT_ESCALATE: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_ACCOUNT_LOCKOUT: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);
static LOG_IP_ESCALATE: RateLimitedLog = RateLimitedLog::new(LOG_WINDOW_MS);

fn sqlstate_of(err: &setjoin_pg::StatementFailure) -> &str {
    err.sqlstate.as_deref().unwrap_or("none")
}
#[derive(Clone, Debug, Default)]
pub struct ConnectionMeta {
    pub source_ip: String,
    pub username: String,
    pub app_password: bool,
    pub user_id: i64,
    pub device_bound: bool,
    pub protocol: String,
    pub user_agent: String,
    pub country: String,
}
impl ConnectionMeta {
    fn counter_ip(&self) -> std::borrow::Cow<'_, str> {
        match self.source_ip.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => ip.to_canonical().to_string().into(),
            Err(_) => self.source_ip.as_str().into(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreatAction {
    Allow,
    Reject,
    Tarpitted,
    RateLimited,
}
pub trait ThreatGate: Send + Sync {
    fn intercept<'a>(&'a self, meta: &'a ConnectionMeta)
        -> BoxFuture<'a, (ThreatAction, Duration)>;
    fn record_result<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
        success: bool,
        user_id: i64,
    ) -> BoxFuture<'a, ()>;
    fn evaluate_post_auth<'a>(
        &'a self,
        meta: &'a mut ConnectionMeta,
    ) -> BoxFuture<'a, (ThreatAction, String)>;
    /// Targeted account-lockout check (`user:` + `ip_user:` + `ip:`) without
    /// incrementing `rate_limit_counters` or re-running feed/geo/spray/CA (#355b).
    fn check_account_lockout<'a>(
        &'a self,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, (ThreatAction, Duration)> {
        Box::pin(async { (ThreatAction::Allow, Duration::ZERO) })
    }
    /// Record an unattributed IP-level authentication failure (e.g. invalid SPNEGO)
    /// and escalate the `ip:` lockout key without tripping multi-user spray (#355b).
    fn record_ip_failure<'a>(&'a self, _meta: &'a ConnectionMeta) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}
#[derive(Clone)]
pub struct Config {
    pub overrides: HashMap<String, bool>,
    pub block_countries: Vec<String>,
    pub spray_window_secs: i32,
    pub spray_max_users: i32,
    pub spray_lockout_mins: i32,
    pub rate_limit_per_min: i32,
    pub captcha_window_mins: i32,
    pub captcha_threshold: i32,
    pub tarpit_window_mins: i32,
    pub tarpit_threshold: i32,
    pub captcha_secret: Vec<u8>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            overrides: HashMap::new(),
            block_countries: vec![],
            spray_window_secs: 300,
            spray_max_users: 5,
            spray_lockout_mins: 30,
            rate_limit_per_min: 20,
            captcha_window_mins: 5,
            captcha_threshold: 3,
            tarpit_window_mins: 15,
            tarpit_threshold: 3,
            captcha_secret: vec![],
        }
    }
}
/// How the captcha/tarpit step runs (#349).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptchaStep {
    /// Protocol listeners skip captcha and tarpit.
    Skip,
    /// HTTP without a captcha token: captcha threshold, then tarpit.
    Full,
    /// HTTP with a captcha token that failed verification or its single-use claim:
    /// tarpit and every later step, no captcha threshold (#349 divergence
    /// failed-captcha-runs-pipeline). A verified, claimed token runs `Skip`.
    TarpitOnly,
}
/// Pre-auth worker-credential connections (#367): lockout_check, detect_spray
/// and the spray side effects. A full pool waits `Timeouts::pool_wait`, then
/// the check fails closed.
pub const WORKER_POOL_SIZE: usize = 8;
/// Reserved connections for lockout_clear/lockout_escalate after a real
/// credential verification, so pre-auth floods cannot starve failure accounting.
pub const RECORD_POOL_SIZE: usize = 2;

/// The two bounded worker-credential pools a [`Gate`] uses (#367).
#[derive(Clone)]
pub struct WorkerPools {
    pub check: WorkerPool,
    pub record: WorkerPool,
}

impl WorkerPools {
    /// `DB_WORKER_DSN` when set, otherwise the request DSN.
    pub fn from_dsns(request_dsn: &str, worker_dsn: Option<&str>) -> Result<Self, Error> {
        Self::from_dsn(worker_dsn.filter(|s| !s.is_empty()).unwrap_or(request_dsn))
    }

    /// Both pools on one worker DSN, with `Timeouts::resolved()`.
    pub fn from_dsn(dsn: &str) -> Result<Self, Error> {
        Ok(Self {
            check: WorkerPool::from_dsn(dsn, WORKER_POOL_SIZE).map_err(|e| e.0)?,
            record: WorkerPool::from_dsn(dsn, RECORD_POOL_SIZE).map_err(|e| e.0)?,
        })
    }
}

pub struct Gate {
    pub(crate) pool: AppPool,
    pub(crate) worker: WorkerPools,
    pub(crate) config: Config,
    pub(crate) flags: RwLock<HashMap<String, bool>>,
    pub(crate) engine: Engine,
    geo: Option<CountryDb>,
}
#[derive(Debug)]
pub struct Decision {
    pub action: ThreatAction,
    pub reason: String,
    pub delay: Duration,
}
impl Decision {
    fn new(action: ThreatAction, reason: &str, delay: Duration) -> Self {
        Self {
            action,
            reason: reason.into(),
            delay,
        }
    }
    fn allow() -> Self {
        Self::new(ThreatAction::Allow, "", Duration::ZERO)
    }
    fn reject(reason: &str) -> Self {
        Self::new(ThreatAction::Reject, reason, Duration::ZERO)
    }
}
impl Gate {
    pub async fn load(
        pool: AppPool,
        worker: WorkerPools,
        config: Config,
        geo: Option<CountryDb>,
    ) -> Result<Arc<Self>, Error> {
        let gate = Arc::new(Self {
            engine: Engine::new(pool.clone()),
            pool,
            worker,
            config,
            flags: Default::default(),
            geo,
        });
        gate.reload_flags().await?;
        // An explicit environment override counts
        // as a value, but a missing seeded security control must refuse boot.
        let missing: Vec<_> = {
            let flags = gate.flags.read().unwrap();
            [
                "feature.conditional_access",
                "feature.device_trust_enforcement",
                "feature.device_lockdown",
                "dengbao.sod_mode",
                "feature.token_binding",
                "feature.user_risk",
                "feature.smime_verify",
            ]
            .into_iter()
            .filter(|key| !gate.config.overrides.contains_key(*key) && !flags.contains_key(*key))
            .collect()
        };
        if !missing.is_empty() {
            return Err(format!("feature_toggles rows missing for security toggles {missing:?}; restore the seeded baseline").into());
        }
        gate.probe_worker().await?;
        gate.engine.initialize().await;
        Ok(gate)
    }
    pub async fn reload_flags(&self) -> Result<(), Error> {
        let snapshot: Result<HashMap<String, bool>, Error> = async {
            let rows = self.pool.run_public_read_pipelined(
                "SELECT ft.key,ft.enabled,s.mode::text FROM feature_toggle_registry_state s LEFT JOIN feature_toggles ft ON true WHERE s.singleton",
                &[],
            ).await.map_err(|e| -> Error { e.message.into() })?;
            let first = rows.first().ok_or("feature toggle registry state row is missing")?;
            let mode: String = first.get(2);
            if !matches!(mode.as_str(), "observe" | "enforce") {
                return Err(format!("feature toggle registry mode {mode:?} is invalid").into());
            }
            Ok(rows.iter().filter_map(|row| {
                let key: Option<String> = row.get(0);
                let enabled: Option<bool> = row.get(1);
                key.zip(enabled)
            }).collect())
        }.await;
        match snapshot {
            Ok(flags) => {
                *self.flags.write().unwrap() = flags;
                Ok(())
            }
            Err(e) => {
                // Apply conservative defaults on failed authoritative reload.
                let mut flags = self.flags.write().unwrap();
                for k in [
                    "threat_feed",
                    "geo_block",
                    "spray_detect",
                    "captcha",
                    "tarpit",
                    "rate_limit",
                ] {
                    flags.insert(format!("feature.{k}"), true);
                }
                Err(e)
            }
        }
    }
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    pub fn enabled(&self, name: &str) -> bool {
        self.config
            .overrides
            .get(name)
            .copied()
            .or_else(|| self.flags.read().unwrap().get(name).copied())
            .unwrap_or(!matches!(name, "feature.conditional_access"))
    }
    fn country(&self, meta: &ConnectionMeta) -> String {
        if !meta.country.is_empty() {
            return meta.country.clone();
        }
        meta.source_ip
            .parse()
            .ok()
            .and_then(|ip| self.geo.as_ref().map(|g| g.country(ip)))
            .unwrap_or_default()
    }
    fn protocol<'a>(&self, meta: &'a ConnectionMeta) -> &'a str {
        if meta.protocol.is_empty() {
            "imap"
        } else {
            &meta.protocol
        }
    }
    fn rate_key(&self, meta: &ConnectionMeta) -> String {
        format!("auth:{}:{}", self.protocol(meta), meta.counter_ip())
    }
    fn keys(&self, meta: &ConnectionMeta) -> Vec<String> {
        let lowered = setjoin_authz::address::lower(&meta.username);
        let name = bounded_name(&lowered);
        let ip = meta.counter_ip();
        vec![
            format!("ip:{ip}"),
            format!("user:{name}"),
            format!("ip_user:{ip}:{name}"),
        ]
    }
    /// Keys `lockout_check` reads: all three, or only `ip:` without a username.
    fn check_keys(&self, meta: &ConnectionMeta) -> Vec<String> {
        if meta.username.is_empty() {
            vec![format!("ip:{}", meta.counter_ip())]
        } else {
            self.keys(meta)
        }
    }
    /// Boot check (#367): a worker credential that may not run the lockout
    /// accessors would make every login a fail-closed rejection. Refuse boot on
    /// SQLSTATE 42501 or a denied privilege only; an unreachable database still
    /// boots and fails closed per request.
    async fn probe_worker(&self) -> Result<(), Error> {
        let mut probes: Vec<(&WorkerPool, &'static str)> = vec![
            (&self.worker.check, "SELECT locked FROM lockout_check('{}'::text[])"),
            (&self.worker.record, "SELECT lockout_clear('{}'::text[])"),
            (
                &self.worker.record,
                "SELECT has_function_privilege('lockout_escalate(text,integer)','EXECUTE') AND has_function_privilege('lockout_arm(text,integer)','EXECUTE')",
            ),
        ];
        if self.enabled("feature.spray_detect") {
            probes.push((
                &self.worker.check,
                "SELECT detect_spray('192.0.2.1'::inet,1,1)",
            ));
        }
        for (pool, sql) in probes {
            let denied = match pool.run_autocommit_query(sql, &[]).await {
                Err(e) => e.sqlstate.as_deref() == Some("42501"),
                Ok(rows) => {
                    sql.contains("has_function_privilege")
                        && rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()) == Some(false)
                }
            };
            if denied {
                return Err(format!(
                    "threat worker credential may not run the lockout accessors ({sql}); set DB_WORKER_DSN to setjoin_worker"
                )
                .into());
            }
        }
        Ok(())
    }

    /// `Ok(Some(seconds))` when locked; `Err(sqlstate)` means no answer, so fail closed.
    async fn lockout_state(&self, meta: &ConnectionMeta) -> Result<Option<f64>, String> {
        let rows = self
            .worker
            .check
            .run_autocommit_query(
                "SELECT locked, remaining_seconds FROM lockout_check($1)",
                &[(&self.check_keys(meta), Type::TEXT_ARRAY)],
            )
            .await
            .map_err(|e| sqlstate_of(&e).to_owned())?;
        let row = match rows.first() {
            None => None,
            Some(row) => Some((
                row.try_get::<_, Option<bool>>(0)
                    .map_err(|_| "decode".to_owned())?,
                row.try_get::<_, Option<f64>>(1).ok().flatten(),
            )),
        };
        lockout_from(row).map_err(|()| "empty_row".to_owned())
    }

    pub async fn decide(&self, meta: &ConnectionMeta, skip_captcha: bool) -> Decision {
        let step = if skip_captcha {
            CaptchaStep::Skip
        } else {
            CaptchaStep::Full
        };
        self.decide_with(meta, step).await
    }
    pub async fn decide_with(&self, meta: &ConnectionMeta, step: CaptchaStep) -> Decision {
        let country = self.country(meta);
        let mut hits = 0_i64;
        if self.enabled("feature.threat_feed") {
            // A failed feed lookup scores zero hits (#367).
            hits=tokio::time::timeout(Duration::from_secs(3),self.pool.run_public_read_pipelined("SELECT COUNT(*) FROM (SELECT 1 FROM threat_feed_blocks WHERE cidr >>= $1::inet LIMIT 2) AS hits",&[(&meta.source_ip,Type::TEXT)])).await.ok().and_then(Result::ok).and_then(|r|r.first().map(|r|r.get(0))).unwrap_or(0);
        }
        let rule = tokio::time::timeout(
            Duration::from_secs(3),
            self.pool.run_public_read_pipelined(
                "SELECT action FROM ip_rules WHERE cidr >>= $1::inet ORDER BY action ASC LIMIT 1",
                &[(&meta.source_ip, Type::TEXT)],
            ),
        )
        .await;
        match rule {
            Ok(Ok(rows)) => match rows.first() {
                None => {}
                Some(row) => match row.try_get::<_, String>(0) {
                    Ok(action) if action == "block" => return Decision::reject("ip_blocked"),
                    Ok(action) if action == "allow" => return Decision::allow(),
                    Ok(_) => {}
                    Err(_) => {
                        LOG_IP_RULES.emit("ip rule check unavailable; failing closed", "decode");
                        return Decision::reject("ip_rules_unavailable");
                    }
                },
            },
            Ok(Err(e)) => {
                LOG_IP_RULES.emit("ip rule check unavailable; failing closed", sqlstate_of(&e));
                return Decision::reject("ip_rules_unavailable");
            }
            Err(_) => {
                LOG_IP_RULES.emit("ip rule check unavailable; failing closed", "timeout");
                return Decision::reject("ip_rules_unavailable");
            }
        }
        if self.enabled("feature.geo_block")
            && !country.is_empty()
            && self.config.block_countries.contains(&country)
        {
            return Decision::reject("geo_blocked");
        }
        // #349 divergence lockout-ip-key-without-username: HTTP answers to its
        // `ip:` lock (spray-armed included) even without a username.
        if !meta.username.is_empty() || self.protocol(meta) == "http" {
            match self.lockout_state(meta).await {
                Ok(None) => {}
                Ok(Some(secs)) => {
                    return Decision::new(ThreatAction::Reject, "lockout", lockout_delay(secs));
                }
                Err(code) => {
                    LOG_LOCKOUT.emit("lockout check unavailable; failing closed", &code);
                    return Decision::reject("lockout_unavailable");
                }
            }
        }
        if self.enabled("feature.spray_detect") {
            let detected = self
                .worker
                .check
                .run_autocommit_query(
                    "SELECT detect_spray($1::inet,$2,$3)",
                    &[
                        (&meta.source_ip, Type::TEXT),
                        (&self.config.spray_window_secs, Type::INT4),
                        (&self.config.spray_max_users, Type::INT4),
                    ],
                )
                .await
                .map_err(|e| sqlstate_of(&e).to_owned())
                .and_then(|rows| {
                    rows.first()
                        .ok_or_else(|| "empty_row".to_owned())
                        .and_then(|row| row.try_get::<_, bool>(0).map_err(|_| "decode".to_owned()))
                });
            match detected {
                Ok(false) => {}
                Ok(true) => {
                    // Run best-effort side effects in order, one checkout each.
                    let _ = self
                        .worker
                        .check
                        .run_autocommit_statement(
                            "SELECT lockout_arm($1,$2)",
                            &[
                                (&format!("ip:{}", meta.counter_ip()), Type::TEXT),
                                (&self.config.spray_lockout_mins, Type::INT4),
                            ],
                        )
                        .await;
                    let metadata = serde_json::json!({
                        "unique_usernames": self.config.spray_max_users,
                        "window": self.config.spray_window_secs,
                    })
                    .to_string();
                    let _ = self
                        .worker
                        .check
                        .run_autocommit_statement(
                            "INSERT INTO audit_log(source_ip,event_type,metadata) VALUES($1::inet,'spray_detected',$2::jsonb)",
                            &[(&meta.source_ip, Type::TEXT), (&metadata, Type::TEXT)],
                        )
                        .await;
                    let _ = self
                        .worker
                        .check
                        .run_autocommit_statement(
                            "SELECT pg_notify('alert:spray',$1)",
                            &[(&meta.source_ip, Type::TEXT)],
                        )
                        .await;
                    return Decision::reject("spray_detected");
                }
                Err(code) => {
                    LOG_SPRAY.emit("spray check unavailable; failing closed", &code);
                    return Decision::reject("spray_unavailable");
                }
            }
        }
        if step != CaptchaStep::Skip
            && (self.enabled("feature.captcha") || self.enabled("feature.tarpit"))
        {
            let counts = self.pool.run_public_read_pipelined("SELECT COUNT(*) FILTER (WHERE outcome='failure' AND occurred_at>now()-make_interval(mins=>$2)),COUNT(*) FILTER (WHERE outcome IN ('failure','captcha_needed') AND occurred_at>now()-make_interval(mins=>$3)) FROM auth_attempts WHERE source_ip=$1::inet",&[(&meta.source_ip,Type::TEXT),(&self.config.captcha_window_mins,Type::INT4),(&self.config.tarpit_window_mins,Type::INT4)]).await
                .map_err(|e| sqlstate_of(&e).to_owned())
                .and_then(|rows| {
                    let row = rows.first().ok_or_else(|| "empty_row".to_owned())?;
                    Ok((
                        row.try_get::<_, i64>(0).map_err(|_| "decode".to_owned())?,
                        row.try_get::<_, i64>(1).map_err(|_| "decode".to_owned())?,
                    ))
                });
            let (fails, tarpit) = match counts {
                Ok(v) => v,
                Err(code) => {
                    LOG_CAPTCHA.emit("captcha/tarpit count unavailable; failing closed", &code);
                    return Decision::reject("captcha_unavailable");
                }
            };
            if step == CaptchaStep::Full
                && self.enabled("feature.captcha")
                && fails >= i64::from(self.config.captcha_threshold)
            {
                return Decision::reject("captcha_needed");
            }
            if self.enabled("feature.tarpit")
                && (tarpit >= i64::from(self.config.tarpit_threshold)
                    || (!country.is_empty() && self.config.block_countries.contains(&country)))
            {
                return Decision::new(
                    ThreatAction::Tarpitted,
                    "tarpit_applied",
                    Duration::from_millis(((500 * tarpit + 500).max(0) as u64).min(15000)),
                );
            }
        }
        if self.enabled("feature.rate_limit") {
            let key = self.rate_key(meta);
            let count = self.pool.run_autocommit_query("INSERT INTO rate_limit_counters(key,count,window_start) VALUES($1,1,now()) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN rate_limit_counters.window_start+INTERVAL '1 minute'<now() THEN 1 ELSE rate_limit_counters.count+1 END, window_start=CASE WHEN rate_limit_counters.window_start+INTERVAL '1 minute'<now() THEN now() ELSE rate_limit_counters.window_start END RETURNING count",&[(&key,Type::TEXT)]).await
                .map_err(|e| sqlstate_of(&e).to_owned())
                .and_then(|r| {
                    r.first()
                        .ok_or_else(|| "empty_row".to_owned())
                        .and_then(|row| row.try_get::<_, i32>(0).map_err(|_| "decode".to_owned()))
                });
            match count {
                Ok(count) if count > self.config.rate_limit_per_min => {
                    return Decision::new(
                        ThreatAction::RateLimited,
                        "rate_limited",
                        Duration::ZERO,
                    );
                }
                Ok(_) => {}
                Err(code) => {
                    LOG_RATE_LIMIT.emit("rate limit unavailable; failing closed", &code);
                    return Decision::reject("rate_limit_unavailable");
                }
            }
        }
        if self.enabled("feature.conditional_access") {
            let result = self
                .engine
                .evaluate(Context {
                    feed_hits: hits as i32,
                    source_ip: meta.source_ip.clone(),
                    country,
                    protocol: self.protocol(meta).into(),
                    client_type: client_type(self.protocol(meta), &meta.user_agent, false).into(),
                    user_agent: meta.user_agent.clone(),
                    ..Default::default()
                })
                .await;
            if result.decision == "block" {
                return Decision::reject("conditional_access_blocked");
            }
            if result.decision == "step_up" && self.protocol(meta) != "http" {
                return Decision::reject("conditional_access_step_up_unavailable");
            }
        }
        if hits > 0 {
            return Decision::reject("threat_blocked");
        }
        Decision::allow()
    }
    pub async fn record(&self, meta: &ConnectionMeta, success: bool, user: i64) {
        self.attempt(meta, if success { "success" } else { "failure" })
            .await;
        let protocol = self.protocol(meta);
        let country = self.country(meta);
        if matches!(protocol, "imap" | "smtp" | "caldav" | "carddav") {
            let method = if meta.app_password {
                "app_password"
            } else {
                "password"
            };
            let _ = self
                .pool
                .run_autocommit_statement(
                    "SELECT rust_threat_signin($1,$2,$3,$4,$5,$6)",
                    &[
                        (&user, Type::INT8),
                        (&success, Type::BOOL),
                        (&protocol, Type::TEXT),
                        (&method, Type::TEXT),
                        (&meta.source_ip, Type::TEXT),
                        (&country, Type::TEXT),
                    ],
                )
                .await;
        }
        if !meta.username.is_empty() {
            // Reserved record pool (#367). Keep one statement per key.
            // A failing `user:` key (NUL, oversized index
            // entry) must not roll back the `ip:` key. Never fold into unnest.
            let keys = self.keys(meta);
            if success {
                if let Err(e) = self
                    .worker
                    .record
                    .run_autocommit_statement(
                        "SELECT lockout_clear($1)",
                        &[(&keys, Type::TEXT_ARRAY)],
                    )
                    .await
                {
                    LOG_LOCKOUT_CLEAR.emit("lockout clear failed", sqlstate_of(&e));
                }
            } else {
                for key in &keys {
                    if let Err(e) = self
                        .worker
                        .record
                        .run_autocommit_statement(
                            "SELECT lockout_escalate($1)",
                            &[(key, Type::TEXT)],
                        )
                        .await
                    {
                        LOG_LOCKOUT_ESCALATE.emit("lockout escalate failed", sqlstate_of(&e));
                    }
                }
            }
        }
        if success && user > 0 {
            let fp = fingerprint(&meta.user_agent, &meta.source_ip);
            let hash = format!("{:x}", Sha256::digest(fp.as_bytes()));
            if let Ok(rows) = self
                .pool
                .run_autocommit_query(
                    "SELECT rust_threat_device($1,$2,$3,$4,$5)::text",
                    &[
                        (&user, Type::INT8),
                        (&hash, Type::TEXT),
                        (&cap_agent(&meta.user_agent), Type::TEXT),
                        (&mask_ip(&meta.source_ip), Type::TEXT),
                        (&country, Type::TEXT),
                    ],
                )
                .await
            {
                let state: serde_json::Value =
                    serde_json::from_str(&rows[0].get::<_, String>(0)).unwrap_or_default();
                let new = state["new"] == true;
                let changed = state["changed"] == true;
                if new || changed {
                    let mut metadata = serde_json::json!({"device_hash":hash});
                    if changed {
                        metadata["from"] = state["from"].clone();
                        metadata["to"] = serde_json::json!(country)
                    }
                    let event = if changed {
                        "device_country_changed"
                    } else {
                        "device_new"
                    };
                    let _ = self.pool.run_autocommit_statement("INSERT INTO audit_log(user_id,source_ip,event_type,metadata) VALUES($1,$2::inet,$3,$4::jsonb)",&[(&user,Type::INT8),(&meta.source_ip,Type::TEXT),(&event,Type::TEXT),(&metadata.to_string(),Type::TEXT)]).await;
                }
            }
        }
    }
    pub async fn attempt(&self, meta: &ConnectionMeta, outcome: &str) {
        let username: &str = &bounded_name(&meta.username);
        let _ = self.pool.run_autocommit_statement("INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint) VALUES($1::inet,$2,$3,$4,$5,$6)",&[(&meta.source_ip,Type::TEXT),(&username,Type::TEXT),(&self.protocol(meta),Type::TEXT),(&outcome,Type::TEXT),(&self.country(meta),Type::TEXT),(&stored_fingerprint(&meta.user_agent,&meta.source_ip),Type::TEXT)]).await;
    }
    /// A refused request's attempt row under its budget (divergence `http-refusal-rows-bounded`).
    /// Best-effort like `attempt`; no statement when `refusal_budget` is `None`.
    pub async fn refusal(&self, meta: &ConnectionMeta, outcome: &str) {
        let Some((window, max)) = refusal_budget(outcome, &self.config) else {
            return;
        };
        let username: &str = &bounded_name(&meta.username);
        // Zero rows affected means the budget suppressed this row (summarized, not logged).
        // A database error keeps the best-effort behaviour and is not counted.
        if let Ok(0) = self
            .pool
            .run_autocommit_count(
                REFUSAL_INSERT,
                &[
                    (&meta.source_ip, Type::TEXT),
                    (&username, Type::TEXT),
                    (&self.protocol(meta), Type::TEXT),
                    (&outcome, Type::TEXT),
                    (&self.country(meta), Type::TEXT),
                    (
                        &stored_fingerprint(&meta.user_agent, &meta.source_ip),
                        Type::TEXT,
                    ),
                    (&window, Type::INT4),
                    (&max, Type::INT8),
                ],
            )
            .await
        {
            crate::suppressed::note_suppressed_refusal(outcome);
        }
    }
    pub async fn post_auth(&self, meta: &ConnectionMeta) -> (ThreatAction, String) {
        if meta.user_id <= 0 || !self.enabled("feature.conditional_access") {
            return (ThreatAction::Allow, String::new());
        }
        let protocol = self.protocol(meta);
        let client = client_type(protocol, &meta.user_agent, true);
        let result = self
            .engine
            .evaluate(Context {
                user_id: meta.user_id,
                source_ip: meta.source_ip.clone(),
                country: self.country(meta),
                protocol: protocol.into(),
                client_type: client.into(),
                device_bound: meta.device_bound,
                user_agent: meta.user_agent.clone(),
                ..Default::default()
            })
            .await;
        match result.decision.as_str() {
            "block" => (ThreatAction::Reject, "conditional_access_blocked".into()),
            "step_up" if protocol != "http" => (
                ThreatAction::Reject,
                "conditional_access_step_up_unavailable".into(),
            ),
            _ => (ThreatAction::Allow, String::new()),
        }
    }
}
impl ThreatGate for Gate {
    fn intercept<'a>(&'a self, m: &'a ConnectionMeta) -> BoxFuture<'a, (ThreatAction, Duration)> {
        Box::pin(async move {
            let d = self.decide(m, true).await;
            (d.action, d.delay)
        })
    }
    fn record_result<'a>(&'a self, m: &'a ConnectionMeta, ok: bool, u: i64) -> BoxFuture<'a, ()> {
        Box::pin(self.record(m, ok, u))
    }
    fn evaluate_post_auth<'a>(
        &'a self,
        m: &'a mut ConnectionMeta,
    ) -> BoxFuture<'a, (ThreatAction, String)> {
        Box::pin(self.post_auth(m))
    }
    fn check_account_lockout<'a>(
        &'a self,
        m: &'a ConnectionMeta,
    ) -> BoxFuture<'a, (ThreatAction, Duration)> {
        Box::pin(async move {
            match self.lockout_state(m).await {
                Ok(None) => (ThreatAction::Allow, Duration::ZERO),
                Ok(Some(secs)) => (ThreatAction::Reject, lockout_delay(secs)),
                Err(code) => {
                    LOG_ACCOUNT_LOCKOUT
                        .emit("account lockout check unavailable; failing closed", &code);
                    (ThreatAction::Reject, Duration::ZERO)
                }
            }
        })
    }
    fn record_ip_failure<'a>(&'a self, m: &'a ConnectionMeta) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.attempt(m, "failure").await;
            if !m.source_ip.is_empty() {
                let ip_key = format!("ip:{}", m.counter_ip());
                if let Err(e) = self
                    .worker
                    .record
                    .run_autocommit_statement(
                        "SELECT lockout_escalate($1)",
                        &[(&ip_key, Type::TEXT)],
                    )
                    .await
                {
                    LOG_IP_ESCALATE.emit("ip lockout escalate failed", sqlstate_of(&e));
                }
            }
        })
    }
}
/// Use the first rule by action within a three-second budget. The query
/// ignores `expires_at`. Reject errors with `ip_rules_unavailable` (#367).
#[allow(clippy::result_unit_err)]
pub async fn ip_rule_blocked(pool: &AppPool, source_ip: &str) -> Result<bool, ()> {
    let rows = tokio::time::timeout(
        Duration::from_secs(3),
        pool.run_public_read_pipelined(
            "SELECT action FROM ip_rules WHERE cidr >>= $1::inet ORDER BY action ASC LIMIT 1",
            &[(&source_ip, Type::TEXT)],
        ),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    match rows.first() {
        None => Ok(false),
        Some(row) => row
            .try_get::<_, String>(0)
            .map(|action| action == "block")
            .map_err(|_| ()),
    }
}

/// Divergence `http-refusal-rows-bounded`: `(window seconds, max rows)` one source may write
/// per refusal outcome. `None`: outside auth_attempts_outcome_check, so no statement.
pub fn refusal_budget(outcome: &str, config: &Config) -> Option<(i32, i64)> {
    match outcome {
        // Feeds the tarpit count. Under continuous traffic of at least threshold x window/(2*max)
        // seconds, REFUSAL_INSERT also replenishes one row per window/(2*max) seconds, so clustered
        // expiry cannot empty the window. Before that the window can briefly hold fewer than
        // threshold rows (crates/threat/DOX.md, refusal budget).
        "captcha_needed" => Some((
            config.tarpit_window_mins.max(1).saturating_mul(60),
            i64::from(config.tarpit_threshold.max(29)) + 1,
        )),
        // Telemetry only: no counter reads these.
        "rate_limited" | "lockout" | "spray_detected" | "geo_blocked" | "threat_blocked" => {
            Some((60, 1))
        }
        _ => None,
    }
}

/// One bounded refusal row. Written while the source has fewer than `$8` rows of this outcome in
/// the last `$7` seconds (auth_attempts_ip_time_idx serves the probe). Replenishment: a
/// `captcha_needed` row is also written when the source has no `captcha_needed` row in the last
/// `$7 / (2 * $8)` seconds. Under continuous traffic of at least threshold × gap seconds (threshold
/// = tarpit_threshold, gap = `$7 / (2 * $8)`) the window keeps a recent row, so clustered expiry
/// cannot empty it. Before that a short burst that expires can leave the window briefly below its
/// threshold (the named dip; crates/threat/DOX.md). The dip closes at request rate: once the window
/// holds fewer than `$8` rows, the budget branch writes one row per refused request.
/// Bound per source and instance: at most `$8` + P rows from the budget branch plus at most P rows
/// per replenishment gap of `$7 / (2 * $8)` seconds, i.e. at most `$8 + P * (2 * $8 + 1)`
/// captcha_needed rows per window under fully concurrent bursts (P = request-pool size);
/// sequential traffic stays at most `3 * $8 + 1`. Telemetry outcomes get no
/// replenishment: at most one row per window.
/// The probe relies on auth_attempts_admin_read (V064, USING true): if the native-RLS flip
/// narrows SELECT for this credential, the probe sees 0 rows and the budget silently turns
/// off. Keep this statement on a credential that can read.
pub const REFUSAL_INSERT: &str = "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint) SELECT $1::inet,$2,$3,$4,$5,$6 WHERE ((SELECT count(*) FROM (SELECT 1 FROM auth_attempts WHERE source_ip=$1::inet AND outcome=$4 AND occurred_at>now()-make_interval(secs=>$7::float8) LIMIT $8) AS seen)<$8) OR ($4='captcha_needed' AND NOT EXISTS (SELECT 1 FROM auth_attempts WHERE source_ip=$1::inet AND outcome=$4 AND occurred_at>now()-make_interval(secs=>$7::float8/(2*$8))))";

/// Decode one `lockout_check` row (#367). No row or a NULL `locked` is an
/// error (fail closed). An unreadable remainder keeps the account locked.
fn lockout_from(row: Option<(Option<bool>, Option<f64>)>) -> Result<Option<f64>, ()> {
    match row {
        None | Some((None, _)) => Err(()),
        Some((Some(false), _)) => Ok(None),
        Some((Some(true), remaining)) => Ok(Some(remaining.unwrap_or(0.).max(0.))),
    }
}

/// Bound the lockout response delay to 15 seconds.
fn lockout_delay(secs: f64) -> Duration {
    Duration::from_secs((secs.max(0.) as u64).min(15))
}

pub fn mask_ip(ip: &str) -> String {
    use std::net::{IpAddr, Ipv6Addr};

    let ip = match ip.parse::<IpAddr>().map(|addr| addr.to_canonical()) {
        Ok(IpAddr::V6(addr)) => {
            let [a, b, c, ..] = addr.segments();
            return Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0).to_string();
        }
        Ok(IpAddr::V4(addr)) => addr.to_string(),
        Err(_) => ip.to_owned(),
    };
    let parts: Vec<_> = ip.split('.').collect();
    if parts.len() == 4 {
        return format!("{}.{}.{}.0", parts[0], parts[1], parts[2]);
    }
    let parts: Vec<_> = ip.split(':').collect();
    if parts.len() > 3 {
        return format!("{}::", parts[..3].join(":"));
    }
    ip
}
/// Longest name stored or keyed verbatim.
pub const MAX_STORED_NAME: usize = 255;

/// Divergences `attempt-username-bounded` and `lockout-key-name-bounded`, every protocol:
/// a name of at most 255 bytes is unchanged; a longer one becomes its first ≤222 bytes,
/// '#', and 32 hex digits of SHA-256 of the whole name (≤255 bytes, distinct per name).
/// users_email_check admits no '#'. Authentication and the CAPTCHA binding keep the whole name.
pub fn bounded_name(name: &str) -> std::borrow::Cow<'_, str> {
    if name.len() <= MAX_STORED_NAME {
        return name.into();
    }
    let digest = Sha256::digest(name.as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("{}#{hex}", prefix(name, MAX_STORED_NAME - 33)).into()
}
pub fn fingerprint(agent: &str, ip: &str) -> String {
    format!("{agent}|{}", mask_ip(ip))
}
/// Longest user agent persisted (divergence `stored-user-agent-capped`).
pub const MAX_STORED_AGENT: usize = 512;
/// The persisted user agent: at most 512 bytes on a char boundary.
pub fn cap_agent(agent: &str) -> &str {
    prefix(agent, MAX_STORED_AGENT)
}
/// The persisted `agent|masked-IP`. `device_hash` keeps hashing the whole `fingerprint`.
pub fn stored_fingerprint(agent: &str, ip: &str) -> String {
    fingerprint(cap_agent(agent), ip)
}
/// The longest prefix of `s` that is at most `max` bytes and ends on a char boundary.
fn prefix(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Config {
    /// Startup configuration. Each binary sets environment/YAML precedence.
    pub fn from_lookup(get: &dyn Fn(&str, &str) -> Option<String>) -> Result<Self, String> {
        let mut c = Self::default();
        for (env, path, key) in [
            ("THREAT_FEED_ENABLED", "threat_feed.enabled", "threat_feed"),
            ("GEO_BLOCK_ENABLED", "geo_block.enabled", "geo_block"),
            (
                "SPRAY_DETECT_ENABLED",
                "spray_detect.enabled",
                "spray_detect",
            ),
            ("CAPTCHA_ENABLED", "captcha.enabled", "captcha"),
            ("TARPIT_ENABLED", "tarpit.enabled", "tarpit"),
        ] {
            let enabled = match get(env, path).as_deref() {
                None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
                Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                Some(_) => return Err(format!("invalid {env}")),
            };
            c.overrides.insert(format!("feature.{key}"), enabled);
        }
        let number = |env: &str, path: &str, default: i32, max: i32| -> Result<i32, String> {
            let n = get(env, path).map_or(Ok(default), |v| {
                v.parse().map_err(|_| format!("invalid {env}"))
            })?;
            if n <= 0 || n > max {
                return Err(format!("invalid {env}"));
            }
            Ok(n)
        };
        c.spray_window_secs = number(
            "THREAT_SPRAY_WINDOW_SECS",
            "threat.spray_window_secs",
            300,
            2592000,
        )?;
        c.spray_max_users = number(
            "THREAT_SPRAY_MAX_USERS",
            "threat.spray_max_users",
            5,
            1000000,
        )?;
        c.spray_lockout_mins = number(
            "THREAT_SPRAY_LOCKOUT_MINS",
            "threat.spray_lockout_mins",
            30,
            43200,
        )?;
        c.captcha_window_mins = number(
            "THREAT_CAPTCHA_WINDOW_MINS",
            "threat.captcha_window_mins",
            5,
            43200,
        )?;
        c.captcha_threshold = number(
            "THREAT_CAPTCHA_THRESHOLD",
            "threat.captcha_threshold",
            3,
            100000,
        )?;
        c.tarpit_window_mins = number(
            "THREAT_TARPIT_WINDOW_MINS",
            "threat.tarpit_window_mins",
            15,
            43200,
        )?;
        c.tarpit_threshold = number(
            "THREAT_TARPIT_THRESHOLD",
            "threat.tarpit_threshold",
            3,
            100000,
        )?;
        c.rate_limit_per_min = number(
            "THREAT_RATE_LIMIT_PER_MIN",
            "threat.rate_limit_per_min",
            20,
            1000000,
        )?;
        c.block_countries = get("GEO_BLOCK_COUNTRIES", "geo.block_countries")
            .unwrap_or_default()
            .split(',')
            .map(|v| v.trim().to_uppercase())
            .filter(|v| !v.is_empty())
            .collect();
        c.captcha_secret = get("CAPTCHA_SECRET", "captcha.secret")
            .unwrap_or_default()
            .into_bytes();
        Ok(c)
    }
}

fn client_type<'a>(protocol: &'a str, agent: &str, post: bool) -> &'a str {
    match protocol {
        "imap" | "smtp" if post => "legacy",
        "imap" | "smtp" | "caldav" => protocol,
        "carddav" => "caldav",
        "http" => {
            let agent = agent.to_lowercase();
            if agent.contains("mozilla")
                && ["mobile", "iphone", "android"]
                    .iter()
                    .any(|v| agent.contains(v))
            {
                "mobile"
            } else {
                "web"
            }
        }
        _ => "web",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threat_toggle_settings_require_explicit_booleans() {
        let defaults = Config::from_lookup(&|_, _| None).unwrap();
        for (env, key) in [
            ("THREAT_FEED_ENABLED", "feature.threat_feed"),
            ("GEO_BLOCK_ENABLED", "feature.geo_block"),
            ("SPRAY_DETECT_ENABLED", "feature.spray_detect"),
            ("CAPTCHA_ENABLED", "feature.captcha"),
            ("TARPIT_ENABLED", "feature.tarpit"),
        ] {
            assert!(defaults.overrides[key]);
            let parse = |value: &str| {
                Config::from_lookup(&|name, _| (name == env).then(|| value.to_owned()))
            };
            for invalid in ["", "treu", "false ", "2"] {
                assert_eq!(parse(invalid).err(), Some(format!("invalid {env}")));
            }
            for value in ["1", "t", "T", "true", "TRUE", "True"] {
                assert!(parse(value).unwrap().overrides[key]);
            }
            for value in ["0", "f", "F", "false", "FALSE", "False"] {
                assert!(!parse(value).unwrap().overrides[key]);
            }
        }
    }

    #[test]
    fn ipv6_spellings_share_rate_and_lockout_keys() {
        let gate = gate();
        let mut peer = meta("alice@example.test");
        peer.source_ip = "2001:db8::7".into();
        let keys = gate.keys(&peer);
        let rate = gate.rate_key(&peer);
        assert_eq!(rate, "auth:ldap:2001:db8::7");
        assert_eq!(keys[0], "ip:2001:db8::7");
        assert_eq!(keys[2], "ip_user:2001:db8::7:alice@example.test");

        peer.source_ip = "2001:0DB8:0:0:0:0:0:0007".into();
        assert_eq!(gate.rate_key(&peer), rate);
        assert_eq!(gate.check_keys(&peer), keys);
        peer.username.clear();
        assert_eq!(gate.check_keys(&peer), keys[..1]);

        peer.source_ip = "2001:db8::8".into();
        assert_ne!(gate.rate_key(&peer), rate);
        assert_ne!(gate.check_keys(&peer)[0], keys[0]);
    }

    #[test]
    fn mapped_ipv4_shares_rate_and_lockout_keys_with_ipv4() {
        let gate = gate();
        let mut peer = meta("alice@example.test");
        peer.source_ip = "192.0.2.1".into();
        let keys = gate.keys(&peer);
        for protocol in ["imap", "smtp", "ldap"] {
            peer.protocol = protocol.into();
            let rate = gate.rate_key(&peer);
            assert_eq!(rate, format!("auth:{protocol}:192.0.2.1"));
            for ip in ["::ffff:192.0.2.1", "::ffff:c000:201"] {
                let mut mapped = peer.clone();
                mapped.source_ip = ip.into();
                assert_eq!(gate.rate_key(&mapped), rate);
                assert_eq!(gate.check_keys(&mapped), keys);
                mapped.username.clear();
                assert_eq!(gate.check_keys(&mapped), keys[..1]);
            }
        }
    }

    #[test]
    fn lockout_keys_bound_long_names_and_keep_short_ones() {
        let gate = gate();
        let long = meta(&"A".repeat(4096));
        let keys = gate.keys(&long);
        for key in &keys {
            assert!(
                key.len() <= "ip_user:198.51.100.7:".len() + MAX_STORED_NAME,
                "{}",
                key.len()
            );
        }
        assert_eq!(keys[1], format!("user:{}", bounded_name(&"a".repeat(4096))));
        assert_eq!(gate.keys(&meta("Alice@X.test"))[1], "user:alice@x.test");
        assert_eq!(gate.check_keys(&long), keys);
    }

    #[test]
    fn stored_names_are_bounded_and_distinct() {
        let first = format!("{}x", "a".repeat(299));
        let second = format!("{}y", "a".repeat(299));
        assert_ne!(bounded_name(&first), bounded_name(&second));
        for input in [
            "a".repeat(256),
            "a".repeat(300),
            "a".repeat(4096),
            "a".repeat(1 << 20),
            "é".repeat(200),
        ] {
            let out = bounded_name(&input).into_owned();
            assert!(out.len() <= MAX_STORED_NAME, "{}", out.len());
            let hash_at = out.find('#').expect("bounded form has '#'");
            assert!(hash_at <= 222, "{hash_at}");
            let hex = &out[hash_at + 1..];
            assert_eq!(hex.len(), 32);
            assert!(hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        assert_eq!(bounded_name(&"a".repeat(255)).into_owned(), "a".repeat(255));
    }

    #[test]
    fn bounded_forms_never_look_like_an_account_and_alias_is_pinned() {
        let long = "a".repeat(300);
        let bounded = bounded_name(&long).into_owned();
        // users_email_check admits only [A-Za-z0-9._%+-] in the local part.
        assert!(bounded
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || "._%+-".contains(c))));
        assert_eq!(bounded_name(&bounded).into_owned(), bounded);
        assert_eq!(
            gate().keys(&meta(&bounded))[1],
            gate().keys(&meta(&long))[1]
        );
    }

    #[test]
    fn lowering_before_bounding_keeps_check_escalate_and_clear_on_one_key() {
        let raw = "Ⱥ".repeat(127);
        assert_eq!(raw.len(), 254);
        let gate = gate();
        let m = meta(&raw);
        let keys = gate.keys(&m);
        assert_eq!(keys[1], format!("user:{}", bounded_name(&"ⱥ".repeat(127))));
        assert_eq!(gate.check_keys(&m), keys);
    }

    #[test]
    fn fingerprints_mask_ipv6_segments_across_zero_compression() {
        for ip in ["2001:db8::1", "2001:db8:0:1::2", "2001:db8:0:0:0:0:0:3"] {
            assert_eq!(stored_fingerprint("Browser", ip), "Browser|2001:db8::");
        }
        assert_eq!(mask_ip("2001:db8:1::3"), "2001:db8:1::");
        assert_eq!(mask_ip("::ffff:192.0.2.7"), "192.0.2.0");
    }

    #[test]
    fn stored_fingerprint_caps_the_agent_not_the_device_identity() {
        let long = format!("a{}", "é".repeat(400));
        let capped = cap_agent(&long);
        assert_eq!(capped.len(), 511);
        assert!(capped.len() <= MAX_STORED_AGENT);
        let stored = stored_fingerprint(&long, "198.51.100.7");
        let agent_part = stored.strip_suffix("|198.51.100.0").unwrap();
        assert_eq!(agent_part, capped);
        assert!(agent_part.len() <= MAX_STORED_AGENT);
        assert!(fingerprint(&long, "198.51.100.7").contains(&long));
        let short = "Mozilla/5.0 (X11; Linux x86_64) test";
        assert_eq!(
            stored_fingerprint(short, "198.51.100.7"),
            fingerprint(short, "198.51.100.7")
        );
    }

    #[test]
    fn lockout_row_decoding_fails_closed() {
        assert_eq!(lockout_from(None), Err(()));
        assert_eq!(lockout_from(Some((None, Some(5.)))), Err(()));
        assert_eq!(lockout_from(Some((Some(false), Some(5.)))), Ok(None));
        assert_eq!(lockout_from(Some((Some(true), None))), Ok(Some(0.)));
        assert_eq!(lockout_from(Some((Some(true), Some(-3.)))), Ok(Some(0.)));
        assert_eq!(lockout_from(Some((Some(true), Some(90.)))), Ok(Some(90.)));
    }

    #[test]
    fn lockout_delay_is_bounded_to_fifteen_seconds() {
        assert_eq!(lockout_delay(0.), Duration::ZERO);
        assert_eq!(lockout_delay(3.9), Duration::from_secs(3));
        assert_eq!(lockout_delay(900.), Duration::from_secs(15));
        assert_eq!(lockout_delay(-1.), Duration::ZERO);
        assert_eq!(lockout_delay(f64::NAN), Duration::ZERO);
    }

    /// Port 1 refuses at once: these paths need no database.
    fn unreachable_app() -> AppPool {
        AppPool::from_dsn_with(
            "host=127.0.0.1 port=1 user=gate dbname=gate",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(100),
                create: Duration::from_millis(500),
                statement: Duration::from_millis(500),
            },
        )
        .unwrap()
    }

    fn unreachable_worker() -> WorkerPool {
        WorkerPool::from_dsn_with(
            "host=127.0.0.1 port=1 user=gate dbname=gate",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(100),
                create: Duration::from_millis(500),
                statement: Duration::from_millis(500),
            },
        )
        .unwrap()
    }

    /// Built without `load`, so the boot probe is not involved; all toggles off.
    fn gate() -> Gate {
        let mut config = Config::default();
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
            "rate_limit",
            "conditional_access",
        ] {
            config.overrides.insert(format!("feature.{key}"), false);
        }
        let pool = unreachable_app();
        Gate {
            engine: Engine::new(pool.clone()),
            pool,
            worker: WorkerPools {
                check: unreachable_worker(),
                record: unreachable_worker(),
            },
            config,
            flags: Default::default(),
            geo: None,
        }
    }

    fn meta(username: &str) -> ConnectionMeta {
        ConnectionMeta {
            source_ip: "198.51.100.7".into(),
            username: username.into(),
            protocol: "ldap".into(),
            ..Default::default()
        }
    }

    #[test]
    fn refusal_budget_bounds_rows_without_starving_the_tarpit() {
        let default = Config::default();
        assert_eq!(refusal_budget("captcha_needed", &default), Some((900, 30)));
        let high = Config {
            tarpit_threshold: 100,
            ..Config::default()
        };
        assert_eq!(refusal_budget("captcha_needed", &high), Some((900, 101)));
        for config in [&default, &high] {
            let (window, max) = refusal_budget("captcha_needed", config).unwrap();
            // A full budget of max-1 rows still meets the threshold with the delay at its
            // 15 s cap; replenishment (REFUSAL_INSERT) only adds rows on top of that.
            assert!(max > i64::from(config.tarpit_threshold));
            assert!(500 * (max - 1) + 500 >= 15_000);
            assert!(window > 0);
        }
        for outcome in [
            "rate_limited",
            "lockout",
            "spray_detected",
            "geo_blocked",
            "threat_blocked",
        ] {
            assert_eq!(
                refusal_budget(outcome, &default),
                Some((60, 1)),
                "{outcome}"
            );
        }
        for outcome in [
            "tarpit_applied",
            "ip_blocked",
            "conditional_access_blocked",
            "lockout_unavailable",
            "success",
            "failure",
        ] {
            assert_eq!(refusal_budget(outcome, &default), None, "{outcome}");
        }
        let long = Config {
            tarpit_window_mins: 43_200,
            ..Config::default()
        };
        assert_eq!(
            refusal_budget("captcha_needed", &long),
            Some((2_592_000, 30))
        );
        for minutes in [0, -5] {
            let clamped = Config {
                tarpit_window_mins: minutes,
                ..Config::default()
            };
            assert_eq!(refusal_budget("captcha_needed", &clamped), Some((60, 30)));
        }
    }

    #[tokio::test]
    async fn refusal_with_unavailable_pool_is_bounded_and_skips_unlisted_outcomes() {
        let gate = gate();
        let m = meta("alice");
        // Pool faults are best-effort, as in `attempt`: the call returns with no row.
        gate.refusal(&m, "captcha_needed").await;
        // Outside the outcome CHECK the budget is None, so `refusal` returns before any checkout.
        assert_eq!(refusal_budget("lockout_unavailable", &gate.config), None);
        gate.refusal(&m, "lockout_unavailable").await;
    }

    #[tokio::test]
    async fn unavailable_request_pool_rejects_instead_of_skipping_ip_rules() {
        for user in ["", "alice@example.test"] {
            let decision =
                tokio::time::timeout(Duration::from_secs(5), gate().decide(&meta(user), true))
                    .await
                    .expect("ip rule check is bounded");
            assert_eq!(decision.action, ThreatAction::Reject);
            assert_eq!(decision.reason, "ip_rules_unavailable");
        }
    }

    #[tokio::test]
    async fn record_with_unavailable_pools_is_bounded_best_effort() {
        let gate = gate();
        for success in [false, true] {
            tokio::time::timeout(
                Duration::from_secs(5),
                gate.record(&meta("alice@example.test"), success, 0),
            )
            .await
            .expect("record stays bounded");
        }
    }

    #[tokio::test]
    async fn shared_ip_rule_helper_reports_unanswered_lookups() {
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            ip_rule_blocked(&unreachable_app(), "198.51.100.7"),
        )
        .await
        .expect("ip rule lookup is bounded");
        assert_eq!(answer, Err(()));
    }

    /// #349: auth's dynamic credential mount reads these six; a failed
    /// authoritative reload must switch HTTP admission on, never leave it off.
    #[tokio::test]
    async fn failed_reload_turns_every_http_admission_control_on() {
        let mut gate = gate();
        gate.config.overrides.clear();
        assert!(gate.reload_flags().await.is_err());
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
            "rate_limit",
        ] {
            assert!(gate.enabled(&format!("feature.{key}")), "{key}");
        }
    }

    #[test]
    fn lockout_check_keys_fall_back_to_the_ip_key() {
        let gate = gate();
        assert_eq!(
            gate.check_keys(&meta("")),
            vec!["ip:198.51.100.7".to_owned()]
        );
        assert_eq!(gate.check_keys(&meta("a@example.test")).len(), 3);
    }

    /// An HTTP request without a username still pays the lockout check (#349),
    /// so an unreachable worker pool rejects it. Protocol listeners skip this case.
    #[tokio::test]
    async fn http_without_username_still_checks_the_ip_lock() {
        // The request pool must be reachable so the ip-rule check passes and the
        // no-username lockout branch is the one that rejects.
        let Some(dsn) = std::env::var("TEST_DB_DSN").ok().filter(|v| !v.is_empty()) else {
            assert!(
                std::env::var("REQUIRE_DB").unwrap_or_default().is_empty(),
                "TEST_DB_DSN (REQUIRE_DB lane)"
            );
            eprintln!("THREAT-DB-SKIP (reason=no-dsn) test=http_without_username_still_checks_the_ip_lock");
            return;
        };
        let mut http = meta("");
        http.protocol = "http".into();
        let gate = Gate {
            pool: AppPool::from_dsn(&dsn, 1).unwrap(),
            ..gate()
        };
        let decision = tokio::time::timeout(Duration::from_secs(10), gate.decide(&http, true))
            .await
            .expect("bounded");
        assert_eq!(decision.action, ThreatAction::Reject);
        assert_eq!(decision.reason, "lockout_unavailable");
    }

    #[test]
    fn rate_limited_log_throttles_bursts_and_reports_suppressed_count() {
        let log = RateLimitedLog::new(5_000);
        assert_eq!(log.try_emit_at(0), Some(0));
        assert_eq!(log.try_emit_at(100), None);
        assert_eq!(log.try_emit_at(4_999), None);
        assert_eq!(log.try_emit_at(5_000), Some(2));
        assert_eq!(log.try_emit_at(10_000), Some(0));
    }

    #[test]
    fn rate_limited_log_preserves_counts_and_throttles_after_write_failure() {
        let log = RateLimitedLog::new(5_000);
        let mut full: &mut [u8] = &mut [];
        let mut out = Vec::new();
        log.emit_at(0, &mut full, "rate limit unavailable", "timeout");
        log.emit_at(1, &mut out, "rate limit unavailable", "timeout");
        log.emit_at(5_000, &mut full, "rate limit unavailable", "timeout");
        log.emit_at(9_999, &mut out, "rate limit unavailable", "timeout");
        assert!(out.is_empty());
        log.emit_at(10_000, &mut out, "rate limit unavailable", "timeout");
        assert_eq!(
            out.as_slice(),
            b"threat gate: rate limit unavailable (sqlstate=timeout, suppressed=4)\n"
        );
        assert_eq!(log.try_emit_at(15_000), Some(0));
    }
}
