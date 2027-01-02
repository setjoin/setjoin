//! Pre-listener server initialization, preserving frozen Go's refusal classes
//! while enforcing Wave 1.9 (#547) Release N+1 unconditional fail-closed
//! least-privilege `FORCE RLS` posture.
#![forbid(unsafe_code)]

use setjoin_pg::rls_preflight::{inspect_rls_posture_app_pool, DsnRoleSummary, PostureContext};
pub use setjoin_pg::rls_preflight::{BootPosture, EnforcementMode};
use setjoin_pg::{boot::MonthlyPartitions, AppPool, WorkerPool};
use std::ffi::OsString;
pub mod gated_services_boot;
pub mod geoip;
mod host_config;
mod internal_path;
pub mod notify_drain;
mod secrets;
mod startup_guard;
mod storage;
pub mod subsystems;
mod upgrade;

pub use host_config::HostConfig;
pub use internal_path::{AuthPath, INTERNAL_ONLY_AUTH_PATHS};
pub use subsystems::Subsystems;

/// A refused boot always exits non-zero (exit 1 after #297). Keeps the process
/// exit code beside the logged error message.
#[derive(Debug)]
pub struct Refusal {
    pub exit_code: u8,
    pub message: String,
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Refusal {}

fn log(level: &str, message: &str) {
    eprintln!("{}", serde_json::json!({"level":level,"msg":message}));
}
fn refuse(exit_code: u8, message: &str) -> Refusal {
    log("ERROR", message);
    Refusal {
        exit_code,
        message: message.into(),
    }
}
fn refuse_detail(exit_code: u8, message: &str, error: &str) -> Refusal {
    eprintln!(
        "{}",
        serde_json::json!({"level":"ERROR","msg":message,"error":error})
    );
    Refusal {
        exit_code,
        message: message.into(),
    }
}

/// Stage B boot. Only a completely absent database configuration permits bare startup.
pub async fn run() -> Result<BootPosture, Refusal> {
    setjoin_tls::install_default_provider();
    let Some(database) = startup_guard::from_env().map_err(|message| refuse(1, message))? else {
        return Ok(BootPosture::bare());
    };
    run_database(
        Subsystems::ALL,
        true,
        &database.app,
        Some(&database.worker),
        None,
        database.roles,
    )
    .await
}

/// Production setjoind preflight. Check the installed environment before even
/// a bare boot. Empty and non-Unicode owner settings are forbidden too.
pub async fn run_for_runtime_subsystems(subsystems: Subsystems) -> Result<BootPosture, Refusal> {
    if std::env::var_os("DB_OWNER_DSN").is_some() {
        return Err(refuse(1, "DB_OWNER_DSN must be absent from runtime units"));
    }
    boot_subsystems(subsystems, true, None).await
}

/// Legacy library preflight for in-process callers with explicit owner fixtures.
/// Production setjoind must use [run_for_runtime_subsystems].
///
/// - `secrets::bootstrap` runs ONLY when `subsystems.auth` is enabled.
/// - Only workers run startup recovery and optional explicit-owner partition DDL.
/// - Object storage / WORM checks run when workers or HTTP are enabled.
/// - The complete schema and generation must match before any listener binds.
///   The boolean controls only the switch registry in observe mode.
pub async fn run_for_subsystems(
    subsystems: Subsystems,
    strict_registry: bool,
) -> Result<BootPosture, Refusal> {
    let owner = database_setting("DB_OWNER_DSN")?;
    boot_subsystems(subsystems, strict_registry, owner.as_deref()).await
}

async fn boot_subsystems(
    subsystems: Subsystems,
    strict_registry: bool,
    owner: Option<&str>,
) -> Result<BootPosture, Refusal> {
    setjoin_tls::install_default_provider();
    if subsystems.is_empty() {
        return Err(refuse(1, "at least one subsystem must be enabled"));
    }
    let Some(app) = database_setting("DB_DSN")? else {
        return Ok(BootPosture::bare());
    };
    let worker = database_setting("DB_WORKER_DSN")?;
    // A missing worker must trigger the shared-role RLS diagnostic. Never use
    // the request credential to construct a worker or owner connection.
    let roles =
        DsnRoleSummary::from_dsns(Some(&app), Some(worker.as_deref().unwrap_or(&app)), owner);
    run_database(
        subsystems,
        strict_registry,
        &app,
        worker.as_deref(),
        owner,
        roles,
    )
    .await
}

fn database_setting(key: &str) -> Result<Option<String>, Refusal> {
    std::env::var_os(key)
        .filter(|s| !s.is_empty())
        .map(|s| s.into_string())
        .transpose()
        .map_err(|_| refuse(1, "runtime database settings must be valid UTF-8"))
}

async fn run_database(
    subsystems: Subsystems,
    strict_registry: bool,
    app: &str,
    worker_dsn: Option<&str>,
    owner_dsn: Option<&str>,
    roles: DsnRoleSummary,
) -> Result<BootPosture, Refusal> {
    let encryption = database_setting("DB_ENCRYPTION_KEY")?.unwrap_or_default();
    let audit_hmac = database_setting("AUDIT_HMAC_KEY")?.unwrap_or_default();
    if subsystems.auth || subsystems.workers {
        // An undecodable keyring setting must not select the upgrade fallback.
        for name in host_config::IDENTITY_SECRET_ENV_KEYS {
            let _ = database_setting(name)?;
        }
    }
    let config_path = if subsystems.auth {
        std::env::var_os("CONFIG_PATH")
            .map(OsString::into_string)
            .transpose()
            .map_err(|_| refuse(1, "CONFIG_PATH must be valid UTF-8"))?
    } else {
        None
    };
    if subsystems.http || subsystems.auth || subsystems.protocols {
        let configured = std::env::var_os("GEOIP_DB_PATH").unwrap_or_default();
        let path = if configured.is_empty() {
            std::path::Path::new("/var/lib/setjoin/geoip.mmdb")
        } else {
            std::path::Path::new(&configured)
        };
        let pin = std::env::var_os("GEOIP_DB_SHA256").unwrap_or_default();
        if let Some(pin) = pin.to_str() {
            let _ = geoip::ensure(
                path,
                configured.is_empty(),
                pin,
                &std::env::var("GEO_BLOCK_COUNTRIES").unwrap_or_default(),
            )
            .await;
        } else {
            log(
                "ERROR",
                "geoip: invalid GEOIP_DB_SHA256 — country resolution NOT armed",
            );
        }
    }
    let db = AppPool::from_dsn(app, 1)
        .map_err(|_| refuse(1, "database pool failed"))?
        .with_audit_keys(encryption.clone(), audit_hmac.clone());
    db.run_autocommit_query("SELECT 1", &[])
        .await
        .map_err(|_| refuse(1, "database pool failed"))?;
    let worker = if let (true, Some(dsn)) = (subsystems.workers, worker_dsn) {
        let pool = WorkerPool::from_dsn(dsn, 1)
            .map_err(|_| refuse(1, "worker database pool failed"))?
            .with_audit_keys(encryption, audit_hmac);
        pool.run_autocommit_query("SELECT 1", &[])
            .await
            .map_err(|_| refuse(1, "worker database pool failed"))?;
        Some(pool)
    } else {
        None
    };
    let owner = match (subsystems.workers, owner_dsn) {
        (true, Some(dsn)) => Some(
            MonthlyPartitions::connect(dsn)
                .await
                .map_err(|_| refuse(1, "owner database pool failed"))?,
        ),
        _ => None,
    };
    const PROBE_ERROR: &str = "schema-version probe failed — cannot verify the database schema";
    let rows = match db
        .run_public_read_pipelined(setjoin_schema::SCHEMA_LEDGER_SQL, &[])
        .await
    {
        Ok(rows) => rows,
        Err(error) if error.sqlstate.as_deref() == Some("42P01") => Vec::new(),
        Err(_) => return Err(refuse(1, PROBE_ERROR)),
    };
    let versions = rows
        .iter()
        .map(|row| row.try_get::<_, i32>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| refuse(1, PROBE_ERROR))?;
    let marker = rows
        .first()
        .map(|row| row.try_get::<_, Option<&str>>(1))
        .transpose()
        .map_err(|_| refuse(1, PROBE_ERROR))?
        .flatten();
    startup_guard::verify_schema(&versions, marker).map_err(|message| refuse(1, message))?;
    log("INFO", "database schema version verified");
    let store = if subsystems.workers || subsystems.http {
        let (mode, raw_days) =
            worm_settings(std::env::vars_os()).map_err(|message| refuse(1, message))?;
        Some((
            storage::Store::from_env()
                .map_err(|_| refuse(1, "object storage client init failed"))?,
            mode,
            raw_days,
        ))
    } else {
        None
    };
    let boot_posture = assert_rls(&db, roles)
        .await
        .map_err(|_| refuse(1, "native-RLS boot check FAILED — refusing to start"))?;
    if let Some(owner) = owner {
        if owner.ensure().await.is_err() {
            log(
                "ERROR",
                concat!(
                    "startup: create_monthly_partitions failed — audit/auth inserts ",
                    "will hard-fail once a month boundary passes without its partition"
                ),
            );
            return Err(refuse(
                1,
                "monthly partition ensure failed — refusing to start",
            ));
        }
        log(
            "INFO",
            "monthly partitions ready (current + next month, catalog-derived)",
        );
    } else if subsystems.workers {
        log(
            "INFO",
            "monthly partition ensure skipped (owned by maintenance timer per DEPLOY-004)",
        );
    }
    if let Some(worker) = &worker {
        let recovered = worker_query(worker, "SELECT startup_recovery()::text", &[])
            .await
            .map_err(|_| refuse(1, "database startup recovery failed — refusing to start"))?;
        log("INFO", "database startup recovery completed");
        report(worker, &recovered[0].get::<_, String>(0)).await;
    }
    if let Some((store, mode, raw_days)) = store {
        if !mode.is_empty() {
            store
                .ensure_worm_bucket()
                .await
                .map_err(|_| refuse(1, "WORM bucket bootstrap failed — refusing to start"))?;
        }
        if store.abort_stale().await.is_err() {
            log("WARN", "startup: stale multipart abort encountered errors");
        }
        store.ping(&db, !mode.is_empty()).await;
        let days = if mode.is_empty() {
            2557
        } else {
            parse_worm_retention_days(raw_days.as_deref())
                .map_err(|_| refuse(1, "invalid WORM_RETENTION_DAYS — refusing to start"))?
        };
        store
            .init_worm(&mode, days)
            .await
            .map_err(|error| Refusal {
                exit_code: 1,
                message: error,
            })?;
    }
    let generated_db_key = if subsystems.auth {
        let path = config_path
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/etc/mail/config.env".into());
        secrets::bootstrap(std::path::Path::new(&path))
            .map_err(|_| refuse(1, "secret bootstrap failed"))?
    } else {
        None
    };
    let reg_rows = db
        .run_public_read_pipelined(
            "SELECT s.mode, s.registry_digest, count(*) FILTER (WHERE public.feature_registry_classify(ft.key) = 'unknown') FROM public.feature_toggle_registry_state s LEFT JOIN public.feature_toggles ft ON true WHERE s.singleton GROUP BY s.mode, s.registry_digest",
            &[],
        )
        .await
        .map_err(|error| refuse_detail(1, "toggle init failed", &error.message))?;
    let Some(reg_row) = reg_rows.first() else {
        return Err(refuse_detail(
            1,
            "toggle init failed",
            "toggle registry state missing or invalid",
        ));
    };
    let reg_mode: String = reg_row.get(0);
    let live_digest: String = reg_row.get(1);
    let unknown_rows: i64 = reg_row.get(2);
    let compiled_digest = compiled_registry_digest();
    verify_registry_state(
        &reg_mode,
        &live_digest,
        unknown_rows,
        &compiled_digest,
        strict_registry,
    )?;

    let flags = db.run_public_read_pipelined("SELECT ft.key, ft.enabled, s.mode FROM feature_toggle_registry_state s LEFT JOIN feature_toggles ft ON true WHERE s.singleton ORDER BY ft.key", &[]).await
        .map_err(|error| refuse_detail(1,"toggle init failed", &error.message))?;
    if !flags
        .first()
        .is_some_and(|row| matches!(row.get::<_, String>(2).as_str(), "observe" | "enforce"))
    {
        return Err(refuse_detail(
            1,
            "toggle init failed",
            "toggle registry state missing or invalid",
        ));
    }
    for key in [
        "feature.conditional_access",
        "feature.device_trust_enforcement",
        "feature.device_lockdown",
        "dengbao.sod_mode",
        "feature.token_binding",
        "feature.user_risk",
        "feature.smime_verify",
    ] {
        if !flags
            .iter()
            .any(|row| row.get::<_, Option<String>>(0).as_deref() == Some(key))
        {
            return Err(refuse_detail(1, "security toggle seed check failed", key));
        }
    }
    if subsystems.auth || subsystems.workers {
        let upgraded = upgrade::run(&db, generated_db_key.as_deref().map(String::as_str))
            .await
            .map_err(|_| refuse(1, "identity connector secret startup validation failed"))?;
        if upgraded > 0 {
            log(
                "INFO",
                "legacy identity connector secrets encrypted at rest",
            );
        }
    }
    log("INFO", "server boot checks completed");
    Ok(boot_posture)
}

fn compiled_registry_digest() -> String {
    let payload = setjoin_schema::feature_registry::registry_digest_payload();
    let digest = ring::digest::digest(&ring::digest::SHA256, payload.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn verify_registry_state(
    mode: &str,
    live_digest: &str,
    unknown_rows: i64,
    compiled_digest: &str,
    strict_registry: bool,
) -> Result<(), Refusal> {
    if !matches!(mode, "observe" | "enforce") {
        return Err(refuse_detail(
            1,
            "toggle init failed",
            "toggle registry state missing or invalid",
        ));
    }
    // Observe permits inventory and repair. A production boot still needs a clean registry.
    if (strict_registry || mode == "enforce")
        && (live_digest != compiled_digest || unknown_rows != 0)
    {
        return Err(refuse_detail(
            1,
            "toggle init failed",
            "toggle registry digest mismatch or unknown rows",
        ));
    }
    Ok(())
}

async fn report(db: &WorkerPool, result: &str) {
    use setjoin_pg::Type;
    #[derive(serde::Deserialize, Default)]
    #[serde(default)]
    struct Summary {
        reset_outbound_queue: i64,
        repaired_folder_counts: i64,
        recovered_at: String,
    }
    let Ok(summary) = serde_json::from_str::<Summary>(result) else {
        log("WARN", "startup recovery report: failed to parse result");
        return;
    };
    if summary.reset_outbound_queue == 0 && summary.repaired_folder_counts == 0 {
        return;
    }
    let admin = db.run_read_only_pipelined(None, None, "SELECT u.id, mb.id, u.email FROM users u JOIN mailboxes mb ON mb.user_id=u.id AND mb.is_primary=TRUE WHERE u.is_local_admin=TRUE AND u.enabled=TRUE ORDER BY u.id LIMIT 1", &[]).await;
    let Ok(admin) = admin else {
        log("WARN", "startup recovery report: no admin user found");
        return;
    };
    let Some(admin) = admin.first() else {
        log("WARN", "startup recovery report: no admin user found");
        return;
    };
    let (user, mailbox, email) = (
        admin.get::<_, i64>(0),
        admin.get::<_, i64>(1),
        admin.get::<_, String>(2),
    );
    let (reset, repaired, at) = (
        summary.reset_outbound_queue,
        summary.repaired_folder_counts,
        summary.recovered_at,
    );
    let text = format!("Startup recovery detected inconsistent state and performed repairs:\n\n- Reset outbound queue items: {reset}\n- Repaired folder counters: {repaired}\n- Recovered at: {at}\n\nThis usually indicates an unclean shutdown or crash. Please review crash_events for details.\n");
    let html = format!("<p>Startup recovery detected inconsistent state and performed repairs:</p><ul><li>Reset outbound queue items: {reset}</li><li>Repaired folder counters: {repaired}</li><li>Recovered at: {at}</li></ul><p>This usually indicates an unclean shutdown or crash. Please review crash_events for details.</p>");
    let mut random = [0u8; 8];
    use ring::rand::SecureRandom;
    // Go randomID also formats its buffer if entropy fails.
    let _ = ring::rand::SystemRandom::new().fill(&mut random);
    let id = format!(
        "<{}@mailserver>",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let recipients = serde_json::json!([{"email":email}]).to_string();
    let size = text.len() as i64;
    let sent = worker_query(db, "SELECT send($1,$2,$3,$4,$5,$6::text::jsonb,'[]'::jsonb,'[]'::jsonb,$7,'','',$8,$9,$10,false,NULL)", &[
        (&user, Type::INT8), (&mailbox, Type::INT8), (&"internal://startup-report", Type::TEXT), (&id, Type::TEXT), (&email, Type::TEXT),
        (&recipients, Type::TEXT), (&"Mailserver Startup Recovery Report", Type::TEXT), (&text, Type::TEXT), (&html, Type::TEXT), (&size, Type::INT8),
    ]).await;
    if sent.is_err() {
        log("ERROR", "startup recovery report: failed to send email");
    } else {
        log("INFO", "startup recovery report sent");
    }
}

async fn assert_rls(db: &AppPool, dsn_roles: DsnRoleSummary) -> Result<BootPosture, String> {
    let report =
        inspect_rls_posture_app_pool(db, PostureContext::RuntimeApp, Some(dsn_roles)).await?;
    let errors = report.fail_closed_errors();
    if !errors.is_empty() {
        for err in &errors {
            log("ERROR", &format!("native-RLS boot check: {err}"));
        }
        return Err(errors.join("; "));
    }
    log("INFO", "native-RLS boot check: passed");
    Ok(BootPosture::from_report(
        report,
        EnforcementMode::FailClosedReleaseNPlus1,
    ))
}

async fn worker_query(
    pool: &WorkerPool,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    let mut tx = pool.begin_read_write().await?;
    let rows = tx.query(sql, params).await?;
    tx.commit().await?;
    Ok(rows)
}

// Preserve the storage boot path's UTF-8 requirement without env::vars()
// panicking and printing the undecodable environment entry.
fn worm_settings(
    vars: impl Iterator<Item = (OsString, OsString)>,
) -> Result<(String, Option<String>), &'static str> {
    let mut mode = String::new();
    let mut days = None;
    for (name, value) in vars {
        let (Some(name), Ok(value)) = (name.to_str(), value.into_string()) else {
            return Err("startup environment must be valid UTF-8");
        };
        if name.eq_ignore_ascii_case("WORM_MODE") || name.eq_ignore_ascii_case("WORM__MODE") {
            mode = value;
        } else if name.eq_ignore_ascii_case("WORM_RETENTION_DAYS") {
            days = Some(value);
        }
    }
    Ok((mode, days))
}

fn valid_digits_with_underscores(s: &str, allow_leading: bool, pred: fn(u8) -> bool) -> bool {
    let s = if allow_leading {
        s.strip_prefix('_').unwrap_or(s)
    } else {
        s
    };
    let bytes = s.as_bytes();
    let mut saw_digit = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            if i == 0 || i + 1 == bytes.len() || bytes[i - 1] == b'_' || bytes[i + 1] == b'_' {
                return false;
            }
        } else if pred(b) {
            saw_digit = true;
        } else {
            return false;
        }
    }
    saw_digit
}

fn parse_go_hex_float64(s: &str) -> Option<f64> {
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let rest = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))?;
    let p_idx = rest.find(['p', 'P'])?;
    let mant_raw = &rest[..p_idx];
    let exp_raw = &rest[p_idx + 1..];
    let (exp_neg, exp_digits) = if let Some(r) = exp_raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = exp_raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, exp_raw)
    };
    if !valid_digits_with_underscores(exp_digits, false, |b| b.is_ascii_digit()) {
        return None;
    }
    let exp_mag: i32 = exp_digits.replace('_', "").parse().ok()?;
    let exp_p = if exp_neg { -exp_mag } else { exp_mag };
    let (int_hex, frac_hex) = match mant_raw.split_once('.') {
        Some((i, f)) => {
            if !i.is_empty() && !valid_digits_with_underscores(i, true, |b| b.is_ascii_hexdigit()) {
                return None;
            }
            if !f.is_empty() && !valid_digits_with_underscores(f, false, |b| b.is_ascii_hexdigit())
            {
                return None;
            }
            (i, f)
        }
        None => {
            if !valid_digits_with_underscores(mant_raw, true, |b| b.is_ascii_hexdigit()) {
                return None;
            }
            (mant_raw, "")
        }
    };
    let int_clean = int_hex.replace('_', "");
    let frac_clean = frac_hex.replace('_', "");
    if int_clean.is_empty() && frac_clean.is_empty() {
        return None;
    }
    let mut val = 0.0_f64;
    for b in int_clean.bytes() {
        let d = (b as char).to_digit(16)? as f64;
        val = val * 16.0 + d;
    }
    let mut frac_scale = 1.0_f64 / 16.0;
    for b in frac_clean.bytes() {
        let d = (b as char).to_digit(16)? as f64;
        val += d * frac_scale;
        frac_scale /= 16.0;
    }
    let scaled = val * 2.0_f64.powi(exp_p);
    let result = if neg { -scaled } else { scaled };
    result.is_finite().then_some(result)
}

fn parse_go_float64(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
        return parse_go_hex_float64(s);
    }
    let (mantissa, has_exp) = match unsigned.find(['e', 'E']) {
        Some(idx) => {
            let exp_raw = &unsigned[idx + 1..];
            let exp_digits = exp_raw.strip_prefix(['+', '-']).unwrap_or(exp_raw);
            if !valid_digits_with_underscores(exp_digits, false, |b| b.is_ascii_digit()) {
                return None;
            }
            (&unsigned[..idx], true)
        }
        None => (unsigned, false),
    };
    let _ = has_exp;
    match mantissa.split_once('.') {
        Some((int_part, frac_part)) => {
            if int_part.is_empty() && frac_part.is_empty() {
                return None;
            }
            if !int_part.is_empty()
                && !valid_digits_with_underscores(int_part, false, |b| b.is_ascii_digit())
            {
                return None;
            }
            if !frac_part.is_empty()
                && !valid_digits_with_underscores(frac_part, false, |b| b.is_ascii_digit())
            {
                return None;
            }
        }
        None => {
            if !valid_digits_with_underscores(mantissa, false, |b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    let v: f64 = s.replace('_', "").parse().ok()?;
    v.is_finite().then_some(v)
}

fn parse_worm_retention_days(raw: Option<&str>) -> Result<i64, String> {
    let Some(raw_str) = raw else {
        return Ok(2557);
    };
    let s = raw_str.trim();
    if s.is_empty() {
        return Err("WORM_RETENTION_DAYS is explicitly empty".into());
    }
    if let Ok(days) = s.parse::<i64>() {
        return Ok(days);
    }
    let v = parse_go_float64(s).ok_or_else(|| format!("invalid WORM_RETENTION_DAYS: {s:?}"))?;
    if !v.is_finite() || v < (i64::MIN as f64) || v >= 9_223_372_036_854_775_808.0 {
        return Err(format!("invalid WORM_RETENTION_DAYS: {s:?}"));
    }
    Ok(v as i64)
}

#[cfg(test)]
mod tests {
    use super::{compiled_registry_digest, parse_worm_retention_days, verify_registry_state};

    #[tokio::test]
    async fn runtime_refuses_owner_before_bare_or_database_boot() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::process::Command;

        const CASE: &str = "tests::runtime_refuses_owner_before_bare_or_database_boot";
        const CHILD: &str = "SETJOIN_BOOT_OWNER_TEST";
        const MESSAGE: &str = "DB_OWNER_DSN must be absent from runtime units";
        if std::env::var_os(CHILD).is_some() {
            let refusal = super::run_for_runtime_subsystems(super::Subsystems::ALL)
                .await
                .unwrap_err();
            assert_eq!(refusal.exit_code, 1);
            assert_eq!(refusal.message, MESSAGE);
            return;
        }

        for owner in [
            OsString::new(),
            OsString::from(" "),
            OsString::from("user=operator"),
            OsString::from_vec(vec![0xff]),
        ] {
            for with_app in [false, true] {
                let mut child = Command::new(std::env::current_exe().unwrap());
                child
                    .args(["--exact", CASE, "--nocapture"])
                    .env_clear()
                    .env(CHILD, "1")
                    .env("DB_OWNER_DSN", &owner);
                if with_app {
                    child.env("DB_DSN", "postgresql://app@db.example.org:invalid/mail");
                }
                let output = child.output().unwrap();
                assert!(output.status.success());
                let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
                assert_eq!(event, serde_json::json!({"level":"ERROR","msg":MESSAGE}));
            }
        }
    }

    #[test]
    fn compiled_digest_matches_schema_constant() {
        assert_eq!(
            compiled_registry_digest(),
            setjoin_schema::feature_registry::COMPILED_REGISTRY_DIGEST
        );
    }

    #[test]
    fn verify_registry_state_enforces_digest_and_unknown_rows() {
        let d = compiled_registry_digest();
        assert!(verify_registry_state("observe", &d, 0, &d, true).is_ok());
        assert!(verify_registry_state("enforce", &d, 0, &d, true).is_ok());
        assert!(verify_registry_state("observe", "other", 1, &d, false).is_ok());
        assert!(verify_registry_state("observe", "other", 0, &d, true).is_err());
        assert!(verify_registry_state("observe", &d, 1, &d, true).is_err());
        assert!(verify_registry_state("enforce", "other", 0, &d, false).is_err());
        assert!(verify_registry_state("enforce", &d, 1, &d, false).is_err());
        assert!(verify_registry_state("bad", &d, 0, &d, false).is_err());
    }

    #[test]
    fn worm_settings_preserve_alias_order_and_refuse_non_unicode_without_echo() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let vars = [
            ("WORM_MODE".into(), "governance".into()),
            ("worm__mode".into(), "compliance".into()),
            ("worm_retention_days".into(), "2557".into()),
        ];
        assert_eq!(
            super::worm_settings(vars.into_iter()),
            Ok(("compliance".into(), Some("2557".into())))
        );
        let invalid = OsString::from_vec(vec![0xff]);
        for entry in [
            (invalid.clone(), "value".into()),
            ("WORM_MODE".into(), invalid.clone()),
            ("WORM_RETENTION_DAYS".into(), invalid.clone()),
            ("UNRELATED".into(), invalid),
        ] {
            assert_eq!(
                super::worm_settings(std::iter::once(entry)),
                Err("startup environment must be valid UTF-8")
            );
        }
    }

    #[test]
    fn worm_retention_days_matches_koanf_int_and_rejects_malformed() {
        assert_eq!(parse_worm_retention_days(None).unwrap(), 2557);
        assert!(parse_worm_retention_days(Some("")).is_err());
        assert_eq!(parse_worm_retention_days(Some("3650")).unwrap(), 3650);
        assert_eq!(
            parse_worm_retention_days(Some("9007199254740993")).unwrap(),
            9_007_199_254_740_993
        );
        assert_eq!(parse_worm_retention_days(Some("3650.0")).unwrap(), 3650);
        assert_eq!(parse_worm_retention_days(Some("1_000")).unwrap(), 1000);
        assert_eq!(parse_worm_retention_days(Some("0x1p+4")).unwrap(), 16);
        assert!(parse_worm_retention_days(Some("0x10")).is_err());
        assert!(parse_worm_retention_days(Some("bad")).is_err());
        assert!(parse_worm_retention_days(Some("NaN")).is_err());
    }
}
