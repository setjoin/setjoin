//! Platform slice `system-features`, group `health`: the bounded shared health verdict
//! (`GET /admin/health`).
//!
//! Go's `health.Handler.Check`: the latest `health_history` row per check plus every
//! registered live component probe. Caching, token-bucket admission, and evaluation locking
//! are shared with `/health` via `setjoin_static::health::HealthGate` (#295). The ok-to-error
//! alert is raised through an optional [`Alerts`] observer (the gateway's webhook dispatcher),
//! which receives every checked row.
use super::{config::go_f64, done, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::rls_preflight::BootPosture;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Receives the latest `(check_name, status)` rows of an evaluation, in check-name order.
pub type Alerts =
    Arc<dyn Fn(Vec<(String, String)>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// What one evaluation answered, replayed byte for byte while cached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `WriteJSON(status, {"checks":..,"status":..})`.
    Json { status: u16, body: String },
    /// `http.Error(w, "internal error", 500)`.
    Internal,
}

/// One live component probe's outcome (`error` carries `err.Error()`).
pub struct Probe {
    pub name: &'static str,
    pub error: Option<String>,
}

/// A full evaluation. `now` renders the probes' `checked_at`.
pub async fn evaluate(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    probes: &[Probe],
    now: &str,
    alerts: Option<&Alerts>,
) -> Verdict {
    evaluate_with_boot_posture(factory, admin, probes, None, now, alerts).await
}

fn append_boot_posture_checks(
    results: &mut Vec<String>,
    overall: &mut &'static str,
    boot_posture: Option<&BootPosture>,
    now: &str,
) {
    let Some(posture) = boot_posture else {
        return;
    };
    for check in posture.admin_checks() {
        if check.status == "error" {
            *overall = "error";
        } else if check.status == "warn" && *overall != "error" {
            *overall = "warn";
        }
        results.push(format!(
            "{{\"check_name\":{},\"status\":{},\"details\":{},\"checked_at\":{}}}",
            s(check.check_name),
            s(check.status),
            s(&check.details),
            s(now)
        ));
    }
    if posture.public_status() == "error" {
        *overall = "error";
    } else if posture.public_status() == "warn" && *overall != "error" {
        *overall = "warn";
    }
}

/// Full evaluation appending optional redacted startup RLS/PG-version check
/// rows (`db_rls_posture`, `pg_version_cve_2026_14666`, `rls_scope_helpers`).
pub async fn evaluate_with_boot_posture(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    probes: &[Probe],
    boot_posture: Option<&BootPosture>,
    now: &str,
    alerts: Option<&Alerts>,
) -> Verdict {
    let Ok(rows) = factory
        .run_admin_read_contract(admin, &sql::HEALTH_LATEST, &[])
        .await
    else {
        return Verdict::Internal;
    };
    let mut results: Vec<String> = Vec::new();
    let mut checked: Vec<(String, String)> = Vec::new();
    let mut overall = "ok";
    for row in &rows {
        // A row pgx cannot scan (a NULL `details`) ends Go's iteration with the scan error,
        // which `rows.Err()` then reports: the whole verdict is its internal error.
        let (Ok(name), Ok(status), Ok(value), Ok(threshold), Ok(Some(details)), Ok(at)) = (
            row.try_get::<_, String>(0),
            row.try_get::<_, String>(1),
            row.try_get::<_, Option<f64>>(2),
            row.try_get::<_, Option<f64>>(3),
            row.try_get::<_, Option<String>>(4),
            row.try_get::<_, String>(5),
        ) else {
            // Go has already dispatched for the rows before the one it could not scan.
            if let Some(alerts) = alerts {
                alerts(checked).await;
            }
            return Verdict::Internal;
        };
        checked.push((name.clone(), status.clone()));
        if status == "error" {
            overall = "error";
        } else if status == "warn" && overall != "error" {
            overall = "warn";
        }
        let mut item = format!("{{\"check_name\":{},\"status\":{}", s(&name), s(&status));
        if let Some(v) = value {
            item += &format!(",\"value\":{}", go_f64(v));
        }
        if let Some(v) = threshold {
            item += &format!(",\"threshold\":{}", go_f64(v));
        }
        item += &format!(",\"details\":{},\"checked_at\":{}}}", s(&details), s(&at));
        results.push(item);
    }
    if let Some(alerts) = alerts {
        alerts(checked).await;
    }
    for probe in probes {
        let (status, details) = match &probe.error {
            None => ("ok", "reachable".to_owned()),
            Some(error) => {
                overall = "error";
                ("error", error.clone())
            }
        };
        results.push(format!(
            "{{\"check_name\":{},\"status\":{},\"details\":{},\"checked_at\":{}}}",
            s(probe.name),
            s(status),
            s(&details),
            s(now)
        ));
    }
    append_boot_posture_checks(&mut results, &mut overall, boot_posture, now);
    Verdict::Json {
        status: if overall == "error" { 503 } else { 200 },
        body: done(format!(
            "{{\"checks\":[{}],\"status\":{}}}",
            results.join(","),
            s(overall)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_pg::rls_preflight::{BootHealthCheck, EnforcementMode};

    #[test]
    fn boot_posture_checks_append_and_degrade_overall_status() {
        let posture = BootPosture {
            mode: EnforcementMode::WarnReleaseN,
            overall_status: "warn",
            report: None,
            checks: vec![
                BootHealthCheck {
                    check_name: "db_rls_posture",
                    status: "warn",
                    details: "runtime role \"mail\" is superuser".into(),
                },
                BootHealthCheck {
                    check_name: "pg_version_cve_2026_14666",
                    status: "ok",
                    details: "PostgreSQL 17.12".into(),
                },
                BootHealthCheck {
                    check_name: "rls_scope_helpers",
                    status: "ok",
                    details: "all ARCH-018 scope helpers clean".into(),
                },
            ],
        };
        let mut rows = Vec::new();
        let mut overall = "ok";
        append_boot_posture_checks(
            &mut rows,
            &mut overall,
            Some(&posture),
            "2026-11-26T00:00:00Z",
        );
        assert_eq!(overall, "warn");
        assert_eq!(rows.len(), 3);
        assert!(rows[0].contains("\"check_name\":\"db_rls_posture\""));
        assert!(rows[1].contains("\"check_name\":\"pg_version_cve_2026_14666\""));
        assert!(rows[2].contains("\"check_name\":\"rls_scope_helpers\""));
    }
}
