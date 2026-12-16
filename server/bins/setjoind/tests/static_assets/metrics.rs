//! Prometheus text format. The disposable database has no connector backlog,
//! approval work or pending work queue entries. Process counters are live.
use super::{check, BoxError};

pub(super) async fn verify(
    owner: &tokio_postgres::Client,
    id: &str,
    status: u16,
    headers: &hyper::HeaderMap,
    bytes: &[u8],
) -> Result<(), BoxError> {
    check::reply(
        status,
        headers,
        bytes,
        200,
        Some("text/plain; version=0.0.4"),
    )?;
    check::api_headers(headers, id, &[])?;
    // The template may contain paused sources even when it has no pending sync work.
    let attention:i64=owner.query_one(
        "SELECT count(*) FROM identity_sources WHERE last_error_code IS NOT NULL OR state IN ('paused','error')",
        &[]).await?.get(0);
    let text = std::str::from_utf8(bytes)?;
    let mut lines = text
        .strip_suffix('\n')
        .ok_or("unterminated metrics")?
        .split('\n');
    let mut values = std::collections::HashMap::new();
    for (name, help) in [
        ("gateway_requests_total", "Total HTTP requests"),
        ("gateway_request_errors_total", "Total HTTP request errors"),
        ("gateway_request_4xx_total", "HTTP 4xx responses"),
        ("gateway_request_5xx_total", "HTTP 5xx responses"),
        (
            "gateway_request_duration_ms_total",
            "Cumulative request duration",
        ),
        ("gateway_active_connections", "Current active connections"),
        ("gateway_memory_alloc_bytes", "Allocated memory"),
        ("gateway_goroutines_total", "Current goroutines"),
        (
            "gateway_smtp_queue_depth",
            "Current outbound SMTP queue depth",
        ),
        (
            "gateway_identity_shadow_critical",
            "Open unexplained critical identity divergences",
        ),
        (
            "gateway_identity_sources_attention",
            "Identity sources requiring operator attention",
        ),
        (
            "gateway_identity_inbox_pending",
            "Pending or quarantined identity source entries",
        ),
        (
            "gateway_identity_inbox_quarantined",
            "Quarantined identity source entries",
        ),
        (
            "gateway_identity_conflicts_pending",
            "Pending or deferred identity match conflicts",
        ),
        (
            "gateway_identity_transitions_pending",
            "Identity transitions not in a terminal state",
        ),
        (
            "gateway_identity_effects_pending",
            "Identity transition effects not completed",
        ),
        (
            "gateway_identity_canary_members",
            "Users in normalized identity read canary cohorts",
        ),
        (
            "gateway_identity_collector_success",
            "Whether the last identity metrics collection succeeded",
        ),
        (
            "setjoin_identity_sync_runs_total",
            "Retained normalized identity sync runs",
        ),
        (
            "setjoin_identity_sync_duration_seconds",
            "Longest retained normalized identity sync duration",
        ),
        (
            "setjoin_identity_cursor_age_seconds",
            "Oldest observed successful identity source cursor age",
        ),
        (
            "setjoin_identity_inbox_rows",
            "Pending or quarantined identity source inbox rows",
        ),
        (
            "setjoin_identity_generation_rejects_total",
            "Retained stale-generation connector rejects",
        ),
        (
            "setjoin_identity_candidates",
            "Pending or deferred identity match candidates",
        ),
        (
            "setjoin_identity_conflicts",
            "Pending or deferred identity conflicts",
        ),
        (
            "setjoin_identity_shadow_divergences",
            "Open unexplained critical identity divergences",
        ),
        (
            "setjoin_identity_transitions",
            "Nonterminal identity transitions",
        ),
        (
            "setjoin_identity_transition_age_seconds",
            "Age of the oldest nonterminal identity transition",
        ),
        (
            "setjoin_identity_approval_age_seconds",
            "Age of the oldest pending identity transition approval",
        ),
        (
            "gateway_identity_approvals_pending",
            "Pending identity transition approvals",
        ),
        (
            "gateway_identity_approval_expiry_seconds",
            "Seconds until the earliest pending identity transition approval expires",
        ),
        (
            "setjoin_identity_effect_intents",
            "Incomplete identity transition effects",
        ),
        (
            "setjoin_identity_effect_oldest_age_seconds",
            "Age of the oldest incomplete identity transition effect",
        ),
        (
            "setjoin_identity_effect_retries_total",
            "Retained identity effect attempts",
        ),
        (
            "setjoin_identity_auth_resolution_total",
            "Retained normalized authentication resolution events",
        ),
        (
            "setjoin_identity_grant_changes_total",
            "Retained normalized authority or grant change events",
        ),
        (
            "setjoin_work_queue_pending",
            "Pending durable work queue items",
        ),
        (
            "setjoin_work_queue_leased",
            "Currently leased durable work queue items",
        ),
        (
            "setjoin_work_queue_dead_letters",
            "Un-replayed dead-lettered durable work queue items",
        ),
        (
            "setjoin_work_queue_oldest_due_age_seconds",
            "Age in seconds of the oldest due pending work item",
        ),
    ] {
        let kind = if name.ends_with("_total") && name != "gateway_goroutines_total" {
            "counter"
        } else {
            "gauge"
        };
        if lines.next() != Some(format!("# HELP {name} {help}").as_str())
            || lines.next() != Some(format!("# TYPE {name} {kind}").as_str())
        {
            return Err(format!("missing or incorrect declaration for {name}").into());
        }
        let (key, sample) = lines
            .next()
            .and_then(|line| line.split_once(' '))
            .ok_or("missing scalar")?;
        if key != name {
            return Err(format!("expected metric {name}").into());
        }
        match name {
            "gateway_requests_total"
            | "gateway_request_errors_total"
            | "gateway_request_4xx_total"
            | "gateway_request_5xx_total"
            | "gateway_request_duration_ms_total"
            | "gateway_active_connections"
            | "gateway_memory_alloc_bytes"
            | "gateway_goroutines_total" => {
                values.insert(name, sample.parse::<u64>()?);
            }
            "gateway_identity_sources_attention" if sample == attention.to_string() => {}
            "gateway_identity_sources_attention" => {
                return Err("source attention count disagrees with fixture".into())
            }
            "gateway_identity_collector_success" if sample == "1" => {}
            "gateway_identity_collector_success" => {
                return Err("the identity collector failed".into())
            }
            "setjoin_work_queue_oldest_due_age_seconds" if sample == "0.000" => {}
            _ if sample == "0" => {}
            _ => return Err(format!("unexpected sample for {name}").into()),
        }
    }
    if lines.next().is_some() {
        return Err("unexpected extra samples".into());
    }
    let failures = values["gateway_request_4xx_total"] + values["gateway_request_5xx_total"];
    if failures != values["gateway_request_errors_total"]
        || failures > values["gateway_requests_total"]
    {
        return Err("inconsistent request counters".into());
    }
    Ok(())
}
