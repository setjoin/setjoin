//! Cron task schedule specs and handover helpers shared by the route families.
use std::time::Duration;

enum Schedule {
    Every(Duration),
    Cron([Option<u32>; 5]),
}

/// Go's frozen schedule and timeout (seconds) for a cron task name.
fn task_spec(name: &str) -> Option<(Schedule, u64)> {
    let every = |seconds| Schedule::Every(Duration::from_secs(seconds));
    let cron =
        |minute, hour, day, weekday| Schedule::Cron([Some(minute), hour, day, None, weekday]);
    let (schedule, seconds) = match name {
        "drain-outbound-hot" => (every(2), 10),
        "dispatch-scheduled-actions"
        | "scan-due-reminders"
        | "retry-outbound-queue"
        | "drain-journal-queue"
        | "retry-journal-queue" => (every(60), 30),
        "prune-ws-subscriptions" => (every(60), 10),
        "prune-used-password-reset-tokens" | "prune-auth-lockouts" => (every(300), 10),
        "approval-expire-due" => (every(3), 10),
        "health-check" => (every(300), 30),
        "refresh-antiphish-contact-graph" => (every(300), 60),
        "reset-sending-quotas" => (cron(0, None, None, None), 30),
        "enforce-retention" => (cron(5, Some(2), None, None), 60),
        "purge-deleted-messages" => (cron(30, Some(2), None, None), 60),
        "chat-chain-anchor" => (cron(40, Some(2), None, None), 120),
        "chat-purge-expired" => (cron(50, Some(2), None, None), 300),
        "prune-dmarc-reports" | "prune-health-history" => (cron(0, Some(3), None, None), 30),
        "prune-spam" => (cron(15, Some(3), None, None), 60),
        "prune-log-tables" => (cron(30, Some(3), None, None), 60),
        "prune-ca-signin-log" | "prune-bulk-role-jobs" => (cron(45, Some(3), None, None), 30),
        "prune-login-events" | "prune-vacation-replies" => (cron(0, Some(4), None, None), 30),
        "prune-session-runtime" => (cron(15, Some(4), None, None), 30),
        "prune-changes-journal" => (cron(30, Some(4), None, None), 60),
        "prune-greylist" => (cron(30, Some(3), None, None), 30),
        "purge-expired-tokens" => (cron(0, Some(4), None, Some(0)), 30),
        "purge-saml-assertions" => (cron(15, Some(4), None, Some(1)), 30),
        "create-monthly-partitions" => (cron(0, Some(0), Some(25), None), 60),
        "prune-rust-operation-receipts" => (every(3600), 30),
        _ => return None,
    };
    Some((schedule, seconds))
}

/// Go's registry entry for `name` as `(schedule text, timeout seconds)`,
/// rendered the way `tasks.go` spells it (`@every 2s`, `5 2 * * *`).
pub fn go_task_spec(name: &str) -> Option<(String, u64)> {
    let (schedule, seconds) = task_spec(name)?;
    let text = match schedule {
        Schedule::Every(d) if d.as_secs() % 3600 == 0 => format!("@every {}h", d.as_secs() / 3600),
        Schedule::Every(d) if d.as_secs() % 60 == 0 => format!("@every {}m", d.as_secs() / 60),
        Schedule::Every(d) => format!("@every {}s", d.as_secs()),
        Schedule::Cron(fields) => fields
            .iter()
            .map(|f| f.map_or("*".to_string(), |n| n.to_string()))
            .collect::<Vec<_>>()
            .join(" "),
    };
    Some((text, seconds))
}

/// Whether `GO_WORKERS_OFF` stops Go's copy of cron task `name`: either its own
/// `cron:<name>` entry or `cron`, which stops Go's whole scheduler (#259).
pub fn go_cron_task_is_off(go_workers_off: &str, name: &str) -> bool {
    let task = format!("cron:{name}");
    go_workers_off
        .split(',')
        .map(str::trim)
        .any(|entry| entry == "cron" || entry == task)
}
