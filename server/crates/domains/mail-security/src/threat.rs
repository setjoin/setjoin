//! Four read-only threat views in JSON or CSV, and admin-managed IP rules (#326).
//!
//! Every route sits behind a console gate the adapter checks first: `requireLogsPerm`
//! (`audit.read`, organization-wide only) for the reads and `requireSecurityWrite` for the two
//! writes. Table views and IP rule reads run via `AdminReadTx`; IP rule creates and deletes
//! run via `AdminWriteTx` (`ReducerWritesCoreAudit`). The `lockouts` view uses the worker-only
//! `lockout_count` / `lockout_list` accessors (`WorkerBypass`) via the gateway composition root.
use super::{command, deadline, done, envelope, invalid, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};

/// The logs console requires an organization-wide grant.
pub const LOGS: [&str; 1] = ["audit.read"];

pub const DEFAULT_LIMIT: i64 = 100;
pub const MAX_LIMIT: i64 = 500;
/// Problem detail for an internal error.
pub const INTERNAL_DETAIL: &str = "An unexpected error occurred. Please try again.";

/// Reject malformed or out-of-range decimal integers.
fn atoi(text: &str) -> Option<i64> {
    let digits = text
        .strip_prefix('-')
        .or_else(|| text.strip_prefix('+'))
        .unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.strip_prefix('+').unwrap_or(text).parse().ok()
}

/// `limit` (default 100, clamped to 500) and `offset` (default 0) of both handlers.
pub fn page(limit: &str, offset: &str) -> (i64, i64) {
    let limit = match atoi(limit) {
        Some(n) if n > 0 => n.min(MAX_LIMIT),
        _ => DEFAULT_LIMIT,
    };
    let offset = match atoi(offset) {
        Some(n) if n >= 0 => n,
        _ => 0,
    };
    (limit, offset)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Attempts,
    Lockouts,
    FeedBlocks,
    RateCounters,
}
impl View {
    /// Resolve the route name to a registered view.
    pub fn named(name: &str) -> Option<View> {
        Some(match name {
            "attempts" => View::Attempts,
            "lockouts" => View::Lockouts,
            "feed-blocks" => View::FeedBlocks,
            "rate-counters" => View::RateCounters,
            _ => return None,
        })
    }
    fn sort_columns(self) -> &'static [&'static str] {
        match self {
            View::Attempts => &["occurred_at", "source_ip", "outcome"],
            View::Lockouts => &["locked_until", "failed_count", "updated_at"],
            View::FeedBlocks => &["added_at", "source"],
            View::RateCounters => &["count", "window_start", "blocked_until"],
        }
    }
    pub fn csv_headers(self) -> &'static [&'static str] {
        match self {
            View::Attempts => &[
                "source_ip",
                "target_username",
                "protocol",
                "outcome",
                "failure_reason",
                "geo_country",
                "occurred_at",
            ],
            View::Lockouts => &[
                "lockout_key",
                "failed_count",
                "locked_until",
                "escalation_level",
                "updated_at",
            ],
            View::FeedBlocks => &["cidr", "source", "added_at"],
            View::RateCounters => &["key", "count", "window_start", "blocked_until"],
        }
    }
}

/// The allow-listed column the request names, if any (`resolveOrder` / `resolveAccessorSort`).
fn sort_column(view: View, sort: &str) -> Option<&'static str> {
    view.sort_columns()
        .iter()
        .copied()
        .find(|allowed| sort.eq_ignore_ascii_case(allowed))
}

/// Resolved `(column, dir)` arguments for `lockout_list`.
pub fn lockout_sort(query: &Query<'_>) -> (&'static str, &'static str) {
    match sort_column(View::Lockouts, query.sort) {
        None => ("", ""),
        Some(column) => (
            column,
            if query.dir.eq_ignore_ascii_case("desc") {
                "desc"
            } else {
                "asc"
            },
        ),
    }
}

pub struct Query<'a> {
    pub limit: i64,
    pub offset: i64,
    pub since: &'a str,
    pub q: &'a str,
    pub sort: &'a str,
    pub dir: &'a str,
}

/// One rendered row with its JSON object and CSV cells.
pub struct Item {
    pub json: String,
    pub cells: Vec<String>,
}

fn text(row: &Row, i: usize) -> Result<String, StatementFailure> {
    row.try_get::<_, String>(i).map_err(|_| invalid())
}
fn stamp(row: &Row, i: usize) -> Result<(String, String), StatementFailure> {
    Ok((text(row, i)?, text(row, i + 1)?))
}
/// Missing timestamps render as JSON `null` and CSV `<nil>`.
fn maybe_stamp(row: &Row, i: usize) -> Result<(String, String), StatementFailure> {
    let json = row.try_get::<_, Option<String>>(i).map_err(|_| invalid())?;
    let cell = row
        .try_get::<_, Option<String>>(i + 1)
        .map_err(|_| invalid())?;
    Ok((
        json.map_or("null".to_owned(), |t| s(&t)),
        cell.unwrap_or_else(|| "<nil>".to_owned()),
    ))
}

fn attempt(row: &Row) -> Result<Item, StatementFailure> {
    let (ip, user, protocol, outcome, reason, geo) = (
        text(row, 0)?,
        text(row, 1)?,
        text(row, 2)?,
        text(row, 3)?,
        text(row, 4)?,
        text(row, 5)?,
    );
    let (at, at_cell) = stamp(row, 6)?;
    Ok(Item {
        json: format!(
            "{{\"failureReason\":{},\"geoCountry\":{},\"occurredAt\":{},\"outcome\":{},\"protocol\":{},\"sourceIp\":{},\"targetUsername\":{}}}",
            s(&reason), s(&geo), s(&at), s(&outcome), s(&protocol), s(&ip), s(&user)
        ),
        cells: vec![ip, user, protocol, outcome, reason, geo, at_cell],
    })
}

/// Format a row returned by `sql::THREAT_LOCKOUT_LIST`.
pub fn lockout_item(row: &Row) -> Result<Item, StatementFailure> {
    let key = text(row, 0)?;
    let failed = row.try_get::<_, i32>(1).map_err(|_| invalid())?;
    let (until, until_cell) = stamp(row, 2)?;
    let level = row.try_get::<_, i32>(4).map_err(|_| invalid())?;
    let (updated, updated_cell) = stamp(row, 5)?;
    Ok(Item {
        json: format!(
            "{{\"escalationLevel\":{level},\"failedCount\":{failed},\"lockedUntil\":{},\"lockoutKey\":{},\"updatedAt\":{}}}",
            s(&until), s(&key), s(&updated)
        ),
        cells: vec![
            key,
            failed.to_string(),
            until_cell,
            level.to_string(),
            updated_cell,
        ],
    })
}

fn feed_block(row: &Row) -> Result<Item, StatementFailure> {
    let (cidr, source) = (text(row, 0)?, text(row, 1)?);
    let (added, added_cell) = stamp(row, 2)?;
    Ok(Item {
        json: format!(
            "{{\"addedAt\":{},\"cidr\":{},\"source\":{}}}",
            s(&added),
            s(&cidr),
            s(&source)
        ),
        cells: vec![cidr, source, added_cell],
    })
}

fn rate_counter(row: &Row) -> Result<Item, StatementFailure> {
    let key = text(row, 0)?;
    let count = row.try_get::<_, i32>(1).map_err(|_| invalid())?;
    let (window, window_cell) = stamp(row, 2)?;
    let (blocked, blocked_cell) = maybe_stamp(row, 4)?;
    Ok(Item {
        json: format!(
            "{{\"blockedUntil\":{blocked},\"count\":{count},\"key\":{},\"windowStart\":{}}}",
            s(&key),
            s(&window)
        ),
        cells: vec![key, count.to_string(), window_cell, blocked_cell],
    })
}

/// The view's page and its total for the three `AdminRead` table views (`Attempts`,
/// `FeedBlocks`, `RateCounters`). `View::Lockouts` uses `sql::THREAT_LOCKOUT_*` (`WorkerBypass`).
pub async fn rows(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    view: View,
    query: &Query<'_>,
) -> Result<(Vec<Item>, i64), StatementFailure> {
    let desc = query.dir.eq_ignore_ascii_case("DESC");
    let col = sort_column(view, query.sort);
    match view {
        View::Attempts => {
            let total = factory
                .run_admin_read_contract(
                    admin,
                    &sql::THREAT_ATTEMPTS_COUNT,
                    &[&query.since, &query.q],
                )
                .await?
                .first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .ok_or_else(invalid)?;
            let contract = match (col, desc) {
                (None, _) | (Some("occurred_at"), true) => &sql::THREAT_ATTEMPTS_OCCURRED_AT_DESC,
                (Some("occurred_at"), false) => &sql::THREAT_ATTEMPTS_OCCURRED_AT_ASC,
                (Some("source_ip"), true) => &sql::THREAT_ATTEMPTS_SOURCE_IP_DESC,
                (Some("source_ip"), false) => &sql::THREAT_ATTEMPTS_SOURCE_IP_ASC,
                (Some("outcome"), true) => &sql::THREAT_ATTEMPTS_OUTCOME_DESC,
                (Some("outcome"), false) => &sql::THREAT_ATTEMPTS_OUTCOME_ASC,
                _ => &sql::THREAT_ATTEMPTS_OCCURRED_AT_DESC,
            };
            let rows = factory
                .run_admin_read_contract(
                    admin,
                    contract,
                    &[&query.since, &query.q, &query.limit, &query.offset],
                )
                .await?;
            Ok((
                rows.iter().map(attempt).collect::<Result<Vec<_>, _>>()?,
                total,
            ))
        }
        View::FeedBlocks => {
            let total = factory
                .run_admin_read_contract(admin, &sql::THREAT_FEED_BLOCKS_COUNT, &[&query.q])
                .await?
                .first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .ok_or_else(invalid)?;
            let contract = match (col, desc) {
                (None, _) | (Some("added_at"), true) => &sql::THREAT_FEED_BLOCKS_ADDED_AT_DESC,
                (Some("added_at"), false) => &sql::THREAT_FEED_BLOCKS_ADDED_AT_ASC,
                (Some("source"), true) => &sql::THREAT_FEED_BLOCKS_SOURCE_DESC,
                (Some("source"), false) => &sql::THREAT_FEED_BLOCKS_SOURCE_ASC,
                _ => &sql::THREAT_FEED_BLOCKS_ADDED_AT_DESC,
            };
            let rows = factory
                .run_admin_read_contract(admin, contract, &[&query.q, &query.limit, &query.offset])
                .await?;
            Ok((
                rows.iter().map(feed_block).collect::<Result<Vec<_>, _>>()?,
                total,
            ))
        }
        View::RateCounters => {
            let total = factory
                .run_admin_read_contract(admin, &sql::THREAT_RATE_COUNTERS_COUNT, &[&query.q])
                .await?
                .first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .ok_or_else(invalid)?;
            let contract = match (col, desc) {
                (None, _) | (Some("count"), true) => &sql::THREAT_RATE_COUNTERS_COUNT_DESC,
                (Some("count"), false) => &sql::THREAT_RATE_COUNTERS_COUNT_ASC,
                (Some("window_start"), true) => &sql::THREAT_RATE_COUNTERS_WINDOW_START_DESC,
                (Some("window_start"), false) => &sql::THREAT_RATE_COUNTERS_WINDOW_START_ASC,
                (Some("blocked_until"), true) => &sql::THREAT_RATE_COUNTERS_BLOCKED_UNTIL_DESC,
                (Some("blocked_until"), false) => &sql::THREAT_RATE_COUNTERS_BLOCKED_UNTIL_ASC,
                _ => &sql::THREAT_RATE_COUNTERS_COUNT_DESC,
            };
            let rows = factory
                .run_admin_read_contract(admin, contract, &[&query.q, &query.limit, &query.offset])
                .await?;
            Ok((
                rows.iter()
                    .map(rate_counter)
                    .collect::<Result<Vec<_>, _>>()?,
                total,
            ))
        }
        View::Lockouts => Err(invalid()),
    }
}

/// Render the paginated view with row count, limit and offset.
pub fn view_json(items: &[Item], total: i64, limit: i64, offset: i64) -> String {
    done(format!(
        "{{\"limit\":{limit},\"offset\":{offset},\"rows\":[{}],\"total\":{total}}}",
        items
            .iter()
            .map(|i| i.json.as_str())
            .collect::<Vec<_>>()
            .join(",")
    ))
}

/// The CSV document of `viewCSV`: header row, then every cell formula-neutralised.
pub fn view_csv(view: View, items: &[Item]) -> String {
    let headers: Vec<String> = view.csv_headers().iter().map(|h| (*h).to_owned()).collect();
    let mut out = setjoin_contracts::csv::record(&headers);
    for item in items {
        let cells: Vec<String> = item
            .cells
            .iter()
            .map(|c| setjoin_contracts::csv::escape_formula(c))
            .collect();
        out += &setjoin_contracts::csv::record(&cells);
    }
    out
}

/// 404 detail for an unregistered view.
pub fn unknown_view_detail(name: &str) -> String {
    format!(
        "Unknown threat view: {name}. Valid views: attempts, lockouts, feed-blocks, rate-counters."
    )
}

// ---- IP rules ----

/// GET /admin/threat/ip-rules returns a page of rules. Any failure returns 500.
pub async fn ip_rules_list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let total = factory
        .run_admin_read_contract(admin, &sql::THREAT_IP_RULES_COUNT, &[])
        .await?
        .first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .ok_or_else(invalid)?;
    let rows = factory
        .run_admin_read_contract(admin, &sql::THREAT_IP_RULES_LIST, &[&limit, &offset])
        .await?;
    let mut items = vec![];
    for r in &rows {
        let bad = |_| invalid();
        let expires: Option<String> = r.try_get(4).map_err(bad)?;
        let by: Option<i64> = r.try_get(6).map_err(bad)?;
        items.push(format!(
            "{{\"id\":{},\"cidr\":{},\"action\":{},\"description\":{},\"expiresAt\":{},\"createdAt\":{},\"createdBy\":{}}}",
            r.try_get::<_, i64>(0).map_err(bad)?,
            s(&text(r, 1)?),
            s(&text(r, 2)?),
            s(&text(r, 3)?),
            expires.map_or("null".to_owned(), |e| s(&e)),
            s(&text(r, 5)?),
            by.map_or("null".to_owned(), |b| b.to_string()),
        ));
    }
    Ok(done(format!(
        "{{\"limit\":{limit},\"offset\":{offset},\"rows\":[{}],\"total\":{total}}}",
        items.join(",")
    )))
}

/// POST /admin/threat/ip-rules commits the rule and `ip_rule_create` audit together.
/// `created_by` is the verified actor. A rollback returns 500.
#[allow(clippy::too_many_arguments)]
pub async fn ip_rule_create(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    ip: &str,
    cidr: &str,
    action: &str,
    description: &str,
    expires: Option<&str>,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let digest = format!(
        "threat.ip_rule.create:{}:{}:{}:{}",
        s(cidr),
        s(action),
        s(description),
        expires.map_or("null".to_owned(), s)
    );
    let expires = expires.map(str::to_owned);
    let env = envelope(admin.actor(), admin.generation(), operation, &digest);
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::THREAT_IP_RULE_CREATE,
            &[&cidr, &action, &description, &expires, &ip],
            Some(command("threat.ip_rule.create")),
            |rows, _| super::first_i64(&rows),
        )
        .await
}

/// DELETE /admin/threat/ip-rules/{id} returns 404 if no row was deleted.
pub async fn ip_rule_delete(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    ip: &str,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("threat.ip_rule.delete:{id}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::THREAT_IP_RULE_DELETE,
            &[&id, &ip],
            Some(command("threat.ip_rule.delete")),
            |rows, _| {
                rows.first()
                    .and_then(|r| r.try_get::<_, bool>(0).ok())
                    .ok_or_else(invalid)
            },
        )
        .await
}

/// `{"id":N}` of the create answer.
pub fn created_body(id: i64) -> String {
    done(format!("{{\"id\":{id}}}"))
}

/// IP rules accept an unscoped IP address and a canonical decimal prefix
/// length. Keep host bits intact for the reducer. Never echo the submitted
/// value or an implementation-specific parser diagnostic in a problem.
pub fn parse_prefix(input: &str) -> Result<(), &'static str> {
    use std::net::IpAddr;

    let (address, length) = input
        .split_once('/')
        .ok_or("CIDR must include a prefix length")?;
    let (limit, range_error) = match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => (32, "IPv4 prefix length must be between 0 and 32"),
        Ok(IpAddr::V6(_)) => (128, "IPv6 prefix length must be between 0 and 128"),
        Err(_) => return Err("CIDR must contain a valid IP address"),
    };
    if length.is_empty()
        || (length.starts_with('0') && length.len() > 1)
        || !length.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("CIDR prefix length must be decimal without leading zeros");
    }
    match length.parse::<u8>() {
        Ok(n) if n <= limit => Ok(()),
        _ => Err(range_error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6_prefixes_require_an_explicit_canonical_length() {
        // RFC 4632 §3.1 and RFC 4291 §2.3. The rule API excludes interface
        // zones and padded or signed decimal lengths. These 28 examples were
        // independently classified with Python's ipaddress.ip_interface.
        let inputs: Vec<String> =
            serde_json::from_str(include_str!("../tests/cidr_inputs.json")).expect("CIDR inputs");
        assert_eq!(inputs.len(), 393);
        assert_eq!(
            inputs
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            393
        );
        let accepted: Vec<_> = inputs
            .iter()
            .filter(|s| parse_prefix(s).is_ok())
            .map(String::as_str)
            .collect();
        assert_eq!(
            accepted,
            [
                "1.2.3.4/32",
                "1.2.3.4/0",
                "1.2.3.4/24",
                "10.0.0.0/8",
                "0.0.0.0/0",
                "255.255.255.255/32",
                "::/0",
                "::1/128",
                "::1/64",
                "2001:db8::/32",
                "2001:db8::1/64",
                "2001:DB8::1/64",
                "::ffff:1.2.3.4/96",
                "::ffff:1.2.3.4/120",
                "::1.2.3.4/96",
                "1::2:3:4:5:6:7/128",
                "1:2:3:4:5:6:7:8/128",
                "1:2:3:4:5:6:7::/128",
                "1:2:3:4:5:6:1.2.3.4/128",
                "::ffff:0:0/96",
                "0:0:0:0:0:0:0:0/0",
                "0000:0000::1/128",
                "::0000:1/128",
                "00:a:1:1:a:a:a:a/24",
                "::a/24",
                "255:256:1:a:0:256:a:1/128",
                "255::0/128",
                "1:a::a/128",
            ]
        );
    }

    #[test]
    fn page_caps_limit_and_defaults_invalid_numbers() {
        assert_eq!(page("", ""), (100, 0));
        assert_eq!(page("9999", "-3"), (500, 0));
        assert_eq!(page("+7", "5"), (7, 5));
        assert_eq!(page("99999999999999999999", "x"), (100, 0));
        assert_eq!(page("0", "99999999999999999999"), (100, 0));
    }

    #[test]
    fn sort_columns_accept_only_ascii_case_variants() {
        assert_eq!(sort_column(View::Attempts, "OUTCOME"), Some("outcome"));
        assert_eq!(sort_column(View::Attempts, "\u{17f}ource_ip"), None);
        assert_eq!(sort_column(View::Attempts, "id"), None);
    }
}
