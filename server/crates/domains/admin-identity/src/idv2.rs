//! Admin identity list and detail projections.
//! Pagination binds each continuation to the actor, domain, resource and filters.
//! Only a complete base64url document is valid, for at most fifteen minutes.
use super::{invalid, s, sql};
use base64::Engine as _;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::StatementFailure;
use sha2::{Digest as _, Sha256};

pub const LIST_DEFAULT: usize = 100;
pub const LIST_MAX: usize = 500;
const FILTER_MAX: usize = 256;
const CURSOR_MAX: usize = 4096;
const CURSOR_TTL: i64 = 15 * 60;

/// What a list resource accepts (`identityListSpec`).
pub struct Spec {
    pub resource: &'static str,
    pub default_sort: &'static str,
    /// Filters beyond `filter` and `source`: only `state`, with its enum.
    pub state: Option<&'static [&'static str]>,
    /// Byte bound of the `state` filter (`filterBounds["state"]`).
    pub state_max: usize,
}
pub const SOURCES: Spec = Spec {
    resource: "sources",
    default_sort: "sourceKey",
    state: Some(&["draft", "validated", "active", "paused", "error", "retired"]),
    state_max: 16,
};
pub const PEOPLE: Spec = Spec {
    resource: "people",
    default_sort: "userId",
    state: Some(&["enabled", "disabled"]),
    state_max: 16,
};
pub const CONFLICTS: Spec = Spec {
    resource: "conflicts",
    default_sort: "-createdAt",
    state: Some(&["pending", "deferred"]),
    state_max: 16,
};
pub const EVENTS: Spec = Spec {
    resource: "events",
    default_sort: "-occurredAt",
    state: None,
    state_max: 16,
};
pub const TRANSITIONS: Spec = Spec {
    resource: "transitions",
    default_sort: "-createdAt",
    state: Some(&[
        "draft",
        "previewed",
        "awaiting_approval",
        "authorized",
        "executing",
        "authority_committed",
        "effects_pending",
        "completed",
        "failed_precommit",
        "failed_recoverable",
        "rollback_previewed",
        "rolling_back",
        "rolled_back",
        "cancelled",
        "expired",
    ]),
    state_max: 32,
};

#[derive(Default, Clone, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cursor {
    #[serde(rename = "v")]
    pub version: i64,
    pub resource: String,
    pub binding: String,
    pub expires: i64,
    pub text: String,
    pub number: i64,
    pub time: String,
    pub id: String,
}

pub struct Opts {
    pub limit: usize,
    pub filter: String,
    pub source: String,
    pub state: String,
    pub binding: String,
    pub cursor: Cursor,
    pub had_cursor: bool,
}

/// A refusal rendered by the common HTTP problem builder.
pub struct Refusal {
    pub status: u16,
    pub detail: String,
    /// A known reducer refusal (`reducererr.WriteClassified`): code and remediation.
    pub reducer: Option<(String, String)>,
}
fn refuse(status: u16, detail: &str) -> Refusal {
    Refusal {
        status,
        detail: detail.to_owned(),
        reducer: None,
    }
}

/// First value for options where repetition has defined first-value semantics.
pub fn query_first(raw: &str) -> Result<std::collections::HashMap<String, String>, Refusal> {
    let (pairs, malformed) = setjoin_http_wire::query::parse_query(Some(raw));
    if malformed {
        return Err(refuse(400, "invalid identity query"));
    }
    let mut out = std::collections::HashMap::new();
    for (k, v) in pairs {
        out.entry(k).or_insert(v);
    }
    Ok(out)
}

pub fn valid_source_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 64 {
        return false;
    }
    for (index, c) in key.chars().enumerate() {
        if index == 0 && !c.is_ascii_alphanumeric() {
            return false;
        }
        if !c.is_ascii_alphanumeric() && !matches!(c, ':' | '-' | '_' | '.') {
            return false;
        }
    }
    true
}

pub fn parse_list(
    raw_query: &str,
    spec: &Spec,
    actor: i64,
    domain_scope: i64,
    now: i64,
) -> Result<Opts, Refusal> {
    let (pairs, malformed) = setjoin_http_wire::query::parse_query(Some(raw_query));
    if malformed {
        return Err(refuse(
            400,
            "unsupported or repeated identity list query parameter",
        ));
    }
    let mut allowed = vec!["cursor", "limit", "sort", "filter", "source"];
    if spec.state.is_some() {
        allowed.push("state");
    }
    // A name given twice, or one that is not accepted, is refused.
    for (index, (name, _)) in pairs.iter().enumerate() {
        if !allowed.contains(&name.as_str()) || pairs[..index].iter().any(|(key, _)| key == name) {
            return Err(refuse(
                400,
                "unsupported or repeated identity list query parameter",
            ));
        }
    }
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    let (filter, source, state, sort) = (get("filter"), get("source"), get("state"), get("sort"));
    let sort = if sort.is_empty() {
        spec.default_sort.to_owned()
    } else {
        sort
    };
    if sort != spec.default_sort {
        return Err(refuse(400, "unsupported identity list sort"));
    }
    let mut limit = LIST_DEFAULT;
    let raw_limit = get("limit");
    if !raw_limit.is_empty() {
        match raw_limit.parse::<i64>() {
            Ok(n) if (1..=LIST_MAX as i64).contains(&n) => limit = n as usize,
            _ => return Err(refuse(400, "identity list limit must be between 1 and 500")),
        }
    }
    let mut bounds = vec![("filter", FILTER_MAX, &filter), ("source", 64, &source)];
    if spec.state.is_some() {
        bounds.push(("state", spec.state_max, &state));
    }
    for (name, max, value) in bounds {
        if value.len() > max {
            return Err(Refusal {
                status: 400,
                detail: format!("identity list {name} exceeds {max} bytes"),
                reducer: None,
            });
        }
        if name == "state" && !value.is_empty() {
            if let Some(allowed) = spec.state {
                if !allowed.contains(&value.as_str()) {
                    return Err(refuse(400, "unsupported identity list state"));
                }
            }
        }
    }
    if filter.contains('\0') {
        return Err(refuse(400, "invalid identity list filter"));
    }
    if !source.is_empty() && !valid_source_key(&source) {
        return Err(refuse(400, "invalid identity source filter"));
    }
    let material = format!(
        "v1\n{}\n{actor}\n{domain_scope}\n{sort}\n{filter}\n{source}\n{state}",
        spec.resource
    );
    let binding = hex(&Sha256::digest(material.as_bytes()));
    let mut opts = Opts {
        limit,
        filter,
        source,
        state,
        binding,
        cursor: Cursor::default(),
        had_cursor: false,
    };
    let raw_cursor = get("cursor");
    if raw_cursor.is_empty() {
        return Ok(opts);
    }
    opts.had_cursor = true;
    let bad_cursor = || refuse(400, "invalid identity list cursor");
    if raw_cursor.len() > CURSOR_MAX {
        return Err(bad_cursor());
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw_cursor)
        .map_err(|_| bad_cursor())?;
    let setjoin_http_wire::input::Object(cursor) =
        setjoin_http_wire::input::parse_json::<setjoin_http_wire::input::Object<Cursor>>(&decoded)
            .map_err(|_| bad_cursor())?;
    if cursor.version != 1 || cursor.resource != spec.resource || cursor.binding != opts.binding {
        return Err(refuse(
            400,
            "identity list cursor does not match the requested filters",
        ));
    }
    if cursor.expires <= now {
        return Err(refuse(410, "identity list cursor has expired"));
    }
    if cursor.expires > now.saturating_add(CURSOR_TTL) {
        return Err(bad_cursor());
    }
    // A missing position would select the first page again on time-ordered lists.
    let missing_position = match spec.resource {
        "events" => cursor.time.is_empty() || cursor.number <= 0,
        "conflicts" | "transitions" => cursor.time.is_empty() || cursor.id.is_empty(),
        _ => false,
    };
    if missing_position || cursor.text.contains('\0') {
        return Err(bad_cursor());
    }
    opts.cursor = cursor;
    Ok(opts)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write the cursor with unused position fields omitted.
pub fn encode_cursor(resource: &str, binding: &str, now: i64, c: &Cursor) -> String {
    let mut text = format!(
        "{{\"v\":1,\"resource\":{},\"binding\":{},\"expires\":{}",
        s(resource),
        s(binding),
        now.saturating_add(CURSOR_TTL)
    );
    if !c.text.is_empty() {
        text.push_str(&format!(",\"text\":{}", s(&c.text)));
    }
    if c.number != 0 {
        text.push_str(&format!(",\"number\":{}", c.number));
    }
    if !c.time.is_empty() {
        text.push_str(&format!(",\"time\":{}", s(&c.time)));
    }
    if !c.id.is_empty() {
        text.push_str(&format!(",\"id\":{}", s(&c.id)));
    }
    text.push('}');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

/// Remove insignificant whitespace while preserving exact string and number tokens.
pub fn compact(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in raw.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if !matches!(c, ' ' | '\t' | '\n' | '\r') {
            out.push(c);
        }
    }
    out
}

fn text_or_null(value: Option<String>) -> String {
    value.map(|v| s(&v)).unwrap_or_else(|| "null".into())
}

/// Go's `time.Parse(time.RFC3339Nano, text)` for a cursor time; the canonical
/// form (UTC, microseconds) is returned, `None` for invalid input.
pub fn parse_rfc3339(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let digits = |from: usize, len: usize| -> Option<i64> {
        let part = text.get(from..from + len)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (hour, minute, second) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + i64::from(leap),
        _ => return None,
    };
    if year == 0 || day < 1 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut at = 19;
    let mut fraction = String::new();
    if b[at] == b'.' {
        let start = at + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start || end - start > 9 {
            return None;
        }
        fraction = text[start..end].to_owned();
        at = end;
    }
    let zone = text.get(at..)?;
    let valid_zone = zone == "Z"
        || (zone.len() == 6
            && matches!(zone.as_bytes()[0], b'+' | b'-')
            && zone.as_bytes()[3] == b':'
            && zone[1..3].bytes().all(|c| c.is_ascii_digit())
            && zone[4..6].bytes().all(|c| c.is_ascii_digit())
            && zone[1..3].parse::<i64>().ok()? <= 15
            && zone[4..6].parse::<i64>().ok()? <= 59);
    if !valid_zone {
        return None;
    }
    // pgx sends microseconds: keep six fractional digits.
    fraction.truncate(6);
    let fraction = if fraction.is_empty() {
        String::new()
    } else {
        format!(".{fraction}")
    };
    Some(format!("{}T{}{fraction}{zone}", &text[..10], &text[11..19]))
}

pub use setjoin_contracts::ids::parse_uuid;

/// One page of a list: the encoded body and nothing else (the adapter adds the
/// ETag). `Err` carries Go's bare problem.
pub type Page = Result<String, Refusal>;

fn failed(detail: &str) -> Refusal {
    refuse(500, detail)
}

fn page(items: Vec<String>, more: Option<String>) -> String {
    match more {
        Some(cursor) => format!(
            "{{\"items\":[{}],\"nextCursor\":{}}}",
            items.join(","),
            s(&cursor)
        ),
        None => format!("{{\"items\":[{}]}}", items.join(",")),
    }
}

/// `GET /admin/identity/v2/sources`.
pub async fn sources(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    domain_scope: i64,
    opts: &Opts,
    now: i64,
) -> Page {
    if opts.had_cursor && opts.cursor.text.is_empty() {
        return Err(refuse(400, "invalid identity list cursor"));
    }
    let limit = opts.limit as i64 + 1;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_SOURCES_LIST,
            &[
                &actor,
                &domain_scope,
                &opts.filter,
                &opts.source,
                &opts.state,
                &opts.cursor.text,
                &limit,
            ],
        )
        .await
        .map_err(|_| failed("identity source query failed"))?;
    let mut items = Vec::new();
    let mut keys = Vec::new();
    for row in &rows {
        let decode = || -> Result<(String, String), StatementFailure> {
            let key = row.try_get::<_, String>(0).map_err(|_| invalid())?;
            let item = format!(
                "{{\"attentionCount\":{},\"capabilities\":{},\"displayName\":{},\"generation\":\"{}\",\"hasCursor\":{},\"kind\":{},\"lastErrorCode\":{},\"lastFailureAt\":{},\"lastSuccessAt\":{},\"mappingVersion\":\"{}\",\"sourceKey\":{},\"state\":{}}}",
                row.try_get::<_, i64>(11).map_err(|_| invalid())?,
                compact(&row.try_get::<_, String>(6).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
                row.try_get::<_, i64>(4).map_err(|_| invalid())?,
                row.try_get::<_, bool>(10).map_err(|_| invalid())?,
                s(&row.try_get::<_, String>(2).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(9).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(8).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(7).map_err(|_| invalid())?),
                row.try_get::<_, i64>(5).map_err(|_| invalid())?,
                s(&key),
                s(&row.try_get::<_, String>(3).map_err(|_| invalid())?),
            );
            Ok((key, item))
        };
        let (key, item) = decode().map_err(|_| failed("identity source decode failed"))?;
        keys.push(key);
        items.push(item);
    }
    let more = (items.len() > opts.limit).then(|| {
        items.truncate(opts.limit);
        let cursor = Cursor {
            text: keys[opts.limit - 1].clone(),
            ..Cursor::default()
        };
        encode_cursor("sources", &opts.binding, now, &cursor)
    });
    Ok(page(items, more))
}

/// `GET /admin/identity/v2/people`.
pub async fn people(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    opts: &Opts,
    now: i64,
) -> Page {
    if opts.had_cursor && opts.cursor.number <= 0 {
        return Err(refuse(400, "invalid identity list cursor"));
    }
    let limit = opts.limit as i64 + 1;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_PEOPLE_LIST,
            &[
                &actor,
                &opts.filter,
                &opts.source,
                &opts.state,
                &opts.cursor.number,
                &limit,
            ],
        )
        .await
        .map_err(|_| failed("identity people query failed"))?;
    let mut items = Vec::new();
    let mut ids = Vec::new();
    for row in &rows {
        let decode = || -> Result<(i64, String), StatementFailure> {
            let id = row.try_get::<_, i64>(0).map_err(|_| invalid())?;
            let item = format!(
                "{{\"activeLinks\":{},\"detachedLinks\":{},\"displayName\":{},\"email\":{},\"enabled\":{},\"lifecycleAuthority\":{},\"sourceKey\":{},\"userId\":\"{id}\"}}",
                row.try_get::<_, i64>(6).map_err(|_| invalid())?,
                row.try_get::<_, i64>(7).map_err(|_| invalid())?,
                text_or_null(row.try_get::<_, Option<String>>(2).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
                row.try_get::<_, bool>(3).map_err(|_| invalid())?,
                s(&row.try_get::<_, String>(4).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(5).map_err(|_| invalid())?),
            );
            Ok((id, item))
        };
        let (id, item) = decode().map_err(|_| failed("identity people decode failed"))?;
        ids.push(id);
        items.push(item);
    }
    let more = (items.len() > opts.limit).then(|| {
        items.truncate(opts.limit);
        let cursor = Cursor {
            number: ids[opts.limit - 1],
            ..Cursor::default()
        };
        encode_cursor("people", &opts.binding, now, &cursor)
    });
    Ok(page(items, more))
}

/// `GET /admin/identity/v2/conflicts`.
pub async fn conflicts(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    domain_scope: i64,
    opts: &Opts,
    now: i64,
) -> Page {
    let (mut cursor_time, mut cursor_id): (Option<String>, Option<String>) = (None, None);
    if !opts.cursor.time.is_empty() || !opts.cursor.id.is_empty() {
        let (Some(time), Some(id)) = (
            parse_rfc3339(&opts.cursor.time),
            parse_uuid(&opts.cursor.id),
        ) else {
            return Err(refuse(400, "invalid identity list cursor"));
        };
        cursor_time = Some(time);
        cursor_id = Some(id);
    }
    let limit = opts.limit as i64 + 1;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_CONFLICTS_LIST,
            &[
                &actor,
                &domain_scope,
                &opts.filter,
                &opts.source,
                &opts.state,
                &cursor_time,
                &cursor_id,
                &limit,
            ],
        )
        .await
        .map_err(|_| failed("identity conflict query failed"))?;
    let mut items = Vec::new();
    let mut last: Vec<(String, String)> = Vec::new();
    for row in &rows {
        let decode = || -> Result<(String, String, String), StatementFailure> {
            let id = row.try_get::<_, String>(0).map_err(|_| invalid())?;
            let created = row.try_get::<_, String>(5).map_err(|_| invalid())?;
            let item = format!(
                "{{\"createdAt\":{},\"evidenceClass\":{},\"expiresAt\":{},\"explanation\":{},\"generation\":\"{}\",\"id\":{},\"sourceKey\":{},\"state\":{}}}",
                s(&created),
                s(&row.try_get::<_, String>(2).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(6).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(7).map_err(|_| invalid())?),
                row.try_get::<_, i64>(4).map_err(|_| invalid())?,
                s(&id),
                s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(3).map_err(|_| invalid())?),
            );
            Ok((
                id,
                item,
                row.try_get::<_, String>(8).map_err(|_| invalid())?,
            ))
        };
        let (id, item, precise) =
            decode().map_err(|_| failed("identity conflict decode failed"))?;
        last.push((id, trim_fraction(&precise)));
        items.push(item);
    }
    let more = (items.len() > opts.limit).then(|| {
        items.truncate(opts.limit);
        let (id, time) = last[opts.limit - 1].clone();
        let cursor = Cursor {
            time,
            id,
            ..Cursor::default()
        };
        encode_cursor("conflicts", &opts.binding, now, &cursor)
    });
    Ok(page(items, more))
}

/// `2026-01-01T00:00:00.120000Z` as Go's RFC3339Nano prints it.
fn trim_fraction(text: &str) -> String {
    let Some(body) = text.strip_suffix('Z') else {
        return text.to_owned();
    };
    match body.split_once('.') {
        Some((head, fraction)) => {
            let fraction = fraction.trim_end_matches('0');
            if fraction.is_empty() {
                format!("{head}Z")
            } else {
                format!("{head}.{fraction}Z")
            }
        }
        None => text.to_owned(),
    }
}

/// `GET /admin/identity/v2/events`.
pub async fn events(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    domain_scope: i64,
    opts: &Opts,
    now: i64,
) -> Page {
    let (mut cursor_time, mut cursor_id): (Option<String>, i64) = (None, 0);
    if !opts.cursor.time.is_empty() || opts.cursor.number != 0 {
        let Some(time) = parse_rfc3339(&opts.cursor.time) else {
            return Err(refuse(400, "invalid identity list cursor"));
        };
        if opts.cursor.number <= 0 {
            return Err(refuse(400, "invalid identity list cursor"));
        }
        cursor_time = Some(time);
        cursor_id = opts.cursor.number;
    }
    let limit = opts.limit as i64 + 1;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_EVENTS_LIST,
            &[
                &actor,
                &domain_scope,
                &opts.filter,
                &opts.source,
                &cursor_time,
                &cursor_id,
                &limit,
            ],
        )
        .await
        .map_err(|_| failed("identity event query failed"))?;
    let mut items = Vec::new();
    let mut last: Vec<(i64, String)> = Vec::new();
    for row in &rows {
        let decode = || -> Result<(i64, String, String), StatementFailure> {
            let id = row.try_get::<_, String>(0).map_err(|_| invalid())?;
            let number = id.parse::<i64>().map_err(|_| invalid())?;
            let item = format!(
                "{{\"action\":{},\"correlationId\":{},\"id\":{},\"linkId\":{},\"metadata\":{},\"occurredAt\":{},\"reason\":{},\"sourceKey\":{},\"transitionId\":{},\"userId\":{}}}",
                s(&row.try_get::<_, String>(6).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(8).map_err(|_| invalid())?),
                s(&id),
                text_or_null(row.try_get::<_, Option<String>>(4).map_err(|_| invalid())?),
                compact(&row.try_get::<_, String>(9).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(7).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(3).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(5).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(2).map_err(|_| invalid())?),
            );
            Ok((
                number,
                item,
                row.try_get::<_, String>(10).map_err(|_| invalid())?,
            ))
        };
        let (number, item, precise) =
            decode().map_err(|_| failed("identity event decode failed"))?;
        last.push((number, trim_fraction(&precise)));
        items.push(item);
    }
    let more = (items.len() > opts.limit).then(|| {
        items.truncate(opts.limit);
        let (number, time) = last[opts.limit - 1].clone();
        let cursor = Cursor {
            time,
            number,
            ..Cursor::default()
        };
        encode_cursor("events", &opts.binding, now, &cursor)
    });
    Ok(page(items, more))
}

/// `GET /admin/identity/v2/transitions`.
pub async fn transitions(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    opts: &Opts,
    now: i64,
) -> Page {
    let (mut cursor_time, mut cursor_id): (Option<String>, Option<String>) = (None, None);
    if !opts.cursor.time.is_empty() || !opts.cursor.id.is_empty() {
        let (Some(time), Some(id)) = (
            parse_rfc3339(&opts.cursor.time),
            parse_uuid(&opts.cursor.id),
        ) else {
            return Err(refuse(400, "invalid identity list cursor"));
        };
        cursor_time = Some(time);
        cursor_id = Some(id);
    }
    let limit = opts.limit as i64 + 1;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_TRANSITIONS_LIST,
            &[
                &actor,
                &opts.filter,
                &opts.source,
                &opts.state,
                &cursor_time,
                &cursor_id,
                &limit,
            ],
        )
        .await
        .map_err(|_| failed("identity transition query failed"))?;
    let mut items = Vec::new();
    let mut last: Vec<(String, String)> = Vec::new();
    for row in &rows {
        let decode = || -> Result<(String, String, String), StatementFailure> {
            let id = row.try_get::<_, String>(0).map_err(|_| invalid())?;
            let item = format!(
                "{{\"createdAt\":{},\"failureCode\":{},\"id\":{},\"kind\":{},\"pendingEffects\":{},\"protected\":{},\"reason\":{},\"sourceKey\":{},\"state\":{},\"updatedAt\":{},\"userId\":{}}}",
                s(&row.try_get::<_, String>(8).map_err(|_| invalid())?),
                text_or_null(row.try_get::<_, Option<String>>(7).map_err(|_| invalid())?),
                s(&id),
                s(&row.try_get::<_, String>(2).map_err(|_| invalid())?),
                row.try_get::<_, i64>(10).map_err(|_| invalid())?,
                row.try_get::<_, bool>(5).map_err(|_| invalid())?,
                s(&row.try_get::<_, String>(6).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(4).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(3).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(9).map_err(|_| invalid())?),
                s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
            );
            Ok((
                id,
                item,
                row.try_get::<_, String>(11).map_err(|_| invalid())?,
            ))
        };
        let (id, item, precise) =
            decode().map_err(|_| failed("identity transition decode failed"))?;
        last.push((id, trim_fraction(&precise)));
        items.push(item);
    }
    let more = (items.len() > opts.limit).then(|| {
        items.truncate(opts.limit);
        let (id, time) = last[opts.limit - 1].clone();
        let cursor = Cursor {
            time,
            id,
            ..Cursor::default()
        };
        encode_cursor("transitions", &opts.binding, now, &cursor)
    });
    Ok(page(items, more))
}

/// `GET /admin/identity/v2/people/{id}`: `identity_person_read`'s JSON verbatim;
/// `None` is Go's 404 (NULL result).
pub async fn person(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    id: i64,
) -> Result<Option<String>, Refusal> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::IDV2_PERSON_READ, &[&actor, &id])
        .await
        .map_err(|_| failed("identity person read failed"))?;
    let row = rows
        .first()
        .ok_or_else(|| failed("identity person read failed"))?;
    row.try_get::<_, Option<String>>(0)
        .map_err(|_| failed("identity person read failed"))
}

/// `GET /admin/identity/v2/conflicts/{id}`: redacted evidence and decision history.
pub async fn conflict(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    id: &str,
) -> Result<Option<String>, Refusal> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::IDV2_CONFLICT_READ, &[&actor, &id])
        .await
        .map_err(|_| failed("identity conflict read failed"))?;
    match rows.first() {
        None => Ok(None),
        Some(row) => row
            .try_get::<_, String>(0)
            .map(Some)
            .map_err(|_| failed("identity conflict read failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_filters_and_source_cursors_reject_embedded_nul() {
        let list = |query: &str| parse_list(query, &SOURCES, 7, 11, 1000).map_err(|e| e.status);
        assert_eq!(list("filter=ab%00cd").err(), Some(400));
        let first = list("").unwrap();
        for (key, expected) in [("ad:sync", None), ("ad:\0sync", Some(400))] {
            let position = Cursor {
                text: key.into(),
                ..Cursor::default()
            };
            let token = encode_cursor(SOURCES.resource, &first.binding, 1000, &position);
            assert_eq!(list(&format!("cursor={token}")).err(), expected);
        }
    }

    #[test]
    fn cursor_times_must_fit_postgres_timestamptz() {
        for time in [
            "0000-01-01T00:00:00Z",
            "2026-01-01T00:00:00+16:00",
            "2026-01-01T00:00:00-16:00",
        ] {
            assert_eq!(parse_rfc3339(time), None);
        }
        for time in [
            "0001-01-01T00:00:00Z",
            "2026-01-01T00:00:00+15:59",
            "2026-01-01T00:00:00-15:59",
        ] {
            assert_eq!(parse_rfc3339(time).as_deref(), Some(time));
        }
    }

    #[test]
    fn cursor_lifetime_is_bounded_and_expiry_is_exclusive() {
        let list = |query: &str, now| parse_list(query, &PEOPLE, 7, 11, now).map_err(|e| e.status);
        let first = list("", 1000).unwrap();
        let position = Cursor {
            number: 42,
            ..Cursor::default()
        };
        let query = |now| {
            let token = encode_cursor(PEOPLE.resource, &first.binding, now, &position);
            format!("cursor={token}")
        };
        let page = query(1000);
        assert_eq!(list(&page, 999).err(), Some(400));
        assert_eq!(list(&page, 1000).unwrap().cursor.expires, 1900);
        assert_eq!(list(&page, 1899).unwrap().cursor.number, 42);
        assert_eq!(list(&page, 1900).err(), Some(410));

        let last = query(i64::MAX - 1);
        assert_eq!(list(&last, i64::MAX - 1).unwrap().cursor.expires, i64::MAX);
        assert_eq!(list(&last, i64::MAX).err(), Some(410));
    }

    #[test]
    fn time_ordered_cursors_require_both_position_fields() {
        for spec in [&EVENTS, &CONFLICTS, &TRANSITIONS] {
            let list = |query: &str| parse_list(query, spec, 7, 11, 1000).map_err(|e| e.status);
            let first = list("").unwrap();
            let resume = |position: &Cursor| {
                let token = encode_cursor(spec.resource, &first.binding, 1000, position);
                list(&format!("cursor={token}"))
            };
            let mut position = Cursor::default();
            assert_eq!(resume(&position).err(), Some(400));
            position.time = "2026-01-01T00:00:00Z".into();
            assert_eq!(resume(&position).err(), Some(400));
            if spec.resource == EVENTS.resource {
                position.number = 42;
            } else {
                position.id = "45500000-0000-4000-8000-000000000001".into();
            }
            assert!(resume(&position).unwrap().had_cursor);
            position.time.clear();
            assert_eq!(resume(&position).err(), Some(400));
        }
    }

    #[test]
    fn parse_uuid_normalizes_valid_spellings() {
        let canonical = "45500000-0000-4000-8000-000000000001";
        assert_eq!(parse_uuid(canonical).as_deref(), Some(canonical));
        assert_eq!(
            parse_uuid("45500000000040008000000000000001").as_deref(),
            Some(canonical)
        );
        assert_eq!(
            parse_uuid("urn:uuid:45500000-0000-4000-8000-000000000001").as_deref(),
            Some(canonical)
        );
        assert_eq!(
            parse_uuid("{45500000-0000-4000-8000-000000000001}").as_deref(),
            Some(canonical)
        );
        assert_eq!(parse_uuid("not-a-uuid"), None);
    }
}
