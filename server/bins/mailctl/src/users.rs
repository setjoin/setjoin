//! User creation and quota changes use separate authenticated endpoints.
use super::Api;
use serde_json::{json, Value};
use setjoin_contracts::csv::{parse_bool, Reader, Record};
use std::collections::BTreeMap;

/// The scoped directory filter also matches display names and substrings.
/// Only one complete address match across all pages can identify a target.
pub(super) fn resolve_id(api: &Api, email: &str) -> Result<i64, String> {
    if email.is_empty() {
        return Err("email is required".into());
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("q", email)
        .finish();
    const LIMIT: usize = 100;
    let mut found = None;
    // The directory caps the page size at 100 and the offset at 1,000,000.
    for offset in (0..=1_000_000).step_by(LIMIT) {
        let path = format!("/admin/users?{query}&limit={LIMIT}&offset={offset}");
        let page = api.call("GET", &path, None, true)?;
        let users = page.as_array().ok_or("invalid user search response")?;
        for user in users {
            let address = user["email"]
                .as_str()
                .ok_or("invalid user search response")?;
            if address.eq_ignore_ascii_case(email) {
                let id = user["id"]
                    .as_i64()
                    .filter(|id| *id > 0)
                    .ok_or("invalid user ID in search response")?;
                if found.replace(id).is_some() {
                    return Err(format!("multiple users found with email {email:?}"));
                }
            }
        }
        if users.len() < LIMIT {
            return found.ok_or_else(|| format!("no user found with email {email:?}"));
        }
    }
    Err("user search exceeded the directory pagination limit".into())
}

pub(super) fn set_quota(api: &Api, id: i64, bytes: i64) -> Result<(), String> {
    api.call(
        "PUT",
        &format!("/admin/users/{id}/quota"),
        Some(json!({"quotaBytes": bytes})),
        false,
    )?;
    Ok(())
}

pub(super) fn create(
    api: &Api,
    email: &str,
    password: &str,
    display: Option<&str>,
    local_admin: Option<bool>,
) -> Result<(i64, Value), String> {
    let mut body = json!({"email": email, "password": password});
    if let Some(name) = display {
        body["displayName"] = json!(name);
    }
    if let Some(admin) = local_admin {
        body["isLocalAdmin"] = json!(admin);
    }
    let created = api.call("POST", "/admin/users", Some(body), true)?;
    let id = created["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or("invalid user ID in creation response")?;
    Ok((id, created))
}

type Columns = BTreeMap<&'static str, usize>;

fn read_header(reader: &mut Reader<'_>) -> Result<Columns, String> {
    let fields = match reader.read() {
        Record::Fields(fields) => fields,
        Record::Error => return Err("parse CSV: invalid header".into()),
        Record::Eof => return Err("parse CSV: read header: EOF".into()),
    };
    if fields.first().map(String::as_str) != Some("email") {
        return Err("parse CSV: first column must be 'email'".into());
    }
    let mut columns = Columns::new();
    for (index, field) in fields.iter().enumerate() {
        let name = match field.as_str() {
            "email" => "email",
            "password" => "password",
            "display_name" | "displayName" => "displayName",
            "is_local_admin" | "isLocalAdmin" => "isLocalAdmin",
            "quota_bytes" | "quotaBytes" => "quotaBytes",
            _ => return Err("parse CSV: unsupported column".into()),
        };
        if columns.insert(name, index).is_some() {
            return Err(format!("parse CSV: duplicate column {name}"));
        }
    }
    if !columns.contains_key("password") {
        return Err("parse CSV: missing required column password".into());
    }
    Ok(columns)
}

fn create_from_row(
    api: &Api,
    columns: &Columns,
    record: &[String],
) -> Result<(i64, Option<i64>), String> {
    // The reader guarantees the header width. Validate typed cells before creation.
    let field = |name: &str| columns.get(name).map(|i| record[*i].as_str());
    let local_admin = field("isLocalAdmin")
        .filter(|v| !v.is_empty())
        .map(|v| parse_bool(v).ok_or("invalid isLocalAdmin"))
        .transpose()?;
    let quota = field("quotaBytes")
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<i64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("invalid quotaBytes")
        })
        .transpose()?;
    let (id, _) = create(
        api,
        &record[0],
        &record[columns["password"]],
        field("displayName"),
        local_admin,
    )?;
    Ok((id, quota))
}

pub(super) fn bulk_create(api: &Api, data: &[u8], quiet: bool) -> Result<(), String> {
    let mut reader = Reader::new(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data));
    let headers = read_header(&mut reader)?;
    let mut created = 0;
    let mut failed = 0;
    let mut quota_failed = 0;
    loop {
        let row = match reader.read() {
            Record::Eof => break,
            Record::Fields(fields) => fields,
            Record::Error => {
                failed += 1;
                eprintln!("  FAIL row {}: invalid CSV record", created + failed + 1);
                continue;
            }
        };
        let email = &row[0];
        let (id, quota) = match create_from_row(api, &headers, &row) {
            Ok(result) => result,
            Err(e) => {
                failed += 1;
                eprintln!("  FAIL {email}: {e}");
                continue;
            }
        };
        created += 1;
        if let Some(bytes) = quota {
            if let Err(e) = set_quota(api, id, bytes) {
                quota_failed += 1;
                eprintln!("  FAIL {email}: user created, quota update failed: {e}");
                continue;
            }
        }
        if !quiet {
            println!("  CREATED {email}");
        }
    }
    if !quiet {
        if quota_failed > 0 {
            println!("Done: {created} created, {failed} failed to create, {quota_failed} failed to set quota");
        } else {
            println!("Done: {created} created, {failed} failed");
        }
    }
    let errors = failed + quota_failed;
    if errors > 0 {
        return Err(format!("bulk-create: {errors}/{} failed", created + failed));
    }
    Ok(())
}
