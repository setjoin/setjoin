//! REAL Go responses as templates (review item 6).
//!
//! `tests/golden/go-*.json` are the bodies mailserverd wrote on the real
//! stack (rp07 review-fix kit `capture.sh`, account 1, Go 1.26.6 build of the
//! integration tip): Go's bytes, never hand-written. A DB case re-targets a
//! golden at its own fixture by swapping the values Go wrote for the case's
//! values, key by key; every other byte (key order, separators, escaping,
//! the trailing newline) stays Go's.
//!
//! The tenant-list negative controls replay the normal scoped HTTP observation,
//! then apply a PostgreSQL scope selector to rows from frozen two-account recordings.

/// One replacement: the value after `"key":` (a JSON string, number or
/// array, written in place without re-encoding).
pub enum Value<'a> {
    Str(&'a str),
    Num(i64),
    /// An array's inner text, e.g. `"31","30"`.
    Array(&'a str),
    /// Raw JSON value written verbatim (e.g. `{"123":null}` or `{}`).
    Raw(&'a str),
}

/// `golden` with the first value of each `key` replaced. Panics (test only)
/// when a key is missing, so a golden that changes shape fails loudly.
pub fn retarget(golden: &str, swaps: &[(&str, Value<'_>)]) -> String {
    let mut out = golden.to_owned();
    for (key, value) in swaps {
        let tag = format!("\"{key}\":");
        let at = out
            .find(&tag)
            .unwrap_or_else(|| panic!("golden has no {key}"))
            + tag.len();
        let rest = &out[at..];
        let len = match rest.as_bytes()[0] {
            b'"' => rest[1..].find('"').expect("closing quote") + 2,
            b'[' => rest.find(']').expect("closing bracket") + 1,
            b'{' => rest.find('}').expect("closing brace") + 1,
            _ => rest
                .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                .expect("number end"),
        };
        let new = match value {
            Value::Str(s) => format!("\"{s}\""),
            Value::Num(n) => n.to_string(),
            Value::Array(inner) => format!("[{inner}]"),
            Value::Raw(raw) => (*raw).to_owned(),
        };
        out.replace_range(at..at + len, &new);
    }
    out
}

/// `golden` with its single per-item key (`"notUpdated":{"<id>":…`) moved
/// to `id`.
pub fn retarget_item(golden: &str, map_key: &str, id: i64) -> String {
    let tag = format!("\"{map_key}\":{{\"");
    let at = golden.find(&tag).expect("per-item map") + tag.len();
    let end = at + golden[at..].find('"').expect("item key end");
    let mut out = golden.to_owned();
    out.replace_range(at..end, &id.to_string());
    out
}

pub const SET_INVALID: &str = include_str!("../golden/go-set-invalid.json");
pub const SET_UPDATED: &str = include_str!("../golden/go-set-updated.json");
pub const SET_NOTFOUND: &str = include_str!("../golden/go-set-notfound.json");
pub const LIST_PAGE: &str = include_str!("../golden/go-list-1.json");

#[derive(Clone, Copy)]
pub enum TenantList {
    Rules,
    Devices,
}

/// All input rows come from a synthetic recording. The relation gives two users the
/// same domain, so device scope can distinguish domain membership from row ownership.
async fn select_fixture_rows(
    db: &tokio_postgres::Client,
    rows: &serde_json::Value,
    family: TenantList,
    broad: bool,
) -> Result<Vec<serde_json::Value>, super::BoxError> {
    let (field, scope) = match family {
        TenantList::Rules => ("mailboxId", "mailbox A"),
        TenantList::Devices => ("user_id", "domain A"),
    };
    let rows = rows.to_string();
    db.query(
        "WITH membership(principal, scope) AS (VALUES
             ('<mailbox-actor>', 'mailbox A'), ('<mailbox-other>', 'mailbox B'),
             ('<admin>', 'domain A'), ('<same-domain-peer>', 'domain A'), ('<other>', 'domain B'))
         SELECT item::text FROM jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS t(item, pos)
         JOIN membership ON principal = item->>($2::text)
         WHERE $3::boolean OR scope = $4 ORDER BY pos",
        &[&rows, &field, &broad, &scope],
    ).await?.into_iter().map(|row| {
        serde_json::from_str(row.get::<_, &str>(0)).map_err(Into::into)
    }).collect()
}

pub async fn check_tenant_list_mutant(
    db: &tokio_postgres::Client,
    scoped_body: &str,
    all_fixture: &str,
    family: TenantList,
) -> Result<(), super::BoxError> {
    use serde_json::{json, Value as Json};
    let actual: Json = serde_json::from_str(scoped_body)?;
    let doc: Json = serde_json::from_str(all_fixture)?;
    let recorded: Json = serde_json::from_str(
        doc["observation"]["response"]["body"]
            .as_str()
            .ok_or("missing recorded body")?,
    )?;
    let fixture_rows = match family {
        TenantList::Rules => &recorded,
        TenantList::Devices => {
            let peers = json!([{"user_id":"<same-domain-peer>"}, {"user_id":"<other>"}]);
            assert_eq!(
                select_fixture_rows(db, &peers, family, false).await?,
                [peers[0].clone()]
            );
            &recorded["devices"]
        }
    };
    let narrow = select_fixture_rows(db, fixture_rows, family, false).await?;
    let broad = select_fixture_rows(db, fixture_rows, family, true).await?;
    assert_eq!(
        fixture_rows.as_array().ok_or("missing recorded list")?,
        &broad
    );
    let is_other = |row: &Json| match family {
        TenantList::Rules => {
            row["id"] == 961002
                && row["name"] == "Other rule"
                && row["mailboxId"] == "<mailbox-other>"
        }
        TenantList::Devices => {
            row["device_id"] == "00000000-0000-4000-8000-00000000d002"
                && row["user_id"] == "<other>"
        }
    };
    assert_eq!(broad.iter().filter(|row| is_other(row)).count(), 1);
    assert!(broad.iter().filter(|row| !is_other(row)).eq(narrow.iter()));
    let body = |rows: Vec<Json>| match family {
        TenantList::Rules => Json::Array(rows),
        TenantList::Devices => json!({"total":rows.len(),"devices":rows}),
    };
    let observation = |body: Json| json!({"response":{"body":body}});
    let expected = observation(actual);
    setjoin_conformance::golden::compare(&expected, &observation(body(narrow)))?;
    let diff = setjoin_conformance::golden::compare(&expected, &observation(body(broad)))
        .err()
        .ok_or("the scope mutant matched the ordinary response")?;
    assert!(diff.contains("/response/body"), "{diff}");
    Ok(())
}
