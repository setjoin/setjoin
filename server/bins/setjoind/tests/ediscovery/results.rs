//! Named search results include only the persisted bindings of a completed,
//! case-bound search. The page's newest message is first.
use super::*;

pub(super) fn timestamp(value: &Value) -> Result<String, BoxError> {
    let time: jiff::Timestamp = value.as_str().ok_or("timestamp required")?.parse()?;
    Ok(jiff::Timestamp::from_second(time.as_second())?.to_string())
}

pub(super) fn page(
    account: &fixture::Account,
    label: &str,
    before: &Value,
) -> Result<Value, BoxError> {
    let at = timestamp(&before["searches"][0]["created_at"])?;
    let mut search = json!({"id":980001,"name":"Result search","keywords":"oracle","status":"complete",
        "caseId":970001,"resultCount":2,"createdAt":at,"mailboxIds":[account.mailbox]});
    let fields = search.as_object_mut().ok_or("search object")?;
    match label {
        "success" | "head" | "empty-binding" => {}
        "pending" => {
            fields.insert("status".into(), json!("pending"));
        }
        "unbound" => {
            fields.remove("caseId");
        }
        "zero" => {
            fields.insert("resultCount".into(), json!(0));
        }
        "no-count" => {
            fields.remove("resultCount");
        }
        "missing-key" => {
            fields.insert("keywords".into(), json!(""));
            fields.remove("mailboxIds");
        }
        "fields" => {
            fields.insert("fromAddr".into(), json!("sender@example.test"));
            fields.insert("dateFrom".into(), json!("2026-01-01"));
            fields.insert("dateTo".into(), json!("2100-01-01"));
        }
        "huge-mailbox" => {
            fields.insert("mailboxIds".into(), json!([i64::MAX]));
        }
        "precise-ids" => {
            fields.insert(
                "mailboxIds".into(),
                json!([9_007_199_254_740_993_i64, account.mailbox, i64::MAX]),
            );
        }
        _ => return Err("unhandled search results".into()),
    }
    let mut results = Value::Null;
    if !matches!(
        label,
        "pending" | "unbound" | "zero" | "no-count" | "empty-binding"
    ) {
        let mut rows = Vec::new();
        for (index, id) in [(1, account.inbox_only), (0, account.two_labels)] {
            let received = timestamp(&before["messages"][index]["received_at"])?;
            rows.push(json!({"id":id,"subject":"oracle","from":"oracle@example.test","receivedAt":received,
                "mailbox":before["mailbox"][0]["email"]}));
        }
        results = Value::Array(rows);
    }
    Ok(json!({"search":search,"results":results}))
}
