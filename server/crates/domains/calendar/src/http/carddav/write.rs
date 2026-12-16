//! CardDAV conditional writes and per-item reducer responses.
use super::super::contacts_vcard;
use super::{read_body, reply, MOUNT};
use crate::carddav::{self, ContactTarget, Operation, Publication};
use crate::http::{random_operation, Body, RequestContext};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;
fn failure(value: &Value) -> u16 {
    match value["type"].as_str() {
        Some("notFound") => 404,
        Some("invalidArguments")
            if !value["description"]
                .as_str()
                .unwrap_or("")
                .contains("addressbook not found") =>
        {
            400
        }
        _ => 500,
    }
}
fn matches(value: &str, etag: &str) -> bool {
    value.is_empty() || value == "*" || value.trim_matches('"') == etag.trim_matches('"')
}
fn payload(vc: &contacts_vcard::VCard, book: i64) -> Value {
    let parts = vc.n.split(';').collect::<Vec<_>>();
    let mut value = json!({"addressbookId":book,"uid":vc.uid,"displayName":vc.fn_,"firstName":if vc.n.is_empty(){""}else{parts.get(1).copied().unwrap_or("")},"lastName":if vc.n.is_empty(){""}else{parts[0]},"company":vc.org,"jobTitle":vc.title,"department":vc.role,"notes":vc.note,"emails":vc.emails.iter().map(|e|json!({"type":e.kind,"address":e.value})).collect::<Vec<_>>(),"phones":vc.phones.iter().map(|e|json!({"type":e.kind,"number":e.value})).collect::<Vec<_>>(),"addresses":vc.addresses.iter().map(|a|json!({"type":a.kind,"street":a.street,"city":a.city,"region":a.region,"code":a.code,"country":a.country})).collect::<Vec<_>>(),"urls":vc.urls.iter().map(|e|json!({"type":e.kind,"url":e.value})).collect::<Vec<_>>(),"categories":vc.categories});
    if let Some(day) = &vc.birthday {
        value["birthday"] = json!(day);
    }
    if !vc.photo_uri.is_empty() {
        value["avatar"] = json!(vc.photo_uri);
    }
    value
}
pub(super) async fn handle(
    tx: &TxFactory,
    user: &UserPrincipal,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let (_, parts) = MOUNT.path(&r);
    if parts.first().is_some_and(|p| p == "gal") {
        return super::gal::read_only(c, id);
    }
    if parts.first().is_some_and(|p| p == "principals") {
        return reply(405, String::new(), None, c.scheme, id);
    }
    let put = r.method() == hyper::Method::PUT;
    let empty = |status, id| reply(status, String::new(), None, c.scheme, id);
    if parts.len() != 2 {
        return empty(if put { 409 } else { 404 }, id);
    }
    let book = match parts[0].parse::<i64>() {
        Ok(id) => id,
        Err(_) => return empty(if put { 409 } else { 404 }, id),
    };
    let uid = parts[1].strip_suffix(".vcf").unwrap_or(&parts[1]);
    match carddav::book(tx, user, book).await {
        Ok(Some(_)) => {}
        Ok(None) => return empty(404, id),
        Err(_) => return empty(500, id),
    }
    let vc = if put {
        let bytes = match read_body(&mut r, 10 << 20).await {
            Ok(b) => b,
            Err(status) => return MOUNT.body_error(status, &r, c, id),
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return empty(400, id);
        };
        match contacts_vcard::parse(text) {
            Ok(vc) => Some(vc),
            Err(_) => return empty(400, id),
        }
    } else {
        None
    };
    let Ok(existing) = carddav::get_contact(tx, user, book, uid).await else {
        return empty(500, id);
    };
    if existing
        .as_ref()
        .is_some_and(|contact| contacts_vcard::render(&contact.row).is_none())
    {
        return empty(500, id);
    }
    if !put && existing.is_none() {
        return empty(404, id);
    }
    let if_match = r
        .headers()
        .get("if-match")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let if_none = r
        .headers()
        .get("if-none-match")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if (put && existing.is_some() && if_none == "*")
        || existing
            .as_ref()
            .is_some_and(|e| !matches(if_match, &e.etag))
        || (put && existing.is_none() && !if_match.is_empty())
    {
        return empty(412, id);
    }
    let (kind, key, contact) = match (put, &existing) {
        (false, Some(e)) => (Operation::Delete, e.id.to_string(), e.id),
        (false, None) => return empty(404, id),
        (true, Some(e)) => (Operation::Update, e.id.to_string(), e.id),
        (true, None) => (Operation::Create, "k1".into(), 0),
    };
    let payload = vc
        .as_ref()
        .map(|vc| json!({key.clone():payload(vc,book)}).to_string())
        .unwrap_or_default();
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let target = ContactTarget {
        book,
        id: contact,
        uid,
    };
    let etag = match carddav::publish(tx, user, target, &payload, kind, operation).await {
        CommandOutcome::Committed(Publication::Stored(etag)) => etag,
        CommandOutcome::Committed(Publication::Deleted) => return empty(204, id),
        CommandOutcome::Committed(Publication::Rejected(result)) => {
            let failures = match kind {
                Operation::Create => "notCreated",
                Operation::Update => "notUpdated",
                Operation::Delete => "notDestroyed",
            };
            return empty(failure(&result[failures][&key]), id);
        }
        CommandOutcome::Unknown { .. } => return crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(_) => return empty(500, id),
    };
    let mut response = empty(
        if matches!(kind, Operation::Create) {
            201
        } else {
            204
        },
        id,
    );
    if let Ok(etag) = format!("\"{etag}\"").parse() {
        response.headers_mut().insert("etag", etag);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{failure, json};

    #[test]
    fn contact_write_failures_distinguish_invalid_fields_from_a_missing_book() {
        assert_eq!(failure(&json!({"type":"notFound"})), 404);
        assert_eq!(
            failure(&json!({"type":"invalidArguments","description":"missing first name"})),
            400
        );
        assert_eq!(
            failure(&json!({"type":"invalidArguments","description":"addressbook not found"})),
            500
        );
        assert_eq!(failure(&json!({"type":"serverFail"})), 500);
    }
}
