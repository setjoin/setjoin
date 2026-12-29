//! CardDAV conditional writes and per-item reducer responses.
use super::super::{caldav::write::etag_preconditions, contacts_vcard};
use super::{contact_etag, read_body, reply, MOUNT};
use crate::carddav::{self, Operation};
use crate::http::{random_operation, Body, RequestContext};
use crate::sql;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure};

#[derive(Debug)]
struct WriteError(u16);

impl From<StatementFailure> for WriteError {
    fn from(_: StatementFailure) -> Self {
        Self(500)
    }
}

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

fn contact_version(rows: &[Row]) -> Result<Option<(i64, &str)>, WriteError> {
    match rows {
        [] => Ok(None),
        [row] => {
            let contact = crate::contacts::contact_row(row)?;
            contacts_vcard::render(&contact).ok_or(WriteError(500))?;
            let id = row.try_get("id").map_err(|_| WriteError(500))?;
            let tag = row.try_get("etag").map_err(|_| WriteError(500))?;
            Ok(Some((id, tag)))
        }
        _ => Err(WriteError(500)),
    }
}

fn operation_for(
    headers: &hyper::HeaderMap,
    put: bool,
    locked: Option<(i64, &str)>,
) -> Result<(Operation, i64), WriteError> {
    if !etag_preconditions(headers, locked.map(|(_, tag)| tag)) {
        return Err(WriteError(412));
    }
    match (put, locked) {
        (true, None) => Ok((Operation::Create, 0)),
        (false, None) => Err(WriteError(404)),
        (true, Some((id, _))) => Ok((Operation::Update, id)),
        (false, Some((id, _))) => Ok((Operation::Delete, id)),
    }
}

fn acknowledged(result: &Value, kind: Operation, contact: i64) -> Result<i64, WriteError> {
    let (failures, key) = match kind {
        Operation::Create => ("notCreated", "k1".to_owned()),
        Operation::Update => ("notUpdated", contact.to_string()),
        Operation::Delete => ("notDestroyed", contact.to_string()),
    };
    if result[failures] != json!({}) {
        return Err(WriteError(failure(&result[failures][&key])));
    }
    match kind {
        Operation::Create => result["created"]
            .as_object()
            .filter(|items| items.len() == 1)
            .and_then(|items| items.get("k1"))
            .and_then(|item| item["id"].as_str())
            .and_then(|id| id.parse::<i64>().ok())
            .filter(|id| *id > 0)
            .ok_or(WriteError(500)),
        Operation::Update if result["updated"] == json!([contact]) => Ok(contact),
        Operation::Delete if result["destroyed"] == json!([contact]) => Ok(contact),
        _ => Err(WriteError(500)),
    }
}

fn payload(vc: &contacts_vcard::VCard, book: i64) -> Value {
    let (family, given) = contacts_vcard::name_parts(&vc.n);
    let mut value = json!({
        "addressbookId": book,
        "uid": vc.uid,
        "displayName": vc.fn_,
        "firstName": given,
        "lastName": family,
        "company": vc.org,
        "jobTitle": vc.title,
        "department": vc.role,
        "notes": vc.note,
        "emails": vc.emails.iter().map(|e|json!({"type":e.kind,"address":e.value})).collect::<Vec<_>>(),
        "phones": vc.phones.iter().map(|e|json!({"type":e.kind,"number":e.value})).collect::<Vec<_>>(),
        "addresses": vc.addresses,
        "urls": vc.urls.iter().map(|e|json!({"type":e.kind,"url":e.value})).collect::<Vec<_>>(),
        "categories": vc.categories
    });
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
    let mailbox = match carddav::book(tx, user, book).await {
        Ok(Some(owned)) => owned.mailbox,
        Ok(None) => return empty(404, id),
        Err(_) => return empty(500, id),
    };
    let card = if put {
        let bytes = match read_body(&mut r, 10 << 20).await {
            Ok(b) => b,
            Err(status) => return MOUNT.body_error(status, &r, c, id),
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return empty(400, id);
        };
        match contacts_vcard::parse_resource(text) {
            Ok(vc) if vc.uid == uid => payload(&vc, book),
            Ok(_) => return empty(409, id),
            Err(_) => return empty(400, id),
        }
    } else {
        Value::Null
    };
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, &id);
    };
    let actor = user.user().get();
    let headers = r.headers();
    let env = crate::user_envelope(
        user,
        OperationId(operation),
        &format!("carddav:{}:{book}:{uid}:{card}", r.method()),
    );
    let outcome = tx
        .run_user_write(user, &env, crate::deadline(), async |tx| {
            let rows = tx
                .query_contract(&sql::DAV_LOCK_MAILBOX, &[&mailbox, &actor])
                .await?;
            if rows.len() != 1 {
                return Err(WriteError(404));
            }
            let rows = tx
                .query_contract(&sql::CARDDAV_LOCK_BOOKS, &[&mailbox, &actor, &book])
                .await?;
            let [row] = rows.as_slice() else {
                return Err(WriteError(500));
            };
            if !row.try_get::<_, bool>(0).map_err(|_| WriteError(500))? {
                return Err(WriteError(404));
            }
            // A separate statement sees a competing create after the book lock waits.
            let rows = tx
                .query_contract(&sql::CARDDAV_LOCK_CONTACT, &[&book, &uid, &actor])
                .await?;
            let (kind, contact) = operation_for(headers, put, contact_version(&rows)?)?;
            let rows = match kind {
                Operation::Create => {
                    let payload = json!({"k1": card}).to_string();
                    tx.query_contract(&sql::CARDDAV_CREATE, &[&actor, &book, &payload])
                        .await?
                }
                Operation::Update => {
                    let payload = json!({contact.to_string(): card}).to_string();
                    tx.query_contract(&sql::CARDDAV_UPDATE, &[&actor, &book, &contact, &payload])
                        .await?
                }
                Operation::Delete => {
                    tx.query_contract(&sql::CARDDAV_DELETE, &[&actor, &book, &contact])
                        .await?
                }
            };
            let [row] = rows.as_slice() else {
                return Err(WriteError(500));
            };
            let raw: &str = row.try_get(0).map_err(|_| WriteError(500))?;
            let result = serde_json::from_str(raw).map_err(|_| WriteError(500))?;
            let saved_id = acknowledged(&result, kind, contact)?;
            if matches!(kind, Operation::Delete) {
                return Ok((204, None));
            }
            let rows = tx
                .query_contract(&sql::CARDDAV_GET_CONTACT, &[&book, &uid, &actor])
                .await?;
            let (id, tag) = contact_version(&rows)?.ok_or(WriteError(500))?;
            if id != saved_id {
                return Err(WriteError(500));
            }
            let tag = contact_etag(tag).ok_or(WriteError(500))?;
            let status = if matches!(kind, Operation::Create) {
                201
            } else {
                204
            };
            Ok((status, Some(tag)))
        })
        .await;
    let (status, etag) = match outcome {
        CommandOutcome::Committed(saved) => saved,
        CommandOutcome::RolledBack(Rejection::Body(WriteError(status))) => {
            return empty(status, id);
        }
        CommandOutcome::Unknown { .. } => return crate::http::unknown_outcome(c.scheme, &id),
        CommandOutcome::RolledBack(_) => return empty(500, id),
    };
    let mut response = empty(status, id);
    if let Some(etag) = etag {
        response.headers_mut().insert("etag", etag);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn saved_contact_etag_must_round_trip_through_if_match() {
        for tag in ["", "a b", "a\"b", "a\tb"] {
            assert!(contact_etag(tag).is_none(), "{tag:?}");
        }
        let mut headers = hyper::HeaderMap::new();
        headers.insert("if-match", contact_etag("a,b").unwrap());
        assert!(operation_for(&headers, true, Some((42, "a,b"))).is_ok());
    }

    #[test]
    fn put_and_delete_evaluate_the_locked_contact_version() {
        let locked = Some((42, "current"));
        for put in [true, false] {
            let mut headers = hyper::HeaderMap::new();
            for condition in ["\"prior\"", "W/\"current\"", "current", ""] {
                headers.insert("if-match", HeaderValue::from_static(condition));
                assert!(matches!(
                    operation_for(&headers, put, locked),
                    Err(WriteError(412))
                ));
            }
            headers.insert("if-match", "\"prior\", \"current\"".parse().unwrap());
            assert!(matches!(operation_for(&headers, put, locked), Ok((_, 42))));
            headers.insert("if-match", HeaderValue::from_static("*"));
            assert!(matches!(
                operation_for(&headers, put, None),
                Err(WriteError(412))
            ));
            headers.clear();
            for condition in ["*", "\"current\"", "\"prior\", W/\"current\""] {
                headers.insert("if-none-match", HeaderValue::from_static(condition));
                assert!(matches!(
                    operation_for(&headers, put, locked),
                    Err(WriteError(412))
                ));
            }
            headers.insert("if-none-match", HeaderValue::from_static("W/\"prior\""));
            assert!(matches!(operation_for(&headers, put, locked), Ok((_, 42))));
        }
    }

    #[test]
    fn create_only_put_requires_an_absent_contact_and_unambiguous_conditions() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("*"));
        assert!(matches!(
            operation_for(&headers, true, None),
            Ok((Operation::Create, 0))
        ));
        assert!(matches!(
            operation_for(&headers, false, None),
            Err(WriteError(404))
        ));
        headers.append("if-none-match", HeaderValue::from_static("\"prior\""));
        assert!(matches!(
            operation_for(&headers, true, None),
            Err(WriteError(412))
        ));
    }

    #[test]
    fn contact_acknowledgement_requires_the_requested_item() {
        let created = json!({"created":{"k1":{"id":"42"}}, "notCreated":{}});
        assert!(matches!(
            acknowledged(&created, Operation::Create, 0),
            Ok(42)
        ));
        let extra = json!({"created":{"k1":{"id":"42"},"k2":{"id":"43"}}, "notCreated":{}});
        assert!(matches!(
            acknowledged(&extra, Operation::Create, 0),
            Err(WriteError(500))
        ));
        let updated = json!({"updated":[42], "notUpdated":{}});
        assert!(acknowledged(&updated, Operation::Update, 43).is_err());
        assert!(acknowledged(&updated, Operation::Delete, 42).is_err());
        let deleted = json!({"destroyed":[42], "notDestroyed":{"42":{"type":"notFound"}}});
        assert!(matches!(
            acknowledged(&deleted, Operation::Delete, 42),
            Err(WriteError(404))
        ));
    }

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
