//! CalDAV REPORT handlers: sync-collection, free-busy-query, calendar-multiget,
//! and calendar-query with recursive nested comp-filter time-range extraction (#302).
use super::{body_error, path, read_body, reply, xml};
use crate::{Body, RequestContext};
use hyper::{Request, Response};
use serde_json::Value;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::MailboxId;
use std::collections::HashSet;

fn instant(value: &str) -> String {
    jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", value)
        .ok()
        .and_then(|dt| jiff::tz::Offset::UTC.to_timestamp(dt).ok())
        .map(|ts| ts.to_string())
        .unwrap_or_default()
}

fn valid_token(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return Some(String::new());
    }
    let value = value.rsplit('/').next()?;
    let number = value.parse::<i64>().ok()?;
    (number >= 0).then(|| number.to_string())
}

fn invalid_token(c: &RequestContext, id: String) -> Response<Body> {
    reply(
        403,
        format!(
            "{}<D:error xmlns:D=\"DAV:\"><D:valid-sync-token/></D:error>",
            xml::HEADER
        ),
        Some("application/xml; charset=utf-8"),
        c.identity.proto,
        id,
    )
}

fn failure(r: &Request<Body>, c: &RequestContext, id: String) -> Response<Body> {
    let body = crate::problem::Problem::new(500, "request failed")
        .instance(r.uri().path())
        .body();
    let mut response = reply(
        500,
        body,
        Some("application/problem+json"),
        c.identity.proto,
        id,
    );
    response.headers_mut().insert(
        "content-language",
        hyper::header::HeaderValue::from_static("en"),
    );
    response
}

/// Recursively extract the first `<C:time-range>` inside nested `<C:comp-filter>`
/// elements (e.g. `<filter><comp-filter name="VCALENDAR"><comp-filter name="VEVENT"><time-range .../>`)
/// plus any non-VCALENDAR component filter names (#302).
fn extract_query_filters<'a>(
    node: &'a xml::Input,
    time_range: &mut Option<&'a xml::Input>,
    comp_types: &mut Vec<String>,
) {
    for child in &node.children {
        if child.ns != xml::CAL {
            continue;
        }
        if child.name == "time-range" && time_range.is_none() {
            *time_range = Some(child);
        } else if child.name == "comp-filter" {
            let comp = child.attr("name").trim().to_ascii_uppercase();
            if !comp.is_empty() && comp != "VCALENDAR" && !comp_types.contains(&comp) {
                comp_types.push(comp);
            }
            extract_query_filters(child, time_range, comp_types);
        }
    }
}

/// Parse a CalDAV resource href (mounted `/caldav/{cal}/{uid}.ics` or unmounted
/// `/{cal}/{uid}.ics`) into `(calendar_id, uid)`.
fn parse_event_href(raw: &str) -> Option<(i64, String)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("/caldav/")
        .or_else(|| trimmed.strip_prefix("caldav/"))
        .unwrap_or(trimmed)
        .trim_matches('/');
    let mut parts = stripped.split('/');
    let cal_str = parts.next()?;
    let file_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let cal_id = cal_str.parse::<i64>().ok()?;
    let uid = file_str.strip_suffix(".ics").unwrap_or(file_str);
    if cal_id <= 0 || uid.is_empty() {
        return None;
    }
    Some((cal_id, uid.to_owned()))
}

pub(super) async fn handle(
    tx: &TxFactory,
    auth: &setjoin_authz::Authorized,
    user: &UserPrincipal,
    r: &mut Request<Body>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mailbox = auth.context().mailbox_id();
    let client_ip = c.identity.client_ip.to_string();
    let bytes = match read_body(r, 1 << 20).await {
        Ok(b) => b,
        Err(status) => return body_error(status, r, c, id),
    };
    let body = String::from_utf8_lossy(&bytes);
    let sync = body.contains("sync-collection");
    let freebusy = !sync && body.contains("free-busy-query");
    let multiget = !sync && !freebusy && body.contains("calendar-multiget");
    let query = !sync && !freebusy && !multiget && body.contains("calendar-query");
    if !sync && !freebusy && !multiget && !query {
        return reply(501, String::new(), None, c.identity.proto, id);
    }
    let name = if sync {
        "sync-collection"
    } else if freebusy {
        "free-busy-query"
    } else if multiget {
        "calendar-multiget"
    } else {
        "calendar-query"
    };
    let namespace = if sync { "DAV:" } else { xml::CAL };
    let Some(root) = xml::parse(&bytes)
        .ok()
        .filter(|n| n.name == name && n.ns == namespace)
    else {
        return reply(400, String::new(), None, c.identity.proto, id);
    };
    let (_, parts) = path(r);
    let calendar = parts
        .first()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if sync {
        // Unlike query, an absent/non-numeric collection is never a home query.
        if parts.first().is_none_or(|s| s.parse::<i64>().is_err()) {
            return reply(404, String::new(), None, c.identity.proto, id);
        }
        let Some(cal) = setjoin_calendar::dav::calendar(tx, user, calendar)
            .await
            .ok()
            .flatten()
        else {
            return reply(404, String::new(), None, c.identity.proto, id);
        };
        let token = root
            .children
            .iter()
            .find(|n| n.name == "sync-token" && n.ns == "DAV:")
            .map_or("", |n| n.text.as_str());
        let Some(since) = valid_token(token) else {
            return invalid_token(c, id);
        };
        let Ok(cal_mb_id) = MailboxId::new(cal.mailbox) else {
            return reply(404, String::new(), None, c.identity.proto, id);
        };
        let Ok(mb_principal) = tx
            .mint_mailbox_from_authorized(auth, cal_mb_id, &client_ip)
            .await
        else {
            return failure(r, c, id);
        };
        let Ok(cal_cap) = mb_principal.require_manage_calendar() else {
            return reply(404, String::new(), None, c.identity.proto, id);
        };
        let changes = match setjoin_calendar::dav::sync(tx, &cal_cap, cal.id, &since).await {
            Ok(Some(raw)) => serde_json::from_str::<Value>(&raw).ok(),
            Ok(None) => return reply(404, String::new(), None, c.identity.proto, id),
            Err(_) => return failure(r, c, id),
        };
        let Some(changes) = changes else {
            return failure(r, c, id);
        };
        if changes["resync"] == true {
            return invalid_token(c, id);
        }
        let mut responses = vec![];
        if let Some(changed) = changes["changed"].as_array() {
            for ch in changed {
                let href = format!("/{calendar}/{}.ics", ch["uid"].as_str().unwrap_or(""));
                responses.push(xml::response(
                    &href,
                    vec![xml::text(
                        "getetag",
                        format!("\"{}\"", ch["etag"].as_str().unwrap_or("")),
                    )],
                    vec![],
                    false,
                ));
            }
        }
        if let Some(removed) = changes["removed"].as_array() {
            for uid in removed {
                responses.push(xml::node(
                    "response",
                    vec![
                        xml::text(
                            "href",
                            format!("/{calendar}/{}.ics", uid.as_str().unwrap_or("")),
                        ),
                        xml::text("status", "HTTP/1.1 404 Not Found"),
                    ],
                ));
            }
        }
        let seq = changes["newToken"]
            .as_str()
            .unwrap_or("")
            .parse::<i64>()
            .unwrap_or(0);
        let token = format!("https://setjoin.invalid/ns/sync/{seq}");
        return reply(
            207,
            xml::multistatus(responses, Some(&token)),
            Some("application/xml; charset=utf-8"),
            c.identity.proto,
            id,
        );
    }
    if freebusy {
        let mut responses = vec![];
        let range = root
            .children
            .iter()
            .find(|n| n.name == "time-range" && n.ns == xml::CAL);
        if let Some(range) = range {
            let start = instant(range.attr("start"));
            let end = instant(range.attr("end"));
            if !start.is_empty() && !end.is_empty() {
                if let Some(cal) = setjoin_calendar::dav::calendar(tx, user, calendar)
                    .await
                    .ok()
                    .flatten()
                {
                    let uid = user.user().get();
                    let raw = if let Ok(mb_id) = MailboxId::new(mailbox) {
                        if let Ok(mb_principal) = tx
                            .mint_mailbox_from_authorized(auth, mb_id, &client_ip)
                            .await
                        {
                            if let Ok(read_cap) = mb_principal.require_read() {
                                tx.run_mailbox_read_pipelined(
                                    &read_cap,
                                    setjoin_calendar::sql::DAV_FREE_BUSY.sql,
                                    &[
                                        (&mailbox, setjoin_pg::Type::INT8),
                                        (&calendar, setjoin_pg::Type::INT8),
                                        (&uid, setjoin_pg::Type::INT8),
                                        (&start, setjoin_pg::Type::TEXT),
                                        (&end, setjoin_pg::Type::TEXT),
                                    ],
                                )
                                .await
                                .ok()
                                .and_then(|rows| {
                                    rows.first().and_then(|r| r.try_get::<_, String>(0).ok())
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(results) = raw
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Vec<Value>>(s).ok())
                    {
                        let want_owner = cal.mailbox.to_string();
                        let owner_email = tx
                            .run_user_read_pipelined(
                                user,
                                "SELECT u.email FROM users u JOIN mailboxes m ON m.user_id = u.id WHERE m.id = $1 AND m.user_id = $2",
                                &[
                                    (&cal.mailbox, setjoin_pg::Type::INT8),
                                    (&uid, setjoin_pg::Type::INT8),
                                ],
                            )
                            .await
                            .ok()
                            .and_then(|rows| {
                                rows.first().and_then(|r| r.try_get::<_, String>(0).ok())
                            })
                            .unwrap_or_default();
                        if !owner_email.is_empty() {
                            for entry in results {
                                // Fail-closed echo verification: only emit the requested owner mailbox.
                                if entry["userId"].as_str() != Some(want_owner.as_str()) {
                                    continue;
                                }
                                let intervals = entry["intervals"]
                                    .as_array()
                                    .map(Vec::as_slice)
                                    .unwrap_or(&[]);
                                let ical = super::ical::vfreebusy(intervals);
                                responses.push(xml::response(
                                    &format!("mailto:{owner_email}"),
                                    vec![xml::property("calendar-data", ical)],
                                    vec![],
                                    false,
                                ));
                            }
                        }
                    }
                }
            }
        }
        return reply(
            207,
            xml::multistatus(responses, None),
            Some("application/xml; charset=utf-8"),
            c.identity.proto,
            id,
        );
    }
    let req = xml::requested(Some(&root));
    if multiget {
        if calendar > 0
            && setjoin_calendar::dav::calendar(tx, user, calendar)
                .await
                .ok()
                .flatten()
                .is_none()
        {
            return reply(404, String::new(), None, c.identity.proto, id);
        }
        let mut seen = HashSet::new();
        let mut responses = vec![];
        for href in root.children.iter().filter(|n| n.name == "href") {
            let Some((href_cal, uid)) = parse_event_href(&href.text) else {
                continue;
            };
            if calendar > 0 && href_cal != calendar {
                continue;
            }
            if !seen.insert((href_cal, uid.clone())) {
                continue;
            }
            if let Ok(Some(raw)) = setjoin_calendar::dav::event(tx, user, href_cal, &uid).await {
                if let Ok(event) = serde_json::from_str::<Value>(&raw) {
                    let item_href = format!("/{href_cal}/{uid}.ics");
                    responses.push(
                        super::event_props(tx, user, &item_href, req.as_deref(), &event).await,
                    );
                }
            }
        }
        return reply(
            207,
            xml::multistatus(responses, None),
            Some("application/xml; charset=utf-8"),
            c.identity.proto,
            id,
        );
    }
    let mut range = None;
    let mut comp_types = Vec::new();
    if let Some(filter) = root.child("filter") {
        extract_query_filters(filter, &mut range, &mut comp_types);
    }
    let after = range.map_or_else(String::new, |r| instant(r.attr("start")));
    let before = range.map_or_else(String::new, |r| instant(r.attr("end")));
    let calendars = if calendar > 0 {
        match setjoin_calendar::dav::calendar(tx, user, calendar)
            .await
            .ok()
            .flatten()
        {
            Some(cal) => vec![cal],
            None => return reply(404, String::new(), None, c.identity.proto, id),
        }
    } else {
        setjoin_calendar::dav::calendars(tx, user)
            .await
            .unwrap_or_default()
    };
    let mut responses = vec![];
    for cal in calendars {
        for event in setjoin_calendar::dav::events(tx, user, cal.id, &after, &before, None)
            .await
            .unwrap_or_default()
        {
            if let Ok(event) = serde_json::from_str::<Value>(&event) {
                if !comp_types.is_empty() {
                    let kind = super::ical::text(&event, "component_type");
                    let kind = if kind.is_empty() { "VEVENT" } else { kind };
                    if !comp_types.iter().any(|wanted| wanted == kind) {
                        continue;
                    }
                }
                let href = format!("/{}/{}.ics", cal.id, super::ical::text(&event, "uid"));
                responses.push(super::event_props(tx, user, &href, req.as_deref(), &event).await);
            }
        }
    }
    reply(
        207,
        xml::multistatus(responses, None),
        Some("application/xml; charset=utf-8"),
        c.identity.proto,
        id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mounted_and_unmounted_event_hrefs() {
        assert_eq!(
            parse_event_href("/caldav/42/ev-1.ics"),
            Some((42, "ev-1".to_owned()))
        );
        assert_eq!(
            parse_event_href("/42/ev-1.ics"),
            Some((42, "ev-1".to_owned()))
        );
        assert_eq!(parse_event_href("/caldav/bad/ev-1.ics"), None);
        assert_eq!(parse_event_href("/caldav/42/a/b.ics"), None);
    }

    #[test]
    fn extracts_nested_comp_filter_time_range() {
        let doc = xml::parse(
            br#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
                  <d:prop><d:getetag/></d:prop>
                  <c:filter>
                    <c:comp-filter name="VCALENDAR">
                      <c:comp-filter name="VEVENT">
                        <c:time-range start="20261201T000000Z" end="20261202T000000Z"/>
                      </c:comp-filter>
                    </c:comp-filter>
                  </c:filter>
                </c:calendar-query>"#,
        )
        .unwrap();
        let mut range = None;
        let mut comps = Vec::new();
        extract_query_filters(doc.child("filter").unwrap(), &mut range, &mut comps);
        let range = range.expect("nested time-range must be found");
        assert_eq!(range.attr("start"), "20261201T000000Z");
        assert_eq!(range.attr("end"), "20261202T000000Z");
        assert_eq!(comps, vec!["VEVENT"]);
    }
}
