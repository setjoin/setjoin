//! Read-only, org-wide GAL through the canonical visibility seam.
use super::super::caldav::xml as caldav_xml;
use super::super::contacts_vcard;
use super::CardDavGalPort;
use super::{book_props, reply, report, xml};
use crate::carddav;
use crate::http::{random_operation, Body, RequestContext};
use hyper::Response;
use serde_json::Value;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::CommandOutcome;
fn string<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or("")
}
/// Strict GAL member name parser: requires exact `u<positive-integer>.vcf` (#304).
fn member(segment: &str) -> Option<i64> {
    let digits = segment.strip_suffix(".vcf")?.strip_prefix('u')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = digits.parse::<i64>().ok()?;
    (id > 0).then_some(id)
}
fn etag(v: &Value) -> String {
    format!(
        "u{}-{}",
        v["id"].as_i64().unwrap_or(0),
        v["updated_micros"].as_i64().unwrap_or(0)
    )
}
fn render(v: &Value) -> String {
    use contacts_vcard::{escape, escape_line};
    let mut body = "BEGIN:VCARD\r\nVERSION:3.0\r\n".to_owned();
    let mut line = |s: String| {
        body.push_str(&escape_line(&s));
        body.push_str("\r\n");
    };
    line(format!(
        "UID:setjoin-gal-u{}",
        v["id"].as_i64().unwrap_or(0)
    ));
    line(format!("FN:{}", escape(string(v, "display_name"))));
    line(format!(
        "N:{};{};;;",
        escape(string(v, "last_name")),
        escape(string(v, "first_name"))
    ));
    for address in v["addresses"].as_array().into_iter().flatten() {
        line(format!(
            "EMAIL;TYPE=INTERNET,WORK{}:{}",
            if address["isPrimary"] == true {
                ",PREF"
            } else {
                ""
            },
            escape(string(address, "email"))
        ));
    }
    for (field, property) in [
        ("phone", "TEL;TYPE=WORK"),
        ("job_title", "TITLE"),
        ("dept_name", "ORG"),
        ("manager_name", "X-MANAGER"),
    ] {
        let value = string(v, field);
        if !value.is_empty() {
            line(format!("{property}:{}", escape(value)));
        }
    }
    if !string(v, "avatar_sha256").is_empty() {
        body.push_str(&format!(
            "PHOTO;VALUE=URI:/blobs/{}\r\n",
            string(v, "avatar_sha256")
        ));
    }
    body.push_str(&format!(
        "KIND:individual\r\nPRODID:-//Mailserver//CardDAV//EN\r\nREV:{}\r\nEND:VCARD\r\n",
        string(v, "rev")
    ));
    body
}
async fn rows(
    gal: Option<&dyn CardDavGalPort>,
    user: &UserPrincipal,
    id: Option<i64>,
    text: &str,
    limit: Option<i64>,
) -> Result<Vec<Value>, setjoin_pg::StatementFailure> {
    gal.ok_or_else(crate::invalid)?
        .search_users(user, id, text, limit)
        .await
}
async fn record(tx: &TxFactory, user: &UserPrincipal, rows: &[Value]) {
    let ids = rows
        .iter()
        .filter_map(|r| r["id"].as_i64())
        .collect::<Vec<_>>();
    let _ = carddav::gal_record(tx, user, &ids).await;
}
fn props(href: &str, req: Option<&[&str]>, row: &Value) -> xml::Element {
    xml::properties(href, req, |name| {
        Some(Some(match name {
            "resourcetype" => xml::text(name, ""),
            "displayname" => {
                if string(row, "display_name").is_empty() {
                    return Some(None);
                } else {
                    xml::text(name, string(row, "display_name"))
                }
            }
            "getetag" => xml::text(name, format!("\"{}\"", etag(row))),
            "getcontenttype" => xml::text(name, "text/vcard; charset=utf-8"),
            "getcontentlength" => return Some(None),
            "address-data" => xml::property(name, render(row)),
            _ => return None,
        }))
    })
}
async fn enabled(tx: &TxFactory) -> bool {
    crate::flag(tx, "feature.gal_carddav", false)
        .await
        .unwrap_or(false)
}
pub(super) async fn get(
    tx: &TxFactory,
    gal: Option<&dyn CardDavGalPort>,
    user: &UserPrincipal,
    parts: &[String],
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    if !enabled(tx).await || parts.len() != 2 {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let Some(member) = member(&parts[1]) else {
        return reply(404, String::new(), None, c.scheme, id);
    };
    let Ok(rows) = rows(gal, user, Some(member), "", None).await else {
        return reply(500, String::new(), None, c.scheme, id);
    };
    let Some(row) = rows.first() else {
        return reply(404, String::new(), None, c.scheme, id);
    };
    record(tx, user, &rows).await;
    let mut response = reply(
        200,
        render(row),
        Some("text/vcard; charset=utf-8"),
        c.scheme,
        id,
    );
    if let Ok(etag) = format!("\"{}\"", etag(row)).parse() {
        response.headers_mut().insert("etag", etag);
    }
    response
}
pub(super) struct Propfind<'a> {
    pub requested: Option<&'a [&'a str]>,
    pub depth: bool,
}

pub(super) async fn propfind(
    tx: &TxFactory,
    gal: Option<&dyn CardDavGalPort>,
    user: &UserPrincipal,
    parts: &[String],
    Propfind {
        requested: req,
        depth,
    }: Propfind<'_>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    if !enabled(tx).await {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let mut responses = vec![];
    if parts.len() == 1 {
        responses.push(book_props(
            "/carddav/gal/",
            req,
            "Global Address List",
            "Company directory (read-only)",
        ));
        if depth {
            let Ok(rows) = rows(gal, user, None, "", None).await else {
                return reply(500, String::new(), None, c.scheme, id);
            };
            record(tx, user, &rows).await;
            for row in rows {
                responses.push(props(
                    &format!("/carddav/gal/u{}.vcf", row["id"].as_i64().unwrap_or(0)),
                    req,
                    &row,
                ));
            }
        }
    } else {
        let Some(member) = member(&parts[1]) else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let Ok(rows) = rows(gal, user, Some(member), "", None).await else {
            return reply(500, String::new(), None, c.scheme, id);
        };
        let Some(row) = rows.first() else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        record(tx, user, &rows).await;
        responses.push(props(&format!("/carddav/gal/{}", parts[1]), req, row));
    }
    reply(
        207,
        xml::multistatus(responses, None),
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}
pub(super) fn read_only(c: &RequestContext<'_>, id: String) -> Response<Body> {
    reply(403,format!("{}<D:error xmlns:D=\"DAV:\"><D:cannot-modify-protected-property/><D:responsedescription>The Global Address List is read-only; directory changes come from the admin console / AD sync.</D:responsedescription></D:error>",caldav_xml::HEADER),Some("application/xml; charset=utf-8"),c.scheme,id)
}
pub(super) async fn report(
    tx: &TxFactory,
    gal: Option<&dyn CardDavGalPort>,
    user: &UserPrincipal,
    bytes: &[u8],
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    if !enabled(tx).await {
        return reply(404, String::new(), None, c.scheme, id);
    }
    let body = String::from_utf8_lossy(bytes);
    let name = if body.contains("sync-collection") {
        "sync-collection"
    } else if body.contains("addressbook-multiget") {
        "addressbook-multiget"
    } else if body.contains("addressbook-query") {
        "addressbook-query"
    } else {
        return reply(501, String::new(), None, c.scheme, id);
    };
    let ns = if name == "sync-collection" {
        "DAV:"
    } else {
        xml::CARD
    };
    let Some(root) = xml::parse(bytes)
        .ok()
        .filter(|r| r.name == name && r.ns == ns)
    else {
        return reply(400, String::new(), None, c.scheme, id);
    };
    if name == "sync-collection" {
        let token = root
            .children
            .iter()
            .find(|n| n.name == "sync-token" && n.ns == "DAV:")
            .map_or("", |n| n.text.trim());
        let pair = if token.is_empty() {
            Some((0, 0))
        } else {
            token
                .rsplit('/')
                .next()
                .and_then(|s| s.split_once('-'))
                .and_then(|(m, c)| Some((m.parse::<i64>().ok()?, c.parse::<i64>().ok()?)))
                .filter(|(m, c)| *m >= 0 && *c >= 0)
        };
        let Some((micros, count)) = pair else {
            return report::invalid_token(c, id);
        };
        let Some(operation) = random_operation() else {
            return reply(503, String::new(), None, c.scheme, id);
        };
        let changes = match carddav::gal_sync(tx, user, micros, count, operation).await {
            CommandOutcome::Committed(carddav::GalSync::Missing) => {
                return reply(404, String::new(), None, c.scheme, id)
            }
            CommandOutcome::Committed(carddav::GalSync::Resync) => {
                return report::invalid_token(c, id)
            }
            CommandOutcome::Committed(carddav::GalSync::Changes(changes)) => changes,
            CommandOutcome::Unknown { operation } => {
                return crate::http::unknown_outcome(
                    &setjoin_pg::operation_hex(operation),
                    c.scheme,
                    &id,
                )
            }
            CommandOutcome::RolledBack(_) => return reply(500, String::new(), None, c.scheme, id),
        };
        let mut responses = vec![];
        for row in changes.changed {
            responses.push(caldav_xml::response(
                &format!("/carddav/gal/u{}.vcf", row.id),
                vec![xml::text("getetag", format!("\"{}\"", row.etag))],
                vec![],
                false,
            ));
        }
        for row in changes.removed {
            responses.push(xml::node(
                "response",
                vec![
                    xml::text("href", format!("/carddav/gal/u{}.vcf", row.id)),
                    xml::text("status", "HTTP/1.1 404 Not Found"),
                ],
            ));
        }
        let token = format!(
            "{}gal/{}-{}",
            super::super::dav_wire::SYNC_TOKEN,
            changes.new_micros,
            changes.new_count
        );
        return reply(
            207,
            xml::multistatus(responses, Some(&token)),
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    match carddav::primary_mailbox(tx, user).await {
        Ok(Some(_)) => {}
        Ok(None) => return reply(404, String::new(), None, c.scheme, id),
        Err(_) => return reply(500, String::new(), None, c.scheme, id),
    }
    let req = xml::requested(Some(&root));
    let mut selected = vec![];
    if name == "addressbook-multiget" {
        for href in root.children.iter().filter(|h| h.name == "href") {
            let value = href.text.trim().trim_matches('/');
            let value = value.strip_prefix("carddav/").unwrap_or(value);
            let value = value.strip_prefix("gal/").unwrap_or(value);
            if let Some(member_id) = member(value) {
                let Ok(batch) = rows(gal, user, Some(member_id), "", None).await else {
                    return reply(500, String::new(), None, c.scheme, id);
                };
                selected.extend(batch);
            }
        }
    } else {
        let text = root
            .child("filter")
            .and_then(|f| {
                f.children
                    .iter()
                    .find(|n| n.name == "prop-filter" && n.ns == xml::CARD)
            })
            .and_then(|f| {
                f.children
                    .iter()
                    .find(|n| n.name == "text-match" && n.ns == xml::CARD)
            })
            .map_or("", |n| n.text.as_str());
        let Ok(batch) = rows(gal, user, None, text, Some(1000)).await else {
            return reply(500, String::new(), None, c.scheme, id);
        };
        selected = batch;
    }
    record(tx, user, &selected).await;
    let responses = selected
        .iter()
        .map(|row| {
            props(
                &format!("/carddav/gal/u{}.vcf", row["id"].as_i64().unwrap_or(0)),
                req.as_deref(),
                row,
            )
        })
        .collect();
    reply(
        207,
        xml::multistatus(responses, None),
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}

#[cfg(test)]
mod tests {
    use super::member;

    #[test]
    fn member_requires_u_prefix_and_vcf_extension() {
        assert_eq!(member("u42.vcf"), Some(42));
        assert_eq!(member("42.vcf"), None);
        assert_eq!(member("u42"), None);
        assert_eq!(member("42"), None);
        assert_eq!(member("u0.vcf"), None);
        assert_eq!(member("u01.vcf"), None);
        assert_eq!(member("u-1.vcf"), None);
        assert_eq!(member("u+1.vcf"), None);
        assert_eq!(member("u.vcf"), None);
        assert_eq!(member("not-a-member"), None);
    }
}
