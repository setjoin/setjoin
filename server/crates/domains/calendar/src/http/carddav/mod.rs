//! CardDAV HTTP compatibility layer (#427, #684).
pub mod gal;
pub mod report;
pub mod write;
pub mod xml;

use super::caldav::{read_body, reply};
use super::contacts_vcard;
use super::{language, random_operation, Body, BoxFuture, RequestContext};
use crate::{carddav, flag};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_http_wire::{go_utf8, request_id, unescape_percent, Problem};

/// Narrow worker-credential port for Global Address List queries (`WorkerPool` in `bins/setjoind`).
pub trait CardDavGalPort: Send + Sync {
    fn search_users<'a>(
        &'a self,
        user: &'a UserPrincipal,
        id: Option<i64>,
        text: &'a str,
        limit: Option<i64>,
    ) -> BoxFuture<'a, Vec<serde_json::Value>>;
}

pub fn matches(raw_path: &str) -> bool {
    go_utf8(&unescape_percent(raw_path)).starts_with("/carddav/")
}

pub async fn handle(
    tx: &TxFactory,
    gal_port: Option<&dyn CardDavGalPort>,
    auth: &Authorized,
    user_principal: &UserPrincipal,
    mut r: Request<Body>,
    c: RequestContext<'_>,
) -> Response<Body> {
    let id = request_id(
        r.headers().get("x-request-id"),
        random_operation().unwrap_or([0; 16]),
    );
    if !r.uri().path().starts_with("/carddav") {
        return reply(
            404,
            "404 page not found\n".into(),
            Some("text/plain; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    if r.method() == Method::OPTIONS {
        let mut response = reply(200, String::new(), None, c.scheme, id);
        response.headers_mut().insert(
            "dav",
            hyper::header::HeaderValue::from_static("1, 2, addressbook"),
        );
        response.headers_mut().insert(
            "allow",
            hyper::header::HeaderValue::from_static(match path(&r).1.first().map(String::as_str) {
                Some("gal") => "OPTIONS, GET, PROPFIND, REPORT",
                Some("principals") => "OPTIONS, PROPFIND",
                _ => "OPTIONS, GET, PUT, DELETE, PROPFIND, REPORT",
            }),
        );
        return response;
    }
    if matches!(*r.method(), Method::PUT | Method::DELETE) {
        return write::handle(tx, user_principal, r, &c, id).await;
    }
    if r.method().as_str() == "REPORT" {
        if path(&r).1.first().is_some_and(|p| p == "principals") {
            return reply(405, String::new(), None, c.scheme, id);
        }
        return report::handle(tx, gal_port, auth, user_principal, &mut r, &c, id).await;
    }
    if r.method() == Method::GET {
        let (_, parts) = path(&r);
        if parts.first().is_some_and(|p| p == "gal") {
            return gal::get(tx, gal_port, user_principal, &parts, &c, id).await;
        }
        if parts.first().is_some_and(|p| p == "principals") {
            return reply(405, String::new(), None, c.scheme, id);
        }
        if parts.len() != 2 {
            return reply(404, String::new(), None, c.scheme, id);
        }
        let uid = parts[1].strip_suffix(".vcf").unwrap_or(&parts[1]);
        let contact = carddav::get_contact(tx, user_principal, parts[0].parse().unwrap_or(0), uid)
            .await
            .ok()
            .flatten();
        let Some((data, etag)) =
            contact.and_then(|c| contacts_vcard::render(&c.row).map(|data| (data, c.etag)))
        else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let mut response = reply(200, data, Some("text/vcard; charset=utf-8"), c.scheme, id);
        if let Ok(etag) = format!("\"{etag}\"").parse() {
            response.headers_mut().insert("etag", etag);
        }
        return response;
    }
    if r.method().as_str() == "PROPFIND" {
        let bytes = match read_body(&mut r, 1 << 20).await {
            Ok(b) => b,
            Err(status) => return body_error(status, &r, &c, id),
        };
        let parsed = xml::parse(&bytes).ok().filter(|p| p.name == "propfind");
        let req = xml::requested(parsed.as_ref());
        let (path, parts) = path(&r);
        if parts.first().is_some_and(|p| p == "gal") {
            return gal::propfind(
                tx,
                gal_port,
                user_principal,
                &parts,
                req.as_deref(),
                r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0"),
                &c,
                id,
            )
            .await;
        }
        if parts.first().is_some_and(|p| p == "principals") {
            let user_id = auth.context().user_id();
            if parts.len() != 2 || parts[1].parse::<i64>().ok() != Some(user_id) {
                return reply(404, String::new(), None, c.scheme, id);
            }
            let principal_href = format!("/carddav/principals/{user_id}/");
            let email = auth.context().email();
            let responses = vec![xml::properties(&principal_href, req.as_deref(), |name| {
                Some(Some(match name {
                    "resourcetype" => xml::node(
                        name,
                        vec![xml::text("collection", ""), xml::text("principal", "")],
                    ),
                    "displayname" => {
                        if email.is_empty() {
                            return Some(None);
                        }
                        xml::text(name, email)
                    }
                    "addressbook-home-set" => xml::node(name, vec![xml::text("href", "/carddav/")])
                        .attr("xmlns", xml::CARD),
                    "principal-URL" | "current-user-principal" => {
                        xml::node(name, vec![xml::text("href", &principal_href)])
                    }
                    _ => return None,
                }))
            })];
            return reply(
                207,
                xml::multistatus(responses, None),
                Some("application/xml; charset=utf-8"),
                c.scheme,
                id,
            );
        }
        let mut responses = vec![];
        if parts.is_empty() {
            let user = auth.context().user_id();
            let principal_href = format!("/carddav/principals/{user}/");
            responses.push(xml::properties("/carddav/", req.as_deref(), |name| {
                Some(Some(match name {
                    "resourcetype" => xml::node(name, vec![xml::text("collection", "")]),
                    "displayname" => xml::text(name, "Contacts"),
                    "addressbook-home-set" => xml::node(name, vec![xml::text("href", "/carddav/")])
                        .attr("xmlns", xml::CARD),
                    "principal-URL" | "current-user-principal" => {
                        xml::node(name, vec![xml::text("href", &principal_href)])
                    }
                    _ => return None,
                }))
            }));
            if r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0") {
                for book in carddav::books(tx, user_principal).await.unwrap_or_default() {
                    responses.push(book_props(
                        &format!("/carddav/{}/", book.id),
                        req.as_deref(),
                        &book.name,
                        &book.description,
                    ));
                }
                if flag(tx, "feature.gal_carddav", false)
                    .await
                    .unwrap_or(false)
                {
                    responses.push(book_props(
                        "/carddav/gal/",
                        req.as_deref(),
                        "Global Address List",
                        "Company directory (read-only)",
                    ));
                }
            }
        } else if parts.len() == 1 {
            if let Ok(Some(book)) =
                carddav::book(tx, user_principal, parts[0].parse().unwrap_or(0)).await
            {
                responses.push(book_props(
                    &format!("/carddav/{}/", book.id),
                    req.as_deref(),
                    &book.name,
                    &book.description,
                ));
                if r.headers().get("depth").and_then(|h| h.to_str().ok()) != Some("0") {
                    let contacts = carddav::list_contacts(tx, user_principal, book.id)
                        .await
                        .unwrap_or_default();
                    let rendered = contacts
                        .iter()
                        .map(|c| contacts_vcard::render(&c.row))
                        .collect::<Option<Vec<_>>>();
                    if let Some(rendered) = rendered {
                        for (contact, data) in contacts.iter().zip(rendered) {
                            responses.push(contact_props(
                                &format!("/carddav/{}/{}.vcf", book.id, contact.row.uid),
                                req.as_deref(),
                                contact,
                                &data,
                            ));
                        }
                    }
                }
            }
        } else if let Ok(Some(contact)) = carddav::get_contact(
            tx,
            user_principal,
            parts[0].parse().unwrap_or(0),
            parts[1].strip_suffix(".vcf").unwrap_or(&parts[1]),
        )
        .await
        {
            if let Some(data) = contacts_vcard::render(&contact.row) {
                responses.push(contact_props(
                    &format!("/carddav{path}"),
                    req.as_deref(),
                    &contact,
                    &data,
                ));
            }
        }
        return reply(
            207,
            xml::multistatus(responses, None),
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    reply(405, String::new(), None, c.scheme, id)
}

fn path(r: &Request<Body>) -> (String, Vec<String>) {
    let decoded = go_utf8(&unescape_percent(r.uri().path()));
    let raw = decoded.strip_prefix("/carddav").unwrap_or(&decoded);
    let mut parts = vec![];
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part.to_owned()),
        }
    }
    (format!("/{}", parts.join("/")), parts)
}

fn book_props(href: &str, req: Option<&[&str]>, name: &str, description: &str) -> xml::Element {
    xml::properties(href, req, |prop| {
        Some(Some(match prop {
            "resourcetype" => xml::node(
                prop,
                vec![
                    xml::text("collection", ""),
                    xml::text("addressbook", "").attr("xmlns", xml::CARD),
                ],
            ),
            "displayname" => {
                if name.is_empty() {
                    return Some(None);
                } else {
                    xml::text(prop, name)
                }
            }
            "addressbook-description" => {
                if description.is_empty() {
                    return Some(None);
                } else {
                    xml::property(prop, description)
                }
            }
            "getcontenttype" => xml::text(prop, "text/vcard"),
            "supported-address-data" => xml::supported_data(),
            "supported-report-set" => xml::reports(),
            _ => return None,
        }))
    })
}

fn body_error(
    status: u16,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let mut p = Problem::new(
        status,
        if status == 413 {
            "request body exceeds the allowed size"
        } else {
            "could not read request body"
        },
    );
    if status == 413 {
        p.kind = "https://setjoin.com/errors/too-large";
    }
    let decoded = go_utf8(&unescape_percent(r.uri().path()));
    let instance = decoded.strip_prefix("/carddav").unwrap_or(&decoded);
    p.instance = instance;
    let mut response = reply(
        status,
        p.body(),
        Some("application/problem+json"),
        c.scheme,
        id,
    );
    if let Ok(lang) = language(r).parse() {
        response.headers_mut().insert("content-language", lang);
    }
    response
}

fn contact_props(
    href: &str,
    req: Option<&[&str]>,
    contact: &carddav::Contact,
    data: &str,
) -> xml::Element {
    xml::properties(href, req, |name| {
        Some(Some(match name {
            "resourcetype" => xml::text(name, ""),
            "displayname" => {
                if contact.row.display_name.is_empty() {
                    return Some(None);
                } else {
                    xml::text(name, &contact.row.display_name)
                }
            }
            "getetag" => xml::text(name, format!("\"{}\"", contact.etag)),
            "getcontenttype" => xml::text(name, "text/vcard; charset=utf-8"),
            "getcontentlength" => return Some(None),
            "address-data" => xml::property(name, data),
            _ => return None,
        }))
    })
}
