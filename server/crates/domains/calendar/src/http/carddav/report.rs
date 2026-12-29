//! CardDAV REPORT dispatch, strict XML roots and scoped collection deltas.
use super::super::caldav::xml as caldav_xml;
use super::super::contacts_vcard;
use super::CardDavGalPort;
use super::{contact_props, query, read_body, reply, xml, MOUNT};
use crate::http::{Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::MailboxId;

fn parse_report(bytes: &[u8], parts: &[String]) -> Result<xml::Input, u16> {
    let root = if parts.first().is_some_and(|p| p == "gal") {
        xml::parse(bytes)
    } else {
        query::report_tree(bytes)
    }
    .map_err(|_| 400u16)?;
    let namespace = match root.name.as_str() {
        "sync-collection" => "DAV:",
        "addressbook-multiget" | "addressbook-query" => xml::CARD,
        _ => return Err(501),
    };
    if root.ns != namespace {
        return Err(400);
    }
    if root.name == "sync-collection" {
        let [book] = parts else { return Err(404) };
        if book != "gal" && !book.parse::<i64>().is_ok_and(|id| id > 0) {
            return Err(404);
        }
    }
    Ok(root)
}
pub(super) fn invalid_token(c: &RequestContext<'_>, id: String) -> Response<Body> {
    reply(
        403,
        format!(
            "{}<D:error xmlns:D=\"DAV:\"><D:valid-sync-token/></D:error>",
            caldav_xml::HEADER
        ),
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}
/// Parse a CardDAV contact href (mounted `/carddav/{book}/{uid}.vcf` or unmounted
/// `/{book}/{uid}.vcf`) into `(addressbook_id, uid)` (#304).
fn parse_contact_href(raw: &str) -> Option<(i64, String)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("/carddav/")
        .or_else(|| trimmed.strip_prefix("carddav/"))
        .unwrap_or(trimmed)
        .trim_matches('/');
    let mut parts = stripped.split('/');
    let book_str = parts.next()?;
    let file_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let book_id = book_str.parse::<i64>().ok()?;
    let uid = file_str.strip_suffix(".vcf").unwrap_or(file_str);
    if book_id <= 0 || uid.is_empty() {
        return None;
    }
    Some((book_id, uid.to_owned()))
}
pub(super) async fn handle(
    tx: &TxFactory,
    gal: Option<&dyn CardDavGalPort>,
    auth: &setjoin_authz::Authorized,
    user: &UserPrincipal,
    r: &mut Request<Body>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let client_ip = c.client_ip.to_string();
    let bytes = match read_body(r, 1 << 20).await {
        Ok(b) => b,
        Err(status) => return MOUNT.body_error(status, r, c, id),
    };
    let (_, parts) = MOUNT.path(r);
    let root = match parse_report(&bytes, &parts) {
        Ok(root) => root,
        Err(status) => return reply(status, String::new(), None, c.scheme, id),
    };
    if parts.first().is_some_and(|p| p == "gal") {
        return super::gal::report(tx, gal, user, root, c, id).await;
    }
    let kind = root.name.as_str();
    let book = parts
        .first()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if kind == "sync-collection" {
        let book = match crate::carddav::book(tx, user, book).await {
            Ok(Some(book)) => book,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return reply(500, String::new(), None, c.scheme, id),
        };
        let Some(since) = super::super::caldav::report::sync_cursor(&root) else {
            return invalid_token(c, id);
        };
        let Ok(book_mb_id) = MailboxId::new(book.mailbox) else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let Ok(mb_principal) = tx
            .mint_mailbox_from_authorized(auth, book_mb_id, &client_ip)
            .await
        else {
            return reply(500, String::new(), None, c.scheme, id);
        };
        let Ok(read_cap) = mb_principal.require_read() else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let raw = match crate::carddav::sync(tx, &read_cap, &book, &since).await {
            Ok(Some(raw)) => raw,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return reply(500, String::new(), None, c.scheme, id),
        };
        let response = match super::super::dav_wire::sync_response(
            &raw,
            |uid| format!("/carddav/{}/{uid}.vcf", book.id),
            xml::multistatus,
        ) {
            Ok(Some(delta)) => delta,
            Ok(None) => return invalid_token(c, id),
            Err(_) => return reply(500, String::new(), None, c.scheme, id),
        };
        return reply(
            207,
            response,
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    let req = xml::requested(Some(&root));
    let multi = kind == "addressbook-multiget";
    let contacts = if multi {
        let mut keys = std::collections::HashSet::new();
        let mut uids = vec![];
        for href in root.children.iter().filter(|p| p.name == "href") {
            let Some((href_book, uid)) = parse_contact_href(&href.text) else {
                continue;
            };
            if book > 0 && href_book != book {
                continue;
            }
            if keys.insert((href_book, uid.clone())) {
                uids.push(uid);
            }
        }
        if uids.is_empty() {
            vec![]
        } else {
            // Filter strictly by the requested (href_book, uid) pair (#304).
            let Ok(contacts) = crate::carddav::contacts_by_uids(tx, user, &uids).await else {
                return reply(500, String::new(), None, c.scheme, id);
            };
            contacts
                .into_iter()
                .filter(|c| {
                    keys.contains(&(c.book, c.row.uid.clone())) && (book <= 0 || c.book == book)
                })
                .collect()
        }
    } else {
        // Only the home collection can search all of this actor's books.
        if !parts.is_empty() && (parts.len() != 1 || book <= 0) {
            return reply(404, String::new(), None, c.scheme, id);
        }
        if book > 0 {
            match crate::carddav::book(tx, user, book).await {
                Ok(Some(_)) => {}
                Ok(None) => return reply(404, String::new(), None, c.scheme, id),
                Err(_) => return reply(500, String::new(), None, c.scheme, id),
            }
        }
        let search = match query::compile(&root) {
            Ok(search) => search,
            Err(query::Error::Invalid) => return reply(400, String::new(), None, c.scheme, id),
            Err(error) => {
                let precondition = if error == query::Error::Collation {
                    "supported-collation"
                } else {
                    "supported-filter"
                };
                return reply(
                    403,
                    format!(
                        "{}<D:error xmlns:D=\"DAV:\" xmlns:C=\"{}\"><C:{precondition}/></D:error>",
                        caldav_xml::HEADER,
                        xml::CARD
                    ),
                    Some("application/xml; charset=utf-8"),
                    c.scheme,
                    id,
                );
            }
        };
        let Ok(contacts) = crate::carddav::search_contacts(tx, user, book, &search).await else {
            return reply(500, String::new(), None, c.scheme, id);
        };
        contacts
    };
    let mut responses = Vec::with_capacity(contacts.len());
    for contact in contacts {
        let Some(data) = contacts_vcard::render(&contact.row) else {
            return reply(500, String::new(), None, c.scheme, id);
        };
        responses.push(contact_props(
            &format!("/carddav/{}/{}.vcf", contact.book, contact.row.uid),
            req.as_deref(),
            &contact,
            &data,
        ));
    }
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
    use super::{parse_contact_href, parse_report};
    use crate::http::dav_wire::sync_token;

    #[test]
    fn sync_requires_a_collection_and_one_explicit_token() {
        let doc = br#"<sync-collection xmlns="DAV:"><sync-token/></sync-collection>"#;
        assert_eq!(parse_report(doc, &[]).err(), Some(404));
        assert_eq!(parse_report(doc, &["0".into()]).err(), Some(404));
        for book in ["7", "gal"] {
            let parts = [book.to_owned()];
            let root = parse_report(doc, &parts).unwrap();
            assert_eq!(sync_token(&root), Some(""));
            assert_eq!(
                parse_report(doc, &[book.into(), "u1.vcf".into()]).err(),
                Some(404)
            );
            for fields in [
                "",
                "<sync-token/><sync-token>9</sync-token>",
                "<sync-token>4<other/>2</sync-token>",
            ] {
                let body = format!(r#"<sync-collection xmlns="DAV:">{fields}</sync-collection>"#);
                let root = parse_report(body.as_bytes(), &parts).unwrap();
                assert_eq!(sync_token(&root), None, "{book} {fields}");
            }
        }
    }

    #[test]
    fn directory_query_text_does_not_select_a_sync_report() {
        let doc = br#"<addressbook-query xmlns="urn:ietf:params:xml:ns:carddav">
            <filter><prop-filter name="FN">
                <text-match>sync-collection</text-match>
            </prop-filter></filter>
        </addressbook-query>"#;
        let root = parse_report(doc, &["gal".into()]).unwrap();
        assert_eq!(root.name, "addressbook-query");
    }

    #[test]
    fn parses_mounted_and_unmounted_contact_hrefs() {
        assert_eq!(
            parse_contact_href("/carddav/99/c1.vcf"),
            Some((99, "c1".to_owned()))
        );
        assert_eq!(
            parse_contact_href("/99/c1.vcf"),
            Some((99, "c1".to_owned()))
        );
        assert_eq!(parse_contact_href("/carddav/0/c1.vcf"), None);
        assert_eq!(parse_contact_href("/carddav/bad/c1.vcf"), None);
    }
}
