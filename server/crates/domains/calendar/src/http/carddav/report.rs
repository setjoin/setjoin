//! CardDAV REPORT dispatch, strict XML roots and scoped collection deltas.
use super::super::caldav::xml as caldav_xml;
use super::super::contacts_vcard;
use super::CardDavGalPort;
use super::{contact_props, query, read_body, reply, xml, MOUNT};
use crate::http::{Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::MailboxId;

pub(super) fn report_kind(root: &xml::Input) -> Result<&str, u16> {
    let namespace = match root.name.as_str() {
        "sync-collection" => "DAV:",
        "addressbook-multiget" | "addressbook-query" => xml::CARD,
        _ => return Err(501),
    };
    if root.ns != namespace {
        return Err(400);
    }
    Ok(&root.name)
}

fn report_book(parts: &[String], kind: &str) -> Option<i64> {
    match parts {
        [] if matches!(kind, "addressbook-query" | "addressbook-multiget") => Some(0),
        [id] => id.parse::<i64>().ok().filter(|id| *id > 0),
        _ => None,
    }
}

pub(super) fn sync_token(root: &xml::Input) -> Option<&str> {
    let mut tokens = root
        .children
        .iter()
        .filter(|n| n.name == "sync-token" && n.ns == "DAV:");
    match (tokens.next(), tokens.next()) {
        (None, _) => Some(""),
        (Some(token), None) if token.children.is_empty() => Some(token.text.trim()),
        _ => None,
    }
}

fn valid_token(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return Some(String::new());
    }
    let number = value.rsplit('/').next()?.parse::<i64>().ok()?;
    (number >= 0).then(|| number.to_string())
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
    if matches!(parts.as_slice(), [part] if part == "gal") {
        return super::gal::report(tx, gal, user, &bytes, c, id).await;
    }
    let Ok(root) = query::report_tree(&bytes) else {
        return reply(400, String::new(), None, c.scheme, id);
    };
    let kind = match report_kind(&root) {
        Ok(kind) => kind,
        Err(status) => return reply(status, String::new(), None, c.scheme, id),
    };
    let Some(book) = report_book(&parts, kind) else {
        return reply(404, String::new(), None, c.scheme, id);
    };
    if kind == "sync-collection" {
        let book = match crate::carddav::book(tx, user, book).await {
            Ok(Some(book)) => book,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return reply(500, String::new(), None, c.scheme, id),
        };
        let Some(since) = sync_token(&root).and_then(valid_token) else {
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
    use super::{parse_contact_href, query, report_book, report_kind, sync_token};

    #[test]
    fn reports_never_widen_invalid_targets_to_the_home_or_parent_book() {
        for kind in [
            "addressbook-query",
            "addressbook-multiget",
            "sync-collection",
        ] {
            assert_eq!(report_book(&["42".into()], kind), Some(42));
            for id in ["bad", "0", "-1", "9223372036854775808"] {
                assert_eq!(report_book(&[id.into()], kind), None, "{kind} {id}");
            }
            for id in ["42", "gal"] {
                assert_eq!(report_book(&[id.into(), "u1.vcf".into()], kind), None);
            }
        }
        assert_eq!(report_book(&[], "addressbook-query"), Some(0));
        assert_eq!(report_book(&[], "addressbook-multiget"), Some(0));
        assert_eq!(report_book(&[], "sync-collection"), None);
    }

    #[test]
    fn report_names_in_directory_search_text_do_not_change_dispatch() {
        let root = query::report_tree(
            br#"<addressbook-query xmlns="urn:ietf:params:xml:ns:carddav">
                <filter><prop-filter name="FN">
                    <text-match>sync-collection addressbook-multiget</text-match>
                </prop-filter></filter>
            </addressbook-query>"#,
        )
        .unwrap();
        assert_eq!(report_kind(&root), Ok("addressbook-query"));
    }

    #[test]
    fn personal_and_gal_sync_allow_omission_but_reject_ambiguous_tokens() {
        for (fields, expected) in [
            ("", Some("")),
            ("<sync-token/>", Some("")),
            ("<sync-token>42</sync-token>", Some("42")),
            ("<sync-token>42-3</sync-token>", Some("42-3")),
            ("<sync-token/><sync-token>42</sync-token>", None),
            ("<sync-token>4<other/>2</sync-token>", None),
        ] {
            let doc = format!(r#"<sync-collection xmlns="DAV:">{fields}</sync-collection>"#);
            let root = query::report_tree(doc.as_bytes()).unwrap();
            assert_eq!(report_kind(&root), Ok("sync-collection"));
            assert_eq!(sync_token(&root), expected, "{fields}");
        }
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
