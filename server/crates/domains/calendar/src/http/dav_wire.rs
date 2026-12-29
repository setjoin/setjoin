//! Common DAV mount handling and problem responses for CalDAV and CardDAV.

use super::{language, Body, RequestContext};
use hyper::{Request, Response};
use setjoin_http_wire::{problem::Problem, response::json_response};

pub fn reply(
    status: u16,
    body: String,
    content_type: Option<&'static str>,
    scheme: &str,
    id: String,
) -> Response<Body> {
    let status =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    if content_type.is_none() && body.is_empty() {
        return setjoin_http_wire::response::empty_response(status, scheme, &id);
    }
    let mut response = json_response(body, status, scheme, &id);
    response.headers_mut().remove("content-type");
    if let Some(ct) = content_type {
        response
            .headers_mut()
            .insert("content-type", hyper::header::HeaderValue::from_static(ct));
    }
    response
}

pub(super) const SYNC_TOKEN: &str = "https://setjoin.invalid/ns/sync/";

pub(super) fn sync_token(root: &super::caldav::xml::Input) -> Option<&str> {
    let mut tokens = root
        .children
        .iter()
        .filter(|n| n.name == "sync-token" && n.ns == "DAV:");
    let token = tokens.next()?;
    if tokens.next().is_some() || !token.children.is_empty() {
        return None;
    }
    Some(token.text.trim())
}

// Legacy rows may lack validators. Never advertise a shared empty tag.
pub(super) fn quoted_etag(tag: &str) -> Option<String> {
    (!tag.is_empty() && tag.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
        .then(|| format!("\"{tag}\""))
}

/// CalDAV and CardDAV use the same collection reducer. A resync demand
/// carries no usable token. Never let a client advance past a broken row.
pub(super) fn sync_response(
    raw: &str,
    href: impl Fn(&str) -> String,
    multistatus: fn(Vec<super::caldav::xml::Element>, Option<&str>) -> String,
) -> Result<Option<String>, setjoin_pg::StatementFailure> {
    use super::caldav::xml;
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Changes {
        resync: bool,
        new_token: String,
        changed: Vec<Changed>,
        removed: Vec<String>,
    }
    #[derive(serde::Deserialize)]
    struct Changed {
        uid: String,
        etag: String,
    }
    let changes: Changes = serde_json::from_str(raw).map_err(|_| crate::invalid())?;
    if changes.resync {
        return Ok(None);
    }
    let seq = changes
        .new_token
        .parse::<i64>()
        .map_err(|_| crate::invalid())?;
    // Multiget reads the literal UID, while GET decodes the path before splitting.
    let mut uids = changes
        .changed
        .iter()
        .map(|row| &row.uid)
        .chain(&changes.removed);
    if seq < 0
        || uids.any(|uid| {
            uid.is_empty()
                || uid.contains(['/', '\\', '?', '#', '%', ' '])
                || uid.chars().any(char::is_control)
        })
    {
        return Err(crate::invalid());
    }
    let mut responses = Vec::with_capacity(changes.changed.len() + changes.removed.len());
    for row in changes.changed {
        let tag = quoted_etag(&row.etag).ok_or_else(crate::invalid)?;
        responses.push(xml::response(
            &href(&row.uid),
            vec![xml::text("getetag", tag)],
            vec![],
            false,
        ));
    }
    for uid in changes.removed {
        responses.push(xml::node(
            "response",
            vec![
                xml::text("href", href(&uid)),
                xml::text("status", "HTTP/1.1 404 Not Found"),
            ],
        ));
    }
    Ok(Some(multistatus(
        responses,
        Some(&format!("{SYNC_TOKEN}{seq}")),
    )))
}

pub(super) struct Mount(pub(super) &'static str);

impl Mount {
    pub(super) fn matches(&self, raw_path: &str) -> bool {
        setjoin_http_wire::query::path_text(raw_path)
            .strip_prefix(self.0)
            .is_some_and(|suffix| suffix.starts_with('/'))
    }

    fn stripped_path(&self, r: &Request<Body>) -> String {
        let decoded = setjoin_http_wire::query::path_text(r.uri().path());
        decoded.strip_prefix(self.0).unwrap_or(&decoded).to_owned()
    }

    pub(super) fn path(&self, r: &Request<Body>) -> (String, Vec<String>) {
        let raw = self.stripped_path(r);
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

    pub(super) fn body_error(
        &self,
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
            p = p.kind("https://setjoin.com/errors/too-large");
        }
        let instance = self.stripped_path(r);
        p = p.instance(&instance);
        let mut response = reply(
            status,
            p.body(),
            Some("application/problem+json"),
            c.scheme,
            id,
        );
        if let Ok(lang) = language(r.headers()).parse() {
            response.headers_mut().insert("content-language", lang);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::caldav::xml;

    #[test]
    fn sync_withholds_the_entire_delta_for_an_unusable_resource_href() {
        for uid in [
            "",
            "team/event",
            "team\\event",
            "team%2Fevent",
            "one two",
            "one?two",
            "one#two",
            "one\ntwo",
        ] {
            for (changed, removed) in [(uid, "three"), ("two", uid)] {
                let raw = serde_json::json!({
                    "resync": false, "newToken": "9",
                    "changed": [{"uid": "one", "etag": "v1"}, {"uid": changed, "etag": "v2"}],
                    "removed": [removed]
                });
                let result = sync_response(
                    &raw.to_string(),
                    |uid| format!("/1/{uid}.ics"),
                    xml::multistatus,
                );
                assert!(result.is_err(), "changed={changed:?}, removed={removed:?}");
            }
        }
    }

    #[test]
    fn sync_withholds_the_entire_delta_for_an_unusable_etag() {
        let render = |tag: &str| {
            let raw = serde_json::json!({
                "resync": false, "newToken": "9", "removed": [],
                "changed": [{"uid": "one", "etag": "v1"}, {"uid": "two", "etag": tag}]
            });
            sync_response(
                &raw.to_string(),
                |uid| format!("/1/{uid}.ics"),
                xml::multistatus,
            )
        };
        for tag in ["", "a b", "a\"b", "a\nb"] {
            assert!(render(tag).is_err(), "{tag:?}");
        }
        let response = render("a,b").unwrap().unwrap();
        assert!(response.contains("/1/two.ics"));
        assert!(response.contains(&format!("{SYNC_TOKEN}9")));
    }
}
