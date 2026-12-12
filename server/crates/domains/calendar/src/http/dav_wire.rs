//! Common DAV mount handling and problem responses for CalDAV and CardDAV.

use super::{language, Body, RequestContext};
use hyper::{Request, Response};
use setjoin_http_wire::{
    go_utf8, problem::Problem, query::unescape_percent, response::json_response,
};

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

pub(super) struct Mount(pub(super) &'static str);

impl Mount {
    pub(super) fn matches(&self, raw_path: &str) -> bool {
        go_utf8(&unescape_percent(raw_path))
            .strip_prefix(self.0)
            .is_some_and(|suffix| suffix.starts_with('/'))
    }

    fn stripped_path(&self, r: &Request<Body>) -> String {
        let decoded = go_utf8(&unescape_percent(r.uri().path()));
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
            p.kind = "https://setjoin.com/errors/too-large";
        }
        let instance = self.stripped_path(r);
        p.instance = &instance;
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
