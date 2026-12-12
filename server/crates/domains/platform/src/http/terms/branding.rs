//! Group `branding`: Go's `BrandingHandler` (`/admin/branding`). The read needs
//! `requireMailPerm`, the update `mail.pipeline`. The update reads a multipart form the way
//! `ParseMultipartForm(2 MiB)` does (query values count too), stores an optional logo under
//! `branding/logo`, saves JSON-encoded `brand_name` / `brand_logo_url`, and propagates
//! database errors (#243).
use setjoin_http_wire::response::status_problem;
use super::super::Body;
use super::{Action, Env};
use crate::branding;
use hyper::Request;
use hyper::Response;
use setjoin_pg::CommandOutcome;

const CAP: usize = 2 << 20;

/// `url.ParseQuery` reports an error for a `;` or a bad percent escape in any pair.
fn query_error(uri: &hyper::Uri) -> bool {
    let valid = |text: &str| {
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                if !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
                {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        true
    };
    uri.query()
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .any(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            pair.contains(';') || !valid(key) || !valid(value)
        })
}

struct Form {
    names: Vec<String>,
    logo: Option<(Vec<u8>, String)>,
}

async fn parse(r: &mut Request<Body>) -> Result<Form, ()> {
    let mut form = setjoin_http_wire::input::read_multipart(r, CAP).await?;
    let mut out = Form {
        names: vec![],
        logo: None,
    };
    while let Some(field) = form.next_field().await.map_err(|_| ())? {
        let name = field.name().unwrap_or("").to_owned();
        let file = field.file_name().is_some_and(|n| !n.is_empty());
        let kind = field
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let data = field.bytes().await.map_err(|_| ())?;
        if name.is_empty() {
            continue;
        }
        if file {
            if name == "logo" && out.logo.is_none() {
                out.logo = Some((data.to_vec(), kind));
            }
        } else if name == "name" {
            out.names
                .push(std::str::from_utf8(&data).map_err(|_| ())?.to_owned());
        }
    }
    Ok(out)
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    if what == Action::BrandingGet {
        return e.reply(branding::get(e.factory, e.admin).await, 200);
    }
    let query_failed = query_error(r.uri());
    let query_name = setjoin_http_wire::query::query_param(r.uri().query(), "name");
    let Ok(form) = parse(&mut r).await else {
        return status_problem(400, "invalid multipart form", e.c.scheme, e.id);
    };
    if query_failed {
        return status_problem(400, "invalid multipart form", e.c.scheme, e.id);
    }
    let name = query_name
        .or_else(|| form.names.first().cloned())
        .unwrap_or_default();
    if !name.is_empty() {
        match branding::set(e.factory, e.user, e.admin, "brand_name", &name, e.operation).await {
            CommandOutcome::Committed(()) => {}
            CommandOutcome::RolledBack(_) => {
                return status_problem(500, "database error", e.c.scheme, e.id)
            }
            CommandOutcome::Unknown { operation } => return e.unknown(operation),
        }
    }
    if let Some((bytes, kind)) = form.logo {
        let kind = if kind.is_empty() {
            "image/png"
        } else {
            kind.as_str()
        };
        let stored = match e.logo_store {
            Some(store) => store.put_logo(&bytes, kind).await,
            None => Err("object storage is not configured".into()),
        };
        if stored.is_err() {
            return status_problem(500, "logo upload failed", e.c.scheme, e.id);
        }
        let Some(next) = super::super::random_operation() else {
            return status_problem(503, "service unavailable", e.c.scheme, e.id);
        };
        match branding::set(
            e.factory,
            e.user,
            e.admin,
            "brand_logo_url",
            "/blob/branding/logo",
            next,
        )
        .await
        {
            CommandOutcome::Committed(()) => {}
            CommandOutcome::RolledBack(_) => {
                return status_problem(500, "database error", e.c.scheme, e.id)
            }
            CommandOutcome::Unknown { operation } => return e.unknown(operation),
        }
    }
    e.reply(crate::done("{\"status\":\"ok\"}".into()), 200)
}
