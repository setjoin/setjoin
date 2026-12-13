//! Branding uses one bounded multipart document. Neither URL parameters
//! nor repeated fields can override the selected display name or logo.
use super::super::Body;
use super::{Action, Env};
use crate::branding;
use hyper::Request;
use hyper::Response;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;

const CAP: usize = 2 << 20;

#[derive(Default)]
struct Form {
    name: Option<String>,
    logo: Option<(Vec<u8>, String)>,
}

async fn parse(r: &mut Request<Body>) -> Result<Form, ()> {
    if r.uri().query().is_some_and(|q| !q.is_empty()) {
        return Err(());
    }
    let mut form = setjoin_http_wire::input::read_multipart(r, CAP).await?;
    let mut out = Form::default();
    while let Some(field) = form.next_field().await.map_err(|_| ())? {
        match field.name() {
            Some("name") if out.name.is_none() && field.file_name().is_none() => {
                let data = field.bytes().await.map_err(|_| ())?;
                let name = std::str::from_utf8(&data).map_err(|_| ())?;
                if name.contains('\0') {
                    return Err(());
                }
                out.name = Some(name.to_owned());
            }
            Some("logo")
                if out.logo.is_none() && field.file_name().is_some_and(|n| !n.is_empty()) =>
            {
                let kind = field
                    .content_type()
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "image/png".into());
                let data = field.bytes().await.map_err(|_| ())?;
                if data.is_empty() {
                    return Err(());
                }
                out.logo = Some((data.to_vec(), kind));
            }
            _ => return Err(()),
        }
    }
    if out.name.as_deref().unwrap_or_default().is_empty() && out.logo.is_none() {
        return Err(());
    }
    Ok(out)
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    if what == Action::BrandingGet {
        return match branding::get(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
        };
    }
    let Ok(form) = parse(&mut r).await else {
        return status_problem(400, "invalid multipart form", e.c.scheme, e.id);
    };
    if let Some(name) = form.name.filter(|v| !v.is_empty()) {
        match branding::set(e.factory, e.user, e.admin, "brand_name", &name, e.operation).await {
            CommandOutcome::Committed(()) => {}
            CommandOutcome::RolledBack(_) => {
                return status_problem(500, "database error", e.c.scheme, e.id)
            }
            CommandOutcome::Unknown { operation } => return e.unknown(operation),
        }
    }
    if let Some((bytes, kind)) = form.logo {
        let kind = kind.as_str();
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
