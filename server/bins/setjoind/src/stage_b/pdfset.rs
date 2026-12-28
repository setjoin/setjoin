//! Drive supplies the granted snapshot and owns publication.
#![forbid(unsafe_code)]

use super::{positive, request_id, Handler};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, Request, Response, StatusCode};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{TxFactory, UserPrincipal},
};
use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};
use setjoin_drive::pdf_envelope::VersionScope;
use setjoin_http_adapters::{
    deny,
    pdfset_sidecar::{AuditedCopy, Document, Error, Output, PdfSetAdapter, Sidecar},
    Body, BoxFuture, Intercept, RequestContext,
};
use setjoin_http_wire::response;
use std::{future::Future, sync::Arc};
use tokio_util::sync::CancellationToken;

/// Supply an isolated runner and a fresh, revocable Drive grant per request.
pub trait PdfHost: Sidecar + Send + Sync + 'static {
    fn open(
        &self,
        user: &UserPrincipal,
        scope: VersionScope,
    ) -> impl Future<Output = Result<(Document, CancellationToken), Error>> + Send;

    /// Recheck the grant, version and protections at commit. Only create a new copy.
    fn publish(
        &self,
        user: &UserPrincipal,
        copy: AuditedCopy,
        revoked: &CancellationToken,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

struct PdfRoute<H>(TxFactory, Arc<H>);

pub(super) fn bind(factory: TxFactory, host: impl PdfHost) -> Handler {
    Arc::new(PdfRoute(factory, Arc::new(host)))
}

fn scope(path: &str, tenant_id: i64) -> Option<VersionScope> {
    let mut parts = path.strip_prefix("/pdfset/")?.split('/');
    let scope = VersionScope {
        tenant_id,
        space_id: SpaceId::new(positive(parts.next()?)?).ok()?,
        file_id: NodeId::new(positive(parts.next()?)?).ok()?,
        version_id: VersionId::new(positive(parts.next()?)?).ok()?,
    };
    parts.next().is_none().then_some(scope)
}

impl<H: PdfHost> Intercept for PdfRoute<H> {
    fn matches(&self, req: &Request<Body>) -> bool {
        req.uri().path().starts_with("/api/pdfset/")
    }

    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }

    fn handle(&self, mut req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let (factory, host) = (self.0.clone(), self.1.clone());
        Box::pin(async move {
            let Some(admission) = req.extensions_mut().remove::<GateAdmission>() else {
                return deny::unauthorized(req.headers(), &ctx);
            };
            let id = request_id(&req);
            let result = async {
                // mint_user does not project agent metadata.
                if admission.agent_grant_id().is_some() {
                    return Err(Error::Forbidden);
                }
                let user = admission
                    .mint_user(&factory)
                    .await
                    .map_err(|_| Error::Forbidden)?;
                let adapter = PdfSetAdapter::new(true, &user);
                crate::router::strip_api_prefix(&mut req);
                let scope =
                    scope(req.uri().path(), adapter.tenant_id()?).ok_or(Error::Forbidden)?;
                let (document, revoked) = host.open(&user, scope).await?;
                match adapter
                    .handle(req, &document, host.as_ref(), &revoked)
                    .await?
                {
                    Output::Tile(tile) => Ok(tile),
                    Output::CreateCopy(copy) => {
                        host.publish(&user, copy, &revoked).await?;
                        let mut reply = Response::new(Bytes::new());
                        *reply.status_mut() = StatusCode::CREATED;
                        Ok(reply)
                    }
                }
            }
            .await;
            wire(result, ctx.identity.proto, &id)
        })
    }
}

fn wire(result: Result<Response<Bytes>, Error>, scheme: &str, id: &str) -> Response<Body> {
    let mut reply = result.unwrap_or_else(Error::into_response);
    let headers = reply.headers_mut();
    response::security_headers(headers, scheme);
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(header::HeaderValue::from_static("no-store"));
    if let Ok(value) = id.parse() {
        headers.insert("x-request-id", value);
    }
    reply.map(|bytes| Full::new(bytes).map_err(|never| match never {}).boxed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drive_scope_and_wire_headers_survive_mount_translation() {
        let mut req = Request::post("/api/pdfset/2/3/4?bad=1")
            .body(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        crate::router::strip_api_prefix(&mut req);
        assert_eq!(req.uri().query(), Some("bad=1"));
        let target = scope(req.uri().path(), 7).unwrap();
        assert_eq!(
            (
                target.tenant_id,
                target.space_id.get(),
                target.file_id.get(),
                target.version_id.get()
            ),
            (7, 2, 3, 4)
        );
        for path in [
            "/pdfset/2/3/04",
            "/pdfset/0/3/4",
            "/pdfset/2/3/4/5",
            "/pdfset/2/%33/4",
        ] {
            assert!(scope(path, 7).is_none());
        }
        let method = wire(Err(Error::MethodNotAllowed), "https", "id");
        assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(method.headers()[header::ALLOW], "POST");
        assert_eq!(method.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let tile = Response::builder()
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "private, no-store")
            .body(Bytes::from_static(&[1, 2, 3, 4]))
            .unwrap();
        let reply = wire(Ok(tile), "https", "id");
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(reply.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(
            reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            &[1, 2, 3, 4]
        );
    }
}
