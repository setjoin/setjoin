//! HTTP commands select a provisioned job. Only the host supplies its inventory.
#![forbid(unsafe_code)]

use super::{positive, request_id, Handler};
use hyper::{header, Request, Response, StatusCode};
use setjoin_admin_adapters::pst_import::{self, Backend, Error, Options, Report, Scope};
use setjoin_authz::{
    policy_gate::GateAdmission,
    principals::{AdminPermissionProof, PrincipalError, TxFactory},
};
use setjoin_edge_contract::{PstBatchOptions, PstBatchReport, PstPreview};
use setjoin_http_adapters::{deny, Body, BoxFuture, Intercept, RequestContext};
use setjoin_http_wire::{input, response};
use setjoin_mailboxes::{import_export::Reach, pst_import_manifest::Manifest, USERS_CREATE};
use std::{future::Future, sync::Arc};

pub trait PstJobs: Send + Sync + 'static {
    type Store: Backend + Send;

    /// Open only an existing job in this scope, checking live mailbox reach
    /// before remeasuring the source. Never provision or reset on a retry.
    fn open(
        &self,
        proof: &AdminPermissionProof,
        scope: Scope,
    ) -> impl Future<Output = Result<(Manifest, Self::Store), Error>> + Send;
}

struct PstRoute<J>(TxFactory, Arc<J>);

pub(super) fn bind(factory: TxFactory, jobs: impl PstJobs) -> Handler {
    Arc::new(PstRoute(factory, Arc::new(jobs)))
}

fn target(path: &str) -> Option<(i64, i64)> {
    let (mailbox, job) = path
        .strip_prefix("/api/admin/mailboxes/")?
        .split_once("/pst-import/")?;
    Some((positive(mailbox)?, positive(job)?))
}

async fn options(req: &mut Request<Body>) -> Result<Options, u16> {
    let mut types = req.headers().get_all(header::CONTENT_TYPE).iter();
    if req.uri().query().is_some()
        || req.headers().contains_key(header::CONTENT_ENCODING)
        || !types
            .next()
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
    {
        return Err(400);
    }
    let command: PstBatchOptions = input::read_json_object(req, 1024)
        .await
        .map_err(|_| 400u16)?;
    let defaults = Options::default();
    let batch_size = command
        .batch_size
        .map(usize::try_from)
        .transpose()
        .map_err(|_| 400u16)?
        .unwrap_or(defaults.batch_size);
    if !(1..=pst_import::MAX_BATCH_SIZE).contains(&batch_size) {
        return Err(400);
    }
    Ok(Options {
        dry_run: command.dry_run.unwrap_or(defaults.dry_run),
        batch_size,
    })
}

fn status(error: Error) -> u16 {
    match error {
        Error::Forbidden => 403,
        Error::InvalidBatchSize => 400,
        Error::StaleHead | Error::SourceMismatch => 409,
        Error::Unavailable => 503,
        _ => 422,
    }
}

fn principal_error(error: PrincipalError) -> u16 {
    if matches!(error, PrincipalError::Unavailable(_)) {
        503
    } else {
        403
    }
}

async fn batch(
    factory: &TxFactory,
    jobs: &impl PstJobs,
    admission: GateAdmission,
    mut req: Request<Body>,
    ip: &str,
) -> Result<PstBatchReport, u16> {
    if admission.is_guest()
        || admission.impersonator().is_some()
        || admission.agent_grant_id().is_some()
    {
        return Err(403);
    }
    let auth = admission
        .to_authorized(factory.app_pool(), false)
        .await
        .map_err(|_| 503u16)?;
    if !auth.context().signed_admin() {
        return Err(403);
    }
    let user = admission
        .mint_user(factory)
        .await
        .map_err(principal_error)?;
    let admin = admission
        .mint_admin(factory)
        .await
        .map_err(principal_error)?;
    let proof = admin
        .require_any_permission(&USERS_CREATE)
        .map_err(principal_error)?;
    let tenant_id = user.domain_id().filter(|id| *id > 0).ok_or(403u16)?;
    let (mailbox_id, job_id) = target(req.uri().path()).ok_or(400u16)?;
    let scope = Scope {
        tenant_id,
        mailbox_id,
        job_id,
        actor_id: proof.actor().get(),
    };
    if pst_import::mailbox_reach(factory, &proof, scope)
        .await
        .map_err(status)?
        != Reach::Allowed
    {
        return Err(403);
    }
    let options = options(&mut req).await?;
    let (manifest, mut store) = jobs.open(&proof, scope).await.map_err(status)?;
    if manifest.header().tenant_id != tenant_id || manifest.header().target_mailbox_id != mailbox_id
    {
        return Err(403);
    }
    // Recheck authority after opening the inventory. The adapter owns all
    // checkpoint, duplicate receipt and BadItemLimit decisions.
    let report = pst_import::run_batch(factory, &auth, ip, job_id, &manifest, options, &mut store)
        .await
        .map_err(status)?;
    project(report, manifest.items().len() as u64)
}

fn project(report: Report, total: u64) -> Result<PstBatchReport, u16> {
    let counts = report.counts;
    counts.verify(total).map_err(|_| 503u16)?;
    if report.head.settled.checked_add(counts.pending) != Some(total) {
        return Err(503);
    }
    Ok(PstBatchReport {
        imported: counts.imported,
        skipped_duplicate: counts.skipped_duplicate,
        quarantined_corrupt: counts.quarantined_corrupt,
        pending: counts.pending,
        preview: report.preview.map(|p| PstPreview {
            imports: p.imports as u64,
            duplicates: p.duplicates as u64,
            corrupt: p.corrupt as u64,
        }),
    })
}

impl<J: PstJobs> Intercept for PstRoute<J> {
    fn matches(&self, req: &Request<Body>) -> bool {
        req.method() == hyper::Method::POST && target(req.uri().path()).is_some()
    }

    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }

    fn handle(&self, mut req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let (factory, jobs) = (self.0.clone(), self.1.clone());
        Box::pin(async move {
            let Some(admission) = req.extensions_mut().remove::<GateAdmission>() else {
                return deny::unauthorized(req.headers(), &ctx);
            };
            let id = request_id(&req);
            let ip = ctx.identity.client_ip.to_string();
            match batch(&factory, jobs.as_ref(), admission, req, &ip)
                .await
                .and_then(|report| serde_json::to_string(&report).map_err(|_| 503u16))
            {
                Ok(report) => {
                    response::json_response(report, StatusCode::OK, ctx.identity.proto, &id)
                }
                Err(code) => ctx.problem(code, "PST import refused", &id),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use pst_import::{BadItemLimit, Head, Preview};
    use setjoin_mailboxes::pst_import_manifest::Counts;

    fn post(json: &'static str) -> Request<Body> {
        Request::post("/api/admin/mailboxes/3/pst-import/12")
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                Full::new(bytes::Bytes::from_static(json.as_bytes()))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn job_and_options_cannot_supply_authority_or_progress() {
        assert_eq!(target(post("{}").uri().path()), Some((3, 12)));
        for job in ["0", "-1", "012", "+12", "%31", "12/x"] {
            assert_eq!(
                target(&format!("/api/admin/mailboxes/3/pst-import/{job}")),
                None
            );
        }
        let defaults = options(&mut post("{}")).await.unwrap();
        assert!(defaults.dry_run);
        assert_eq!(defaults.batch_size, 50);
        let apply = options(&mut post(r#"{"dry_run":false,"batch_size":1}"#))
            .await
            .unwrap();
        assert!(!apply.dry_run);
        assert_eq!(apply.batch_size, 1);
        for invalid in [
            r#"{"tenant_id":7}"#,
            r#"{"actor_id":1}"#,
            r#"{"mailbox_id":3}"#,
            r#"{"bad_item_limit":1}"#,
            r#"{"manifest":{}}"#,
            r#"{"settled":2}"#,
            r#"{"batch_size":0}"#,
            r#"{"batch_size":51}"#,
            r#"{"dry_run":null}"#,
            r#"{"dry_run":true,"dry_run":false}"#,
            "{}{}",
        ] {
            assert_eq!(
                options(&mut post(invalid)).await.unwrap_err(),
                400,
                "{invalid}"
            );
        }
        let mut duplicate = post("{}");
        duplicate
            .headers_mut()
            .append(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(options(&mut duplicate).await.unwrap_err(), 400);
    }

    #[test]
    fn preview_is_separate_and_only_reconciled_counts_reach_the_wire() {
        let mut report = Report {
            head: Head {
                source_manifest_sha256: [3; 32],
                bad_item_limit: BadItemLimit(1),
                checkpoint_sha256: [4; 32],
                settled: 3,
            },
            counts: Counts {
                imported: 1,
                skipped_duplicate: 1,
                quarantined_corrupt: 1,
                pending: 2,
            },
            preview: Some(Preview {
                imports: 2,
                ..Default::default()
            }),
        };
        let body = project(report, 5).unwrap();
        assert_eq!(
            (body.imported, body.pending, body.preview.unwrap().imports),
            (1, 2, 2)
        );
        assert_eq!(project(report, 4), Err(503));
        report.head.settled = 4;
        assert_eq!(project(report, 5), Err(503));
    }
}
