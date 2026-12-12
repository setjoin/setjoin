//! F08 slice `jobs-storage` HTTP handlers (#301/#684).
use super::{language, render, segment, unknown_outcome, Body, RequestContext};
use crate::storage_runtime::{StorageFailure, StorageRuntime};
use crate::{jobs as jobs_db, storage as storage_db};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::parse_query;
use setjoin_http_wire::response::no_content;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    StorageStatus,
    DrReconcile,
    DrScanStart,
    MigrateStart,
    MigrateCancel,
    JobSummary,
    JobList,
    JournalRetry,
    BulkDetail,
    BulkRetry,
    DrScanList,
    DrScanGet,
    MigrateList,
    MigrateStatus,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let table: [(bool, &str, Action); 14] = [
        (
            post,
            "/api/admin/storage/migrate/{id}/cancel",
            Action::MigrateCancel,
        ),
        (post, "/api/admin/storage/migrate", Action::MigrateStart),
        (post, "/api/admin/storage/dr-scan", Action::DrScanStart),
        (
            post,
            "/api/admin/storage/dr-scan/{id}/reconcile",
            Action::DrReconcile,
        ),
        (reads, "/api/admin/storage/status", Action::StorageStatus),
        (reads, "/api/admin/jobs/summary/{queue}", Action::JobSummary),
        (reads, "/api/admin/jobs/{queue}", Action::JobList),
        (
            post,
            "/api/admin/jobs/journal/{id}/retry",
            Action::JournalRetry,
        ),
        (reads, "/api/admin/jobs/bulk_role/{id}", Action::BulkDetail),
        (
            post,
            "/api/admin/jobs/bulk_role/{id}/retry",
            Action::BulkRetry,
        ),
        (reads, "/api/admin/storage/dr-scan", Action::DrScanList),
        (reads, "/api/admin/storage/dr-scan/{id}", Action::DrScanGet),
        (reads, "/api/admin/storage/migrate", Action::MigrateList),
        (
            reads,
            "/api/admin/storage/migrate/{id}",
            Action::MigrateStatus,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| {
            *ok && setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| setjoin_edge_contract::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

pub fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::DrReconcile
        | Action::DrScanStart
        | Action::MigrateStart
        | Action::MigrateCancel => &crate::SYSTEM_CONFIG,
        Action::JournalRetry => &jobs_db::QUEUE_WRITE,
        Action::BulkDetail | Action::BulkRetry => &jobs_db::ROLES_MANAGE,
        _ => &jobs_db::MAIL_CONSOLE,
    }
}

fn queue_filters(query: Option<&str>) -> Option<(String, i32, i32)> {
    let (pairs, invalid) = parse_query(query);
    if invalid {
        return None;
    }
    let mut status = None;
    let mut limit = None;
    let mut offset = None;
    for (name, value) in pairs {
        let number = || {
            value
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| value.parse::<i32>().ok())
                .flatten()
        };
        match name.as_str() {
            "limit" if limit.is_none() => limit = Some(number().filter(|v| (1..=200).contains(v))?),
            "offset" if offset.is_none() => {
                offset = Some(number().filter(|v| (0..=1_000_000).contains(v))?)
            }
            "status"
                if status.is_none()
                    && matches!(
                        value.as_str(),
                        "" | "active" | "dead" | "failed" | "done" | "attention" | "all"
                    ) =>
            {
                status = Some(value)
            }
            "limit" | "offset" | "status" => return None,
            _ => {}
        }
    }
    Some((
        status.unwrap_or_default(),
        limit.unwrap_or(50),
        offset.unwrap_or(0),
    ))
}
#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    what: Action,
    r: Request<Body>,
    c: RequestContext<'_>,
    factory: &TxFactory,
    user_principal: &UserPrincipal,
    admin: &AdminPermissionProof,
    storage: Option<&StorageRuntime>,
    operation: [u8; 16],
    id: &str,
    instance_path: &str,
) -> Response<Body> {
    // Storage maintenance and its read models cover all tenants. A scoped
    // console grant alone must never admit a job or reveal the catalog.
    let allowed = match what {
        Action::DrScanStart => crate::storage_org_wide(factory, admin, "scan").await,
        Action::DrReconcile => crate::storage_org_wide(factory, admin, "reconcile").await,
        Action::MigrateStart => crate::storage_org_wide(factory, admin, "migrate").await,
        Action::MigrateCancel => crate::storage_org_wide(factory, admin, "cancel").await,
        Action::StorageStatus => crate::storage_read_org_wide(factory, admin, "status").await,
        Action::DrScanList => crate::storage_read_org_wide(factory, admin, "scan-list").await,
        Action::DrScanGet => crate::storage_read_org_wide(factory, admin, "scan-get").await,
        Action::MigrateList => crate::storage_read_org_wide(factory, admin, "migrate-list").await,
        Action::MigrateStatus => crate::storage_read_org_wide(factory, admin, "migrate-get").await,
        Action::JobSummary
        | Action::JobList
        | Action::JournalRetry
        | Action::BulkDetail
        | Action::BulkRetry => Ok(true),
    };
    if !matches!(allowed, Ok(true)) {
        let detail = format!(
            "{} (organization-wide grant required)",
            gate(what).join("|")
        );
        let _ =
            crate::console_denied(factory, user_principal, instance_path, &detail, operation).await;
        return status_problem(403, "Forbidden", c.scheme, id);
    }
    let head = r.method() == Method::HEAD;
    let reply = |body: String, status: u16| {
        setjoin_http_wire::response::chunked_json_response(body, status, head, c.scheme, id)
    };
    let path = r.uri().path().to_owned();
    let problem = |status: u16, detail: &str| {
        render(
            &Problem::new(status, detail).instance(instance_path),
            Some(&language(r.headers())),
            c.scheme,
            id,
        )
    };
    let db_error = || problem(500, "database error");
    let target = || segment(&path, 5).parse::<i64>().ok();
    match what {
        Action::MigrateCancel => {
            let Some(migration) = target() else {
                return problem(400, "invalid migration id");
            };
            let Some(storage) = storage else {
                return db_error();
            };
            match storage.cancel_migration(factory, admin, migration).await {
                Ok(body) => reply(body, 200),
                Err(StorageFailure::Problem(status, detail)) => problem(status, &detail),
                Err(StorageFailure::Unknown(operation)) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::MigrateStart => {
            let Some(storage) = storage else {
                return db_error();
            };
            let (fields, malformed) = parse_query(r.uri().query());
            let mut targets = fields.iter().filter(|(key, _)| key == "target");
            let requested = targets.next().map_or("", |(_, value)| value.as_str());
            if malformed || targets.next().is_some() {
                return problem(400, "invalid migration target");
            }
            match storage
                .start_migration(factory, user_principal, admin, operation, requested)
                .await
            {
                Ok(body) => reply(body, 202),
                Err(StorageFailure::Problem(status, detail)) => problem(status, &detail),
                Err(StorageFailure::Unknown(operation)) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::DrScanStart => {
            let Some(storage) = storage else {
                return db_error();
            };
            match storage
                .start_scan(factory, user_principal, admin, operation)
                .await
            {
                Ok(body) => reply(body, 202),
                Err(StorageFailure::Problem(status, detail)) => problem(status, &detail),
                Err(StorageFailure::Unknown(operation)) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::DrReconcile => {
            let Some(scan) = target() else {
                return problem(400, "invalid scan id");
            };
            let Some(storage) = storage else {
                return db_error();
            };
            match storage
                .reconcile(factory, user_principal, admin, scan, operation)
                .await
            {
                Ok(body) => reply(body, 200),
                Err(StorageFailure::Problem(409, detail)) => render(
                    &Problem::new(409, &detail)
                        .kind("https://setjoin.com/errors/conflict")
                        .instance(instance_path),
                    Some(&language(r.headers())),
                    c.scheme,
                    id,
                ),
                Err(StorageFailure::Problem(status, detail)) => problem(status, &detail),
                Err(StorageFailure::Unknown(operation)) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::StorageStatus => {
            let Some(storage) = storage else {
                return problem(
                    503,
                    "Could not reach object storage. The storage service may be restarting.",
                );
            };
            match storage.status().await {
                Ok(body) => reply(body, 200),
                Err(_) => problem(
                    503,
                    "Could not reach object storage. The storage service may be restarting.",
                ),
            }
        }
        Action::JobSummary | Action::JobList => {
            let queue = segment(&path, if what == Action::JobSummary { 5 } else { 4 });
            if !jobs_db::known_queue(&queue) {
                return problem(400, "unknown queue");
            }
            let result = if what == Action::JobSummary {
                jobs_db::summary(factory, admin, &queue).await
            } else {
                let Some((status, limit, offset)) = queue_filters(r.uri().query()) else {
                    return problem(400, "invalid jobs filter");
                };
                jobs_db::list(factory, admin, &queue, &status, limit, offset).await
            };
            match result {
                Ok(body) => reply(body, 200),
                Err(_) => db_error(),
            }
        }
        Action::JournalRetry => {
            let Some(job) = target() else {
                return problem(400, "invalid job id");
            };
            match jobs_db::retry_journal(factory, user_principal, admin, job, operation).await {
                CommandOutcome::Committed(true) => no_content(c.scheme, id),
                CommandOutcome::Committed(false) => {
                    problem(404, "row not found or not dead-lettered")
                }
                CommandOutcome::RolledBack(_) => db_error(),
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::BulkDetail => {
            let Some(job) = target() else {
                return problem(400, "invalid job id");
            };
            match jobs_db::bulk_detail(factory, admin, job).await {
                Ok(Some(row)) => reply(row, 200),
                Ok(None) => problem(404, "job not found"),
                Err(_) => db_error(),
            }
        }
        Action::BulkRetry => {
            let Some(job) = target() else {
                return problem(400, "invalid job id");
            };
            let ip = c.client_ip.to_string();
            match jobs_db::bulk_retry(factory, admin, job, &ip, operation).await {
                CommandOutcome::Committed(true) => no_content(c.scheme, id),
                CommandOutcome::RolledBack(_) => db_error(),
                CommandOutcome::Committed(false) => {
                    problem(409, "job not found or not in error state")
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::DrScanList => match storage_db::dr_scan_list(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => db_error(),
        },
        Action::DrScanGet => {
            let Some(scan) = target() else {
                return problem(400, "invalid scan id");
            };
            match storage_db::dr_scan_get(factory, admin, scan).await {
                Ok(Some(body)) => reply(body, 200),
                Ok(None) => problem(404, "scan not found"),
                Err(_) => db_error(),
            }
        }
        Action::MigrateList => match storage_db::migrate_list(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => problem(500, "query failed"),
        },
        Action::MigrateStatus => {
            let Some(migration) = target() else {
                return problem(400, "invalid migration id");
            };
            match storage_db::migrate_status(factory, admin, migration).await {
                Ok(Some(body)) => reply(body, 200),
                Ok(None) => problem(404, "migration not found"),
                Err(_) => db_error(),
            }
        }
    }
}
