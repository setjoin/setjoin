//! F06 Mail Security HTTP handlers and routing (#684).

pub mod dlp;
pub mod input;
pub mod link_protect;
pub mod link_protect_pages;
pub mod smime;
pub mod spam;
pub mod threat;
pub mod tls;
pub mod trace;

use crate::{
    dmarc as dmarc_db, quarantine as quarantine_db, queue as queue_db, sql as mailsec_sql,
};
use hyper::{Method, Request, Response};
use setjoin_authz::{principals::TxFactory, Authorized};
use setjoin_config_secret::ConfigSecretCodec;
use setjoin_edge_contract::routes::path_score;
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::{atoi, query_param};
use setjoin_http_wire::response::{
    accept_language, render_problem, request_id, status_problem, unknown_outcome,
};
use setjoin_pg::{CommandOutcome, StatementFailure};
use setjoin_sql_catalog::SqlContract;
use std::sync::Arc;

pub use setjoin_http_wire::response::{Body, BoxError, BoxFuture, RequestContext};

/// Only the fixed queue and moderation commands may use a worker transaction.
/// The host receives an already checked permission proof for the actor.
pub enum Moderation {
    Queue { bounce: bool },
    Quarantine { reject: bool },
    Spam(crate::spam::Switch),
}

impl Moderation {
    pub fn contract(&self) -> (&'static str, &'static SqlContract) {
        use crate::spam::Switch;
        match self {
            Self::Queue { bounce: true } => ("queue.bounce", &mailsec_sql::QUEUE_BOUNCE),
            Self::Queue { bounce: false } => ("queue.retry", &mailsec_sql::QUEUE_RETRY),
            Self::Quarantine { reject: true } => {
                ("quarantine.reject", &mailsec_sql::QUARANTINE_ADMIN_REJECT)
            }
            Self::Quarantine { reject: false } => {
                ("quarantine.release", &mailsec_sql::QUARANTINE_ADMIN_RELEASE)
            }
            Self::Spam(Switch::Reset) => ("spam.model.reset", &mailsec_sql::SPAM_MODEL_RESET),
            Self::Spam(Switch::Disable) => ("spam.model.disable", &mailsec_sql::SPAM_MODEL_DISABLE),
            Self::Spam(Switch::Enable) => ("spam.model.enable", &mailsec_sql::SPAM_MODEL_ENABLE),
        }
    }
}
pub trait MailSecurityWorkerPort: Send + Sync {
    fn moderate<'a>(
        &'a self,
        admin: &'a setjoin_authz::principals::AdminPermissionProof,
        action: Moderation,
        target: i64,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<bool, StatementFailure>>;

    fn antiphish_put<'a>(
        &'a self,
        keys: &'a [String],
        values: &'a [String],
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<(), StatementFailure>>;

    fn lockouts<'a>(
        &'a self,
        query: &'a crate::threat::Query<'a>,
    ) -> BoxFuture<'a, Result<(Vec<crate::threat::Item>, i64), StatementFailure>>;

    fn secret_codec(&self) -> BoxFuture<'_, Option<Arc<ConfigSecretCodec>>>;
}

pub(crate) use setjoin_http_wire::response::random_operation;

use setjoin_http_wire::response::chunked_json_response;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::enum_variant_names)]
pub enum Action {
    QuarantineUserList,
    QuarantineUserCount,
    QuarantineUserRelease,
    QuarantineUserReject,
    QuarantineAdminList,
    QuarantineAdminStats,
    QuarantineAdminPreview,
    QuarantineAdminRelease,
    QuarantineAdminReject,
    QueueSummary,
    QueueList,
    QueueRetry,
    QueueBounce,
    SpamDashboard,
    SpamReset,
    SpamDisable,
    SpamEnable,
    SendersGet,
    SendersPut,
    SendersNeverBlock,
    ControlGet,
    ControlAction,
    TrustedList,
    TrustedAdd,
    TrustedRemove,
    ExternalGet,
    ExternalPut,
    Report,
    DmarcLive,
    DmarcFailures,
    DmarcTrend,
    AuthLog,
    TlsStatus,
    TlsConfigGet,
    TlsConfigPut,
    TlsImportCert,
    PolicyGet,
    PolicyPut,
    TraceList,
    TraceExport,
    TraceTimeline,
    MessageTrace,
    SmimeList,
    SmimeImport,
    SmimeDelete,
    CertStatus,
    DlpGet,
    DlpPut,
    AntiPhishGet,
    AntiPhishPut,
    LinkAudit,
    ThreatView,
    IpRulesList,
    IpRuleCreate,
    IpRuleDelete,
}

impl Action {
    fn is_trace(self) -> bool {
        use Action::*;
        matches!(self, TraceList | TraceExport | TraceTimeline | MessageTrace)
    }
    fn is_smime(self) -> bool {
        use Action::*;
        matches!(self, SmimeList | SmimeImport | SmimeDelete | CertStatus)
    }
    fn is_dlp(self) -> bool {
        use Action::*;
        matches!(
            self,
            DlpGet | DlpPut | AntiPhishGet | AntiPhishPut | LinkAudit
        )
    }
    fn is_threat(self) -> bool {
        use Action::*;
        matches!(self, ThreatView | IpRulesList | IpRuleCreate | IpRuleDelete)
    }
    fn is_tls(self) -> bool {
        use Action::*;
        matches!(
            self,
            TlsStatus | TlsConfigGet | TlsConfigPut | TlsImportCert | PolicyGet | PolicyPut
        )
    }
    fn is_spam(self) -> bool {
        use Action::*;
        matches!(
            self,
            SpamDashboard
                | SpamReset
                | SpamDisable
                | SpamEnable
                | SendersGet
                | SendersPut
                | SendersNeverBlock
                | ControlGet
                | ControlAction
                | TrustedList
                | TrustedAdd
                | TrustedRemove
                | ExternalGet
                | ExternalPut
                | Report
        )
    }
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let put = *method == Method::PUT;
    let delete = *method == Method::DELETE;
    if let Some(found) = smime::action(method, path) {
        return Some(found);
    }
    let table: [(bool, &str, Action); 51] = [
        (reads, "/api/quarantine", Action::QuarantineUserList),
        (reads, "/api/quarantine/count", Action::QuarantineUserCount),
        (
            post,
            "/api/quarantine/{id}/release",
            Action::QuarantineUserRelease,
        ),
        (
            post,
            "/api/quarantine/{id}/reject",
            Action::QuarantineUserReject,
        ),
        (reads, "/api/admin/quarantine", Action::QuarantineAdminList),
        (
            reads,
            "/api/admin/quarantine/stats",
            Action::QuarantineAdminStats,
        ),
        (
            reads,
            "/api/admin/quarantine/{id}/preview",
            Action::QuarantineAdminPreview,
        ),
        (
            post,
            "/api/admin/quarantine/{id}/release",
            Action::QuarantineAdminRelease,
        ),
        (
            post,
            "/api/admin/quarantine/{id}/reject",
            Action::QuarantineAdminReject,
        ),
        (reads, "/api/admin/queue/summary", Action::QueueSummary),
        (reads, "/api/admin/queue", Action::QueueList),
        (post, "/api/admin/queue/{id}/retry", Action::QueueRetry),
        (post, "/api/admin/queue/{id}/bounce", Action::QueueBounce),
        (reads, "/api/admin/spam", Action::SpamDashboard),
        (delete, "/api/admin/spam/models/{userId}", Action::SpamReset),
        (
            post,
            "/api/admin/spam/models/{userId}/disable",
            Action::SpamDisable,
        ),
        (
            post,
            "/api/admin/spam/models/{userId}/enable",
            Action::SpamEnable,
        ),
        (reads, "/api/settings/senders", Action::SendersGet),
        (put, "/api/settings/senders", Action::SendersPut),
        (
            post,
            "/api/settings/senders/never-block",
            Action::SendersNeverBlock,
        ),
        (reads, "/api/settings/sender-control", Action::ControlGet),
        (
            post,
            "/api/settings/sender-control/actions",
            Action::ControlAction,
        ),
        (reads, "/api/settings/trusted-senders", Action::TrustedList),
        (post, "/api/settings/trusted-senders", Action::TrustedAdd),
        (
            delete,
            "/api/settings/trusted-senders/{sender}",
            Action::TrustedRemove,
        ),
        (reads, "/api/settings/external-sender", Action::ExternalGet),
        (put, "/api/settings/external-sender", Action::ExternalPut),
        (post, "/api/report", Action::Report),
        (reads, "/api/admin/dmarc/live", Action::DmarcLive),
        (reads, "/api/admin/dmarc/failures", Action::DmarcFailures),
        (reads, "/api/admin/dmarc/trend", Action::DmarcTrend),
        (reads, "/api/admin/auth-log", Action::AuthLog),
        (reads, "/api/admin/tls/status", Action::TlsStatus),
        (reads, "/api/admin/tls/config", Action::TlsConfigGet),
        (put, "/api/admin/tls/config", Action::TlsConfigPut),
        (post, "/api/admin/tls/import-cert", Action::TlsImportCert),
        (reads, "/api/admin/outbound-tls-policy", Action::PolicyGet),
        (put, "/api/admin/outbound-tls-policy", Action::PolicyPut),
        (reads, "/api/admin/trace", Action::TraceList),
        (reads, "/api/admin/trace/export", Action::TraceExport),
        (reads, "/api/admin/trace/{messageId}", Action::TraceTimeline),
        (reads, "/api/messages/{emailId}/trace", Action::MessageTrace),
        (reads, "/api/admin/dlp/patterns", Action::DlpGet),
        (put, "/api/admin/dlp/patterns", Action::DlpPut),
        (reads, "/api/admin/anti-phish", Action::AntiPhishGet),
        (put, "/api/admin/anti-phish", Action::AntiPhishPut),
        (reads, "/api/admin/link-protect/audit", Action::LinkAudit),
        (reads, "/api/admin/threat/{view}", Action::ThreatView),
        (reads, "/api/admin/threat/ip-rules", Action::IpRulesList),
        (post, "/api/admin/threat/ip-rules", Action::IpRuleCreate),
        (
            delete,
            "/api/admin/threat/ip-rules/{id}",
            Action::IpRuleDelete,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

pub use setjoin_http_wire::query::{segment, segment_path};

pub fn gate(what: Action) -> Option<&'static [&'static str]> {
    match what {
        Action::QuarantineUserList
        | Action::QuarantineUserCount
        | Action::QuarantineUserRelease
        | Action::QuarantineUserReject
        | Action::SendersGet
        | Action::SendersPut
        | Action::SendersNeverBlock
        | Action::ControlGet
        | Action::ControlAction
        | Action::TrustedList
        | Action::TrustedAdd
        | Action::TrustedRemove
        | Action::ExternalGet
        | Action::ExternalPut
        | Action::MessageTrace
        | Action::Report
        | Action::CertStatus => None,
        Action::SmimeList => Some(&crate::MAIL_CONSOLE),
        Action::SmimeImport | Action::SmimeDelete => Some(&crate::MAIL_SECURITY),
        Action::SpamDashboard
        | Action::DmarcLive
        | Action::DmarcFailures
        | Action::DmarcTrend
        | Action::TlsStatus
        | Action::TlsConfigGet
        | Action::PolicyGet
        | Action::DlpGet
        | Action::AntiPhishGet
        | Action::TraceList
        | Action::TraceTimeline => Some(&crate::MAIL_CONSOLE),
        Action::AuthLog => Some(&crate::LOGS_CONSOLE),
        Action::TlsConfigPut | Action::TlsImportCert | Action::PolicyPut | Action::AntiPhishPut => {
            Some(&crate::SECURITY_WRITE)
        }
        Action::DlpPut => Some(&crate::MAIL_SECURITY),
        Action::LinkAudit => Some(&crate::LOGS_CONSOLE),
        Action::SpamReset | Action::SpamDisable | Action::SpamEnable => {
            Some(&crate::SECURITY_WRITE)
        }
        Action::QuarantineAdminList
        | Action::QuarantineAdminStats
        | Action::QueueSummary
        | Action::QueueList => Some(&crate::MAIL_CONSOLE),
        Action::QueueRetry | Action::QueueBounce => Some(&crate::QUEUE_WRITE),
        Action::ThreatView | Action::IpRulesList => Some(&crate::threat::LOGS),
        Action::IpRuleCreate | Action::IpRuleDelete => Some(&crate::SECURITY_WRITE),
        Action::TraceExport | Action::QuarantineAdminPreview => Some(&crate::MAIL_EXPORT),
        Action::QuarantineAdminRelease | Action::QuarantineAdminReject => {
            Some(&crate::SECURITY_WRITE)
        }
    }
}

fn parse_id(text: &str) -> Option<i64> {
    text.parse::<i64>().ok()
}

#[allow(clippy::too_many_arguments)]
pub async fn handle(
    r: Request<Body>,
    c: RequestContext<'_>,
    auth: &Authorized,
    factory: &TxFactory,
    worker: &dyn MailSecurityWorkerPort,
    import_dir: Option<&str>,
    trace: &trace::TraceConfig,
) -> Response<Body> {
    let Some(what) = action(r.method(), r.uri().path()) else {
        return status_problem(404, "not found", c.scheme, "");
    };
    let Some(operation) = random_operation() else {
        return status_problem(503, "service unavailable", c.scheme, "");
    };
    let id = request_id(r.headers().get("x-request-id"), operation);
    let client_ip = c.client_ip.to_string();
    let Ok(user) = factory.mint_user_from_authorized(auth, &client_ip).await else {
        return status_problem(500, "database error", c.scheme, &id);
    };
    let mut admin_proof = None;
    if let Some(required) = gate(what) {
        let admin_opt = if auth.context().signed_admin() {
            factory
                .mint_admin_from_authorized(auth, &client_ip)
                .await
                .ok()
        } else {
            None
        };
        let Some(admin) = admin_opt.filter(|admin| admin.allows_any(required)) else {
            let _ = crate::console_denied(
                factory,
                &user,
                &segment_path(r.uri().path()),
                &required.join("|"),
                operation,
            )
            .await;
            return status_problem(403, "Forbidden", c.scheme, &id);
        };
        let domain_scope = admin.enforced_domain_scope().unwrap_or(0);
        if admin.refused_for_scope(required) {
            let detail = format!(
                "{} (domain-scoped principal; org-wide-only surface, domain={})",
                required.join("|"),
                domain_scope
            );
            let _ = crate::console_denied(
                factory,
                &user,
                &segment_path(r.uri().path()),
                &detail,
                operation,
            )
            .await;
            return status_problem(403, "Forbidden", c.scheme, &id);
        }
        let Ok(proof) = admin.require_any_permission(required) else {
            let _ = crate::console_denied(
                factory,
                &user,
                &segment_path(r.uri().path()),
                &required.join("|"),
                operation,
            )
            .await;
            return status_problem(403, "Forbidden", c.scheme, &id);
        };
        admin_proof = Some(proof);
    }
    if what.is_smime() {
        return smime::handle(
            what,
            r,
            &c,
            &id,
            operation,
            factory,
            &user,
            admin_proof.as_ref(),
        )
        .await;
    }
    if what.is_dlp() {
        let Some(admin) = admin_proof.as_ref() else {
            return status_problem(403, "Forbidden", c.scheme, &id);
        };
        return dlp::handle(what, r, &c, &id, operation, factory, &user, admin, worker).await;
    }
    if what.is_trace() {
        return trace::handle(
            what,
            r,
            &c,
            &id,
            factory,
            auth,
            &client_ip,
            admin_proof.as_ref(),
            trace,
        )
        .await;
    }
    if what.is_tls() {
        let Some(admin) = admin_proof.as_ref() else {
            return status_problem(403, "Forbidden", c.scheme, &id);
        };
        let codec = if what == Action::TlsConfigPut {
            worker.secret_codec().await
        } else {
            None
        };
        return tls::handle(
            what,
            r,
            &c,
            &id,
            operation,
            factory,
            &user,
            admin,
            import_dir,
            codec.as_deref(),
        )
        .await;
    }
    if what.is_threat() {
        let Some(admin) = admin_proof.as_ref() else {
            return status_problem(403, "Forbidden", c.scheme, &id);
        };
        return threat::handle(what, r, &c, &id, operation, factory, admin, worker).await;
    }
    if what.is_spam() {
        return spam::handle(
            what,
            r,
            &c,
            &id,
            operation,
            factory,
            &user,
            admin_proof.as_ref(),
            worker,
        )
        .await;
    }
    let head = r.method() == Method::HEAD;
    let reply =
        |body: String, status: u16| chunked_json_response(body, status, head, c.scheme, &id);
    let path = r.uri().path().to_owned();
    let problem = |status: u16, detail: &str| {
        render_problem(
            &Problem::new(status, detail).instance(&segment_path(&path)),
            Some(&accept_language(r.headers())),
            c.scheme,
            &id,
        )
    };
    let query = |name: &str| query_param(r.uri().query(), name);
    match what {
        Action::QueueSummary => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match queue_db::summary(factory, admin).await {
                Ok(body) => reply(body, 200),
                Err(_) => problem(500, "database error"),
            }
        }
        Action::QueueList => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let mut limit = atoi(&query("limit").unwrap_or_default());
            if !(1..=200).contains(&limit) {
                limit = 50;
            }
            let offset = atoi(&query("offset").unwrap_or_default()).clamp(0, 1_000_000);
            let status = query("status").unwrap_or_default();
            match queue_db::list(factory, admin, &status, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => problem(500, "database error"),
            }
        }
        Action::QueueRetry | Action::QueueBounce => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let bounce = what == Action::QueueBounce;
            let Some(target) = parse_id(&segment(&path, 4)) else {
                return problem(400, "invalid queue id");
            };
            match worker
                .moderate(admin, Moderation::Queue { bounce }, target, operation)
                .await
            {
                CommandOutcome::Committed(true) => {
                    setjoin_http_wire::response::no_content(c.scheme, &id)
                }
                CommandOutcome::Committed(false) => problem(
                    404,
                    if bounce {
                        "item not found"
                    } else {
                        "item not found or not retriable"
                    },
                ),
                CommandOutcome::RolledBack(_) => problem(500, "database error"),
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, &id)
                }
            }
        }
        Action::QuarantineUserList => {
            let mut limit = atoi(&query("limit").unwrap_or_default());
            let offset = atoi(&query("offset").unwrap_or_default()).clamp(0, 1_000_000);
            if !(1..=50).contains(&limit) {
                limit = 50;
            }
            let Ok(mb) = factory
                .mint_primary_mailbox_from_authorized(auth, &client_ip)
                .await
            else {
                return status_problem(500, "database error", c.scheme, &id);
            };
            let Ok(cap) = mb.require_read() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match quarantine_db::user_list(factory, &cap, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::QuarantineUserCount => match quarantine_db::user_count(factory, &user).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "database error", c.scheme, &id),
        },
        Action::QuarantineUserRelease | Action::QuarantineUserReject => {
            let reject = what == Action::QuarantineUserReject;
            let Some(target) = parse_id(&segment(&path, 3)) else {
                return status_problem(400, "invalid id", c.scheme, &id);
            };
            let Ok(mb) = factory
                .mint_primary_mailbox_from_authorized(auth, &client_ip)
                .await
            else {
                return status_problem(500, "database error", c.scheme, &id);
            };
            let Ok(cap) = mb.require_mutate() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match quarantine_db::user_resolve(factory, &cap, target, reject, operation).await {
                CommandOutcome::Committed(true) => reply(
                    quarantine_db::status_body(if reject { "rejected" } else { "released" }),
                    200,
                ),
                CommandOutcome::Committed(false) => status_problem(
                    403,
                    if reject {
                        "not found or already processed"
                    } else {
                        "not found or already released"
                    },
                    c.scheme,
                    &id,
                ),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, &id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, &id)
                }
            }
        }
        Action::QuarantineAdminList => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let status = query("status").unwrap_or_default();
            let q = query("q").unwrap_or_default();
            let mut limit = atoi(&query("limit").unwrap_or_default());
            if !(1..=100).contains(&limit) {
                limit = 50;
            }
            let offset = atoi(&query("offset").unwrap_or_default()).clamp(0, 1_000_000);
            match quarantine_db::admin_list(factory, admin, &status, &q, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::QuarantineAdminStats => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match quarantine_db::admin_stats(factory, admin).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::QuarantineAdminPreview => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let Some(target) = parse_id(&segment(&path, 4)) else {
                return status_problem(400, "invalid id", c.scheme, &id);
            };
            match quarantine_db::admin_preview(factory, admin, target).await {
                Ok(Some(body)) => reply(body, 200),
                Ok(None) => status_problem(404, "not found", c.scheme, &id),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::QuarantineAdminRelease | Action::QuarantineAdminReject => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let reject = what == Action::QuarantineAdminReject;
            let Some(target) = parse_id(&segment(&path, 4)) else {
                return status_problem(400, "invalid id", c.scheme, &id);
            };
            match worker
                .moderate(admin, Moderation::Quarantine { reject }, target, operation)
                .await
            {
                CommandOutcome::Committed(true) => reply(
                    quarantine_db::status_body(if reject { "rejected" } else { "released" }),
                    200,
                ),
                CommandOutcome::Committed(false) => {
                    status_problem(404, "not found or already processed", c.scheme, &id)
                }
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, &id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, &id)
                }
            }
        }
        Action::DmarcLive => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match dmarc_db::live(factory, admin).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::DmarcFailures => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let mut limit = atoi(&query("limit").unwrap_or_default());
            if !(1..=200).contains(&limit) {
                limit = 100;
            }
            match dmarc_db::failures(factory, admin, limit).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::DmarcTrend => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            match dmarc_db::trend(factory, admin).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "database error", c.scheme, &id),
            }
        }
        Action::AuthLog => {
            let Some(admin) = admin_proof.as_ref() else {
                return status_problem(403, "Forbidden", c.scheme, &id);
            };
            let get = |name: &str| query(name).unwrap_or_default();
            match dmarc_db::auth_log(
                factory,
                admin,
                &get("provider"),
                &get("event"),
                &get("since"),
                &get("email"),
                &get("limit"),
            )
            .await
            {
                Ok(body) => reply(body, 200),
                Err(dmarc_db::AuthLogError::BadRequest(msg)) => {
                    status_problem(400, msg, c.scheme, &id)
                }
                Err(dmarc_db::AuthLogError::Db(_)) => {
                    status_problem(500, "query failed", c.scheme, &id)
                }
            }
        }
        _ => unreachable!("spam and tls actions return above"),
    }
}
