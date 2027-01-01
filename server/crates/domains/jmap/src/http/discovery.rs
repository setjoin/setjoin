//! JMAP HTTP peripherals (#316), sharing the verified request admission chain.
use super::{
    reply,
    submission::CAPABILITY as SUBMISSION,
    ws_request::{CORE, MAIL},
    JmapCommands,
};
use crate::ports::JmapScope;
use crate::{Body, RequestContext};
use hyper::{Method, Request, Response};
use serde_json::{json, Value};
use setjoin_authz::principals::{
    agent_audit::{AgentAuditAction, AUDIT_READ_PERMS},
    AdminPrincipal,
};
use setjoin_contracts::ids::ActorId;

const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
const TASKS: &str = "urn:ietf:params:jmap:tasks";
const REMINDERS: &str = "urn:setjoin:params:jmap:reminders";
const BLOB: &str = "urn:ietf:params:jmap:blob";
const VENDOR: &str = "urn:setjoin:params:jmap:mail";

/// RFC 8620 §3.3 permits any advertised capability, including unused ones.
pub(super) fn supports(capability: &str) -> bool {
    matches!(
        capability,
        CORE | MAIL | CALENDARS | CONTACTS | TASKS | SUBMISSION | REMINDERS | BLOB | VENDOR
    )
}

pub fn matches(method: &Method, path: &str) -> bool {
    (*method == Method::POST
        && matches!(
            path,
            "/api/mail/attachment-transfer-token" | "/mail/attachment-transfer-token"
        ))
        || (matches!(*method, Method::GET | Method::HEAD) && path == "/.well-known/jmap")
        || (*method == Method::POST
            && path.starts_with("/jmap/upload/")
            && !path[13..].is_empty()
            && path[13..].split('/').count() == 1)
        || (matches!(*method, Method::GET | Method::HEAD)
            && path.starts_with("/jmap/download/")
            && path[15..].split('/').count() == 3
            && !path[15..].split('/').any(str::is_empty))
}
impl JmapCommands {
    pub(super) async fn try_http(
        &self,
        mut req: Request<Body>,
        ctx: &RequestContext,
        authorized: setjoin_authz::Authorized,
        user: Option<setjoin_authz::principals::UserPrincipal>,
    ) -> Response<Body> {
        let Ok(rand_bytes) = super::random_bytes() else {
            let fallback_id = reply::request_id(req.headers().get("x-request-id"), [0; 16]);
            return problem(500, "serverFail", "internal error", ctx, &fallback_id);
        };
        let id = reply::request_id(req.headers().get("x-request-id"), rand_bytes);
        let Some(services) = self.services.as_ref() else {
            return problem(500, "serverFail", "internal error", ctx, &id);
        };
        let actor = authorized.context();
        if actor.is_guest() && req.uri().path() == "/.well-known/jmap" {
            return guest_session(&self.tx_factory, actor.user_id(), ctx, id).await;
        }
        if ActorId::new(actor.user_id()).is_err() {
            return problem(500, "serverFail", "internal error", ctx, &id);
        }
        let auth = JmapScope::from_session(actor.database_scope());
        if req
            .uri()
            .path()
            .ends_with("/mail/attachment-transfer-token")
        {
            return self
                .mint_transfer(&mut req, ctx, &auth, &authorized, &id)
                .await;
        }
        if req.uri().path().starts_with("/jmap/upload/") {
            return self
                .upload(&mut req, ctx, &auth, &authorized, &id, user)
                .await;
        }
        if req.uri().path().starts_with("/jmap/download/") {
            return self.download(&req, ctx, &auth, &authorized, &id).await;
        }
        if actor.mailbox_id() == 0 {
            return self.admission.gate_problem(
                req.headers(),
                &ctx.identity,
                500,
                "internal error",
            );
        }
        if actor.mailbox_blocked() {
            return self.admission.gate_problem(
                req.headers(),
                &ctx.identity,
                403,
                "mailbox access is suspended",
            );
        }
        let tx = &self.tx_factory;
        let client_ip = ctx.identity.client_ip.to_string();
        let Ok(user) = tx.mint_user_from_authorized(&authorized, &client_ip).await else {
            return problem(500, "serverFail", "internal error", ctx, &id);
        };
        let Ok(mb) = tx
            .mint_primary_mailbox_from_authorized(&authorized, &client_ip)
            .await
        else {
            return self.admission.gate_problem(
                req.headers(),
                &ctx.identity,
                403,
                "mailbox access is suspended",
            );
        };
        let (Ok(read_cap), Ok(owner_cap)) = (mb.require_read(), mb.require_owner()) else {
            return problem(500, "serverFail", "internal error", ctx, &id);
        };
        let s = crate::session::settings(tx, &read_cap).await;
        let enabled = |key: &str| s.flags.get(key).copied().unwrap_or(false);
        let tasks = json!({"sharedLists":true});
        let submission = json!({"maxDelayedSend":31536000,"submissionExtensions":{}});
        let mailbox = actor.mailbox_id().to_string();
        let base = format!("https://{}", services.hostname);
        let platform = req
            .headers()
            .get("x-setjoin-native-platform")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        let caps = if !authorized.device_id().is_empty()
            && matches!(platform, "desktop" | "ios" | "android")
        {
            let Ok(operation) = super::random_bytes() else {
                return problem(500, "serverFail", "internal error", ctx, &id);
            };
            let envelope = setjoin_contracts::command::CommandEnvelope {
                operation: setjoin_contracts::ids::OperationId(operation),
                authority: auth.authority(),
                binding: setjoin_db::lifecycle::accepted_contract(),
                payload_digest: setjoin_contracts::ids::Digest(
                    <sha2::Sha256 as sha2::Digest>::digest(format!(
                        "{}:{platform}",
                        authorized.device_id()
                    ))
                    .into(),
                ),
                command: (),
            };
            match crate::session::register_device(
                tx,
                &owner_cap,
                &envelope,
                authorized.device_id(),
                platform,
            )
            .await
            {
                setjoin_pg::CommandOutcome::Committed(device) => {
                    crate::session::device_caps(tx, &read_cap, device).await
                }
                setjoin_pg::CommandOutcome::Unknown { .. } => {
                    let mut response = reply::response(
                        "native device registration outcome unknown\n".into(),
                        ctx.identity.proto,
                        id,
                    );
                    *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                    return response;
                }
                _ => crate::session::effective_caps(tx, &read_cap).await,
            }
        } else {
            crate::session::effective_caps(tx, &read_cap).await
        };
        let default_effective = || {
            json!({"apps":{"mail":false,"calendar":false,"contacts":false,"tasks":false,"approvals":false,"drive":false,"chat":false,"meet":false,"notes":false},
            "features":{"external_labels":false,"guest_accounts":false,"guest_invite":false,"agent_access":false},
            "offline":{"allowed":false,"approvalState":"pending","maxOfflineDays":0,"wipeOnLogout":"admin_default","requireApproval":true,"biometricUnlock":false,"windowsSsoUnlock":false}})
        };
        let mut effective: Value = match caps {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|_| default_effective()),
            Err(_) => default_effective(),
        };
        if let Some(features) = effective.get_mut("features").and_then(Value::as_object_mut) {
            features.insert(
                "agent_access".into(),
                json!(enabled("feature.agent_access")),
            );
        }
        if let Some(offline) = effective.get_mut("offline").and_then(Value::as_object_mut) {
            offline.insert(
                "biometricUnlock".into(),
                json!(enabled("feature.biometric_unlock")),
            );
            offline.insert(
                "windowsSsoUnlock".into(),
                json!(enabled("feature.windows_sso_unlock")),
            );
        }
        let permissions = if actor.signed_admin() {
            crate::session::permissions(tx, &user)
                .await
                .unwrap_or_else(|_| {
                    // Owner-approved security fix 2026-11-05 (#484): fail closed.
                    {
                        Vec::new()
                    }
                })
        } else {
            actor.signed_permissions().to_vec()
        };
        let admin = if actor.signed_admin()
            && permissions
                .iter()
                .any(|p| AUDIT_READ_PERMS.contains(&p.as_str()))
        {
            let principal = tx
                .mint_admin_from_authorized(&authorized, &client_ip)
                .await
                .ok();
            audit_navigation(permissions, principal.as_ref())
        } else {
            json!({"consoles": consoles(&permissions), "permissions": permissions})
        };
        let mut capabilities = json!({
            (CORE):{
                "maxSizeUpload":services.max_upload,"maxConcurrentUpload":4,
                "maxSizeRequest":super::JMAP_BODY_CAP,"maxConcurrentRequests":4,
                "maxCallsInRequest":super::MAX_CALLS_IN_REQUEST,
                "maxSizeMethodArguments":super::MAX_SIZE_METHOD_ARGUMENTS,
                "maxObjectsInGet":super::get::MAX_IDS,
                "maxObjectsInSet":crate::email_set_batch_cap_guard::MAX_OBJECTS,
                "collationAlgorithms":["i;unicode-casemap"]
            },
            (MAIL):{},(CALENDARS):{},(CONTACTS):{},
            (TASKS):tasks,(SUBMISSION):submission,
            (REMINDERS):{},(BLOB):{"maxSizeBlobSet":services.max_upload,"supportedTypeNames":["application/octet-stream"]},
            (VENDOR):{"snoozeUntilOnEmailSet":true,"sendAtOnEmailSubmissionSet":true,"emailSubmissionGetAndQuery":true,"effectiveAccess":true,"newsletterBundles":true,"admin":admin},
        });
        capabilities[VENDOR]["appsStrictEntitlements"] = json!(true);
        let account_caps = json!({(MAIL):{},(CALENDARS):{},(CONTACTS):{},(TASKS):tasks,(SUBMISSION):submission,(BLOB):{},(VENDOR):{}});
        let mut body = json!({
            "capabilities":capabilities,"accounts":{(mailbox.clone()):{"name":actor.email(),"isPersonal":true,"isReadOnly":false,"accountCapabilities":account_caps}},
            "primaryAccounts":{"urn:ietf:params:jmap:mail":mailbox,"urn:ietf:params:jmap:calendars":mailbox,"urn:ietf:params:jmap:contacts":mailbox,"urn:ietf:params:jmap:tasks":mailbox},
            "username":actor.email(),"apiUrl":format!("{base}/jmap"),"downloadUrl":format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
            "uploadUrl":format!("{base}/jmap/upload/{{accountId}}"),"eventSourceUrl":format!("{base}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
            "state":authorized.session_state().encode(),"purgeConfig":{"spamPurgeDays":s.spam_days},
            "branding":{"name":s.brand_name,"logoUrl":s.brand_logo},"effectiveCapabilities":effective,
        });
        if let Some(days) = s.deleted_days {
            body["purgeConfig"]["deletedPurgeDays"] = json!(days);
        }
        let Ok(delegated) = crate::session::delegated(tx, &read_cap).await else {
            return problem(500, "serverFail", "internal error", ctx, &id);
        };
        for d in delegated {
            let has = |grant: &str| d.grants.iter().any(|g| g == grant);
            let mut caps =
                json!({(MAIL):{},(VENDOR):{"delegateGrants":d.grants,"sendAsAliases":d.aliases}});
            if has("send_as") || has("send_on_behalf") {
                caps["urn:ietf:params:jmap:submission"] = submission.clone();
                caps[VENDOR]["inlineDelegatedSubmission"] = json!(true);
                body["capabilities"][VENDOR]["inlineDelegatedSubmission"] = json!(true);
            }
            body["accounts"][d.id.to_string()] = json!({"name":d.email,"isPersonal":false,"isReadOnly":!has("full_access"),"accountCapabilities":caps});
        }
        if enabled("dengbao.sod_mode") {
            let Ok(class) = crate::session::sod_class(tx, &user).await else {
                return problem(500, "serverFail", "internal error", ctx, &id);
            };
            body["dengbao"] = json!({"sodMode":true,"sodClass":class});
        }
        if !s.help_email.is_empty() {
            body["helpEmail"] = json!(s.help_email);
        }
        let serialized = body.to_string();
        let body = reply::compact_json(&serialized).unwrap_or(serialized) + "\n";
        let mut response = reply::response(body, ctx.identity.proto, id);
        response.headers_mut().insert(
            hyper::header::HeaderName::from_static("x-setjoin-sync-wakeup"),
            hyper::header::HeaderValue::from_static("1"),
        );
        response
    }
}

pub(super) fn problem(
    status: u16,
    kind: &str,
    detail: &str,
    ctx: &RequestContext,
    id: &str,
) -> Response<Body> {
    let mut r = reply::response(
        crate::problem::jmap(status, kind, detail) + "\n",
        ctx.identity.proto,
        id.into(),
    );
    *r.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    r
}
pub(super) fn user_envelope(
    user: &setjoin_authz::principals::UserPrincipal,
    operation: [u8; 16],
    digest: [u8; 32],
) -> setjoin_contracts::command::CommandEnvelope<()> {
    setjoin_contracts::command::CommandEnvelope {
        operation: setjoin_contracts::ids::OperationId(operation),
        authority: setjoin_contracts::authority::AuthorityKey {
            actor: user.user(),
            scope: setjoin_contracts::authority::ResourceScope::User(user.user()),
            generation: user.generation(),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: setjoin_contracts::ids::Digest(digest),
        command: (),
    }
}

// Frozen Go console visibility matrix; this projection grants no authority.
const CONSOLES: [(&str, &[&str]); 5] = [
    (
        "mail",
        &[
            "domains.read",
            "queue.read",
            "reports.read",
            "mail.pipeline",
            "mail.security",
            "exchange.assessment.read",
            "exchange.assessment.run",
            "exchange.assessment.decide",
            "exchange.assessment.attest",
            "exchange.assessment.audit",
            "exchange.assessment.publish",
            "exchange.assessment.delete",
        ],
    ),
    (
        "system",
        &[
            "system.config",
            "system.upgrade",
            "backup.read",
            "mail.offline_policy",
            "office.view",
            "office.manage",
        ],
    ),
    ("logs", &["audit.read"]),
    (
        "auth",
        &[
            "users.read",
            "identity.write",
            "access.policy_read",
            "access.policy_write",
        ],
    ),
    (
        "access",
        &[
            "roles.manage",
            "sharing.read",
            "chat.compliance_view",
            "chat.compliance_manage",
            "chat.ediscovery",
            "drive.view",
            "federation.manage",
        ],
    ),
];

/// Go's `ConsolesForPerms`: `None` is a nil slice, which Go renders as `null`.
fn consoles(perms: &[String]) -> Option<Vec<&'static str>> {
    let out: Vec<&'static str> = CONSOLES
        .iter()
        .filter(|(_, scopes)| scopes.iter().any(|w| perms.iter().any(|p| p == w)))
        .map(|(id, _)| *id)
        .collect();
    (!out.is_empty()).then_some(out)
}

fn audit_navigation(mut permissions: Vec<String>, principal: Option<&AdminPrincipal>) -> Value {
    permissions.retain(|key| {
        !AUDIT_READ_PERMS.contains(&key.as_str())
            || principal.is_some_and(|admin| admin.require_permission(key).is_ok())
    });
    let mut ids = consoles(&permissions).unwrap_or_default();
    let mut admin = json!({"permissions": permissions});
    if let Some(principal) = principal {
        let query = principal.require_agent_audit(AgentAuditAction::Query);
        let export = principal.require_agent_audit(AgentAuditAction::Export);
        if query.is_ok()
            && (query.as_ref().is_ok_and(|p| p.is_scoped())
                || export.as_ref().is_ok_and(|p| p.is_scoped()))
        {
            let access_only = !ids.contains(&"access");
            if access_only {
                ids.push("access");
            }
            admin["agentAudit"] = json!({
                "query": true, "export": export.is_ok(), "accessOnly": access_only
            });
        }
    }
    admin["consoles"] = json!((!ids.is_empty()).then_some(ids));
    admin
}

pub(super) fn uuid() -> Option<String> {
    let mut b = super::random_bytes().ok()?;
    b[6] = (b[6] & 15) | 64;
    b[8] = (b[8] & 63) | 128;
    let h = reply::hex(&b);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

async fn guest_session(
    tx_factory: &setjoin_authz::principals::TxFactory,
    user: i64,
    ctx: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut chat = false;
    let mut meet = false;
    let mut drive = false;
    if let Ok(rows) = tx_factory
        .run_public_read_contract(&crate::sql::GUEST_SESSION_CAPABILITIES, &[&user])
        .await
    {
        if let Some(r) = rows.first() {
            chat = r.try_get(0).unwrap_or(false);
            meet = r.try_get(1).unwrap_or(false);
            drive = r.try_get(2).unwrap_or(false);
        }
    }
    let mut create = false;
    let mut host = false;
    let mut download = false;
    if meet || drive {
        if let Ok(actor) = ActorId::new(user) {
            if let Ok(user_principal) = tx_factory.mint_capability_user(actor, "", "").await {
                if let Ok(rows) = tx_factory
                    .run_user_read_contract(
                        &user_principal,
                        &crate::sql::GUEST_PROFILE_FLAGS,
                        &[&user],
                    )
                    .await
                {
                    if let Some(r) = rows.first() {
                        if meet {
                            create = r.try_get(0).unwrap_or(false);
                            host = r.try_get(1).unwrap_or(false);
                        }
                        if drive {
                            download = r.try_get(2).unwrap_or(false);
                        }
                    }
                }
            }
        }
    }
    let value = json!({"accounts":{},"capabilities":{},"isGuest":true,"effectiveCapabilities":{
        "apps":{"mail":false,"calendar":false,"contacts":false,"tasks":false,"approvals":false,"drive":false,"chat":chat,"meet":meet},
        "features":{"external_labels":false,"guest_accounts":false,"guest_invite":false,"agent_access":false},
        "guest":{"allowMeetCreate":create,"allowMeetHost":host,"allowDownload":download},
        "offline":{"allowed":false,"approvalState":"pending","maxOfflineDays":0,"wipeOnLogout":"admin_default","requireApproval":true,"biometricUnlock":false,"windowsSsoUnlock":false}}});
    let mut response = reply::response(value.to_string() + "\n", ctx.identity.proto, id);
    response.headers_mut().insert(
        hyper::header::HeaderName::from_static("x-setjoin-sync-wakeup"),
        hyper::header::HeaderValue::from_static("1"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_live_principal_never_advertises_audit_authority() {
        assert_eq!(
            audit_navigation(vec!["audit.read".into(), "audit.export".into()], None),
            json!({"consoles": null, "permissions": []})
        );
        assert_eq!(
            audit_navigation(vec!["audit.read".into(), "roles.manage".into()], None),
            json!({"consoles":["access"],"permissions":["roles.manage"]})
        );
    }

    #[test]
    fn matches_all_jmap_http_peripheral_paths() {
        assert!(matches(&Method::GET, "/.well-known/jmap"));
        assert!(matches(&Method::HEAD, "/.well-known/jmap"));
        assert!(!matches(&Method::POST, "/.well-known/jmap"));
        assert!(matches(
            &Method::POST,
            "/api/mail/attachment-transfer-token"
        ));
        assert!(matches(&Method::POST, "/mail/attachment-transfer-token"));
        assert!(matches(&Method::POST, "/jmap/upload/acc1"));
        assert!(!matches(&Method::POST, "/jmap/upload/acc1/extra"));
        assert!(matches(&Method::GET, "/jmap/download/acc1/blob1/name.txt"));
        assert!(!matches(&Method::GET, "/jmap/download/acc1//name.txt"));
        assert!(!matches(&Method::GET, "/jmap/recovery-raw/acc1/blob1"));
        assert!(!matches(&Method::POST, "/jmap/recovery-raw/acc1/blob1"));
    }
}
