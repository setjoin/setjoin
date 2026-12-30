//! Mailserver-local F21 migration adapter. Owned SQL stays in identity;
//! worker/config composition belongs to this gateway, beside the existing runner.
use crate::{Body, RequestContext};
use hyper::{Method, Request, Response};
use serde_json::json;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_http_wire::input::{parse_json, Object};
use setjoin_pg::CommandOutcome;

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    username: String,
    password: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ImapInput {
    host: String,
    port: i64,
    #[serde(rename = "tls_mode")]
    tls: String,
    #[serde(rename = "private_hosts")]
    hosts: Vec<String>,
    #[serde(rename = "private_cidrs")]
    cidrs: Vec<String>,
    credentials: Object<Credentials>,
}

// The web client uses snake_case and existing API clients use camelCase.
// The two spellings identify one field, so supplying both is an error.
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StartInput {
    #[serde(rename = "sourceType", alias = "source_type")]
    source: String,
    #[serde(rename = "conflictStrategy", alias = "conflict_strategy")]
    strategy: String,
    targets: Vec<serde_json::Value>,
    #[serde(rename = "imapConfig", alias = "imap_config")]
    imap: Object<ImapInput>,
    #[serde(alias = "ews_config")]
    config: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EwsInput {
    #[serde(rename = "serverURL", alias = "server_url")]
    url: String,
    username: Option<String>,
    password: Option<String>,
    credentials: Option<Object<Credentials>>,
    #[serde(rename = "impersonateAs")]
    impersonate: String,
    #[serde(rename = "insecureSkipVerify")]
    insecure: bool,
    #[serde(rename = "includeMail")]
    mail: bool,
    #[serde(rename = "includeCalendar")]
    calendar: bool,
    #[serde(rename = "includeContacts")]
    contacts: bool,
    #[serde(rename = "privateHosts")]
    hosts: Vec<String>,
    #[serde(rename = "privateCIDRs")]
    cidrs: Vec<String>,
}

impl EwsInput {
    fn validate_url(&self) -> Result<(), &'static str> {
        if self.url.is_empty() {
            return Err("config.serverURL is required for EWS migration");
        }
        setjoin_mailboxes::private_policy::validate_ews_url(&self.url, &[])
    }

    fn credentials(&self) -> Option<(&str, &str)> {
        match (&self.username, &self.password, &self.credentials) {
            (Some(user), Some(password), None) => Some((user, password)),
            (None, None, Some(Object(c))) => Some((&c.username, &c.password)),
            _ => None,
        }
    }
}

/// Owner-approved security fix 2026-11-05 (#547): a user's source password never travels in
/// clear on the self-service routes. test-imap refuses `none` (the connector rejects any other
/// unknown mode itself); an IMAP start allows only `tls` or `starttls`, so an omitted mode cannot
/// fall through to `imap.defaults`' (possibly `none`) at run time.
const PLAINTEXT: &str = "plaintext IMAP (tls_mode none) is not allowed; use tls or starttls";
const TLS_REQUIRED: &str = "tls_mode must be tls or starttls";
fn start_refusal(mode: &str) -> Option<&'static str> {
    match mode {
        "tls" | "starttls" => None,
        "none" => Some(PLAINTEXT),
        _ => Some(TLS_REQUIRED),
    }
}

const PRIVATE_POLICY:&str="migration private-network policy is administrator-owned; per-job privateHosts/privateCIDRs are not accepted";

pub(crate) fn matches(r: &Request<Body>) -> bool {
    (*r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/test-imap", r.uri().path()).is_some())
        || (*r.method() == Method::POST
            && crate::routes::path_score("/auth/me/migration/upload", r.uri().path()).is_some())
        || (*r.method() == Method::POST
            && crate::routes::path_score("/auth/me/migration/pause", r.uri().path()).is_some())
        || (*r.method() == Method::POST
            && crate::routes::path_score("/auth/me/migration/cancel", r.uri().path()).is_some())
        || (*r.method() == Method::POST
            && crate::routes::path_score("/auth/me/migration/resume", r.uri().path()).is_some())
        || matches!(
            *r.method(),
            Method::GET | Method::HEAD | Method::DELETE | Method::POST
        ) && crate::routes::path_score("/auth/me/migration", r.uri().path()).is_some()
}

async fn upload_form(r: &mut Request<Body>) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), ()> {
    let mut form = setjoin_http_wire::input::read_multipart(r, 64 << 20).await?;
    let (mut ics, mut vcf) = (None, None);
    while let Some(field) = form.next_field().await.map_err(|_| ())? {
        let name = field.name().map(str::to_owned);
        let file = field.file_name().is_some_and(|name| !name.is_empty());
        let data = field.bytes().await.map_err(|_| ())?.to_vec();
        match (name.as_deref(), file) {
            (Some("ics"), true) if ics.is_none() => ics = Some(data),
            (Some("vcf"), true) if vcf.is_none() => vcf = Some(data),
            _ => {}
        }
    }
    Ok((ics, vcf))
}

pub(crate) async fn handle(
    factory: &TxFactory,
    principal: &UserPrincipal,
    mut r: Request<Body>,
    c: &RequestContext,
    id: String,
    operation: [u8; 16],
    runner: Option<&crate::migration::Runner>,
) -> Response<Body> {
    if r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/test-imap", r.uri().path()).is_some()
    {
        let Ok(input) = crate::admin_identity_input::first::<ImapInput>(
            &mut r,
            crate::identity_self_service::BODY_CAP,
        )
        .await
        else {
            return c.problem(400, "invalid JSON body", &id);
        };
        if !input.hosts.is_empty() || !input.cidrs.is_empty() {
            return c.problem(400, PRIVATE_POLICY, &id);
        }
        if input.tls == "none" {
            return c.problem(400, PLAINTEXT, &id);
        }
        let Some(runner) = runner else {
            return c.problem(503, "service unavailable", &id);
        };
        let connector = crate::migration_runner::ImapConnector::new(
            crate::migration_runner::ImapConfig {
                host: input.host,
                port: input.port,
                tls_mode: input.tls,
                username: input.credentials.0.username,
                password: input.credentials.0.password,
                ..Default::default()
            },
            runner.orchestrator.dialer(),
        );
        let success = matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                connector.test_connection()
            )
            .await,
            Ok(Ok(()))
        );
        let body = if success {
            "{\"success\":true}\n".to_owned()
        } else {
            format!(
                "{}\n",
                json!({"error":"Could not connect to the source server. Verify the server address and credentials.","success":false})
            )
        };
        return crate::jmap::reply::response(body, c.identity.proto, id);
    }
    if r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/upload", r.uri().path()).is_some()
    {
        let job = crate::admin_identity_input::query(r.uri(), "job_id")
            .and_then(|text| text.parse::<i64>().ok());
        let Some(job) = job else {
            return c.problem(400, "invalid job_id", &id);
        };
        let Ok(owned) =
            setjoin_identity::self_service::migration_job_owned(factory, principal, job).await
        else {
            return c.problem(500, "database error", &id);
        };
        if !owned {
            return c.problem(404, "migration job not found", &id);
        }
        let Ok((ics, vcf)) = upload_form(&mut r).await else {
            return c.problem(400, "failed to parse multipart form", &id);
        };
        if ics.is_none() && vcf.is_none() {
            return c.problem(400, "no ICS or VCF file provided", &id);
        }
        let Some(runner) = runner else {
            return c.problem(503, "service unavailable", &id);
        };
        if runner
            .orchestrator
            .store_upload(job, ics.as_deref(), vcf.as_deref())
            .await
            .is_err()
        {
            return c.problem(500, "failed to store upload", &id);
        }
        return crate::jmap::reply::response(
            format!(
                "{{\"ics_size\":{},\"vcf_size\":{}}}\n",
                ics.as_ref().map_or(0, Vec::len),
                vcf.as_ref().map_or(0, Vec::len)
            ),
            c.identity.proto,
            id,
        );
    }
    if r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/pause", r.uri().path()).is_some()
    {
        let Ok(target) =
            setjoin_identity::self_service::migration_pause_job(factory, principal).await
        else {
            return c.problem(500, "database error", &id);
        };
        let Some(job) = target else {
            return c.problem(404, "no active migration job", &id);
        };
        let Some(runner) = runner else {
            return c.problem(503, "service unavailable", &id);
        };
        if runner.orchestrator.pause_job(job).is_err() {
            return c.problem(500, "failed to pause job", &id);
        }
        let mut response = crate::jmap::reply::response(String::new(), c.identity.proto, id);
        *response.status_mut() = hyper::StatusCode::ACCEPTED;
        response.headers_mut().remove("content-type");
        return response;
    }
    if r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/cancel", r.uri().path()).is_some()
    {
        let Ok(target) =
            setjoin_identity::self_service::migration_cancel_job(factory, principal).await
        else {
            return c.problem(500, "database error", &id);
        };
        let Some(job) = target else {
            return c.problem(404, "no active migration job", &id);
        };
        let Some(runner) = runner else {
            return c.problem(503, "service unavailable", &id);
        };
        if runner.orchestrator.cancel_job(job).is_err() {
            return c.problem(500, "failed to cancel job", &id);
        }
        return setjoin_http_wire::response::no_content(c.identity.proto, &id);
    }
    if r.method() == Method::POST
        && crate::routes::path_score("/auth/me/migration/resume", r.uri().path()).is_some()
    {
        let Ok(target) =
            setjoin_identity::self_service::migration_paused_job(factory, principal).await
        else {
            return c.problem(500, "database error", &id);
        };
        let Some(job) = target else {
            return c.problem(404, "no paused migration job", &id);
        };
        let Some(runner) = runner else {
            return c.problem(503, "service unavailable", &id);
        };
        if runner.orchestrator.resume_job(job).is_err() {
            return c.problem(500, "failed to resume job", &id);
        }
        let mut response = crate::jmap::reply::response(String::new(), c.identity.proto, id);
        *response.status_mut() = hyper::StatusCode::ACCEPTED;
        response.headers_mut().remove("content-type");
        return response;
    }
    if r.method() == Method::POST {
        let fail = |status, message| c.problem(status, message, &id);
        let Ok(input) = crate::admin_identity_input::first::<StartInput>(
            &mut r,
            crate::identity_self_service::BODY_CAP,
        )
        .await
        else {
            return fail(400, "invalid JSON body");
        };
        if !input.targets.is_empty() {
            return fail(
                403,
                "bulk/impersonation migration is an admin operation; use the admin migration API",
            );
        }
        let source = if input.source.is_empty() {
            "imap"
        } else {
            &input.source
        };
        let strategy = if input.strategy.is_empty() {
            "skip"
        } else {
            &input.strategy
        };
        let Some(runner) = runner else {
            return fail(503, "service unavailable");
        };
        let mut config = None;
        let mailbox;
        if source == "ews" {
            let Some(raw) = input.config.as_ref() else {
                return fail(400, "config is required for EWS migration");
            };
            let Ok(Object(ews)) = parse_json::<Object<EwsInput>>(raw.get().as_bytes()) else {
                return fail(400, "invalid EWS config JSON");
            };
            if let Err(reason) = ews.validate_url() {
                return fail(400, reason);
            }
            if !ews.impersonate.is_empty() {
                return fail(
                    400,
                    "impersonation is admin-only; remove impersonateAs from migration config",
                );
            }
            if !ews.hosts.is_empty() || !ews.cidrs.is_empty() {
                return fail(400, PRIVATE_POLICY);
            }
            let Some((username, password)) = ews
                .credentials()
                .filter(|(user, pass)| !user.is_empty() && !pass.is_empty())
            else {
                return fail(
                    400,
                    "self-service EWS migration requires your own username and password",
                );
            };
            let global = setjoin_mailboxes::migration::has_global(factory, "ews").await;
            let value = json!({"use_global_auth":global,"source_type":"ews","self_service":true,"ews":{
                "serverURL":ews.url,"username":username,"password":password,"insecureSkipVerify":ews.insecure,
                "includeMail":ews.mail,"includeCalendar":ews.calendar,"includeContacts":ews.contacts}});
            let Some(sealed) = runner.orchestrator.encryption_key().and_then(|key| {
                setjoin_mailboxes::migration::seal(value.to_string().as_bytes(), &key)
            }) else {
                return fail(500, "internal error");
            };
            config = Some(sealed);
            let Ok(target) =
                setjoin_identity::self_service::migration_mailbox(factory, principal).await
            else {
                return c.problem(500, "database error", &id);
            };
            let Some(owned) = target else {
                return fail(400, "no mailbox found for user");
            };
            mailbox = owned;
        } else if source == "m365" {
            // M365 tenant migration is an admin-only operation (#327): refuse directly
            // rather than rejecting targets at ingress and then demanding targets here.
            return fail(
                403,
                "M365 migration is an admin operation; use the admin migration API",
            );
        } else {
            let parts: Vec<&str> = source.split('|').map(str::trim).collect();
            if parts.is_empty()
                || parts
                    .iter()
                    .any(|kind| !matches!(*kind, "imap" | "ics" | "vcf"))
            {
                return fail(
                    400,
                    "unsupported sourceType; must be ews or a combination of imap, ics, vcf",
                );
            }
            let Ok(target) =
                setjoin_identity::self_service::migration_mailbox(factory, principal).await
            else {
                return c.problem(500, "database error", &id);
            };
            let Some(owned) = target else {
                return fail(400, "no mailbox found for user");
            };
            mailbox = owned;
            if parts.contains(&"imap") {
                let Object(imap) = input.imap;
                let Object(creds) = imap.credentials;
                if imap.host.is_empty() {
                    return fail(400, "imapConfig.host is required for IMAP migration");
                }
                if !imap.hosts.is_empty() || !imap.cidrs.is_empty() {
                    return fail(400, PRIVATE_POLICY);
                }
                if let Some(why) = start_refusal(&imap.tls) {
                    return fail(400, why);
                }
                let global = setjoin_mailboxes::migration::has_global(factory, "imap").await;
                let value = json!({"use_global_auth":global,"source_type":"imap","self_service":true,"imap":{
                    "host":imap.host,"port":imap.port,"tls_mode":imap.tls,
                    "credentials":{"username":creds.username,"password":creds.password}}});
                let Some(sealed) = runner.orchestrator.encryption_key().and_then(|key| {
                    setjoin_mailboxes::migration::seal(value.to_string().as_bytes(), &key)
                }) else {
                    return fail(500, "internal error");
                };
                config = Some(sealed);
            }
        }
        return match setjoin_identity::self_service::migration_job_insert(
            factory,
            principal,
            source,
            config.as_deref(),
            mailbox,
            strategy,
            operation,
        )
        .await
        {
            CommandOutcome::Committed(job) => {
                if runner.orchestrator.start_job(job).is_err() {
                    return fail(500, "failed to start job");
                }
                let mut response = crate::jmap::reply::response(
                    format!("{{\"id\":{job},\"status\":\"pending\"}}\n"),
                    c.identity.proto,
                    id,
                );
                *response.status_mut() = hyper::StatusCode::CREATED;
                response
            }
            CommandOutcome::Unknown { .. } => crate::mailboxes::unknown_outcome(c, &id),
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(error))
                if error.sqlstate.as_deref() == Some("23505")
                    && error.message.contains("migration_one_active_per_user") =>
            {
                fail(
                    409,
                    "an active migration job already exists; cancel it or wait for it to finish",
                )
            }
            _ => fail(500, "failed to create job"),
        };
    }
    if r.method() == Method::DELETE {
        return match setjoin_identity::self_service::migration_history_delete(
            factory, principal, operation,
        )
        .await
        {
            CommandOutcome::Committed(deleted) => crate::jmap::reply::response(
                format!("{{\"deleted\":{deleted}}}\n"),
                c.identity.proto,
                id,
            ),
            CommandOutcome::Unknown { .. } => crate::mailboxes::unknown_outcome(c, &id),
            _ => c.problem(500, "delete failed", &id),
        };
    }
    if r.method() == Method::GET
        && r.uri().path() == "/auth/me/migration"
        && r.uri().query() == Some("projection=latest")
    {
        let value =
            match setjoin_identity::self_service::migration_receipt::latest(factory, principal)
                .await
            {
                Ok(Some(value)) => value,
                Ok(None) => "{\"projection\":\"latest\",\"status\":\"none\"}\n".into(),
                Err(_) => return c.problem(500, "database error", &id),
            };
        // The shared JSON responder sets one Cache-Control: no-store header.
        return crate::jmap::reply::response(value, c.identity.proto, id);
    }
    match setjoin_identity::self_service::migration_status(factory, principal).await {
        Ok(Some(value)) => crate::jmap::reply::response(value, c.identity.proto, id),
        Ok(None) => {
            crate::jmap::reply::response("{\"status\":\"none\"}\n".into(), c.identity.proto, id)
        }
        Err(_) => c.problem(500, "database error", &id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ews_self_service_rejects_blocked_hosts_for_both_url_fields() {
        for field in ["serverURL", "server_url"] {
            for host in ["2130706433", "2852039166", "127.1", "0x7f000001"] {
                let raw = json!({(field): format!("https://{host}/")}).to_string();
                let Object(ews) = parse_json::<Object<EwsInput>>(raw.as_bytes()).unwrap();
                assert_eq!(
                    ews.validate_url(),
                    Err(setjoin_mailboxes::private_policy::UNSAFE_URL),
                    "{field} {host}"
                );
            }
        }
    }
}
