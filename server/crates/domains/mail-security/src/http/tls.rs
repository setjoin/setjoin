//! F06 slice `tls`: HTTP side of the TLS status, `tls_*` configuration,
//! certificate import and outbound TLS policy routes (#684).

use super::{chunked_json_response, input, unknown_outcome, Action, Body, RequestContext};
use crate::tls as db;
use hyper::{Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;

pub const DEFAULT_CACHE_DIR: &str = "/var/cache/mailserver/autocert";

pub fn import_dir_from_env() -> Option<String> {
    let base =
        std::env::var("TLS_AUTOCERT_CACHE_DIR").unwrap_or_else(|_| DEFAULT_CACHE_DIR.to_owned());
    Some(format!("{base}/imported"))
}

async fn form_files(r: &mut Request<Body>) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), ()> {
    const CAP: usize = 10 << 20;
    let mut form = setjoin_http_wire::input::read_multipart(r, CAP).await?;
    let (mut cert, mut key) = (None, None);
    while let Some(field) = form.next_field().await.map_err(|_| ())? {
        let name = field.name().map(str::to_owned);
        let file = field.file_name().is_some_and(|n| !n.is_empty());
        let data = field.bytes().await.map_err(|_| ())?;
        match (name.as_deref(), file) {
            (Some("cert"), true) if cert.is_none() => cert = Some(data.to_vec()),
            (Some("key"), true) if key.is_none() => key = Some(data.to_vec()),
            _ => {}
        }
    }
    Ok((cert, key))
}

fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn handle(
    what: Action,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
    operation: [u8; 16],
    factory: &TxFactory,
    user: &UserPrincipal,
    admin: &AdminPermissionProof,
    import_dir: Option<&str>,
    codec: Option<&setjoin_config_secret::ConfigSecretCodec>,
) -> Response<Body> {
    let head = r.method() == hyper::Method::HEAD;
    let reply = |body: String, status: u16| chunked_json_response(body, status, head, c.scheme, id);
    let no_content = || setjoin_http_wire::response::no_content(c.scheme, id);
    let ip = c.client_ip.to_string();
    match what {
        Action::TlsStatus => {
            let Ok(status) = db::status_input(factory, admin).await else {
                return status_problem(500, "database error", c.scheme, id);
            };
            let mut cert = None;
            if status.enabled && !status.cache_dir.is_empty() && !status.domains.is_empty() {
                let path = db::cert_cache_path(&status.cache_dir, &status.domains[0]);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                cert = tokio::task::spawn_blocking(move || db::cert_info(&path, now))
                    .await
                    .ok()
                    .flatten();
            }
            reply(db::status_body(&status, cert.as_ref()), 200)
        }
        Action::TlsConfigGet => match db::config_get(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "database error", c.scheme, id),
        },
        Action::TlsConfigPut => {
            let Ok(values) =
                input::request::<serde_json::Map<String, serde_json::Value>>(&mut r).await
            else {
                return status_problem(400, "invalid JSON", c.scheme, id);
            };
            match db::config_set(factory, admin, user, &ip, &values, codec, operation).await {
                Ok(()) => no_content(),
                Err(db::SetError::Outcome(CommandOutcome::Unknown { operation })) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
                Err(_) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::TlsImportCert => {
            let Some(import_dir) = import_dir else {
                return status_problem(500, "storage error", c.scheme, id);
            };
            let Ok((cert, key)) = form_files(&mut r).await else {
                return status_problem(400, "failed to parse form", c.scheme, id);
            };
            let Some(cert) = cert else {
                return status_problem(400, "cert file required", c.scheme, id);
            };
            let Some(key) = key else {
                return status_problem(400, "key file required", c.scheme, id);
            };
            if let Err(detail) = db::validate_cert_pem(&cert) {
                return status_problem(400, detail, c.scheme, id);
            }
            if setjoin_tls::validate_pem_pair(&cert, &key).is_err() {
                return status_problem(400, "invalid certificate or private key", c.scheme, id);
            }
            let dir = std::path::PathBuf::from(import_dir);
            let made = {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&dir)
            };
            if made.is_err() {
                return status_problem(500, "storage error", c.scheme, id);
            }
            let cert_path = dir.join("custom.cert.pem");
            let key_path = dir.join("custom.key.pem");
            if write_private(&cert_path, &cert).is_err() || write_private(&key_path, &key).is_err()
            {
                return status_problem(500, "storage error", c.scheme, id);
            }
            let (cert_text, key_text) = (
                cert_path.to_string_lossy().into_owned(),
                key_path.to_string_lossy().into_owned(),
            );
            match db::import_audit(factory, user, &ip, &cert_text, &key_text, operation).await {
                CommandOutcome::Committed(()) => reply(db::import_body(&cert_text, &key_text), 200),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::PolicyGet => match db::policy_get(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "database error", c.scheme, id),
        },
        Action::PolicyPut => {
            let Ok(body) = input::one_capped::<input::TlsPolicy>(&mut r, 1 << 20).await else {
                return status_problem(400, "invalid JSON", c.scheme, id);
            };
            if let Some(detail) = db::validate_policy(&body.enforce, &body.skip, &body.mode) {
                return status_problem(400, &detail, c.scheme, id);
            }
            let (enforce, skip) = (
                body.enforce.unwrap_or_default(),
                body.skip.unwrap_or_default(),
            );
            match db::policy_put(
                factory,
                user,
                &enforce,
                &skip,
                &body.mode,
                body.pqc_enabled,
                operation,
            )
            .await
            {
                CommandOutcome::Committed(()) => no_content(),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        _ => unreachable!("only tls actions are dispatched here"),
    }
}
