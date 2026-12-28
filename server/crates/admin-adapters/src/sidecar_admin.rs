//! #1536 Stage B. Process-local qualification only. No engine launch or route registration.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, PrincipalError, TxFactory};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::{input, query::segment_path, response};
use setjoin_pg::AppPool;
use setjoin_platform::APPS_MANAGE;
use tokio::sync::mpsc;

use crate::problems::{conflict, problem};
use crate::{deny, Body, BoxFuture, Intercept, RequestContext};

// Share both pure Stage A sources without adding an Office crate dependency.
#[path = "../../domains/office/src/craft_sidecar_catalog.rs"]
pub mod craft_sidecar_catalog;
#[path = "../../domains/office/src/sidecar_admin_policy.rs"]
pub mod sidecar_admin_policy;

use craft_sidecar_catalog::{
    lookup, validate_catalog, CraftAppTier, CraftLicense, CraftSidecarAppEntry,
    CRAFT_SIDECAR_CATALOG,
};
use sidecar_admin_policy::{ArtifactPin, ArtifactQualification, SidecarAdminPolicy};

#[derive(Default)]
pub struct SidecarAdminConfig {
    pub enabled: bool,
    pub domain_id: i64,
}

/// Only the host supplies verified release metadata, inventory and the digest
/// of the actual executable or image. The source archive has a separate pin.
pub struct ApprovedRelease<'a> {
    pub pin: ArtifactPin<'a>,
    pub evidence: ArtifactQualification<'a>,
    pub digest: &'a str,
}

pub trait ReleaseInventory: Send + Sync {
    fn approved(&self, domain_id: i64, app_id: &str) -> Option<ApprovedRelease<'_>>;
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Qualification {
    #[default]
    Disabled,
    Shadow,
    Canary,
    Enabled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    state: Qualification,
    digest: Option<String>,
    expected_revision: u64,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
struct Config {
    state: Qualification,
    digest: Option<String>,
    revision: u64,
}

#[derive(Serialize)]
struct CatalogEntry {
    app_id: &'static str,
    repo: &'static str,
    license: &'static str,
    tier: &'static str,
    server_eligible: bool,
    forbidden_dep_classes: &'static [&'static str],
    qualification_status: &'static str,
    #[serde(flatten)]
    config: Config,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply {
    One(CatalogEntry),
    All(Vec<CatalogEntry>),
    Saved(Config),
}

/// The audit channel receives only successful changes and canonical identifiers.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename = "sidecar.qualification_changed")]
pub struct AuditEvent {
    actor_id: i64,
    domain_id: i64,
    app_id: &'static str,
    previous_state: Qualification,
    state: Qualification,
    revision: u64,
    digest: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Disabled,
    Forbidden,
    InvalidRequest,
    RejectedApp,
    Unqualified,
    InvalidDigest,
    RevisionConflict,
    Unavailable,
}

impl Error {
    fn response(self, path: &str, c: &RequestContext, id: &str) -> Response<Body> {
        let (status, detail) = match self {
            Self::Disabled => (404, "sidecar administration disabled"),
            Self::Forbidden => (403, "forbidden"),
            Self::InvalidRequest => (400, "invalid sidecar request"),
            Self::RejectedApp => (422, "ineligible sidecar"),
            Self::Unqualified => (422, "unqualified sidecar release"),
            Self::InvalidDigest => (422, "invalid sidecar digest"),
            Self::RevisionConflict => return conflict("sidecar revision conflict", path, c, id),
            Self::Unavailable => (503, "sidecar administration unavailable"),
        };
        problem(status, detail, path, c, id)
    }
}

// Private and request-local. Never decode an actor, grant or scope from JSON.
struct Grant {
    actor_id: i64,
    domain_id: i64,
    scope: Option<i64>,
}

pub struct SidecarAdmin {
    config: SidecarAdminConfig,
    inventory: Arc<dyn ReleaseInventory>,
    audit: mpsc::Sender<AuditEvent>,
    apps: Mutex<HashMap<&'static str, Config>>,
}

impl SidecarAdmin {
    pub fn new(
        config: SidecarAdminConfig,
        inventory: Arc<dyn ReleaseInventory>,
        audit: mpsc::Sender<AuditEvent>,
    ) -> Self {
        Self {
            config,
            inventory,
            audit,
            apps: Mutex::default(),
        }
    }

    fn gate(&self) -> Result<(), Error> {
        if !self.config.enabled {
            return Err(Error::Disabled);
        }
        Ok(())
    }

    fn authorize(
        &self,
        admin: Option<&AdminPrincipal>,
        domain_id: i64,
    ) -> Result<(Grant, AdminPermissionProof), Error> {
        self.gate()?;
        let admin = admin.ok_or(Error::Forbidden)?;
        let proof = admin
            .require_any_permission(&APPS_MANAGE)
            .map_err(|_| Error::Forbidden)?;
        // A union of scoped roles cannot prove that this permission reaches
        // the entire domain. Require a single unconfined role or a global grant.
        let scope = proof.enforced_domain_scope();
        if !admin.is_unconfined()
            || !(admin.global_any(&APPS_MANAGE)
                || (scope.is_some() && admin.role_group_ids().len() == 1))
        {
            return Err(Error::Forbidden);
        }
        self.check_scope(domain_id, scope)?;
        let grant = Grant {
            actor_id: proof.actor().get(),
            domain_id,
            scope,
        };
        Ok((grant, proof))
    }

    fn check_scope(&self, domain_id: i64, scope: Option<i64>) -> Result<(), Error> {
        if domain_id <= 0
            || domain_id != self.config.domain_id
            || scope.is_some_and(|d| d != domain_id)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    fn qualify(&self, app_id: &str, update: &Update) -> Result<(), Error> {
        // A withdrawn artifact must still be possible to disable. This path
        // clears its pin and cannot introduce a replacement.
        if update.state == Qualification::Disabled {
            return if update.digest.is_none() {
                Ok(())
            } else {
                Err(Error::InvalidDigest)
            };
        }
        let digest = update.digest.as_deref().ok_or(Error::InvalidDigest)?;
        self.verify_digest(app_id, digest)
    }

    fn verify_digest(&self, app_id: &str, digest: &str) -> Result<(), Error> {
        let hex = digest.strip_prefix("sha256:").ok_or(Error::InvalidDigest)?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::InvalidDigest);
        }
        let release = self
            .inventory
            .approved(self.config.domain_id, app_id)
            .ok_or(Error::Unqualified)?;
        if release.digest != digest {
            return Err(Error::InvalidDigest);
        }
        if release.pin.app_id != app_id {
            return Err(Error::Unqualified);
        }
        SidecarAdminPolicy::default_off()
            .evaluate_activation_request(release.pin, Some(&release.evidence))
            .map_err(|_| Error::Unqualified)
    }

    fn catalog(&self, grant: Grant, app_id: Option<&str>) -> Result<Reply, Error> {
        self.gate()?;
        self.check_scope(grant.domain_id, grant.scope)?;
        validate_catalog(CRAFT_SIDECAR_CATALOG).map_err(|_| Error::RejectedApp)?;
        // Capture one revision snapshot. Never call the host inventory under the lock.
        let configs = self.apps.lock().map_err(|_| Error::Unavailable)?.clone();
        let project = |app: &CraftSidecarAppEntry| {
            let config = configs.get(app.id).cloned().unwrap_or_default();
            let verified = config
                .digest
                .as_deref()
                .is_some_and(|digest| self.verify_digest(app.id, digest).is_ok());
            CatalogEntry {
                app_id: app.id,
                repo: app.repo,
                license: match app.license {
                    CraftLicense::MitOrApache2 => "MIT OR Apache-2.0",
                    CraftLicense::Apache2Only => "Apache-2.0",
                    CraftLicense::Agpl3Only => "AGPL-3.0-only",
                },
                tier: match app.tier {
                    CraftAppTier::CoreOfficeEngine => "core_office_engine",
                    CraftAppTier::ThirdPartySidecar => "third_party_sidecar",
                    CraftAppTier::OperatorDesktopOnly => "operator_desktop_only",
                },
                server_eligible: app.sidecar_allowed_in_server,
                forbidden_dep_classes: app.forbidden_dep_classes,
                qualification_status: if verified { "qualified" } else { "unqualified" },
                config,
            }
        };
        match app_id {
            Some(id) => Ok(Reply::One(project(lookup(id).ok_or(Error::RejectedApp)?))),
            None => Ok(Reply::All(
                CRAFT_SIDECAR_CATALOG.iter().map(project).collect(),
            )),
        }
    }

    fn writable_app(app_id: &str) -> Result<&'static CraftSidecarAppEntry, Error> {
        lookup(app_id)
            .filter(|app| app.sidecar_allowed_in_server)
            .ok_or(Error::RejectedApp)
    }

    fn execute(&self, grant: Grant, app_id: &str, command: Update) -> Result<Config, Error> {
        self.gate()?;
        self.check_scope(grant.domain_id, grant.scope)?;
        // Stage A validates exact dual licensing, exclusions, canonical repos
        // and the dependency class policy for every catalog entry.
        validate_catalog(CRAFT_SIDECAR_CATALOG).map_err(|_| Error::RejectedApp)?;
        let app = Self::writable_app(app_id)?;
        self.qualify(app.id, &command)?;
        let mut apps = self.apps.lock().map_err(|_| Error::Unavailable)?;
        let current = apps.get(app.id).map_or_else(Config::default, Clone::clone);
        if command.expected_revision != current.revision {
            return Err(Error::RevisionConflict);
        }
        let next = Config {
            state: command.state,
            digest: command.digest,
            revision: current
                .revision
                .checked_add(1)
                .ok_or(Error::RevisionConflict)?,
        };
        // Reserve before committing. No await, fallible send or other writer
        // between the revision comparison and publication of the audit event.
        let permit = self.audit.try_reserve().map_err(|_| Error::Unavailable)?;
        apps.insert(app.id, next.clone());
        permit.send(AuditEvent {
            actor_id: grant.actor_id,
            domain_id: grant.domain_id,
            app_id: app.id,
            previous_state: current.state,
            state: next.state,
            revision: next.revision,
            digest: next.digest.clone(),
        });
        Ok(next)
    }
}

pub struct SidecarAdminRoute<K: KeySource> {
    pub exec: AppPool,
    pub tx_factory: TxFactory,
    pub keys: Arc<K>,
    pub issuer: String,
    pub control: Arc<SidecarAdmin>,
}

/// Reject ambiguous browser identity before either gateway or console admission.
pub fn ambiguous_origin(headers: &hyper::HeaderMap) -> bool {
    ["host", "origin", "referer", "sec-fetch-site"]
        .iter()
        .any(|&name| headers.get_all(name).iter().nth(1).is_some())
}

fn target<'a>(method: &Method, path: &'a str) -> Option<(i64, Option<&'a str>)> {
    let rest = path
        .strip_prefix("/admin/domains/")
        .or_else(|| path.strip_prefix("/api/admin/domains/"))?;
    let (domain, suffix) = rest.split_once('/')?;
    if domain.starts_with('0') || !domain.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let domain_id = domain.parse().ok()?;
    match *method {
        Method::GET if suffix == "sidecars" => Some((domain_id, None)),
        Method::GET | Method::PUT => {
            let app = suffix.strip_prefix("sidecars/")?;
            (!app.is_empty() && !app.contains('/')).then_some((domain_id, Some(app)))
        }
        _ => None,
    }
}

impl<K: KeySource + 'static> Intercept for SidecarAdminRoute<K> {
    fn requires_session(&self, req: &Request<Body>) -> bool {
        self.matches(req)
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        self.control.config.enabled && target(req.method(), req.uri().path()).is_some()
    }

    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_console_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, mut req: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        let factory = self.tx_factory.clone();
        let control = self.control.clone();
        Box::pin(async move {
            let id = response::request_id(
                req.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or_default(),
            );
            let uri = req.uri().clone();
            let go_path = segment_path(uri.path());
            let refuse = |error: Error| error.response(&go_path, &c, &id);
            if let Err(error) = control.gate() {
                return refuse(error);
            }
            let Some((domain_id, app_id)) = target(req.method(), uri.path()) else {
                return problem(404, "not found", &go_path, &c, &id);
            };
            let write = req.method() == Method::PUT;
            if write
                && (ambiguous_origin(req.headers())
                    || !setjoin_authz::csrf::allows(req.headers(), c.identity.proto))
            {
                return refuse(Error::Forbidden);
            }
            let admission = deny::admit_console(&exec, &keys, &issuer, &req, deny::Scope::Member);
            let auth = match admission.await {
                Ok(auth) => auth,
                Err(refusal) => {
                    // Keep the native challenge and revocation envelopes on admission errors.
                    if let Ok(value) = id.parse() {
                        req.headers_mut().insert("x-request-id", value);
                    }
                    return deny::answer(refusal, req, &c).await;
                }
            };
            let Some(random) = crate::jmap::random() else {
                return refuse(Error::Unavailable);
            };
            let ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &ip).await else {
                return refuse(Error::Unavailable);
            };
            // Bound the upload before minting live authority. Defer reporting any
            // body error until after RBAC, so it cannot disclose domain reach.
            let signed_admin = auth.context().signed_admin();
            let body = if write && signed_admin {
                input::read_body(&mut req, 1024).await.ok()
            } else {
                None
            };
            let admin = if signed_admin {
                match factory.mint_admin_from_authorized(&auth, &ip).await {
                    Ok(admin) => Some(admin),
                    Err(PrincipalError::Unavailable(_)) => return refuse(Error::Unavailable),
                    Err(_) => None,
                }
            } else {
                None
            };
            let (grant, proof) = match control.authorize(admin.as_ref(), domain_id) {
                Ok(authorized) => authorized,
                Err(Error::Forbidden) => {
                    let _ = setjoin_platform::console_denied(
                        &factory,
                        &user,
                        &go_path,
                        "apps.manage",
                        random,
                    )
                    .await;
                    return refuse(Error::Forbidden);
                }
                Err(error) => return refuse(error),
            };
            if req.uri().query().is_some() {
                return refuse(Error::InvalidRequest);
            }
            let result = if write {
                let Some(app_id) = app_id else {
                    return refuse(Error::InvalidRequest);
                };
                if let Err(error) = SidecarAdmin::writable_app(app_id) {
                    return refuse(error);
                }
                let reason = req
                    .headers()
                    .get("x-audit-reason")
                    .and_then(|v| v.to_str().ok());
                if reason.is_none_or(|v| v.trim().is_empty())
                    && setjoin_platform::reason_required(&factory, &proof, "apps").await
                {
                    setjoin_platform::missing_reason(&factory, &user, &ip, "apps.manage", random)
                        .await;
                    return problem(400, "reason_required", &go_path, &c, &id);
                }
                let Some(bytes) = body else {
                    return refuse(Error::InvalidRequest);
                };
                let Ok(input::Object(command)) = input::parse_json::<input::Object<Update>>(&bytes)
                else {
                    return refuse(Error::InvalidRequest);
                };
                control.execute(grant, app_id, command).map(Reply::Saved)
            } else {
                control.catalog(grant, app_id)
            };
            match result
                .and_then(|reply| serde_json::to_string(&reply).map_err(|_| Error::Unavailable))
            {
                Ok(body) => response::json_response(body, StatusCode::OK, c.identity.proto, &id),
                Err(error) => refuse(error),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::problems::response_projection::{assert_problem, context, REQUEST_ID};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use bytes::Bytes;
    use craft_sidecar_catalog::{
        EXCLUDED_AGPL_APPS, EXCLUDED_NON_APP_REPOS, FORBIDDEN_DEP_CLASSES,
    };
    use futures_util::FutureExt;
    use http_body_util::{BodyExt, Full};
    use hyper::header::HeaderValue;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::{json, Value};
    use setjoin_authz::token::VerifyingKey;
    use setjoin_conformance::fixture as accounts;
    use setjoin_conformance::harness::{BoxError, Db};
    use sidecar_admin_policy::ResolvedDependency;
    use std::panic::AssertUnwindSafe;
    use std::time::{SystemTime, UNIX_EPOCH};

    const APP: &str = "pdfcraft";
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    struct Inventory {
        domain_id: i64,
        digest: &'static str,
        license: &'static str,
        classes: &'static [&'static str],
    }

    const VALID: Inventory = Inventory {
        domain_id: 7,
        digest: DIGEST,
        license: "MIT OR Apache-2.0",
        classes: &[],
    };

    impl ReleaseInventory for Inventory {
        fn approved(&self, domain_id: i64, app_id: &str) -> Option<ApprovedRelease<'_>> {
            if domain_id != self.domain_id || app_id == "gridcraft" {
                return None;
            }
            let app = lookup(app_id)?;
            Some(ApprovedRelease {
                digest: self.digest,
                pin: ArtifactPin {
                    app_id: app.id,
                    upstream_commit_sha: COMMIT,
                    source_archive_sha256: HASH,
                },
                evidence: ArtifactQualification {
                    app_id: app.id,
                    repo_name: app.repo,
                    upstream_commit_sha: COMMIT,
                    source_archive_sha256: HASH,
                    declared_spdx: self.license,
                    mit_license_sha256: HASH,
                    apache_license_sha256: HASH,
                    resolved_dependencies: vec![ResolvedDependency {
                        name: "private-inventory-label",
                        spdx: "MIT",
                        classes: self.classes,
                    }],
                    bundled_assets: vec![],
                    artifact_kind: app.tier,
                },
            })
        }
    }

    fn fixture(inventory: Inventory) -> (SidecarAdmin, mpsc::Receiver<AuditEvent>) {
        let (tx, rx) = mpsc::channel(4);
        let config = SidecarAdminConfig {
            enabled: true,
            domain_id: 7,
        };
        (SidecarAdmin::new(config, Arc::new(inventory), tx), rx)
    }

    fn local() -> Grant {
        Grant {
            actor_id: 42,
            domain_id: 7,
            scope: Some(7),
        }
    }

    fn entry(control: &SidecarAdmin, app: &str) -> Result<CatalogEntry, Error> {
        match control.catalog(local(), Some(app))? {
            Reply::One(entry) => Ok(entry),
            _ => Err(Error::InvalidRequest),
        }
    }

    fn shadow() -> Update {
        Update {
            state: Qualification::Shadow,
            digest: Some(DIGEST.into()),
            expected_revision: 0,
        }
    }

    #[test]
    fn off_precedes_admission_and_mutation() {
        let (tx, mut rx) = mpsc::channel(1);
        let control = SidecarAdmin::new(SidecarAdminConfig::default(), Arc::new(VALID), tx);
        assert!(matches!(control.authorize(None, 7), Err(Error::Disabled)));
        assert!(matches!(
            control.catalog(local(), None),
            Err(Error::Disabled)
        ));
        assert_eq!(
            control.execute(local(), APP, shadow()),
            Err(Error::Disabled)
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn no_admin_or_foreign_domain_cannot_write() {
        let (control, mut rx) = fixture(VALID);
        assert!(matches!(control.authorize(None, 7), Err(Error::Forbidden)));
        for foreign in [
            Grant {
                scope: Some(8),
                ..local()
            },
            Grant {
                domain_id: 8,
                scope: None,
                ..local()
            },
        ] {
            assert_eq!(
                control.execute(foreign, APP, shadow()),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            entry(&control, APP).map(|e| e.config),
            Ok(Config::default())
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejects_excluded_desktop_and_unknown_apps() {
        let (control, mut rx) = fixture(VALID);
        for id in EXCLUDED_AGPL_APPS
            .iter()
            .chain(EXCLUDED_NON_APP_REPOS)
            .copied()
            .chain(["tokencraft", "boxcraft", "other", "storytold/pdfcraft"])
        {
            assert_eq!(
                control.execute(local(), id, shadow()),
                Err(Error::RejectedApp)
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn verifies_inventory_and_rechecks_on_promotion() -> Result<(), Error> {
        let (mut control, mut rx) = fixture(VALID);
        assert_eq!(
            control.execute(local(), "gridcraft", shadow()),
            Err(Error::Unqualified)
        );
        let initial = control.execute(local(), APP, shadow())?;
        assert_eq!(entry(&control, APP)?.qualification_status, "qualified");
        assert!(rx.try_recv().is_ok());
        for inventory in [
            Inventory {
                license: "Apache-2.0",
                ..VALID
            },
            Inventory {
                license: "AGPL-3.0-only",
                ..VALID
            },
            Inventory {
                classes: FORBIDDEN_DEP_CLASSES,
                ..VALID
            },
            Inventory {
                classes: &["HTTP_SERVER"],
                ..VALID
            },
        ] {
            control.inventory = Arc::new(inventory);
            assert_eq!(entry(&control, APP)?.qualification_status, "unqualified");
            let promote = Update {
                state: Qualification::Canary,
                expected_revision: 1,
                ..shadow()
            };
            assert_eq!(
                control.execute(local(), APP, promote),
                Err(Error::Unqualified)
            );
        }
        assert_eq!(entry(&control, APP)?.config, initial);
        assert!(rx.try_recv().is_err());
        // Invalidated evidence must not trap the app in shadow mode.
        let input::Object(disable) = input::parse_json::<input::Object<Update>>(
            br#"{"state":"disabled","expected_revision":1}"#,
        )
        .map_err(|_| Error::InvalidRequest)?;
        let disabled = control.execute(local(), APP, disable)?;
        assert_eq!(disabled.state, Qualification::Disabled);
        assert_eq!(disabled.digest, None);
        assert_eq!(disabled.revision, 2);
        Ok(())
    }

    #[test]
    fn pins_exact_runtime_artifact_and_validates_even_the_host_digest() {
        for digest in [
            "",
            "latest",
            HASH,
            "sha256:abcd",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            let (control, _rx) = fixture(Inventory { digest, ..VALID });
            let command = Update {
                digest: Some(digest.into()),
                ..shadow()
            };
            assert_eq!(
                control.execute(local(), APP, command),
                Err(Error::InvalidDigest)
            );
        }
        let (control, mut rx) = fixture(VALID);
        for digest in [None, Some(OTHER.to_owned())] {
            let command = Update { digest, ..shadow() };
            assert_eq!(
                control.execute(local(), APP, command),
                Err(Error::InvalidDigest)
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn revision_and_audit_are_per_successful_change() -> Result<(), Error> {
        let (control, mut rx) = fixture(VALID);
        let initial = control.execute(local(), APP, shadow())?;
        assert_eq!(initial.revision, 1);
        assert_eq!(initial.digest.as_deref(), Some(DIGEST));
        assert_eq!(entry(&control, "wordcraft")?.config, Config::default());
        let event = rx.try_recv().map_err(|_| Error::Unavailable)?;
        assert_eq!(
            serde_json::to_value(event).map_err(|_| Error::Unavailable)?,
            serde_json::json!({
                "event": "sidecar.qualification_changed",
                "actor_id": 42, "domain_id": 7, "app_id": APP, "previous_state": "disabled",
                "state": "shadow", "revision": 1, "digest": DIGEST
            })
        );
        for expected_revision in [0, 2] {
            let stale = Update {
                state: Qualification::Enabled,
                expected_revision,
                ..shadow()
            };
            assert_eq!(
                control.execute(local(), APP, stale),
                Err(Error::RevisionConflict)
            );
        }
        assert_eq!(entry(&control, APP)?.config, initial);
        assert!(rx.try_recv().is_err());
        let mut revision = 1;
        for state in [
            Qualification::Canary,
            Qualification::Enabled,
            Qualification::Disabled,
        ] {
            let digest = (state != Qualification::Disabled).then(|| DIGEST.to_owned());
            let command = Update {
                state,
                digest,
                expected_revision: revision,
            };
            let saved = control.execute(local(), APP, command)?;
            revision += 1;
            assert_eq!((saved.state, saved.revision), (state, revision));
            assert_eq!(
                rx.try_recv().map_err(|_| Error::Unavailable)?.revision,
                revision
            );
        }
        assert_eq!(entry(&control, APP)?.config.digest, None);
        Ok(())
    }

    #[test]
    fn a_full_audit_queue_preserves_the_last_committed_revision() -> Result<(), Error> {
        let (control, mut rx) = fixture(VALID);
        for revision in 0..4 {
            control.execute(
                local(),
                APP,
                Update {
                    expected_revision: revision,
                    ..shadow()
                },
            )?;
        }
        let prior = entry(&control, APP)?.config;
        assert_eq!(prior.revision, 4);
        let disable = || Update {
            expected_revision: 4,
            state: Qualification::Disabled,
            digest: None,
        };
        assert_eq!(
            control.execute(local(), APP, disable()),
            Err(Error::Unavailable)
        );
        assert_eq!(entry(&control, APP)?.config, prior);
        assert_eq!(rx.try_recv().map_err(|_| Error::Unavailable)?.revision, 1);
        assert_eq!(control.execute(local(), APP, disable())?.revision, 5);
        for revision in 2..=5 {
            let event = rx.try_recv().map_err(|_| Error::Unavailable)?;
            assert_eq!((event.domain_id, event.revision), (7, revision));
        }
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn audit_unavailable_fails_closed() {
        let (control, rx) = fixture(VALID);
        drop(rx);
        assert_eq!(
            control.execute(local(), APP, shadow()),
            Err(Error::Unavailable)
        );
        assert_eq!(
            entry(&control, APP).map(|e| e.config),
            Ok(Config::default())
        );
    }

    #[test]
    fn revision_cannot_wrap() -> Result<(), Error> {
        let (control, mut rx) = fixture(VALID);
        let last = Config {
            revision: u64::MAX,
            ..Config::default()
        };
        control
            .apps
            .lock()
            .map_err(|_| Error::Unavailable)?
            .insert(APP, last.clone());
        let update = Update {
            expected_revision: u64::MAX,
            ..shadow()
        };
        assert_eq!(
            control.execute(local(), APP, update),
            Err(Error::RevisionConflict)
        );
        assert_eq!(entry(&control, APP)?.config, last);
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn http_contract_rejects_claims_and_ambiguous_inputs() {
        let path = "/api/admin/domains/7/sidecars/pdfcraft";
        assert_eq!(target(&Method::PUT, path), Some((7, Some(APP))));
        assert_eq!(target(&Method::POST, path), None);
        assert_eq!(
            target(&Method::GET, "/admin/domains/0/sidecars/pdfcraft"),
            None
        );
        for body in [
            r#"{"state":"disabled","expected_revision":0,"license":"MIT OR Apache-2.0"}"#,
            r#"{"state":"disabled","expected_revision":0,"domain_id":7}"#,
            r#"{"state":"disabled","expected_revision":0,"admin":true}"#,
            r#"{"state":"disabled","expected_revision":0,"env":"ignored"}"#,
            r#"{"state":"disabled","expected_revision":0,"expected_revision":1}"#,
            r#"["disabled",null,0]"#,
        ] {
            assert!(input::parse_json::<input::Object<Update>>(body.as_bytes()).is_err());
        }
    }

    const ISSUER: &str = "https://issuer.test";
    const ITEM: &str = "/admin/domains/7/sidecars/pdfcraft";
    const HOST: &str = "console.test";
    const ORIGIN: &str = "https://console.test";

    struct TestKeys(EcdsaKeyPair);

    impl KeySource for TestKeys {
        async fn key(&self, kid: &str) -> Option<VerifyingKey> {
            if kid != "sidecar-test" {
                return None;
            }
            VerifyingKey::from_sec1(self.0.public_key().as_ref())
        }
    }

    impl TestKeys {
        fn new() -> Result<Self, BoxError> {
            let rng = SystemRandom::new();
            let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
            let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| "generate test key")?;
            let key =
                EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).map_err(|_| "load test key")?;
            Ok(Self(key))
        }

        fn bearer(&self, user: i64, email: &str, admin: bool) -> Result<HeaderValue, BoxError> {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"sidecar-test"}"#);
            let claims = json!({
                "iss": ISSUER, "aud": setjoin_authz::token::AUDIENCE, "typ": "access",
                "uid": user, "email": email, "admin": admin, "iat": now, "exp": now + 300
            });
            let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
            let input = format!("{header}.{payload}");
            let signature = self
                .0
                .sign(&SystemRandom::new(), input.as_bytes())
                .map_err(|_| "sign test session")?;
            let signature = URL_SAFE_NO_PAD.encode(signature.as_ref());
            Ok(format!("Bearer {input}.{signature}").parse()?)
        }
    }

    fn route(
        exec: AppPool,
        enabled: bool,
        domain_id: i64,
    ) -> Result<(SidecarAdminRoute<TestKeys>, mpsc::Receiver<AuditEvent>), BoxError> {
        let (tx, rx) = mpsc::channel(4);
        let inventory = Arc::new(Inventory { domain_id, ..VALID });
        let config = SidecarAdminConfig { enabled, domain_id };
        let route = SidecarAdminRoute {
            tx_factory: TxFactory::new(exec.clone()),
            exec,
            keys: Arc::new(TestKeys::new()?),
            issuer: ISSUER.into(),
            control: Arc::new(SidecarAdmin::new(config, inventory, tx)),
        };
        Ok((route, rx))
    }

    fn request(method: Method, path: &str, body: &str) -> Result<Request<Body>, BoxError> {
        let body = Full::new(Bytes::copy_from_slice(body.as_bytes()))
            .map_err(|never| match never {})
            .boxed();
        Ok(Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("x-request-id", REQUEST_ID)
            .header("content-type", "application/json")
            .body(body)?)
    }

    #[tokio::test]
    async fn off_is_invisible_and_on_matches_both_domains() -> Result<(), BoxError> {
        let pool = AppPool::from_dsn_with("", 1, Default::default())?;
        let (off, _rx) = route(pool.clone(), false, 7)?;
        let (on, _rx) = route(pool, true, 7)?;
        for domain in [7, 8] {
            for prefix in ["", "/api"] {
                let list = format!("{prefix}/admin/domains/{domain}/sidecars");
                let item = format!("{list}/{APP}");
                let paths = [
                    (Method::GET, &list),
                    (Method::GET, &item),
                    (Method::PUT, &item),
                ];
                for (method, path) in paths {
                    let req = request(method, path, "")?;
                    assert!(!off.matches(&req));
                    assert!(!off.requires_session(&req));
                    assert!(on.matches(&req));
                    assert!(on.requires_session(&req));
                    let res = on.handle(req, context()).await;
                    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(res.headers()["x-request-id"], REQUEST_ID);
                    assert!(res.headers().contains_key("www-authenticate"));
                }
                assert!(!on.matches(&request(Method::PUT, &list, "")?));
                assert!(!on.matches(&request(Method::GET, &format!("{list}/"), "")?));
                assert!(!on.matches(&request(Method::GET, &format!("{item}/extra"), "")?));
            }
        }
        let req = request(Method::PUT, ITEM, "{")?;
        assert_problem(
            off.handle(req, context()).await,
            404,
            "sidecar administration disabled",
            ITEM,
            Some("en"),
            json!({}),
        )
        .await;
        let mut req = request(Method::POST, ITEM, "")?;
        req.headers_mut().remove("x-request-id");
        let res = on.handle(req, context()).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert_eq!(res.headers()["x-request-id"].as_bytes().len(), 36);
        Ok(())
    }

    #[tokio::test]
    async fn put_checks_csrf_and_duplicates_before_admission() -> Result<(), BoxError> {
        let pool = AppPool::from_dsn_with("", 1, Default::default())?;
        let (route, mut rx) = route(pool, true, 7)?;
        for (name, value, duplicate) in [
            ("origin", "https://other.test", false),
            ("referer", "https://other.test/page", false),
            ("sec-fetch-site", "cross-site", false),
            ("host", HOST, true),
            ("origin", ORIGIN, true),
            ("referer", "https://console.test/page", true),
            ("sec-fetch-site", "same-origin", true),
        ] {
            let mut req = request(Method::PUT, ITEM, "{")?;
            if duplicate {
                req.headers_mut()
                    .insert(name, HeaderValue::from_static(value));
                assert!(setjoin_authz::csrf::allows(
                    req.headers(),
                    context().identity.proto
                ));
            }
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            assert_problem(
                route.handle(req, context()).await,
                403,
                "forbidden",
                ITEM,
                Some("en"),
                json!({}),
            )
            .await;
        }
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    async fn call(
        route: &SidecarAdminRoute<TestKeys>,
        bearer: &HeaderValue,
        method: Method,
        path: &str,
        body: &str,
        status: u16,
    ) -> Result<Value, BoxError> {
        let mut req = request(method, path, body)?;
        let headers = req.headers_mut();
        headers.insert("authorization", bearer.clone());
        headers.insert("origin", HeaderValue::from_static(ORIGIN));
        headers.insert(
            "x-audit-reason",
            HeaderValue::from_static("qualification review"),
        );
        assert!(route.matches(&req));
        assert!(route.requires_session(&req));
        let res = route.handle(req, context()).await;
        assert_eq!(res.status().as_u16(), status, "{path}");
        assert_eq!(res.headers()["x-request-id"], REQUEST_ID);
        let content_type = if status == 200 {
            "application/json"
        } else {
            "application/problem+json"
        };
        assert_eq!(res.headers()["content-type"], content_type);
        let bytes = res.into_body().collect().await?.to_bytes();
        let value: Value = serde_json::from_slice(&bytes)?;
        if status != 200 {
            assert_eq!(value["status"], status);
            let path = path.split('?').next().ok_or("missing path")?;
            assert_eq!(value["instance"], path.strip_prefix("/api").unwrap_or(path));
        }
        Ok(value)
    }

    async fn check_catalog(
        route: &SidecarAdminRoute<TestKeys>,
        admin: &HeaderValue,
        list: &str,
    ) -> Result<(), BoxError> {
        let entries = call(route, admin, Method::GET, list, "", 200).await?;
        let entries = entries.as_array().ok_or("expected catalog array")?;
        assert_eq!(entries.len(), 20);
        assert_eq!(entries.len(), CRAFT_SIDECAR_CATALOG.len());
        for (index, (item, app)) in entries.iter().zip(CRAFT_SIDECAR_CATALOG).enumerate() {
            let tier = match index {
                0..=3 => "core_office_engine",
                4..=18 => "third_party_sidecar",
                _ => "operator_desktop_only",
            };
            assert_eq!(
                item,
                &json!({
                    "app_id": app.id, "repo": format!("storytold/{}", app.id),
                    "license": "MIT OR Apache-2.0", "tier": tier,
                    "server_eligible": app.id != "boxcraft",
                    "forbidden_dep_classes": FORBIDDEN_DEP_CLASSES,
                    "qualification_status": "unqualified",
                    "state": "disabled", "digest": null, "revision": 0
                })
            );
            if matches!(app.id, "pdfcraft" | "boxcraft") {
                let path = format!("/api{list}/{}", app.id);
                let single = call(route, admin, Method::GET, &path, "", 200).await?;
                assert_eq!(&single, item);
            }
        }
        Ok(())
    }

    async fn check_writes(
        route: &SidecarAdminRoute<TestKeys>,
        admin: &HeaderValue,
        list: &str,
    ) -> Result<(), BoxError> {
        let item = format!("{list}/{APP}");
        let desktop = format!("{list}/boxcraft");
        let disable = r#"{"state":"disabled","expected_revision":0}"#;
        let shadow = json!({"state":"shadow","digest":DIGEST,"expected_revision":0}).to_string();
        for command in [disable, shadow.as_str()] {
            let res = call(route, admin, Method::PUT, &desktop, command, 422).await?;
            assert_eq!(res["detail"], "ineligible sidecar");
        }
        for invalid in [
            "{",
            "[]",
            r#"{"state":"enabled","expected_revision":0,"actor":1}"#,
        ] {
            call(route, admin, Method::PUT, &item, invalid, 400).await?;
        }
        let too_large = format!("{disable}{}", " ".repeat(1025));
        call(route, admin, Method::PUT, &item, &too_large, 400).await?;
        let invalid = r#"{"state":"canary","digest":"latest","expected_revision":0}"#;
        let error = call(route, admin, Method::PUT, &item, invalid, 422).await?;
        assert_eq!(error["detail"], "invalid sidecar digest");

        let saved = call(route, admin, Method::PUT, &item, &shadow, 200).await?;
        assert_eq!(
            saved,
            json!({"state":"shadow","digest":DIGEST,"revision":1})
        );
        let stale = call(route, admin, Method::PUT, &item, disable, 409).await?;
        assert_eq!(stale["type"], "https://setjoin.com/errors/conflict");
        let current = call(route, admin, Method::GET, &item, "", 200).await?;
        assert_eq!(current["state"], "shadow");
        assert_eq!(current["digest"], DIGEST);
        assert_eq!(current["revision"], 1);
        assert_eq!(current["qualification_status"], "qualified");
        let entries = call(route, admin, Method::GET, list, "", 200).await?;
        assert_eq!(entries[0], current);
        assert_eq!(entries[19]["state"], "disabled");
        assert_eq!(entries[19]["revision"], 0);
        Ok(())
    }

    #[tokio::test]
    async fn http_catalog_and_changes_require_live_domain_authority() -> Result<(), BoxError> {
        let Some(db) = Db::for_case("sidecar_admin_http") else {
            return Ok(());
        };
        let mut owner = db.connect().await?;
        let pool = AppPool::from_dsn(db.app_dsn(), 3)?;
        let account = accounts::account(&owner, "sidecar-admin").await?;
        let user = account.user;
        let domain = account.domain;
        let role = format!("sidecar-admin-{user}");
        let email = format!("sidecar-{user}@console.test");
        let result = AssertUnwindSafe(async {
            let (route, mut rx) = route(pool, true, domain)?;
            let admin = route.keys.bearer(user, &email, true)?;
            let member = route.keys.bearer(user, &email, false)?;
            let list = format!("/admin/domains/{domain}/sidecars");
            let query = format!("/api{list}?extra=1");
            let foreign = format!("/admin/domains/{}/sidecars/{APP}", domain + 1);
            owner
                .execute(
                    "INSERT INTO admin_role_groups(name, permissions, domain_scope) \
                     VALUES ($1, '{users.read}', $2)",
                    &[&role, &domain],
                )
                .await?;
            owner
                .execute(
                    "INSERT INTO admin_role_assignments(user_id, role_group_id, granted_by) \
                     SELECT $1, id, $1 FROM admin_role_groups WHERE name = $2",
                    &[&user, &role],
                )
                .await?;
            // The same signed session sees the live grant change. Before that,
            // even an invalid query must receive the audited permission denial.
            call(&route, &admin, Method::GET, &query, "", 403).await?;
            owner
                .execute(
                    "UPDATE admin_role_groups SET permissions = '{apps.manage}' \
                     WHERE name = $1 AND domain_scope = $2",
                    &[&role, &domain],
                )
                .await?;
            call(&route, &member, Method::GET, &list, "", 403).await?;
            call(&route, &admin, Method::GET, &query, "", 400).await?;
            call(&route, &admin, Method::PUT, &foreign, "{", 403).await?;
            let denied = owner
                .query(
                    "SELECT notes, before_state->>'missingPermission' FROM admin_audit_log \
                     WHERE action = 'console.denied' AND before_state->>'actor' = $1 \
                     AND notes = before_state->>'target' ORDER BY id",
                    &[&email],
                )
                .await?;
            assert_eq!(denied.len(), 3);
            for (row, path) in denied.iter().zip([&list, &list, &foreign]) {
                assert_eq!(row.get::<_, &str>(0), path.as_str());
                assert_eq!(row.get::<_, &str>(1), "apps.manage");
            }
            check_catalog(&route, &admin, &list).await?;
            assert!(rx.try_recv().is_err());
            check_writes(&route, &admin, &list).await?;
            let event = rx.try_recv()?;
            assert_eq!((event.actor_id, event.domain_id), (user, domain));
            assert_eq!((event.app_id, event.revision), (APP, 1));
            assert!(rx.try_recv().is_err());
            Ok::<(), BoxError>(())
        })
        .catch_unwind()
        .await;

        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id = $1 \
                 AND role_group_id IN (SELECT id FROM admin_role_groups WHERE name = $2)",
                &[&user, &role],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM admin_role_groups WHERE name = $1 AND domain_scope = $2",
                &[&role, &domain],
            )
            .await?;
        // Mirror the conformance fixture's owner-only append-only log cleanup.
        let cleanup = owner.transaction().await?;
        cleanup
            .batch_execute("SET LOCAL session_replication_role = replica")
            .await?;
        cleanup
            .execute(
                "DELETE FROM admin_audit_log WHERE action = 'console.denied' \
                 AND before_state->>'actor' = $1",
                &[&email],
            )
            .await?;
        cleanup.commit().await?;
        accounts::remove(&owner, &account).await?;
        match result {
            Ok(outcome) => outcome,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}
