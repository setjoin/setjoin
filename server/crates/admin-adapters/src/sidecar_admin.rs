//! #1536 Stage B. Process-local qualification only. No engine launch or route registration.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use setjoin_authz::principals::{AdminPrincipal, PrincipalError, TxFactory};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::{input, response};
use setjoin_pg::AppPool;
use setjoin_platform::APPS_MANAGE;
use tokio::sync::mpsc;

use crate::{deny, Body, BoxFuture, Intercept, RequestContext};

// Share both pure Stage A sources without adding an Office crate dependency.
#[path = "../../domains/office/src/craft_sidecar_catalog.rs"]
pub mod craft_sidecar_catalog;
#[path = "../../domains/office/src/sidecar_admin_policy.rs"]
pub mod sidecar_admin_policy;

use craft_sidecar_catalog::{lookup, validate_catalog, CRAFT_SIDECAR_CATALOG};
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
    fn response(self, c: &RequestContext, id: &str) -> Response<Body> {
        let (status, detail) = match self {
            Self::Disabled => (404, "sidecar administration disabled"),
            Self::Forbidden => (403, "forbidden"),
            Self::InvalidRequest => (400, "invalid sidecar request"),
            Self::RejectedApp => (422, "ineligible sidecar"),
            Self::Unqualified => (422, "unqualified sidecar release"),
            Self::InvalidDigest => (422, "invalid sidecar digest"),
            Self::RevisionConflict => (409, "sidecar revision conflict"),
            Self::Unavailable => (503, "sidecar administration unavailable"),
        };
        c.problem(status, detail, id)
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

    fn authorize(&self, admin: Option<&AdminPrincipal>, domain_id: i64) -> Result<Grant, Error> {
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
        Ok(Grant {
            actor_id: proof.actor().get(),
            domain_id,
            scope,
        })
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

    fn execute(&self, grant: Grant, app_id: &str, update: Option<Update>) -> Result<Config, Error> {
        self.gate()?;
        self.check_scope(grant.domain_id, grant.scope)?;
        // Stage A validates exact dual licensing, exclusions, canonical repos
        // and the dependency class policy for every catalog entry.
        validate_catalog(CRAFT_SIDECAR_CATALOG).map_err(|_| Error::RejectedApp)?;
        let app = lookup(app_id)
            .filter(|app| app.sidecar_allowed_in_server)
            .ok_or(Error::RejectedApp)?;
        if let Some(command) = &update {
            self.qualify(app.id, command)?;
        }
        let mut apps = self.apps.lock().map_err(|_| Error::Unavailable)?;
        let current = apps.get(app.id).map_or_else(Config::default, Clone::clone);
        let Some(command) = update else {
            return Ok(current);
        };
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

fn target<'a>(method: &Method, path: &'a str) -> Option<(i64, &'a str)> {
    if !matches!(*method, Method::GET | Method::PUT) {
        return None;
    }
    let rest = path
        .strip_prefix("/admin/domains/")
        .or_else(|| path.strip_prefix("/api/admin/domains/"))?;
    let (domain, app) = rest.split_once("/sidecars/")?;
    if domain.starts_with('0')
        || !domain.bytes().all(|b| b.is_ascii_digit())
        || app.is_empty()
        || app.contains('/')
    {
        return None;
    }
    Some((domain.parse().ok()?, app))
}

impl<K: KeySource + 'static> Intercept for SidecarAdminRoute<K> {
    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        target(req.method(), req.uri().path())
            .is_some_and(|(domain_id, _)| domain_id == self.control.config.domain_id)
    }

    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, mut req: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        let factory = self.tx_factory.clone();
        let control = self.control.clone();
        Box::pin(async move {
            if let Err(error) = control.gate() {
                return error.response(&c, "");
            }
            let Some((domain_id, app_id)) = target(req.method(), req.uri().path()) else {
                return c.problem(404, "not found", "");
            };
            let app_id = app_id.to_owned();
            let auth = match deny::admit(&exec, &keys, &issuer, &req, deny::Scope::Member).await {
                Ok(auth) => auth,
                Err(refusal) => return deny::answer(refusal, req, &c).await,
            };
            let Some(random) = crate::jmap::random() else {
                return Error::Unavailable.response(&c, "");
            };
            let id = response::request_id(req.headers().get("x-request-id"), random);
            if !auth.context().signed_admin() {
                return Error::Forbidden.response(&c, &id);
            }
            if req.uri().query().is_some() {
                return Error::InvalidRequest.response(&c, &id);
            }
            // Bound the upload before minting the live proof. Nothing awaits
            // client input between the permission check and the mutation.
            let body = if req.method() == Method::PUT {
                let Ok(bytes) = input::read_body(&mut req, 1024).await else {
                    return Error::InvalidRequest.response(&c, &id);
                };
                Some(bytes)
            } else {
                None
            };
            let ip = c.identity.client_ip.to_string();
            let admin = match factory.mint_admin_from_authorized(&auth, &ip).await {
                Ok(admin) => Some(admin),
                Err(PrincipalError::Unavailable(_)) => return Error::Unavailable.response(&c, &id),
                Err(_) => None,
            };
            let grant = match control.authorize(admin.as_ref(), domain_id) {
                Ok(grant) => grant,
                Err(error) => return error.response(&c, &id),
            };
            let update = if let Some(bytes) = body {
                let Ok(input::Object(command)) = input::parse_json::<input::Object<Update>>(&bytes)
                else {
                    return Error::InvalidRequest.response(&c, &id);
                };
                Some(command)
            } else {
                None
            };
            match control.execute(grant, &app_id, update) {
                Ok(config) => match serde_json::to_string(&config) {
                    Ok(body) => {
                        response::json_response(body, StatusCode::OK, c.identity.proto, &id)
                    }
                    Err(_) => Error::Unavailable.response(&c, &id),
                },
                Err(error) => error.response(&c, &id),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_sidecar_catalog::{
        EXCLUDED_AGPL_APPS, EXCLUDED_NON_APP_REPOS, FORBIDDEN_DEP_CLASSES,
    };
    use sidecar_admin_policy::ResolvedDependency;

    const APP: &str = "pdfcraft";
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    struct Inventory {
        digest: &'static str,
        license: &'static str,
        classes: &'static [&'static str],
    }

    const VALID: Inventory = Inventory {
        digest: DIGEST,
        license: "MIT OR Apache-2.0",
        classes: &[],
    };

    impl ReleaseInventory for Inventory {
        fn approved(&self, domain_id: i64, app_id: &str) -> Option<ApprovedRelease<'_>> {
            if domain_id != 7 || app_id == "gridcraft" {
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
        assert_eq!(
            control.execute(local(), APP, Some(shadow())),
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
                control.execute(foreign, APP, Some(shadow())),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(control.execute(local(), APP, None), Ok(Config::default()));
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
                control.execute(local(), id, Some(shadow())),
                Err(Error::RejectedApp)
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn verifies_inventory_and_rechecks_on_promotion() -> Result<(), Error> {
        let (mut control, mut rx) = fixture(VALID);
        assert_eq!(
            control.execute(local(), "gridcraft", Some(shadow())),
            Err(Error::Unqualified)
        );
        let initial = control.execute(local(), APP, Some(shadow()))?;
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
            let promote = Update {
                state: Qualification::Canary,
                expected_revision: 1,
                ..shadow()
            };
            assert_eq!(
                control.execute(local(), APP, Some(promote)),
                Err(Error::Unqualified)
            );
        }
        assert_eq!(control.execute(local(), APP, None)?, initial);
        assert!(rx.try_recv().is_err());
        // Invalidated evidence must not trap the app in shadow mode.
        let input::Object(disable) = input::parse_json::<input::Object<Update>>(
            br#"{"state":"disabled","expected_revision":1}"#,
        )
        .map_err(|_| Error::InvalidRequest)?;
        let disabled = control.execute(local(), APP, Some(disable))?;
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
                control.execute(local(), APP, Some(command)),
                Err(Error::InvalidDigest)
            );
        }
        let (control, mut rx) = fixture(VALID);
        for digest in [None, Some(OTHER.to_owned())] {
            let command = Update { digest, ..shadow() };
            assert_eq!(
                control.execute(local(), APP, Some(command)),
                Err(Error::InvalidDigest)
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn revision_and_audit_are_per_successful_change() -> Result<(), Error> {
        let (control, mut rx) = fixture(VALID);
        let initial = control.execute(local(), APP, Some(shadow()))?;
        assert_eq!(initial.revision, 1);
        assert_eq!(initial.digest.as_deref(), Some(DIGEST));
        assert_eq!(
            control.execute(local(), "wordcraft", None)?,
            Config::default()
        );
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
                control.execute(local(), APP, Some(stale)),
                Err(Error::RevisionConflict)
            );
        }
        assert_eq!(control.execute(local(), APP, None)?, initial);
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
            let saved = control.execute(local(), APP, Some(command))?;
            revision += 1;
            assert_eq!((saved.state, saved.revision), (state, revision));
            assert_eq!(
                rx.try_recv().map_err(|_| Error::Unavailable)?.revision,
                revision
            );
        }
        assert_eq!(control.execute(local(), APP, None)?.digest, None);
        Ok(())
    }

    #[test]
    fn audit_unavailable_fails_closed() {
        let (control, rx) = fixture(VALID);
        drop(rx);
        assert_eq!(
            control.execute(local(), APP, Some(shadow())),
            Err(Error::Unavailable)
        );
        assert_eq!(control.execute(local(), APP, None), Ok(Config::default()));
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
            control.execute(local(), APP, Some(update)),
            Err(Error::RevisionConflict)
        );
        assert_eq!(control.execute(local(), APP, None)?, last);
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn http_contract_rejects_claims_and_ambiguous_inputs() {
        let path = "/api/admin/domains/7/sidecars/pdfcraft";
        assert_eq!(target(&Method::PUT, path), Some((7, APP)));
        assert_eq!(target(&Method::POST, path), None);
        assert_eq!(
            target(&Method::GET, "/admin/domains/0/sidecars/pdfcraft"),
            None
        );
        for body in [
            r#"{"state":"disabled","expected_revision":0,"license":"MIT OR Apache-2.0"}"#,
            r#"{"state":"disabled","expected_revision":0,"domain_id":7}"#,
            r#"{"state":"disabled","expected_revision":0,"admin":true}"#,
            r#"{"state":"disabled","expected_revision":0,"env":"secret"}"#,
            r#"{"state":"disabled","expected_revision":0,"expected_revision":1}"#,
            r#"["disabled",null,0]"#,
        ] {
            assert!(input::parse_json::<input::Object<Update>>(body.as_bytes()).is_err());
        }
    }
}
