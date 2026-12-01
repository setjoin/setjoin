//! Thin gateway adapter for F13 Meet HTTP routes (#285–#288).
//!
//! All Meet route classification, request parsing, peripheral orchestration,
//! and response projection live in `setjoin_meet::http`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::principals::TxFactory;
use setjoin_authz::token::KeySource;
pub(crate) fn unconfigured(
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    unconfigured_response(path, c.identity.proto, id, language)
}

use setjoin_meet::http::{
    api_mount_rejected, decoded_api_path, forbidden_entitlement, handle_authed, handle_public,
    handle_webhook, kind, not_found_toggle, requires_session,
    unconfigured as unconfigured_response, MintFence, PublicMeetExecutor, Throttle,
};
use setjoin_pg::{AppPool, StatementFailure, Type, WorkerPool};
use std::sync::Arc;

pub struct MeetRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    /// Go's `meet.Config`: LiveKit key pair and URL, egress and ASR presence.
    pub livekit: setjoin_meet::livekit::LiveKit,
    /// Go's per-process admitted re-mint window (second layer; the reducer's
    /// durable fence is the first). Bounded, expiring, never authority.
    mints: Arc<MintFence>,
    /// Go's per-process checkpoint refresh budget (never authority).
    throttle: Arc<Throttle>,
    /// The cross-tenant worker credential (BYPASSRLS) for the admin registry
    /// read, when configured.
    worker: Option<WorkerPool>,
    tx_factory: TxFactory,
}

impl<K: KeySource + 'static> MeetRoute<K> {
    pub fn new(
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
        livekit: setjoin_meet::livekit::LiveKit,
    ) -> Self {
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(exec.clone()));
        let tx_factory = TxFactory::with_group_resolver(exec.clone(), groups);
        Self {
            worker: None,
            exec,
            keys,
            issuer,
            livekit,
            mints: Arc::default(),
            throttle: Arc::default(),
            tx_factory,
        }
    }

    pub fn with_tx_factory(mut self, tx_factory: TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }

    /// Pin the checkpoint-refresh throttle clock (oracle tests on a slow host, #421).
    pub fn with_pinned_checkpoint_throttle(mut self) -> Self {
        self.throttle = Arc::new(Throttle::pinned());
        self
    }

    /// Serve the admin recordings registry from the worker credential.
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        let app_pool = self.tx_factory.app_pool().clone();
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(app_pool.clone()));
        self.tx_factory = TxFactory::with_admin_pool(app_pool, worker.admin_pool(), groups);
        self.worker = Some(worker);
        self
    }
}

struct AppPoolPublicExecutor<'a>(&'a AppPool);

impl PublicMeetExecutor for AppPoolPublicExecutor<'_> {
    fn record_recording_event<'a>(
        &'a self,
        room: &'a str,
        egress_id: &'a str,
        event: &'a str,
        info_json: &'a str,
    ) -> setjoin_meet::http::BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_meet::sql::RECORDING_EVENT.sql,
                    &[
                        (&room, Type::TEXT),
                        (&egress_id, Type::TEXT),
                        (&event, Type::TEXT),
                        (&info_json, Type::TEXT),
                    ],
                )
                .await
                .map(|_| ())
        })
    }

    fn record_participant_event<'a>(
        &'a self,
        room: &'a str,
        event: &'a str,
        participant: Option<&'a str>,
    ) -> setjoin_meet::http::BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            let participant = participant.unwrap_or("");
            self.0
                .run_autocommit_query(
                    setjoin_meet::sql::PARTICIPANT_EVENT.sql,
                    &[
                        (&room, Type::TEXT),
                        (&event, Type::TEXT),
                        (&participant, Type::TEXT),
                    ],
                )
                .await
                .map(|_| ())
        })
    }

    fn public_lobby_create<'a>(
        &'a self,
        slug: &'a str,
        display_name: &'a str,
    ) -> setjoin_meet::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_meet::sql::PUBLIC_CREATE.sql,
                    &[(&slug, Type::TEXT), (&display_name, Type::TEXT)],
                )
                .await
                .and_then(|rows| setjoin_meet::decode_text0(&rows))
        })
    }

    fn public_lobby_poll<'a>(
        &'a self,
        slug: &'a str,
        request_id: i64,
        secret: &'a str,
    ) -> setjoin_meet::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_meet::sql::PUBLIC_POLL.sql,
                    &[
                        (&slug, Type::TEXT),
                        (&request_id, Type::INT8),
                        (&secret, Type::TEXT),
                    ],
                )
                .await
                .and_then(|rows| setjoin_meet::decode_text0(&rows))
        })
    }
}

impl<K: KeySource + 'static> Intercept for MeetRoute<K> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        requires_session(r.method(), r.uri().path())
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        kind(r.method(), r.uri().path()).is_some()
    }

    fn admits_member(&self, h: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_user_request(&exec, &keys, &issuer, &h, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        let (livekit, mints) = (self.livekit.clone(), self.mints.clone());
        let throttle = self.throttle.clone();
        let _worker = self.worker.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let language = setjoin_meet::http::problem_language(r.headers());
            let id = setjoin_http_wire::request_id(
                r.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            // Go's StripPrefix rejects an encoded spelling of the API mount.
            if r.uri()
                .path()
                .split('/')
                .nth(1)
                .is_some_and(|segment| segment != "api")
            {
                return api_mount_rejected(c.identity.proto, id);
            }
            let kind = kind(r.method(), r.uri().path()).expect("matched route");
            let public_exec = AppPoolPublicExecutor(&exec);
            match kind {
                setjoin_meet::http::Kind::Webhook => {
                    return handle_webhook(&public_exec, &livekit, r, c.identity.proto, id).await;
                }
                setjoin_meet::http::Kind::PublicCreate | setjoin_meet::http::Kind::PublicPoll => {
                    return handle_public(
                        &public_exec,
                        &factory,
                        &livekit,
                        &mints,
                        kind,
                        r,
                        c.identity.proto,
                        id,
                        &language,
                    )
                    .await;
                }
                _ => {}
            }
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::User).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let client_ip = c.identity.client_ip.to_string();
            let path = decoded_api_path(r.uri().path());
            if kind == setjoin_meet::http::Kind::AdminRecordings {
                return setjoin_meet::http::registry(
                    &factory,
                    &auth,
                    &client_ip,
                    &r,
                    c.identity.proto,
                    id,
                    &language,
                    &path,
                )
                .await;
            }
            match setjoin_meet::enabled(&factory).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    return not_found_toggle(c.identity.proto, id, &language);
                }
            }
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return setjoin_http_wire::bare_problem(
                    500,
                    "internal error",
                    c.identity.proto,
                    &id,
                );
            };
            let entitled = tokio::time::timeout(
                setjoin_authz::precheck_timeout(),
                setjoin_meet::entitled(&factory, &user),
            )
            .await;
            if !matches!(entitled, Ok(Ok(true))) {
                let _ = tokio::time::timeout(
                    setjoin_authz::precheck_timeout(),
                    factory.audit_app_blocked(&user, "meet", &client_ip),
                )
                .await;
                return forbidden_entitlement(&path, c.identity.proto, id, &language);
            }
            if !livekit.configured() {
                return unconfigured_response(&path, c.identity.proto, id, &language);
            }
            handle_authed(
                &factory,
                &livekit,
                &throttle,
                &user,
                kind,
                r,
                c.identity.proto,
                id,
                &language,
                &path,
            )
            .await
        })
    }
}
