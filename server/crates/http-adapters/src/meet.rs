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
    api_mount_rejected, handle_public, handle_webhook, kind, requires_session,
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
    tx_factory: TxFactory,
}

impl<K: KeySource + 'static> MeetRoute<K> {
    pub fn new(
        exec: AppPool,
        keys: Arc<K>,
        issuer: String,
        livekit: setjoin_meet::livekit::LiveKit,
    ) -> Self {
        let tx_factory = TxFactory::new(exec.clone());
        Self {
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
        self.tx_factory = crate::routes::with_admin_worker(&self.tx_factory, &worker);
        self
    }
}

struct PublicMeetQueries<'a>(&'a AppPool);

impl PublicMeetExecutor for PublicMeetQueries<'_> {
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
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let language = setjoin_meet::http::problem_language(r.headers());
            let id = setjoin_http_wire::response::request_id(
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
            let Some(kind) = kind(r.method(), r.uri().path()) else {
                return api_mount_rejected(c.identity.proto, id);
            };
            let public_exec = PublicMeetQueries(&exec);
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
            setjoin_meet::http::handle_authorized(
                &factory,
                &livekit,
                &throttle,
                &auth,
                &c.identity.client_ip.to_string(),
                kind,
                r,
                c.identity.proto,
                id,
                &language,
            )
            .await
        })
    }
}
