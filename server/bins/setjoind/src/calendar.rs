//! Gateway `CalendarRoute` thin adapter over `setjoin_calendar::http::calendar`.
use crate::recovery_worker::ObjectStore;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_calendar::booking_mail::{BookingMailObjectStore, BookingMailQueue};
pub use setjoin_calendar::http::calendar::SubscriptionKick;
use setjoin_calendar::http::calendar::{
    self, action, is_public, CalendarBookingPort, CalendarDeps,
};
use setjoin_pg::{AppPool, StatementFailure, Type, WorkerPool};
use std::sync::Arc;

struct GatewayBookingStore(Arc<dyn ObjectStore>);

impl BookingMailObjectStore for GatewayBookingStore {
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> setjoin_calendar::booking_mail::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.put(key, body, content_type).await })
    }
}

struct GatewayBookingPort(WorkerPool);

impl CalendarBookingPort for GatewayBookingPort {
    fn public_get<'a>(
        &'a self,
        slug: &'a str,
    ) -> setjoin_calendar::http::BoxFuture<'a, Result<Option<String>, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_read_only_pipelined(
                    None,
                    None,
                    setjoin_calendar::sql::BOOKING_PUBLIC_GET.sql,
                    &[(&slug, Type::TEXT)],
                )
                .await
                .and_then(|rows| setjoin_calendar::decode_public_get(&rows))
        })
    }

    fn slots<'a>(
        &'a self,
        slug: &'a str,
        from: &'a str,
        to: &'a str,
    ) -> setjoin_calendar::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_read_only_pipelined(
                    None,
                    None,
                    setjoin_calendar::sql::BOOKING_SLOTS.sql,
                    &[(&slug, Type::TEXT), (&from, Type::TEXT), (&to, Type::TEXT)],
                )
                .await
                .and_then(|rows| setjoin_calendar::decode_text0(&rows))
        })
    }

    fn create<'a>(
        &'a self,
        slug: &'a str,
        start: &'a str,
        email: &'a str,
        name: &'a str,
        answers: &'a str,
        hash: &'a str,
        ip: Option<&'a str>,
    ) -> setjoin_calendar::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_calendar::sql::BOOKING_CREATE.sql,
                    &[
                        (&slug, Type::TEXT),
                        (&start, Type::TEXT),
                        (&email, Type::TEXT),
                        (&name, Type::TEXT),
                        (&answers, Type::TEXT),
                        (&hash, Type::TEXT),
                        (&ip, Type::TEXT),
                    ],
                )
                .await
                .and_then(|rows| setjoin_calendar::decode_text0(&rows))
        })
    }

    fn confirm<'a>(
        &'a self,
        verify_hash: &'a str,
        cancel_hash: &'a str,
    ) -> setjoin_calendar::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_calendar::sql::BOOKING_CONFIRM.sql,
                    &[(&verify_hash, Type::TEXT), (&cancel_hash, Type::TEXT)],
                )
                .await
                .and_then(|rows| setjoin_calendar::decode_text0(&rows))
        })
    }

    fn cancel<'a>(
        &'a self,
        cancel_hash: &'a str,
    ) -> setjoin_calendar::http::BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            self.0
                .run_autocommit_query(
                    setjoin_calendar::sql::BOOKING_CANCEL.sql,
                    &[(&cancel_hash, Type::TEXT)],
                )
                .await
                .and_then(|rows| setjoin_calendar::decode_text0(&rows))
        })
    }
}

pub struct CalendarRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub queue: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    pub store: Option<Arc<dyn ObjectStore>>,
    pub public_base: String,
    pub kick: Option<Arc<dyn SubscriptionKick>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

impl<K: KeySource + 'static> Intercept for CalendarRoute<K> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        !action(r.method(), r.uri().path()).is_some_and(is_public)
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }

    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let exec = self.exec.clone();
        let worker = self.worker.clone();
        let queue = self.queue.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        let store = self.store.clone();
        let public_base = self.public_base.clone();
        let kick = self.kick.clone();
        let tx_factory = self.tx_factory.clone();
        Box::pin(async move {
            let what = action(r.method(), r.uri().path()).expect("matched route");
            let auth = if is_public(what) {
                None
            } else {
                let verdict =
                    crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
                match verdict {
                    Ok(auth) => Some(auth),
                    Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
                }
            };
            let booking = GatewayBookingPort(worker);
            let queue_port: Option<Arc<dyn BookingMailQueue>> =
                queue.map(|pool| Arc::new(crate::booking_mail::GatewayBookingQueue(pool)) as _);
            let store_port: Option<Arc<dyn BookingMailObjectStore>> =
                store.map(|s| Arc::new(GatewayBookingStore(s)) as _);
            let dom_c = setjoin_calendar::http::RequestContext {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            calendar::handle(
                CalendarDeps {
                    tx: &tx_factory,
                    booking: &booking,
                    queue: queue_port,
                    store: store_port,
                    public_base: &public_base,
                    kick: kick.as_deref(),
                },
                what,
                auth,
                r,
                dom_c,
            )
            .await
        })
    }
}
