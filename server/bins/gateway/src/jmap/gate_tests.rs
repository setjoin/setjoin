//! PolicyGate response projection with production host bindings and injectable gates.
use super::{
    push::{PushPolicyGate, WebSocketRoute},
    sse::EventSourceRoute,
    JmapCommands,
};
use crate::{Intercept, RequestContext};
use http_body_util::BodyExt;
use hyper::Request;
use setjoin_authz::policy_gate::{
    BoxFuture as GateBoxFuture, GateAdmission, GateDenial, GateRequest, ProtocolSurface,
};
use std::sync::Arc;
#[tokio::test]
async fn websocket_route_maps_policy_gate_denials() {
    use setjoin_pg::{AppPool, WorkerPool};

    struct DummyKeys;
    impl crate::jmap::token::KeySource for DummyKeys {
        async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
            None
        }
    }
    struct MockGate {
        belt: Result<(), GateDenial>,
        admit: Result<(), GateDenial>,
    }
    impl PushPolicyGate for MockGate {
        fn check_optional_guest_belt<'a>(
            &'a self,
            _h: &'a hyper::HeaderMap,
            _m: &'a str,
            _p: &'a str,
            _s: ProtocolSurface,
        ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
            let res = self.belt.clone();
            Box::pin(async move { res })
        }
        fn admit<'a>(
            &'a self,
            _r: &'a GateRequest<'a>,
        ) -> GateBoxFuture<'a, Result<GateAdmission, GateDenial>> {
            let res = match &self.admit {
                Ok(()) => Err(GateDenial::InvalidCredential),
                Err(d) => Err(d.clone()),
            };
            Box::pin(async move { res })
        }
        fn revalidate_push_session<'a>(
            &'a self,
            _a: &'a GateAdmission,
            _apps: &'a [&'a str],
            _now: i64,
        ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
            Box::pin(async { Ok(()) })
        }
        fn revalidate_push_frame<'a>(
            &'a self,
            _a: &'a GateAdmission,
        ) -> GateBoxFuture<'a, Result<(), GateDenial>> {
            Box::pin(async { Ok(()) })
        }
    }

    let app = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
    let worker =
        WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
    let tx_factory = setjoin_authz::principals::TxFactory::without_listener(app.clone(), None);
    let cmds = Arc::new(JmapCommands {
        services: None,
        exec: app,
        worker: Some(worker),
        keys: DummyKeys,
        issuer: "iss".into(),
        denylist: None,
        tx_factory,
    });
    let ctx = RequestContext {
        identity: crate::ClientIdentity {
            client_ip: "127.0.0.1".parse().unwrap(),
            proto: "https",
        },
    };
    let empty = || {
        http_body_util::Empty::<bytes::Bytes>::new()
            .map_err(|n| match n {})
            .boxed()
    };

    for (belt, expected) in [
        (Err(GateDenial::GuestNotFound), 404),
        (Err(GateDenial::GuestInactive), 401),
        (Err(GateDenial::Unavailable("down".into())), 503),
    ] {
        let mut ws = WebSocketRoute::new(cmds.clone(), String::new());
        ws.policy_gate = Arc::new(MockGate {
            belt,
            admit: Ok(()),
        });
        let req = Request::get("/jmap/ws").body(empty()).unwrap();
        assert_eq!(
            ws.handle(req, ctx.clone()).await.status().as_u16(),
            expected
        );
    }

    for (admit, expected) in [
        (Err(GateDenial::GuestNotFound), 404),
        (Err(GateDenial::GuestInactive), 401),
        (Err(GateDenial::CsrfOrOriginRejected), 403),
        (Err(GateDenial::MailboxBlocked), 403),
        (Err(GateDenial::NoPrimaryMailbox), 403),
        (Err(GateDenial::DeviceRevoked), 403),
        (Err(GateDenial::Unavailable("down".into())), 503),
        (Err(GateDenial::InvalidCredential), 401),
    ] {
        let mut ws = WebSocketRoute::new(cmds.clone(), String::new());
        ws.policy_gate = Arc::new(MockGate {
            belt: Ok(()),
            admit,
        });
        let req = Request::get("/jmap/ws")
            .header(hyper::header::COOKIE, "access_token=tok")
            .body(empty())
            .unwrap();
        assert_eq!(
            ws.handle(req, ctx.clone()).await.status().as_u16(),
            expected
        );
    }
}

#[tokio::test]
async fn sse_route_maps_policy_gate_denials() {
    use setjoin_pg::{AppPool, WorkerPool};

    struct DummyKeys;
    impl crate::jmap::token::KeySource for DummyKeys {
        async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
            None
        }
    }
    struct MockGate {
        belt: Result<(), GateDenial>,
        admit: Result<(), GateDenial>,
    }
    impl crate::jmap::push::PushPolicyGate for MockGate {
        fn check_optional_guest_belt<'a>(
            &'a self,
            _h: &'a hyper::HeaderMap,
            _m: &'a str,
            _p: &'a str,
            _s: ProtocolSurface,
        ) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
            let res = self.belt.clone();
            Box::pin(async move { res })
        }
        fn admit<'a>(
            &'a self,
            _r: &'a GateRequest<'a>,
        ) -> setjoin_authz::policy_gate::BoxFuture<
            'a,
            Result<setjoin_authz::policy_gate::GateAdmission, GateDenial>,
        > {
            let res = match &self.admit {
                Ok(()) => Err(GateDenial::InvalidCredential),
                Err(d) => Err(d.clone()),
            };
            Box::pin(async move { res })
        }
        fn revalidate_push_session<'a>(
            &'a self,
            _a: &'a setjoin_authz::policy_gate::GateAdmission,
            _apps: &'a [&'a str],
            _now: i64,
        ) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
            Box::pin(async { Ok(()) })
        }
        fn revalidate_push_frame<'a>(
            &'a self,
            _a: &'a setjoin_authz::policy_gate::GateAdmission,
        ) -> setjoin_authz::policy_gate::BoxFuture<'a, Result<(), GateDenial>> {
            Box::pin(async { Ok(()) })
        }
    }

    let app = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
    let worker =
        WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
    let tx_factory = setjoin_authz::principals::TxFactory::without_listener(app.clone(), None);
    let cmds = Arc::new(JmapCommands {
        services: None,
        exec: app,
        worker: Some(worker),
        keys: DummyKeys,
        issuer: "iss".into(),
        denylist: None,
        tx_factory,
    });
    let ws = WebSocketRoute::new(cmds, String::new());
    let ctx = RequestContext {
        identity: crate::ClientIdentity {
            client_ip: "127.0.0.1".parse().unwrap(),
            proto: "https",
        },
    };
    let empty = || {
        http_body_util::Empty::<bytes::Bytes>::new()
            .map_err(|n| match n {})
            .boxed()
    };

    for (belt, expected) in [
        (Err(GateDenial::GuestNotFound), 404),
        (Err(GateDenial::GuestInactive), 401),
        (Err(GateDenial::Unavailable("down".into())), 503),
    ] {
        let mut sse = EventSourceRoute::new(&ws);
        sse.policy_gate = Arc::new(MockGate {
            belt,
            admit: Ok(()),
        });
        let req = Request::get("/jmap/eventsource")
            .header(hyper::header::AUTHORIZATION, "Bearer tok")
            .body(empty())
            .unwrap();
        assert_eq!(
            sse.handle(req, ctx.clone()).await.status().as_u16(),
            expected
        );
    }

    for (admit, expected) in [
        (Err(GateDenial::GuestNotFound), 404),
        (Err(GateDenial::GuestInactive), 401),
        (Err(GateDenial::CsrfOrOriginRejected), 403),
        (Err(GateDenial::MailboxBlocked), 403),
        (Err(GateDenial::NoPrimaryMailbox), 403),
        (Err(GateDenial::DeviceRevoked), 403),
        (Err(GateDenial::Unavailable("down".into())), 503),
        (Err(GateDenial::InvalidCredential), 401),
    ] {
        let mut sse = EventSourceRoute::new(&ws);
        sse.policy_gate = Arc::new(MockGate {
            belt: Ok(()),
            admit,
        });
        let req = Request::get("/jmap/eventsource")
            .header(hyper::header::AUTHORIZATION, "Bearer tok")
            .body(empty())
            .unwrap();
        assert_eq!(
            sse.handle(req, ctx.clone()).await.status().as_u16(),
            expected
        );
    }
}
