//! Verify every registered member route in a host with external auth configured.
use super::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

impl Fixture<'_> {
    pub(super) async fn routes(
        &self,
        db: &Db,
        owner: &Client,
        channels: &[String],
    ) -> Result<(), BoxError> {
        let calls = Arc::new(AtomicUsize::new(0));
        let hits = calls.clone();
        let remote = common::fake_upstream(move |_| {
            hits.fetch_add(1, Ordering::SeqCst);
            async { Response::new(common::full("unexpected auth request")) }
        })
        .await;
        if host(db, None)?
            .with_rust_auth_upstream(format!("http://{remote}/chat/").parse()?)
            .is_ok()
        {
            return Err("invalid authentication base accepted".into());
        }
        let member_routes = common::chat_routes(false);
        assert_eq!(member_routes.len(), 17);
        common::assert_native_route(12, "*", "/chat/");
        let mount = setjoin_edge_contract::routes::edge_routes()
            .filter(|r| r.scope.gateway() && r.path == "/chat/" && r.method == "*")
            .collect::<Vec<_>>();
        assert_eq!(mount.len(), 1);
        for routes in [member_routes, mount] {
            let gateway =
                host(db, None)?.with_rust_auth_upstream(format!("http://{remote}").parse()?)?;
            chat_contract::on_host(gateway, |address| async move {
                for route in routes {
                    let method = if route.method == "*" {
                        "PATCH"
                    } else {
                        route.method
                    };
                    let path = format!(
                        "/api{}?rollback=on&x=%2F",
                        route
                            .path
                            .replace("{id}", "991")
                            .replace("{actionId}", "00000000-0000-4000-8000-000000000001")
                            .replace("{sha256}", &"a".repeat(64))
                    );
                    let before = self.snapshot(owner).await?;
                    let receipts = chat_contract::Receipts::open(owner, "F12").await?;
                    let window = Window::open(db, owner, channels).await?;
                    let request = Request::builder()
                        .method(method)
                        .uri(&path)
                        .header("host", "mail.test")
                        .header("authorization", "Bearer intentionally-unsupported")
                        .header("content-type", "application/json")
                        .header("x-chat3-trace", "preserved")
                        .header("x-request-id", REQUEST_ID)
                        .body(common::full(r#"{"opaque":"unchanged","userId":0}"#))?;
                    let reply = Reply::receive(common::send(address, request).await).await;

                    // Presence has its own connection registry. This host mounts
                    // the member adapter only and must leave both paths unclaimed.
                    if matches!(route.path, "/chat/" | "/chat/presence") {
                        reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
                        if reply.bytes != b"404 page not found\n" {
                            return Err("incorrect local fallback".into());
                        }
                    } else {
                        reply
                            .json(
                                REQUEST_ID,
                                401,
                                &check::problem(401, "", "Unauthorized"),
                                &[(
                                    "www-authenticate",
                                    r#"Negotiate, Bearer realm="mailserver""#,
                                )],
                            )
                            .map_err(|error| format!("{method} {path}: {error}"))?;
                    }
                    check::same("member dispatch", &before, &self.snapshot(owner).await?)?;
                    receipts.check(owner, &window, &[], None).await?;
                    window.audit(owner, &[]).await?;
                    window.quiet(owner).await?;
                }
                Ok(())
            })
            .await?;
        }
        if calls.load(Ordering::SeqCst) != 0 {
            return Err("local member route reached external auth".into());
        }
        Ok(())
    }
}
