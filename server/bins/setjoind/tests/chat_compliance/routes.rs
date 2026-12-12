//! Public challenge and URL decoding for the 13 local compliance routes.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

impl Fixture<'_> {
    pub(super) async fn routes(&self) -> Result<(), BoxError> {
        let wire = Writer::open(self.db, "challenge", false).await;
        let hits = Arc::new(AtomicUsize::new(0));
        let calls = hits.clone();
        let remote = common::fake_upstream(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                Response::builder()
                    .status(299)
                    .body(common::full("unexpected authentication request"))
                    .unwrap()
            }
        })
        .await;
        let store =
            export_fixture::store("challenge", self.calls.clone(), self.flushed.clone()).await;
        let build = || gateway(self.db, &wire, store);
        if build()?
            .with_rust_auth_upstream(format!("http://{remote}/admin").parse()?)
            .is_ok()
        {
            return Err("invalid authentication endpoint accepted".into());
        }
        let before = self.state().await?;
        let receipts = Receipts::open(self.owner, "F04").await?;
        let window = Window::open(self.db, self.owner, &self.channels()).await?;
        for family_only in [false, true] {
            let host = build()?.with_rust_auth_upstream(format!("http://{remote}").parse()?)?;
            let host = if family_only {
                host.with_edge_routes(|r| r.family == 4 && r.scope.gateway())
            } else {
                host
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let mut server = tokio::task::JoinSet::new();
            server.spawn(host.serve(listener));
            let result = self.check_routes(address, &before).await;
            server.shutdown().await;
            result?;
        }
        if hits.load(Ordering::SeqCst) != 0 {
            return Err("local challenge reached remote authentication".into());
        }
        self.objects("challenge")?;
        receipts.check(self.owner, &window, &[], None).await?;
        window.audit(self.owner, &[]).await?;
        window.quiet(self.owner).await
    }

    async fn check_routes(&self, address: SocketAddr, before: &Value) -> Result<(), BoxError> {
        let routes = common::admin_routes(4, PREFIXES);
        assert_eq!(routes.len(), 13);
        for route in routes {
            let path = route.path.replace("{id}", "961001");
            // Keep the original opaque request. A valid URL additionally
            // exercises the native challenge with the same request bytes.
            for value in ["%FF", "%2B"] {
                let request = Request::builder()
                    .method(route.method)
                    .uri(format!("/api{path}?sentinel={value}&caseId=970001"))
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json; original=yes")
                    .header("authorization", "Bearer original.invalid.token")
                    .header("x-request-id", "compl3-switch-original")
                    .body(common::full(
                        b"{\n\"original\":true,\"opaque\":\"\xff\"\n}".to_vec(),
                    ))?;
                let reply = Reply::receive(common::send(address, request).await).await;
                let id = "compl3-switch-original";
                if value == "%FF" {
                    reply.json(
                        id,
                        400,
                        &check::problem(400, "", "invalid URL encoding"),
                        &[],
                    )?;
                } else {
                    reply.json(
                        id,
                        401,
                        &check::problem(401, "", "Unauthorized"),
                        &[(
                            "www-authenticate",
                            r#"Negotiate, Bearer realm="mailserver""#,
                        )],
                    )?;
                }
            }
            check::same("challenge rows", before, &self.state().await?)?;
        }
        chat_contract::metrics(address).await
    }
}
