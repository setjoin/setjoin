//! Presence is tied to open push connections. The map preserves the
//! request's original textual keys, including a sign and leading zeros.
use super::*;

pub(super) async fn presence(address: std::net::SocketAddr, user: i64) -> Result<bool, BoxError> {
    let response = common::send(
        address,
        hyper::Request::builder()
            .uri(format!("http://{address}/api/chat/presence?userIds={user}"))
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(user)),
            )
            .header("x-request-id", REQUEST_ID)
            .body(common::full(""))
            .unwrap(),
    )
    .await;

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes(response).await;
    wire::framed(
        status,
        &headers,
        &bytes,
        200,
        "application/json",
        REQUEST_ID,
        &[],
    )?;
    let map: Value = serde_json::from_slice(&bytes)?;
    let online = map[user.to_string()]
        .as_bool()
        .ok_or("presence missing user")?;
    check::same("presence", &json!({user.to_string():online}), &map)?;
    Ok(online)
}

impl Session<'_> {
    pub(super) async fn connections(&self, mut socket: Socket) -> Result<(), BoxError> {
        let (address, account) = (self.address, self.a);
        let scope = self.scope();
        let watch = scope
            .watch(self.db, self.owner, &mail::channels(self.a, self.b))
            .await?;
        let mut second = format!("ws://{address}/jmap/ws").into_client_request()?;
        second.headers_mut().insert(
            "cookie",
            format!("access_token={}", common::recovery_token(account.user)).parse()?,
        );

        let (mut second, reply) = tokio_tungstenite::connect_async(second).await?;
        push::upgrade(&reply)?;
        push::ready(&mut second).await?;
        if !presence(address, account.user).await? {
            return Err("two connections must be online".into());
        }
        socket.close(None).await?;
        let _ = tokio::time::timeout(Duration::from_secs(10), socket.next()).await?;
        if !presence(address, account.user).await? {
            return Err("last connection must remain online".into());
        }
        second.close(None).await?;
        let _ = tokio::time::timeout(Duration::from_secs(10), second.next()).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while presence(address, account.user).await? {
            if tokio::time::Instant::now() >= deadline {
                return Err("last socket stayed online".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        watch.finish(&scope, self.owner).await?.verify()
    }

    pub(super) async fn presence_case(&self, case: &str) -> Result<(), BoxError> {
        let (address, account, foreign) = (self.address, self.a, self.b);
        let scope = self.scope();
        for _ in 0..if case == "presence-app-denied" { 2 } else { 1 } {
            let watch = scope
                .watch(self.db, self.owner, &mail::channels(account, foreign))
                .await?;
            let query = match case {
                "presence-invalid" => "userIds=broken".into(),
                "presence-bad-query" => "userIds=%ZZ".into(),
                "presence-semicolon" => "userIds=1;ignored=2".into(),
                "presence-keys" => format!(
                    "userIds={},000{},%2B{},0",
                    account.user, account.user, account.user
                ),
                _ => format!(
                    "userIds={},{},9223372036854775807",
                    account.user, foreign.user
                ),
            };
            let extra = if case.starts_with("presence-guest") {
                json!({"acct":"guest"})
            } else {
                json!({})
            };
            let response = common::send(
                address,
                hyper::Request::builder()
                    .uri(format!("http://{address}/api/chat/presence?{query}"))
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            common::recovery_token_with(account.user, extra)
                        ),
                    )
                    .header("x-request-id", REQUEST_ID)
                    .body(common::full(""))
                    .unwrap(),
            )
            .await;

            let headers = response.headers().clone();
            let status = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            let mut effects = watch.finish(&scope, self.owner).await?;
            let (code, body) = match case {
                "presence-invalid" => (
                    400,
                    check::problem(400, "/chat/presence", "invalid userIds"),
                ),
                "presence-app-denied" => {
                    denied(&mut effects, account.user)?;
                    let mut error = check::problem(
                        403,
                        "/chat/presence",
                        "Access to this application is not permitted for your account.",
                    );
                    error["type"] = json!("https://setjoin.com/errors/forbidden");
                    (403, error)
                }
                "presence-keys" => (
                    200,
                    json!({account.user.to_string():true,format!("000{}",account.user):true,format!("+{}",account.user):true,"0":false}),
                ),
                "presence-semicolon" => (200, json!({})),
                "presence-bad-query" => (400, check::problem(400, "", "invalid URL encoding")),
                "presence-guest-comember" | "presence-guest-denied" => (
                    200,
                    json!({
                        account.user.to_string():false,foreign.user.to_string():case=="presence-guest-comember","9223372036854775807":false
                    }),
                ),
                _ => return Err(format!("unknown presence case {case}").into()),
            };
            if code == 200 {
                wire::framed(
                    status,
                    &headers,
                    &bytes,
                    code,
                    "application/json",
                    REQUEST_ID,
                    &[],
                )?;
            } else if case == "presence-bad-query" {
                wire::framed(
                    status,
                    &headers,
                    &bytes,
                    code,
                    "application/problem+json",
                    REQUEST_ID,
                    &[],
                )?;
            } else {
                wire::framed(
                    status,
                    &headers,
                    &bytes,
                    code,
                    "application/problem+json",
                    REQUEST_ID,
                    &[("content-language", "en")],
                )?;
            }
            check::same("presence", &body, &serde_json::from_slice(&bytes)?)?;
            effects.verify()?;
        }
        Ok(())
    }
}

// The scope checks the entire checksum chain before we bind the digest.
fn denied(e: &mut Effects, user: i64) -> Result<(), BoxError> {
    let key = json!({"user_id":user,"action":"app_blocked","target_type":"app","notes":"chat"});
    let audit = e.allocated("admin_audit_log", key)?;
    let stamp = e.stamp(&audit["occurred_at"])?;
    e.insert(
        "admin_audit_log",
        json!({"id":generated_id(&audit)?}),
        json!({
        "user_id":user,"occurred_at":stamp,"ip":"127.0.0.1","action":"app_blocked",
        "target_type":"app","notes":"chat","checksum":audit["checksum"]}),
    )?;
    Ok(())
}
