//! Frozen public recovery responses and enumeration controls.
use super::*;
use setjoin_identity::recovery;
use std::time::Duration;

fn recovery_delay(elapsed: Duration) -> Duration {
    Duration::from_millis(100).saturating_sub(elapsed)
}

const GENERIC:&str="If an account with that email exists and has multi-factor authentication enabled, a verification challenge has been sent.";
impl AuthServer {
    fn recovery_json(status: u16, value: Value) -> Response<Body> {
        Self::wire_json(status, value.to_string() + "\n")
    }
    fn recovery_failure(&self, req: &Request<Body>) -> Option<Response<Body>> {
        let (headers, scheme) = self.client_origin(req).csrf_context(req);
        if !setjoin_authz::csrf::allows(&headers, scheme) {
            return Some(csrf_forbidden());
        }
        let json = dpop::single_header(req, "content-type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
        (!json).then(|| {
            Self::failure(
                415,
                "this endpoint requires Content-Type: application/json",
                req.uri().path(),
            )
        })
    }
    fn recovery_absent() -> Response<Body> {
        Self::not_found()
    }
    async fn recovery_floor(start: std::time::Instant) {
        let delay = recovery_delay(start.elapsed());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    pub(super) async fn recovery_begin(&self, req: Request<Body>) -> Response<Body> {
        if !self.forgot_password {
            return Self::recovery_absent();
        }
        let staged = match self.threat_stage(req, http_threat::Route::Begin).await {
            Ok(staged) => staged,
            Err(reply) => return *reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return *reply,
        };
        // Divergence forgot-begin-success-keeps-lockout: the decoy 200 proves nothing.
        let reply = Self::threat_unproven(self.recovery_begin_admitted(req).await);
        self.threat_tail(admitted, reply).await
    }
    async fn recovery_begin_admitted(&self, req: Request<Body>) -> Response<Body> {
        if let Some(reply) = self.recovery_failure(&req) {
            return reply;
        }
        let start = std::time::Instant::now();
        let ip = self.client_ip(&req).to_string();
        if !self.recovery_ip.allow(&ip) {
            return Self::recovery_json(
                429,
                json!({"error":"too many requests, please wait and try again"}),
            );
        }
        let Some(fields) = req
            .into_body()
            .collect()
            .await
            .ok()
            .and_then(|v| ingress::fields(&v.to_bytes(), &["email"]).ok())
        else {
            return Self::recovery_json(400, json!({"error":"invalid JSON"}));
        };
        let email = fields.get("email").map_or("", String::as_str);
        if email.is_empty() {
            return Self::recovery_json(400, json!({"error":"email is required"}));
        }
        let decoy = json!({"method":"totp","message":GENERIC});
        let principal = match recovery::Principal::resolve(&self.auth_db, email).await {
            Ok(Some(principal)) => principal,
            Ok(None) => {
                Self::recovery_floor(start).await;
                return Self::recovery_json(200, decoy);
            }
            Err(e) => {
                eprintln!("recovery: unreadable principal row: {}", e.message);
                Self::recovery_floor(start).await;
                return Self::recovery_json(200, decoy);
            }
        };
        if principal
            .budget_refused(self.recovery_worker.as_ref(), &self.auth_db, &ip)
            .await
        {
            Self::recovery_floor(start).await;
            return Self::recovery_json(200, decoy);
        }
        let mut response = json!({"method":principal.method(),"message":GENERIC});
        if principal.method() == "push" && !self.config.vapid_private_key.is_empty() {
            match principal.challenge(&self.auth_db).await {
                setjoin_pg::CommandOutcome::Committed(
                    setjoin_identity::push::Generated::Created(challenge),
                ) => {
                    response["nonce"] = json!(challenge.nonce());
                    self.native_push.enqueue(self.auth_db.clone(), challenge);
                }
                _ => {
                    Self::recovery_floor(start).await;
                    return Self::recovery_json(200, decoy);
                }
            }
        }
        Self::recovery_floor(start).await;
        Self::recovery_json(200, response)
    }
}

impl AuthServer {
    pub(super) async fn recovery_verify(&self, req: Request<Body>) -> Response<Body> {
        if !self.forgot_password {
            return Self::recovery_absent();
        }
        let staged = match self.threat_stage(req, http_threat::Route::Verify).await {
            Ok(staged) => staged,
            Err(reply) => return *reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return *reply,
        };
        let reply = self.recovery_verify_admitted(req).await;
        self.threat_tail(admitted, reply).await
    }
    async fn recovery_verify_admitted(&self, req: Request<Body>) -> Response<Body> {
        use setjoin_pg::CommandOutcome;
        if let Some(reply) = self.recovery_failure(&req) {
            return reply;
        }
        let ip = self.client_ip(&req).to_string();
        if !self.recovery_ip.allow(&ip) {
            return Self::recovery_json(
                429,
                json!({"error":"too many requests, please wait and try again"}),
            );
        }
        let Some(fields) = Limited::new(req.into_body(), body_cap())
            .collect()
            .await
            .ok()
            .and_then(|v| {
                ingress::fields(&v.to_bytes(), &["email", "code", "nonce", "answer"]).ok()
            })
        else {
            return Self::recovery_json(400, json!({"error":"invalid JSON"}));
        };
        let get = |key| fields.get(key).map_or("", String::as_str);
        if get("email").is_empty() {
            return Self::recovery_json(400, json!({"error":"email is required"}));
        }
        let invalid = || Self::recovery_json(401, json!({"error":"invalid verification code"}));
        let principal = match recovery::Principal::resolve(&self.auth_db, get("email")).await {
            Ok(Some(principal)) => principal,
            Ok(None) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                return invalid();
            }
            Err(e) => {
                eprintln!("recovery: unreadable principal row: {}", e.message);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                return invalid();
            }
        };
        if principal
            .budget_refused(self.recovery_worker.as_ref(), &self.auth_db, &ip)
            .await
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            return invalid();
        }
        let outcome = if !get("nonce").is_empty() && !self.config.vapid_private_key.is_empty() {
            principal
                .verify_push(self.recovery_worker.as_ref(), get("nonce"), get("answer"))
                .await
        } else if !get("code").is_empty() {
            principal.verify_totp(&self.auth_db, get("code")).await
        } else {
            CommandOutcome::Committed(recovery::Verification::Invalid)
        };
        match outcome {
            CommandOutcome::Committed(recovery::Verification::Accepted(proof)) => {
                let (Ok(first), Ok(second)) = (login::random_jti(), login::random_jti()) else {
                    return Self::recovery_json(500, json!({"error":"internal error"}));
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                match self.sign(&proof.claims(
                    &self.config.issuer,
                    now,
                    &format!("{first}{second}"),
                )) {
                    Ok(token) => Self::recovery_json(200, json!({"reset_token":token})),
                    Err(_) => Self::recovery_json(500, json!({"error":"internal error"})),
                }
            }
            CommandOutcome::Committed(recovery::Verification::Locked) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Self::recovery_json(
                    429,
                    json!({"error":"account locked due to too many verification attempts"}),
                )
            }
            CommandOutcome::Committed(recovery::Verification::Invalid) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                invalid()
            }
            CommandOutcome::Unknown { .. } => {
                Self::recovery_json(503, json!({"error":"internal error"}))
            }
            _ => Self::recovery_json(500, json!({"error":"internal error"})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_requires_same_origin_and_one_json_media_type() -> Result<(), Error> {
        let server = crate::unit_tests::test_server(Config::for_secret(String::new()));
        for begin in [true, false] {
            for (origin, media, status) in [
                ("http://other.test", &["application/json"][..], 403),
                ("http://mail.test", &[], 415),
                ("http://mail.test", &["text/plain"], 415),
                ("http://mail.test", &["application/jsonp"], 415),
                ("http://mail.test", &["application/json", "text/plain"], 415),
                (
                    "http://mail.test",
                    &["Application/JSON; charset=utf-8"],
                    400,
                ),
            ] {
                let mut req = Request::post("/")
                    .header("host", "mail.test")
                    .header("origin", origin);
                for value in media {
                    req = req.header("content-type", *value);
                }
                // A valid origin and media type reach the malformed JSON decoder.
                let req = req.body(body("{"))?;
                let reply = if begin {
                    server.recovery_begin_admitted(req).await
                } else {
                    server.recovery_verify_admitted(req).await
                };
                assert_eq!(reply.status(), status, "{begin} {origin} {media:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn recovery_delay_stops_at_the_floor() {
        let floor = Duration::from_millis(100);
        let tick = Duration::from_nanos(1);
        assert_eq!(recovery_delay(floor - tick), tick);
        assert_eq!(recovery_delay(floor), Duration::ZERO);
        assert_eq!(recovery_delay(floor + tick), Duration::ZERO);
    }
}
