//! Public response contracts and the durable state expected after each call.
use super::*;

pub(super) fn wire(status: u16, body: Value) -> Expected {
    (
        status,
        json!({"content-type":"application/json","cache-control":"no-store"}),
        body,
    )
}

fn dual_root(headers: &mut Value) {
    // The dual-root public registration wraps a proxied response, including
    // authentication refusals. Earlier outer denials have a request ID too.
    headers["x-content-type-options"] = json!("nosniff");
    headers["cache-control"] = json!("no-store");
    headers["x-frame-options"] = json!("DENY");
    headers["referrer-policy"] = json!("strict-origin-when-cross-origin");
    headers["cross-origin-opener-policy"] = json!("same-origin");
    headers["permissions-policy"]=json!("camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()");
    headers["content-security-policy"]=json!("default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; \
        style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self'; \
        connect-src 'self' wss: https: http:; media-src 'self' blob: http://127.0.0.1:*; object-src 'self' blob:; \
        base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none';");
}

impl Scenario<'_> {
    fn version(&self) -> Expected {
        let update = match self.kind {
            "published" => "update_required",
            "published-malformed" | "published-blocked" => "blocked",
            "published-up-to-date" => "up_to_date",
            "published-update-available" => "update_available",
            _ => {
                return wire(
                    200,
                    json!({"server_version":"2.5.0","update_type":"up_to_date"}),
                )
            }
        };
        let mut value = json!({"server_version":"2.5.0","latest_version":"2.4.1","update_type":update,
            "release_notes":"Read <this>","release_date":"2026-01-02T03:04:05Z"});
        if update != "up_to_date" {
            value["update_url"] =
                json!("https://auth.idlogin3.test/clients/oracle/2.4.1/installer.zip");
            value["sha256"] = json!("abc123");
        }
        wire(200, value)
    }

    pub(super) fn active_token(&self, app_password: bool) -> Expected {
        let issued = "2026-01-02T03:04:05Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second();
        let mut body = json!({"active":true,"username":self.seed.email,"email":self.seed.email,"iss":"mailserver",
            "token_type":"Bearer","sub":self.seed.a.user.to_string(),"aud":"mailserver-gateway","iat":issued,"nbf":issued});
        if !app_password {
            body["client_id"] = json!("idlogin3-client-a");
            body["scope"] = json!("mail.read profile");
            body["exp"] = json!("2100-01-02T03:04:05Z"
                .parse::<jiff::Timestamp>()
                .unwrap()
                .as_second());
        }
        wire(200, body)
    }

    fn introspect(&self) -> Expected {
        match self.kind {
            "bad-secret" | "cross-tenant" => problem(401, self.path, "unauthorized"),
            "invalid-form" => problem(400, self.path, "invalid request body"),
            "invalid-input" | "json-type" | "duplicate-null" | "trailing-value"
            | "unknown-number" => problem(400, self.path, "token is required"),
            "unknown" | "revoked" | "disabled" | "expired" | "app-password" => {
                wire(200, json!({"active":false}))
            }
            "success" | "client-basic" | "client-post" | "client-cross" => {
                self.active_token(false)
            }
            _ => unreachable!(),
        }
    }

    fn revoke(&self, step: usize, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        match self.kind {
            "no-client-proof" | "cross-tenant" => {
                return Ok(problem(401, self.path, "unauthorized"))
            }
            "invalid-input" => return Ok(problem(400, self.path, "token is required")),
            "unknown" | "client-other" | "internal-other" => {}
            "success" | "repeat" | "client-own" => {
                if step == 0 {
                    let owner = json!(self.seed.a.user);
                    let mut rows = after["oauth"].clone();
                    let revoked = &check::row_mut(&mut rows, "user_id", &owner)?["revoked_at"];
                    timestamp(revoked, self.started)?;
                    check::row_mut(&mut wanted["oauth"], "user_id", &owner)?["revoked_at"] =
                        revoked.clone();
                }
            }
            _ => unreachable!(),
        }
        Ok((200, json!({}), json!("")))
    }

    fn terms(&self, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        let tou = self.seed.tou.unwrap();
        if self.route == "pending" {
            return Ok(match self.kind {
                "head" => (
                    200,
                    json!({"content-type":"application/json","content-length":"3"}),
                    json!(""),
                ),
                "accepted" => (200, json!({"content-type":"application/json"}), json!([])),
                _ => (
                    200,
                    json!({"content-type":"application/json"}),
                    json!([{"id":tou,"name":"idlogin3-policy",
                    "version":1,"body_md":"# Policy\nRead <this> & agree","require_scroll":true}]),
                ),
            });
        }
        let expected = match self.kind {
            "invalid-input" | "invalid-type" => {
                problem(400, self.path, "tou_id and version required")
            }
            "overflow" => problem(500, self.path, "acceptance failed"),
            "stale" => problem(
                409,
                self.path,
                "re-render the current ToU text and accept the current version",
            ),
            "disabled-tou" => problem(409, self.path, "a disabled ToU cannot be accepted"),
            "missing" => problem(
                409,
                self.path,
                "the ToU document does not exist; reload the pending-terms list",
            ),
            "success" | "cross-tenant" | "repeat" => {
                let actor = self.seed.a.user;
                let mut rows = after["accepted"].clone();
                let entry = check::row_mut(&mut rows, "user_id", &json!(actor))?;
                timestamp(&entry["accepted_at"], self.started)?;
                let docs = wanted["accepted"].as_array_mut().unwrap();
                if docs
                    .iter()
                    .any(|r| r["user_id"] == actor && r["accepted_at"] == entry["accepted_at"])
                {
                    return Err("acceptance was not updated".into());
                }
                docs.retain(|r| r["user_id"] != actor);
                docs.insert(0,json!({"tou_id":tou,"user_id":actor,"version":1,"source_ip":"127.0.0.1","accepted_at":entry["accepted_at"]}));
                (204, json!({}), json!(""))
            }
            _ => unreachable!(),
        };
        Ok(expected)
    }

    pub(super) async fn expected(
        &self,
        step: usize,
        reply: &(u16, Value, String),
        wanted: &mut Value,
        after: &Value,
        notices: &mut Notices,
        last_jti: &mut Option<Value>,
    ) -> Result<Expected, Err> {
        let mut expected = match (self.route, self.kind) {
            (_, "csrf") => {
                let (headers, value) = common::http::csrf(self.mount != Mount::Auth);
                return Ok((403, headers, value));
            }
            (_, "wrong-type") => problem(403, "", "Invalid token type"),
            ("bootstrap", _) => self.bootstrap(step, &reply.2, wanted, after).await?,
            (_, "unauthenticated" | "expired-token") => factors::unauthorized(),
            ("discovery", _) => wire(
                200,
                json!({"version":"2.5.0","jmap_session":"https://auth.idlogin3.test/jmap/session",
                "client_version":"https://auth.idlogin3.test/api/v1/version","clients_base":"https://auth.idlogin3.test/clients"}),
            ),
            ("version", _) => self.version(),
            ("revoke", _) => self.revoke(step, wanted, after)?,
            ("introspect", _) => self.introspect(),
            ("pending" | "accept", _) => self.terms(wanted, after)?,
            ("impersonate", _) => self.impersonate(&reply.1, wanted, after, notices, last_jti)?,
            ("webpush", _) => self.webpush(step, wanted, after).await?,
            ("scim", _) => self.scim(wanted, after, notices).await?,
            ("reload", "cross-tenant") => problem(401, "", "unauthorized"),
            ("reload", _) => reload::result(self.kind == "failed-config"),
            _ => unreachable!(),
        };
        if (self.mount != Mount::Auth && matches!(self.route, "pending" | "accept"))
            || (matches!(self.mount, Mount::Api | Mount::Outer) && self.route == "impersonate")
        {
            dual_root(&mut expected.1);
        }
        Ok(expected)
    }
}
