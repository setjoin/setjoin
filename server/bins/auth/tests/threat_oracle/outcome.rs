//! Per-step public responses and durable changes. Contract variants carry
//! the expected disposition while the fixture supplies account and source.
use super::*;
use common::{
    factors::{self, problem, SignIn},
    http::{digest, fresh_id, timestamp},
};
use observation::Observed;

type Expected = (u16, Value, Value);

pub(super) struct Case<'a> {
    pub n: &'a Native,
    pub plan: &'a Plan,
    pub preset: Preset,
    pub source: &'a str,
    pub index: usize,
    pub previous: Option<&'a Reply>,
}

impl Case<'_> {
    pub fn verify(&self, reply: &Reply, state: &mut Observed) -> Result<(), Err> {
        let step = &self.plan.steps[self.index];
        let (status, reason) = self.plan.expected.statuses[self.index];
        if reply.status != status {
            return Err(format!("{} expected {status}, got {}", step.path, reply.status).into());
        }
        let (code, fields, doc) = match reason {
            Some(reason) => self.refused(reply, status, reason, state.started)?,
            None => self.handled(step, reply, state)?,
        };
        if code != status {
            return Err("inconsistent admission contract".into());
        }
        check::same("admission headers", &fields, &reply.headers)?;
        let actual: Value = serde_json::from_str(&reply.body)?;
        check::same("admission response", &doc, &actual)?;
        if reason.is_some() && reply.body != format!("{doc}\n") {
            return Err("unexpected policy response encoding".into());
        }
        self.admission(step, state, reason)
    }

    fn refused(
        &self,
        reply: &Reply,
        status: u16,
        reason: &str,
        started: i64,
    ) -> Result<Expected, Err> {
        let mut fields = json!({"content-type":"application/json","x-threat-reason":reason});
        let mut doc = json!({"error":reason});
        doc["captcha_prompt"] = match reason {
            "body_too_large" => json!("request body exceeds the security limit"),
            "invalid_body" => json!("request body could not be read"),
            "rate_limited" => json!("Too many requests"),
            "tarpit_applied" => json!("Request throttled"),
            "ip_blocked" | "lockout" | "geo_blocked" | "threat_blocked" | "spray_detected" => {
                json!("Access denied by security policy")
            }
            "captcha" if matches!(self.plan.steps[self.index].extra, Extra::CaptchaBogus) => {
                json!("CAPTCHA verification failed")
            }
            "captcha" => {
                let actual: Value = serde_json::from_str(&reply.body)?;
                let prompt = actual["captcha_prompt"]
                    .as_str()
                    .ok_or("missing challenge prompt")?;
                let (a, b) = prompt
                    .strip_prefix("What is ")
                    .and_then(|v| v.strip_suffix('?'))
                    .and_then(|v| v.split_once(" + "))
                    .ok_or("invalid challenge prompt")?;
                for operand in [a, b] {
                    let n = operand.parse::<u32>()?;
                    if !(1..=20).contains(&n) || n.to_string() != operand {
                        return Err("invalid challenge operand".into());
                    }
                }
                let token = actual["captcha_token"]
                    .as_str()
                    .ok_or("missing challenge")?;
                let encoding = base64::engine::general_purpose::URL_SAFE;
                let raw = String::from_utf8(encoding.decode(token)?)?;
                let (expiry, tag) = raw.split_once('.').ok_or("invalid challenge format")?;
                if !(started..=unix_now()).contains(&(expiry.parse::<i64>()? - 120))
                    || encoding.decode(tag)?.len() != 32
                {
                    return Err("invalid challenge expiry or tag".into());
                }
                doc["captcha_token"] = json!(token);
                json!(prompt)
            }
            _ => return Err("unknown admission refusal".into()),
        };
        if let Some((label, min)) = self.plan.expected.delay {
            if reply.elapsed < min || reply.elapsed > min + Duration::from_secs(5) {
                return Err("delay outside advertised interval".into());
            }
            fields["x-threat-delay"] = json!(label);
            doc["retry_after"] = json!(min.as_secs());
        }
        Ok((status, fields, doc))
    }

    fn handled(&self, step: &Step, reply: &Reply, x: &mut Observed) -> Result<Expected, Err> {
        let fx = &self.n.fx;
        let sign = SignIn {
            user: fx.a.user,
            email: &fx.email,
            agent: AGENT,
            started: x.started,
        };
        let json_headers = json!({"content-type":"application/json"});
        let no_store = json!({"content-type":"application/json","cache-control":"no-store"});
        if matches!(step.extra, Extra::CrossSite) {
            let (fields, doc) = common::http::csrf(false);
            return Ok((403, fields, doc));
        }
        match step.payload {
            Payload::Trailing | Payload::TrailingWithoutEmail | Payload::DuplicateEmail => {
                Ok(problem(400, LOGIN, "invalid JSON"))
            }
            Payload::LoginBad => {
                factors::sign_in(
                    &mut x.wanted,
                    &x.after,
                    x.started,
                    false,
                    Some(fx.a.user),
                    &fx.email,
                )?;
                self.origin(x);
                Ok(problem(401, LOGIN, "invalid credentials"))
            }
            Payload::LoginGood => match self.plan.setup {
                Setup::Totp => {
                    sign.pending(factors::Pending::Totp, &mut x.wanted, &x.after, &reply.body)
                }
                Setup::Push => {
                    sign.pending(factors::Pending::Push, &mut x.wanted, &x.after, &reply.body)
                }
                Setup::Enrollment => sign.pending(
                    factors::Pending::Enrollment,
                    &mut x.wanted,
                    &x.after,
                    &reply.body,
                ),
                Setup::ForceChange => {
                    let body: Value = serde_json::from_str(&reply.body)?;
                    let token = body["force_token"]
                        .as_str()
                        .ok_or("missing change-password proof")?;
                    let (claims, expected) = sign.claims(token, "force_pw_change", 300)?;
                    check::same("force-password claims", &expected, &claims)?;
                    Ok((
                        403,
                        json_headers,
                        json!({"force_token":token,"force_password_change":true,"status":"force_password_change",
                            "reason":"Administrator requires a password change before access is granted."}),
                    ))
                }
                _ => {
                    let result = sign.issue(
                        &mut x.wanted,
                        &x.after,
                        &reply.body,
                        &["pwd"],
                        "password",
                        false,
                    )?;
                    self.origin(x);
                    x.wanted["sessions"][0]["ip"] = json!(self.source);
                    Ok(result)
                }
            },
            Payload::RefreshWithEmail => Ok(problem(400, REFRESH, "invalid JSON")),
            Payload::RefreshPrevious => self.rotate(&sign, x, &reply.body),
            Payload::RefreshJwtEmail => {
                Ok(problem(401, REFRESH, "invalid or revoked refresh token"))
            }
            Payload::ResetBad => Ok((
                401,
                no_store,
                json!({"error":"invalid or expired reset token"}),
            )),
            Payload::BeginUnknown | Payload::BeginActor => Ok((
                200,
                no_store,
                json!({"method":"totp",
                "message":"If an account with that email exists and has multi-factor authentication enabled, a verification challenge has been sent."}),
            )),
            Payload::VerifyBad => Ok((401, no_store, json!({"error":"invalid verification code"}))),
            Payload::Oversize => Err("oversized request reached handler".into()),
        }
    }

    fn origin(&self, x: &mut Observed) {
        x.wanted["signins"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["source_ip"] = json!(self.source);
        x.wanted["auth"].as_array_mut().unwrap().last_mut().unwrap()["ip_address"] =
            json!(self.source);
    }

    fn rotate(&self, sign: &SignIn<'_>, x: &mut Observed, raw: &str) -> Result<Expected, Err> {
        let login: Value = serde_json::from_str(&self.previous.ok_or("no prior login")?.body)?;
        let token = login["refresh_token"].as_str().ok_or("no parent token")?;
        let original = common::fixture_keyset()
            .validate(token, "mailserver", unix_now() as f64)
            .ok_or("invalid parent token")?;
        let issue: Value = serde_json::from_str(raw)?;
        let rows = x.wanted["oauth"].as_array_mut().unwrap();
        let parent = rows.last_mut().ok_or("no refresh anchor")?;
        let family = parent["family_id"].clone();
        let previous = parent["token_hash"].clone();
        let rotated = &x.after["oauth"][0]["rotated_at"];
        timestamp(rotated, x.started)?;
        parent["rotated_at"] = rotated.clone();
        let access = issue["access_token"].as_str().ok_or("no access token")?;
        let refresh = issue["refresh_token"].as_str().ok_or("no refresh token")?;
        let (a, mut wanted) = sign.claims(access, "access", 3600)?;
        wanted["fam"] = family.clone();
        wanted["auth_time"] = original["iat"].clone();
        check::same("refreshed access claims", &wanted, &a)?;
        let (r, mut wanted) = sign.claims(refresh, "refresh", 2_592_000)?;
        wanted["fam"] = family.clone();
        wanted["auth_time"] = original["iat"].clone();
        check::same("refreshed refresh claims", &wanted, &r)?;
        if a["iat"] != r["iat"] || a["jti"] == r["jti"] {
            return Err("invalid rotated pair".into());
        }
        let row = &x.after["oauth"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        factors::lifetime(row, "issued_at", 2_592_000, x.started)?;
        rows.push(json!({"id":id,"user_id":sign.user,"client_id":null,"token_hash":format!("\\x{}",digest(refresh)),
            "token_type":"refresh","scope":[],"issued_at":row["issued_at"],"expires_at":row["expires_at"],
            "revoked_at":null,"revoked_by":null,"previous_token_hash":previous,"last_used_at":null,"last_used_protocol":null,
            "rotated_at":null,"family_id":family}));
        let log = x.wanted["auth"].as_array_mut().unwrap();
        let row = &x.after["auth"][log.len()];
        let id = fresh_id(row, log.last())?;
        timestamp(&row["occurred_at"], x.started)?;
        log.push(
            json!({"id":id,"user_id":sign.user,"event":"login","provider":"jwt","email":sign.email,
            "ip_address":null,"details":null,"occurred_at":row["occurred_at"]}),
        );
        Ok((
            200,
            json!({"content-type":"application/json"}),
            json!({"access_token":access,"refresh_token":refresh,"expires_in":3600}),
        ))
    }

    fn admission(&self, step: &Step, x: &mut Observed, reason: Option<&str>) -> Result<(), Err> {
        let rated = match self.plan.setup {
            Setup::IpRule(_) | Setup::LockoutArm => false,
            _ => match reason {
                None | Some("threat_blocked" | "rate_limited") => self.plan.rate,
                Some("captcha") => self.plan.rate && matches!(step.extra, Extra::CaptchaBogus),
                _ => false,
            },
        };
        if rated {
            x.count(self.source)?;
        }
        if let Some(outcome) = self.plan.expected.attempts.get(self.index) {
            let username = match step.payload {
                Payload::BeginUnknown => NOBODY,
                Payload::RefreshJwtEmail
                | Payload::RefreshWithEmail
                | Payload::Trailing
                | Payload::TrailingWithoutEmail
                | Payload::DuplicateEmail => "",
                _ => &self.n.fx.email,
            };
            let country = if self.preset.geoip() { "US" } else { "" };
            let prefix = if step.source == Source::Proxy {
                "203.0.113.0"
            } else {
                "127.0.0.0"
            };
            let fingerprint = format!("{AGENT}|{prefix}");
            x.attempt(self.source, username, outcome, country, &fingerprint)?;
            match *outcome {
                "failure" if !username.is_empty() => {
                    for key in keys_for(&[self.source.to_owned()], &[username.to_owned()]) {
                        x.lock(&key, false)?;
                    }
                }
                "spray_detected" => x.alert(self.source)?,
                "success" if step.path == LOGIN => x.device(
                    self.source,
                    self.n.fx.a.user,
                    &digest(&fingerprint),
                    prefix,
                    country,
                )?,
                _ => {}
            }
        }
        Ok(())
    }
}
