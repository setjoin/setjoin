//! Recovery has a shared budget and a separate push lockout. A refusal
//! increments only the affected counters, never the original expiry.
use super::*;
use action::fifteen_minutes;

const MESSAGE:&str="If an account with that email exists and has multi-factor authentication enabled, a verification challenge has been sent.";

impl Trial<'_> {
    pub(super) async fn snapshot(&self, since: &str) -> Result<Value, Err> {
        let mut state = factors::snapshot(self.c, self.a, self.b, since).await?;
        let keys = vec![
            format!("recovery_user:{}", self.a.user),
            format!("push_user:{}", self.a.user),
            format!("recovery_user:{}", self.b.user),
            format!("push_user:{}", self.b.user),
        ];
        let budgets: String = self
            .c
            .query_one(
                "SELECT coalesce(jsonb_object_agg(lockout_key,l),'{}')::text
            FROM auth_lockouts l WHERE lockout_key=ANY($1)",
                &[&keys],
            )
            .await?
            .get(0);
        state["budgets"] = serde_json::from_str(&budgets)?;
        Ok(state)
    }

    pub(super) async fn prepare_recovery(&mut self) -> Result<(), Err> {
        let (c, a, b, kind, now) = (self.c, self.a, self.b, self.kind, self.now);
        let verify = self.action == RecoveryVerify;
        if verify {
            c.execute("UPDATE users SET totp_secret_enc=pgp_sym_encrypt('JBSWY3DPEHPK3PXP',$2),totp_enabled=true WHERE id=$1",&[&a.user,&"2".repeat(64)]).await?;
        }
        match kind {
            "disabled" => {
                c.execute("UPDATE users SET enabled=false WHERE id=$1", &[&a.user])
                    .await?;
            }
            "no-factor" => {
                c.execute(
                    "UPDATE users SET totp_enabled=false,push_mfa_enabled=false WHERE id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "totp-corrupt" => {
                c.execute(
                    "UPDATE users SET totp_secret_enc=decode('deadbeef','hex') WHERE id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "totp-locked" => {
                c.execute("UPDATE users SET totp_failed_attempts=5,totp_locked_until=now()+interval '15 minutes' WHERE id=$1",&[&a.user]).await?;
            }
            _ => {}
        }
        if kind.starts_with("budget-") {
            let count = if kind == "budget-expired" { 50 } else { 30 };
            let interval = if kind == "budget-expired" {
                "-1 second"
            } else {
                "15 minutes"
            };
            c.batch_execute(&format!("BEGIN;SELECT recovery_budget_acquire({});SELECT recovery_budget_record({},{count},now()+interval '{interval}');COMMIT",a.user,a.user)).await?;
        }
        if kind == "fault-budget" {
            c.batch_execute(&format!("CREATE FUNCTION idmfa3_budget_fault() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.lockout_key='recovery_user:{}' THEN RAISE EXCEPTION 'idmfa3 budget fault';END IF;RETURN NEW;END$$;CREATE TRIGGER idmfa3_budget_fault BEFORE INSERT OR UPDATE ON auth_lockouts FOR EACH ROW EXECUTE FUNCTION idmfa3_budget_fault()",a.user)).await?;
        }
        if verify && kind.starts_with("push-") {
            c.execute("INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at) VALUES($1,'42',decode($2,'hex'),'forgot-password',now()+interval '120 seconds')",&[&a.user,&"11".repeat(32)]).await?;
        }
        if verify && kind.starts_with("push-") {
            let sql=match kind {"push-foreign"=>Some("UPDATE push_mfa_challenges SET user_id=$2 WHERE user_id=$1"),"push-purpose"=>Some("UPDATE push_mfa_challenges SET session_id='login' WHERE user_id=$1 AND $2::bigint>0"),"push-expired"=>Some("UPDATE push_mfa_challenges SET expires_at=now()-interval '1 second' WHERE user_id=$1 AND $2::bigint>0"),"push-burn"=>Some("UPDATE push_mfa_challenges SET failed_attempts=3 WHERE user_id=$1 AND $2::bigint>0"),"push-spent"=>Some("UPDATE push_mfa_challenges SET verified_at=now() WHERE user_id=$1 AND $2::bigint>0"),_=>None};
            if let Some(sql) = sql {
                c.execute(sql, &[&a.user, &b.user]).await?;
            }
        }
        if verify && kind == "push-lockout" {
            c.execute("INSERT INTO auth_lockouts(lockout_key,failed_count,locked_until,updated_at) VALUES($1,4,now(),now())",&[&format!("push_user:{}",a.user)]).await?;
        }
        let mut code = setjoin_identity::totp::code("JBSWY3DPEHPK3PXP", now).unwrap();

        if kind == "totp-wrong" {
            // Choose an input distinct from the entire adjacent-step window.
            let mut digit = 0;
            while setjoin_identity::totp::validate(&code, "JBSWY3DPEHPK3PXP", now) {
                code.replace_range(0..1, &digit.to_string());
                digit += 1;
            }
        }
        let email = match kind {
            "cross-tenant" => self.foreign_email,
            "unknown" => "missing@idmfa3.test",
            _ => self.actor_email,
        };
        let mut payload = json!({"email":email,"user_id":b.user});
        if kind == "invalid-input" {
            payload = json!({});
        } else if verify && kind.starts_with("push-") {
            payload["nonce"] = json!("11".repeat(32));
            payload["answer"] = json!(if matches!(kind, "push-wrong" | "push-lockout") {
                "99"
            } else {
                "42"
            });
        } else if verify && kind != "cross-tenant" {
            payload["code"] = json!(code);
        }
        self.payload = payload.to_string();
        Ok(())
    }

    fn budget(
        &self,
        wanted: &mut Value,
        after: &Value,
        push: bool,
        count: i64,
        extend: bool,
    ) -> Result<(), Err> {
        let group = if push { "push_user" } else { "recovery_user" };
        let key = format!("{group}:{}", self.a.user);
        let previous = &wanted["budgets"][&key];
        let row = &after["budgets"][&key];
        timestamp(&row["updated_at"], self.now)?;
        let created = if previous.is_null() {
            &row["updated_at"]
        } else {
            &previous["created_at"]
        };
        let expires = if extend {
            fifteen_minutes(&row["locked_until"], self.now)?;
            &row["locked_until"]
        } else if push && count < 5 {
            &row["updated_at"]
        } else {
            &previous["locked_until"]
        };
        wanted["budgets"][&key] = json!({"lockout_key":key,"failed_count":count,"locked_until":expires,
            "updated_at":row["updated_at"],"created_at":created,"escalation_level":0});
        Ok(())
    }

    fn push_recovery(&self, step: usize, wanted: &mut Value, after: &Value) -> Result<(), Err> {
        receipt(wanted, "mfa-recovery-push");
        let count = match self.kind {
            "push-lockout" => 5 + step as i64,
            "push-wrong" | "push-burn" => 1,
            _ => 0,
        };
        if !(self.kind == "push-replay" && step == 1) {
            self.budget(wanted, after, true, count, count == 5)?;
        }
        if step == 0 {
            let row = &mut wanted["push"][0];
            match self.kind {
                "push-wrong" | "push-lockout" => row["failed_attempts"] = json!(1),
                "push-success" | "push-burn" | "push-replay" | "push-commit-after" => {
                    let verified = &after["push"][0]["verified_at"];
                    timestamp(verified, self.now)?;
                    row["verified_at"] = verified.clone();
                }
                "push-expired" | "push-foreign" | "push-purpose" | "push-spent" => {}
                _ => unreachable!(),
            }
        }
        Ok(())
    }

    pub(super) fn recovery(
        &self,
        step: usize,
        raw: &str,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Expected, Err> {
        let kind = self.kind;
        if kind == "invalid-input" {
            return Ok(wire(400, json!({"error":"email is required"})));
        }
        let budgeted = !matches!(
            kind,
            "unknown" | "disabled" | "no-factor" | "cross-tenant" | "fault-budget"
        );
        if budgeted {
            let count = if kind == "budget-refused" { 31 } else { 1 } + step as i64;
            receipt(wanted, "mfa-recovery-budget");
            self.budget(wanted, after, false, count, count == 1)?;
            if count == 31 {
                audit(wanted,self.a.user,"recovery_budget_exhausted",Some("forgot-password recovery budget exhausted: 30 attempts within the 15-minute window"));
            }
        }
        if self.action == RecoveryBegin {
            let mut result = json!({"method":"totp","message":MESSAGE});
            if kind == "push-only" {
                let body: Value = serde_json::from_str(raw)?;
                let nonce = body["nonce"].as_str().ok_or("missing recovery nonce")?;
                receipt(wanted, "mfa-push-send");
                factors::push_challenge(
                    wanted,
                    after,
                    self.a.user,
                    "forgot-password",
                    nonce,
                    self.now,
                )?;
                result["method"] = json!("push");
                result["nonce"] = json!(nonce);
            }
            return Ok(wire(200, result));
        }
        let invalid = wire(401, json!({"error":"invalid verification code"}));
        if !budgeted || kind == "budget-refused" {
            return Ok(invalid);
        }
        let unknown = wire(503, json!({"error":"internal error"}));
        if self.cut() == "commit-before" {
            return Ok(unknown);
        }
        if kind.starts_with("push-") {
            self.push_recovery(step, wanted, after)?;
        } else if kind != "totp-corrupt" {
            receipt(wanted, "mfa-cycle");
            if kind == "totp-wrong" || step == 1 {
                self.reject_totp(wanted, after)?;
            } else if kind != "totp-locked" {
                self.accept_totp(wanted, after, b"Hello!\xde\xad\xbe\xef")?;
            }
        }
        if self.committed_only() {
            return Ok(unknown);
        }
        match (kind, step) {
            ("totp-locked", _) | ("push-lockout", 1) => Ok(wire(
                429,
                json!({"error":"account locked due to too many verification attempts"}),
            )),
            ("totp-corrupt", _) => Ok(wire(500, json!({"error":"internal error"}))),
            ("success" | "repeat" | "push-success" | "push-replay" | "budget-expired", 0) => {
                let result: Value = serde_json::from_str(raw)?;
                let token = result["reset_token"]
                    .as_str()
                    .ok_or("no reset credential")?;
                let (claims, expected) = self.account().claims(token, "password_reset", 300)?;
                check::same("reset claims", &expected, &claims)?;
                Ok(wire(200, json!({"reset_token":token})))
            }
            _ => Ok(invalid),
        }
    }
}
