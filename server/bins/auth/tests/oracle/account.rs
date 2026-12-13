//! Compare both principals after each step, including preparatory login,
//! rotation, repeat, rejected credential and post-change sign-in attempts.
use super::*;
use reply::Expected::{self, *};

pub(super) async fn snapshot(c: &tokio_postgres::Client, s: &Seed) -> Result<Value, Err> {
    let users = vec![s.a.user, s.b.user];
    let mailboxes = vec![s.a.mailbox, s.b.mailbox];
    let raw:String=c.query_one("SELECT jsonb_build_object(
      'users',(SELECT jsonb_agg(u ORDER BY u.id) FROM users u WHERE u.id=ANY($1)),
      'mailboxes',(SELECT jsonb_agg(m ORDER BY m.id) FROM mailboxes m WHERE m.id=ANY($2)),
      'sessions',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM sessions r WHERE r.user_id=ANY($1)),
      'oauth',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM oauth_tokens r WHERE r.user_id=ANY($1)),
      'signins',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM login_events r WHERE r.user_id=ANY($1) OR (r.user_id IS NULL AND occurred_at >= $3::text::timestamptz)),
      'auth',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM auth_event_log r WHERE r.user_id=ANY($1) OR (r.user_id IS NULL AND occurred_at >= $3::text::timestamptz)),
      'history',(SELECT coalesce(jsonb_agg(h ORDER BY h.id),'[]') FROM password_history h WHERE h.user_id=ANY($1)),
      'reset',(SELECT coalesce(jsonb_agg(r ORDER BY r.created_at),'[]') FROM used_password_reset_tokens r WHERE r.created_at >= $3::text::timestamptz),
      'revocations',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM session_revocations r WHERE r.user_id=ANY($1)),
      'audit',(SELECT coalesce(jsonb_agg(jsonb_build_object('action',action,'actor',user_id,'target',target_id,'type',target_type,'after',after_state,'before',before_state,'notes',notes,'ip',ip) ORDER BY id),'[]') FROM admin_audit_log WHERE target_type='user' AND target_id=ANY($1)),
      'receipts',(SELECT coalesce(jsonb_agg(command ORDER BY committed_at),'[]') FROM rust_operation_receipts WHERE family='F21' AND committed_at >= $3::text::timestamptz)
    )::text",&[&users,&mailboxes,&s.since]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

fn bytes(token: &Value) -> Result<String, Err> {
    Ok(format!(
        "\\x{}",
        digest(token.as_str().ok_or("missing token")?)
    ))
}

fn lifetime(row: &Value, field: &str, seconds: i64, start: i64) -> Result<(), Err> {
    let issued = timestamp(&row[field], start)?;
    let expires = row["expires_at"]
        .as_str()
        .ok_or("expiry")?
        .parse::<jiff::Timestamp>()?;
    if expires != issued.checked_add(jiff::SignedDuration::from_secs(seconds))? {
        return Err(format!("invalid lifetime relative to {field}").into());
    }
    Ok(())
}

use crate::common::factors::sign_in;

impl Scenario<'_> {
    fn issue(
        &self,
        wanted: &mut Value,
        after: &Value,
        result: Expected,
        body: &Value,
        started: i64,
    ) -> Result<(), Err> {
        let actor = self.s.a.user;
        let access = self.claims(&body["access_token"], result, "access", started)?;
        let family = &access["fam"];
        let rows = wanted["oauth"].as_array_mut().ok_or("refresh rows")?;
        let previous = if result == Refresh {
            let index = rows.len().checked_sub(1).ok_or("no anchor")?;
            let parent = rows.last_mut().ok_or("missing previous family anchor")?;
            if parent["user_id"] != actor
                || &parent["family_id"] != family
                || !parent["rotated_at"].is_null()
                || !parent["revoked_at"].is_null()
            {
                return Err("successor bound to another family or spent anchor".into());
            }
            let updated = &after["oauth"][index]["rotated_at"];
            timestamp(updated, started)?;
            parent["rotated_at"] = updated.clone();
            parent["token_hash"].clone()
        } else {
            if rows.iter().any(|r| &r["family_id"] == family) {
                return Err("login reused an existing token family".into());
            }
            Value::Null
        };
        let row = &after["oauth"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        lifetime(row, "issued_at", 2_592_000, started)?;
        rows.push(json!({"id":id,"user_id":actor,"client_id":null,"token_hash":bytes(&body["refresh_token"])?,
            "token_type":"refresh","scope":[],"issued_at":row["issued_at"],"expires_at":row["expires_at"],
            "revoked_at":null,"revoked_by":null,"previous_token_hash":previous,"last_used_at":null,"last_used_protocol":null,
            "rotated_at":null,"family_id":family}));
        if result == Login {
            let mut sessions = after["sessions"].clone();
            let session = check::row_mut(&mut sessions, "id", &access["jti"])?;
            lifetime(session, "created_at", 3600, started)?;
            let rows = wanted["sessions"].as_array_mut().ok_or("access sessions")?;
            rows.push(json!({"id":access["jti"],"user_id":actor,"token_hash":bytes(&body["access_token"])?,
                "ip":"127.0.0.1","user_agent":"IDLOGIN1 oracle","auth_method":"password","ad_grace_until":null,
                "expires_at":session["expires_at"],"created_at":session["created_at"],"last_seen_at":session["created_at"]}));
            rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
            sign_in(wanted, after, started, true, Some(actor), &self.s.email)?;
        } else {
            wanted["receipts"]
                .as_array_mut()
                .ok_or("receipts")?
                .push(json!("refresh"));
            let log = wanted["auth"].as_array_mut().ok_or("refresh log")?;
            let row = &after["auth"][log.len()];
            let id = fresh_id(row, log.last())?;
            timestamp(&row["occurred_at"], started)?;
            log.push(json!({"id":id,"user_id":actor,"event":"login","provider":"jwt","email":self.s.email,
                "ip_address":null,"details":null,"occurred_at":row["occurred_at"]}));
        }
        Ok(())
    }

    fn credential(
        &self,
        wanted: &mut Value,
        after: &Value,
        result: Expected,
        started: i64,
    ) -> Result<(), Err> {
        let actor = self.s.a.user;
        let mut actual = after["users"].clone();
        let changed = check::row_mut(&mut actual, "id", &json!(actor))?;
        let hash = changed["password_hash"]
            .as_str()
            .ok_or("missing password hash")?;
        let password = if result == StaleProof {
            "Changed1!"
        } else {
            "NewPassword2!"
        };
        if !bcrypt::verify(password, hash)? {
            return Err("unexpected password stored".into());
        }
        let user = check::row_mut(&mut wanted["users"], "id", &json!(actor))?;
        if user["password_hash"] == hash {
            return Err("password was not rotated".into());
        }
        user["password_hash"] = json!(hash);
        if result == Changed {
            user["must_change_password"] = json!(false);
            let rows = wanted["history"].as_array_mut().ok_or("history")?;
            let row = &after["history"][rows.len()];
            let id = fresh_id(row, rows.last())?;
            timestamp(&row["created_at"], started)?;
            rows.push(json!({"id":id,"user_id":actor,"created_at":row["created_at"],"password_hash":hash}));
        }
        if result != StaleProof {
            let command = if result == Changed {
                "password-change"
            } else {
                "password-reset"
            };
            wanted["receipts"]
                .as_array_mut()
                .ok_or("receipts")?
                .push(json!(command));
        }
        Ok(())
    }

    fn revoke(
        &self,
        wanted: &mut Value,
        after: &Value,
        result: Expected,
        started: i64,
    ) -> Result<(Value, Value), Err> {
        let actor = self.s.a.user;
        let reason = if matches!(result, Changed | Reset) {
            "credential_change"
        } else {
            "token_revoke_all"
        };
        let r = &after["revocations"][0];
        let id = fresh_id(
            r,
            wanted["revocations"]
                .as_array()
                .and_then(|rows| rows.last()),
        )?;
        let before = timestamp(&r["not_before"], started)?;
        let expiration = r["expires_at"]
            .as_str()
            .ok_or("missing session expiry")?
            .parse::<jiff::Timestamp>()?;
        if (expiration.as_second() - before.as_second() - 31 * 86400).abs() > 5 {
            return Err("invalid revocation horizon".into());
        }
        let event = json!({"user_id":actor,"scope":"all","jti":null,"family_id":null,"not_before":r["not_before"],"expires_at":r["expires_at"]});
        wanted["revocations"] = json!([{"id":id,"user_id":actor,"scope":"all","jti":null,"family_id":null,"not_before":r["not_before"],
            "reason":reason,"created_by":null,"created_at":r["not_before"],"expires_at":r["expires_at"]}]);
        wanted["audit"].as_array_mut().ok_or("audit")?.push(json!({"action":"revoke_user_sessions",
            "actor":null,"target":actor,"type":"user","after":event,"before":null,"notes":null,"ip":null}));
        wanted["sessions"]
            .as_array_mut()
            .ok_or("sessions")?
            .retain(|s| s["user_id"] != actor);
        let mut token_events = vec![];
        for (i, row) in wanted["oauth"]
            .as_array_mut()
            .ok_or("oauth")?
            .iter_mut()
            .enumerate()
        {
            if row["user_id"] == actor && row["revoked_at"].is_null() {
                let time = &after["oauth"][i]["revoked_at"];
                timestamp(time, started)?;
                row["revoked_at"] = time.clone();
                // Postgres coalesces identical notifications in a transaction.
                let notice = json!({"token_type":"refresh","revoked_at":time});
                if !token_events.contains(&notice) {
                    token_events.push(notice)
                }
            }
        }
        Ok((json!([event]), json!(token_events)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn effects(
        &self,
        mut wanted: Value,
        after: &Value,
        result: Expected,
        body: &Value,
        started: i64,
        payload: &str,
        notices: &[Value],
        token_notices: &[Value],
        foreign: &[Value],
    ) -> Result<(), Err> {
        match result {
            Login | Refresh => self.issue(&mut wanted, after, result, body, started)?,
            BadPassword => {
                let input: Value = serde_json::from_str(payload)?;
                let email = input["email"].as_str().ok_or("login email")?;
                let user = if email == self.s.foreign {
                    Some(self.s.b.user)
                } else if email == self.s.email && self.id != "login-disabled" {
                    Some(self.s.a.user)
                } else {
                    None
                };
                sign_in(&mut wanted, after, started, false, user, email)?;
            }
            Changed | Reset | StaleProof => self.credential(&mut wanted, after, result, started)?,
            _ => {}
        }
        if matches!(result, Reset | ResetPolicy) {
            let marker = &after["reset"][0];
            timestamp(&marker["created_at"], started)?;
            wanted["reset"] = json!([{"token_hash":self.reset_hash.as_deref().ok_or("no reset proof")?,"created_at":marker["created_at"]}]);
        }
        let (events, tokens) = if matches!(result, Logout | Reset | Changed)
            || (result == BadRefresh && self.id == "refresh-late-reuse")
        {
            self.revoke(&mut wanted, after, result, started)?
        } else {
            (json!([]), json!([]))
        };
        // The exact signed refresh hash is the authority for the corruption
        // fence in rust_identity_refresh. Only that one anchor is revoked.
        let expected_foreign = if result == BadRefresh && self.id == "refresh-cross-tenant" {
            let request: Value = serde_json::from_str(payload)?;
            let token = json!(bytes(&request["refresh_token"])?);
            let row = check::row_mut(&mut wanted["oauth"], "token_hash", &token)?;
            if row["user_id"] != self.s.b.user || !row["revoked_at"].is_null() {
                return Err("invalid corruption fixture".into());
            }
            let mut actual = after["oauth"].clone();
            let revoked = &check::row_mut(&mut actual, "token_hash", &token)?["revoked_at"];
            timestamp(revoked, started)?;
            row["revoked_at"] = revoked.clone();
            json!([{"token_type":"refresh","revoked_at":revoked}])
        } else {
            json!([])
        };
        check::same(
            "foreign token revocation",
            &expected_foreign,
            &json!(foreign),
        )?;
        check::same("revocations", &events, &json!(notices))?;
        check::same("revoked tokens", &tokens, &json!(token_notices))?;
        check::same("account state", &wanted, after)?;
        Ok(())
    }
}
