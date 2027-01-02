//! The independent owner connection can inspect both principals after the
//! request commits. Keep the full refresh-family and audit columns visible.
use super::*;
impl Seed {
    pub(super) async fn scim_seed(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        for (user, label) in [(self.a.user, "a"), (self.b.user, "b")] {
            let id = format!("idlogin3-session-{label}");
            let client = format!("idlogin3-client-{label}");
            let external = format!("idlogin3-external-{label}");
            c.execute(
                "UPDATE users SET scim_external_id=$2 WHERE id=$1",
                &[&user, &external],
            )
            .await?;
            c.execute("INSERT INTO sessions(id,user_id,token_hash,auth_method,created_at,last_seen_at,expires_at) VALUES($1,$2,digest($1,'sha256'),'password','2026-01-02','2026-01-02','2100-01-02')",&[&id,&user]).await?;
            c.execute("INSERT INTO oidc_tokens(id,client_id,user_id,subject,scopes,expires_at,created_at) VALUES($1,$2,$3,'fixture',ARRAY['openid'],'2100-01-02','2026-01-02')",&[&id,&client,&user]).await?;
            c.execute("INSERT INTO ws_subscriptions(connection_id,session_id,user_id,subscribed_at,last_ping_at) VALUES($1,$1,$2,'2026-01-02','2026-01-02')",&[&id,&user]).await?;
            c.execute("INSERT INTO session_revocations(user_id,scope,not_before,reason,created_at,expires_at) VALUES($1,'all','2020-01-02','fixture','2020-01-02','2100-01-02')",&[&user]).await?;
            let flow = if label == "a" {
                "33333333-3333-4333-8333-333333333331"
            } else {
                "33333333-3333-4333-8333-333333333332"
            };
            c.execute("INSERT INTO identity_auth_link_elevations(flow_id,user_id,session_jti,session_hash,kind,provider_key,created_at,expires_at) VALUES($1::text::uuid,$2,$3,digest($3,'sha256'),'oidc','fixture','2100-01-02','2100-01-02 00:05')",&[&flow,&user,&id]).await?;
            c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,created_at,expires_at,operation,proof_method,bound_factor_generation,token_scope) VALUES($1,$2,$1,'2026-01-02','2100-01-02','device.register.native','password',0,'session')",&[&id,&user]).await?;
            c.execute("INSERT INTO webauthn_ceremonies(challenge_hash,user_id,kind,operation,session_jti,created_at,expires_at) VALUES($1,$2,'registration','webauthn.register',$1,'2026-01-02','2100-01-02')",&[&id,&user]).await?;
        }
        Ok(())
    }

    pub(super) async fn snapshot(
        &self,
        c: &tokio_postgres::Client,
        since: &str,
    ) -> Result<Value, Err> {
        let mut state = factors::snapshot(c, &self.a, &self.b, since).await?;
        let users = vec![self.a.user, self.b.user];
        let raw:String=c.query_one("SELECT jsonb_build_object(
            'oidc',(SELECT coalesce(jsonb_agg(o ORDER BY o.id),'[]') FROM oidc_tokens o WHERE o.user_id=ANY($1)),
            'sockets',(SELECT coalesce(jsonb_agg(s ORDER BY s.connection_id),'[]') FROM ws_subscriptions s WHERE s.user_id=ANY($1)),
            'links',(SELECT coalesce(jsonb_agg(l ORDER BY l.flow_id),'[]') FROM identity_auth_link_elevations l WHERE l.user_id=ANY($1)),
            'terms',(SELECT coalesce(jsonb_agg(t ORDER BY t.id),'[]') FROM terms_of_use t WHERE t.id=$2),
            'accepted',(SELECT coalesce(jsonb_agg(t ORDER BY t.user_id,t.tou_id),'[]') FROM terms_of_use_acceptance t WHERE t.user_id=ANY($1)),
            'activity',(SELECT coalesce(jsonb_agg(a ORDER BY a.id),'[]') FROM audit_log a WHERE a.user_id=ANY($1)),
            'admin',(SELECT coalesce(jsonb_agg(to_jsonb(a)-'checksum' ORDER BY a.id),'[]') FROM admin_audit_log a WHERE a.target_type='user' AND a.target_id=ANY($1)),
            'desktop',(SELECT coalesce(jsonb_agg(d ORDER BY d.id),'[]') FROM devices d WHERE d.user_id=ANY($1)),
            'events',(SELECT coalesce(jsonb_agg(e ORDER BY e.id),'[]') FROM device_events e JOIN devices d ON e.device_id=d.id WHERE d.user_id=ANY($1))
        )::text",&[&users,&self.tou]).await?.get(0);
        let more: serde_json::Map<String, Value> = serde_json::from_str(&raw)?;
        state.as_object_mut().unwrap().extend(more);
        Ok(state)
    }

    pub(super) async fn scim_cleanup(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE action='revoke_user_sessions' AND target_type='user' AND target_id IN ({},{});COMMIT;",self.a.user,self.b.user)).await?;
        for table in [
            "oidc_tokens",
            "ws_subscriptions",
            "sessions",
            "identity_auth_link_elevations",
            "mfa_reauth_step_ups",
            "webauthn_ceremonies",
            "session_revocations",
        ] {
            c.execute(
                &format!("DELETE FROM {table} WHERE user_id=ANY($1::bigint[])"),
                &[&vec![self.a.user, self.b.user]],
            )
            .await?;
        }
        Ok(())
    }
}

impl Scenario<'_> {
    pub(super) async fn scim(
        &self,
        wanted: &mut Value,
        after: &Value,
        notices: &mut Notices,
    ) -> Result<Expected, Err> {
        match self.kind {
            "cross-tenant" => return Ok(problem(401, "", "unauthorized")),
            "invalid-input" | "invalid-type" => {
                return Ok(problem(
                    400,
                    self.path,
                    "user_id or external_id is required",
                ))
            }
            "external-missing" => {
                return Ok(outcome::wire(
                    200,
                    json!({"reason":"user not found","revoked":false}),
                ))
            }
            "negative-user" | "missing-user" | "fault" => {
                return Ok(problem(500, self.path, "session revocation failed"))
            }
            _ => {}
        }
        let owner = if self.kind == "precedence" {
            self.seed.b.user
        } else {
            self.seed.a.user
        };
        for store in ["oauth", "oidc"] {
            let row = check::row_mut(&mut wanted[store], "user_id", &json!(owner))?;
            // Repeated disables preserve the first revocation timestamp.
            if row["revoked_at"].is_null() {
                let mut actual = after[store].clone();
                let revoked = &check::row_mut(&mut actual, "user_id", &json!(owner))?["revoked_at"];
                timestamp(revoked, self.started)?;
                row["revoked_at"] = revoked.clone();
            }
        }
        for store in ["sockets", "sessions", "links", "grants", "ceremonies"] {
            wanted[store]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["user_id"] != owner);
        }
        let entries = wanted["revocations"].as_array_mut().unwrap();
        let mut records = after["revocations"].clone();
        let row = check::row_mut(&mut records, "user_id", &json!(owner))?;
        let id = fresh_id(row, entries.last())?;
        let created = timestamp(&row["created_at"], self.started)?;
        let expires = row["expires_at"]
            .as_str()
            .ok_or("missing revocation horizon")?
            .parse::<jiff::Timestamp>()?;
        let issued = expires.checked_sub(jiff::SignedDuration::from_secs(31 * 86400))?;
        if issued < created || issued > jiff::Timestamp::now() {
            return Err("invalid revocation horizon".into());
        }
        entries.retain(|r| r["user_id"] != owner);
        entries.push(json!({"id":id,"user_id":owner,"scope":"all","jti":null,"family_id":null,
            "not_before":row["created_at"],"reason":"token_revoke_all","created_by":null,"created_at":row["created_at"],"expires_at":row["expires_at"]}));
        let payload = json!({"user_id":owner,"scope":"all","not_before":row["created_at"],"jti":null,
            "family_id":null,"expires_at":row["expires_at"]});
        wanted["audit"].as_array_mut().unwrap().push(
            json!({"action":"revoke_user_sessions","type":"user","target":owner,
            "actor":null,"ip":null,"before":null,"after":payload,"notes":null}),
        );
        let entries = wanted["admin"].as_array_mut().unwrap();
        let entry = &after["admin"][entries.len()];
        let id = fresh_id(entry, entries.last())?;
        entries.push(json!({"id":id,"occurred_at":row["created_at"],"action":"revoke_user_sessions","target_type":"user",
            "target_id":owner,"user_id":null,"ip":null,"before_state":null,"after_state":payload,"notes":null}));
        self.c
            .query_one(
                "SELECT 1 FROM verify_audit_chain($1,$1) WHERE valid",
                &[&id],
            )
            .await?;
        notices.revoke.push(payload);
        Ok(outcome::wire(200, json!({"revoked":true})))
    }
}
