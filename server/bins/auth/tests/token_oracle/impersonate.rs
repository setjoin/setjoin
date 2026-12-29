use super::*;
impl Seed {
    pub(super) async fn impersonation_seed(
        &self,
        c: &tokio_postgres::Client,
        kind: &str,
    ) -> Result<(), Err> {
        let group = if matches!(kind, "missing-permission" | "domain-scope" | "disabled") {
            let perms = if kind == "missing-permission" {
                vec!["users.view"]
            } else {
                vec!["users.impersonate"]
            };
            let scope = if kind == "domain-scope" {
                Some(self.a.domain)
            } else {
                None
            };
            c.query_one("INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",&[&format!("idlogin3-impersonate-{}",self.a.user),&perms,&scope]).await?.get::<_,i64>(0)
        } else {
            1
        };
        c.execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&self.a.user, &group],
        )
        .await?;
        match kind {
            "peer" => {
                c.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$2)",&[&self.b.user,&self.a.user]).await?;
            }
            "expired-grant" => {
                c.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 second' WHERE user_id=$1",&[&self.a.user]).await?;
            }
            "inactive-grant" | "jit-disabled" => {
                c.execute("UPDATE admin_role_assignments SET eligible=true,activated_until=NULL WHERE user_id=$1",&[&self.a.user]).await?;
            }
            "disabled" => {
                c.execute(
                    "UPDATE users SET enabled=false WHERE id=$1",
                    &[&self.a.user],
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }
    pub(super) async fn impersonation_cleanup(
        &self,
        c: &tokio_postgres::Client,
    ) -> Result<(), Err> {
        c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM audit_log WHERE user_id IN ({},{}) AND event_type LIKE 'admin_impersonate%';DELETE FROM admin_role_assignments WHERE user_id IN ({},{});COMMIT;",self.a.user,self.b.user,self.a.user,self.b.user)).await?;
        c.execute(
            "DELETE FROM admin_role_groups WHERE name=$1",
            &[&format!("idlogin3-impersonate-{}", self.a.user)],
        )
        .await?;
        Ok(())
    }
}

impl Scenario<'_> {
    fn activity(
        &self,
        wanted: &mut Value,
        after: &Value,
        notices: &mut Notices,
        reason: Option<&str>,
    ) -> Result<(), Err> {
        let entries = wanted["activity"].as_array_mut().unwrap();
        let row = &after["activity"][entries.len()];
        let id = fresh_id(row, entries.last())?;
        let occurred = &row["occurred_at"];
        timestamp(occurred, self.started)?;
        let mut metadata = if reason == Some("missing_permission") {
            json!({"permission":"users.impersonate"})
        } else {
            json!({"target_user_id":self.seed.b.user})
        };
        let event = if let Some(reason) = reason {
            metadata["reason"] = json!(reason);
            "admin_impersonate_denied"
        } else {
            metadata["target_email"] = json!(self.seed.foreign);
            "admin_impersonate"
        };
        entries.push(json!({"id":id,"occurred_at":occurred,"user_id":self.seed.a.user,"source_ip":"127.0.0.1",
            "geo_country":null,"protocol":null,"event_type":event,"device_id":null,"session_id":null,"metadata":metadata}));
        notices.audit.push(json!({"occurred_at":occurred,"source_ip":"127.0.0.1","event_type":event,"metadata":metadata}));
        Ok(())
    }

    pub(super) fn impersonate(
        &self,
        headers: &Value,
        wanted: &mut Value,
        after: &Value,
        notices: &mut Notices,
        last_jti: &mut Option<Value>,
    ) -> Result<Expected, Err> {
        let path = self.path;
        let expected = match self.kind {
            "cross-tenant" | "non-admin" => problem(403, "", "admin access required"),
            "invalid-input" => problem(400, path, "invalid user ID"),
            "missing-permission" | "inactive-grant" | "expired-grant" => {
                self.activity(wanted, after, notices, Some("missing_permission"))?;
                problem(403, "", "Forbidden")
            }
            "domain-scope" => {
                self.activity(wanted, after, notices, Some("domain_scope"))?;
                problem(
                    403,
                    path,
                    "cannot impersonate a user outside your domain scope",
                )
            }
            "peer" => {
                self.activity(wanted, after, notices, Some("privilege_escalation"))?;
                problem(
                    403,
                    path,
                    "cannot impersonate a user with equal or higher privilege",
                )
            }
            "self" => problem(400, path, "cannot impersonate yourself"),
            "missing" => problem(404, path, "user not found"),
            "disabled" => problem(403, path, "admin access required"),
            "success" | "repeat" | "jit-disabled" => {
                let cookie = headers["set-cookie"][0]
                    .as_str()
                    .ok_or("missing impersonation cookie")?;
                let token = cookie
                    .strip_prefix("access_token=")
                    .and_then(|s| s.split_once(';'))
                    .ok_or("missing impersonation token")?
                    .0;
                let target = factors::SignIn {
                    user: self.seed.b.user,
                    email: &self.seed.foreign,
                    agent: "IDLOGIN3 oracle",
                    started: self.started,
                };
                let (claims, mut expected) = target.claims(token, "access", 900)?;
                expected["act"] = json!(self.seed.a.user);
                check::same("impersonation claims", &expected, &claims)?;
                if last_jti.as_ref() == Some(&claims["jti"]) {
                    return Err("reused impersonation credential".into());
                }
                *last_jti = Some(claims["jti"].clone());
                self.activity(wanted, after, notices, None)?;
                (
                    200,
                    json!({"content-type":"application/json","set-cookie":[format!("access_token={token}; Path=/; Max-Age=900; HttpOnly; SameSite=Strict")]}),
                    json!({"expires_in":900,"impersonating":true,"target_email":self.seed.foreign}),
                )
            }
            _ => unreachable!(),
        };
        Ok(expected)
    }
}
