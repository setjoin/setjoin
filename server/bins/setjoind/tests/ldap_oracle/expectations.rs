//! LDAP wire, directory operations and transaction-level assertions.
use super::{admin, directory, BoxError, Scenario, Seeded};
use serde_json::{json, Value};
use setjoin_conformance::check;

fn counts(case: &str) -> Result<[i32; 6], BoxError> {
    Ok(match case {
        "success" | "filtered" | "no-dept" => [9, 2, 1, 2, 5, 1],
        "repeat" => [9, 0, 2, 3, 6, 1],
        "incremental" | "sweep-fresh" => [2, 1, 1, 0, 0, 0],
        "sweep-due" => [2, 1, 1, 1, 0, 0],
        "paged" => [7, 7, 0, 0, 0, 0],
        "normalized" => [5, 0, 2, 0, 3, 0],
        _ => return Err("missing LDAP sync result".into()),
    })
}

fn preview(domain: &str, case: &str) -> Value {
    if case == "empty" {
        return json!({"rows":null,"total":0});
    }
    let addresses = [
        ("Alice", "Alice A", "create"),
        ("bob", "Bob Renamed", "update"),
        ("carol", "Carol Directory", "update"),
        ("dave", "Dave", "disable"),
        ("", "Erin NoMail", "skip"),
        ("fra\u{1}nk", "Frank Control", "create"),
        ("postmaster", "Gina Reserved", "create"),
        ("hank", "Hank Locked", "disable"),
        ("ivan", "Ivan UAC", "create"),
    ];
    let size = if case == "limit" { 2 } else { addresses.len() };
    let rows: Vec<_> = addresses
        .iter()
        .take(size)
        .map(|&(name, display, action)| {
            let email = if name.is_empty() {
                String::new()
            } else {
                format!("{name}@{domain}")
            };
            let mut row = json!({"action":action,"displayName":display,"email":email});
            match name {
                "bob" => row["reason"] = json!("2 locked local-only field(s) will be skipped"),
                "carol" => row["reason"] = json!("1 locked local-only field(s) will be skipped"),
                "" => row["reason"] = json!("no email attribute"),
                _ => {}
            }
            row
        })
        .collect();
    json!({"rows":rows,"total":addresses.len()})
}

pub(super) fn response(
    route: &str,
    case: &str,
    s: &Scenario,
    domain: &str,
    r: admin::Reply,
) -> Result<(), BoxError> {
    if route == "health" && !s.revoked {
        return directory::health(case, r);
    }
    if s.expect >= 400 {
        let detail = match (route, case, s.expect) {
            (_, _, 403) => "Forbidden",
            ("preview", _, 400) => "invalid limit",
            ("config", "put-null" | "put-trailing" | "put-bad-json", 400) => "invalid JSON",
            ("config", "put-bad-filter", 400) => "invalid LDAP user filter",
            ("config", "put-bad-bool", 400) => "LDAP sync enabled flag is invalid",
            ("config", _, 400) => "invalid LDAP config",
            ("config", _, 500) => "failed to save LDAP config",
            ("sync", _, 503) => "LDAP sync not enabled",
            (_, _, 503) => "LDAP sync not configured",
            ("sync", _, 500) => "Directory sync failed. Check the server logs for details.",
            (_, "bad-password", 500) => "Bind failed. Check the bind DN and password.",
            (_, "unreachable", 500) => {
                "Could not reach the directory server. Check the host, port, and network path."
            }
            (_, "search-failure", 500) => {
                "Directory search failed. Check the base DN and user filter."
            }
            _ => return Err("missing LDAP error contract".into()),
        };
        return r.problem(&check::problem(s.expect, "", detail));
    }
    match route {
        "config" => r.empty(204),
        "sync" => directory::sync_reply(r, counts(case)?),
        "test" => r.expect(200, &json!({"checked":5})),
        "preview" => r.expect(200, &preview(domain, case)),
        _ => Err("missing LDAP response".into()),
    }
}

pub(super) fn directory(route: &str, case: &str, ops: &[String]) -> Result<(), BoxError> {
    let mut expected = Vec::new();
    if matches!(route, "sync" | "test" | "preview")
        && !matches!(
            case,
            "invalid"
                | "unconfigured"
                | "foreign"
                | "unreachable"
                | "zero"
                | "negative"
                | "overflow"
        )
        && !case.starts_with("cursor-")
    {
        if case == "starttls" {
            expected.push("starttls".to_owned());
        }
        let result = if case == "bad-password" {
            "wrong"
        } else {
            "ok"
        };
        expected.push(format!(
            "bind dn=cn=svc,dc=example,dc=test password={result}"
        ));
        if case != "bad-password" {
            let (limit, page) = if route == "test" { (5, 5) } else { (0, 500) };
            let fields="dn,mail,displayName,givenName,sn,title,telephoneNumber,department,userPrincipalName,modifyTimestamp,manager,nsAccountLock,pwdAccountLockedTime,userAccountControl";
            let id = if case.starts_with("normalized") {
                ",entryUUID"
            } else {
                ""
            };
            let filter = match case {
                "incremental" | "sweep-fresh" => {
                    "(&(objectClass=person)(modifyTimestamp>=20260101000003Z))"
                }
                "filtered" => "(&(objectClass=person)(!(cn=nobody)))",
                _ => "(objectClass=person)",
            };
            expected.push(format!("search base=dc=example,dc=test scope=2 sizeLimit={limit} filter={filter} attrs={fields}{id} page={page}"));
        }
    }
    if ops != expected {
        return Err(format!("LDAP {route}/{case}: expected {} directory operations, observed {} or different parameters",expected.len(),ops.len()).into());
    }
    Ok(())
}

pub(super) struct Case<'a> {
    pub route: &'a str,
    pub case: &'a str,
    pub seed: &'a Seeded,
    pub body: &'a str,
    pub scenario: &'a Scenario,
}

fn edit_user<'a>(expected: &'a mut Value, email: &str) -> Result<&'a mut Value, BoxError> {
    expected["users"]
        .as_array_mut()
        .ok_or("missing users")?
        .iter_mut()
        .find(|u| u["email"] == email)
        .ok_or_else(|| "missing user".into())
}

impl Case<'_> {
    fn email(&self, name: &str) -> String {
        format!("{name}@{}", self.seed.domain)
    }
    fn provision(
        &self,
        expected: &mut Value,
        name: &str,
        display: &str,
        enabled: bool,
    ) -> Result<(), BoxError> {
        let user = json!({"email":self.email(name),"username":name,"sync_source":"ldap","enabled":enabled,"display_name":display,
 "first_name":null,"last_name":null,"job_title":null,"phone":null,"krb5_principal":null,"ad_upn":null,"department":null,"manager":null,"local_overrides":{}});
        expected["users"]
            .as_array_mut()
            .ok_or("missing users")?
            .push(user);
        Ok(())
    }
    fn mixed(&self, expected: &mut Value) -> Result<Vec<(&'static str, bool)>, BoxError> {
        let repeat = self.case == "repeat";
        if !repeat {
            self.provision(expected, "alice", "Alice A", true)?;
            self.provision(expected, "ivan", "Ivan UAC", false)?;
            let alice = edit_user(expected, &self.email("alice"))?;
            alice["first_name"] = json!("Alice");
            alice["last_name"] = json!("A");
            alice["job_title"] = json!("Engineer");
            alice["phone"] = json!("+1 555 0001");
            alice["ad_upn"] = json!(self.email("alice"));
            alice["krb5_principal"] = json!(self.email("alice"));
            alice["manager"] = json!(self.email("bob"));
            let bob = edit_user(expected, &self.email("bob"))?;
            bob["first_name"] = json!("Bob");
            bob["last_name"] = json!("B");
            bob["display_name"] = json!("Bob Renamed");
            if self.scenario.auto_depts {
                expected["departments"] = json!([{"ldap_ou":"Engineering","path":"Engineering"}]);
                for name in ["alice", "bob"] {
                    edit_user(expected, &self.email(name))?["department"] = json!("Engineering");
                }
            }
            for name in ["dave", "hank"] {
                edit_user(expected, &self.email(name))?["enabled"] = json!(false);
            }
        }
        let conflicts = expected["conflicts"]
            .as_array_mut()
            .ok_or("missing conflicts")?;
        for (name, field, local, remote, resolution) in [
            (
                "bob",
                "job_title",
                r#""Local Title""#.to_string(),
                r#""Director""#.to_string(),
                None,
            ),
            (
                "bob",
                "krb5_principal",
                "bob@CORP.EXAMPLE".to_string(),
                "bob.new@CORP.EXAMPLE".to_string(),
                Some("kept_local"),
            ),
            (
                "carol",
                "email",
                self.email("carol"),
                self.email("carol"),
                None,
            ),
        ] {
            conflicts.push(json!({"user":self.email(name),"field":field,"local_value":local,"remote_value":remote,"source":"ldap","resolution":resolution,"resolved":false}));
        }
        if repeat {
            Ok(vec![("dave", true), ("hank", true), ("ivan", true)])
        } else {
            Ok(vec![
                ("alice", false),
                ("dave", true),
                ("hank", true),
                ("ivan", false),
            ])
        }
    }

    async fn legacy(
        &self,
        expected: &mut Value,
        actual: &Value,
        w: &admin::Window<'_>,
    ) -> Result<(), BoxError> {
        let mut pages = Vec::new();
        let mutations = match self.case {
            "incremental" | "sweep-due" | "sweep-fresh" => {
                edit_user(expected, &self.email("bob"))?["display_name"] = json!("Bob Renamed");
                self.provision(expected, "zed", "Zed Newer", true)?;
                let mut changes = vec![("zed", false)];
                if self.case == "sweep-due" {
                    edit_user(expected, &self.email("gone"))?["enabled"] = json!(false);
                    changes.push(("gone", true));
                }
                changes
            }
            "paged" => {
                for i in 0..7 {
                    let name = format!("p{i:02}");
                    self.provision(expected, &name, &format!("Page {i}"), true)?;
                    pages.push(name);
                }
                pages.iter().map(|s| (s.as_str(), false)).collect()
            }
            _ => self.mixed(expected)?,
        };
        let [checked, created, updated, disabled, skipped, errors] = counts(self.case)?;
        let stamp = if self.case == "paged" {
            "20260101000016Z"
        } else {
            "20260101000009Z"
        };
        let mut details = json!({"cursor_after":stamp});
        if !matches!(self.case, "incremental" | "sweep-fresh") {
            details["full_enumeration"] = json!(true);
            let time = &actual["config"]["ldap_sync_last_absence_sweep"];
            let stamp = time.as_str().ok_or("missing absence sweep time")?;
            if !w.db.query_one("SELECT $1::text::timestamptz BETWEEN date_trunc('second',$2::text::timestamptz) AND clock_timestamp()",&[&stamp,&w.started]).await?.get::<_,bool>(0){
    return Err("absence sweep time outside request window".into());
   }
            expected["config"]["ldap_sync_last_absence_sweep"] = time.clone();
        }
        if errors == 0 {
            expected["config"]["ldap_sync_last_cursor"] = json!(stamp);
        }
        let error = if errors == 0 {
            None
        } else {
            Some("1 directory entries failed")
        };
        expected["sync_log"].as_array_mut().ok_or("missing sync log")?.push(json!({"source":"ldap","checked":checked,"created":created,"updated":updated,"disabled":disabled,"skipped":skipped,"error":error,"details":details}));
        directory::audits(
            w,
            "ldap",
            &self.seed.domain,
            self.seed.domain_id,
            &mutations,
        )
        .await
    }

    async fn normalized(
        &self,
        expected: &mut Value,
        actual: &Value,
        w: &admin::Window<'_>,
    ) -> Result<(), BoxError> {
        self.provision(expected, "n1", "Norm One", true)?;
        self.provision(expected, "n2", "Norm Two", true)?;
        let first = edit_user(expected, &self.email("n1"))?;
        first["first_name"] = json!("N");
        first["last_name"] = json!("One");
        first["job_title"] = json!("Boss");
        let second = edit_user(expected, &self.email("n2"))?;
        second["manager"] = json!(self.email("n1"));
        second["department"] = json!("Ops");
        expected["departments"] = json!([{"ldap_ou":"Ops","path":"Ops"}]);
        for n in ["n1", "n2"] {
            let subject = format!("uuid-{n}");
            expected["links"].as_array_mut().ok_or("missing links")?.push(json!({"user":self.email(n),"purposes":["provision"],"state":"active","subject":subject}));
            expected["inbox"]
                .as_array_mut()
                .ok_or("missing inbox")?
                .push(json!({"object_key":subject,"state":"applied"}));
        }
        expected["source"] = json!([{"state":"active","generation":1,"cursor":{"modifyTimestamp":"20260101000015Z"}}]);
        let quarantine =
            |key: &str, reason: &str| json!({"object_key":key,"reason":reason,"occurrences":1});
        expected["quarantine"] = json!([
            quarantine(" padded ", "INVALID_IMMUTABLE_SUBJECT"),
            quarantine(
                "uid=n4,ou=people,dc=example,dc=test",
                "MISSING_IMMUTABLE_SUBJECT"
            ),
            quarantine("uuid-n3", "NO_USABLE_MAIL_ATTRIBUTE")
        ]);
        let log = expected["sync_log"].as_array_mut().ok_or("no sync log")?;
        directory::batch_log(w, "ldap", log, actual, 2).await?;
        directory::audits(
            w,
            "ldap",
            &self.seed.domain,
            self.seed.domain_id,
            &[("n1", false), ("n2", false)],
        )
        .await
    }

    pub(super) async fn effects(
        &self,
        mut expected: Value,
        mut actual: Value,
        w: &admin::Window<'_>,
    ) -> Result<(), BoxError> {
        let committed = self.route == "config" && self.scenario.expect == 204;
        if self.scenario.revoked {
            let permission = if self.route == "health" {
                "users.read|identity.write|access.policy_read|access.policy_write"
            } else {
                "identity.write"
            };
            w.verify(&[admin::denied(self.scenario.path, permission)], &[])?;
        } else if self.route == "sync" && self.scenario.expect == 200 {
            if self.case == "normalized" {
                self.normalized(&mut expected, &actual, w).await?;
            } else {
                self.legacy(&mut expected, &actual, w).await?;
            }
        } else {
            w.verify(&[], &[])?;
            if committed {
                let fields: serde_json::Map<String, Value> = serde_json::from_str(self.body)?;
                for (k, v) in fields {
                    if k == "ldap_sync_password_enc" && self.case == "put-preserve" {
                        continue;
                    }
                    expected["config"][k] = v;
                }
            }
            if self.case == "normalized-blocked" {
                expected["inbox"] = json!([{"object_key":"uuid-b1","state":"pending"}]);
            }
        }
        directory::receipt(w, "ldap_config_set", committed).await?;
        if expected["config"].take() != actual["config"].take() {
            return Err("LDAP configuration mismatch".into());
        }
        for k in ["users", "links", "quarantine", "inbox", "conflicts"] {
            directory::sorted(&mut expected[k])?;
            directory::sorted(&mut actual[k])?;
        }
        for k in [
            "users",
            "links",
            "conflicts",
            "departments",
            "source",
            "quarantine",
            "inbox",
            "sync_log",
        ] {
            check::same(k, &expected[k], &actual[k])?;
        }
        Ok(())
    }
}
