//! Check the actual API, the LDAPS operations and database effects independently.
use super::{admin, scenarios, BoxError, Scenario, Seeded};
use serde_json::{json, Value};
use setjoin_conformance::check;

pub(super) fn response(
    route: &str,
    case: &str,
    s: &Scenario,
    r: admin::Reply,
) -> Result<(), BoxError> {
    let status = s.expect;
    if status >= 400 {
        let detail = match (route, case, status) {
            ("health", "invalid", 400) => "invalid URL encoding",
            (_, _, 403) => "Forbidden",
            (_, _, 503) => "AD sync not configured",
            ("config", "put-bad-json" | "put-null" | "put-trailing", 400) => "invalid JSON",
            ("config", _, 400) => "invalid AD config",
            ("config", "put-srv-failure", 500) => "saved AD config but could not activate it",
            ("config", _, 500) => "failed to save AD config",
            ("test", _, 500) => {
                "Could not connect to Active Directory. Verify the domain and credentials."
            }
            ("sync", _, 500) => "AD sync failed. Check the server logs for details.",
            _ => return Err("missing AD error contract".into()),
        };
        return r.problem(&check::problem(status, "", detail));
    }
    match route {
        "config" => r.empty(204),
        "test" => r.expect(200, &json!({"checked":10})),
        "health" => {
            let expected = match case {
                "success" | "error" => {
                    json!({"checked":5,"created":1,"disabled":3,"errors":i32::from(case=="error"),"lastSync":"2026-10-01T10:00:00Z","pendingConflicts":i32::from(case=="success"),"skipped":4,"status":if case=="success" {"healthy"} else {"error"},"updated":2})
                }
                "disabled" | "invalid" => {
                    json!({"checked":0,"created":0,"disabled":0,"errors":0,"lastSync":null,"pendingConflicts":0,"skipped":0,"status":"unknown","updated":0})
                }
                _ => return Err("missing AD health contract".into()),
            };
            r.expect(200, &expected)
        }
        "sync" => {
            let (checked, updated, disabled, skipped) = match case {
                "success" => (8, 6, 2, 2),
                "repeat" => (1, 1, 0, 0),
                "incremental" => (2, 2, 0, 0),
                "quarantine" => (4, 1, 0, 3),
                "source-paused" => (0, 0, 0, 1),
                "srv" => (4, 4, 0, 0),
                _ => return Err("missing AD sync result".into()),
            };
            let body = r.json()?;
            let elapsed = body["duration"].as_str().ok_or("missing cycle duration")?;
            let number = ["ns", "µs", "ms", "s"]
                .iter()
                .find_map(|suffix| elapsed.strip_suffix(suffix))
                .ok_or("missing cycle unit")?
                .parse::<f64>()?;
            if !number.is_finite() || number < 0.0 {
                return Err("invalid cycle duration".into());
            }
            r.expect(200,&json!({"checked":checked,"created":0,"disabled":disabled,"duration":elapsed,"errors":0,"skipped":skipped,"updated":updated}))
        }
        _ => Err("AD route missing".into()),
    }
}

pub(super) fn directory(route: &str, case: &str, ops: &[String]) -> Result<(), BoxError> {
    let base = scenarios::BASE;
    let mut expected = Vec::new();
    if matches!(route, "sync" | "test")
        && matches!(
            case,
            "success"
                | "repeat"
                | "srv"
                | "blocked"
                | "incremental"
                | "quarantine"
                | "duplicate"
                | "bad-password"
                | "bad-uac"
                | "search-failure"
        )
    {
        let outcome = if case == "bad-password" {
            "wrong"
        } else {
            "ok"
        };
        expected.push(format!("bind dn=CN=svc,{base} password={outcome}"));
        if case != "bad-password" {
            let cursor = match case {
                "repeat" => 1010,
                "incremental" => 1005,
                _ => 0,
            };
            let attributes="objectGUID,mail,displayName,givenName,sn,sAMAccountName,userPrincipalName,userAccountControl,department,title,manager,telephoneNumber,proxyAddresses,uSNChanged";
            expected.push(format!("search base={base} scope=2 sizeLimit=0 filter=(&(&(objectClass=user)(objectCategory=person))(uSNChanged>={cursor})) attrs={attributes} page=500"));
            if matches!(case, "success" | "srv" | "blocked") {
                expected.push(format!("search base={base} scope=2 sizeLimit=0 filter=(|(distinguishedName=CN=boss,OU=People,{base})) attrs=objectGUID page=0"));
            }
        }
    }
    if expected != ops {
        return Err(format!(
            "AD {route}/{case} expected {} LDAPS operations, observed {} or different parameters",
            expected.len(),
            ops.len()
        )
        .into());
    }
    Ok(())
}

fn guid(n: u8) -> String {
    format!("403020{:02x}-6050-8070-90a0-b0c0d0e0f0{n:02x}", 0x10 + n)
}
fn subject(n: u8) -> Result<(&'static str, &'static str), BoxError> {
    Ok(match n {
        1 => ("alice", "Alice A"),
        2 => ("bob", "Bob Renamed"),
        3 => ("carol", "Carol Directory"),
        4 => ("dave", "Dave"),
        7 => ("postmaster", "Gina Reserved"),
        8 => ("hank", "Hank Disabled"),
        9 => ("judy", "Judy"),
        12 => ("zed", "Zed Newer"),
        14 => ("q1", "Fine"),
        _ => return Err("unknown directory entry".into()),
    })
}

fn provision(
    users: &mut Vec<Value>,
    links: &mut Vec<Value>,
    domain: &str,
    case: &str,
    n: u8,
) -> Result<(), BoxError> {
    let (name, display) = subject(n)?;
    let email = format!("{name}@{domain}");
    let id = guid(n);
    let existing = users.iter_mut().find(|u| u["email"] == email);
    let user = if let Some(user) = existing {
        user
    } else {
        links.push(json!({"user":email,"subject":id,"state":"active","purposes":["provision"]}));
        users.push(json!({"username":name,"email":email,"ad_object_guid":id,"ad_upn":null,
       "sync_source":"ad","enabled":true,"krb5_principal":null,"first_name":null,"last_name":null,"phone":null,
       "department":null,"job_title":null,"manager":null,"local_overrides":{}}));
        users.last_mut().ok_or("missing provisioned user")?
    };
    user["display_name"] = json!(display);
    match name {
        "alice" => {
            user["ad_upn"] = json!(email);
            user["krb5_principal"] = json!(email);
            user["first_name"] = json!("Alice");
            user["last_name"] = json!("A");
            user["department"] = json!("Engineering");
            user["job_title"] = json!("Engineer");
            user["phone"] = json!("+1 555 0001");
            if case != "blocked" {
                user["manager"] = json!(format!("bob@{domain}"));
            }
        }
        "bob" if case != "incremental" => {
            user["first_name"] = json!("Bob");
            user["last_name"] = json!("B");
            user["job_title"] = json!("Director");
            // Local overrides, the phone policy and an existing principal must survive.
            if matches!(case, "srv" | "blocked") {
                user["ad_upn"] = json!("bob.new@CORP.EXAMPLE");
                user["krb5_principal"] = json!("bob.new@CORP.EXAMPLE");
            }
        }
        "dave" | "hank" => user["enabled"] = json!(false),
        _ => {}
    }
    Ok(())
}

fn config_change(config: &mut Value, s: &Scenario, case: &str) -> Result<(), BoxError> {
    if s.expect != 204 && case != "put-srv-failure" {
        return Ok(());
    }
    let fields: serde_json::Map<String, Value> = serde_json::from_str(s.body)?;
    for (k, v) in fields {
        if k == "ad_sync_password_enc" && case == "put-preserve" {
            continue;
        }
        config[k] = v;
    }
    Ok(())
}

fn quarantine(subject: &str, reason: &str) -> Value {
    json!({"object_key":subject,"occurrences":1,"reason":reason})
}

fn sorted(rows: &mut Value) -> Result<(), BoxError> {
    rows.as_array_mut()
        .ok_or("expected rows")?
        .sort_by_cached_key(Value::to_string);
    Ok(())
}

async fn audits(window: &admin::Window<'_>, ids: &[u8], seed: &Seeded) -> Result<(), BoxError> {
    let mut expected = Vec::new();
    for &n in ids {
        let email = format!("{}@{}", subject(n)?.0, seed.domain);
        let row=window.db.query_one("SELECT u.id,m.id FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.domain_id=u.domain_id AND m.email=u.email WHERE u.domain_id=$1 AND u.email=$2",&[&seed.domain_id,&email]).await?;
        let user: i64 = row.get(0);
        let mailbox: i64 = row.get(1);
        let mut event = json!({"action":"account_provision","user_id":null,"target_id":user,"target_type":"user","ip":null,"notes":"ad","before_state":null,"after_state":{"email":email,"guest":false,"sync_source":"ad","domain_id":seed.domain_id,"mailbox_id":mailbox}});
        if n == 4 || n == 8 {
            let after = &window
                .audits
                .get(expected.len())
                .ok_or("missing disable audit")?["after_state"];
            let start = window.timestamp(&after["not_before"]).await?;
            let end = after["expires_at"]
                .as_str()
                .ok_or("missing revocation expiry")?;
            if !window
                .db
                .query_one("SELECT $1::text::timestamptz > clock_timestamp()", &[&end])
                .await?
                .get::<_, bool>(0)
            {
                return Err("invalid session revocation expiry".into());
            }
            event["action"] = json!("revoke_user_sessions");
            event["notes"] = Value::Null;
            event["after_state"] = json!({"user_id":user,"scope":"all","jti":null,"family_id":null,"not_before":start,"expires_at":end});
        }
        expected.push(event);
    }
    window.verify(&expected, &[])
}

async fn sync_effects(
    w: &admin::Window<'_>,
    case: &str,
    seed: &Seeded,
    expected: &mut Value,
    actual: &Value,
) -> Result<(), BoxError> {
    let (applied, provisions, cursor): (&[u8], &[u8], Option<&str>) = match case {
        "success" => (&[1, 2, 3, 4, 8, 9], &[1, 3, 4, 8, 9], Some("1010")),
        "repeat" => (&[9], &[], Some("1010")),
        "incremental" => (&[2, 12], &[12], Some("1009")),
        "quarantine" => (&[14], &[14], Some("1024")),
        "srv" => (&[1, 2, 3, 9], &[1, 2, 3, 9], Some("1010")),
        "blocked" => (&[1, 2, 3, 7, 9], &[1, 2, 3, 7, 9], None),
        _ => return w.verify(&[], &[]),
    };
    let mut users = expected["users"].take();
    let mut links = expected["links"].take();
    for &n in applied {
        provision(
            users.as_array_mut().ok_or("missing users")?,
            links.as_array_mut().ok_or("missing links")?,
            &seed.domain,
            case,
            n,
        )?;
        expected["inbox"]
            .as_array_mut()
            .ok_or("missing inbox")?
            .push(json!({"object_key":guid(n),"state":"applied"}));
    }
    expected["users"] = users;
    expected["links"] = links;
    if case == "blocked" {
        for n in [4, 6, 8] {
            expected["inbox"]
                .as_array_mut()
                .ok_or("missing inbox")?
                .push(json!({"object_key":guid(n),"state":"pending"}));
        }
    }
    if applied.contains(&1) {
        expected["departments"] = json!([{"ldap_ou":"Engineering","path":"Engineering"}]);
    }
    let missing = |name| {
        quarantine(
            &scenarios::dn(name).to_ascii_lowercase(),
            "MISSING_IMMUTABLE_SUBJECT",
        )
    };
    let no_mail = |n| quarantine(&guid(n), "NO_USABLE_MAIL_ATTRIBUTE");
    match case {
        "success" | "blocked" => expected["quarantine"] = json!([missing("ivan"), no_mail(5)]),
        "quarantine" => expected["quarantine"] = json!([missing("q3"), no_mail(15), no_mail(16)]),
        _ => {}
    }
    if let Some(usn) = cursor {
        expected["source"] = json!([{"state":"active","generation":1,"cursor":{"usn":usn}}]);
        let log = expected["sync_log"].as_array_mut().ok_or("no sync log")?;
        let id = actual["sync_log"][log.len()]["details"]["batchId"]
            .as_str()
            .ok_or("missing batch ID")?;
        let batch=w.db.query_one("SELECT encode(b.remote_cursor_digest,'hex') FROM identity_source_batches b JOIN identity_sources s ON s.id=b.source_id WHERE s.source_key='legacy:ad' AND b.batch_id=$1::text::uuid AND b.state='completed' AND b.entry_count=$2 AND b.applied_count=$2 AND b.remote_cursor=s.committed_cursor AND b.remote_cursor_digest=s.committed_cursor_digest", &[&id,&i32::try_from(applied.len())?]).await?;
        let digest: String = batch.get(0);
        log.push(json!({"checked":applied.len(),"created":applied.len(),"updated":0,"disabled":0,"error":null,"skipped":0,"source":"ad","details":{"batchId":id,"cursorDigest":digest,"quarantined":0}}));
    }
    audits(w, provisions, seed).await
}

pub(super) async fn effects(
    route: &str,
    case: &str,
    s: &Scenario,
    seed: &Seeded,
    mut expected: Value,
    mut actual: Value,
    w: &admin::Window<'_>,
) -> Result<(), BoxError> {
    if s.revoked {
        let permission = if route == "health" {
            "users.read|identity.write|access.policy_read|access.policy_write"
        } else {
            "identity.write"
        };
        w.verify(&[admin::denied(s.path, permission)], &[])?;
    } else if route == "sync" {
        sync_effects(w, case, seed, &mut expected, &actual).await?;
    } else {
        if route == "config" {
            config_change(&mut expected["config"], s, case)?;
        }
        w.verify(&[], &[])?;
    }
    let expected_receipts = if route == "config" && (s.expect == 204 || case == "put-srv-failure") {
        1
    } else {
        0
    };
    let count:i64=w.db.query_one("SELECT count(*) FROM rust_operation_receipts WHERE family='F02' AND command='ad_config_set' AND committed_at>=$1::text::timestamptz",&[&w.started]).await?.get(0);
    if count != expected_receipts {
        return Err(format!("expected {expected_receipts} AD config receipts, got {count}").into());
    }
    if expected["config"].take() != actual["config"].take() {
        return Err("AD configuration mismatch".into());
    }
    for k in ["users", "links", "quarantine", "inbox"] {
        sorted(&mut expected[k])?;
        sorted(&mut actual[k])?;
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
