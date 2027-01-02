use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use futures_util::FutureExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::conditional_access::ConditionalAccessRoute;
use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

fn admin_token(user: i64) -> String {
    admin_token_with(user, json!({}))
}
fn admin_token_with(user: i64, extra: Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token_with(user, extra);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

const BASE: &str = "/admin/conditional-access";
fn route(action: &str) -> (&'static str, String) {
    let p = |tail: &str| format!("{BASE}{tail}");
    match action {
        "simulate" => ("POST", p("/simulate")),
        "gate" => ("GET", p("/break-glass")),
        "loc-list" => ("GET", p("/named-locations")),
        "loc-create" => ("POST", p("/named-locations")),
        "loc-update" => ("PUT", p("/named-locations/{id}")),
        "loc-delete" => ("DELETE", p("/named-locations/{id}")),
        "loc-restore" => ("POST", p("/named-locations/{id}/restore")),
        "str-list" => ("GET", p("/auth-strengths-list")),
        "str-create" => ("POST", p("/auth-strengths")),
        "str-update" => ("PUT", p("/auth-strengths/{id}")),
        "str-delete" => ("DELETE", p("/auth-strengths/{id}")),
        "principals" => ("GET", p("/resolve-principals")),
        "bg-get" => ("GET", p("/break-glass")),
        "bg-set" => ("PUT", p("/break-glass")),
        "signin" => ("GET", p("/signin-log")),
        "revoke" => ("POST", p("/sessions/{userId}/revoke")),
        "sessions-log" => ("GET", p("/sessions/log")),
        "tpl-list" => ("GET", p("/templates-list")),
        "tpl-instantiate" => ("POST", p("/templates/{slug}/instantiate")),
        "why" => ("GET", p("/why-lookup")),
        "impact" => ("GET", p("/policies/{id}/impact")),
        "coverage" => ("GET", p("/coverage")),
        "doctor" => ("GET", p("/doctor")),
        "export" => ("GET", p("/export")),
        "import" => ("POST", p("/import")),
        "diff" => ("POST", p("/diff")),
        "risk-list" => ("GET", "/admin/user-risk".into()),
        "risk-reset" => ("POST", "/admin/user-risk/{id}/reset".into()),
        _ => panic!("unknown F03 remaining action {action}"),
    }
}

// Stable IDs identify the seeded locations, policies and sign-ins.
const LOC_A: i64 = 941001; // live, cidr + country, trusted
const LOC_B: i64 = 941002; // live, countries only
const LOC_T: i64 = 941003; // tombstone
const LOC_C: i64 = 941004; // tombstone with LOC_A's name (restore clashes)
const STR_X: i64 = 941011; // custom authentication strength
const POL_A: i64 = 941401; // off, global, allow
const POL_B: i64 = 941402; // report_only, user scope, block (would-block sign-ins)
const POL_D: i64 = 941403; // on, global, allow
const MISSING: i64 = 99999999;

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

const TABLES: [(&str, &str); 6] = [
    (
        "conditional_access_policies",
        "SELECT (to_jsonb(p) - 'enabled')::text FROM conditional_access_policies p ORDER BY id",
    ),
    (
        "named_locations",
        "SELECT to_jsonb(n)::text FROM named_locations n ORDER BY id",
    ),
    (
        "auth_strengths",
        "SELECT to_jsonb(a)::text FROM auth_strengths a ORDER BY id",
    ),
    (
        "system_config",
        "SELECT to_jsonb(s)::text FROM system_config s WHERE key LIKE 'ca\\_%' ORDER BY key",
    ),
    (
        "user_risk",
        "SELECT to_jsonb(r)::text FROM user_risk r ORDER BY user_id",
    ),
    (
        "session_revocations",
        "SELECT to_jsonb(r)::text FROM session_revocations r ORDER BY id",
    ),
];

mod expected;
mod reports;

async fn snapshot(c: &tokio_postgres::Client, devices: bool) -> Result<Value, BoxError> {
    let mut state = json!({});
    for (name, sql) in TABLES {
        state[name] = json!(rows(c, sql).await?);
    }
    if devices {
        for (name,sql) in [
            ("devices","SELECT to_jsonb(d)::text FROM devices d WHERE id IN (946010,946011) ORDER BY id"),
            ("device_auth_nonces","SELECT to_jsonb(n)::text FROM device_auth_nonces n WHERE device_id IN (946010,946011) ORDER BY device_id,nonce"),
            ("user_devices","SELECT to_jsonb(d)::text FROM user_devices d WHERE id=946012"),

 ]{state[name]=json!(rows(c,sql).await?);}
    }
    Ok(state)
}

/// Cases share fixed fixture keys and global windows (audit id, receipts), so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn run(action: &str, case: &str) -> Result<(), BoxError> {
    let label = match (action, case) {
        ("simulate", "signin-foreign") => "foreign",
        ("simulate", "signin-denied") => "denied",
        _ => case,
    };
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("conditional-access-console") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let gate_toggles: String = owner.query_one("SELECT jsonb_object_agg(key,enabled)::text FROM feature_toggles WHERE key IN ('feature.conditional_access','feature.device_lockdown','feature.device_trust_enforcement','feature.token_binding')",&[]).await?.get(0);
    let a = fixture::account(&owner, "ca2-admin").await?;
    let b = fixture::account(&owner, "ca2-other").await?;
    let t = fixture::account(&owner, "ca2-target").await?;
    let email_of = |id: i64| {
        let owner = &owner;
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT email FROM users WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    let (a_email, b_email, t_email) = (
        email_of(a.user).await?,
        email_of(b.user).await?,
        email_of(t.user).await?,
    );
    // Grant shapes: global admin, scoped to the other domain, or no permission.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "signin-grants" => (vec!["access.policy_read"], None),
        "foreign" | "scoped-own" => (
            vec!["access.policy_read", "access.policy_write"],
            Some(b.domain),
        ),
        _ => (vec!["access.policy_read", "access.policy_write"], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("ca2-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    // Everything the routes read or write is set aside so the case sees fixture rows only.
    let aside = |sql: &'static str| {
        let owner = &owner;
        async move {
            Ok::<Vec<String>, BoxError>(
                owner
                    .query(sql, &[])
                    .await?
                    .iter()
                    .map(|r| r.get::<_, String>(0))
                    .collect(),
            )
        }
    };
    let aside_policies =
        aside("SELECT to_jsonb(p)::text FROM conditional_access_policies p ORDER BY id").await?;
    let aside_strengths =
        aside("SELECT to_jsonb(a)::text FROM auth_strengths a WHERE NOT builtin ORDER BY id")
            .await?;
    let aside_locations =
        aside("SELECT to_jsonb(n)::text FROM named_locations n ORDER BY id").await?;
    let aside_revocations =
        aside("SELECT to_jsonb(r)::text FROM session_revocations r ORDER BY id").await?;
    let aside_risk = aside("SELECT to_jsonb(r)::text FROM user_risk r ORDER BY user_id").await?;
    let aside_config =
        aside("SELECT to_jsonb(s)::text FROM system_config s WHERE key IN ('ca_break_glass_user_ids','ca_fail_mode')")
            .await?;
    owner.batch_execute("DELETE FROM conditional_access_policies; DELETE FROM auth_strengths WHERE NOT builtin; DELETE FROM named_locations; DELETE FROM user_risk;").await?;
    owner.batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM session_revocations; COMMIT;").await?;
    for table in [
        "named_locations",
        "auth_strengths",
        "session_revocations",
        "conditional_access_policies",
    ] {
        owner
            .execute(
                &format!("SELECT setval(pg_get_serial_sequence('{table}','id'), 950000, false)"),
                &[],
            )
            .await?;
    }
    // Named locations and strengths.
    let insert_location = "INSERT INTO named_locations(id,name,description,ip_ranges,countries,is_trusted,created_at,updated_at,deleted_at) VALUES($1,$2,$3,$4::text::jsonb,$5::text::jsonb,$6,'2026-10-01T12:00:00Z'::text::timestamptz,'2026-10-01T12:00:00.5Z'::text::timestamptz,$7::text::timestamptz)";
    let none: Option<String> = None;
    let tomb = Some("2026-10-01T12:30:00Z".to_string());
    for (id, name, description, cidrs, countries, trusted, deleted) in [
        (
            LOC_A,
            "ca2-hq",
            "Head <office>",
            r#"["10.0.0.0/8"]"#,
            r#"["US"]"#,
            true,
            &none,
        ),
        (
            LOC_B,
            "ca2-branch",
            "",
            "[]",
            r#"["DE","FR"]"#,
            false,
            &none,
        ),
        (
            LOC_T,
            "ca2-old",
            "Gone",
            r#"["192.0.2.0/24"]"#,
            "[]",
            false,
            &tomb,
        ),
        (LOC_C, "ca2-hq", "Old head", "[]", r#"["CA"]"#, false, &tomb),
    ] {
        owner
            .execute(
                insert_location,
                &[
                    &id,
                    &name,
                    &description,
                    &cidrs,
                    &countries,
                    &trusted,
                    deleted,
                ],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO auth_strengths(id,slug,name,description,requirement,min_acr,builtin,created_at,updated_at) VALUES($1,'ca2-custom','Custom <strength>','d','[[\"password\",\"totp\"]]','aal2',false,'2026-10-01T12:00:00Z','2026-10-01T12:00:00.5Z')",
            &[&STR_X],
        )
        .await?;
    // Policies (for impact, coverage, doctor, export, diff and import).
    let insert_policy = "INSERT INTO conditional_access_policies(id,priority,name,description,enabled,state,scope_type,scope_target,conditions,actions,exclude_users,exclude_groups,created_at,updated_at) VALUES($1,$2,$3,$4,false,$5,$6,$7,$8::text::jsonb,$9::text::jsonb,'[]','[]',now()-$10::text::interval,'2026-10-01T12:00:00.5Z'::text::timestamptz)";
    for (
        id,
        priority,
        name,
        description,
        state,
        scope_type,
        scope_target,
        conditions,
        actions,
        age,
    ) in [
        (
            POL_A,
            9701i32,
            "ca2-alpha",
            "Alpha <policy>",
            "off",
            "global",
            "",
            r#"{"client_type":"imap"}"#,
            r#"{"action":"allow"}"#,
            "1 day",
        ),
        (
            POL_B,
            9702,
            "ca2-beta",
            "",
            "report_only",
            "user",
            "9",
            r#"{"ip_reputation":"critical"}"#,
            r#"{"action":"block"}"#,
            "40 days",
        ),
        (
            POL_D,
            9704,
            "ca2-delta",
            "",
            "on",
            "global",
            "",
            "{}",
            r#"{"action":"allow"}"#,
            "1 day",
        ),
    ] {
        owner
            .execute(
                insert_policy,
                &[
                    &id,
                    &priority,
                    &name,
                    &description,
                    &state,
                    &scope_type,
                    &scope_target,
                    &conditions,
                    &actions,
                    &age,
                ],
            )
            .await?;
    }
    // Sign-in log rows for the trace and impact reads.
    let signin = "INSERT INTO ca_signin_log(id,occurred_at,user_id,source_ip,protocol,client_type,device_fp,country,matched_policy_id,decision,would_decision,report_only,correlation_id,evaluated) OVERRIDING SYSTEM VALUE VALUES($1,now()-$2::text::interval,$3,$4::text::inet,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::text::jsonb)";
    type SignIn<'a> = (
        i64,
        &'a str,
        i64,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<i64>,
        &'a str,
        Option<&'a str>,
        bool,
        Option<&'a str>,
        &'a str,
    );
    let seeded_signins: [SignIn<'_>; 4] = [
        (
            941101,
            "10 minutes",
            a.user,
            Some("203.0.113.7"),
            Some("imap"),
            Some("imap"),
            Some("fp-1"),
            Some("US"),
            Some(POL_B),
            "allow",
            Some("block"),
            true,
            Some("ca2-corr-1"),
            r#"[{"policy_id":941402,"matched":true}]"#,
        ),
        (
            941102,
            "20 minutes",
            t.user,
            Some("198.51.100.9"),
            Some("web"),
            Some("web"),
            None,
            Some("DE"),
            Some(POL_B),
            "allow",
            Some("block"),
            true,
            Some("ca2-corr-2"),
            "[]",
        ),
        (
            941103,
            "30 minutes",
            a.user,
            None,
            None,
            None,
            None,
            None,
            None,
            "allow",
            None,
            false,
            None,
            "[]",
        ),
        (
            941104,
            "40 days",
            a.user,
            Some("203.0.113.8"),
            Some("smtp"),
            Some("smtp"),
            None,
            Some("US"),
            None,
            "block",
            None,
            false,
            Some("ca2-corr-old"),
            "[]",
        ),
    ];
    for (
        id,
        age,
        user,
        ip,
        proto,
        client,
        fp,
        country,
        matched,
        decision,
        would,
        report,
        corr,
        evaluated,
    ) in seeded_signins
    {
        owner
            .execute(
                signin,
                &[
                    &id, &age, &user, &ip, &proto, &client, &fp, &country, &matched, &decision,
                    &would, &report, &corr, &evaluated,
                ],
            )
            .await?;
    }
    // Would-block sign-ins (counted by impact) for BETA, as the policies slice seeds them.
    owner
        .execute(
            "INSERT INTO ca_signin_log(id,user_id,matched_policy_id,decision,would_decision,report_only) OVERRIDING SYSTEM VALUE VALUES(941105,$1,$2,'allow','step_up',true)",
            &[&a.user, &POL_B],
        )
        .await?;
    // Revocation log and user risk.
    for (id, user, scope, jti, reason, by) in [
        (
            941201i64,
            t.user,
            "all",
            None::<&str>,
            "admin_revoke_all",
            Some(a.user),
        ),
        (941202, b.user, "jti", Some("jti-1"), "logout", None),
    ] {
        owner
            .execute(
                "INSERT INTO session_revocations(id,user_id,scope,jti,reason,created_by,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,'2026-10-01T12:00:00Z','2099-01-01T00:00:00Z')",
                &[&id, &user, &scope, &jti, &reason, &by],
            )
            .await?;
    }
    for (user, score, level, signals) in [
        (t.user, 80i16, "high", r#"[{"signal":"spray","weight":50}]"#),
        (b.user, 40, "medium", r#"[{"signal":"geo"}]"#),
        (a.user, 0, "none", "[]"),
    ] {
        owner
            .execute(
                "INSERT INTO user_risk(user_id,score,level,signals,updated_at) VALUES($1,$2,$3,$4::text::jsonb,'2026-10-01T12:00:00.25Z')",
                &[&user, &score, &level, &signals],
            )
            .await?;
    }
    // Break-glass set.
    let bg = json!([a.user, t.user]).to_string();
    owner
        .execute(
            "INSERT INTO system_config(key,value,updated_by) VALUES('ca_break_glass_user_ids',$1::text::jsonb,NULL) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_by=NULL, updated_at='2026-10-01T12:00:00Z'",
            &[&bg],
        )
        .await?;
    owner
        .execute(
            "UPDATE system_config SET updated_at='2026-10-01T12:00:00Z' WHERE key LIKE 'ca\\_%'",
            &[],
        )
        .await?;
    // Label-specific tweaks.
    match (action, label) {
        ("simulate", "signin-override") => {
            owner
                .execute(
                    "UPDATE conditional_access_policies SET scope_target = $2, conditions = $3::text::jsonb WHERE id = $1",
                    &[&POL_B, &b.user.to_string(), &r#"{"client_type":"imap","country_in":["US"]}"#],
                )
                .await?;
        }
        ("bg-get", "empty") => {
            owner
                .execute(
                    "DELETE FROM system_config WHERE key='ca_break_glass_user_ids'",
                    &[],
                )
                .await?;
        }
        ("bg-get", "bad-value") => {
            owner.execute("UPDATE system_config SET value='{\"a\":1}'::jsonb WHERE key='ca_break_glass_user_ids'", &[]).await?;
        }
        ("bg-get", "list-empty") => {
            owner.execute("UPDATE system_config SET value='[]'::jsonb WHERE key='ca_break_glass_user_ids'", &[]).await?;
        }
        ("doctor", "empty") => {
            owner
                .execute("DELETE FROM conditional_access_policies", &[])
                .await?;
        }
        ("coverage", "empty") => {
            owner
                .execute("DELETE FROM conditional_access_policies", &[])
                .await?;
        }
        _ => {}
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    if (action, label) == ("doctor", "ttfp") {
        for (name, at) in [
            ("ca_policy_create", "2025-09-01 10:00:00+00"),
            ("ca_policy_promote", "2025-09-01 10:05:07+00"),
        ] {
            owner
                .execute(
                    "SELECT audit_write($1,$2,'conditional_access_policy',NULL,NULL,NULL,NULL,NULL,'core')",
                    &[&a.user, &name],
                )
                .await?;
            owner
                .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; UPDATE admin_audit_log SET occurred_at='{at}' WHERE id=(SELECT max(id) FROM admin_audit_log); COMMIT;"))
                .await?;
        }
    }
    let receipts = crate::common::operation_receipts(&owner).await?;
    if action == "gate" {
        let enabled: Vec<String> = if label.starts_with("trust-") {
            vec!["feature.device_trust_enforcement".into()]
        } else if label.starts_with("lockdown-") {
            vec![
                "feature.conditional_access".into(),
                "feature.device_lockdown".into(),
            ]
        } else {
            vec!["feature.conditional_access".into()]
        };
        owner.execute("UPDATE feature_toggles SET enabled=(key=ANY($1::text[])) WHERE key IN ('feature.conditional_access','feature.device_lockdown','feature.device_trust_enforcement','feature.token_binding')",&[&enabled]).await?;
        if label.starts_with("cae-dpop") {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
                    &[],
                )
                .await?;
        }
        let bg = if label.ends_with("no-exclude") {
            json!([])
        } else if label.ends_with("break-glass") {
            json!([a.user, t.user])
        } else {
            json!([t.user])
        };
        owner.execute("UPDATE system_config SET value=$1::text::jsonb WHERE key='ca_break_glass_user_ids'",&[&bg.to_string()]).await?;
        owner
            .execute(
                "UPDATE system_config SET value=$1::text::jsonb WHERE key='ca_fail_mode'",
                &[&json!(if label == "cae-fail-open" {
                    "open"
                } else {
                    "closed"
                })
                .to_string()],
            )
            .await?;
        let actions = if matches!(label, "cae-allow" | "cae-notify")
            || label.starts_with("cae-dpop")
            || label.starts_with("cae-sif")
            || label == "cae-revoked"
            || label.starts_with("lockdown-")
        {
            json!({"grants":[{"type":"allow"}]})
        } else if matches!(label, "cae-step-up" | "cae-satisfied") {
            json!({"grants":[{"type":"require_acr","acr":"aal2"}],"reason":"authzgates step up"})
        } else {
            json!({"grants":[{"type":"block"}],"reason":"authzgates block"})
        };
        owner.execute("UPDATE conditional_access_policies SET scope_type='user',scope_target=$2,actions=$3::text::jsonb WHERE id=$1",&[&POL_D,&a.user.to_string(),&actions.to_string()]).await?;
        if label.starts_with("lockdown-") {
            let sealed_fixture = matches!(
                label,
                "lockdown-allow" | "lockdown-external" | "lockdown-invalid" | "lockdown-unapproved"
            );
            for (id, user, fp) in [
                (946010i64, a.user, "authzgates-own"),
                (946011, b.user, "authzgates-other"),
            ] {
                let state = if id == 946010 && label == "lockdown-unapproved" {
                    "enrolled"
                } else {
                    "approved"
                };
                if id == 946010 && sealed_fixture {
                    let sealed = setjoin_config_secret::seal_column(
                        b"authzgates-device-secret",
                        b"console-integration-local-fixture",
                        setjoin_config_secret::CryptoProfile::Standard,
                    )?;
                    owner.execute("INSERT INTO devices(id,user_id,fingerprint,hmac_secret,hmac_secret_enc,hmac_secret_key_id,enroll_state,created_at,updated_at) VALUES($1,$2,$3,NULL,$4,'v1',$5,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')",&[&id,&user,&fp,&sealed,&state]).await?;
                } else {
                    owner.execute("INSERT INTO devices(id,user_id,fingerprint,hmac_secret,enroll_state,created_at,updated_at) VALUES($1,$2,$3,'authzgates-device-secret',$4,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')",&[&id,&user,&fp,&state]).await?;
                }
            }
            if label == "lockdown-revoked" {
                owner.execute("UPDATE devices SET revoked_at='2026-10-01T12:00:00Z',enroll_state='revoked' WHERE id=946010",&[]).await?;
            }
        }
        if label == "trust-revoked" {
            use sha2::Digest;
            let hash = sha2::Sha256::digest(b"authzgates-fingerprint").to_vec();
            owner.execute("INSERT INTO user_devices(id,user_id,device_name,platform,fingerprint_hash,offline_approval,registered_at) VALUES(946012,$1,'Revoked phone','ios',$2,'revoked','2026-10-01T12:00:00Z')",&[&b.user,&hash]).await?;
        }
        if label == "cae-revoked" {
            owner.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,expires_at) VALUES($1,'jti','authzgates-session','authzgates-test',now()+interval '1 hour')",&[&a.user]).await?;
        }
    }
    let result = std::panic::AssertUnwindSafe(async {

        let app = db.app_dsn();
        let exec = setjoin_pg::AppPool::from_dsn(app, 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let rt_worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2).map_err(|e| e.0)?;
        let policy_config = PolicyRuntimeConfig::new(app, db.worker_dsn(), "mailserver")
            .with_direct_dsn(&db.direct)
            .with_device_secret(
                b"console-integration-local-fixture".to_vec(),
                setjoin_config_secret::CryptoProfile::Standard,
            )
            .with_guest_allowlist(Arc::new(
                setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
            ));
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        let runtime = PolicyRuntime::build_with_pools(
            policy_config,
            exec.clone(),
            rt_worker.admin_pool(),
            Arc::new(common::recovery_keys()),
            None,
            shutdown,
        )
        .await?;
        runtime
            .listen_hub()
            .expect("direct DSN configured")
            .wait_connected()
            .await?;
        let adapter = ConditionalAccessRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            worker: Some(worker),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };

        if (action, label) == ("simulate", "signin-grants") {
            signin_grants(&owner, &adapter.tx_factory, a.user, a.domain, role).await?;
        }
        let table = RouteTable::default().with(adapter);
        let table = table.with_policy_gate(
            setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(runtime.policy_gate().clone()),
        );
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let (method, pattern) = route(action);
        // The path value a case targets.
        let target: String = match (action, label) {
            (_, "invalid")
                if matches!(
                    action,
                    "loc-update"
                        | "loc-delete"
                        | "loc-restore"
                        | "str-update"
                        | "str-delete"
                        | "revoke"
                        | "impact"
                        | "risk-reset"
                ) =>
            {
                "bad".into()
            }
            ("loc-update", "missing" | "deleted-target")
            | ("loc-delete", "missing")
            | ("loc-restore", "missing")
            | ("str-update", "missing")
            | ("str-delete", "missing")
            | ("impact", "missing")
            | ("risk-reset", "missing") => {
                if label == "deleted-target" {
                    LOC_T.to_string()
                } else {
                    MISSING.to_string()
                }
            }
            ("loc-update", _) => LOC_B.to_string(),
            ("loc-delete", _) => LOC_A.to_string(),
            ("loc-restore", "conflict") => LOC_C.to_string(),
            ("loc-restore", "live") => LOC_A.to_string(),
            ("loc-restore", _) => LOC_T.to_string(),
            ("str-update" | "str-delete", "builtin") => "1".into(),
            ("str-update" | "str-delete", _) => STR_X.to_string(),
            ("impact", _) => POL_B.to_string(),
            ("revoke", _) => t.user.to_string(),
            ("risk-reset", "scoped-own") => b.user.to_string(),
            ("risk-reset", _) => t.user.to_string(),
            ("tpl-instantiate", "invalid") => "nope".into(),
            ("tpl-instantiate", _) => "mfa-for-admins".into(),
            _ => String::new(),
        };
        let mut path = pattern
            .replace("{id}", &target)
            .replace("{userId}", &target)
            .replace("{slug}", &target);
        let id_a = a.user.to_string();
        let query = match (action, label) {
            ("loc-list", "deleted") => "include_deleted=1".to_string(),
            ("loc-list", "invalid") => "include_deleted=yes".into(),
            ("principals", "success" | "foreign") => format!("users={},{}", a.user, t.user),
            ("principals", "invalid") => format!("users=x,,{id_a}&groups="),
            ("principals", "groups") => "groups=1".into(),
            ("principals", "spaced") => format!("users=%20{id_a}%20,%20,{}", t.user),
            ("signin", "success" | "foreign") => format!("user_id={}", a.user),
            ("signin", "corr") => "correlation_id=ca2-corr-1".into(),
            ("signin", "both") => format!("correlation_id=ca2-corr-2&user_id={}", a.user),
            ("signin", "limit") => format!("user_id={}&limit=1", a.user),
            ("signin", "bad-limit") => format!("user_id={}&limit=0", a.user),
            ("signin", "bad-user") => "user_id=x".into(),
            ("signin", "none-found") => "user_id=99999999".into(),
            ("why", "success" | "foreign") => format!("user={}", a.user),
            ("why", "email") => format!("user={a_email}"),
            ("why", "upper-email") => format!("user={}", a_email.to_uppercase()),
            ("why", "corr") => "correlation_id=ca2-corr-1".into(),
            ("why", "user-corr") => format!("user={}&correlation_id=ca2-corr-1", a.user),
            ("why", "notfound") => "user=99999999".into(),
            ("why", "notfound-email") => "user=nobody@nowhere.test".into(),
            ("why", "invalid") => format!("user={}&since=1h", a.user),
            ("why", "day") => format!("user={}&since=24h", a.user),
            ("why", "month") => format!("user={}&since=30d", a.user),
            ("why", "empty") => format!("user={}", b.user),
            ("impact", "success" | "foreign") => "window=7d".into(),
            ("impact", "day") => "window=24h".into(),
            ("impact", "month") => "window=30d".into(),
            ("impact", "list") => "window=7d&list=blocked_users".into(),
            ("impact", "default-window") => String::new(),
            ("impact", "bad-window") => "window=1h".into(),
            ("impact", "bad-list") => "window=7d&list=everyone".into(),
            ("import", "prune") => "mode=prune".into(),
            ("import", "replace") => "mode=replace".into(),
            ("import", "bad-mode") => "mode=bogus".into(),
            (
                "str-list" | "sessions-log" | "tpl-list" | "coverage" | "doctor" | "export" | "bg-get"
                | "risk-list" | "tpl-instantiate-x",
                "invalid",
            ) => "bogus=%ZZ&limit=x".into(),
            ("risk-list", "limit") => "limit=1".into(),
            ("risk-list", "bad-limit") => "limit=abc".into(),
            _ => String::new(),
        };
        if !query.is_empty() {
            path = format!("{path}?{query}");
        }
        let input = |text: &str| text.to_owned();
        let loc_body = |l: &str| -> String {
            match l {
                    "invalid" | "bad-json" => "{\"name\":".into(),
                    "empty-name" => "{\"name\":\"\"}".into(),
                    "no-arrays" => "{\"name\":\"ca2-bare\"}".into(),
                    "countries-only" => "{\"name\":\"ca2-geo\",\"countries\":[\"JP\"]}".into(),
                    "cidrs-only" => "{\"name\":\"ca2-net\",\"cidrs\":[\"203.0.113.0/24\"]}".into(),
                    "bad-cidr" => "{\"name\":\"ca2-bad\",\"cidrs\":[\"not-a-cidr\"]}".into(),
                    "bare-ip" => "{\"name\":\"ca2-bare-ip\",\"cidrs\":[\"10.1.2.3\"]}".into(),
                    "host-bits" => "{\"name\":\"ca2-bits\",\"cidrs\":[\"10.1.2.3/8\"]}".into(),
                    "bad-type" => "{\"name\":\"ca2-x\",\"is_trusted\":\"yes\"}".into(),
                    "null-elements" => "{\"name\":\"ca2-null\",\"countries\":[null,\"US\"]}".into(),
                    "folded" => "{\"NAME\":\"ca2-folded\",\"Cidrs\":[\"203.0.113.0/24\"],\"IS_TRUSTED\":true,\"extra\":1} trailing".into(),
                    "dup-name" => "{\"name\":\"ca2-hq\",\"countries\":[\"US\"]}".into(),
                    _ => "{\"name\":\"ca2-new\",\"description\":\"made <here> & now\",\"cidrs\":[\"198.51.100.0/24\"],\"countries\":[\"US\",\"CA\"],\"is_trusted\":true}".into(),
                }
        };
        let body:String = match (action,case){
     ("loc-create","bad-element")=>r#"{"name":"one","countries":["US",null]}"#.into(),
     ("loc-update","unknown")=>r#"{"name":"Branch","cidrs":[],"trusted":true}"#.into(),
     ("str-create","unknown")=>r#"{"name":"ok","slug":"example","typo":1}"#.into(),
     ("simulate","unknown")=>r#"{"CLIENT_TYPE":"web"}"#.into(),
     ("diff"|"import","bad-element")=>r#"{"schemaVersion":1,"policies":[null]}"#.into(),

                ("simulate", "invalid") => input("{\"user_id\":\"bad\"}"),
                ("simulate", "from-signin" | "signin-grants" | "signin-foreign" | "signin-denied") => input("{\"from_signin\":941101}"),
                ("simulate", "signin-override") => json!({"from_signin":941101,"user_id":b.user}).to_string(),
                ("simulate", "missing-signin") => input("{\"from_signin\":99999999}"),
                ("simulate", "folded") => input("{\"IP\":\"203.0.113.5\",\"CLIENT_TYPE\":\"web\",\"ignored\":true} trailing"),
                ("simulate", _) => input("{}"),
                ("loc-create" | "loc-update", l) => input(&loc_body(l)),
                ("str-create", l) => match l {
                    "invalid" => input("{\"slug\":"),
                    "no-slug" => input("{\"name\":\"x\"}"),
                    "no-name" => input("{\"slug\":\"x\"}"),
                    "dup" => input("{\"slug\":\"ca2-custom\",\"name\":\"dup\"}"),
                    "raw-null" => input("{\"slug\":\"ca2-null\",\"name\":\"n\",\"combinations\":null}"),
                    "minimal" => input("{\"slug\":\"ca2-min\",\"name\":\"Min\"}"),
                    "bad-type" => input("{\"slug\":\"ca2-x\",\"name\":5}"),
                    "bad-combinations" => input("{\"slug\":\"ca2-odd\",\"name\":\"odd\",\"combinations\":{\"a\":1}}"),
                    "folded" => input("{\"SLUG\":\"ca2-folded\",\"Name\":\"F\",\"MIN_ACR\":\"aal1\"} trailing"),
                    _ => input("{\"slug\":\"ca2-new\",\"name\":\"New <one>\",\"combinations\":[[\"password\",\"totp\"],[\"webauthn\"]],\"min_acr\":\"aal2\"}"),
                },
                ("str-update", l) => match l {
                    "bad-json" => input("{\"slug\":"),
                    "partial" => input("{\"name\":\"only-name\"}"),
                    "raw-null" => input(r#"{"name":"only-name","combinations":null}"#),
                    "empty" => input("{}"),
                    _ => input("{\"slug\":\"ca2-custom\",\"name\":\"Renamed\",\"combinations\":[[\"totp\"]],\"min_acr\":\"aal3\"}"),
                },
                ("bg-set", l) => match l {
                    "invalid" => input("{}"),
                    "empty" => input("[]"),
                    "null" => input("null"),
                    "bad-element" => input("[\"x\"]"),
                    "null-element" =>format!("[null,{}]", a.user),
                    "unknown-user" => input("[99999999]"),
                    _=>format!("[{},{}]", a.user,t.user),
                },
                ("import", l) => match l {
                    "invalid" => input("{\"policies\":"),
                    "bad-version" => input("{\"schemaVersion\":99,\"policies\":[]}"),
                    "bad-shape" => input("[]"),
                    "scalar" => input("5"),
                    "unknown-slug" => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-slug\",\"conditions\":{\"location_slug\":\"nope\"},\"actions\":{\"action\":\"allow\"}}]}"),
                    "bad-document" => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-badgrant\",\"actions\":{\"action\":\"nope\"}}]}"),
                    "update" => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-alpha\",\"priority\":9701,\"conditions\":{\"client_type\":\"web\"},\"actions\":{\"action\":\"allow\"}}]}"),
                    _ => input("{\"schemaVersion\":1,\"generatedBy\":\"test\",\"policies\":[{\"name\":\"ca2-imp\",\"description\":\"imported <x>\",\"priority\":9760,\"scope_type\":\"global\",\"conditions\":{\"client_type\":\"web\"},\"actions\":{\"operator\":\"all\",\"grants\":[{\"type\":\"allow\"}]}}]}"),
                },
                ("diff", l) => match l {
                    "invalid" => input("{\"policies\":"),
                    "bad-type" => input("{\"policies\":\"x\"}"),
                    "bad-priority" => input("{\"policies\":[{\"name\":\"x\",\"priority\":\"high\"}]}"),
                    "bad-version" => input("{\"schemaVersion\":\"one\"}"),
                    "array" => input("[]"),
                    "null" => input("null"),
                    "names-only" => input("{\"policies\":[{\"name\":\"ca2-alpha\"},{\"name\":\"ca2-beta\"},{\"name\":\"ca2-delta\"}]}"),
                    "null-docs" => input("{\"policies\":[{\"name\":\"ca2-alpha\",\"conditions\":null,\"actions\":null},{\"name\":\"ca2-beta\"},{\"name\":\"ca2-delta\"}]}"),
                    "null-component" => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-alpha\",\"conditions\":{ \"client_type\" : \"imap\" },\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-beta\",\"conditions\":{\"ip_reputation\":\"high\"},\"actions\":{\"action\":\"block\"}},{\"name\":\"ca2-delta\",\"conditions\":{},\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-added\"}],\"named_locations\":[],\"auth_strengths\":null}"),
    "settings" => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-alpha\",\"conditions\":{ \"client_type\" : \"imap\" },\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-beta\",\"conditions\":{\"ip_reputation\":\"high\"},\"actions\":{\"action\":\"block\"}},{\"name\":\"ca2-delta\",\"conditions\":{},\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-added\"}],\"named_locations\":[{\"name\":\"Network\"}],\"auth_strengths\":[{\"name\":\"MFA\"}]}"),
    _ => input("{\"schemaVersion\":1,\"policies\":[{\"name\":\"ca2-alpha\",\"conditions\":{ \"client_type\" : \"imap\" },\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-beta\",\"conditions\":{\"ip_reputation\":\"high\"},\"actions\":{\"action\":\"block\"}},{\"name\":\"ca2-delta\",\"conditions\":{},\"actions\":{\"action\":\"allow\"}},{\"name\":\"ca2-added\"}],\"named_locations\":[],\"auth_strengths\":[]}"),
                },
                _ => String::new(),
            };
        let mut extra = json!({});
        let mut proof_headers = vec![];
        let mut fixed_token: Option<String> = None;
        if action == "gate" {
            extra["jti"] = json!("authzgates-session");
            if label.starts_with("trust-") && label != "trust-missing" {
                extra["device"] = json!({"id":"authzgates-fingerprint","trust_tier":if label=="trust-quarantine"{"quarantined"}else{"compliant"},"wipe_requested":label=="trust-wipe"});
            }
            if matches!(label, "cae-step-up" | "cae-satisfied") {
                extra["acr"] = json!(if label == "cae-satisfied" {
                    "aal2"
                } else {
                    "aal1"
                });
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            if label.starts_with("cae-sif") {
                extra["sif"] = json!(60);
                extra["auth_time"] = json!(if label == "cae-sif-expired" {
                    now - 3600
                } else {
                    now
                });
            }
            if label.starts_with("cae-dpop") {
                // Owner-approved security fix 2026-11-05 (#499): the runtime verifier binds the
                // proof to the access token (`ath`), so the proof is built for this exact token.
                let (jkt, _) = dpop_proof(now, "");
                extra["cnf"] = json!({"jkt":jkt});
                if label != "cae-dpop-missing" {
                    let bound = admin_token_with(a.user, extra.clone());
                    proof_headers.push(("dpop".to_owned(), dpop_proof(now, &bound).1));
                    fixed_token = Some(bound);
                }
            }
            if label.starts_with("lockdown-")
                && !matches!(
                    label,
                    "lockdown-deny" | "lockdown-no-exclude" | "lockdown-break-glass"
                )
            {
                // #281 item 7: device HMAC verification signs the external /api request URI.
                proof_headers = device_headers(
                    if label == "lockdown-foreign" {
                        946011
                    } else {
                        946010
                    },
                    now,
                    format!("/api{path}"),
                    label,
                );
            }
        }
        let request = |method: &'static str, path: &str, body: String| {
            let uri = format!("/api{path}");
            let token = fixed_token.clone().unwrap_or_else(|| {
                if action == "gate" {
                    admin_token_with(a.user, extra.clone())
                } else {
                    admin_token(a.user)
                }
            });
            let proof_headers = proof_headers.clone();
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                for (key, value) in proof_headers {
                    request = request.header(key, value);
                }
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let send = |body| request(method, &path, body);
        let f = reports::Fixture {
            a: a.user,
            b: b.user,
            t: t.user,
            admin: &a_email,
            other: &b_email,
            target: &t_email,
        };
        if action == "gate" && matches!(label, "cae-notify" | "cae-dpop-replay") {
            let warm = admin::Reply::read(send(body.clone()).await?).await?;
            warm.expect(200, &f.admins("gate", label))?;
            if label == "cae-notify" {
                owner.execute("UPDATE conditional_access_policies SET actions='{\"grants\":[{\"type\":\"block\"}],\"reason\":\"authzgates block\"}' WHERE id=$1",&[&POL_D]).await?;
                owner
                    .execute("SELECT pg_notify('conditional_access','{}')", &[])
                    .await?;
            }
        }

        for second in [false, true]
            .into_iter()
            .take(if label == "repeat" { 2 } else { 1 })
        {
            let window = admin::Window::open(&db, &owner).await?;
            let mut before = snapshot(&owner, action == "gate").await?;
            let mut changes = db.listen("conditional_access").await?;
            let mut revoked = db.listen("session_revoke").await?;
            let failure = expected::failure(action, label, second);
            let read = if failure.is_none() && expected::is_read(action) {
                Some(f.read(&owner, action, label, &before).await?)
            } else {
                None
            };
            let fault = action == "gate" && matches!(label, "cae-fail-open" | "cae-fail-closed");
            if fault {
                owner
                    .batch_execute(
                        "ALTER VIEW public.ca_runtime_policies RENAME TO authzgates_policies_missing",
                    )
                    .await?;
            }
            let sent = std::panic::AssertUnwindSafe(send(body.clone()))
                .catch_unwind()
                .await;
            if fault {
                owner
                    .batch_execute(
                        "ALTER VIEW public.authzgates_policies_missing RENAME TO ca_runtime_policies",
                    )
                    .await?;
            }
            let mut response = sent.map_err(|_| "HTTP send panicked")??;
            if action == "gate" && label == "cae-notify" {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while response.status().as_u16() != 403 && std::time::Instant::now() < deadline {
                    let _ = common::body_bytes(response).await;
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    response = send(body.clone()).await?;
                }
                if response.status().as_u16() != 403 {
                    return Err("conditional_access NOTIFY did not invalidate the live cache within 5 s (TTL is 30 s)".into());
                }
            }

            let response = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let after = snapshot(&owner, action == "gate").await?;
            let mut evidence = expected::Evidence::default();
            if let Some(v) = failure {
                let extras: &[(&str, &str)] =
                    if action == "gate" && matches!(label, "cae-sif-expired" | "cae-step-up") {
                        &[("www-authenticate", "reauth")]
                    } else {
                        &[]
                    };
                let status = v["status"].as_u64().ok_or("problem status")?.try_into()?;
                response.with_headers(status, &v, extras)?;
                if label == "denied" {
                    let permission = if expected::is_read(action) {
                        "access.policy_read"
                    } else {
                        "access.policy_write"
                    };
                    evidence.audits.push(admin::denied(
                        path.split('?').next().ok_or("route")?,
                        permission,
                    ));
                }
            } else if let Some(v) = read {
                response.expect(200, &v)?;
            } else {
                let mut tx = expected::Change {
                    f: &f,
                    window: &window,
                    rows: &mut before,
                    after: &after,
                    evidence: &mut evidence,
                };
                let (status, v) = tx.apply(action, label, second).await?;
                response.expect(status, &v)?;

                // The editors receive an ID or 204 and then read the list. Check the
                // complete public row shape against the independently expected change.
                let refresh = match action {
                    "loc-create" | "loc-update" | "loc-delete" | "loc-restore" => {
                        Some(("loc-list", "deleted", "/admin/conditional-access/named-locations?include_deleted=1"))
                    }
                    "str-create" | "str-update" | "str-delete" => {
                        Some(("str-list", "success", "/admin/conditional-access/auth-strengths-list"))
                    }
                    _ => None,
                };
                if let Some((list, kind, path)) = refresh {
                    let expected = f.read(&owner, list, kind, &before).await?;
                    let reply = request("GET", path, String::new()).await?;
                    admin::Reply::read(reply).await?.expect(200, &expected)?;
                }
            }
            if action == "gate" {
                check_envelopes(&before)?;
                check_envelopes(&after)?;
                expected::device_events(label, &mut before, &after, &window).await?;
            }
            check::same("console state", &before, &after)?;
            window.verify(&evidence.audits, &[])?;
            evidence
                .check(
                    &window,
                    changes.drain(&owner).await?,
                    revoked.drain(&owner).await?,
                )
                .await?;
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err(format!("invalid host metrics {metrics}").into());
        }
        server.abort();
        runtime.shutdown().await;
        Ok::<_, BoxError>(())
    }).catch_unwind().await.unwrap_or_else(|_| Err("console test panicked".into()));
    owner
        .execute("DELETE FROM user_devices WHERE id=946012", &[])
        .await?;
    owner
        .execute("DELETE FROM devices WHERE id IN (946010,946011)", &[])
        .await?;
    owner.execute("UPDATE feature_toggles ft SET enabled=(j.value::text)::boolean FROM jsonb_each($1::text::jsonb) j WHERE ft.key=j.key",&[&gate_toggles]).await?;
    // Cleanup runs on every path and touches only this case's rows.
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    owner.batch_execute("DELETE FROM conditional_access_policies; DELETE FROM auth_strengths WHERE NOT builtin; DELETE FROM named_locations; DELETE FROM user_risk;").await?;
    owner.batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM session_revocations; COMMIT;").await?;
    for (table, rows) in [
        ("conditional_access_policies", &aside_policies),
        ("auth_strengths", &aside_strengths),
        ("named_locations", &aside_locations),
        ("session_revocations", &aside_revocations),
        ("user_risk", &aside_risk),
    ] {
        for row in rows {
            owner
                .execute(
                    &format!("INSERT INTO {table} SELECT * FROM jsonb_populate_record(null::{table}, $1::text::jsonb)"),
                    &[row],
                )
                .await?;
        }
    }
    owner
        .execute(
            "DELETE FROM system_config WHERE key IN ('ca_break_glass_user_ids','ca_fail_mode')",
            &[],
        )
        .await?;
    for row in &aside_config {
        owner
            .execute(
                "INSERT INTO system_config SELECT * FROM jsonb_populate_record(null::system_config, $1::text::jsonb)",
                &[row],
            )
            .await?;
    }
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner.batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM ca_signin_log WHERE id BETWEEN 941101 AND 941199 OR matched_policy_id=941402; COMMIT;").await?;
    for account in [&a, &b, &t] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

// #467 requires current organization-wide reach even after dispatch minted a proof.
async fn signin_grants(
    owner: &tokio_postgres::Client,
    factory: &setjoin_authz::principals::TxFactory,
    actor: i64,
    domain: i64,
    role: i64,
) -> Result<(), BoxError> {
    use setjoin_conditional_access::console::{simulation_signin, SimulationSigninError};

    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", "mail.test".parse()?);
    headers.insert("origin", "http://mail.test".parse()?);
    headers.insert(
        "authorization",
        format!("Bearer {}", admin_token(actor)).parse()?,
    );
    let auth = setjoin_authz::authorize_request(
        factory.app_pool(),
        &common::recovery_keys(),
        "mailserver",
        &headers,
        "http",
    )
    .await
    .ok_or("verified administrator")?;
    let proof = factory
        .mint_admin_from_authorized(&auth, "127.0.0.1")
        .await?
        .require_permission("access.policy_read")?;
    let event = simulation_signin(factory, &proof, 941101).await.unwrap();
    assert_eq!(event.user_id, actor);
    assert_eq!(event.source_ip, "203.0.113.7");
    assert_eq!(event.protocol, "imap");
    assert_eq!(event.client_type, "imap");
    assert_eq!(event.country, "US");

    owner
        .execute(
            "UPDATE admin_role_groups SET permissions = ARRAY['access.policy_write'] WHERE id = $1",
            &[&role],
        )
        .await?;
    let empty = simulation_signin(factory, &proof, 941103).await.unwrap();
    assert_eq!(empty.user_id, actor);
    assert_eq!(empty.source_ip, "");
    assert_eq!(empty.protocol, "");
    assert_eq!(empty.client_type, "");
    assert_eq!(empty.country, "");

    for (scope, permission) in [(Some(domain), "access.policy_read"), (None, "users.read")] {
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope = $2, permissions = ARRAY[$3::text] WHERE id = $1",
                &[&role, &scope, &permission],
            )
            .await?;
        for target in [941101, MISSING] {
            assert!(matches!(
                simulation_signin(factory, &proof, target).await,
                Err(SimulationSigninError::Forbidden)
            ));
        }
    }
    owner
        .execute(
            "UPDATE admin_role_groups SET permissions = ARRAY['access.policy_read'] WHERE id = $1",
            &[&role],
        )
        .await?;
    Ok(())
}

fn check_envelopes(value: &Value) -> Result<(), BoxError> {
    match value {
        Value::Object(map) => {
            if let Some(encoded) = map.get("hmac_secret_enc").and_then(Value::as_str) {
                let encoded = encoded.strip_prefix("\\x").ok_or("bytea device envelope")?;
                let bytes: Vec<u8> = (0..encoded.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16))
                    .collect::<Result<_, _>>()?;
                let plain = setjoin_config_secret::open_column(
                    &bytes,
                    b"console-integration-local-fixture",
                )
                .map_err(|_| "device envelope authentication failed")?;
                if plain != b"authzgates-device-secret" || map["hmac_secret_key_id"] != "v1" {
                    return Err("device envelope plaintext/key version changed".into());
                }
            }
            for value in map.values() {
                check_envelopes(value)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_envelopes(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn device_headers(id: i64, now: i64, uri: String, label: &str) -> Vec<(String, String)> {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let ts = now.to_string();
    let hash = format!("{:x}", Sha256::digest(b""));
    let nonce = format!("authzgates-{label}");
    let challenge = format!("{id}:{ts}:GET:{uri}:{hash}:{nonce}");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"authzgates-device-secret").unwrap();
    mac.update(challenge.as_bytes());
    let signature = if label == "lockdown-invalid" {
        "00".repeat(32)
    } else {
        format!("{:x}", mac.finalize().into_bytes())
    };
    vec![
        ("x-device-id".into(), id.to_string()),
        ("x-device-timestamp".into(), ts),
        ("x-device-body-sha256".into(), hash),
        ("x-device-nonce".into(), nonce),
        ("x-device-hmac".into(), signature),
    ]
}
fn dpop_proof(now: i64, access_token: &str) -> (String, String) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as URL, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    use sha2::Digest;
    let doc: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/jmap/test-jwks.json"
    ))
    .unwrap();
    let jwk = &doc["keys"][0];
    let jkt = setjoin_authz::dpop::thumbprint(jwk).unwrap();
    let h = URL.encode(json!({"alg":"ES256","typ":"dpop+jwt","jwk":jwk}).to_string());
    let p=URL.encode(json!({"htm":"GET","htu":"https://mail.test/api/admin/conditional-access/break-glass","iat":now,"jti":"authzgates-dpop-proof","ath":URL.encode(sha2::Sha256::digest(access_token.as_bytes()))}).to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let sig: p256::ecdsa::Signature = key.sign(format!("{h}.{p}").as_bytes());
    (jkt, format!("{h}.{p}.{}", URL.encode(sig.to_bytes())))
}
