#![forbid(unsafe_code)]

use futures_util::FutureExt;
use reqwest::header::HeaderMap;
use setjoin_authz::clientip::{apply, resolve, TrustedProxies};
use setjoin_pg::AppPool;
use setjoin_threat::{
    stored_fingerprint,
    url_detonation_quota_guard::{Denial, TenantPolicy, UrlDetonationQuotaGuard},
    Config, ConnectionMeta, Gate, ThreatAction, ThreatGate, WorkerPools,
};
use std::{panic::AssertUnwindSafe, time::Duration};

#[test]
fn failed_dispatches_charge_individual_rolling_window_slots() {
    let mut guard = UrlDetonationQuotaGuard::default();
    let policy = TenantPolicy {
        tenant_id: 1,
        max_per_day: 2,
        max_redirects: 0,
        timeout_ms: 500,
    };
    let url = "https://links.example.com/check";
    let mut first = guard.admit(policy, url, 0).unwrap();
    assert_eq!(guard.dispatch(&mut first, &[], 0), Err(Denial::UnsafeDns));
    guard.admit(policy, url, 10).unwrap().timeout();
    const DAY: i64 = 86_400_000;
    for now in [10, DAY - 1] {
        assert_eq!(
            guard.admit(policy, url, now).err(),
            Some(Denial::QuotaExceeded)
        );
    }
    assert_eq!(
        guard.admit(policy, url, 10).err(),
        Some(Denial::InvalidTime)
    );
    guard.admit(policy, url, DAY).unwrap();
    assert_eq!(
        guard.admit(policy, url, DAY + 9).err(),
        Some(Denial::QuotaExceeded)
    );
    guard.admit(policy, url, DAY + 10).unwrap();
}

#[test]
fn forwarded_identity_requires_a_trusted_peer_and_valid_final_hop() {
    let peer = "192.0.2.217".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "198.51.100.23".parse().unwrap());
    headers.append(
        "x-forwarded-for",
        "198.51.100.24, 203.0.113.42".parse().unwrap(),
    );
    headers.insert("forwarded", "for=198.51.100.25".parse().unwrap());
    headers.insert("x-real-ip", "198.51.100.26".parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    let direct = resolve(peer, &headers, &TrustedProxies::default());
    assert_eq!(direct.client_ip, peer);
    assert_eq!(direct.proto, "http");

    let trusted = TrustedProxies::parse("192.0.2.217").unwrap();
    let proxied = resolve(peer, &headers, &trusted);
    assert_eq!(proxied.client_ip.to_string(), "203.0.113.42");
    assert_eq!(
        stored_fingerprint("Browser", &proxied.client_ip.to_string()),
        "Browser|203.0.113.0"
    );
    headers.append(
        "x-forwarded-for",
        "198.51.100.27, malformed".parse().unwrap(),
    );
    assert_eq!(resolve(peer, &headers, &trusted).client_ip, peer);

    apply(&mut headers, &direct);
    assert_eq!(headers.get_all("x-forwarded-for").iter().count(), 1);
    assert_eq!(headers["x-forwarded-for"], "192.0.2.217");
    assert_eq!(headers["x-forwarded-proto"], "http");
    assert!(!headers.contains_key("forwarded"));
    assert!(!headers.contains_key("x-real-ip"));
}

#[test]
fn oversized_user_agent_cannot_displace_the_masked_peer() {
    let prefix = "a".repeat(511);
    let agent = format!("{prefix}é|198.51.100.0");
    assert_eq!(
        stored_fingerprint(&agent, "203.0.113.42"),
        format!("{prefix}|203.0.113.0")
    );
}

#[test]
fn invalid_rate_and_lockout_settings_refuse_startup() {
    for (key, max) in [
        ("THREAT_RATE_LIMIT_PER_MIN", 1_000_000),
        ("THREAT_SPRAY_WINDOW_SECS", 2_592_000),
        ("THREAT_SPRAY_LOCKOUT_MINS", 43_200),
    ] {
        let parse =
            |value: i32| Config::from_lookup(&|env, _| (env == key).then(|| value.to_string()));
        for invalid in [-1, 0, max + 1] {
            assert_eq!(parse(invalid).err(), Some(format!("invalid {key}")));
        }
        for valid in [1, max] {
            let config = parse(valid).unwrap();
            let actual = match key {
                "THREAT_RATE_LIMIT_PER_MIN" => config.rate_limit_per_min,
                "THREAT_SPRAY_WINDOW_SECS" => config.spray_window_secs,
                _ => config.spray_lockout_mins,
            };
            assert_eq!(actual, valid);
        }
    }
}

async fn assert_decision(gate: &Gate, meta: &ConnectionMeta, action: ThreatAction, reason: &str) {
    let decision = gate.decide(meta, true).await;
    assert_eq!(
        (decision.action, decision.reason.as_str()),
        (action, reason)
    );
}

#[tokio::test]
async fn http_ip_lockout_precedes_rate_charging_and_errors_deny_admission() {
    let [Some(fixture_dsn), Some(app_dsn), Some(worker_dsn)] =
        ["TEST_DB_DSN", "DB_APP_DSN", "DB_WORKER_DSN"]
            .map(|key| std::env::var(key).ok().filter(|s| !s.trim().is_empty()))
    else {
        if matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")) {
            panic!("TEST_DB_DSN, DB_APP_DSN and DB_WORKER_DSN required for threat gate tests");
        }
        std::io::Write::write_all(
            &mut std::io::stderr(),
            b"CONFORMANCE-SKIP (reason=no-db case=threat_rate_edge_e2e) missing fixture, app or worker DSN\n",
        )
        .unwrap();
        return;
    };
    for (dsn, role) in [(&app_dsn, "setjoin_app"), (&worker_dsn, "setjoin_worker")] {
        let (client, connection) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        let row = client
            .query_one(
                "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), role);
        assert!(!row.get::<_, bool>(1));
        assert_eq!(row.get::<_, bool>(2), role == "setjoin_worker");
    }
    let (mut db, connection) = tokio_postgres::connect(&fixture_dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut config = Config {
        rate_limit_per_min: 2,
        ..Config::default()
    };
    for feature in [
        "threat_feed",
        "geo_block",
        "spray_detect",
        "conditional_access",
    ] {
        config.overrides.insert(format!("feature.{feature}"), false);
    }
    config.overrides.insert("feature.rate_limit".into(), true);
    let gate = Gate::load(
        AppPool::from_dsn(&app_dsn, 2).unwrap(),
        WorkerPools::from_dsn(&worker_dsn).unwrap(),
        config,
        None,
    )
    .await
    .unwrap();
    let meta = ConnectionMeta {
        protocol: "http".into(),
        source_ip: "192.0.2.217".into(),
        ..Default::default()
    };
    let lock = format!("ip:{}", meta.source_ip);
    let rate = format!("auth:http:{}", meta.source_ip);
    // Reserve only unused fixture keys in the disposable database.
    let setup = db.transaction().await.unwrap();
    setup
        .execute(
            "INSERT INTO rate_limit_counters(key, count) VALUES ($1, 0)",
            &[&rate],
        )
        .await
        .unwrap();
    setup
        .execute(
            "INSERT INTO auth_lockouts(lockout_key, locked_until, escalation_level)
             VALUES ($1, now() + interval '5 minutes', 1)",
            &[&lock],
        )
        .await
        .unwrap();
    setup.commit().await.unwrap();

    let result = AssertUnwindSafe(check_admission(&gate, &db, meta, &lock, &rate))
        .catch_unwind()
        .await;
    db.execute("DELETE FROM auth_lockouts WHERE lockout_key = $1", &[&lock])
        .await
        .unwrap();
    db.execute("DELETE FROM rate_limit_counters WHERE key = $1", &[&rate])
        .await
        .unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

async fn check_admission(
    gate: &Gate,
    db: &tokio_postgres::Client,
    mut meta: ConnectionMeta,
    lock: &str,
    rate: &str,
) {
    assert_decision(gate, &meta, ThreatAction::Reject, "lockout").await;
    assert_eq!(
        gate.check_account_lockout(&meta).await,
        (ThreatAction::Reject, Duration::from_secs(15))
    );
    db.query_one("SELECT lockout_arm($1, 0)", &[&lock])
        .await
        .unwrap();
    assert_eq!(
        gate.check_account_lockout(&meta).await,
        (ThreatAction::Allow, Duration::ZERO)
    );
    assert_decision(gate, &meta, ThreatAction::Allow, "").await;
    meta.user_agent = "Browser/2".into();
    assert_decision(gate, &meta, ThreatAction::Allow, "").await;
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.23".parse().unwrap());
    meta.source_ip = resolve(
        meta.source_ip.parse().unwrap(),
        &headers,
        &TrustedProxies::default(),
    )
    .client_ip
    .to_string();
    assert_decision(gate, &meta, ThreatAction::RateLimited, "rate_limited").await;

    // A raw forwarding chain cannot be used as a resolved peer address.
    for raw in ["198.51.100.23, 192.0.2.217", "for=198.51.100.23"] {
        let invalid = ConnectionMeta {
            source_ip: raw.into(),
            ..meta.clone()
        };
        assert_decision(gate, &invalid, ThreatAction::Reject, "ip_rules_unavailable").await;
    }

    let aged = db
        .execute(
            "UPDATE rate_limit_counters SET window_start = now() - interval '61 seconds'
         WHERE key = $1 AND count = 3",
            &[&rate],
        )
        .await
        .unwrap();
    assert_eq!(
        aged, 1,
        "only the three unlocked requests should be charged"
    );
    assert_decision(gate, &meta, ThreatAction::Allow, "").await;
    let row = db
        .query_one(
            "SELECT count FROM rate_limit_counters WHERE key = $1",
            &[&rate],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i32>(0), 1);
    // Force a real integer overflow on the next counter increment.
    db.execute(
        "UPDATE rate_limit_counters SET count = $2 WHERE key = $1",
        &[&rate, &i32::MAX],
    )
    .await
    .unwrap();
    assert_decision(gate, &meta, ThreatAction::Reject, "rate_limit_unavailable").await;
}
