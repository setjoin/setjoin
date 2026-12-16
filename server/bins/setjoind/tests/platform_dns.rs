//! Live platform dns contracts through the HTTP host and PostgreSQL.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::terms::run($action, $kind).await
        }
    };
}

case!(records_success, "dns-records", "success");
case!(records_denied, "dns-records", "denied");
case!(records_scoped_other, "dns-records", "scoped-other");
case!(records_scoped_own, "dns-records", "scoped-own");
case!(records_no_selector, "dns-records", "no-selector");
case!(records_multi_selector, "dns-records", "multi-selector");
case!(records_missing_domain, "dns-records", "missing-domain");
case!(records_empty_domain, "dns-records", "empty-domain");
case!(records_blank_domain, "dns-records", "blank-domain");
case!(records_padded_domain, "dns-records", "padded-domain");
case!(records_uppercase_domain, "dns-records", "uppercase-domain");
case!(records_escaped_domain, "dns-records", "escaped-domain");
case!(records_repeated_domain, "dns-records", "repeated-domain");
case!(records_gateway_host, "dns-records", "gateway-host");
case!(
    records_gateway_host_empty,
    "dns-records",
    "gateway-host-empty"
);
case!(
    records_gateway_host_plain,
    "dns-records",
    "gateway-host-plain"
);

case!(verify_success, "dns-verify", "success");
case!(verify_denied, "dns-verify", "denied");
case!(verify_scoped_other, "dns-verify", "scoped-other");
case!(verify_scoped_own, "dns-verify", "scoped-own");
case!(verify_no_selector, "dns-verify", "no-selector");
case!(verify_multi_selector, "dns-verify", "multi-selector");
case!(verify_missing_domain, "dns-verify", "missing-domain");
case!(verify_empty_domain, "dns-verify", "empty-domain");
case!(verify_blank_domain, "dns-verify", "blank-domain");
case!(verify_padded_domain, "dns-verify", "padded-domain");
case!(verify_uppercase_domain, "dns-verify", "uppercase-domain");
case!(verify_escaped_domain, "dns-verify", "escaped-domain");
case!(verify_repeated_domain, "dns-verify", "repeated-domain");
case!(verify_gateway_host, "dns-verify", "gateway-host");
case!(
    verify_gateway_host_empty,
    "dns-verify",
    "gateway-host-empty"
);
case!(
    verify_gateway_host_plain,
    "dns-verify",
    "gateway-host-plain"
);
case!(verify_mx_only, "dns-verify", "mx-only");
case!(verify_nxdomain, "dns-verify", "nxdomain");
case!(verify_nodata, "dns-verify", "nodata");
case!(verify_servfail, "dns-verify", "servfail");
case!(verify_weak_records, "dns-verify", "weak-records");
case!(verify_mx_order, "dns-verify", "mx-order");
case!(verify_dkim_missing, "dns-verify", "dkim-missing");
case!(verify_invalid_name, "dns-verify", "invalid-name");
case!(verify_underscore_name, "dns-verify", "underscore-name");
case!(verify_numeric_name, "dns-verify", "numeric-name");
case!(verify_long_label, "dns-verify", "long-label");

/// #243 / #303 item 3: `GET /admin/dns/records` and `GET /admin/dns/verify` must query
/// `domain_signing_keys` via `domain_id` joined to `domains` (active keys only) so DKIM
/// selectors are actually listed and verified against DNS instead of silently failing.
#[tokio::test]
async fn dkim_selectors_listed_and_verified_from_domain_signing_keys(
) -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_admin_adapters::platform_terms::PlatformTermsRoute;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoind::RouteTable;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    let _serial = platform_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("dns-dkim-selectors-243") else {
        return Err("dedicated test database required".into());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "dns243-admin").await?;
    let role = format!("dns243-role-{}", admin.user);
    let perms = vec!["domains.read"];
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &perms],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&admin.user, &role],
        )
        .await?;

    // Ephemeral unprivileged UDP fake DNS zone server for dkim-243.test.
    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name
            .trim_end_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
        {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }
    fn mx_rr(pref: u16, host: &str) -> (u16, Vec<u8>) {
        let mut data = pref.to_be_bytes().to_vec();
        data.extend(encode_name(host));
        (15, data)
    }
    fn txt_rr(text: &str) -> (u16, Vec<u8>) {
        let mut data = vec![text.len() as u8];
        data.extend_from_slice(text.as_bytes());
        (16, data)
    }
    let mut zone: HashMap<String, Vec<(u16, Vec<u8>)>> = HashMap::new();
    zone.entry("dkim-243.test".into())
        .or_default()
        .push(mx_rr(10, "mail.dkim-243.test."));
    zone.entry("dkim-243.test".into())
        .or_default()
        .push(txt_rr("v=spf1 mx ~all"));
    zone.entry("_dmarc.dkim-243.test".into())
        .or_default()
        .push(txt_rr("v=DMARC1; p=quarantine"));
    zone.entry("sel2._domainkey.dkim-243.test".into())
        .or_default()
        .push(txt_rr("v=DKIM1; k=rsa; p=MIIBIjANBgkq"));

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let dns_addr = udp.local_addr()?;
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let pkt = &buf[..n];
            if pkt.len() < 12 {
                continue;
            }
            let (mut at, mut qname) = (12usize, String::new());
            while let Some(&len) = pkt.get(at) {
                at += 1;
                if len == 0 {
                    break;
                }
                qname
                    .push_str(&String::from_utf8_lossy(&pkt[at..at + len as usize]).to_lowercase());
                qname.push('.');
                at += len as usize;
            }
            let qname = qname.trim_end_matches('.').to_owned();
            let qtype = u16::from_be_bytes([pkt[at], pkt[at + 1]]);
            let question = &pkt[12..at + 4];
            let answers: Vec<&(u16, Vec<u8>)> = zone
                .get(&qname)
                .map(|rs| rs.iter().filter(|r| r.0 == qtype).collect())
                .unwrap_or_default();
            let rcode = if zone.contains_key(&qname) { 0u8 } else { 3u8 };
            let mut out = vec![pkt[0], pkt[1], 0x84 | (pkt[2] & 1), rcode];
            out.extend_from_slice(&[0, 1]);
            out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(question);
            for (kind, data) in answers {
                out.extend_from_slice(&[0xC0, 0x0C]);
                out.extend_from_slice(&kind.to_be_bytes());
                out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
            let _ = udp.send_to(&out, peer).await;
        }
    });

    let result: Result<(), common::BoxError> = async {
        owner
            .batch_execute("DELETE FROM domains WHERE name = 'dkim-243.test'")
            .await?;
        let domain_id: i64 = owner
            .query_one(
                "INSERT INTO domains(name,is_local,is_primary,dmarc_policy,mta_sts_policy) \
                 VALUES ('dkim-243.test',true,false,'quarantine','none') RETURNING id",
                &[],
            )
            .await?
            .get(0);
        owner
            .execute(
                "INSERT INTO domain_signing_keys(domain_id,selector,public_key_pem,private_key_pem,active,created_at) VALUES \
                 ($1,'sel1','pub1','priv1',true,'2026-10-01 10:00:00+00'), \
                 ($1,'sel2','pub2','priv2',true,'2026-10-02 10:00:00+00'), \
                 ($1,'retired','pub3','priv3',false,'2026-10-03 10:00:00+00')",
                &[&domain_id],
            )
            .await?;

        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 4)?;
        let route =
            PlatformTermsRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_worker(worker)
                .with_resolver(setjoin_platform::dns::Resolver::Server(dns_addr));
        let upstream = common::fake_upstream(|_| async {
            hyper::Response::builder()
                .status(502)
                .body(common::full("unexpected proxy"))
                .unwrap()
        })
        .await;
        let gw = common::gateway(upstream, "", RouteTable::default().with(route)).await;
        let token = platform_oracle::admin_token(admin.user);

        // 1. /admin/dns/records lists active selectors (case-insensitive domain match), omitting inactive.
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/dns/records?domain=DKIM-243.Test")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        let selectors: Vec<&str> = body["dkim"]
            .as_array()
            .expect("dkim array")
            .iter()
            .map(|entry| entry["selector"].as_str().expect("selector"))
            .collect();
        assert_eq!(selectors, vec!["sel1", "sel2"]);

        // 2. /admin/dns/verify verifies the newest active selector (`sel2`) and passes.
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/dns/verify?domain=dkim-243.test")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(body["allPass"], serde_json::json!(true));
        let dkim_check = body["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|c| c["type"] == "DKIM")
            .expect("DKIM check present");
        assert_eq!(dkim_check["name"], "sel2._domainkey.dkim-243.test");
        assert_eq!(dkim_check["status"], "pass");

        // 3. A newer active selector missing in DNS fails DKIM verification (`allPass = false`).
        owner
            .execute(
                "INSERT INTO domain_signing_keys(domain_id,selector,public_key_pem,private_key_pem,active,created_at) \
                 VALUES ($1,'missing-sel','pub4','priv4',true,'2026-10-04 10:00:00+00')",
                &[&domain_id],
            )
            .await?;
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/dns/verify?domain=dkim-243.test")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(body["allPass"], serde_json::json!(false));
        let dkim_check = body["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|c| c["type"] == "DKIM")
            .expect("DKIM check present");
        assert_eq!(dkim_check["name"], "missing-sel._domainkey.dkim-243.test");
        assert_eq!(dkim_check["status"], "fail");

        // Selector failures on well-formed requests return a server problem.
        owner.batch_execute("ALTER TABLE domain_signing_keys RENAME COLUMN selector TO unavailable_selector").await?;
        for path in [
            "/api/admin/dns/records?domain=dkim-243.test",
            "/api/admin/dns/verify?domain=dkim-243.test",
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(path)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?;
            let resp = common::send(gw, req).await;
            assert_eq!(
                resp.status().as_u16(),
                500,
                "{path} must propagate DB error"
            );
        }
        Ok(())
    }
    .await;

    dns_task.abort();
    owner
        .batch_execute(
            "ALTER TABLE domain_signing_keys RENAME COLUMN unavailable_selector TO selector",
        )
        .await?;
    owner
        .batch_execute("DELETE FROM domains WHERE name = 'dkim-243.test'")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&admin.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    common::remove_blob_account(&owner, &admin).await?;
    result
}

case!(records_zero_byte, "dns-records", "zero-byte");
case!(verify_zero_byte, "dns-verify", "zero-byte");
case!(verify_invalid_txt, "dns-verify", "invalid-txt");
