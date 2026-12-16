//! Isolated MX, SPF, DMARC and DKIM observations. Bind an ephemeral
//! loopback resolver and record only the query name and record type.
use super::terms::Case;
use super::terms::RequestCheck;
use crate::common::BoxError;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

const EFFECTS: &str = "SELECT to_jsonb(s)::text FROM domain_signing_keys s ORDER BY id";

/// A record of the fake zone: `(type, rdata)`.
type Record = (u16, Vec<u8>);

fn name_bytes(name: &str) -> Vec<u8> {
    let mut out = vec![];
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
fn mx(preference: u16, host: &str) -> Record {
    let mut data = preference.to_be_bytes().to_vec();
    data.extend(name_bytes(host));
    (15, data)
}
fn txt(parts: &[&str]) -> Record {
    let mut data = vec![];
    for part in parts {
        data.push(part.len() as u8);
        data.extend_from_slice(part.as_bytes());
    }
    (16, data)
}

fn zone() -> HashMap<String, Vec<Record>> {
    let mut z: HashMap<String, Vec<Record>> = HashMap::new();
    let mut add = |name: &str, record: Record| z.entry(name.to_owned()).or_default().push(record);
    // A complete domain.
    add("ok.test", mx(20, "backup.ok.test."));
    add("ok.test", mx(10, "mx1.ok.test."));
    add("ok.test", txt(&["google-site-verification=abc"]));
    add("ok.test", txt(&["v=spf1 mx ", "~all"]));
    add("_dmarc.ok.test", txt(&["v=DMARC1; p=none"]));
    add("sel1._domainkey.ok.test", txt(&["v=DKIM1; k=rsa; p=AAAA"]));
    // MX only.
    add("mxonly.test", mx(5, "mail.mxonly.test."));
    // Present name without the asked types (NODATA).
    add("nodata.test", txt(&["unrelated"]));
    // SPF-looking text that is not SPF, DMARC without the version tag.
    add("weak.test", mx(10, "mx.weak.test."));
    add("weak.test", txt(&["spf1 not really"]));
    add("_dmarc.weak.test", txt(&["p=reject"]));
    add("sel1._domainkey.weak.test", txt(&["k=rsa; p=AAAA"]));
    // Equal-preference free MX list with the lowest last.
    add("order.test", mx(30, "c.order.test."));
    add("order.test", mx(10, "a.order.test."));
    add("order.test", mx(20, "b.order.test."));
    // The scoped admin's own domain.
    add("host-a.test", mx(10, "mx.host-a.test."));
    add("host-a.test", txt(&["v=spf1 -all"]));
    add("text.test", mx(1, "mail.text.test."));
    add(
        "text.test",
        (16, vec![8, b'v', b'=', b's', b'p', b'f', b'1', b' ', 0xff]),
    );
    z
}

/// A private UDP resolver for the duration of one request.
pub struct Zone {
    task: tokio::task::JoinHandle<()>,
    pub address: SocketAddr,
    pub log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}
impl Drop for Zone {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Zone {
    pub async fn start() -> Result<Self, std::io::Error> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
        let zone = zone();
        let log = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let seen = log.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let packet = &buffer[..n];
                if packet.len() < 12 {
                    continue;
                }
                let (mut at, mut name) = (12usize, String::new());
                while let Some(&len) = packet.get(at) {
                    at += 1;
                    if len == 0 {
                        break;
                    }
                    name.push_str(
                        &std::str::from_utf8(&packet[at..at + len as usize])
                            .expect("ASCII question")
                            .to_ascii_lowercase(),
                    );
                    name.push('.');
                    at += len as usize;
                }
                let name = name.trim_end_matches('.').to_owned();
                let qtype = u16::from_be_bytes([packet[at], packet[at + 1]]);
                let question = &packet[12..at + 4];
                seen.lock()
                    .expect("log")
                    .push(format!("type={qtype} name={name}"));
                let answers: Vec<&Record> = zone
                    .get(&name)
                    .map(|rs| rs.iter().filter(|r| r.0 == qtype).collect())
                    .unwrap_or_default();
                let rcode: u8 = if name.ends_with("servfail.test") {
                    2
                } else if zone.contains_key(&name) {
                    0
                } else {
                    3
                };
                let mut out = vec![packet[0], packet[1], 0x84 | (packet[2] & 1), rcode];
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
                let _ = socket.send_to(&out, peer).await;
            }
        });
        Ok(Self { task, log, address })
    }
}

fn base(pattern: &'static str, perm: &'static str) -> Case {
    Case {
        method: "GET",
        pattern,
        fill: vec![],
        query: "?domain=ok.test".into(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![
            "UPDATE domains SET name='host-a.test' WHERE id={a_domain}; UPDATE domains SET name='host-b.test' WHERE id={b_domain}".into(),
            "DELETE FROM system_config WHERE key='gateway_hostname'".into(),
        ],
        cleanup: vec!["DELETE FROM domain_signing_keys WHERE selector LIKE 'plat5%' OR selector IN ('sel1','sel2','absent')".into(), "DELETE FROM system_config WHERE key='gateway_hostname'".into()],
        effects: EFFECTS,
        table: "domain_signing_keys",
        channels: vec![],
    }
}

/// Create a real domain so that SELECT-based fixture setup cannot silently insert zero selectors.
fn selector(domain: &str, selector: &str) -> String {
    format!("INSERT INTO domains(name) VALUES ('{domain}') ON CONFLICT(name) DO NOTHING; INSERT INTO domain_signing_keys(domain_id,selector,public_key_pem,private_key_pem,created_at) SELECT id,'{selector}','y','x','2026-10-01 10:00:00+00' FROM domains WHERE name='{domain}'")
}

pub fn specs(action: &str, label: &str) -> Option<Case> {
    let mut c = match action {
        "dns-records" => base("/admin/dns/records", "domains.read"),
        "dns-verify" => base("/admin/dns/verify", "domains.read"),
        _ => return None,
    };
    let verify = action == "dns-verify";
    match label {
        "success" | "denied" | "scoped-other" | "scoped-own" => {
            c.seed.push(selector("ok.test", "sel1"));
            if label == "scoped-own" {
                c.query = "?domain=HOST-A.test".into();
            }
        }
        "no-selector" => {}
        "multi-selector" => {
            c.seed.push(selector("ok.test", "sel1"));
            c.seed.push(selector("ok.test", "sel2"));
        }
        "missing-domain" => c.query = String::new(),
        "empty-domain" => c.query = "?domain=".into(),
        "blank-domain" => c.query = "?domain=%20%20".into(),
        "padded-domain" => c.query = "?domain=%20ok.test%20".into(),
        "uppercase-domain" => c.query = "?domain=OK.Test".into(),
        "escaped-domain" => c.query = "?domain=a%3Cb%3E%26c.test".into(),
        "repeated-domain" => c.query = "?domain=ok.test&domain=mxonly.test".into(),
        "gateway-host" => {
            c.seed.push("INSERT INTO system_config(key,value,description,updated_at) VALUES ('gateway_hostname','{\"value\":\"mx.custom.test\"}','d','2026-10-01 10:00:00+00')".into());
        }
        "gateway-host-empty" => {
            c.seed.push("INSERT INTO system_config(key,value,description,updated_at) VALUES ('gateway_hostname','{\"value\":\"\"}','d','2026-10-01 10:00:00+00')".into());
        }
        "gateway-host-plain" => {
            c.seed.push("INSERT INTO system_config(key,value,description,updated_at) VALUES ('gateway_hostname','\"mx.plain.test\"','d','2026-10-01 10:00:00+00')".into());
        }
        "mx-only" if verify => c.query = "?domain=mxonly.test".into(),
        "nxdomain" if verify => c.query = "?domain=nothere.test".into(),
        "nodata" if verify => c.query = "?domain=nodata.test".into(),
        "servfail" if verify => c.query = "?domain=servfail.test".into(),
        "weak-records" if verify => {
            c.query = "?domain=weak.test".into();
            c.seed.push(selector("weak.test", "sel1"));
        }
        "mx-order" if verify => c.query = "?domain=order.test".into(),
        "dkim-missing" if verify => {
            c.seed.push(selector("ok.test", "absent"));
        }
        "zero-byte" => c.query = "?domain=ok%00.test".into(),
        "invalid-txt" if verify => c.query = "?domain=text.test".into(),
        "invalid-name" if verify => c.query = "?domain=bad%20name".into(),
        "underscore-name" if verify => c.query = "?domain=_x.ok.test".into(),
        "numeric-name" if verify => c.query = "?domain=12345".into(),
        "long-label" if verify => c.query = format!("?domain={}.test", "a".repeat(64)),
        _ => return None,
    }
    c.cleanup
        .push("DELETE FROM domains WHERE name IN ('ok.test','weak.test')".into());
    let scoped_label = label == "scoped-own" || label == "scoped-other";
    if scoped_label && label == "scoped-other" {
        c.query = "?domain=ok.test".into();
    }
    Some(c)
}

fn target(label: &str) -> Option<(&'static str, Vec<&'static str>)> {
    let domain = match label {
        "zero-byte" | "denied" | "scoped-other" | "missing-domain" | "blank-domain"
        | "empty-domain" | "repeated-domain" | "invalid-name" | "numeric-name"
        | "underscore-name" | "long-label" | "escaped-domain" => return None,
        "scoped-own" => "host-a.test",
        "mx-only" => "mxonly.test",
        "nxdomain" => "nothere.test",
        "nodata" => "nodata.test",
        "servfail" => "servfail.test",
        "weak-records" => "weak.test",
        "mx-order" => "order.test",
        "invalid-txt" => "text.test",
        _ => "ok.test",
    };
    let selectors = match label {
        "success" | "weak-records" => vec!["sel1"],
        "multi-selector" => vec!["sel1", "sel2"],
        "dkim-missing" => vec!["absent"],
        _ => vec![],
    };
    Some((domain, selectors))
}

impl Zone {
    pub(super) fn queries(&self, action: &str, label: &str, state: &Value) -> Result<(), BoxError> {
        let mut expected = BTreeSet::new();
        if let Some((domain, selectors)) = target(label) {
            if action == "dns-verify" {
                expected.insert(format!("type=15 name={domain}"));
                expected.insert(format!("type=16 name={domain}"));
                expected.insert(format!("type=16 name=_dmarc.{domain}"));
                if let Some(last) = selectors.last() {
                    expected.insert(format!("type=16 name={last}._domainkey.{domain}"));
                }
            }
            if !selectors.is_empty() {
                let actual = state
                    .as_array()
                    .ok_or("DNS fixture")?
                    .iter()
                    .filter_map(|v| v["selector"].as_str())
                    .collect::<Vec<_>>();
                if actual != selectors {
                    return Err("selector setup failed".into());
                }
            }
        }
        let seen: BTreeSet<_> = self
            .log
            .lock()
            .map_err(|_| "DNS log")?
            .iter()
            .cloned()
            .collect();
        if expected != seen {
            return Err(format!("DNS questions {seen:?} expected {expected:?}").into());
        }
        Ok(())
    }
}

impl RequestCheck<'_> {
    pub(super) async fn dns(&self, _state: &Value) -> Result<(), BoxError> {
        let Some((domain, selectors)) = target(self.label) else {
            return match self.label {
                "scoped-other" => self.fail(403, "access denied: domain not in scope"),
                "missing-domain" | "empty-domain" | "blank-domain" => {
                    self.fail(400, "domain required")
                }
                _ => self.fail(400, "invalid domain"),
            };
        };
        if self.action == "dns-records" {
            let host = if self.label == "gateway-host" {
                "mx.custom.test".to_string()
            } else {
                format!("mail.{domain}")
            };
            let values = self.reply.json()?;
            let stamp = values["mtasts"]
                .as_str()
                .and_then(|s| s.split_once("id="))
                .and_then(|(_, v)| v.strip_suffix('"'))
                .ok_or("MTA-STS stamp")?;
            let valid:bool=self.window.db.query_one(r#"SELECT $1::text BETWEEN to_char($2::text::timestamptz AT TIME ZONE 'UTC','YYYYMMDD"T"HH24MISS"Z"') AND to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYYMMDD"T"HH24MISS"Z"')"#,&[&stamp,&self.window.started]).await?.get(0);
            if !valid || stamp.len() != 16 {
                return Err("unexpected policy stamp".into());
            }
            let selectors = if selectors.is_empty() {
                vec!["default"]
            } else {
                selectors
            };
            let dkim:Vec<_>=selectors.iter().map(|s|json!({"selector":s,"record":format!("{s}._domainkey.{domain} IN TXT \"v=DKIM1; k=rsa; p=<public-key>\"")})).collect();
            return self.reply.expect(200,&json!({"domain":domain,"dkim":dkim,
        "mx":format!("{domain} IN MX 10 {host}."),"spf":format!("{domain} IN TXT \"v=spf1 mx ~all\""),
        "dmarc":format!("_dmarc.{domain} IN TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; pct=100\""),
        "mtasts":format!("_mta-sts.{domain} IN TXT \"v=STSv1; id={stamp}\""),
        "tlsa":format!("_25._tcp.{host} IN TLSA 3 1 1 (<sha256-hex-of-server-cert>)"),
        "reverseDns":format!("<your-server-ip>.in-addr.arpa IN PTR {host}."),"recommendedA":format!("{host} IN A <your-server-ip>")}));
        }
        let (ok, mx) = match domain {
            "ok.test" => (true, "mx1.ok.test."),
            "host-a.test" => (true, "mx.host-a.test."),
            "mxonly.test" => (true, "mail.mxonly.test."),
            "weak.test" => (true, "mx.weak.test."),
            "order.test" => (true, "a.order.test."),
            "text.test" => (true, "mail.text.test."),
            "servfail.test" => (false, "DNS lookup failed"),
            _ => (false, "no records found"),
        };
        let mut checks =
            vec![json!({"type":"MX","name":domain,"status":if ok{"pass"}else{"fail"},"value":mx})];
        let mut txt = |kind: &str, name: String, expected: &str, value: Option<&str>| {
            checks.push(match value {
                Some(v) => json!({"type":kind,"name":name,"value":v,"status":"pass"}),
                None => json!({"type":kind,"name":name,"expected":expected,"status":"fail"}),
            });
        };
        txt(
            "SPF",
            domain.to_string(),
            "v=spf1 ...",
            match domain {
                "ok.test" => Some("v=spf1 mx ~all"),
                "host-a.test" => Some("v=spf1 -all"),
                _ => None,
            },
        );
        txt(
            "DMARC",
            format!("_dmarc.{domain}"),
            "v=DMARC1; ...",
            (domain == "ok.test").then_some("v=DMARC1; p=none"),
        );
        if let Some(s) = selectors.last() {
            txt(
                "DKIM",
                format!("{s}._domainkey.{domain}"),
                "v=DKIM1; ...",
                (*s == "sel1" && domain == "ok.test").then_some("v=DKIM1; k=rsa; p=AAAA"),
            );
        }
        let all = checks.iter().all(|check| check["status"] == "pass");
        self.reply
            .expect(200, &json!({"domain":domain,"checks":checks,"allPass":all}))
    }
}
