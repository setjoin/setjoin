//! Exercise retry and publication workers through PostgreSQL and loopback receivers.
//! Check leases, exact signed bytes, duplicate suppression, fanout and backoff.
use crate::{common, common::BoxError};
use hyper::Response;
use serde_json::{json, Value};
use setjoin_config_secret::{seal_column, CryptoProfile};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_platform::webhook_secret::SecretCodec;
use setjoin_worker_adapters::webhook::{Dispatcher, PublicationWorker, RetryWorker};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio_postgres::{Client, Row};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MASTER: &str = "webhook-worker-test-master";
const S1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const S2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const S3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

#[derive(Clone, Copy)]
enum Secret {
    Legacy(&'static str),
    LegacyWithPrev(&'static str, &'static str),
    Sealed(&'static str, Option<&'static str>),
    Nothing,
}

#[derive(Clone, Copy)]
struct Sub {
    label: &'static str,
    /// `a`, `b` or `org` (no owner).
    owner: &'static str,
    /// Receiver path, or `refused` for a closed port.
    path: &'static str,
    scope: &'static str,
    active: bool,
    types: &'static str,
    secret: Secret,
    retry: bool,
    max: i32,
}

const fn sub(label: &'static str, path: &'static str) -> Sub {
    Sub {
        label,
        owner: "org",
        path,
        scope: "organization",
        active: true,
        types: r#"["user.updated"]"#,
        secret: Secret::Sealed(S2, Some("v1")),
        retry: true,
        max: 12,
    }
}

#[derive(Clone, Copy)]
struct Del {
    sub: &'static str,
    event: &'static str,
    attempt: i32,
    status: &'static str,
    /// Seconds from now until the row is due (negative: overdue).
    due: i64,
    /// Lease expiry offset in seconds, when leased.
    lease: Option<i64>,
}
const fn del(sub: &'static str, event: &'static str) -> Del {
    Del {
        sub,
        event,
        attempt: 0,
        status: "pending",
        due: -5,
        lease: None,
    }
}

#[derive(Clone, Copy)]
struct Publication {
    event: &'static str,
    kind: &'static str,
    /// `user` or `mailbox`, both about account `a`.
    audience: &'static str,
    state: &'static str,
    attempts: i32,
    due: i64,
    lease: Option<i64>,
    /// Days since completion for a terminal row.
    done_days: Option<i64>,
}
const fn publication(event: &'static str) -> Publication {
    Publication {
        event,
        kind: "user.updated",
        audience: "user",
        state: "pending",
        attempts: 0,
        due: -5,
        lease: None,
        done_days: None,
    }
}

struct Case {
    name: &'static str,
    worker: &'static str,
    subs: &'static [Sub],
    dels: &'static [Del],
    pubs: &'static [Publication],
}

macro_rules! subs { ($($e:expr),* $(,)?) => { &[$($e),*] }; }

const CASES: &[Case] = &[
    Case {
        name: "webhook-retry-refuses-legacy-secret",
        worker: "retry",
        subs: subs![Sub {
            secret: Secret::LegacyWithPrev(S1, S3),
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_lazy")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-sealed-secret-created",
        worker: "retry",
        subs: subs![sub("a", "/created")],
        dels: &[del("a", "evt_sealed")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-server-error-backoff",
        worker: "retry",
        subs: subs![sub("a", "/five")],
        dels: &[del("a", "evt_five")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-unavailable-and-rate-limited",
        worker: "retry",
        subs: subs![sub("a", "/busy"), sub("b", "/limit")],
        dels: &[del("a", "evt_busy"), del("b", "evt_limit")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-client-error-exhausted",
        worker: "retry",
        subs: subs![sub("a", "/missing")],
        dels: &[del("a", "evt_missing")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-redirect-not-followed",
        worker: "retry",
        subs: subs![sub("a", "/moved")],
        dels: &[del("a", "evt_moved")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-response-body-truncated",
        worker: "retry",
        subs: subs![sub("a", "/big")],
        dels: &[del("a", "evt_big")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-connection-refused",
        worker: "retry",
        subs: subs![sub("a", "refused")],
        dels: &[del("a", "evt_refused")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-refuses-short-legacy-secret",
        worker: "retry",
        subs: subs![Sub {
            secret: Secret::Legacy("short"),
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_short")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-no-secret-retryable",
        worker: "retry",
        subs: subs![Sub {
            secret: Secret::Nothing,
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_nosecret")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-unknown-key-version",
        worker: "retry",
        subs: subs![Sub {
            secret: Secret::Sealed(S2, Some("v2")),
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_v2")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-missing-key-id",
        worker: "retry",
        subs: subs![Sub {
            secret: Secret::Sealed(S2, None),
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_nokey")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-inactive-subscription",
        worker: "retry",
        subs: subs![Sub {
            active: false,
            ..sub("a", "/ok")
        }],
        dels: &[del("a", "evt_inactive")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-retries-disabled",
        worker: "retry",
        subs: subs![Sub {
            retry: false,
            ..sub("a", "/five")
        }],
        dels: &[
            del("a", "evt_first"),
            Del {
                attempt: 1,
                status: "failed",
                due: -5,
                ..del("a", "evt_failed_before")
            },
        ],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-future-attempt-untouched",
        worker: "retry",
        subs: subs![sub("a", "/ok")],
        dels: &[Del {
            due: 3600,
            ..del("a", "evt_later")
        }],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-expired-lease-reclaimed",
        worker: "retry",
        subs: subs![sub("a", "/ok")],
        dels: &[Del {
            attempt: 1,
            lease: Some(-30),
            ..del("a", "evt_lease")
        }],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-expired-lease-retries-off",
        worker: "retry",
        subs: subs![Sub {
            retry: false,
            ..sub("a", "/ok")
        }],
        dels: &[Del {
            attempt: 1,
            lease: Some(-30),
            ..del("a", "evt_lease_off")
        }],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-failed-row-redelivered",
        worker: "retry",
        subs: subs![sub("a", "/ok")],
        dels: &[Del {
            attempt: 2,
            status: "failed",
            ..del("a", "evt_again")
        }],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-attempt-limit",
        worker: "retry",
        subs: subs![Sub {
            max: 3,
            ..sub("a", "/ok")
        }],
        dels: &[Del {
            attempt: 3,
            status: "failed",
            ..del("a", "evt_limit_reached")
        }],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-two-subscribers",
        worker: "retry",
        subs: subs![sub("a", "/ok"), sub("b", "/five")],
        dels: &[del("a", "evt_both"), del("b", "evt_both")],
        pubs: &[],
    },
    Case {
        name: "webhook-retry-idle",
        worker: "retry",
        subs: subs![sub("a", "/ok")],
        dels: &[],
        pubs: &[],
    },
    Case {
        name: "webhook-publication-fanout-and-immediate-delivery",
        worker: "publication",
        subs: subs![
            sub("org", "/org"),
            Sub {
                owner: "a",
                scope: "self",
                ..sub("self-a", "/self-a")
            },
            Sub {
                owner: "b",
                scope: "self",
                ..sub("self-b", "/self-b")
            },
            Sub {
                active: false,
                ..sub("inactive", "/inactive")
            },
            Sub {
                types: r#"["mail.received"]"#,
                ..sub("other-type", "/other-type")
            },
        ],
        dels: &[],
        pubs: &[publication("evt_pub_one")],
    },
    Case {
        name: "webhook-publication-mailbox-audience",
        worker: "publication",
        subs: subs![
            sub("org", "/org"),
            Sub {
                owner: "a",
                scope: "self",
                ..sub("self-a", "/self-a")
            }
        ],
        dels: &[],
        pubs: &[Publication {
            audience: "mailbox",
            kind: "user.updated",
            ..publication("evt_pub_mailbox")
        }],
    },
    Case {
        name: "webhook-publication-no-subscribers",
        worker: "publication",
        subs: subs![],
        dels: &[],
        pubs: &[publication("evt_pub_none")],
    },
    Case {
        name: "webhook-publication-existing-delivery-kept",
        worker: "publication",
        subs: subs![sub("org", "/org")],
        dels: &[Del {
            attempt: 1,
            status: "success",
            due: -5,
            ..del("org", "evt_pub_dup")
        }],
        pubs: &[publication("evt_pub_dup")],
    },
    Case {
        name: "webhook-publication-attempts-exhausted",
        worker: "publication",
        subs: subs![sub("org", "/org")],
        dels: &[],
        pubs: &[Publication {
            attempts: 12,
            ..publication("evt_pub_spent")
        }],
    },
    Case {
        name: "webhook-publication-expired-lease-reclaimed",
        worker: "publication",
        subs: subs![sub("org", "/org")],
        dels: &[],
        pubs: &[Publication {
            state: "leased",
            attempts: 2,
            lease: Some(-30),
            ..publication("evt_pub_lease")
        }],
    },
    Case {
        name: "webhook-publication-not-due",
        worker: "publication",
        subs: subs![sub("org", "/org")],
        dels: &[],
        pubs: &[Publication {
            due: 3600,
            ..publication("evt_pub_later")
        }],
    },
    Case {
        name: "webhook-publication-prune-old-terminal-rows",
        worker: "publication",
        subs: subs![],
        dels: &[],
        pubs: &[
            Publication {
                state: "delivered",
                done_days: Some(40),
                ..publication("evt_pub_old_done")
            },
            Publication {
                state: "exhausted",
                done_days: Some(40),
                ..publication("evt_pub_old_spent")
            },
            Publication {
                state: "delivered",
                done_days: Some(10),
                ..publication("evt_pub_new_done")
            },
        ],
    },
    Case {
        name: "webhook-publication-idle",
        worker: "publication",
        subs: subs![],
        dels: &[],
        pubs: &[],
    },
];

#[derive(Debug)]
struct Request {
    path: String,
    method: String,
    content_type: String,
    signature: String,
    body: String,
}

type Seen = Arc<Mutex<Vec<Request>>>;

fn verify_request(request: Request, path: &str, body: &str, secret: &str) {
    use hmac::{Hmac, Mac};
    assert_eq!(request.path, path);
    assert_eq!(request.method, "POST");
    assert_eq!(request.content_type, "application/json");
    assert_eq!(
        request.body, body,
        "dispatch must sign and send the stored bytes"
    );
    let (time, signature) = request
        .signature
        .strip_prefix("v1,t=")
        .unwrap()
        .split_once(",sig=")
        .unwrap();
    assert!(time.parse::<i64>().unwrap() > 0);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{time}.{body}").as_bytes());
    assert_eq!(format!("{:x}", mac.finalize().into_bytes()), signature);
}

async fn receiver(seen: Seen) -> std::net::SocketAddr {
    use http_body_util::BodyExt;
    common::fake_upstream(move |request| {
        let seen = seen.clone();
        async move {
            let path = request.uri().path().to_owned();
            let method = request.method().to_string();
            let header = |name: &str| {
                request
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned()
            };
            let (content_type, signature) = (header("content-type"), header("x-webhook-signature"));
            let body = String::from_utf8(
                request
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            seen.lock().unwrap().push(Request {
                path: path.clone(),
                method,
                content_type,
                signature,
                body,
            });
            let reply = |status: u16, text: String| {
                Response::builder()
                    .status(status)
                    .body(common::full(text))
                    .unwrap()
            };
            match path.as_str() {
                "/created" => reply(201, "created".into()),
                "/five" => reply(500, "boom".into()),
                "/busy" => reply(503, "busy".into()),
                "/limit" => reply(429, "slow down".into()),
                "/missing" => reply(404, "nope".into()),
                "/moved" => Response::builder()
                    .status(302)
                    .header("location", "/ok")
                    .body(common::full(""))
                    .unwrap(),
                "/big" => reply(200, "x".repeat(5000)),
                _ => reply(200, "ok".into()),
            }
        }
    })
    .await
}

type DeliveryKey = (i64, String);

/// Retain original row contents to prove that filtered, delayed and terminal work
/// and subscription key material are untouched, including generated identifiers.
struct Seed {
    receipts: i64,
    subscriptions: Vec<String>,
    deliveries: BTreeMap<DeliveryKey, String>,
    publications: BTreeMap<String, String>,
}

async fn snapshot(owner: &Client) -> Result<Seed, BoxError> {
    let subscriptions = owner
        .query(
            "SELECT to_jsonb(s)::text FROM webhook_subscriptions s ORDER BY id",
            &[],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    let deliveries = owner
        .query(
            "SELECT subscription_id,event_id,to_jsonb(d)::text FROM webhook_deliveries d",
            &[],
        )
        .await?
        .iter()
        .map(|row| ((row.get(0), row.get(1)), row.get(2)))
        .collect();
    let publications = owner
        .query(
            "SELECT event_id,to_jsonb(p)::text FROM webhook_publications p",
            &[],
        )
        .await?
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let receipts = owner.query_one(
        "SELECT count(*) FROM rust_operation_receipts WHERE family='webhook' AND command='dispatch'",
        &[],
    ).await?.get(0);
    Ok(Seed {
        receipts,
        subscriptions,
        deliveries,
        publications,
    })
}

async fn check_publications(
    owner: &Client,
    case: &Case,
    seed: &Seed,
    after: &Seed,
) -> Result<(), BoxError> {
    let mut retained = 0;
    for p in case.pubs {
        if p.done_days.is_some_and(|days| days > 30) {
            assert!(!after.publications.contains_key(p.event));
            continue;
        }
        retained += 1;
        if p.done_days.is_some() || p.due > 0 {
            assert_eq!(after.publications[p.event], seed.publications[p.event]);
            continue;
        }
        let row = owner
            .query_one(
                "SELECT state, attempt_count, last_error, completed_at IS NOT NULL, \
                lease_owner IS NULL AND lease_expires_at IS NULL \
             FROM webhook_publications WHERE event_id=$1",
                &[&p.event],
            )
            .await?;
        let (state, attempts, error) = if p.attempts >= 12 {
            ("exhausted", p.attempts, Some("maximum attempts exhausted"))
        } else {
            ("delivered", p.attempts + 1, None)
        };
        assert_eq!(row.get::<_, &str>(0), state);
        assert_eq!(row.get::<_, i32>(1), attempts);
        assert_eq!(row.get::<_, Option<&str>>(2), error);
        assert!(row.get::<_, bool>(3) && row.get::<_, bool>(4));
    }
    assert_eq!(after.publications.len(), retained);
    Ok(())
}

fn expected_deliveries(case: &Case, sub: Sub) -> Vec<Del> {
    let mut deliveries: Vec<_> = case
        .dels
        .iter()
        .copied()
        .filter(|d| d.sub == sub.label)
        .collect();
    for p in case.pubs {
        // The subject is a's user or a's mailbox. Neither may go to b.
        let types: Vec<String> = serde_json::from_str(sub.types).unwrap();
        if p.done_days.is_none()
            && p.attempts < 12
            && p.due <= 0
            && sub.active
            && matches!(sub.owner, "org" | "a")
            && types.iter().any(|ty| ty == p.kind)
            && !deliveries.iter().any(|d| d.event == p.event)
        {
            deliveries.push(del(sub.label, p.event));
        }
    }
    deliveries
}

fn check_dispatch(
    row: &Row,
    requests: &mut Vec<Request>,
    sub: Sub,
    id: i64,
    body: &str,
) -> &'static str {
    let error = row.get::<_, Option<&str>>("error_message");
    let failure = match sub.secret {
        Secret::Sealed(_, Some("v1")) => None,
        Secret::Sealed(_, Some(key)) => Some(format!(
            "signing secret requires unavailable key version {key:?}"
        )),
        Secret::Sealed(_, None) => Some("signing secret envelope missing key id".into()),
        _ => Some(format!("subscription {id} holds no usable signing secret")),
    };
    let (status, code, response) = if let Some(failure) = failure {
        assert_eq!(
            error.unwrap(),
            format!("signing secret unavailable: webhook: {failure}")
        );
        ("failed", 0, String::new())
    } else if sub.path == "refused" {
        assert!(
            error.unwrap().to_lowercase().contains("connect"),
            "{error:?}"
        );
        ("failed", 0, String::new())
    } else {
        let index = requests
            .iter()
            .position(|r| r.path == sub.path && r.body == body)
            .unwrap_or_else(|| panic!("missing signed request for {} {body}", sub.path));
        verify_request(requests.remove(index), sub.path, body, S2);
        let (code, response) = match sub.path {
            "/created" => (201, "created".into()),
            "/five" => (500, "boom".into()),
            "/busy" => (503, "busy".into()),
            "/limit" => (429, "slow down".into()),
            "/missing" => (404, "nope".into()),
            "/moved" => (302, String::new()),
            "/big" => (200, "x".repeat(1024)),
            "/ok" | "/org" | "/self-a" => (200, "ok".into()),
            path => panic!("unexpected delivery to {path}"),
        };
        let status = if code < 400 {
            "success"
        } else if sub.retry && (code == 429 || code >= 500) {
            "failed"
        } else {
            "exhausted"
        };
        assert_eq!(error, (status != "success").then_some(""));
        (status, code, response)
    };
    assert_eq!(
        row.get::<_, bool>("receipted"),
        (200..300).contains(&code),
        "only an accepted POST is receipted for {}",
        sub.path
    );
    assert_eq!(row.get::<_, i32>("response_code"), code);
    assert_eq!(row.get::<_, &str>("response_body"), response);
    assert!(row.get::<_, i32>("latency_ms") >= 0);
    status
}

async fn check_delivery(
    owner: &Client,
    requests: &mut Vec<Request>,
    sub: Sub,
    id: i64,
    d: Del,
    publication: bool,
) -> Result<(), BoxError> {
    let row=owner.query_one(
        "SELECT event_type, request_body::text, response_code, response_body, latency_ms, attempt, status, error_message, \
        lease_owner IS NULL AND lease_expires_at IS NULL AS unleased, completed_at IS NOT NULL AS completed, \
        round(extract(epoch FROM next_attempt_at-completed_at)*1000)::bigint AS delay, \
        hashtextextended(event_id,0) AS hash, next_attempt_at<=now()+interval '5 minutes' AS due, \
        EXISTS(SELECT 1 FROM rust_operation_receipts r WHERE r.operation_id=webhook_delivery_operation(d) \
          AND r.family='webhook' AND r.command='dispatch') AS receipted \
        FROM webhook_deliveries d WHERE subscription_id=$1 AND event_id=$2", &[&id,&d.event]).await?;
    assert_eq!(row.get::<_, &str>("event_type"), "user.updated");
    let body = row.get::<_, &str>("request_body");
    let mut event =
        json!({"id":d.event,"source":"mailserver/test","type":"user.updated","specversion":"1.0"});
    if publication {
        event["time"] = json!("2026-10-01T10:00:00+00:00");
        event["data"] = json!({"user_id":7,"note":"café <b>"});
    } else {
        event["time"] = json!("2026-10-01T10:00:00Z");
        event["datacontenttype"] = json!("application/json");
        event["data"] = json!({"user_id":7,"note":"café <b> & more"});
    }
    assert_eq!(serde_json::from_str::<Value>(body)?, event);
    assert!(row.get::<_, bool>("completed") && row.get::<_, bool>("unleased"));
    assert!(row.get::<_, bool>("due"));
    if d.lease.is_some() && !sub.retry {
        assert!(!row.get::<_, bool>("receipted"));
        assert_eq!(row.get::<_, i32>("attempt"), d.attempt);
        assert_eq!(row.get::<_, &str>("status"), "exhausted");
        assert_eq!(
            row.get::<_, &str>("error_message"),
            "delivery lease expired"
        );
        assert_eq!(row.get::<_, Option<i32>>("response_code"), None);
        assert_eq!(row.get::<_, Option<&str>>("response_body"), None);
        assert_eq!(row.get::<_, Option<i32>>("latency_ms"), None);
        return Ok(());
    }
    assert_eq!(row.get::<_, i32>("attempt"), d.attempt + 1);
    let status = check_dispatch(&row, requests, sub, id, body);
    assert_eq!(row.get::<_, &str>("status"), status);
    if status == "failed" {
        let jitter = (row.get::<_, i64>("hash") & i64::MAX) % 51;
        let delay = (750 + 10 * jitter) * (1_i64 << d.attempt.min(10));
        assert_eq!(row.get::<_, i64>("delay"), delay);
    }
    Ok(())
}

async fn check_tick(
    owner: &Client,
    case: &Case,
    ids: &[(i64, &str)],
    seed: Seed,
    mut requests: Vec<Request>,
) -> Result<(), BoxError> {
    let after = snapshot(owner).await?;
    assert_eq!(seed.subscriptions, after.subscriptions);
    let accepted = requests
        .iter()
        .filter(|r| {
            matches!(
                r.path.as_str(),
                "/ok" | "/org" | "/self-a" | "/created" | "/big"
            )
        })
        .count() as i64;
    assert_eq!(
        after.receipts - seed.receipts,
        accepted,
        "one receipt per accepted POST"
    );
    check_publications(owner, case, &seed, &after).await?;
    let mut count = 0;
    for (&sub, &(id, label)) in case.subs.iter().zip(ids) {
        assert_eq!(label, sub.label);
        for d in expected_deliveries(case, sub) {
            count += 1;
            let key = (id, d.event.to_owned());
            if !sub.active
                || d.due > 0
                || d.status == "success"
                || (d.status == "failed" && (!sub.retry || d.attempt >= sub.max))
            {
                assert_eq!(seed.deliveries[&key], after.deliveries[&key]);
            } else {
                check_delivery(
                    owner,
                    &mut requests,
                    sub,
                    id,
                    d,
                    case.worker == "publication",
                )
                .await?;
            }
        }
    }
    assert_eq!(count, after.deliveries.len());
    assert!(
        requests.is_empty(),
        "unexpected receiver requests {requests:?}"
    );
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_workers_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-workers-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat4w-a").await?;
    let b = fixture::account(&owner, "plat4w-b").await?;
    assert_eq!(CASES.len(), 30);
    for case in CASES {
        eprintln!("checking {}", case.name);
        run_case(&db, &owner, case, &a, &b).await?;
        owner.batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions; DELETE FROM webhook_publications").await?;
    }
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    Ok(())
}

async fn run_case(
    db: &Db,
    owner: &tokio_postgres::Client,
    case: &Case,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<(), BoxError> {
    owner.batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions; DELETE FROM webhook_publications").await?;
    let seen: Seen = Arc::default();
    let hook = receiver(seen.clone()).await;
    // A port nothing listens on: the connection is refused.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.local_addr()?
    };
    let mut ids: Vec<(i64, &str)> = Vec::new();
    for s in case.subs {
        let url = if s.path == "refused" {
            format!("http://{closed}/refused")
        } else {
            format!("http://{hook}{}", s.path)
        };
        let user: Option<i64> = match s.owner {
            "a" => Some(a.user),
            "b" => Some(b.user),
            _ => None,
        };
        let (legacy, prev_legacy, enc, key) = match s.secret {
            Secret::Legacy(v) => (Some(v), None, None, None),
            Secret::LegacyWithPrev(v, p) => (Some(v), Some(p), None, None),
            Secret::Sealed(v, key) => (
                None,
                None,
                Some(seal_column(
                    v.as_bytes(),
                    MASTER.as_bytes(),
                    CryptoProfile::Standard,
                )?),
                key,
            ),
            Secret::Nothing => (None, None, None, None),
        };
        let id: i64 = owner
            .query_one(
                "INSERT INTO webhook_subscriptions(user_id,url,secret,prev_secret,secret_enc,secret_key_id,event_types,scope,is_active,retry_enabled,max_retries) \
                 VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8,$9,$10,$11) RETURNING id",
                &[&user, &url, &legacy, &prev_legacy, &enc, &key, &s.types, &s.scope, &s.active, &s.retry, &s.max],
            )
            .await?
            .get(0);
        ids.push((id, s.label));
    }
    let id_of = |label: &str| {
        ids.iter()
            .find(|(_, l)| *l == label)
            .map(|(i, _)| *i)
            .unwrap()
    };
    for d in case.dels {
        if case.worker == "publication" {
            owner
                .execute(
                    "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status,next_attempt_at,lease_owner,lease_expires_at) \
                     VALUES($1,$2,'user.updated',jsonb_build_object('specversion','1.0','id',$2::text,'source','mailserver/test','type','user.updated','time','2026-10-01T10:00:00Z'::timestamptz,'data','{\"user_id\":7,\"note\":\"caf\\u00e9 <b>\"}'::jsonb),$3,$4,now()+($5::bigint*interval '1 second'),CASE WHEN $6::bigint IS NULL THEN NULL ELSE gen_random_uuid() END,CASE WHEN $6::bigint IS NULL THEN NULL ELSE now()+($6::bigint*interval '1 second') END)",
                    &[&id_of(d.sub), &d.event, &d.attempt, &d.status, &d.due, &d.lease],
                )
                .await?;
        } else {
            let body = format!(
                r#"{{"specversion":"1.0","id":"{0}","source":"mailserver/test","type":"user.updated","time":"2026-10-01T10:00:00Z","datacontenttype":"application/json","data":{{"user_id":7,"note":"café <b> & more"}}}}"#,
                d.event
            );
            owner
                .execute(
                    "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status,next_attempt_at,lease_owner,lease_expires_at) \
                     VALUES($1,$2,'user.updated',$3::text::jsonb,$4,$5,now()+($6::bigint*interval '1 second'),CASE WHEN $7::bigint IS NULL THEN NULL ELSE gen_random_uuid() END,CASE WHEN $7::bigint IS NULL THEN NULL ELSE now()+($7::bigint*interval '1 second') END)",
                    &[&id_of(d.sub), &d.event, &body, &d.attempt, &d.status, &d.due, &d.lease],
                )
                .await?;
        }
    }
    for p in case.pubs {
        let mailbox: Option<i64> = (p.audience == "mailbox").then_some(a.mailbox);
        owner
            .execute(
                "INSERT INTO webhook_publications(event_id,event_type,source,audience,subject_user_id,subject_mailbox_id,payload,state,attempt_count,next_attempt_at,lease_owner,lease_expires_at,completed_at,created_at) \
                 VALUES($1,$2,'mailserver/test',$3,$4,$5,'{\"user_id\":7,\"note\":\"caf\\u00e9 <b>\"}'::jsonb,$6,$7,now()+($8::bigint*interval '1 second'),\
                 CASE WHEN $9::bigint IS NULL THEN NULL ELSE gen_random_uuid() END,CASE WHEN $9::bigint IS NULL THEN NULL ELSE now()+($9::bigint*interval '1 second') END,\
                 CASE WHEN $10::bigint IS NULL THEN NULL ELSE now()-($10::bigint*interval '1 day') END,'2026-10-01T10:00:00Z')",
                &[&p.event, &p.kind, &p.audience, &a.user, &mailbox, &p.state, &p.attempts, &p.due, &p.lease, &p.done_days],
            )
            .await?;
    }
    let seed = snapshot(owner).await?;
    let dispatcher = Dispatcher::unguarded_for_tests(
        setjoin_pg::WorkerPool::from_dsn_with(
            db.worker_dsn(),
            8,
            setjoin_worker_adapters::webhook::pool_timeouts(),
        )?,
        Some(SecretCodec::new(MASTER.as_bytes(), CryptoProfile::Standard)),
    );
    if case.worker == "retry" {
        RetryWorker::new(dispatcher.clone()).tick().await;
    } else {
        PublicationWorker::new(dispatcher.clone()).tick().await;
    }
    dispatcher.shutdown().await;
    let requests = std::mem::take(&mut *seen.lock().unwrap());
    check_tick(owner, case, &ids, seed, requests).await
}
