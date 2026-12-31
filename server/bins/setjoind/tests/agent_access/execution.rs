//! Verify approval policy changes and COMMIT loss through the scoped HTTP route.
use crate::common::{
    self,
    commit::{commit_cut_proxy, CommitCut},
};
use crate::host_fixture;
use serde_json::{json, Value};
use setjoin_admin_adapters::agent::AgentRoute;
use setjoin_authz::policy_gate::PolicyGate;
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_http_adapters::{
    http_gate::{GatewayGuestAllowlist, PolicyGateHttpAdapter},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

#[path = "policy.rs"]
mod policy;

async fn gateway(db: &Db, app: &str, worker: &str) -> Result<String, BoxError> {
    gateway_with_geo(db, app, worker, None).await
}

async fn gateway_with_geo(
    db: &Db,
    app: &str,
    worker: &str,
    geo: Option<setjoin_authz::geoip::CountryDb>,
) -> Result<String, BoxError> {
    let trusted_proxies = TrustedProxies::parse(if geo.is_some() { "127.0.0.1" } else { "" })?;
    let exec = common::patient_exec(app, 1)?;
    let keys = Arc::new(common::recovery_keys());
    let issuer = "mailserver";
    let admin = common::patient_worker(db.worker_dsn(), 2)?;
    let tx_factory = common::tx_factory_with(&exec, &admin);
    let gate = PolicyGate::from_tx_factory(tx_factory.clone(), keys.clone(), issuer)
        .with_denylist(common::loaded_denylist(db).await?)
        .with_device_revocation(
            Arc::new(setjoin_authz::device_cache::DeviceCache::default())
                .into_revocation_view(exec.clone(), Some(admin.admin_pool())),
        )
        .with_device_resolver(Arc::new(setjoin_authz::device::DeviceResolver::new(
            exec.clone(),
            policy::MASTER.to_vec(),
            setjoin_config_secret::CryptoProfile::Standard,
        )))
        .with_guest_allowlist(Arc::new(GatewayGuestAllowlist));
    let gate = Arc::new(match geo {
        Some(db) => gate.with_geo(Arc::new(db)),
        None => gate,
    });
    gate.engine().initialize().await;
    let route = AgentRoute {
        exec,
        worker: common::patient_worker(worker, 1)?,
        keys,
        issuer: issuer.into(),
        tx_factory,
        production: false,
        policy_gate: gate.clone(),
        auth_authority: None,
        drive_store: None,
    };
    let routes = RouteTable::default()
        .with(route)
        .with_policy_gate(PolicyGateHttpAdapter::new(gate));
    let gateway = Gateway::new(
        Config {
            trusted_proxies,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(gateway.serve(listener));
    Ok(format!("http://{addr}/api/v1/agent"))
}

pub(super) async fn markers(owner: &tokio_postgres::Client) -> Vec<String> {
    owner
        .query(
            "SELECT replace(operation_id::text, '-', '') FROM public.rust_operation_receipts
         WHERE family='agent' AND command='pending_action.execute' ORDER BY operation_id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// A shared fixture can contain effects from earlier cases. Require every prior
/// marker to survive and exactly one new marker for each accepted action.
pub(super) async fn assert_effects(owner: &tokio_postgres::Client, grant: &str, before: &[String]) {
    let mut expected: Vec<String> = owner
        .query(
            "SELECT id::text FROM public.agent_pending_actions
         WHERE agent_grant_id=$1::text::uuid AND status IN ('executed','awaiting_org_approval')",
            &[&grant],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| {
            let id: String = row.get(0);
            format!(
                "{:x}",
                Sha256::digest(format!("agent-op:confirm-approve:{id}"))
            )[..32]
                .to_owned()
        })
        .collect();
    assert!(!expected.is_empty());
    assert!(expected.iter().all(|id| !before.contains(id)));
    expected.extend_from_slice(before);
    expected.sort();
    assert_eq!(markers(owner).await, expected);
}

#[tokio::test]
async fn mail_confirmation_commit_loss() -> Result<(), BoxError> {
    confirmation_cut("mail_send").await
}

#[tokio::test]
async fn mailbox_confirmation_commit_loss() -> Result<(), BoxError> {
    confirmation_cut("mail_trash").await
}

async fn confirmation_cut(tool: &str) -> Result<(), BoxError> {
    let _guard = host_fixture::AGENT_E2E_LOCK.lock().await;
    setjoin_tls::install_default_provider();
    let db = Db::for_case(tool).ok_or("database required")?;
    let owner = db.connect().await?;
    let (alice, bob, grant) = seed(&db, &owner).await?;
    let jwt = common::recovery_token_with(alice, json!({"email":"alice779@example.test"}));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let fresh = gateway(&db, db.app_dsn(), db.worker_dsn()).await?;
    for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
        let subject = format!("Agent 779 {grant} {cut:?}");
        let proposal = stage_action(&owner, alice, bob, &grant, tool, &subject).await?;
        let action = &proposal.id;
        let operation = proposal.operation.as_str();
        let mail = proposal.mail;
        if cut == CommitCut::BeforeCommit {
            // A refusal at COMMIT is definite. A malformed projection must abort earlier.
            let original: String = owner.query_one(
                "SELECT pg_get_functiondef('public.agent_pending_action_claim_and_execute(bigint,uuid,inet,jsonb,jsonb)'::regprocedure)",
                &[],
            ).await?.get(0);
            let malformed = original.replacen(
                "'actionStatus', v_final_status",
                "'actionStatus', 'pending'",
                1,
            );
            assert_ne!(malformed, original);
            for fixture in [
                ("CREATE FUNCTION public.agent_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'refused' USING ERRCODE='23514'; END $$;
                  CREATE CONSTRAINT TRIGGER agent_test_refuse AFTER INSERT ON public.rust_operation_receipts
                  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.agent_test_refuse()",
                 "DROP TRIGGER agent_test_refuse ON public.rust_operation_receipts; DROP FUNCTION public.agent_test_refuse()"),
                (malformed.as_str(),original.as_str()),
            ] {
                let failed = common::with_read_fixture(&owner, Some(fixture),
                    client.post(format!("{fresh}/confirm/{action}")).bearer_auth(&jwt)
                        .header("sec-fetch-site", "same-origin").json(&json!({"decision":"approve"})).send()
                ).await??;
                assert_eq!(failed.status(),503);
                assert!(!failed.headers().contains_key("x-operation-id"));
                assert_eq!(failed.json::<Value>().await?["detail"],setjoin_agent::SERVICE_UNAVAILABLE_DETAIL);
                proposal.check(&owner, false).await?;
                let status = client.get(format!("{fresh}/confirm/{action}")).bearer_auth(&jwt)
                    .send().await?.json::<Value>().await?;
                assert_eq!(status["status"],"pending");
            }
        }
        let (proxy, barrier) =
            commit_cut_proxy(if mail { db.worker_dsn() } else { db.app_dsn() }, cut).await;
        let base = if mail {
            gateway(&db, db.app_dsn(), &proxy).await?
        } else {
            gateway(&db, &proxy, db.worker_dsn()).await?
        };
        let response = client
            .post(format!("{base}/confirm/{}", action.to_ascii_uppercase()))
            .bearer_auth(&jwt)
            .header("sec-fetch-site", "same-origin")
            .header("x-request-id", "agent-confirm-cut")
            .json(&json!({"decision":"approve"}))
            .send()
            .await?;
        assert_eq!(response.status(), 503, "{}", response.status());
        assert_eq!(common::within(barrier).await??, cut);
        assert_eq!(response.headers()["x-request-id"], "agent-confirm-cut");
        assert_eq!(response.headers()["x-operation-id"], operation);
        assert_eq!(
            response.json::<Value>().await?["detail"],
            "operation outcome unknown"
        );

        let reply = client
            .get(format!("{fresh}/confirm/{action}"))
            .bearer_auth(&jwt)
            .send()
            .await?;
        assert_eq!(reply.status(), 200);
        let committed = cut == CommitCut::AfterCommit;
        let preview = reply.json::<Value>().await?;
        assert_eq!(
            preview["status"],
            if committed { "executed" } else { "pending" }
        );
        proposal.check(&owner, committed).await?;
        let retry = client
            .post(format!("{fresh}/confirm/{action}"))
            .bearer_auth(&jwt)
            .header("sec-fetch-site", "same-origin")
            .json(&json!({"decision":"approve"}))
            .send()
            .await?;
        assert_eq!(retry.status(), if committed { 409 } else { 200 });
        assert!(!retry.headers().contains_key("x-operation-id"));
        proposal.check(&owner, true).await?;
    }
    Ok(())
}

async fn seed(db: &Db, owner: &tokio_postgres::Client) -> Result<(i64, i64, String), BoxError> {
    let alice = host_fixture::seed_test_user(&db.dsn, "alice779@example.test", "Example-779").await;
    let bob = host_fixture::seed_test_user(&db.dsn, "bob779@example.test", "Example-779").await;
    owner
        .batch_execute(
            "UPDATE feature_toggles SET enabled = true WHERE key = 'feature.agent_access'",
        )
        .await?;
    let grant: String = owner.query_one(
        "INSERT INTO agent_grants(user_id, name, token_hash, token_prefix, scopes, expires_at)
         VALUES ($1, 'Confirm', encode(sha256(gen_random_bytes(32)), 'hex'), 'sja_0779', ARRAY['mail:act'], now() + interval '1 day') RETURNING id::text",
        &[&alice],
    ).await?.get(0);
    Ok((alice, bob, grant))
}

async fn stage_action(
    owner: &tokio_postgres::Client,
    alice: i64,
    bob: i64,
    grant: &str,
    tool: &str,
    subject: &str,
) -> Result<Proposal, BoxError> {
    let action: String = if tool == "mail_send" {
        owner
            .query_one(
                "SELECT public.agent_pending_action_stage($1, $2::text::uuid, 'personal_token',
                'mail_send','mail:act', m.id, jsonb_build_object(
                  'mailboxId', m.id, 'fromAddr', m.email, 'subject', $3::text,
                  'to', '[{\"email\":\"bob779@example.test\"}]'::jsonb, 'bodyText', 'Confirm'),
                repeat('e', 64), 'Send to Bob')->>'actionId'
             FROM mailboxes m WHERE m.user_id=$1 AND is_primary",
                &[&alice, &grant, &subject],
            )
            .await?
            .get(0)
    } else {
        let message: i64 = owner.query_one(
                "INSERT INTO messages(mailbox_id,folder_id,message_id,subject,from_addr,body_text,thread_id,raw_ref,size_bytes,received_at)
                 SELECT m.id, t.id, gen_random_uuid()::text, $2, 'bob779@example.test', 'Body', gen_random_uuid()::text, 'raw', 64, now()
                 FROM mailboxes m JOIN tags t ON t.mailbox_id=m.id AND t.name='Inbox' AND t.exclusive_group='location'
                 WHERE m.user_id=$1 AND m.is_primary RETURNING id",
                &[&alice, &subject],
            ).await?.get(0);
        owner
            .execute(
                "INSERT INTO message_tags(message_id,received_at,tag_id,added_by,is_primary)
                 SELECT id,received_at,folder_id,'delivery',true FROM messages
                 WHERE id=$1 AND mailbox_id IN (SELECT id FROM mailboxes WHERE user_id=$2)",
                &[&message, &alice],
            )
            .await?;
        owner
            .query_one(
                "SELECT public.agent_pending_action_stage($1, $2::text::uuid, 'personal_token',
                    'mail_trash','mail:act', m.id, jsonb_build_object(
                      'mailboxId', m.id, 'messageIds', jsonb_build_array($3::bigint::text)),
                    repeat('e', 64), 'Trash message')->>'actionId'
                 FROM mailboxes m WHERE m.user_id=$1 AND is_primary",
                &[&alice, &grant, &message],
            )
            .await?
            .get(0)
    };
    let operation = format!(
        "{:x}",
        Sha256::digest(format!("agent-op:confirm-approve:{action}"))
    );
    Ok(Proposal {
        id: action,
        operation: operation[..32].to_owned(),
        mail: tool == "mail_send",
        alice,
        bob,
        subject: subject.to_owned(),
    })
}

struct Proposal {
    id: String,
    operation: String,
    mail: bool,
    alice: i64,
    bob: i64,
    subject: String,
}

impl Proposal {
    async fn check(&self, owner: &tokio_postgres::Client, accepted: bool) -> Result<(), BoxError> {
        let state = owner.query_one(
            "SELECT (SELECT count(*)::int FROM messages m JOIN mailboxes mb ON m.mailbox_id=mb.id
                     WHERE mb.user_id=$1 AND m.subject=$2),
                    (SELECT count(*)::int FROM rust_operation_receipts
                     WHERE operation_id=$3::text::uuid AND family='agent' AND command='pending_action.execute'),
                    (SELECT count(*)::int FROM messages m JOIN mailboxes mb ON m.mailbox_id=mb.id
                     JOIN message_tags mt ON mt.message_id=m.id AND mt.received_at=m.received_at
                     JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=mb.id
                     WHERE mb.user_id=$4 AND m.subject=$2 AND t.name='Trash'),
                    (SELECT count(*)::int FROM agent_audit_log
                     WHERE user_id=$4 AND confirmation_id=$5::text::uuid AND tool_or_action LIKE 'action.approve.%'),
                    a.status, a.decided_at IS NOT NULL,
                    (SELECT count(*)::int FROM notify_intents
                      WHERE CASE WHEN channel='agent_pending' THEN
                        payload::jsonb @> jsonb_build_object('user_id',a.user_id,'action_id',a.id::text)
                        AND payload::jsonb->>'event'<>'staged' ELSE false END)
               FROM agent_pending_actions a WHERE a.id=$5::text::uuid AND a.user_id=$4",
            &[&self.bob, &self.subject, &self.operation, &self.alice, &self.id],
        ).await?;
        assert_eq!(state.get::<_, i32>(0), i32::from(accepted && self.mail));
        assert_eq!(state.get::<_, i32>(1), i32::from(accepted));
        assert_eq!(state.get::<_, i32>(2), i32::from(accepted && !self.mail));
        assert_eq!(state.get::<_, i32>(3), i32::from(accepted));
        assert_eq!(
            state.get::<_, String>(4),
            if accepted { "executed" } else { "pending" }
        );
        assert_eq!(state.get::<_, bool>(5), accepted);
        assert_eq!(state.get::<_, i32>(6), i32::from(accepted));
        Ok(())
    }
}
