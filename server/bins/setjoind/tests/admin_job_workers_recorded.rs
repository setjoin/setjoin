//! Live admin job workers. The owner seeds and inspects the database, and
//! every operation under test uses the dedicated worker connection.
mod common;
#[path = "admin_jobs/diagnostics.rs"]
mod diagnostics;
#[path = "admin_jobs/jobs.rs"]
mod jobs;
#[path = "admin_jobs/transitions.rs"]
mod transitions;
use common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_worker_adapters::admin_job_workers::{
    BulkRoleJobs, EapJobs, IdentityOperations, IdentityTransitions, Rooms,
};
use std::sync::{Arc, Mutex};
use tokio_postgres::{Client, Row};

const HMAC: &str = "test-admin-worker-signing-material";
const LK_KEY: &str = "test-key";
const LK_SECRET: &str = "test-livekit-signing-material-0001";
const CHANNELS: [&str; 3] = ["identity_transition", "session_revoke", "config_changed"];
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, PartialEq, Debug)]
enum Lk {
    /// No LiveKit client (the worker has none configured).
    Unset,
    Ok,
    Missing,
    Unavailable,
}

struct Case {
    worker: &'static str,
    label: &'static str,
    seed: Vec<String>,
    lk: Lk,
}

#[derive(Clone)]
struct Ids {
    act: i64,
    t: [i64; 3],
    dom: i64,
    dom2: i64,
    mb: [i64; 3],
    mba: i64,
    person: i64,
}

fn sub(sql: &str, ids: &Ids) -> String {
    sql.replace("$DOM2", &ids.dom2.to_string())
        .replace("$DOM", &ids.dom.to_string())
        .replace("$ACT", &ids.act.to_string())
        .replace("$T1", &ids.t[0].to_string())
        .replace("$T2", &ids.t[1].to_string())
        .replace("$T3", &ids.t[2].to_string())
        .replace("$MBA", &ids.mba.to_string())
        .replace("$MB1", &ids.mb[0].to_string())
        .replace("$MB2", &ids.mb[1].to_string())
        .replace("$MB3", &ids.mb[2].to_string())
        .replace("$P", &ids.person.to_string())
}

const BULK_RESET: &str = "DELETE FROM bulk_role_jobs WHERE id BETWEEN 880000 AND 880099; DELETE FROM admin_role_assignments WHERE role_group_id BETWEEN 880000 AND 880099; DELETE FROM admin_role_groups WHERE id BETWEEN 880000 AND 880099";
// The policy also moves the SCIM person's primary. Release each former
// address through the alias trigger before restoring its primary claim.
const EAP_RESET: &str = "
DELETE FROM eap_apply_jobs WHERE id BETWEEN 880000 AND 880099;
DELETE FROM email_address_policies WHERE id BETWEEN 880000 AND 880099;
DELETE FROM aliases a USING mailboxes m, users u, domains d
WHERE a.mailbox_id=m.id AND m.user_id=u.id AND m.domain_id=d.id AND u.domain_id=d.id
  AND m.is_primary AND d.id IN ($DOM,$DOM2) AND u.id IN ($ACT,$T1,$T2,$T3,$P)
  AND a.email=u.username||'@'||d.name;
DELETE FROM field_policy
WHERE user_id IN ($ACT,$T1,$T2,$T3,$P) AND field='email' AND policy='local_only';
UPDATE mailboxes m SET email=u.username||'@'||d.name FROM users u, domains d
WHERE m.user_id=u.id AND u.domain_id=d.id AND m.domain_id=d.id AND m.is_primary
  AND d.id IN ($DOM,$DOM2) AND u.id IN ($ACT,$T1,$T2,$T3,$P);
UPDATE users u SET email=u.username||'@'||d.name FROM domains d
WHERE u.domain_id=d.id AND d.id IN ($DOM,$DOM2) AND u.id IN ($ACT,$T1,$T2,$T3,$P);
UPDATE domains SET is_local=true WHERE id IN ($DOM,$DOM2);";
const OPS_RESET: &str = "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM identity_job_results WHERE job_id::text LIKE 'aaaaaaaa-0000-4000-8000-%'; DELETE FROM identity_jobs WHERE id::text LIKE 'aaaaaaaa-0000-4000-8000-%'; DELETE FROM identity_sources WHERE source_key='gofree-ajw-src'; COMMIT";
const TRANSITIONS_RESET: &str = "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM identity_link_events WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%'; DELETE FROM identity_source_inbox i WHERE i.applied_event_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM identity_link_events e WHERE e.id=i.applied_event_id); DELETE FROM identity_sync_log WHERE source_id IN (SELECT id FROM identity_sources WHERE source_key LIKE 'legacy:%'); UPDATE identity_sources SET last_success_at=NULL WHERE source_key LIKE 'legacy:%' AND last_success_at IS NOT NULL; DELETE FROM identity_transition_effect_targets WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%'; DELETE FROM identity_transition_effects WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%'; DELETE FROM identity_transition_steps WHERE transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%'; DELETE FROM identity_transitions WHERE id::text LIKE 'bbbbbbbb-0000-4000-8000-%'; DELETE FROM identity_session_eviction_intents WHERE reason LIKE 'gofree-ajw%'; COMMIT";

fn reset_sql(worker: &str) -> &'static str {
    match worker {
        "bulk-role-jobs" => BULK_RESET,
        "email-address-policy-jobs" => EAP_RESET,
        "identity-operations" => OPS_RESET,
        _ => TRANSITIONS_RESET,
    }
}

// ------------------------------------------------------------------ cases

fn job(id: u32, op: &str, role: u32, users: &str, status: &str, minute: u32) -> String {
    format!("INSERT INTO bulk_role_jobs(id,op,role_id,actor_id,user_ids,status,total,created_at) VALUES ({},'{op}',{role},$ACT,ARRAY[{users}]::bigint[],'{status}',cardinality(ARRAY[{users}]::bigint[]),'2026-10-01 10:{minute:02}:00+00')", 880000 + id)
}

fn bulk_setup(actor_domain: &str) -> Vec<String> {
    vec![
        format!("INSERT INTO admin_role_groups(id,name,permissions,domain_scope) OVERRIDING SYSTEM VALUE VALUES (880001,'gofree-ajw-actor','{{users.read,roles.manage}}',{actor_domain}),(880002,'gofree-ajw-target','{{users.read}}',NULL)"),
        "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES ($ACT,880001,$ACT)".into(),
    ]
}

fn eap_setup(policy_domain: &str) -> Vec<String> {
    vec![
        format!("INSERT INTO email_address_policies(id,priority,name,enabled,primary_template,cond_domain_ids,created_at,updated_at) VALUES (880001,880001,'gofree-ajw-policy',true,'{{username}}.eap@{{domain}}',ARRAY[{policy_domain}]::bigint[],'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')"),
    ]
}

fn eap_job(id: u32, policy: &str, status: &str) -> String {
    format!("INSERT INTO eap_apply_jobs(id,policy_id,status,created_at,updated_at) VALUES ({},{policy},'{status}','2026-10-01 10:{:02}:00+00','2026-10-01 10:{:02}:00+00')", 880000 + id, id, id)
}

fn ops_job(n: u32, kind: &str, source: &str, request: &str, progress: &str) -> String {
    let progress = if progress.starts_with('{') {
        format!("'{progress}'::jsonb")
    } else {
        progress.to_owned()
    };
    format!("INSERT INTO identity_jobs(id,kind,actor_user_id,source_id,idempotency_key,request_digest,request,progress,reason,created_at) VALUES ('aaaaaaaa-0000-4000-8000-{n:012}','{kind}',$ACT,{source},gen_random_uuid(),decode(repeat('33',32),'hex'),'{request}'::jsonb,{progress},'fixture for worker test',statement_timestamp()-interval '{} seconds')", 60 - n)
}

const OPS_SOURCE: &str = "INSERT INTO identity_sources(id,source_key,display_name,kind,capabilities,state,read_mode,created_at,updated_at) VALUES (880001,'gofree-ajw-src','Gofree Admin Jobs Source','local','{\"authenticate\":true}','active','shadow','2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')";
const OPS_SRC: &str = "(SELECT id FROM identity_sources WHERE source_key='gofree-ajw-src')";

fn transition(n: u32, state: &str, effects: &[(&str, &[(&str, &str)])]) -> Vec<String> {
    let id = format!("bbbbbbbb-0000-4000-8000-{n:012}");
    let mut sql = vec![format!(
        "INSERT INTO identity_transitions(id,user_id,kind,state,source_id,link_id,source_generation,link_generation,lifecycle_generation,preview_digest,preview_snapshot,preview_expires_at,actor_user_id,reason,idempotency_key,request_digest) SELECT '{id}',$P,'directory_to_local','{state}',l.source_id,l.id,1,1,1,decode(repeat('11',32),'hex'),'{{}}'::jsonb,now()+interval '1 hour',$ACT,'fixture for worker test',gen_random_uuid(),decode(repeat('22',32),'hex') FROM user_identity_links l WHERE l.user_id=$P LIMIT 1"
    )];
    for (ordinal, (kind, targets)) in effects.iter().enumerate() {
        sql.push(format!("INSERT INTO identity_transition_steps(transition_id,ordinal,stage,state) VALUES ('{id}',{},'{kind}','pending')", ordinal + 4));
        sql.push(format!(
            "INSERT INTO identity_transition_effects(transition_id,effect_kind) VALUES ('{id}','{kind}')"
        ));
        for (key, until) in *targets {
            sql.push(format!("INSERT INTO identity_transition_effect_targets(transition_id,effect_kind,target_key,evict_until) VALUES ('{id}','{kind}','{key}',{until})"));
        }
    }
    sql
}

fn intent(user: &str, attempts: i32, retry_until: &str) -> String {
    format!("INSERT INTO identity_session_eviction_intents(event_id,user_id,reason,room_name,identity,transition_at,retry_until,attempt_count,next_attempt_at) VALUES (gen_random_uuid(),{user},'gofree-ajw','room-{user}','u:'||{user},now()-interval '10 minutes',{retry_until},{attempts},now()-interval '1 second')")
}

fn cases() -> Vec<Case> {
    let mut all = Vec::new();
    let w = "bulk-role-jobs";
    let mut seed = bulk_setup("$DOM");
    seed.extend([
        job(1, "assign", 880002, "$T1,$T2,$T3", "queued", 0),
        job(2, "revoke", 880002, "$T1", "queued", 1),
        job(3, "assign", 880002, "$T2", "done", 2),
        job(4, "assign", 880002, "$T2", "error", 3),
    ]);
    all.push(Case {
        worker: w,
        label: "drain-assign-revoke",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = bulk_setup("NULL");
    seed.extend([
        job(1, "assign", 880002, "$T1,999999999", "queued", 0),
        job(2, "assign", 880002, "$T2", "queued", 1),
    ]);
    all.push(Case {
        worker: w,
        label: "reducer-raise-marks-error",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = bulk_setup("$DOM");
    seed.extend([
        job(1, "assign", 880099, "$T1", "queued", 0),
        job(2, "assign", 880002, "$T1", "queued", 1),
    ]);
    all.push(Case {
        worker: w,
        label: "role-deleted",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = bulk_setup("$DOM");
    seed.extend([job(1, "assign", 880002, "$T1,$T2", "running", 0)]);
    all.push(Case {
        worker: w,
        label: "stale-running-reclaimed",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = bulk_setup("$DOM");
    seed.extend([
        "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES ($T1,880002,$ACT),($T2,880002,$ACT)".into(),
        job(1, "revoke", 880002, "$T1,$T2,$T3", "queued", 0),
        "INSERT INTO admin_role_groups(id,name,permissions,domain_scope) OVERRIDING SYSTEM VALUE VALUES (880003,'gofree-ajw-broad','{users.read,users.write}',NULL)".into(),
        job(2, "assign", 880003, "$T1", "queued", 1),
    ]);
    all.push(Case {
        worker: w,
        label: "revoke-members-and-actor-lacks-perms",
        seed,
        lk: Lk::Unset,
    });
    all.push(Case {
        worker: w,
        label: "empty-queue",
        seed: bulk_setup("$DOM"),
        lk: Lk::Unset,
    });

    let w = "email-address-policy-jobs";
    let mut seed = eap_setup("$DOM");
    seed.extend([
        eap_job(1, "880001", "queued"),
        eap_job(2, "NULL", "queued"),
        eap_job(3, "NULL", "done"),
    ]);
    all.push(Case {
        worker: w,
        label: "apply-and-drain",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = eap_setup("$DOM2");
    seed.extend([
        "UPDATE domains SET is_local=false WHERE id=$DOM2".into(),
        eap_job(1, "NULL", "queued"),
        eap_job(2, "NULL", "queued"),
    ]);
    all.push(Case {
        worker: w,
        label: "reducer-error-marks-error",
        seed,
        lk: Lk::Unset,
    });
    // #762 makes policy application unconditional.
    let mut seed = eap_setup("$DOM");
    seed.push(eap_job(1, "NULL", "queued"));
    all.push(Case {
        worker: w,
        label: "policy-always-active",
        seed,
        lk: Lk::Unset,
    });
    let mut seed = eap_setup("$DOM");
    seed.extend([eap_job(1, "NULL", "running")]);
    all.push(Case {
        worker: w,
        label: "stale-running-reclaimed",
        seed,
        lk: Lk::Unset,
    });
    all.push(Case {
        worker: w,
        label: "empty-queue",
        seed: eap_setup("$DOM"),
        lk: Lk::Unset,
    });

    let w = "identity-operations";
    let cursor = "{\"processed\":7,\"linksObserved\":3,\"conflictsRecorded\":0,\"nextAfterUserId\":\"9999999999\"}";
    all.push(Case {
        worker: w,
        label: "backfill-accumulates-cursor",
        seed: vec![ops_job(1, "upgrade_backfill", "NULL", "{}", cursor)],
        lk: Lk::Unset,
    });
    all.push(Case { worker: w, label: "backfill-items", seed: vec![ops_job(1, "upgrade_backfill", "NULL", "{}", "jsonb_build_object('processed',0,'linksObserved',0,'conflictsRecorded',0,'nextAfterUserId',($P-1)::text)")], lk: Lk::Unset });
    all.push(Case {
        worker: w,
        label: "backfill-invalid-cursor-fails-retryable",
        seed: vec![ops_job(
            1,
            "upgrade_backfill",
            "NULL",
            "{}",
            "{\"nextAfterUserId\":\"not-a-number\"}",
        )],
        lk: Lk::Unset,
    });
    all.push(Case {
        worker: w,
        label: "diagnostics-source-artifact",
        seed: vec![
            OPS_SOURCE.into(),
            ops_job(
                1,
                "diagnostics",
                OPS_SRC,
                "{\"sinceSeconds\":3600}",
                "{\"processed\":0,\"failed\":0}",
            ),
        ],
        lk: Lk::Unset,
    });
    all.push(Case {
        worker: w,
        label: "diagnostics-bad-scope-fails",
        seed: vec![
            OPS_SOURCE.into(),
            ops_job(
                1,
                "diagnostics",
                OPS_SRC,
                "{\"sinceSeconds\":0}",
                "{\"processed\":0,\"failed\":0}",
            ),
        ],
        lk: Lk::Unset,
    });
    all.push(Case { worker: w, label: "diagnostics-failure-budget-exhausted", seed: vec![OPS_SOURCE.into(), ops_job(1, "diagnostics", OPS_SRC, "{\"sinceSeconds\":86401}", "{\"processed\":0,\"failed\":0}"), "UPDATE identity_jobs SET failure_count=20 WHERE id::text LIKE 'aaaaaaaa-0000-4000-8000-%'".into()], lk: Lk::Unset });
    all.push(Case {
        worker: w,
        label: "oldest-first-one-per-tick",
        seed: vec![
            ops_job(2, "upgrade_backfill", "NULL", "{}", cursor),
            ops_job(1, "upgrade_backfill", "NULL", "{}", cursor),
        ],
        lk: Lk::Unset,
    });
    all.push(Case {
        worker: w,
        label: "empty-queue",
        seed: vec![],
        lk: Lk::Unset,
    });

    let w = "identity-transitions";
    let mut seed = transition(
        1,
        "effects_pending",
        &[("auth_sessions", &[]), ("subscriber_notice", &[])],
    );
    seed.extend(transition(
        2,
        "rolling_back",
        &[
            ("rollback_auth_sessions", &[]),
            ("rollback_subscriber_notice", &[]),
        ],
    ));
    seed.extend(transition(3, "completed", &[("subscriber_notice", &[])]));
    seed.extend(transition(4, "effects_pending", &[("auth_sessions", &[])]));
    seed.push("UPDATE identity_transition_effects SET state='completed',completed_at=now() WHERE transition_id='bbbbbbbb-0000-4000-8000-000000000004'".into());
    all.push(Case {
        worker: w,
        label: "notice-and-sessions-settle",
        seed,
        lk: Lk::Unset,
    });
    let past = "now()-interval '1 minute'";
    let seed = transition(
        1,
        "effects_pending",
        &[(
            "livekit_sessions",
            &[("room-a|u:1", past), ("room-b|u:2", "NULL")],
        )],
    );
    all.push(Case {
        worker: w,
        label: "livekit-evicts-targets",
        seed: seed.clone(),
        lk: Lk::Ok,
    });
    all.push(Case {
        worker: w,
        label: "livekit-participant-missing-is-success",
        seed: seed.clone(),
        lk: Lk::Missing,
    });
    all.push(Case {
        worker: w,
        label: "livekit-unavailable-fails-effect",
        seed: seed.clone(),
        lk: Lk::Unavailable,
    });
    all.push(Case {
        worker: w,
        label: "livekit-not-configured-fails-effect",
        seed,
        lk: Lk::Unset,
    });
    let seed = transition(
        2,
        "effects_pending",
        &[(
            "livekit_sessions",
            &[("bad-target-without-separator", "NULL")],
        )],
    );
    all.push(Case {
        worker: w,
        label: "livekit-bad-target",
        seed,
        lk: Lk::Ok,
    });
    let mut seed = transition(1, "effects_pending", &[("livekit_sessions", &[])]);
    seed.extend(transition(
        2,
        "effects_pending",
        &[("rollback_auth_sessions", &[])],
    ));
    all.push(Case {
        worker: w,
        label: "no-targets-and-wrong-phase",
        seed,
        lk: Lk::Unset,
    });
    let seed = vec![
        intent("$T1", 0, "now()-interval '1 minute'"),
        intent("$T2", 0, "now()+interval '1 hour'"),
        intent("$T3", 2, "now()-interval '1 minute'"),
    ];
    all.push(Case {
        worker: w,
        label: "session-evictions-ok",
        seed: seed.clone(),
        lk: Lk::Ok,
    });
    all.push(Case {
        worker: w,
        label: "session-evictions-missing",
        seed: seed.clone(),
        lk: Lk::Missing,
    });
    let seed = vec![
        intent("$T1", 0, "now()+interval '1 hour'"),
        intent("$T2", 2, "now()+interval '1 hour'"),
        intent("$T3", 19, "now()+interval '1 hour'"),
        intent("$ACT", 59, "now()+interval '1 hour'"),
    ];
    all.push(Case {
        worker: w,
        label: "session-evictions-unavailable",
        seed: seed.clone(),
        lk: Lk::Unavailable,
    });
    all.push(Case {
        worker: w,
        label: "session-evictions-not-configured",
        seed,
        lk: Lk::Unset,
    });
    all
}

// ---------------------------------------------------------------- fixture

async fn fixture(owner: &Client) -> Result<Ids, BoxError> {
    owner.batch_execute("DELETE FROM mailboxes WHERE email LIKE 'gofree-ajw-%'; DELETE FROM users WHERE username LIKE 'gofree-ajw-%'; DELETE FROM domains WHERE name LIKE 'gofree-ajw%.test'").await?;
    for table in ["users", "domains", "mailboxes"] {
        owner
            .simple_query(&format!(
                "SELECT setval(pg_get_serial_sequence('{table}','id'), GREATEST((SELECT last_value FROM {0}), 900000000))",
                match table {
                    "users" => "users_id_seq",
                    "domains" => "domains_id_seq",
                    _ => "mailboxes_id_seq",
                }
            ))
            .await?;
    }
    let mut domains = Vec::new();
    for name in ["gofree-ajw.test", "gofree-ajw2.test"] {
        let id: i64 = owner
            .query_one(
                "INSERT INTO domains(name) VALUES ($1) RETURNING id",
                &[&name],
            )
            .await?
            .get(0);
        domains.push(id);
    }
    let mut users = Vec::new();
    for (name, domain) in [("act", 0), ("t1", 0), ("t2", 0), ("t3", 1)] {
        let username = format!("gofree-ajw-{name}");
        let domain_name = if domain == 0 {
            "gofree-ajw.test"
        } else {
            "gofree-ajw2.test"
        };
        let email = format!("{username}@{domain_name}");
        let user: i64 = owner.query_one("INSERT INTO users(username,domain_id,email,display_name) VALUES ($1,$2,$3,$1) RETURNING id", &[&username, &domains[domain], &email]).await?.get(0);
        let mailbox: i64 = owner.query_one("INSERT INTO mailboxes(user_id,domain_id,email,display_name,is_primary) VALUES ($1,$2,$3,$4,true) RETURNING id", &[&user, &domains[domain], &email, &username]).await?.get(0);
        users.push((user, mailbox));
    }
    Ok(Ids {
        act: users[0].0,
        t: [users[1].0, users[2].0, users[3].0],
        dom: domains[0],
        dom2: domains[1],
        mb: [users[1].1, users[2].1, users[3].1],
        mba: users[0].1,
        person: 0,
    })
}

async fn person(owner: &Client) -> Result<i64, BoxError> {
    let (id, generation): (i64, i64) = {
        let row = owner
            .query_one(
                "SELECT id,generation FROM identity_sources WHERE source_key='legacy:scim'",
                &[],
            )
            .await?;
        (row.get(0), row.get(1))
    };
    let applied = owner
        .query_one(
            &format!("SELECT identity_source_scim_apply({id},{generation},gen_random_uuid(),'gofree-ajw-subject','{{\"operation\":\"upsert\",\"email\":\"gofree-ajw-person@gofree-ajw.test\",\"displayName\":\"Gofree Ajw Person\",\"enabled\":true}}'::jsonb)::text"),
            &[],
        )
        .await?;
    let value: Value = serde_json::from_str(&applied.get::<_, String>(0))?;
    let user: i64 = value["userId"].as_str().ok_or("no userId")?.parse()?;
    Ok(user)
}

async fn drop_person(owner: &Client, user: i64) -> Result<(), BoxError> {
    owner.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM identity_job_results WHERE user_id={user}; \
         DELETE FROM identity_link_events WHERE user_id={user} OR actor_user_id={user} OR link_id IN (SELECT id FROM user_identity_links WHERE user_id={user}); DELETE FROM identity_source_inbox i WHERE i.applied_event_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM identity_link_events e WHERE e.id=i.applied_event_id); DELETE FROM identity_sync_log WHERE source_id IN (SELECT id FROM identity_sources WHERE source_key LIKE 'legacy:%'); UPDATE identity_sources SET last_success_at=NULL WHERE source_key LIKE 'legacy:%' AND last_success_at IS NOT NULL; \
         DELETE FROM identity_attribute_authority WHERE user_id={user}; DELETE FROM identity_entitlement_grants WHERE user_id={user}; \
         DELETE FROM user_lifecycle_authorities WHERE user_id={user}; DELETE FROM user_identity_links WHERE user_id={user}; DELETE FROM sessions WHERE user_id={user}; COMMIT; \
         DELETE FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id={user}); DELETE FROM mailboxes WHERE user_id={user}; DELETE FROM users WHERE id={user};"
    )).await?;
    Ok(())
}

// ------------------------------------------------------------------ run

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_job_workers_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin-job-workers-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut ids = fixture(&owner).await?;
    ids.person = person(&owner).await?;
    jobs::restored_addresses(&owner, &ids).await?;
    let all = cases();
    assert_eq!(all.len(), 30);
    for case in &all {
        eprintln!("running {} / {}", case.worker, case.label);
        seed(&owner, case, &ids).await?;
        let base = audit_base(&owner).await?;
        let mut listeners = Vec::new();
        for channel in CHANNELS {
            listeners.push(db.listen(channel).await?);
        }
        let server = sfu(case.lk).await;
        let requeue = case.label == "stale-running-reclaimed";
        // A normal poll must leave peer-owned jobs alone. Requeue only
        // this fixture's abandoned row and check its original recovery.
        if requeue {
            native_tick(&db, case, None).await?;
        }
        for after in [false, true] {
            if after && requeue {
                let sql=match case.worker {
                    "bulk-role-jobs"=>"UPDATE bulk_role_jobs SET status='queued' WHERE id=880001 AND status='running'",
                    "email-address-policy-jobs"=>"UPDATE eap_apply_jobs SET status='queued' WHERE id=880001 AND status='running'",
                    _=>unreachable!()
                };
                assert_eq!(owner.execute(sql, &[]).await?, 1);
            }
            if after {
                native_tick(&db, case, (case.lk != Lk::Unset).then_some(server.addr)).await?;
            }
            let audit=owner.query("SELECT user_id, action, target_type, target_id, notes, after_state::text FROM admin_audit_log WHERE id>$1 ORDER BY id", &[&base]).await?;
            for row in &audit {
                assert_eq!(row.get::<_, i64>("user_id"), ids.act);
            }
            let mut notices = Vec::new();
            for (listener, channel) in listeners.iter_mut().zip(CHANNELS) {
                for payload in listener.drain(&owner).await? {
                    assert_eq!(channel, "identity_transition");
                    notices.push(serde_json::from_str::<Value>(&payload)?);
                }
            }
            let calls = server.calls.lock().unwrap().clone();
            if case.worker != "identity-transitions" {
                assert!(notices.is_empty() && calls.is_empty());
            }
            match case.worker {
                "bulk-role-jobs" => jobs::bulk(&owner, case, &ids, after, &audit).await?,
                "email-address-policy-jobs" => {
                    assert!(audit.is_empty());
                    jobs::addresses(&owner, case, &ids, after).await?;
                }
                "identity-operations" => {
                    jobs::operations(&owner, case, &ids, after, &audit).await?
                }
                "identity-transitions" => {
                    assert!(audit.is_empty());
                    transitions::check(&owner, case, &ids, after, &calls, &notices).await?;
                }
                _ => panic!("unknown worker {}", case.worker),
            }
        }
        reset(&owner, case, &ids).await?;
    }
    drop_person(&owner, ids.person).await?;
    cleanup(&owner, &ids).await
}

async fn cleanup(owner: &Client, ids: &Ids) -> Result<(), BoxError> {
    owner.batch_execute(&sub("DELETE FROM admin_role_assignments WHERE user_id IN ($ACT,$T1,$T2,$T3); DELETE FROM mailboxes WHERE user_id IN ($ACT,$T1,$T2,$T3); DELETE FROM users WHERE id IN ($ACT,$T1,$T2,$T3); DELETE FROM domains WHERE id IN ($DOM,$DOM2)",ids)).await?;
    Ok(())
}

async fn reset(owner: &Client, case: &Case, ids: &Ids) -> Result<(), BoxError> {
    // Effects of a transition that completed leave link events; the reset removes them too.
    owner
        .batch_execute(&sub(reset_sql(case.worker), ids))
        .await
        .map_err(|e| format!("reset: {}", db_text(&e)))?;
    if case.worker == "email-address-policy-jobs" {
        jobs::restored_addresses(owner, ids).await?;
    }
    Ok(())
}

async fn seed(owner: &Client, case: &Case, ids: &Ids) -> Result<(), BoxError> {
    reset(owner, case, ids).await?;
    for sql in &case.seed {
        if sql.is_empty() {
            continue;
        }
        owner
            .simple_query(&sub(sql, ids))
            .await
            .map_err(|e| format!("seed `{sql}`: {}", db_text(&e)))?;
    }
    Ok(())
}

struct Sfu {
    calls: Arc<Mutex<Vec<String>>>,
    addr: std::net::SocketAddr,
}

async fn sfu(mode: Lk) -> Sfu {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let capture = calls.clone();
    let addr = common::fake_upstream(move |request| {
        let capture = capture.clone();
        async move {
            use http_body_util::BodyExt;
            let authorized = request.headers().contains_key("authorization");
            let path = request.uri().path().to_owned();
            let bytes = request.into_body().collect().await.unwrap().to_bytes();
            let mut fields = Vec::new();
            let mut rest = bytes.as_ref();
            while rest.len() >= 2 {
                let length = rest[1] as usize;
                if rest.len() < 2 + length {
                    break;
                }
                fields.push(String::from_utf8_lossy(&rest[2..2 + length]).into_owned());
                rest = &rest[2 + length..];
            }
            capture
                .lock()
                .unwrap()
                .push(format!("{path}:{}:auth={authorized}", fields.join("|")));
            match mode {
                Lk::Unavailable => hyper::Response::builder()
                    .status(503)
                    .header("content-type", "application/json")
                    .body(common::full(
                        "{\"code\":\"unavailable\",\"msg\":\"SFU unavailable\"}",
                    ))
                    .unwrap(),
                Lk::Missing => hyper::Response::builder()
                    .status(404)
                    .header("content-type", "application/json")
                    .body(common::full(
                        "{\"code\":\"not_found\",\"msg\":\"participant missing\"}",
                    ))
                    .unwrap(),
                _ => hyper::Response::builder()
                    .header("content-type", "application/protobuf")
                    .body(common::full(""))
                    .unwrap(),
            }
        }
    })
    .await;
    Sfu { calls, addr }
}

async fn audit_base(owner: &Client) -> Result<i64, BoxError> {
    Ok(owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0))
}

fn db_text(error: &tokio_postgres::Error) -> String {
    error.as_db_error().map_or_else(
        || error.to_string(),
        |d| format!("{} ({})", d.message(), d.code().code()),
    )
}

// ------------------------------------------------------------------ ticks

async fn native_tick(
    db: &Db,
    case: &Case,
    sfu: Option<std::net::SocketAddr>,
) -> Result<(), BoxError> {
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
        .map_err(|e| e.0)?
        .with_audit_keys(String::new(), HMAC.into());
    match case.worker {
        "bulk-role-jobs" => {
            let w = BulkRoleJobs { db: worker };
            let result = w.tick().await;
            if case.label == "reducer-raise-marks-error" {
                assert_eq!(result.unwrap_err(), jobs::BULK_FAILURE);
            } else {
                result?;
            }
        }
        "email-address-policy-jobs" => {
            let w = EapJobs::new(worker);
            let result = w.tick().await;
            if case.label == "reducer-error-marks-error" {
                assert_eq!(result.unwrap_err(), jobs::POLICY_FAILURE);
            } else {
                result?;
            }
        }
        "identity-operations" => {
            let result = IdentityOperations::new(worker).tick().await;
            if case.label == "diagnostics-failure-budget-exhausted" {
                let error = result.unwrap_err();
                assert!(
                    error.contains("settle failed") && error.contains("23514"),
                    "{error}"
                );
            } else {
                result?;
            }
        }
        _ => {
            let rooms = sfu.map(|addr| Rooms {
                endpoint: format!("http://{addr}"),
                key: LK_KEY.into(),
                secret: LK_SECRET.into(),
            });
            IdentityTransitions::new(worker, rooms).tick().await;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn livekit_eviction_waits_for_the_horizon() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin-job-workers-horizon") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut ids = fixture(&owner).await?;
    ids.person = person(&owner).await?;
    let case = Case {
        worker: "identity-transitions",
        label: "horizon",
        seed: transition(
            1,
            "effects_pending",
            &[(
                "livekit_sessions",
                &[("room-a|u:1", "now()+interval '4 seconds'")],
            )],
        ),
        lk: Lk::Ok,
    };
    let result = async {
        seed(&owner, &case, &ids).await?;
        let server = sfu(Lk::Ok).await;
        let started = std::time::Instant::now();
        native_tick(&db, &case, Some(server.addr)).await?;
        let calls = server.calls.lock().unwrap().len();
        assert_eq!(calls, 2, "one kick, a wait for the horizon, one more kick");
        assert!(started.elapsed() >= std::time::Duration::from_millis(1000));
        let state = owner.query_one("SELECT e.state,t.completed_at IS NOT NULL FROM identity_transition_effects e JOIN identity_transition_effect_targets t USING (transition_id,effect_kind) WHERE e.transition_id::text LIKE 'bbbbbbbb-0000-4000-8000-%'",&[]).await?;
        assert_eq!(state.get::<_,&str>(0),"completed");
        assert!(state.get::<_,bool>(1));
        Ok::<_, BoxError>(())
    }
    .await;
    reset(&owner, &case, &ids).await?;
    drop_person(&owner, ids.person).await?;
    cleanup(&owner, &ids).await?;
    result
}

/// PostgreSQL SQLSTATE 57014 (`query_canceled` / statement timeout) during `bulk_role_job_apply`
/// leaves the job queued for a later retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_role_jobs_57014_cancellation_leaves_job_queued() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin-job-workers-bulk-57014") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let ids = fixture(&owner).await?;
    let mut seed_sql = bulk_setup("NULL");
    seed_sql.push(job(90, "assign", 880002, "$T1", "queued", 1));
    let case = Case {
        worker: "bulk-role-jobs",
        label: "57014-cancel",
        seed: seed_sql,
        lk: Lk::Unset,
    };
    let result = async {
        seed(&owner, &case, &ids).await?;
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys(String::new(), HMAC.into());
        let locker = owner.transaction().await?;
        locker
            .batch_execute("LOCK TABLE admin_role_groups IN ACCESS EXCLUSIVE MODE")
            .await?;

        let w = BulkRoleJobs { db: worker };
        let err = w
            .process_once_bounded(std::time::Duration::from_millis(200))
            .await
            .expect_err("statement_timeout must return Err");
        assert!(err.contains("57014"), "expected SQLSTATE 57014, got: {err}");
        locker.rollback().await?;

        let (status, job_err): (String, Option<String>) = owner
            .query_one(
                "SELECT status, error FROM bulk_role_jobs WHERE id=880090",
                &[],
            )
            .await
            .map(|r| (r.get(0), r.get(1)))?;
        assert_eq!(status, "queued", "57014 cancellation must leave job queued");
        assert!(
            job_err.is_none(),
            "57014 cancellation must not write terminal error: {job_err:?}"
        );

        // Retry after the lock clears must run to completion.
        assert!(w.process_once().await?, "queued job should retry and run");
        let retried_status: String = owner
            .query_one("SELECT status FROM bulk_role_jobs WHERE id=880090", &[])
            .await?
            .get(0);
        assert_eq!(retried_status, "done");
        Ok::<_, BoxError>(())
    }
    .await;

    reset(&owner, &case, &ids).await?;
    cleanup(&owner, &ids).await?;
    result
}

#[tokio::test]
async fn identity_claim_with_a_nil_job_id_reports_the_bad_field() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin-job-workers-nil-id") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let ids = fixture(&owner).await?;
    let id = "00000000-0000-0000-0000-000000000000";
    let fixture = ops_job(1, "upgrade_backfill", "NULL", "{}", "{}")
        .replace("aaaaaaaa-0000-4000-8000-000000000001", id);
    owner.batch_execute(&sub(&fixture, &ids)).await?;
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
        .map_err(|e| e.0)?
        .with_audit_keys(String::new(), HMAC.into());
    let error = IdentityOperations::new(worker).tick().await.unwrap_err();
    assert_eq!(error, "identity job claim has a missing or nil jobId");
    let row = owner
        .query_one(
            "SELECT state,attempt_count,progress::text FROM identity_jobs WHERE id::text=$1",
            &[&id],
        )
        .await?;
    assert_eq!(row.get::<_, &str>(0), "running");
    assert_eq!(row.get::<_, i32>(1), 1);
    assert_eq!(jobs::json_column(&row, "progress")?, json!({}));
    owner
        .execute("DELETE FROM identity_jobs WHERE id::text=$1", &[&id])
        .await?;
    cleanup(&owner, &ids).await
}
