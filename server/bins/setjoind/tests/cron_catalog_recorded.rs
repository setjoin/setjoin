//! Real scheduler claims for the SQL maintenance catalog. Each case exercises
//! a deferred poll, one due callback and its committed domain and audit effects.
use setjoin_worker_adapters::supervisor::{
    schedule::{next_due_utc, scheduled_task_for_cron, ScheduleRunner, ScheduleRunnerConfig},
    SupervisorConfig, WorkerSupervisor,
};
mod common;
use common::BoxError;
use setjoin_conformance::harness::{Db, Listener};
use tokio_postgres::{Client, SimpleQueryMessage};

const HMAC: &str = "gofree-cron-catalog-test-hmac-key";
const CHANNELS: [&str; 6] = [
    "config_changed",
    "user_disabled",
    "user_deleted",
    "rules_changed",
    "spam_train",
    "admin:alert",
];
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `$MB`, `$USER` in seeds and observations are the fixture ids.
struct Case {
    task: &'static str,
    /// Local wall-clock time of the tick.
    at: &'static str,
    seed: &'static [&'static str],
    observe: &'static [(&'static str, &'static str)],
    cleanup: &'static [&'static str],
}

const EVERY: &str = "2026-10-25 12:00";

const CASES: &[Case] = &[
    Case {
        task: "drain-outbound-hot",
        at: EVERY,
        seed: &["INSERT INTO outbound_queue_hot(message_id,from_addr,rcpt_addrs,raw_ref,mailbox_id,dedup_key,message_pk) VALUES ('gofree-cron-hot','a@x.test',ARRAY['b@x.test','c@x.test'],'ref-hot',$MB,'gofree-cron-dedup',91743)"],
        observe: &[
            ("hot", "SELECT to_jsonb(q)::text FROM outbound_queue_hot q WHERE mailbox_id=$MB AND message_id='gofree-cron-hot'"),
            ("queue", "SELECT to_jsonb(q)::text FROM outbound_queue q WHERE mailbox_id=$MB AND message_id='gofree-cron-hot'"),
        ],
        cleanup: &["DELETE FROM outbound_queue_hot WHERE mailbox_id=$MB AND message_id='gofree-cron-hot'", "DELETE FROM outbound_queue WHERE mailbox_id=$MB AND message_id='gofree-cron-hot'"],
    },
    Case {
        task: "dispatch-scheduled-actions",
        at: EVERY,
        seed: &[
            "INSERT INTO scheduled_actions(action_kind,fire_at,payload,mailbox_id) VALUES ('snooze', now()-interval '1 minute','{\"_test_outcome\":\"ok\",\"marker\":\"gofree-cron-dispatch-1ok\"}',$MB), ('snooze', now()-interval '1 minute','{\"_test_outcome\":\"retry\",\"marker\":\"gofree-cron-dispatch-2retry\"}',$MB), ('snooze', now()-interval '1 minute','{\"_test_outcome\":\"permanent_fail\",\"marker\":\"gofree-cron-dispatch-3fail\"}',$MB), ('snooze', now()+interval '1 hour','{\"_test_outcome\":\"ok\",\"marker\":\"gofree-cron-dispatch-4future\"}',$MB)",
        ],
        observe: &[
            ("actions", "SELECT payload->>'marker'||':'||status||':'||attempts||':'||coalesce(last_error,'')||':'||(fire_at>now()+interval '30 seconds') FROM scheduled_actions WHERE mailbox_id=$MB ORDER BY payload->>'marker'"),
            ("log", "SELECT a.payload->>'marker'||':'||l.from_status||'>'||l.to_status||':'||l.worker||':'||l.outcome||':'||coalesce(l.note,'') FROM scheduled_action_log l JOIN scheduled_actions a ON a.id=l.action_id WHERE a.mailbox_id=$MB ORDER BY a.payload->>'marker', l.id"),
        ],
        cleanup: &["DELETE FROM scheduled_action_log WHERE action_id IN (SELECT id FROM scheduled_actions WHERE mailbox_id=$MB)", "DELETE FROM scheduled_actions WHERE mailbox_id=$MB"],
    },
    Case {
        task: "scan-due-reminders",
        at: EVERY,
        seed: &["INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,subject,is_flagged,flag_reminder_at) VALUES ($MB,1,'gofree-cron-flag','a@x.test','t','ref-flag',1,'gofree-cron-flag',true,now()-interval '1 hour')"],
        observe: &[
            ("flag", "SELECT id||':'||flag_reminder_at FROM messages WHERE mailbox_id=$MB AND message_id='gofree-cron-flag'"),
            ("reminders", "SELECT (payload->>'source_type')||':'||(payload->>'source_id')||':'||fire_at||':'||status||':'||action_kind||':'||(payload ?| ARRAY['title','body']) FROM scheduled_actions WHERE mailbox_id=$MB ORDER BY id"),
        ],
        cleanup: &["DELETE FROM scheduled_action_log WHERE action_id IN (SELECT id FROM scheduled_actions WHERE mailbox_id=$MB)", "DELETE FROM scheduled_actions WHERE mailbox_id=$MB", "DELETE FROM messages WHERE mailbox_id=$MB"],
    },
    Case {
        task: "retry-outbound-queue",
        at: EVERY,
        seed: &["INSERT INTO outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,mailbox_id,status,attempt_count,next_attempt_at) VALUES ('gofree-cron-q1','a@x.test',ARRAY['b@x.test'],'r1',$MB,'deferred',1,now()-interval '1 minute'), ('gofree-cron-q2','a@x.test',ARRAY['b@x.test'],'r2',$MB,'deferred',20,now()-interval '1 minute'), ('gofree-cron-q3','a@x.test',ARRAY['b@x.test'],'r3',$MB,'deferred',1,now()+interval '1 hour')"],
        observe: &[("queue", "SELECT message_id||':'||status||':'||attempt_count||':'||coalesce((next_attempt_at IS NULL)::text,'') FROM outbound_queue WHERE message_id LIKE 'gofree-cron-q%' ORDER BY message_id")],
        cleanup: &["DELETE FROM outbound_queue WHERE message_id LIKE 'gofree-cron-q%'"],
    },
    Case {
        task: "drain-journal-queue",
        at: EVERY,
        seed: &["INSERT INTO journal_queue(message_id,envelope_from,envelope_to,raw_ref,journal_mailbox_id,status) VALUES ('gofree-cron-j1','a@x.test','b@x.test','jr1',$MB,'pending'), ('gofree-cron-j2','a@x.test','b@x.test','jr2',$MB,'deferred')"],
        observe: &[
            ("journal", "SELECT message_id||':'||status||':'||attempt_count||':'||replace(coalesce(last_error,''),$MB::text,'MB')||':'||coalesce((next_attempt_at>now())::text,'') FROM journal_queue WHERE message_id LIKE 'gofree-cron-j%' ORDER BY message_id"),
            ("materialised", "SELECT message_id||':'||is_read||':'||held FROM messages WHERE mailbox_id=$MB ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM journal_queue WHERE message_id LIKE 'gofree-cron-j%'", "DELETE FROM messages WHERE mailbox_id=$MB"],
    },
    Case {
        task: "retry-journal-queue",
        at: EVERY,
        seed: &["INSERT INTO journal_queue(message_id,envelope_from,envelope_to,raw_ref,journal_mailbox_id,status,attempt_count,next_attempt_at) VALUES ('gofree-cron-j1','a@x.test','b@x.test','jr1',$MB,'pending',0,NULL), ('gofree-cron-j2','a@x.test','b@x.test','jr2',$MB,'deferred',1,now()-interval '1 minute'), ('gofree-cron-j3','a@x.test','b@x.test','jr3',$MB,'deferred',1,now()+interval '1 hour')"],
        observe: &[
            ("journal", "SELECT message_id||':'||status||':'||attempt_count||':'||replace(coalesce(last_error,''),$MB::text,'MB')||':'||coalesce((next_attempt_at>now()+interval '5 minutes')::text,'') FROM journal_queue WHERE message_id LIKE 'gofree-cron-j%' ORDER BY message_id"),
            ("materialised", "SELECT message_id||':'||is_read||':'||held FROM messages WHERE mailbox_id=$MB ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM journal_queue WHERE message_id LIKE 'gofree-cron-j%'", "DELETE FROM messages WHERE mailbox_id=$MB"],
    },
    Case {
        task: "prune-ws-subscriptions",
        at: EVERY,
        seed: &["INSERT INTO ws_subscriptions(connection_id,session_id,user_id,last_ping_at) VALUES ('gofree-cron-ws-stale','s',$USER,now()-interval '10 minutes'), ('gofree-cron-ws-fresh','s',$USER,now())"],
        observe: &[("subscriptions", "SELECT connection_id FROM ws_subscriptions WHERE connection_id LIKE 'gofree-cron-ws-%' ORDER BY 1")],
        cleanup: &["DELETE FROM ws_subscriptions WHERE connection_id LIKE 'gofree-cron-ws-%'"],
    },
    Case {
        task: "prune-used-password-reset-tokens",
        at: EVERY,
        seed: &["INSERT INTO used_password_reset_tokens(token_hash,created_at) VALUES ('gofree-cron-pw-old',now()-interval '1 hour'), ('gofree-cron-pw-new',now())"],
        observe: &[("tokens", "SELECT token_hash FROM used_password_reset_tokens WHERE token_hash LIKE 'gofree-cron-pw-%' ORDER BY 1")],
        cleanup: &["DELETE FROM used_password_reset_tokens WHERE token_hash LIKE 'gofree-cron-pw-%'"],
    },
    Case {
        task: "approval-expire-due",
        at: EVERY,
        seed: &["INSERT INTO approval_requests(consumer_type,subject,payload,approver_kind,approver_ref,expires_at,status) VALUES ('rbac.jit_activation','gofree-cron-approval-1due','{}','user',$USER,now()-interval '1 minute','pending'), ('rbac.jit_activation','gofree-cron-approval-2open','{}','user',$USER,now()+interval '1 hour','pending')"],
        observe: &[("approvals", "SELECT subject||':'||status FROM approval_requests WHERE subject LIKE 'gofree-cron-approval-%' ORDER BY subject")],
        cleanup: &["DELETE FROM approval_requests WHERE subject LIKE 'gofree-cron-approval-%'"],
    },
    Case {
        task: "health-check",
        at: EVERY,
        // The health callback requires both rolling monthly partitions.
        seed: &["SELECT create_monthly_partitions()", "DELETE FROM health_history WHERE checked_at > now() - interval '5 minutes'"],
        observe: &[("health", "SELECT check_name||':'||status FROM health_history WHERE checked_at>now()-interval '5 minutes' ORDER BY (check_name LIKE 'partition:%'), CASE WHEN check_name LIKE 'partition:%' THEN check_name COLLATE \"C\" END, id")],
        cleanup: &["DELETE FROM health_history WHERE checked_at > now() - interval '5 minutes'"],
    },
    Case {
        task: "refresh-antiphish-contact-graph",
        at: EVERY,
        seed: &["INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,from_name,thread_id,raw_ref,size_bytes) VALUES ($MB,1,'gofree-cron-mv','gofree-cron-mv@x.test','Gofree Cron','t','ref-mv',1)"],
        observe: &[("graph", "SELECT sender_email||':'||sender_name||':'||message_count FROM antiphish_contact_graph WHERE sender_email LIKE 'gofree-cron-mv@%'")],
        cleanup: &["DELETE FROM messages WHERE mailbox_id=$MB", "REFRESH MATERIALIZED VIEW antiphish_contact_graph"],
    },
    Case {
        task: "reset-sending-quotas",
        at: "2026-10-25 12:00",
        seed: &["UPDATE mailboxes SET sending_sent_today=7, sending_quota_reset_at=current_date-1 WHERE id=$MB"],
        observe: &[("mailbox", "SELECT sending_sent_today||':'||(sending_quota_reset_at=current_date) FROM mailboxes WHERE id=$MB")],
        cleanup: &[],
    },
    Case {
        task: "prune-auth-lockouts",
        at: EVERY,
        seed: &["INSERT INTO auth_lockouts(lockout_key,failed_count,locked_until,updated_at) VALUES ('gofree-cron-lock-1expired-threshold',5,now()-interval '1 hour',now()-interval '2 hours'), ('gofree-cron-lock-2expired-fresh-counter',2,now()-interval '1 hour',now()), ('gofree-cron-lock-3expired-stale-counter',2,now()-interval '1 hour',now()-interval '2 days'), ('gofree-cron-lock-4active',5,now()+interval '10 minutes',now()), ('gofree-cron-lock-5toolong',5,now()+interval '30 hours',now())"],
        observe: &[("lockouts", "SELECT lockout_key||':'||failed_count||':'||(locked_until>now()+interval '8 hours 1 minute') FROM auth_lockouts WHERE lockout_key LIKE 'gofree-cron-lock-%' ORDER BY 1")],
        cleanup: &["DELETE FROM auth_lockouts WHERE lockout_key LIKE 'gofree-cron-lock-%'"],
    },
    Case {
        task: "enforce-retention",
        at: "2026-10-25 02:05",
        seed: &[
            "INSERT INTO retention_policies(name,retain_days,action,is_default) VALUES ('gofree-cron-retention',1,'delete',false)",
            "INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,received_at) VALUES ($MB,1,'gofree-cron-ret-1expired','a@x.test','t','ref-r1',1,now()), ($MB,1,'gofree-cron-ret-2live','a@x.test','t','ref-r2',1,now())",
            "INSERT INTO message_retention_tags(message_id,received_at,policy_id,expires_at) SELECT m.id,m.received_at,(SELECT id FROM retention_policies WHERE name='gofree-cron-retention'),CASE WHEN m.message_id LIKE '%1expired' THEN now()-interval '1 hour' ELSE now()+interval '1 day' END FROM messages m WHERE m.mailbox_id=$MB",
        ],
        observe: &[
            ("messages", "SELECT message_id FROM messages WHERE mailbox_id=$MB ORDER BY 1"),
            ("tags", "SELECT count(*)::text FROM message_retention_tags t JOIN retention_policies p ON p.id=t.policy_id WHERE p.name='gofree-cron-retention'"),
            ("trace", "SELECT event||':'||message_id FROM message_trace WHERE message_id LIKE 'gofree-cron-ret-%' ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM message_retention_tags WHERE policy_id IN (SELECT id FROM retention_policies WHERE name='gofree-cron-retention')", "DELETE FROM messages WHERE mailbox_id=$MB", "DELETE FROM message_trace WHERE message_id LIKE 'gofree-cron-ret-%'", "DELETE FROM retention_policies WHERE name='gofree-cron-retention'"],
    },
    Case {
        task: "purge-deleted-messages",
        at: "2026-10-25 02:30",
        seed: &["INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,is_deleted,deleted_at) VALUES ($MB,1,'gofree-cron-del-1old','a@x.test','t','gofree-cron-ref-old',1,true,now()-interval '2 months'), ($MB,1,'gofree-cron-del-2recent','a@x.test','t','gofree-cron-ref-recent',1,true,now()-interval '1 day')"],
        observe: &[
            ("messages", "SELECT message_id FROM messages WHERE mailbox_id=$MB ORDER BY 1"),
            ("orphans", "SELECT raw_ref FROM orphaned_message_blobs WHERE raw_ref LIKE 'gofree-cron-ref-%' ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM messages WHERE mailbox_id=$MB", "DELETE FROM orphaned_message_blobs WHERE raw_ref LIKE 'gofree-cron-ref-%'"],
    },
    Case {
        task: "prune-dmarc-reports",
        at: "2026-10-25 03:00",
        seed: &["INSERT INTO dmarc_reports(domain,report_uri,begin_time,end_time) VALUES ('gofree-cron-dmarc-old.test','u',now()-interval '201 days',now()-interval '200 days'), ('gofree-cron-dmarc-new.test','u',now()-interval '2 days',now()-interval '1 day')"],
        observe: &[("reports", "SELECT domain FROM dmarc_reports WHERE domain LIKE 'gofree-cron-dmarc-%' ORDER BY 1")],
        cleanup: &["DELETE FROM dmarc_reports WHERE domain LIKE 'gofree-cron-dmarc-%'"],
    },
    Case {
        task: "prune-spam",
        at: "2026-10-25 03:15",
        seed: &["DELETE FROM user_spam_model WHERE user_id=$USER", "INSERT INTO user_spam_model(user_id,model_bytes,trained_at,disabled) VALUES ($USER,'\\x00',now()-interval '400 days',false)"],
        observe: &[("models", "SELECT 'model:'||disabled FROM user_spam_model WHERE user_id=$USER")],
        cleanup: &["DELETE FROM user_spam_model WHERE user_id=$USER"],
    },
    Case {
        task: "prune-log-tables",
        at: "2026-10-25 03:30",
        seed: &[
            "INSERT INTO system_config(key,value) VALUES ('log_retention_message_trace_days','1') ON CONFLICT(key) DO UPDATE SET value='1'",
            "INSERT INTO message_trace(message_id,event,from_addr,rcpt_addr,occurred_at) VALUES ('gofree-cron-trace-old','received','a','b',now()-interval '3 days'), ('gofree-cron-trace-new','received','a','b',now())",
        ],
        observe: &[("trace", "SELECT message_id FROM message_trace WHERE message_id LIKE 'gofree-cron-trace-%' ORDER BY 1")],
        cleanup: &["DELETE FROM message_trace WHERE message_id LIKE 'gofree-cron-trace-%'", "UPDATE system_config SET value='30' WHERE key='log_retention_message_trace_days'"],
    },
    Case {
        task: "prune-ca-signin-log",
        at: "2026-10-25 03:45",
        seed: &["INSERT INTO ca_signin_log(occurred_at,decision,correlation_id) VALUES (now()-interval '40 days','allow','gofree-cron-ca-old'), (now(),'allow','gofree-cron-ca-new')"],
        observe: &[("signins", "SELECT correlation_id FROM ca_signin_log WHERE correlation_id LIKE 'gofree-cron-ca-%' ORDER BY 1")],
        cleanup: &["SELECT set_config('ca.signin_log_prune','on',false)", "DELETE FROM ca_signin_log WHERE correlation_id LIKE 'gofree-cron-ca-%'"],
    },
    Case {
        task: "prune-login-events",
        at: "2026-10-25 04:00",
        seed: &["DROP TABLE IF EXISTS login_events_2020_01", "CREATE TABLE login_events_2020_01 PARTITION OF login_events FOR VALUES FROM ('2020-01-01') TO ('2020-02-01')"],
        observe: &[("partition", "SELECT (to_regclass('login_events_2020_01') IS NOT NULL)::text")],
        cleanup: &["DROP TABLE IF EXISTS login_events_2020_01"],
    },
    Case {
        task: "prune-session-runtime",
        at: "2026-10-25 04:15",
        seed: &[
            "INSERT INTO session_revocations(user_id,scope,jti,reason,expires_at) VALUES ($USER,'jti','gofree-cron-rev-expired','r',now()-interval '1 hour'), ($USER,'jti','gofree-cron-rev-live','r',now()+interval '1 hour')",
            "INSERT INTO session_activity(jti,user_id,last_activity) VALUES ('gofree-cron-act-old',$USER,now()-interval '8 days'), ('gofree-cron-act-new',$USER,now())",
        ],
        observe: &[
            ("revocations", "SELECT jti FROM session_revocations WHERE jti LIKE 'gofree-cron-rev-%' ORDER BY 1"),
            ("activity", "SELECT jti FROM session_activity WHERE jti LIKE 'gofree-cron-act-%' ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM session_revocations WHERE jti LIKE 'gofree-cron-rev-%'", "DELETE FROM session_activity WHERE jti LIKE 'gofree-cron-act-%'"],
    },
    Case {
        task: "prune-changes-journal",
        at: "2026-10-25 04:30",
        seed: &["INSERT INTO jmap_changes_journal(mailbox_id,state_seq,entity_id,op,created_at,datatype) VALUES ($MB,900001,1,'created',now()-interval '40 days','Email'), ($MB,900002,2,'created',now(),'Email')"],
        observe: &[("journal", "SELECT state_seq::text FROM jmap_changes_journal WHERE mailbox_id=$MB ORDER BY 1")],
        cleanup: &["DELETE FROM jmap_changes_journal WHERE mailbox_id=$MB"],
    },
    Case {
        task: "prune-bulk-role-jobs",
        at: "2026-10-25 03:45",
        seed: &["INSERT INTO bulk_role_jobs(op,error,role_id,actor_id,user_ids,total,status,updated_at) VALUES ('assign','gofree-cron-1done-old',1,1,ARRAY[1]::bigint[],1,'done',now()-interval '40 days'), ('assign','gofree-cron-2error-old',1,1,ARRAY[1]::bigint[],1,'error',now()-interval '40 days'), ('assign','gofree-cron-3pending-old',1,1,ARRAY[1]::bigint[],1,'queued',now()-interval '40 days'), ('assign','gofree-cron-4done-new',1,1,ARRAY[1]::bigint[],1,'done',now())"],
        observe: &[("jobs", "SELECT error||':'||status FROM bulk_role_jobs WHERE error LIKE 'gofree-cron-%' ORDER BY 1")],
        cleanup: &["DELETE FROM bulk_role_jobs WHERE error LIKE 'gofree-cron-%'"],
    },
    Case {
        task: "prune-greylist",
        at: "2026-10-25 03:30",
        seed: &["INSERT INTO greylist(ip,sender,recipient,last_seen,whitelisted) VALUES ('192.0.2.1','gofree-cron-grey-1old','r',now()-interval '30 days',false), ('192.0.2.1','gofree-cron-grey-2old-white','r',now()-interval '30 days',true), ('192.0.2.1','gofree-cron-grey-3new','r',now(),false)"],
        observe: &[("greylist", "SELECT sender FROM greylist WHERE sender LIKE 'gofree-cron-grey-%' ORDER BY 1")],
        cleanup: &["DELETE FROM greylist WHERE sender LIKE 'gofree-cron-grey-%'"],
    },
    Case {
        task: "prune-health-history",
        at: "2026-10-25 03:00",
        seed: &["INSERT INTO health_history(checked_at,check_name,status) VALUES (now()-interval '200 days','gofree-cron-hh-old','ok'), (now(),'gofree-cron-hh-new','ok')"],
        observe: &[("history", "SELECT check_name FROM health_history WHERE check_name LIKE 'gofree-cron-hh-%' ORDER BY 1")],
        cleanup: &["DELETE FROM health_history WHERE check_name LIKE 'gofree-cron-hh-%'"],
    },
    Case {
        task: "prune-vacation-replies",
        at: "2026-10-25 04:00",
        seed: &["INSERT INTO vacation_replies(sender_email,mailbox_id,vacation_start,replied_at) VALUES ('gofree-cron-vac-old@x.test',$MB,current_date,now()-interval '60 days'), ('gofree-cron-vac-new@x.test',$MB,current_date,now())"],
        observe: &[("replies", "SELECT sender_email FROM vacation_replies WHERE mailbox_id=$MB ORDER BY 1")],
        cleanup: &["DELETE FROM vacation_replies WHERE mailbox_id=$MB"],
    },
    Case {
        task: "purge-expired-tokens",
        at: "2026-10-25 04:00",
        seed: &[
            "INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at) VALUES ($USER,'\\x676f667265652d63726f6e2d6f6c64','access',now()-interval '60 days'), ($USER,'\\x676f667265652d63726f6e2d6e6577','access',now()+interval '1 day')",
            "INSERT INTO scim_tokens(name,token_hash,expires_at) VALUES ('gofree-cron-scim-old','h1',now()-interval '60 days'), ('gofree-cron-scim-new','h2',now()+interval '1 day')",
        ],
        observe: &[
            ("oauth", "SELECT encode(token_hash,'escape') FROM oauth_tokens WHERE user_id=$USER ORDER BY 1"),
            ("scim", "SELECT name FROM scim_tokens WHERE name LIKE 'gofree-cron-scim-%' ORDER BY 1"),
        ],
        cleanup: &["DELETE FROM oauth_tokens WHERE user_id=$USER", "DELETE FROM scim_tokens WHERE name LIKE 'gofree-cron-scim-%'"],
    },
    Case {
        task: "purge-saml-assertions",
        at: "2026-10-26 04:15",
        seed: &["INSERT INTO used_saml_assertions(assertion_id,used_at) VALUES ('gofree-cron-saml-old',now()-interval '60 days'), ('gofree-cron-saml-new',now())"],
        observe: &[("assertions", "SELECT assertion_id FROM used_saml_assertions WHERE assertion_id LIKE 'gofree-cron-saml-%' ORDER BY 1")],
        cleanup: &["DELETE FROM used_saml_assertions WHERE assertion_id LIKE 'gofree-cron-saml-%'"],
    },
    Case {
        task: "create-monthly-partitions",
        at: "2026-10-25 00:00",
        seed: &["DROP TABLE IF EXISTS login_events_nextmonth_probe", "DO $$ BEGIN EXECUTE format('DROP TABLE IF EXISTS %I', 'login_events_'||to_char(now()+interval '1 month','YYYY_MM')); END $$"],
        observe: &[("partition", "SELECT (to_regclass('login_events_'||to_char(now()+interval '1 month','YYYY_MM')) IS NOT NULL)::text")],
        cleanup: &[],
    },
];

#[tokio::test]
async fn cron_catalog_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-catalog-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let ids = fixture(&owner).await?;
    let (user, mailbox) = ids;
    assert_eq!(CASES.len(), 29);
    for case in CASES {
        run_case(&db, &owner, case, ids).await?;
        for sql in case.cleanup {
            owner
                .simple_query(&substitute(sql, ids))
                .await
                .map_err(|e| format!("cleanup {sql}: {}", db_text(&e)))?;
        }
    }
    owner
        .batch_execute(&format!(
            "DELETE FROM mailboxes WHERE id={mailbox}; DELETE FROM users WHERE id={user}; DELETE FROM domains WHERE name='gofree-cron.test'"
        ))
        .await?;
    Ok(())
}

async fn fixture(owner: &Client) -> Result<(i64, i64), BoxError> {
    owner.batch_execute("DELETE FROM mailboxes WHERE email='gofree-cron@gofree-cron.test'; DELETE FROM users WHERE username='gofree-cron'; DELETE FROM domains WHERE name='gofree-cron.test'").await?;
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name) VALUES ('gofree-cron.test') RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let user: i64 = owner.query_one("INSERT INTO users(username,domain_id,email,display_name) VALUES ('gofree-cron',$1,'gofree-cron@gofree-cron.test','Gofree Cron') RETURNING id", &[&domain]).await?.get(0);
    let mailbox: i64 = owner.query_one("INSERT INTO mailboxes(user_id,domain_id,email,display_name,is_primary) VALUES ($1,$2,'gofree-cron@gofree-cron.test','Gofree Cron',true) RETURNING id", &[&user, &domain]).await?.get(0);
    Ok((user, mailbox))
}

fn substitute(sql: &str, (user, mailbox): (i64, i64)) -> String {
    sql.replace("$MB", &mailbox.to_string())
        .replace("$USER", &user.to_string())
}

async fn run_case(db: &Db, owner: &Client, case: &Case, ids: (i64, i64)) -> Result<(), BoxError> {
    eprintln!("running {}", case.task);
    for sql in case.cleanup {
        owner
            .simple_query(&substitute(sql, ids))
            .await
            .map_err(|e| format!("reset {sql}: {}", db_text(&e)))?;
    }
    for sql in case.seed {
        owner
            .simple_query(&substitute(sql, ids))
            .await
            .map_err(|e| format!("seed {sql}: {}", db_text(&e)))?;
    }
    let mut listeners = Vec::new();
    for channel in CHANNELS {
        listeners.push(db.listen(channel).await?);
    }
    let audit_base: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let mut config =
        SupervisorConfig::new(db.worker_dsn()).with_audit_keys(String::new(), HMAC.into());
    let ddl = case.task == "create-monthly-partitions";
    if ddl {
        config = config.with_owner_dsn(Some(db.dsn.clone()));
    }
    let supervisor = WorkerSupervisor::boot(config).await?;
    let ctx = supervisor.ctx();
    let task = scheduled_task_for_cron(case.task, "UTC")?;
    let tick_time = format!("{}:00Z", case.at.replace(' ', "T")).parse::<jiff::Timestamp>()?;
    let period = match case.task {
        "drain-outbound-hot" => 2,
        "approval-expire-due" => 3,
        "prune-used-password-reset-tokens"
        | "prune-auth-lockouts"
        | "health-check"
        | "refresh-antiphish-contact-graph" => 300,
        "dispatch-scheduled-actions"
        | "scan-due-reminders"
        | "retry-outbound-queue"
        | "drain-journal-queue"
        | "retry-journal-queue"
        | "prune-ws-subscriptions" => 60,
        _ => 1,
    };
    assert_eq!(
        next_due_utc(
            &task.spec.schedule_spec,
            tick_time - jiff::SignedDuration::from_secs(period)
        )?,
        tick_time,
        "{}",
        case.task
    );
    let runner = ScheduleRunner::new(vec![task], ScheduleRunnerConfig::default());
    assert_eq!(runner.claimable_names(false).is_empty(), ddl);
    owner
        .execute(
            "DELETE FROM worker_schedules WHERE task_name=$1",
            &[&case.task],
        )
        .await?;
    runner.register_all(&ctx.schedule_store).await?;
    let before = rows(owner, case, ids).await?;
    // Exercise a real poll while the task is not due. Neither the business
    // state nor the audit and notification channels may be changed.
    owner
        .execute(
            "UPDATE worker_schedules SET next_due_at=now()+interval '1 hour' WHERE task_name=$1",
            &[&case.task],
        )
        .await?;
    assert_eq!(runner.tick_once(ctx).await?, 0);
    assert_eq!(rows(owner, case, ids).await?, before);
    check_events(owner, &mut listeners, audit_base, false).await?;
    owner
        .execute(
            "UPDATE worker_schedules SET next_due_at=now()-interval '1 minute' WHERE task_name=$1",
            &[&case.task],
        )
        .await?;
    assert_eq!(runner.tick_once(ctx).await?, 1);
    let schedule=owner.query_one(
        "SELECT last_outcome,last_error,lease_owner IS NULL,fencing_token,next_due_at>now()-interval '1 minute' FROM worker_schedules WHERE task_name=$1",
        &[&case.task]).await?;
    assert_eq!(
        schedule.get::<_, Option<&str>>(0),
        Some("ok"),
        "{} {:?}",
        case.task,
        schedule.get::<_, Option<&str>>(1)
    );
    assert_eq!(schedule.get::<_, Option<&str>>(1), None);
    assert!(schedule.get::<_, bool>(2) && schedule.get::<_, bool>(4));
    assert_eq!(schedule.get::<_, i64>(3), 1);
    let after = rows(owner, case, ids).await?;
    check_effects(owner, case, &before, &after).await?;
    check_events(
        owner,
        &mut listeners,
        audit_base,
        case.task == "approval-expire-due",
    )
    .await?;
    owner
        .execute(
            "DELETE FROM worker_schedules WHERE task_name=$1",
            &[&case.task],
        )
        .await?;
    Ok(())
}

type Rows = std::collections::BTreeMap<&'static str, Vec<String>>;

async fn rows(owner: &Client, case: &Case, ids: (i64, i64)) -> Result<Rows, BoxError> {
    let mut rows = Rows::new();
    for &(label, sql) in case.observe {
        assert!(rows
            .insert(label, text_rows(owner, &substitute(sql, ids)).await?)
            .is_none());
    }
    Ok(rows)
}

async fn check_events(
    owner: &Client,
    listeners: &mut [Listener],
    base: i64,
    approval: bool,
) -> Result<(), BoxError> {
    for (channel, listener) in CHANNELS.iter().zip(listeners) {
        let payloads = listener.drain(owner).await?;
        assert!(payloads.is_empty(), "unexpected {channel} {payloads:?}");
    }
    let audit=owner.query("SELECT action,target_type,notes,target_id FROM admin_audit_log WHERE id>$1 ORDER BY id",&[&base]).await?;
    assert_eq!(audit.len(), usize::from(approval));
    if approval {
        let request = owner
            .query_one(
                "SELECT id FROM approval_requests WHERE subject='gofree-cron-approval-1due'",
                &[],
            )
            .await?;
        assert_eq!(audit[0].get::<_, &str>(0), "approval_expired");
        assert_eq!(audit[0].get::<_, &str>(1), "approval_request");
        assert_eq!(audit[0].get::<_, &str>(2), "approval window expired");
        assert_eq!(
            audit[0].get::<_, Option<i64>>(3),
            request.get::<_, Option<i64>>(0)
        );
    }
    Ok(())
}
/// Keep each surviving fixture row byte-for-byte. Require the seed cardinality
/// and the number removed so an empty fixture can never satisfy a pruning case.
fn prune(
    before: &[String],
    after: &[String],
    total: usize,
    count: usize,
    expired: impl Fn(&str) -> bool,
) {
    assert_eq!(before.len(), total);
    let kept: Vec<_> = before
        .iter()
        .filter(|value| !expired(value))
        .cloned()
        .collect();
    assert_eq!(kept.len(), total - count);
    assert_eq!(after, kept);
}

fn check_dispatch(before: &Rows, after: &Rows) {
    assert!(before["log"].is_empty());
    assert_eq!(before["actions"].len(), 4);
    assert_eq!(after["actions"].len(), 4);
    let mut log = Vec::new();
    for (i, (seed, updated)) in before["actions"].iter().zip(&after["actions"]).enumerate() {
        let (marker, initial) = seed.split_once(':').unwrap();
        if i == 3 {
            assert_eq!(initial, "pending:0::true");
            assert_eq!(updated, seed);
            continue;
        }
        assert_eq!(initial, "pending:0::false");
        let (state, outcome, reason, delayed) = match i {
            0 => ("done", "done", "", false),
            1 => ("pending", "retry", "test hook", true),
            2 => ("failed", "failed", "test hook", false),
            _ => unreachable!(),
        };
        assert_eq!(updated, &format!("{marker}:{state}:1:{reason}:{delayed}"));
        log.push(format!("{marker}:pending>processing:cron:claimed:"));
        log.push(format!(
            "{marker}:processing>{state}:cron:{outcome}:test hook"
        ));
    }
    assert_eq!(after["log"], log);
}

async fn check_health(owner: &Client, entries: &[String]) -> Result<(), BoxError> {
    let checks = [
        "replication_lag_seconds",
        "outbound_queue_depth",
        "outbound_queue_age_minutes",
        "journal_queue_depth",
        "journal_dead_letter",
        "scheduled_actions_depth",
        "scheduled_actions_failed",
        "security_event_outbox_failed",
        "security_event_outbox_pending_age_minutes",
        "work_queue_dead_letters",
        "worm_arm_dead_letters",
        "work_queue_due_age_minutes",
        "notify_intents_backlog",
        "database_size_gb",
        "auth_failure_rate",
    ];
    let mut expected: Vec<_> = checks.iter().map(|name| format!("{name}:ok")).collect();
    // The current and following month must be monitored separately for every
    // partitioned table. Never substitute a placeholder for the partition date.
    let months=text_rows(owner,"SELECT to_char(current_date+n*interval '1 month','YYYY_MM') FROM generate_series(0,1) AS n ORDER BY n").await?;
    for table in [
        "agent_audit_log",
        "audit_log",
        "auth_attempts",
        "login_events",
        "mailbox_audit_log",
        "message_tags",
        "message_trace",
        "messages",
    ] {
        for month in &months {
            expected.push(format!("partition:{table}_{month}:ok"));
        }
    }
    assert_eq!(entries, expected);
    Ok(())
}

async fn check_effects(
    owner: &Client,
    case: &Case,
    before: &Rows,
    after: &Rows,
) -> Result<(), BoxError> {
    let task = case.task;
    match task {
        "drain-outbound-hot" => {
            assert_eq!(before["hot"].len(), 1);
            let accepted: serde_json::Value = serde_json::from_str(&before["hot"][0])?;
            assert_eq!(accepted["status"], "pending");
            assert_eq!(accepted["attempt_count"], 0);
            assert_eq!(accepted["message_pk"], 91743);
            assert_eq!(
                accepted["rcpt_addrs"],
                serde_json::json!(["b@x.test", "c@x.test"])
            );
            assert!(before["queue"].is_empty() && after["hot"].is_empty());
            assert_eq!(
                after["queue"], before["hot"],
                "drain must preserve every column"
            );
        }
        "dispatch-scheduled-actions" => check_dispatch(before, after),
        "scan-due-reminders" => {
            assert!(before["reminders"].is_empty());
            assert_eq!(before["flag"].len(), 1);
            assert_eq!(after["flag"], before["flag"]);
            // V020 keeps the subject and body out of the queue.
            assert_eq!(
                after["reminders"],
                [format!("flag:{}:pending:remind:false", before["flag"][0])]
            );
        }
        "retry-outbound-queue" => {
            let mut queue = before["queue"].clone();
            assert_eq!(queue.len(), 3);
            assert!(queue[0].ends_with(":deferred:1:false"));
            assert!(queue[1].ends_with(":deferred:20:false"));
            assert!(queue[2].ends_with(":deferred:1:false"));
            queue[0] = queue[0].replace(":deferred:", ":pending:");
            assert_eq!(after["queue"], queue);
        }
        "retry-journal-queue" | "drain-journal-queue" => {
            let mut queue = before["journal"].clone();
            let retry = task == "retry-journal-queue";
            let i = usize::from(retry);
            assert_eq!(queue.len(), 2 + i);
            assert!(queue[0].ends_with(":pending:0::"));
            if retry {
                assert!(queue[1].ends_with(":deferred:1::false"));
                assert!(queue[2].ends_with(":deferred:1::true"));
            } else {
                assert!(queue[1].ends_with(":deferred:0::"));
            }
            let id = queue[i].split(':').next().unwrap().to_string();
            queue[i] = queue[i].replace(
                if retry { ":deferred:" } else { ":pending:" },
                ":delivered:",
            );
            assert_eq!(after["journal"], queue);
            assert!(before["materialised"].is_empty());
            assert_eq!(after["materialised"], [format!("{id}:true:false")]);
        }
        "approval-expire-due" => {
            let mut approvals = before["approvals"].clone();
            assert_eq!(approvals.len(), 2);
            assert!(approvals.iter().all(|r| r.ends_with(":pending")));
            approvals[0] = approvals[0].replace(":pending", ":expired");
            assert_eq!(after["approvals"], approvals);
        }
        "health-check" => {
            assert!(before["health"].is_empty());
            check_health(owner, &after["health"]).await?;
        }
        "refresh-antiphish-contact-graph" => {
            assert!(before["graph"].is_empty());
            let sender = owner
                .query_one(
                    "SELECT from_addr,from_name FROM messages WHERE message_id='gofree-cron-mv'",
                    &[],
                )
                .await?;
            assert_eq!(
                after["graph"],
                [format!(
                    "{}:{}:1",
                    sender.get::<_, &str>(0),
                    sender.get::<_, &str>(1)
                )]
            );
        }
        "reset-sending-quotas" => {
            assert_eq!(before["mailbox"], ["7:false"]);
            assert_eq!(after["mailbox"], ["0:true"]);
        }
        "prune-auth-lockouts" => {
            let lockouts = &before["lockouts"];
            assert_eq!(lockouts.len(), 5);
            let mut active: Vec<_> = lockouts
                .iter()
                .filter(|s| s.contains("fresh-counter") || s.contains("active"))
                .cloned()
                .collect();
            assert_eq!(active.len(), 2);
            assert!(lockouts[4].ends_with(":5:true"));
            active.push(lockouts[4].replace(":true", ":false"));
            assert_eq!(after["lockouts"], active);
        }
        "enforce-retention" => {
            prune(&before["messages"], &after["messages"], 2, 1, |s| {
                s.ends_with("expired")
            });
            assert_eq!(before["tags"], ["2"]);
            assert_eq!(after["tags"], ["1"]);
            assert!(before["trace"].is_empty());
            assert_eq!(
                after["trace"],
                [format!("expired:{}", before["messages"][0])]
            );
        }
        "purge-deleted-messages" => {
            prune(&before["messages"], &after["messages"], 2, 1, |s| {
                s.ends_with("old")
            });
            assert!(before["orphans"].is_empty());
            assert_eq!(after["orphans"], ["gofree-cron-ref-old"]);
        }
        "prune-login-events" | "create-monthly-partitions" => {
            let creates = task == "create-monthly-partitions";
            assert_eq!(before["partition"], [(!creates).to_string()]);
            assert_eq!(after["partition"], [creates.to_string()]);
        }
        "prune-changes-journal" => prune(&before["journal"], &after["journal"], 2, 1, |s| {
            s == "900001"
        }),
        "prune-bulk-role-jobs" => prune(&before["jobs"], &after["jobs"], 4, 2, |s| {
            s.ends_with("-old:done") || s.ends_with("-old:error")
        }),
        "prune-greylist" => prune(&before["greylist"], &after["greylist"], 3, 1, |s| {
            s.ends_with("old")
        }),
        "prune-spam" => {
            assert_eq!(before["models"], ["model:false"]);
            assert!(after["models"].is_empty());
        }
        "prune-ws-subscriptions"
        | "prune-used-password-reset-tokens"
        | "prune-dmarc-reports"
        | "prune-log-tables"
        | "prune-ca-signin-log"
        | "prune-session-runtime"
        | "prune-health-history"
        | "prune-vacation-replies"
        | "purge-expired-tokens"
        | "purge-saml-assertions" => {
            for (label, seed) in before {
                prune(seed, &after[label], 2, 1, |s| {
                    s.contains("-old") || s.ends_with("-stale") || s.ends_with("-expired")
                });
            }
        }
        _ => panic!("untested schedule {task}"),
    }
    Ok(())
}
async fn text_rows(owner: &Client, sql: &str) -> Result<Vec<String>, BoxError> {
    let mut out = Vec::new();
    for message in owner
        .simple_query(sql)
        .await
        .map_err(|e| format!("`{sql}`: {}", db_text(&e)))?
    {
        if let SimpleQueryMessage::Row(row) = message {
            out.push(row.get(0).unwrap_or("<null>").to_string());
        }
    }
    Ok(out)
}

fn db_text(error: &tokio_postgres::Error) -> String {
    error.as_db_error().map_or_else(
        || error.to_string(),
        |d| format!("{} ({})", d.message(), d.code().code()),
    )
}

// Use the actual Worker SQL handler and a separate connection holding the
// final orphan key. A blocked INSERT proves the sweep has reached the end of
// its deletion loop. No trigger or replacement job participates in this test.
mod deleted_items {
    use super::{
        check_events, fixture, rows, scheduled_task_for_cron, substitute, BoxError, Case, Client,
        Db, Listener, Rows, ScheduleRunner, ScheduleRunnerConfig, SupervisorConfig,
        WorkerSupervisor, CHANNELS, HMAC, SERIAL,
    };
    use setjoin_workqueue::{ScheduleCredential, ScheduleOutcome};
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    const TASK: &str = "purge-deleted-messages";
    const PROBE: Case = Case {
        task: TASK,
        at: "2026-10-25 02:30",
        seed: &[
            "INSERT INTO public.messages(mailbox_id,folder_id,message_id,from_addr,thread_id,
                     raw_ref,size_bytes,is_deleted,deleted_at)
             SELECT $MB, f.id, x.label, 'sender@retention.invalid', x.label, x.label, 64, true,
                    now() - x.age
               FROM public.folders f CROSS JOIN (VALUES
                    ('ret922-cron-a',interval '61 days'), ('ret922-cron-b',interval '60 days'),
                    ('ret922-cron-recent',interval '1 hour')) AS x(label,age)
              WHERE f.mailbox_id=$MB AND f.role='inbox' ORDER BY x.label",
        ],
        observe: &[
            ("messages", "SELECT message_id FROM public.messages WHERE mailbox_id=$MB ORDER BY 1"),
            ("rows", "SELECT to_jsonb(m)::text FROM public.messages m WHERE mailbox_id=$MB ORDER BY message_id"),
            ("orphans", "SELECT raw_ref FROM public.orphaned_message_blobs WHERE raw_ref LIKE 'ret922-cron-%' ORDER BY 1"),
            ("state", "SELECT concat_ws(':',m.used_bytes,m.jmap_email_state,m.jmap_mailbox_state,
                      (SELECT count(*) FROM public.jmap_changes_journal WHERE mailbox_id=m.id))
                    FROM public.mailboxes m WHERE m.id=$MB"),
            ("other", "SELECT to_jsonb(s)::text FROM public.worker_schedules s
                       WHERE task_name <> 'purge-deleted-messages' ORDER BY task_name"),
        ],
        cleanup: &[
            "DELETE FROM public.orphaned_message_blobs WHERE raw_ref LIKE 'ret922-cron-%'",
            "DELETE FROM public.messages WHERE mailbox_id=$MB",
            "DELETE FROM public.worker_schedules WHERE task_name='purge-deleted-messages'",
            "DELETE FROM public.mailboxes WHERE id=$MB AND user_id=$USER",
            "DELETE FROM public.users WHERE id=$USER AND username='gofree-cron'",
            "DELETE FROM public.domains WHERE name='gofree-cron.test'",
        ],
    };

    struct Sweep {
        supervisor: WorkerSupervisor,
        runner: ScheduleRunner,
    }

    impl Sweep {
        async fn boot(db: &Db, owner: &Client, node: &str, short: bool) -> Result<Self, BoxError> {
            let worker = db.worker.as_deref().ok_or("DB_WORKER_DSN required")?;
            let supervisor = WorkerSupervisor::boot(
                SupervisorConfig::new(worker)
                    .with_node_id(node)
                    .with_audit_keys(String::new(), HMAC.into()),
            )
            .await?;
            assert_eq!(supervisor.verified_role(), "setjoin_worker");
            let identity = supervisor
                .ctx()
                .pool
                .run_autocommit_query("SELECT current_database()::text", &[])
                .await
                .map_err(|error| error.message)?;
            let database: String = owner
                .query_one("SELECT current_database()::text", &[])
                .await?
                .get(0);
            assert_eq!(identity.len(), 1);
            assert_eq!(identity[0].try_get::<_, String>(0)?, database);
            let mut task = scheduled_task_for_cron(TASK, "UTC")?;
            assert_eq!(task.spec.credential, ScheduleCredential::Worker);
            assert_eq!(task.spec.timeout_secs, 60);
            if short {
                // Exercise the bounded transaction without a minute-long wait.
                task.spec.timeout_secs = 3;
            }
            let runner = ScheduleRunner::new(vec![task], ScheduleRunnerConfig::default());
            runner
                .register_all(&supervisor.ctx().schedule_store)
                .await?;
            Ok(Self { supervisor, runner })
        }

        async fn tick(&self) -> Result<usize, BoxError> {
            Ok(self.runner.tick_once(self.supervisor.ctx()).await?)
        }
    }

    async fn due(owner: &Client) -> Result<(), BoxError> {
        let n = owner.execute(
            "UPDATE public.worker_schedules SET next_due_at=clock_timestamp()-interval '1 minute'
              WHERE task_name=$1 AND lease_owner IS NULL AND enabled AND credential='worker'",
            &[&TASK]
        ).await?;
        assert_eq!(n, 1);
        Ok(())
    }

    async fn blocking_worker(owner: &Client, blocker: i32) -> Result<i32, BoxError> {
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(row) = owner.query_opt(
                    "SELECT pid FROM pg_catalog.pg_stat_activity
                      WHERE datname=current_database() AND usename='setjoin_worker' AND state='active'
                        AND query LIKE '%purge_deleted_messages()%'
                        AND $1=ANY(pg_catalog.pg_blocking_pids(pid))",
                    &[&blocker]
                ).await? {
                    return Ok::<i32, BoxError>(row.get(0));
                }
                sleep(Duration::from_millis(10)).await;
            }
        }).await?
    }

    async fn blocker_pid(client: &Client) -> Result<i32, BoxError> {
        Ok(client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0))
    }

    async fn audit_watermark(owner: &Client) -> Result<i64, BoxError> {
        Ok(owner
            .query_one(
                "SELECT coalesce(max(id),0) FROM public.admin_audit_log",
                &[],
            )
            .await?
            .get(0))
    }

    async fn seed(owner: &Client) -> Result<(i64, i64), BoxError> {
        let isolated = owner
            .query_one(
                "SELECT NOT EXISTS (SELECT FROM public.messages WHERE is_deleted)
             AND NOT EXISTS (SELECT FROM public.worker_schedules WHERE task_name=$1)
             AND NOT EXISTS (SELECT FROM public.domains WHERE name='gofree-cron.test')
             AND (SELECT value='30'::jsonb AND NOT encrypted FROM public.system_config
                   WHERE key='deleted_items_purge_days')",
                &[&TASK],
            )
            .await?;
        assert!(
            isolated.get::<_, bool>(0),
            "purge tests require a fresh disposable database"
        );
        let ids = fixture(owner).await?;
        for sql in PROBE.seed {
            owner.batch_execute(&substitute(sql, ids)).await?;
        }
        let initial = rows(owner, &PROBE, ids).await?;
        assert_eq!(
            initial["messages"],
            ["ret922-cron-a", "ret922-cron-b", "ret922-cron-recent"]
        );
        assert!(initial["orphans"].is_empty());
        assert_eq!(initial["state"].len(), 1);
        Ok(ids)
    }

    async fn cleanup(owner: &Client, ids: (i64, i64)) -> Result<(), BoxError> {
        // The deferred primary-mailbox check must see the paired user deletion
        // in this same transaction, as it does in the catalog fixture above.
        let sql = PROBE.cleanup.join(";\n");
        owner.batch_execute(&substitute(&sql, ids)).await?;
        let removed = owner
            .query_one(
                "SELECT NOT EXISTS (SELECT FROM public.mailboxes WHERE id=$1)
                    AND NOT EXISTS (SELECT FROM public.users WHERE id=$2)
                    AND NOT EXISTS (SELECT FROM public.domains WHERE name='gofree-cron.test')
                    AND NOT EXISTS (SELECT FROM public.worker_schedules WHERE task_name=$3)
                    AND NOT EXISTS (SELECT FROM public.orphaned_message_blobs WHERE raw_ref LIKE 'ret922-cron-%')",
                &[&ids.1, &ids.0, &TASK],
            )
            .await?;
        assert!(removed.get::<_, bool>(0), "temporary sweep state remained");
        Ok(())
    }

    async fn lease(owner: &Client, sweep: &Sweep) -> Result<i64, BoxError> {
        let row = owner
            .query_one(
                "SELECT fencing_token FROM public.worker_schedules
              WHERE task_name=$1 AND lease_owner=$2 AND lease_expires_at>clock_timestamp()",
                &[&TASK, &sweep.supervisor.ctx().node_id],
            )
            .await?;
        Ok(row.get(0))
    }

    async fn assert_completed(owner: &Client, token: i64) -> Result<(), BoxError> {
        let row = owner.query_one(
            "SELECT fencing_token, last_outcome, lease_owner IS NULL AND lease_expires_at IS NULL
                    AND last_error IS NULL AND consecutive_failures=0 AND last_completed_at IS NOT NULL
                    AND next_due_at >= last_started_at
               FROM public.worker_schedules WHERE task_name=$1",
            &[&TASK],
        ).await?;
        assert_eq!(row.get::<_, i64>(0), token);
        assert_eq!(row.get::<_, Option<&str>>(1), Some("ok"));
        assert!(row.get::<_, bool>(2));
        Ok(())
    }

    async fn assert_removed_once(
        owner: &Client,
        ids: (i64, i64),
        initial: &Rows,
    ) -> Result<Rows, BoxError> {
        let after = rows(owner, &PROBE, ids).await?;
        assert_eq!(after["messages"], ["ret922-cron-recent"]);
        assert_eq!(after["rows"].as_slice(), &initial["rows"][2..]);
        assert_eq!(after["orphans"], ["ret922-cron-a", "ret922-cron-b"]);
        assert_eq!(after["state"], initial["state"]);
        assert_eq!(after["other"], initial["other"]);
        Ok(after)
    }

    async fn exercise_recovery(db: &Db, interrupted: bool) -> Result<(), BoxError> {
        let owner = db.connect().await?;
        let ids = seed(&owner).await?;
        let initial = rows(&owner, &PROBE, ids).await?;
        let mut listeners: Vec<Listener> = Vec::new();
        for channel in CHANNELS {
            listeners.push(db.listen(channel).await?);
        }
        let audit_base = audit_watermark(&owner).await?;
        let first = Sweep::boot(db, &owner, "ret922-first", interrupted).await?;
        let peer = Sweep::boot(db, &owner, "ret922-peer", interrupted).await?;
        due(&owner).await?;

        let mut gate = db.connect().await?;
        let gate_pid = blocker_pid(&gate).await?;
        let blocker = gate.transaction().await?;
        blocker
            .execute(
                "INSERT INTO public.orphaned_message_blobs(raw_ref) VALUES ('ret922-cron-b')",
                &[],
            )
            .await?;
        let mut barrier = Some(blocker);
        let observe = async {
            blocking_worker(&owner, gate_pid).await?;
            let token = lease(&owner, &first).await?;
            assert_eq!(
                peer.tick().await?,
                0,
                "a live claim excludes the second runner"
            );
            if !interrupted {
                let ctx = first.supervisor.ctx();
                assert!(
                    ctx.schedule_store
                        .release(TASK, token, &ctx.node_id)
                        .await?
                );
                // An old worker still holds its SQL advisory lock after release.
                assert_eq!(peer.tick().await?, 0);
                barrier
                    .take()
                    .ok_or("missing orphan barrier")?
                    .rollback()
                    .await?;
            }
            Ok::<_, BoxError>(token)
        };
        let (tick, seen) = timeout(Duration::from_secs(15), async {
            tokio::join!(first.tick(), observe)
        })
        .await?;
        let token = seen?;
        assert_eq!(tick?, 1, "tick_once counts claims, not committed deletes");
        if let Some(tx) = barrier.take() {
            tx.rollback().await?;
        }
        // Retire the first transaction's borrow before opening the restart barrier.
        drop(barrier);
        let failed = owner
            .query_one(
                "SELECT fencing_token, lease_owner IS NULL, last_outcome, last_error,
                    last_completed_at IS NULL, next_due_at<=clock_timestamp(), consecutive_failures
             FROM public.worker_schedules WHERE task_name=$1",
                &[&TASK],
            )
            .await?;
        assert_eq!(failed.get::<_, i64>(0), token);
        assert!(failed.get::<_, bool>(1));
        let outcome = failed.get::<_, Option<&str>>(2);
        let reason = failed.get::<_, Option<&str>>(3);
        if interrupted {
            // Either the server's statement timeout or the same outer timeout
            // may win. An arbitrary task error is not evidence of interruption.
            let timed_out = match outcome {
                Some("timeout") => reason == Some("timed out after 3s"),
                Some("error") => reason
                    .is_some_and(|s| s.contains("statement timeout") || s.contains("timed out")),
                _ => false,
            };
            assert!(timed_out, "the blocked worker must time out");
            assert_eq!(failed.get::<_, i32>(6), 1);
        } else {
            assert_eq!((outcome, reason), (None, None));
            assert!(failed.get::<_, bool>(4) && failed.get::<_, bool>(5));
            assert_eq!(failed.get::<_, i32>(6), 0);
        }
        first.supervisor.shutdown().await?;
        peer.supervisor.shutdown().await?;
        assert_eq!(rows(&owner, &PROBE, ids).await?, initial);
        check_events(&owner, &mut listeners, audit_base, false).await?;

        // A new supervisor, pool and runner must restart from committed state.
        let next = Sweep::boot(db, &owner, "ret922-after-restart", false).await?;
        due(&owner).await?;
        let barrier = gate.transaction().await?;
        barrier
            .execute(
                "INSERT INTO public.orphaned_message_blobs(raw_ref) VALUES ('ret922-cron-b')",
                &[],
            )
            .await?;
        let observe = async {
            blocking_worker(&owner, gate_pid).await?;
            let new_token = lease(&owner, &next).await?;
            assert!(new_token > token);
            let store = &next.supervisor.ctx().schedule_store;
            assert!(!store.release(TASK, token, "ret922-first").await?);
            assert!(
                !store
                    .complete(
                        TASK,
                        token,
                        "ret922-first",
                        ScheduleOutcome::Ok,
                        1,
                        None,
                        "2099-01-01T00:00:00Z"
                    )
                    .await?
            );
            assert_eq!(lease(&owner, &next).await?, new_token);
            barrier.rollback().await?;
            Ok::<_, BoxError>(new_token)
        };
        let (tick, seen) = timeout(Duration::from_secs(15), async {
            tokio::join!(next.tick(), observe)
        })
        .await?;
        let new_token = seen?;
        assert_eq!(tick?, 1);
        assert_completed(&owner, new_token).await?;
        let committed = assert_removed_once(&owner, ids, &initial).await?;
        due(&owner).await?;
        assert_eq!(next.tick().await?, 1);
        assert_completed(&owner, new_token + 1).await?;
        assert_eq!(rows(&owner, &PROBE, ids).await?, committed);
        check_events(&owner, &mut listeners, audit_base, false).await?;
        next.supervisor.shutdown().await?;
        cleanup(&owner, ids).await
    }

    #[tokio::test]
    async fn purge_deleted_messages_lost_lease_rolls_back_then_fresh_runner_commits_once(
    ) -> Result<(), BoxError> {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("purge-deleted-messages-lost-lease") else {
            return Ok(());
        };
        exercise_recovery(&db, false).await
    }

    #[tokio::test]
    async fn purge_deleted_messages_interrupted_batch_restarts_without_partial_effects(
    ) -> Result<(), BoxError> {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("purge-deleted-messages-timeout") else {
            return Ok(());
        };
        exercise_recovery(&db, true).await
    }

    // Start the writer first. The worker's unlocked shortlist still sees
    // the old policy. Observe an actual wait before committing the change.
    async fn commit_before_recheck(
        owner: &Client,
        writer: &mut Client,
        sweep: &Sweep,
        ids: (i64, i64),
        change: &str,
    ) -> Result<(), BoxError> {
        let before = rows(owner, &PROBE, ids).await?;
        let writer_pid = blocker_pid(writer).await?;
        let tx = writer.transaction().await?;
        tx.batch_execute(&substitute(change, ids)).await?;
        due(owner).await?;
        let observe = async {
            blocking_worker(owner, writer_pid).await?;
            let token = lease(owner, sweep).await?;
            tx.commit().await?;
            Ok::<_, BoxError>(token)
        };
        let (count, token) = timeout(Duration::from_secs(15), async {
            tokio::try_join!(sweep.tick(), observe)
        })
        .await??;
        assert_eq!(count, 1);
        assert_completed(owner, token).await?;
        let after = rows(owner, &PROBE, ids).await?;
        assert_eq!(after["messages"], before["messages"]);
        assert!(after["orphans"].is_empty());
        assert_eq!(after["other"], before["other"]);
        Ok(())
    }

    #[tokio::test]
    async fn purge_deleted_messages_rechecks_policy_and_holds_after_wait() -> Result<(), BoxError> {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("purge-deleted-messages-concurrent-policy") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let ids = seed(&owner).await?;
        let sweep = Sweep::boot(&db, &owner, "ret922-policies", false).await?;
        let mut writer = db.connect().await?;
        for (change, reset) in [
            (
                "UPDATE public.system_config SET value='0'::jsonb WHERE key='deleted_items_purge_days'",
                "UPDATE public.system_config SET value='30'::jsonb WHERE key='deleted_items_purge_days'",
            ),
            (
                "UPDATE public.mailboxes SET deleted_purge_days=365 WHERE id=$MB",
                "UPDATE public.mailboxes SET deleted_purge_days=NULL WHERE id=$MB",
            ),
            (
                "UPDATE public.mailboxes SET litigation_hold=true WHERE id=$MB",
                "UPDATE public.mailboxes SET litigation_hold=false WHERE id=$MB",
            ),
            (
                "SELECT public.rust_compliance_message_hold($USER, ARRAY(SELECT id FROM public.messages
                    WHERE mailbox_id=$MB AND message_id IN ('ret922-cron-a','ret922-cron-b') ORDER BY id),true,'127.0.0.1',true)",
                "SELECT public.rust_compliance_message_hold($USER, ARRAY(SELECT id FROM public.messages
                    WHERE mailbox_id=$MB AND message_id IN ('ret922-cron-a','ret922-cron-b') ORDER BY id),false,'127.0.0.1',true)",
            ),
        ] {
            commit_before_recheck(&owner, &mut writer, &sweep, ids, change).await?;
            owner.batch_execute(&substitute(reset,ids)).await?;
        }
        let audits: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.admin_audit_log WHERE user_id=$1
                    AND action IN ('ediscovery_hold','ediscovery_release')",
                &[&ids.0],
            )
            .await?
            .get(0);
        assert_eq!(audits, 2);

        owner.batch_execute(&substitute(
            "INSERT INTO public.retention_policies(name,retain_days,action) VALUES ('ret922-cron',1,'delete');
             INSERT INTO public.message_retention_tags(message_id,received_at,policy_id,expires_at)
             SELECT m.id,m.received_at,p.id,now()-interval '1 day'
               FROM public.messages m CROSS JOIN public.retention_policies p
              WHERE m.mailbox_id=$MB AND p.name='ret922-cron'
                AND m.message_id IN ('ret922-cron-a','ret922-cron-b')", ids,
        )).await?;
        commit_before_recheck(
            &owner,
            &mut writer,
            &sweep,
            ids,
            "UPDATE public.retention_policies SET action='hold' WHERE name='ret922-cron'",
        )
        .await?;
        owner
            .batch_execute(
                "UPDATE public.retention_policies SET action='delete' WHERE name='ret922-cron'",
            )
            .await?;
        commit_before_recheck(
            &owner,
            &mut writer,
            &sweep,
            ids,
            "UPDATE public.message_retention_tags SET expires_at=NULL
             WHERE policy_id=(SELECT id FROM public.retention_policies WHERE name='ret922-cron')",
        )
        .await?;
        owner
            .batch_execute(
                "DELETE FROM public.message_retention_tags
             WHERE policy_id=(SELECT id FROM public.retention_policies WHERE name='ret922-cron');
             DELETE FROM public.retention_policies WHERE name='ret922-cron'",
            )
            .await?;

        // Recovery first restores Inbox. The first destroy moves to Trash,
        // the second soft-deletes again with a fresh deletion timestamp.
        commit_before_recheck(
            &owner,
            &mut writer,
            &sweep,
            ids,
            "SELECT public.jmap_email_recover($MB,ARRAY(SELECT id FROM public.messages
                WHERE mailbox_id=$MB AND message_id IN ('ret922-cron-a','ret922-cron-b')));
             SELECT public.jmap_email_set_destroy($MB,ARRAY(SELECT id FROM public.messages
                WHERE mailbox_id=$MB AND message_id IN ('ret922-cron-a','ret922-cron-b')));
             SELECT public.jmap_email_set_destroy($MB,ARRAY(SELECT id FROM public.messages
                WHERE mailbox_id=$MB AND message_id IN ('ret922-cron-a','ret922-cron-b')))",
        )
        .await?;
        let recent: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.messages WHERE mailbox_id=$1
                AND message_id IN ('ret922-cron-a','ret922-cron-b')
                AND is_deleted AND deleted_at>clock_timestamp()-interval '1 day'",
                &[&ids.1],
            )
            .await?
            .get(0);
        assert_eq!(recent, 2);

        // Make those same rows due again. A real sweep can now finish.
        assert_eq!(
            owner
                .execute(
                    "UPDATE public.messages SET deleted_at=now()-interval '61 days'
              WHERE mailbox_id=$1 AND message_id IN ('ret922-cron-a','ret922-cron-b')",
                    &[&ids.1],
                )
                .await?,
            2
        );
        let before = rows(&owner, &PROBE, ids).await?;
        due(&owner).await?;
        assert_eq!(sweep.tick().await?, 1);
        assert_removed_once(&owner, ids, &before).await?;
        sweep.supervisor.shutdown().await?;
        cleanup(&owner, ids).await
    }

    #[tokio::test]
    async fn purge_deleted_messages_serializes_later_global_and_mailbox_changes(
    ) -> Result<(), BoxError> {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("purge-deleted-messages-late-policy") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let ids = seed(&owner).await?;
        let before = rows(&owner, &PROBE, ids).await?;
        let sweep = Sweep::boot(&db, &owner, "ret922-later-policy", false).await?;
        let global = db.connect().await?;
        let mailbox = db.connect().await?;
        let waits = [blocker_pid(&global).await?, blocker_pid(&mailbox).await?];
        let mut gate = db.connect().await?;
        let gate_pid = blocker_pid(&gate).await?;
        let barrier = gate.transaction().await?;
        barrier
            .execute(
                "INSERT INTO public.orphaned_message_blobs(raw_ref) VALUES ('ret922-cron-b')",
                &[],
            )
            .await?;
        due(&owner).await?;
        let observe = async {
            let worker = blocking_worker(&owner, gate_pid).await?;
            let token = lease(&owner, &sweep).await?;
            let unlock_after_both_wait = async {
                loop {
                    let row = owner
                        .query_one(
                            "SELECT $1=ANY(pg_catalog.pg_blocking_pids($2))
                            AND $1=ANY(pg_catalog.pg_blocking_pids($3))",
                            &[&worker, &waits[0], &waits[1]],
                        )
                        .await?;
                    if row.get::<_, bool>(0) {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
                barrier.rollback().await
            };
            let scope_params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&ids.1];
            let (config, scoped, ()) = tokio::try_join!(
                global.execute(
                    "UPDATE public.system_config SET value='0'::jsonb
                                WHERE key='deleted_items_purge_days'",
                    &[]
                ),
                mailbox.execute(
                    "UPDATE public.mailboxes SET deleted_purge_days=0 WHERE id=$1",
                    scope_params
                ),
                unlock_after_both_wait,
            )?;
            assert_eq!((config, scoped), (1, 1));
            Ok::<_, BoxError>(token)
        };
        let (count, token) = timeout(Duration::from_secs(15), async {
            tokio::try_join!(sweep.tick(), observe)
        })
        .await??;
        assert_eq!(count, 1);
        assert_completed(&owner, token).await?;
        assert_removed_once(&owner, ids, &before).await?;

        // The new values protect the next eligible batch, never the one that
        // already owned both locks. Check each override independently.
        owner
            .execute(
                "UPDATE public.messages SET deleted_at=now()-interval '61 days'
            WHERE mailbox_id=$1 AND message_id='ret922-cron-recent'",
                &[&ids.1],
            )
            .await?;
        owner
            .execute(
                "UPDATE public.system_config SET value='30'::jsonb
            WHERE key='deleted_items_purge_days'",
                &[],
            )
            .await?;
        let protected = rows(&owner, &PROBE, ids).await?;
        due(&owner).await?;
        assert_eq!(sweep.tick().await?, 1);
        assert_completed(&owner, token + 1).await?;
        assert_eq!(rows(&owner, &PROBE, ids).await?, protected);
        owner
            .execute(
                "UPDATE public.system_config SET value='0'::jsonb
                  WHERE key='deleted_items_purge_days'",
                &[],
            )
            .await?;
        owner
            .execute(
                "UPDATE public.mailboxes SET deleted_purge_days=NULL WHERE id=$1",
                &[&ids.1],
            )
            .await?;
        due(&owner).await?;
        assert_eq!(sweep.tick().await?, 1);
        assert_completed(&owner, token + 2).await?;
        assert_eq!(rows(&owner, &PROBE, ids).await?, protected);
        owner
            .execute(
                "UPDATE public.system_config SET value='30'::jsonb
                  WHERE key='deleted_items_purge_days'",
                &[],
            )
            .await?;
        due(&owner).await?;
        assert_eq!(sweep.tick().await?, 1);
        assert_completed(&owner, token + 3).await?;
        let final_rows = rows(&owner, &PROBE, ids).await?;
        assert!(final_rows["messages"].is_empty());
        assert_eq!(
            final_rows["orphans"],
            ["ret922-cron-a", "ret922-cron-b", "ret922-cron-recent"]
        );
        assert_eq!(final_rows["other"], before["other"]);
        sweep.supervisor.shutdown().await?;
        cleanup(&owner, ids).await
    }
}
