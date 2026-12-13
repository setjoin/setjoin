//! Native HTTP, worker, database and object-store checks for jobs and storage.
//! Every request runs in a dedicated clone. Verify each retry independently.
use super::{admin_token, commands, Effects, SERIAL};
use crate::common::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::json;
use serde_json::Value;
use setjoin_admin_adapters::platform_jobs::PlatformJobsRoute;
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{Body, TrustedProxies};
use setjoin_pg::AppPool;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

/// One request and what it must observe.
pub struct Case {
    pub method: &'static str,
    pub pattern: &'static str,
    /// Values for `{id}` style placeholders, in order.
    pub fill: Vec<String>,
    pub query: String,
    pub perm: &'static str,
    pub body: String,
    /// Arrange the queue, scan or migration rows in this clone.
    pub seed: Vec<String>,
    /// SQL executed afterwards on every path.
    pub cleanup: Vec<String>,
    /// SQL returning one `jsonb::text` row per observed effect row.
    pub effects: &'static str,
    pub table: &'static str,
}

fn specs(action: &str, label: &str, user: i64, mailbox: i64) -> Option<Case> {
    let base = |method, pattern, perm| Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        seed: vec![WIPE.into()],
        cleanup: vec![WIPE.into()],
        effects: SNAPSHOT,
        table: "queues",
    };
    let mut c = match action {
        "jobs-summary" => base("GET", "/admin/jobs/summary/{queue}", "queue.read"),
        "jobs-list" => base("GET", "/admin/jobs/{queue}", "queue.read"),
        "jobs-journal-retry" => base("POST", "/admin/jobs/journal/{id}/retry", "queue.write"),
        "jobs-bulk-detail" => base("GET", "/admin/jobs/bulk_role/{id}", "roles.manage"),
        "jobs-bulk-retry" => base("POST", "/admin/jobs/bulk_role/{id}/retry", "roles.manage"),
        "storage-migration-cancel" => base(
            "POST",
            "/admin/storage/migrate/{id}/cancel",
            "system.config",
        ),
        "storage-migration-start" => base("POST", "/admin/storage/migrate", "system.config"),
        "storage-dr-start" => base("POST", "/admin/storage/dr-scan", "system.config"),
        "storage-reconcile" => base(
            "POST",
            "/admin/storage/dr-scan/{id}/reconcile",
            "system.config",
        ),
        "storage-status" => base("GET", "/admin/storage/status", "domains.read"),
        "storage-dr-list" => base("GET", "/admin/storage/dr-scan", "domains.read"),
        "storage-dr-get" => base("GET", "/admin/storage/dr-scan/{id}", "reports.read"),
        "storage-migrate-list" => base("GET", "/admin/storage/migrate", "mail.pipeline"),
        "storage-migrate-get" => base("GET", "/admin/storage/migrate/{id}", "mail.security"),
        _ => return None,
    };
    queues(&mut c, action, label, user, mailbox);
    storage(&mut c, action, label);
    if label == "ignored-query" {
        c.query = "?limit=-1&q=%00&x=%zz".into();
    }

    if label == "failed-detail" {
        c.seed
            .push("ALTER TABLE bulk_role_jobs RENAME TO unavailable_bulk_jobs".into());
        c.cleanup.insert(
            0,
            "ALTER TABLE unavailable_bulk_jobs RENAME TO bulk_role_jobs".into(),
        );
        c.effects = "SELECT to_jsonb(t)::text FROM unavailable_bulk_jobs t ORDER BY id";
    }
    if label == "failed-audit" {
        c.seed.push("ALTER TABLE admin_audit_log ADD CONSTRAINT reject_bulk_retry CHECK (action <> 'bulk_role_job_retry') NOT VALID".into());
        c.cleanup.insert(
            0,
            "ALTER TABLE admin_audit_log DROP CONSTRAINT reject_bulk_retry".into(),
        );
    }
    if label == "failed-migration-read" {
        c.seed
            .push("ALTER TABLE storage_migrations RENAME TO unavailable_migrations".into());
        c.cleanup.insert(
            0,
            "ALTER TABLE unavailable_migrations RENAME TO storage_migrations".into(),
        );
        c.effects = "SELECT to_jsonb(t)::text FROM unavailable_migrations t ORDER BY id";
    }
    if label == "failed-scan-row" {
        // A later result has a NULL required value. Do not silently drop that row.
        c.seed.push("ALTER TABLE storage_dr_scans ALTER COLUMN started_at DROP NOT NULL; UPDATE storage_dr_scans SET started_at=NULL WHERE id=9401".into());
    }
    if label == "bad-key" {
        c.seed.push("ALTER TABLE public.blobs RENAME TO test_jobs_blobs; CREATE VIEW public.blobs AS SELECT nullif(sha256,repeat('c',64)) AS sha256,minio_ref,size_bytes,content_type,created_at FROM public.test_jobs_blobs ORDER BY sha256; GRANT SELECT ON public.blobs TO setjoin_app,setjoin_worker".into());
        c.cleanup.insert(
            0,
            "DROP VIEW public.blobs; ALTER TABLE public.test_jobs_blobs RENAME TO blobs".into(),
        );
    }
    if label == "aged" {
        c.seed.push("UPDATE blobs SET created_at=now()-interval '49 hours' WHERE sha256=repeat('c',64); UPDATE blob_gc_state SET last_touched_at=now()-interval '49 hours' WHERE blob_sha256=repeat('c',64)".into());
    }
    if label == "repeated-limit" {
        c.query = "?limit=1&limit=20".into();
    }
    if label == "repeated-target" {
        c.query = "?target=posix&target=oss".into();
    }
    Some(c)
}

/// Every queue table is emptied around a case (the database is private to this ticket).
const WIPE: &str = "DELETE FROM journal_queue; DELETE FROM outbound_queue; DELETE FROM scheduled_actions; DELETE FROM bulk_role_jobs; DELETE FROM storage_dr_scans; DELETE FROM storage_migrations";
const SNAPSHOT: &str = "SELECT jsonb_build_object(
'journal',(SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY id),'[]') FROM journal_queue AS q),
'outbound',(SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY id),'[]') FROM outbound_queue AS q),
'scheduled',(SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY id),'[]') FROM scheduled_actions AS q),
'bulk_role',(SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY id),'[]') FROM bulk_role_jobs AS q),
'scans',(SELECT count(*) FROM storage_dr_scans),
'migrations',(SELECT count(*) FROM storage_migrations))::text";

fn journal_rows(mailbox: i64, rows: &[(i64, &str, i32, &str, &str)]) -> String {
    let values: Vec<String> = rows
        .iter()
        .map(|(id, status, attempts, queued, error)| {
            let error = if error.is_empty() { "NULL".to_string() } else { format!("'{error}'") };
            format!("({id},'<m{id}@plat3.test>','a@plat3.test','b@plat3.test','ref{id}',{mailbox},'{status}',{attempts},'{queued}',{error})")
        })
        .collect();
    format!("INSERT INTO journal_queue(id,message_id,envelope_from,envelope_to,raw_ref,journal_mailbox_id,status,attempt_count,queued_at,last_error) VALUES {}", values.join(","))
}

/// Seed rows and requests for the jobs routes.
fn queues(c: &mut Case, action: &str, label: &str, user: i64, mailbox: i64) {
    if !action.starts_with("jobs-") {
        return;
    }
    let journal = journal_rows(
        mailbox,
        &[
            (9301, "pending", 0, "2026-10-01T10:01:00Z", ""),
            (
                9302,
                "deferred",
                2,
                "2026-10-01T10:02:00Z",
                "temporary <failure> & retry",
            ),
            (9303, "failed", 5, "2026-10-01T10:03:00Z", "boom"),
            (9304, "dead", 9, "2026-10-01T10:04:00Z", "gave up"),
            (9305, "delivered", 1, "2026-10-01T10:05:00Z", ""),
            (9306, "dead", 8, "2026-10-01T10:00:30Z", "older dead"),
        ],
    );
    let outbound = "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,status,attempt_count,next_attempt_at,last_error,queued_at) VALUES \
        (9311,'<o1@plat3.test>','a@plat3.test','{b@plat3.test}','r1','pending',0,'2026-10-02T10:00:00Z',NULL,'2026-10-01T10:01:00Z'),\
        (9312,'<o2@plat3.test>','a@plat3.test','{b@plat3.test}','r2','sending',1,'2026-10-02T10:00:00Z',NULL,'2026-10-01T10:02:00Z'),\
        (9313,'<o3@plat3.test>','a@plat3.test','{b@plat3.test}','r3','deferred',3,'2026-10-02T11:00:00Z','4xx try later','2026-10-01T10:03:00Z'),\
        (9314,'<o4@plat3.test>','a@plat3.test','{b@plat3.test}','r4','bounced',6,'2026-10-02T10:00:00Z','5xx rejected','2026-10-01T10:04:00Z'),\
        (9315,'<o5@plat3.test>','a@plat3.test','{b@plat3.test}','r5','delivered',1,'2026-10-02T10:00:00Z',NULL,'2026-10-01T10:05:00Z')";
    let scheduled = "INSERT INTO scheduled_actions(id,action_kind,fire_at,status,attempts,last_error,created_at) VALUES \
        ('00000000-0000-4000-8000-000000009321','snooze','2026-10-02T10:00:00Z','pending',0,NULL,'2026-10-01T10:01:00Z'),\
        ('00000000-0000-4000-8000-000000009322','send_later','2026-10-02T10:00:00Z','processing',1,NULL,'2026-10-01T10:02:00Z'),\
        ('00000000-0000-4000-8000-000000009323','snooze','2026-10-02T10:00:00Z','failed',3,'lost <mailbox>','2026-10-01T10:03:00Z'),\
        ('00000000-0000-4000-8000-000000009324','reminder','2026-10-02T10:00:00Z','done',1,NULL,'2026-10-01T10:04:00Z')";
    let bulk = format!(
        "INSERT INTO bulk_role_jobs(id,op,role_id,actor_id,user_ids,status,total,processed,results,error,created_at,updated_at) VALUES \
        (9331,'assign',7,{user},'{{1,2,3}}','queued',3,0,'[]'::jsonb,NULL,'2026-10-01T10:01:00Z','2026-10-01T10:01:00Z'),\
        (9332,'revoke',8,{user},'{{4}}','running',1,0,'[]'::jsonb,NULL,'2026-10-01T10:02:00Z','2026-10-01T10:02:00Z'),\
        (9333,'assign',9,{user},'{{5,6}}','done',2,2,'[{{\"user\":5,\"ok\":true}},{{\"user\":6,\"ok\":true}}]'::jsonb,NULL,'2026-10-01T10:03:00Z','2026-10-01T10:03:00Z'),\
        (9334,'assign',10,{user},'{{7,8}}','error',2,1,'[{{\"user\":7,\"ok\":true}}]'::jsonb,'worker <crashed> & stopped','2026-10-01T10:04:00Z','2026-10-01T10:04:00Z')"
    );
    let all = |c: &mut Case| {
        c.seed.push(journal.clone());
        c.seed.push(outbound.to_string());
        c.seed.push(scheduled.to_string());
        c.seed.push(bulk.clone());
    };
    // `unknown` and `denied` still exercise the real tables.
    let queue_label = |l: &str| -> &'static str {
        match l {
            "outbound" => "outbound",
            "scheduled" => "scheduled",
            "bulk-role" => "bulk_role",
            "unknown" => "nope",
            _ => "journal",
        }
    };
    match action {
        "jobs-summary" | "jobs-list" => {
            if label != "empty" {
                all(c);
            }
            // The outbound rows' trigger queued a `dsn` action with a random id; the list
            // shows ids, so that run-specific row is removed for this case.
            if action == "jobs-list" && label == "scheduled" {
                c.seed
                    .push("DELETE FROM scheduled_actions WHERE action_kind = 'dsn'".into());
            }
            c.fill = vec![queue_label(label).into()];
            if action == "jobs-list" {
                match label {
                    "attention" => c.query = "?status=attention".into(),
                    "active" => c.query = "?status=active".into(),
                    "done" => c.query = "?status=done".into(),
                    "all" => c.query = "?status=all".into(),
                    "page" => c.query = "?limit=2&offset=1".into(),
                    "bad-limit" => c.query = "?limit=0&offset=-5".into(),
                    "huge-limit" => c.query = "?limit=500&offset=999999999".into(),
                    "bad-status" => c.query = "?status=nothing".into(),
                    _ => {}
                }
            }
            // The default queue of a label like `attention` is the journal.
        }
        "jobs-journal-retry" => {
            c.effects = "SELECT jsonb_build_object('id',id,'status',status,'attempts',attempt_count,'rescheduled',next_attempt_at IS NOT NULL)::text FROM journal_queue ORDER BY id";
            c.table = "journal_queue";
            if label != "empty" {
                c.seed.push(journal.clone());
            }
            c.fill = vec![match label {
                "not-dead" => "9303".into(),
                "missing" => "9999".into(),
                "bad-id" => "abc".into(),
                _ => "9304".into(),
            }];
        }
        "jobs-bulk-detail" | "jobs-bulk-retry" => {
            c.effects = "SELECT jsonb_build_object('id',id,'status',status,'error',error,'processed',processed,'results',results)::text FROM bulk_role_jobs ORDER BY id";
            c.table = "bulk_role_jobs";
            c.seed.push(bulk.clone());
            c.fill = vec![match label {
                "not-error" => "9333".into(),
                "missing" => "9999".into(),
                "bad-id" => "abc".into(),
                "queued" => "9331".into(),
                _ => "9334".into(),
            }];
        }
        _ => {}
    }
}

const SCANS: &str = "INSERT INTO storage_dr_scans(id,status,total_scanned,orphaned_count,missing_count,reimported_count,details,started_at,completed_at,refcount_drift_count) VALUES ";
const MIGRATIONS: &str = "INSERT INTO storage_migrations(id,source_driver,target_driver,status,total_blobs,migrated,last_key,error_message,started_at,completed_at) VALUES ";

/// Seed rows and requests for the storage read models.
fn storage(c: &mut Case, action: &str, label: &str) {
    if !action.starts_with("storage-") {
        return;
    }
    if action == "storage-reconcile" {
        let sha = "a".repeat(64);
        c.fill = vec!["9601".into()];
        c.table = "storage-reconcile";
        c.effects = "SELECT jsonb_build_object('scans',(SELECT jsonb_agg(jsonb_build_object('id',id,'status',status,'reimported',reimported_count) ORDER BY id) FROM storage_dr_scans),'blobs',(SELECT jsonb_agg(jsonb_build_object('sha',sha256,'ref',minio_ref,'size',size_bytes,'type',content_type) ORDER BY sha256) FROM blobs WHERE sha256=repeat('a',64)))::text";
        c.seed.push(format!("DELETE FROM blobs WHERE sha256='{sha}'; INSERT INTO storage_dr_scans(id,status,details) VALUES(9601,'completed','[{{\"sha256\":\"{sha}\",\"issue\":\"orphaned\"}}]'::jsonb)"));
        c.cleanup
            .push(format!("DELETE FROM blobs WHERE sha256='{sha}'"));
        match label {
            "bad-id" => {
                c.fill = vec!["abc".into()];
            }
            "missing" => {
                c.fill = vec!["9999".into()];
            }
            "running" => {
                c.seed
                    .push("UPDATE storage_dr_scans SET status='running'".into());
            }
            "bad-details" => {
                c.seed
                    .push("UPDATE storage_dr_scans SET details='[42]'::jsonb".into());
            }
            "null-details" => {
                c.seed
                    .push("UPDATE storage_dr_scans SET details='null'::jsonb".into());
            }
            _ => {}
        }
        return;
    }
    if matches!(
        action,
        "storage-migration-start" | "storage-migration-cancel"
    ) {
        if action == "storage-migration-start" {
            c.query = "?target=posix".into();
        } else {
            c.fill = vec!["9700".into()];
        }
        c.body = "{\"actor_id\":196,\"mailbox_id\":196}".into();
        c.seed
            .push("SELECT setval('storage_migrations_id_seq',9700,false)".into());
        let sha = setjoin_backup::digest(b"blob");
        c.seed.push(format!("DELETE FROM chat_link_previews WHERE url_hash='plat3-mig-{sha}'; DELETE FROM blobs WHERE sha256='{sha}'; INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type) VALUES('{sha}','mailblobs/{sha}',4,'text/plain'); INSERT INTO chat_link_previews(url_hash,url,status,image_blob_sha256) VALUES('plat3-mig-{sha}','https://plat3.test/{sha}','ok','{sha}')"));
        c.cleanup.push(format!("DELETE FROM chat_link_previews WHERE url_hash='plat3-mig-{sha}'; DELETE FROM blobs WHERE sha256='{sha}'"));
        if action == "storage-migration-start" {
            match label {
                "no-target" => {
                    c.query = String::new();
                }
                "same-target" => {
                    c.query = "?target=s3".into();
                }
                "unknown-target" => {
                    c.query = "?target=other%3Cdriver%3E".into();
                }
                "invalid-utf8-target" => {
                    c.query = "?target=%FF".into();
                }
                "backup-s3" | "backup-s3-http-io" | "backup-s3-env-region" => {
                    c.query = "?target=backup_s3".into()
                }
                "oss" | "oss-scope" => c.query = "?target=oss".into(),
                _ => {}
            }
        } else if !matches!(label, "success" | "scoped" | "repeat" | "drain-timeout") {
            let state = match label {
                "terminal" => "completed",
                "cutover" => "cutover",
                _ => "backfill",
            };
            c.seed.push(format!("INSERT INTO storage_migrations(id,source_driver,target_driver,status) VALUES(9700,'s3','posix','{state}')"));

            if label == "bad-id" {
                c.fill = vec!["abc".into()];
            }
            if label == "missing" {
                c.fill = vec!["9999".into()];
            }
        }
        c.table = "storage_migrations";
        c.effects="SELECT jsonb_build_object('id',id,'source',source_driver,'target',target_driver,'status',status,'total',total_blobs,'migrated',migrated,'last',last_key,'error',error_message,'started',started_at IS NOT NULL,'completed',completed_at IS NOT NULL)::text FROM storage_migrations ORDER BY id";
        return;
    }
    if action == "storage-dr-start" {
        c.seed
            .push("SELECT setval('storage_dr_scans_id_seq',9600,false)".into());
        c.seed.push("DELETE FROM chat_link_previews WHERE url_hash='plat3-dr-b'; DELETE FROM blobs WHERE sha256 IN(repeat('b',64),repeat('c',64)); INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type) VALUES(repeat('b',64),'mailblobs/b',4,'text/plain'),(repeat('c',64),'mailblobs/c',4,'text/plain'); INSERT INTO chat_link_previews(url_hash,url,status,image_blob_sha256) VALUES('plat3-dr-b','https://plat3.test/b','ok',repeat('b',64))".into());
        c.cleanup.push("DELETE FROM chat_link_previews WHERE url_hash='plat3-dr-b'; DELETE FROM blobs WHERE sha256 IN(repeat('b',64),repeat('c',64))".into());
        if label == "list-error" {
            c.seed
                .push("DELETE FROM blobs WHERE sha256=repeat('c',64)".into());
        }
        if label == "cursor-error" {
            c.seed.push("ALTER TABLE public.blobs RENAME TO test_jobs_blobs; CREATE FUNCTION public.test_jobs_scan_key(text) RETURNS text LANGUAGE plpgsql VOLATILE AS $$BEGIN IF $1=repeat('c',64) THEN RAISE EXCEPTION 'late storage catalog cursor failure'; END IF; RETURN $1; END$$; CREATE VIEW public.blobs AS SELECT public.test_jobs_scan_key(b.sha256) AS sha256,b.minio_ref,b.size_bytes,b.content_type,b.created_at FROM public.test_jobs_blobs b ORDER BY b.sha256; GRANT SELECT ON public.blobs TO setjoin_app,setjoin_worker".into());
            c.cleanup.insert(0,"DO $$BEGIN IF to_regclass('public.test_jobs_blobs') IS NOT NULL THEN DROP VIEW IF EXISTS public.blobs; ALTER TABLE public.test_jobs_blobs RENAME TO blobs; END IF; END$$; DROP FUNCTION IF EXISTS public.test_jobs_scan_key(text)".into());
        }

        if label == "insert-error" {
            c.seed.push("CREATE FUNCTION public.test_jobs_scan_refuse() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'storage scan insert refused'; END$$; CREATE TRIGGER test_jobs_scan_refuse BEFORE INSERT ON storage_dr_scans FOR EACH ROW EXECUTE FUNCTION public.test_jobs_scan_refuse()".into());
            c.cleanup.push("DROP TRIGGER IF EXISTS test_jobs_scan_refuse ON storage_dr_scans; DROP FUNCTION IF EXISTS public.test_jobs_scan_refuse()".into());
        }
        c.table = "storage_dr_scans";
        c.effects = "SELECT jsonb_build_object('id',id,'status',status,'total',total_scanned,'orphaned',orphaned_count,'missing',missing_count,'drift',refcount_drift_count,'reimported',reimported_count,'details',details,'completed',completed_at IS NOT NULL)::text FROM storage_dr_scans ORDER BY id";
        return;
    }
    match action {
        "storage-dr-list" | "storage-dr-get" => {
            c.table = "storage_dr_scans";
            c.effects = "SELECT jsonb_build_object('id',id,'status',status)::text FROM storage_dr_scans ORDER BY id";
            let details = "'[{\"sha256\":\"aa\",\"issue\":\"orphaned\",\"size\":12345},{\"sha256\":\"bb\",\"issue\":\"missing\"},{\"sha256\":\"cc\",\"issue\":\"refcount_drift\",\"refCountExpected\":3,\"refCountActual\":1.5e300},{\"sha256\":\"<d>&\",\"issue\":\"orphaned\",\"size\":9007199254740993}]'::jsonb";
            let rows: Vec<String> = match label {
                "empty" | "denied" if action == "storage-dr-list" => vec![],
                "null-details" => vec!["(9401,'completed',3,0,0,0,NULL,'2026-10-01T10:00:00Z','2026-10-01T10:05:00Z',0)".to_owned()],
                "odd-details" => vec!["(9401,'completed',3,0,0,0,'[1,null,\"x\",{\"b\":2,\"a\":[1,2.50,true]},[3]]'::jsonb,'2026-10-01T10:00:00Z','2026-10-01T10:05:00.123456Z',0)".to_owned()],
                "object-details" => vec!["(9401,'completed',3,0,0,0,'{\"not\":\"a list\"}'::jsonb,'2026-10-01T10:00:00Z',NULL,0)".to_owned()],
                _ => vec![
                    format!("(9401,'completed',1500,2,1,1,{details},'2026-10-01T10:00:00Z','2026-10-01T10:05:00Z',1)"),
                    "(9402,'running',20,0,0,0,'[]'::jsonb,'2026-10-02T10:00:00.5Z',NULL,0)".into(),
                    "(9403,'failed',0,0,0,0,'[]'::jsonb,'2026-10-03T10:00:00Z','2026-10-03T10:00:01Z',0)".into(),
                ],
            };
            if !rows.is_empty() {
                c.seed.push(format!("{SCANS}{}", rows.join(",")));
            }
            if action == "storage-dr-get" {
                c.fill = vec![match label {
                    "missing" => "9999".into(),
                    "bad-id" => "abc".into(),
                    "running" => "9402".into(),
                    "failed" => "9403".into(),
                    _ => "9401".into(),
                }];
            }
        }
        _ => {
            c.table = "storage_migrations";
            c.effects = "SELECT jsonb_build_object('id',id,'status',status)::text FROM storage_migrations ORDER BY id";
            let rows: Vec<String> = match label {
                "empty" | "denied" if action == "storage-migrate-list" => vec![],
                "null-started" => vec!["(9501,'s3','posix','failed',NULL,NULL,NULL,'x',NULL,NULL)".into()],
                _ => vec![
                    "(9501,'s3','posix','completed',100,100,'zz-last','',  '2026-10-01T10:00:00Z','2026-10-01T10:30:00Z')".into(),
                    "(9502,'s3','oss','backfill',300,100,'k-100',NULL,'2026-10-02T10:00:00.25Z',NULL)".into(),
                    "(9503,'s3','posix','dual_write',NULL,NULL,NULL,NULL,'2026-10-03T10:00:00Z',NULL)".into(),
                    "(9504,'s3','posix','cancelled',0,0,NULL,NULL,'2026-10-04T10:00:00Z','2026-10-04T10:01:00Z')".into(),
                    "(9505,'s3','oss','cutover',7,3,'<k>&',NULL,'2026-10-05T10:00:00Z',NULL)".into(),
                ],
            };
            if !rows.is_empty() {
                c.seed.push(format!("{MIGRATIONS}{}", rows.join(",")));
            }
            if action == "storage-migrate-get" {
                c.fill = vec![match label {
                    "missing" => "9999".into(),
                    "bad-id" => "abc".into(),
                    "backfill" => "9502".into(),
                    "pending" => "9503".into(),
                    "zero-total" => "9504".into(),
                    "escaped" => "9505".into(),
                    "null-started" => "9501".into(),
                    _ => "9501".into(),
                }];
            }
        }
    }
}
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("plat3-http") else {
        return Err("dedicated jobs database required".into());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat3-admin").await?;
    let b = fixture::account(&owner, "plat3-other").await?;
    let case = specs(action, label, a.user, a.mailbox).ok_or("unknown jobs-storage action")?;
    let sent_body = case.body.clone();
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "scoped" => (vec![case.perm], Some(b.domain)),
        _ => (vec![case.perm], None),
    };
    let role = format!("plat3-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
            &[&role, &permissions, &scope],
        )
        .await?;
    owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2", &[&a.user, &role]).await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let migration_target = if matches!(
        action,
        "storage-migration-start" | "storage-migration-cancel"
    ) {
        Some(MigrationTarget::new(a.user)?)
    } else {
        None
    };
    if let Some(target) = &migration_target {
        if action == "storage-migration-start" && matches!(label, "skip" | "repair") {
            target.seed(if label == "skip" { b"blob" } else { b"oops" })?;
        }
    }
    let blocked_target = if action == "storage-migration-cancel" && label == "drain-timeout" {
        Some(BlockedTarget::new(migration_target.as_ref().unwrap())?)
    } else {
        None
    };
    let runtime_to_stop =
        std::sync::Mutex::new(None::<Arc<setjoin_admin_adapters::platform_storage::Runtime>>);
    let source_release = Arc::new(tokio::sync::Notify::new());
    let source_waiting = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wire = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let wire_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let capture = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let result = async {
        let scan_start = action == "storage-dr-start";
        let migration=matches!(action,"storage-migration-start"|"storage-migration-cancel");
        let cancel=action=="storage-migration-cancel";
        let live_cancel=cancel&&matches!(label,"success"|"scoped"|"repeat"|"drain-timeout");
        let list_error=label=="list-error";
        let corrupt=label=="corrupt-source";
        let bucket_denied=label=="bucket-denied";
        let oss_scope=label=="oss-scope";
        let aws_scope=label=="backup-s3-env-region";
        let legacy_location=action=="storage-migration-start"&&label=="success";
        let (release,waiting)=(source_release.clone(),source_waiting.clone());
        let(peer_wire,peer_errors,peer_capture)=(wire.clone(),wire_errors.clone(),capture.clone());
        let uploaded: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let s3=common::fake_upstream(move |mut r| {
            let(peer_wire,peer_errors,peer_capture)=(peer_wire.clone(),peer_errors.clone(),peer_capture.clone());
            let(release,waiting)=(release.clone(),waiting.clone());
            let uploaded=uploaded.clone();
            async move {
            use http_body_util::BodyExt as _;
            let bytes = if r.method() == hyper::Method::PUT {
                r.body_mut().collect().await.unwrap().to_bytes()
            } else {
                bytes::Bytes::new()
            };
            if peer_capture.load(std::sync::atomic::Ordering::SeqCst)&&!r.uri().query().unwrap_or("").contains("location") {
                if oss_scope {
                    let auth=r.headers().get("authorization").and_then(|v|v.to_str().ok()).unwrap_or("");
                    let credential=auth.split_whitespace().flat_map(|s|s.split(',')).find_map(|s|s.strip_prefix("Credential=")).unwrap_or("");
                    let fields=credential.split('/').collect::<Vec<_>>();
                    if !auth.starts_with("OSS4-HMAC-SHA256 ")||fields.len()!=5||fields[0]!="test-access"||fields[3]!="oss"||fields[4]!="aliyun_v4_request" {
                        peer_errors.lock().unwrap().push("invalid OSS scope".to_owned());
                    } else {
                        peer_wire.lock().unwrap().push(json!({"operation":"get","path":r.uri().path(),"credential_scope":format!("test-access/<date>/{}/oss/aliyun_v4_request",fields[2])}));
                    }
                } else {match common::s3::observe_list(&r,&bytes) {
                    Ok(signed)=>{
                        let listing=r.uri().query().is_some_and(|q|q.contains("list-type=2"));
                        let op = if listing { "list" } else if r.method() == hyper::Method::PUT { "put" } else { "get" };
                        let mut entry=json!({"operation":op,"path":r.uri().path().trim_end_matches('/'),"signature_valid":signed["signature_valid"]});
                        if aws_scope{entry["credential_scope"]=signed["scope"].clone();}
                        peer_wire.lock().unwrap().push(entry);
                    },
                    Err(error)=>peer_errors.lock().unwrap().push(error),
                }}
            }
            if migration && r.method() == hyper::Method::PUT && r.uri().path().starts_with("/mailblobs/") && r.uri().query() == Some("x-id=PutObject") {
                uploaded.lock().unwrap().insert(r.uri().path().to_owned(), bytes.to_vec());
                return Response::builder().status(200).header("etag", "\"uploaded\"").body(common::full("")).unwrap();
            }
            if migration && r.method() == hyper::Method::GET && r.uri().path().starts_with("/mailblobs/") && r.uri().query() == Some("x-id=GetObject") {
                if let Some(stored) = uploaded.lock().unwrap().get(r.uri().path()).cloned() {
                    return Response::builder()
                        .header("last-modified", "Thu, 01 Oct 2026 00:00:00 GMT")
                        .header("content-type", "application/octet-stream")
                        .header("content-length", stored.len().to_string())
                        .body(common::full(stored))
                        .unwrap();
                }
                return Response::builder()
                    .status(404)
                    .header("content-type", "application/xml")
                    .body(common::full("<Error><Code>NoSuchKey</Code></Error>"))
                    .unwrap();
            }
            if migration && r.method()==hyper::Method::GET && r.uri().path().starts_with("/mailblobs/") && (legacy_location || r.uri().query().unwrap_or("").is_empty()) {
                if live_cancel && !list_error {
                    waiting.store(true,std::sync::atomic::Ordering::SeqCst);
                    release.notified().await;
                }
                return Response::builder().header("last-modified","Thu, 01 Oct 2026 00:00:00 GMT")
                    .header("content-type","text/plain").header("content-length","4").body(common::full(if corrupt{"oops"}else{"blob"})).unwrap();
            }
            if scan_start && r.uri().query().is_some_and(|q| q.contains("list-type=2")) {
                if list_error {return Response::builder().status(403).body(common::full("<Error><Code>AccessDenied</Code><Message>list refused</Message></Error>")).unwrap();}
                return Response::new(common::full(format!("<ListBucketResult><Name>mailblobs</Name><IsTruncated>false</IsTruncated><Contents><Key>{}</Key><Size>4</Size><LastModified>2026-10-01T00:00:00Z</LastModified></Contents><Contents><Key>{}</Key><Size>4</Size><LastModified>2026-10-01T00:00:00Z</LastModified></Contents></ListBucketResult>", "a".repeat(64), "b".repeat(64))));
            }
            if r.method() == hyper::Method::GET && r.uri().query().is_some_and(|q| q.contains("versions")) {
                return Response::builder()
                    .status(501)
                    .header("content-type", "application/xml")
                    .body(common::full("<Error><Code>NotImplemented</Code></Error>"))
                    .unwrap();
            }
            if r.method() == hyper::Method::PUT && r.headers().contains_key("x-amz-copy-source") {
                return Response::builder()
                    .status(200)
                    .header("content-type", "application/xml")
                    .body(common::full("<CopyObjectResult><LastModified>2026-10-01T00:00:00Z</LastModified><ETag>\"fake\"</ETag></CopyObjectResult>"))
                    .unwrap();
            }
            if r.uri().path().contains("/tmp/blob-upload/") {
                let status = if r.method() == hyper::Method::DELETE { 204 } else { 200 };
                return Response::builder().status(status).body(common::full("")).unwrap();
            }
            if r.method() == hyper::Method::HEAD {
                return Response::builder().header("content-length", "4")
                    .header("content-type", "text/plain")
                    .header("last-modified", "Thu, 01 Oct 2026 00:00:00 GMT")
                    .body(common::full("")).unwrap();
            }
            if bucket_denied&&r.uri().path()=="/" {return Response::builder().status(403).body(common::full("<Error><Code>AccessDenied</Code></Error>")).unwrap();}
            let xml = if r.uri().query().is_some_and(|q| q.contains("location")) {
                "<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></LocationConstraint>"
            } else {
                "<ListAllMyBucketsResult><Owner><ID>storage-fixture</ID></Owner><Buckets><Bucket><Name>mail</Name><CreationDate>2026-10-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>"
            };
            Response::new(common::full(xml))
        }}).await;
        let master = if action == "storage-status" {

   let bind="127.0.0.1:0";
            let listener = tokio::net::TcpListener::bind(bind).await?;
            let addr = listener.local_addr()?;
            let mode=match label {"multi"=>1,"cluster-error"=>2,"dir-error"=>3,"new-topology"=>4,"http-error-json"=>5,"bad-node"=>6,"null-cluster"=>7,"modern"=>8,_=>0};
            let task = tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else { break };
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(move |r: Request<hyper::body::Incoming>| async move {
                            if mode==2&&r.uri().path()=="/cluster/status"||mode==3&&r.uri().path()=="/dir/status" {
                                return Ok::<_,std::convert::Infallible>(Response::new(common::full("not JSON")));
                            }
                            let body = if mode==7&&r.uri().path()=="/cluster/status" {
                    "null"
                }else if r.uri().path() == "/cluster/status" {
                                r#"{"IsLeader":true,"Leader":"node:9333"}"#
                            } else if mode==8 {
                    r#"{"Version":"3.99","Topology":{"DataCenters":[{"Id":"dc1","Racks":[{"Id":"rack1","DataNodes":[{"Url":"node:8080","Free":7,"Max":10,"Volumes":2}]}]}]}}"#
                } else if mode==6 {
                    r#"{"Version":"3.99","Topology":{"dc1":{"rack1":{"DataNodes":[{"Url":"node:8080","Free":7,"Max":10,"Volumes":[]},false]}}}}"#
                } else if mode==1 {
                                r#"{"Version":"3.99","Topology":{"dc-b":{"rack-z":{"DataNodes":[{"Url":"z:8080","Free":3,"Max":5,"Volumes":[1]}]},"rack-a":{"DataNodes":[{"Url":"a:8080","Free":7,"Max":9,"Volumes":[]}]}},"dc-a":{"rack-c":{"DataNodes":[{"Url":"c:8080","Free":2,"Max":4,"Volumes":[1,2]}]}}}}"#
                            } else if mode==4 {
                                r#"{"Version":"3.99","Topology":{"dc":{"DataCenters":[{"Id":"new-dc"}]}}}"#
                            } else {
                                r#"{"Version":"3.99","Topology":{"dc1":{"rack1":{"DataNodes":[{"Url":"node:8080","Free":7,"Max":10,"Volumes":[1,2]}]}}}}"#
                            };
                            Ok::<_, std::convert::Infallible>(Response::builder().status(if mode==5{503}else{200}).body(common::full(body)).unwrap())
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(socket), svc).await;
                    });
                }
            });
            Some((addr, task))
        } else { None };
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            4,
            setjoin_pg::Timeouts { pool_wait: patient, create: patient, statement: patient },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(
            &db.dsn,
            4,
            setjoin_pg::Timeouts { pool_wait: patient, create: patient, statement: patient },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let migration_config=migration_target.as_ref().map(|target|setjoin_admin_adapters::platform_storage::MigrationConfig {
            provider:String::new(), endpoint:format!("http://{s3}"),bucket:if matches!(label,"backup-s3"|"backup-s3-http-io"|"backup-s3-env-region"|"oss"|"oss-scope"){"mailblobs".into()}else{target.0.join("mailblobs").to_string_lossy().into_owned()},
            access:"test-access".into(),secret:"test-secret".into(),
        });
        let storage_runtime = Some({
            let master_url = master.as_ref().map(|(addr, _)| format!("http://{addr}")).unwrap_or_else(|| "http://127.0.0.1:1".into());
            let runtime=setjoin_admin_adapters::platform_storage::Runtime::new(
                Arc::new(setjoin_worker_adapters::recovery_worker::S3Store::new(&format!("http://{s3}"), "mailblobs", "test-access", "test-secret")?),
                master_url,
            )?.with_database(setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4).map_err(|e| e.to_string())?);
            Ok::<_,String>(Arc::new(if let Some(config)=migration_config {runtime.with_migration_config(config)}else{runtime}))
        }.map_err(|e| e.to_string())?);
        *runtime_to_stop.lock().unwrap() = storage_runtime.clone();
let adapter=PlatformJobsRoute { tx_factory: crate::common::tx_factory_with(&exec, &worker), exec, storage: storage_runtime, keys: Arc::new(common::recovery_keys()), issuer: "mailserver".into() };
        crate::common::assert_admin_routes(8, &["/admin/jobs", "/admin/storage"], 14);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));

   let verdict=async{
            for statement in &case.seed {
                owner.batch_execute(statement).await?;
            }
            capture.store(
                matches!(
                    label,
                    "one-run" | "backup-s3-http-io" | "backup-s3-env-region" | "oss-scope"
                ),
                std::sync::atomic::Ordering::SeqCst,
            );
            let mut concrete = case.pattern.to_owned();
            for value in &case.fill {
                let open = concrete.find('{').ok_or("no placeholder left")?;
                let close = concrete[open..].find('}').ok_or("unclosed placeholder")? + open;
                concrete.replace_range(open..=close, value);
            }
            if action == "storage-migration-cancel"
                && matches!(label, "success" | "scoped" | "repeat" | "drain-timeout")
            {
                // #539: starting a migration needs an organization-wide grant. The scoped case
                // borrows one only for the fixture start; it is gone before the cancel is observed.
                let fixture_role = format!("plat3-fixture-{}", a.user);
                if label == "scoped" {
                    owner.execute("INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)", &[&fixture_role, &vec!["system.config"]]).await?;
                    owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2", &[&a.user, &fixture_role]).await?;
                }
                let started = common::send(
                    address,
                    Request::post("/api/admin/storage/migrate?target=posix")
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("authorization", format!("Bearer {}", admin_token(a.user)))
                        .body(common::full(""))?,
                )
                .await;
                if label == "scoped" {
                    owner.execute("DELETE FROM admin_role_assignments WHERE role_group_id IN (SELECT id FROM admin_role_groups WHERE name=$1)", &[&fixture_role]).await?;
                    owner
                        .execute(
                            "DELETE FROM admin_role_groups WHERE name=$1",
                            &[&fixture_role],
                        )
                        .await?;
                }
                if started.status() != 202 {
                    return Err("cancel fixture could not start migration".into());
                }
                let _ = common::body_bytes(started).await;
                if let Some(blocked) = &blocked_target {
                    tokio::time::timeout(std::time::Duration::from_secs(20), async {
                        loop {
                            let ready = blocked.reader_present()?;
                            if ready {
                                return Ok::<_, BoxError>(());
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    })
                    .await
                    .map_err(|_| "migration did not open blocked target")??;
                } else {
                    tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        while !source_waiting.load(std::sync::atomic::Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .map_err(|_| "migration did not reach source I/O")?;
                }
            }
            if label == "native-closed" {
                let runtime = { runtime_to_stop.lock().unwrap().clone() };
                runtime.unwrap().shutdown().await;
            }
            if label == "orphan" {
                let runtime = { runtime_to_stop.lock().unwrap().clone() };
                if let Some(runtime) = runtime {
                    runtime.recover().await;
                }
            }
            let effects = async |c: &tokio_postgres::Client| -> Result<Value, BoxError> {
                Ok(json!(super::rows(c, case.effects).await?))
            };
            let uri = format!("/api{concrete}{}", case.query);
            let build = || -> Result<Request<Body>, BoxError> {
                let request = Request::builder()
                    .method(case.method)
                    .uri(uri.clone())
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {}", admin_token(a.user)));
                Ok(request.body(common::full(sent_body.clone()))?)
            };

            for turn in 0..=usize::from(label == "repeat") {
                let prior = commands(&owner).await?;
                let before = effects(&owner).await?;
                let started = admin::Window::open(&db, &owner).await?;
                let response = common::send(address, build()?).await;
                let reply = admin::Reply::read(response).await?;
                let status = reply.status;
                let cancel_phase = if let Some(blocked) = &blocked_target {
                    let rows = super::rows(&owner, case.effects).await?;
                    let in_flight = blocked.reader_present()?;
                    blocked.release()?;
                    wait_migrations(&owner).await?;
                    Some(json!({"rows":rows,"in_flight":in_flight}))
                } else {
                    None
                };
                // Keep the copy paused while observing a rejected cancel. Resume and verify it afterwards.
                let held_target = if action == "storage-migration-cancel" && label == "scoped" {
                    migration_target
                        .as_ref()
                        .map(|t| t.snapshot())
                        .transpose()?
                } else {
                    None
                };
                if action == "storage-migration-cancel" && label != "scoped" {
                    source_release.notify_waiters();
                }
                if action == "storage-migration-start" && status == 202 {
                    wait_migrations(&owner).await?;
                }
                if action == "storage-dr-start" && status == 202 {
                    wait_scans(&owner).await?;
                }
                let after = effects(&owner).await?;

                let observed = started.collect().await?;
                if !wire_errors.lock().unwrap().is_empty() {
                    return Err("invalid signed object exchange".into());
                }
                let objects = if let Some(target) = &migration_target {
                    for _ in 0..200 {
                        if held_target.is_some() || !target.has_staged_temp() {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }

                    Some(match held_target {
                        Some(v) => v,
                        None => target.snapshot()?,
                    })
                } else {
                    None
                };
                let calls = std::mem::take(&mut *wire.lock().expect("object requests"));
                let mut expected = Effects::default();
                let mut state = before;
                let test = JobCheck {
                    action,
                    label,
                    path: &concrete,
                    case: &case,
                    actor: a.user,
                    window: &observed,
                    reply: &reply,
                    repeat: turn > 0,
                    objects,
                    cancel_phase,
                    calls,
                };
                if label == "denied" || label == "scoped" && action.starts_with("storage-") {
                    reply.problem(&check::problem(403, "", "Forbidden"))?;
                    let permission = match action {
                        "jobs-list" | "jobs-summary" => {
                            "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                        }
                        _ if action.starts_with("storage-") && case.method == "GET" => {
                            "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                        }
                        _ => case.perm,
                    };
                    let suffix = if label == "scoped" {
                        " (organization-wide grant required)"
                    } else {
                        ""
                    };
                    expected.denied(&concrete, &format!("{permission}{suffix}"));
                } else if case.query.contains("%zz") || label == "invalid-utf8-target" {
                    reply.problem(&check::problem(400, "", "invalid URL encoding"))?;
                } else if action.starts_with("jobs-") {
                    test.queue(&mut state, &mut expected).await?;
                } else if matches!(
                    action,
                    "storage-dr-get" | "storage-dr-list" | "storage-migrate-get" | "storage-migrate-list"
                ) {
                    test.history().await?;
                } else {
                    test.storage(&mut state, &mut expected).await?;
                }
                check::same(case.table, &state, &after)?;
                observed.verify(&expected.audit, &expected.alerts)?;
                let now = commands(&owner).await?;
                let mut added: Vec<_> = now
                    .iter()
                    .filter(|(id, _)| !prior.contains_key(*id))
                    .map(|(_, cmd)| cmd.as_str())
                    .collect();
                added.sort();
                expected.commands.sort();
                if expected.commands != added || prior.iter().any(|(id, cmd)| now.get(id) != Some(cmd)) {
                    return Err(format!("wanted receipts {:?}, got {added:?}", expected.commands).into());
                }
                test.io()?;
                if action == "storage-migration-cancel" && label == "scoped" {
                    source_release.notify_waiters();
                    wait_migrations(&owner).await?;
                    let continued = effects(&owner).await?;
                    if continued[0]["status"] != "cutover" || continued[0]["migrated"] != 1 {
                        return Err("restricted cancel interrupted the original job".into());
                    }
                }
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

            Ok::<_, BoxError>(())
        }.await;
  server.abort();
  let _=server.await;
  if let Some((_,task))=master{task.abort();let _=task.await;}
  verdict
    }
    .await;
    source_release.notify_waiters();
    if let Some(blocked) = &blocked_target {
        blocked.release()?;
    }
    let runtime = runtime_to_stop.lock().unwrap().take();
    if let Some(runtime) = runtime {
        runtime.shutdown().await;
    }
    for statement in &case.cleanup {
        owner.batch_execute(statement).await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F08' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

async fn wait_scans(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let active: bool = owner
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM storage_dr_scans WHERE status='running')",
                    &[],
                )
                .await?
                .get(0);
            if !active {
                return Ok::<_, BoxError>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(|_| "storage scan did not finish")?
}

struct MigrationTarget(std::path::PathBuf);
impl MigrationTarget {
    fn new(user: i64) -> Result<Self, BoxError> {
        use std::os::unix::fs::DirBuilderExt;
        let path =
            std::env::temp_dir().join(format!("setjoin-jobs-target-{}-{user}", std::process::id()));
        if let Ok(ledger) = std::env::var("SETJOIN_TEST_RESOURCE_LEDGER") {
            use std::io::Write;
            writeln!(
                std::fs::OpenOptions::new().append(true).open(ledger)?,
                "Planned owned migration target {} (remove on Drop)",
                path.display()
            )?;
        }
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn seed(&self, bytes: &[u8]) -> Result<(), BoxError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let key = setjoin_backup::digest(b"blob");
        let root = self.0.join("mailblobs").join(&key[..2]);
        std::fs::create_dir_all(&root)?;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join(key))?;
        file.write_all(bytes)?;
        Ok(())
    }
    fn has_staged_temp(&self) -> bool {
        let Ok(shards) = std::fs::read_dir(self.0.join("mailblobs")) else {
            return false;
        };
        shards.flatten().any(|shard| {
            std::fs::read_dir(shard.path()).is_ok_and(|entries| {
                entries
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            })
        })
    }
    fn snapshot(&self) -> Result<Value, BoxError> {
        use std::os::unix::fs::PermissionsExt;
        let mut objects = vec![];
        let root = self.0.join("mailblobs");
        if !root.exists() {
            return Ok(json!([]));
        }
        for shard in std::fs::read_dir(root)? {
            for entry in std::fs::read_dir(shard?.path())? {
                let path = entry?.path();
                use std::os::unix::fs::FileTypeExt;
                if std::fs::metadata(&path)?.file_type().is_fifo() {
                    objects.push(json!({"key":path.file_name().unwrap().to_str().unwrap(),"kind":"fifo","mode":std::fs::metadata(&path)?.permissions().mode()&0o777}));
                    continue;
                }
                let bytes = std::fs::read(&path)?;
                objects.push(json!({"key":path.file_name().unwrap().to_str().unwrap(),"bytes":String::from_utf8(bytes)?,"mode":std::fs::metadata(&path)?.permissions().mode()&0o777}));
            }
        }
        objects.sort_by_key(Value::to_string);
        Ok(json!(objects))
    }
}
impl Drop for MigrationTarget {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
async fn wait_migrations(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    tokio::time::timeout(std::time::Duration::from_secs(20),async {
        loop {
            let active:bool=owner.query_one("SELECT EXISTS(SELECT 1 FROM storage_migrations WHERE status IN('dual_write','backfill'))",&[]).await?.get(0);
            if !active {return Ok::<_,BoxError>(());}
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.map_err(|_|"storage migration did not finish")?
}

struct BlockedTarget {
    path: std::path::PathBuf,
    anchor: std::sync::Mutex<Option<std::fs::File>>,
}
impl BlockedTarget {
    fn new(target: &MigrationTarget) -> Result<Self, BoxError> {
        let key = setjoin_backup::digest(b"blob");
        let root = target.0.join("mailblobs").join(&key[..2]);
        std::fs::create_dir_all(&root)?;
        let path = root.join(&key);
        let status = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&path)
            .status()?;
        if !status.success() {
            return Err("could not create owned FIFO".into());
        }
        let anchor = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self {
            path,
            anchor: std::sync::Mutex::new(Some(anchor)),
        })
    }
    fn reader_present(&self) -> Result<bool, BoxError> {
        let count = std::fs::read_dir("/proc/self/fd")?
            .filter_map(Result::ok)
            .filter(|fd| std::fs::read_link(fd.path()).is_ok_and(|path| path == self.path))
            .count();
        Ok(count >= 2)
    }
    fn release(&self) -> Result<(), BoxError> {
        use std::io::Write;
        if let Some(mut file) = self.anchor.lock().unwrap().take() {
            file.write_all(b"blob")?;
        }
        Ok(())
    }
}
impl Drop for BlockedTarget {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

struct JobCheck<'a> {
    action: &'a str,
    label: &'a str,
    path: &'a str,
    case: &'a Case,
    actor: i64,
    window: &'a admin::Window<'a>,
    reply: &'a admin::Reply,
    repeat: bool,
    objects: Option<Value>,
    cancel_phase: Option<Value>,
    calls: Vec<Value>,
}
impl JobCheck<'_> {
    fn error(&self, status: u16, detail: &str) -> Result<(), BoxError> {
        self.reply
            .problem(&check::problem(status, self.path, detail))
    }

    async fn queue(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let action = self.action;
        let label = self.label;
        match label {
            "unknown" => return self.error(400, "unknown queue"),
            "bad-id" => return self.error(400, "invalid job id"),
            "bad-limit" | "huge-limit" | "bad-status" | "repeated-limit" => {
                return self.error(400, "invalid jobs filter")
            }
            "failed-audit" | "failed-detail" => return self.error(500, "database error"),
            _ => {}
        }
        if matches!(action, "jobs-summary" | "jobs-list") {
            let queue = self.case.fill[0].as_str();
            let rows = state[0][queue].as_array().ok_or("queue snapshot")?;
            let mut jobs = vec![];
            let mut counts = json!({"active":0,"dead":0,"done":0,"failed":0,"total":rows.len()});
            for row in rows {
                let status = row["status"].as_str().ok_or("queue status")?;
                let kind = match status {
                    "dead" => "dead",
                    "failed" | "bounced" | "error" => "failed",
                    "delivered" | "done" => "done",
                    "pending" | "deferred" | "queued" | "processing" | "running" | "enqueued"
                    | "sending" => "active",
                    _ => return Err("unclassified job".into()),
                };
                counts[kind] = json!(counts[kind].as_u64().ok_or("queue count")? + 1);
                let id = row["id"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| row["id"].to_string());
                let (title, attempt, queued, error) = match queue {
                    "bulk_role" => (
                        format!(
                            "{} role #{} ×{}",
                            row["op"].as_str().ok_or("job operation")?,
                            row["role_id"],
                            row["total"]
                        ),
                        json!(0),
                        &row["created_at"],
                        &row["error"],
                    ),
                    "scheduled" => (
                        row["action_kind"].as_str().ok_or("action")?.to_owned(),
                        row["attempts"].clone(),
                        &row["created_at"],
                        &row["last_error"],
                    ),
                    _ => (
                        row["message_id"].as_str().ok_or("message")?.to_owned(),
                        row["attempt_count"].clone(),
                        &row["queued_at"],
                        &row["last_error"],
                    ),
                };
                jobs.push(json!({"queue":queue,"id":id,"status":status,"normalized":kind,"label":title,"attemptCount":attempt,
               "queuedAt":queued,"nextAttemptAt":row["next_attempt_at"],"lastError":error}));
            }
            if action == "jobs-summary" {
                return self.reply.expect(200, &counts);
            }
            jobs.retain(|job| match label {
                "attention" => job["normalized"] == "dead" || job["normalized"] == "failed",
                "active" | "done" => job["normalized"] == label,
                _ => true,
            });
            if label == "attention" {
                jobs.sort_by_key(|v| (v["normalized"] != "dead", v["queuedAt"].to_string()));
            } else {
                jobs.sort_by_key(|v| std::cmp::Reverse(v["queuedAt"].to_string()));
            }
            if label == "page" {
                jobs = jobs.into_iter().skip(1).take(2).collect();
            }
            return self.reply.expect(200, &Value::Array(jobs));
        }
        let id = self.case.fill[0].parse::<i64>()?;
        if action == "jobs-bulk-detail" {
            if label == "missing" {
                return self.error(404, "job not found");
            }
            let row: String = self
                .window
                .db
                .query_one(
                    "SELECT to_jsonb(j)::text FROM bulk_role_jobs j WHERE id=$1",
                    &[&id],
                )
                .await?
                .get(0);
            let job: Value = serde_json::from_str(&row)?;
            if job["actor_id"] != self.actor {
                return Err("job actor mismatch".into());
            }
            return self.reply.expect(200, &job);
        }
        let row = state
            .as_array_mut()
            .ok_or("rows")?
            .iter_mut()
            .find(|v| v["id"] == id);
        if action == "jobs-journal-retry" {
            e.commands.push("jobs.journal_retry");
            if self.repeat || matches!(label, "not-dead" | "missing") {
                return self.error(404, "row not found or not dead-lettered");
            }
            let row = row.ok_or("journal job")?;
            if row["status"] != "dead" {
                return Err("expected dead letter".into());
            }
            row["status"] = json!("deferred");
            row["rescheduled"] = json!(true);
        } else {
            if self.repeat || matches!(label, "not-error" | "queued" | "missing") {
                return self.error(409, "job not found or not in error state");
            }
            // The reducer rolls no-op retries back without a receipt.
            e.commands.push("jobs.bulk_role_retry");
            let row = row.ok_or("bulk job")?;
            if row["status"] != "error" {
                return Err("expected failed job".into());
            }
            row["status"] = json!("queued");
            row["error"] = Value::Null;
            let mut audit = admin::audit(self.actor, "bulk_role_job_retry", "bulk_role_job", id);
            audit["ip"] = json!("127.0.0.1");
            audit["notes"] = json!("");
            e.audit.push(audit);
        }
        self.reply.empty(204)
    }

    async fn history(&self) -> Result<(), BoxError> {
        let list = self.action.ends_with("-list");
        let scans = self.action.starts_with("storage-dr-");
        let kind = if scans { "scan" } else { "migration" };
        if self.label == "bad-id" {
            return self.error(400, &format!("invalid {kind} id"));
        }
        if matches!(
            self.label,
            "failed-scan-row" | "failed-migration-read" | "object-details" | "odd-details"
        ) {
            return self.error(500, "database error");
        }
        if self.label == "missing" {
            return self.error(404, &format!("{kind} not found"));
        }
        let query = if scans {
            "SELECT to_jsonb(t)::text FROM storage_dr_scans t ORDER BY id DESC"
        } else {
            "SELECT to_jsonb(t)::text FROM storage_migrations t ORDER BY id DESC"
        };
        let selected = if list {
            None
        } else {
            Some(self.case.fill[0].parse::<i64>()?)
        };
        let date = |field: &Value| {
            field.as_str().map_or(Value::Null, |s| {
                json!(format!("{}Z", s.trim_end_matches("+00:00")))
            })
        };
        let mut items = vec![];
        for r in self.window.db.query(query, &[]).await? {
            let row: Value = serde_json::from_str(r.get::<_, &str>(0))?;
            if selected.is_some_and(|id| row["id"] != id) {
                continue;
            }
            let mut item = json!({"id":row["id"],"status":row["status"]});
            if scans {
                item["startedAt"] = date(&row["started_at"]);
                if !list || !row["completed_at"].is_null() {
                    item["completedAt"] = date(&row["completed_at"]);
                }
                for (source, target) in [
                    ("total_scanned", "totalScanned"),
                    ("orphaned_count", "orphanedCount"),
                    ("missing_count", "missingCount"),
                    ("refcount_drift_count", "refcountDriftCount"),
                    ("reimported_count", "reimportedCount"),
                ] {
                    item[target] = row[source].clone();
                }
                if !list {
                    item["details"] = row["details"].clone();
                }
            } else {
                let total = row["total_blobs"].as_i64().unwrap_or_default();
                let migrated = row["migrated"].as_i64().unwrap_or_default();
                item["started"] = date(&row["started_at"]);
                item["total"] = json!(total);
                item["migrated"] = json!(migrated);
                if total > 0 {
                    item["progress_pct"] = json!(migrated as f64 * 100.0 / total as f64);
                }
                if !row["completed_at"].is_null() {
                    item["completed"] = date(&row["completed_at"]);
                }
                if list {
                    item["source"] = row["source_driver"].clone();
                    item["target"] = row["target_driver"].clone();
                } else if !row["last_key"].is_null() {
                    item["last_key"] = row["last_key"].clone();
                }
            }
            items.push(item);
        }
        let wanted = if list {
            Value::Array(items)
        } else {
            items.pop().ok_or("test row missing")?
        };
        self.reply.expect(200, &wanted)
    }

    async fn storage(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let label = self.label;
        match self.action {
            "storage-status" => self.status(),
            "storage-dr-start" => {
                if label == "insert-error" {
                    return self.error(500, "database error");
                }
                let id = 9600 + i64::from(self.repeat);
                self.reply.expect(202, &json!({"id":id}))?;
                e.commands.push("storage.scan_start");
                // The preview keeps b live. A fresh unreferenced c has a 48-hour GC grace period.
                let aged = label == "aged";
                let mut report = if matches!(label, "list-error" | "cursor-error" | "bad-key") {
                    json!({"id":id,"completed":true,"status":"failed","details":[],
                     "total":0,"orphaned":0,"missing":0,"drift":0,"reimported":0})
                } else {
                    json!({"id":id,"completed":true,"status":"completed",
                    "total":2,"orphaned":1,"missing":1,"drift":usize::from(aged),"reimported":0,
                    "details":[
                        {"issue":"orphaned","sha256":"a".repeat(64),"size":4},
                        {"issue":"missing","sha256":"c".repeat(64)}
                    ]})
                };
                if aged {
                    report["details"].as_array_mut().ok_or("missing scan issues")?.push(json!({"issue":"refcount_drift","refCountActual":1,"refCountExpected":0,"sha256":"c".repeat(64)}));
                }
                state
                    .as_array_mut()
                    .ok_or("invalid scan baseline")?
                    .push(report);
                Ok(())
            }
            "storage-reconcile" => {
                match label {
                    "bad-id" => return self.error(400, "invalid scan id"),
                    "missing" => return self.error(404, "scan not found"),
                    "running" => {
                        let mut problem = check::problem(
                            409,
                            self.path,
                            "scan must be completed before reconcile",
                        );
                        problem["type"] = json!("https://setjoin.com/errors/conflict");
                        return self.reply.problem(&problem);
                    }
                    "bad-details" => return self.error(500, "invalid scan details"),
                    _ => {}
                }
                let imports = usize::from(label != "null-details" && !self.repeat);
                if label != "null-details" {
                    e.commands.push("storage.reactivate_blob_v2");
                    if imports > 0 {
                        e.commands.push("storage.reimport_blob");
                        let sha = "a".repeat(64);
                        state[0]["blobs"] = json!([{"ref":format!("mailblobs/{sha}"),"sha":sha,"size":4,"type":"text/plain"}]);
                    }
                }
                e.commands.push("storage.reconcile_count");
                state[0]["scans"][0]["reimported"] = json!(imports);
                self.reply.expect(200, &json!({"reimported":imports}))
            }
            "storage-migration-start" => {
                let target = match label {
                    "no-target" | "same-target" => {
                        return self
                            .error(400, "target provider required and must differ from current")
                    }
                    "unknown-target" => return self.error(400, "unknown storage provider"),
                    "repeated-target" => return self.error(400, "invalid migration target"),
                    "native-closed" => {
                        return self.error(
                            503,
                            "migration admission is closed — service shutdown in progress",
                        )
                    }
                    "backup-s3" | "backup-s3-http-io" | "backup-s3-env-region" => "s3",
                    "oss" | "oss-scope" => "oss",
                    _ => "posix",
                };
                let id = 9700 + i64::from(self.repeat);
                self.reply
                    .expect(202, &json!({"id":id,"status":"started"}))?;
                e.commands.push("storage.migration_start");
                // The legacy location and a hash mismatch both fail after admission.
                let failed = matches!(label, "success" | "corrupt-source");
                state
                    .as_array_mut()
                    .ok_or("invalid migration baseline")?
                    .push(json!({
                        "id":id,"source":"s3","target":target,"total":1,"last":null,"error":null,
                        "started":true,"completed":failed,"migrated":usize::from(!failed),
                        "status":if failed{"failed"}else{"cutover"}
                    }));
                Ok(())
            }
            "storage-migration-cancel" => {
                match label {
            "bad-id"=>return self.error(400,"invalid migration id"),
            "missing"=>return self.error(404,"migration not found"),
            "failed-migration-read"=>return self.error(500,"database error"),
            "terminal"|"cutover"=>return self.cancel_conflict(if label=="terminal"{"completed"}else{"cutover"}),
            "repeat" if self.repeat=>return self.cancel_conflict("cancelled"),
            "orphan"=>return self.error(409,"migration: no live run for this migration in this process: migration 9700 (row status \"backfill\")"),
            "drain-timeout"=>{
                self.error(503,"migration: cancel drain deadline expired — worker still running")?;
                check::same("blocked migration",&json!({"in_flight":true,"rows":state}),self.cancel_phase.as_ref().ok_or("missing cancellation phase")?)?;
            },
            _=>self.reply.expect(200,&json!({"status":"cancelled"}))?
         }
                if state[0]["status"] != "backfill"
                    || state[0]["completed"] != false
                    || state[0]["migrated"] != 0
                {
                    return Err(
                        "cancel must interrupt the live copy before progress is committed".into(),
                    );
                }
                state[0]["status"] = json!("cancelled");
                state[0]["completed"] = json!(true);
                Ok(())
            }
            _ => Err("unregistered storage action".into()),
        }
    }
    fn cancel_conflict(&self, status: &str) -> Result<(), BoxError> {
        self.error(
            409,
            &format!("migration: not in a cancellable state: migration 9700 is {status:?}"),
        )
    }
    fn status(&self) -> Result<(), BoxError> {
        if matches!(
            self.label,
            "http-error-json"
                | "dir-error"
                | "cluster-error"
                | "bucket-denied"
                | "bad-node"
                | "null-cluster"
        ) {
            return self.error(
                503,
                "Could not reach object storage. The storage service may be restarting.",
            );
        }
        let mut dcs = vec![];
        let mut volumes = vec![];
        // Build expectations from the configured services, independent of the two
        // supported SeaweedFS document shapes. Map order is immaterial (#459).
        let nodes: &[(&str, &str, &str, u64, u64, u64)] = match self.label {
            "multi" => &[
                ("dc-a", "rack-c", "c", 2, 2, 4),
                ("dc-b", "rack-a", "a", 0, 7, 9),
                ("dc-b", "rack-z", "z", 1, 3, 5),
            ],
            "new-topology" => {
                dcs.push(json!({"name":"new-dc","racks":[]}));
                &[]
            }
            _ => &[("dc1", "rack1", "node", 2, 7, 10)],
        };
        let mut centers = std::collections::BTreeMap::new();
        for &(dc, rack, node, n, free, max) in nodes {
            centers
                .entry(dc)
                .or_insert_with(Vec::new)
                .push(json!({"name":rack,"nodes":1}));
            volumes.push(json!({"url":format!("{node}:8080"),"volumes":n,"free":free,"max":max}));
        }
        for (name, racks) in centers {
            dcs.push(json!({"name":name,"racks":racks}));
        }
        let want = json!({"mode":"distributed","version":"3.99","isLeader":true,"leader":"node:9333","buckets":{"count":1},
      "topology":dcs,"volumes":(!volumes.is_empty()).then_some(volumes)});
        self.reply.expect(200, &want)
    }

    fn io(&self) -> Result<(), BoxError> {
        let sha = setjoin_backup::digest(b"blob");
        let file = json!({"bytes":"blob","key":sha,"mode":0o600});
        let path = format!("/mailblobs/{sha}");
        let target = match (self.action, self.label) {
            ("storage-migration-start", "transfer" | "repeat" | "repair" | "skip" | "one-run") => {
                Some(json!([file]))
            }
            ("storage-migration-cancel", "drain-timeout") => {
                Some(json!([{"key":sha,"kind":"fifo","mode":0o600}]))
            }
            ("storage-migration-start" | "storage-migration-cancel", _) => Some(json!([])),
            _ => None,
        };
        check::same("destination files", &json!(target), &json!(self.objects))?;
        if self.cancel_phase.is_some() && self.label != "drain-timeout" {
            return Err("unexpected blocked migration".into());
        }
        let signed = |op: &str| {
            let mut call = json!({"operation":op,"path":path,"signature_valid":true});
            if self.label == "backup-s3-env-region" {
                call["credential_scope"] = json!("test-access/<date>/us-east-1/s3/aws4_request");
            }
            call
        };
        let expected = match (self.action, self.label) {
            ("storage-dr-start", "one-run") => {
                json!([{"operation":"list","path":"/mailblobs","signature_valid":true}])
            }
            ("storage-migration-start", "one-run") => json!([signed("get")]),
            ("storage-migration-start", "backup-s3-http-io" | "backup-s3-env-region") => {
                json!([signed("get"), signed("get"), signed("put"), signed("get")])
            }
            ("storage-migration-start", "oss-scope") => {
                json!([{"operation":"get","path":path,"credential_scope":"test-access/<date>//oss/aliyun_v4_request"}])
            }
            _ => json!([]),
        };
        check::same("object operations", &expected, &json!(self.calls))?;
        Ok(())
    }
}
