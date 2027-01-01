//! Exercise orphan deletion and mark-and-sweep reclamation against a local object store.
//! Check each attempted mutation, including retries, with the real keys sent on the wire.
use crate::common::BoxError;
use crate::fake_s3;
use fake_s3::DriveS3;
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::{blob_cleanup::BlobCleanup, blob_store::S3Store};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const HOUR: i64 = 3600;

fn sha(label: &str) -> String {
    format!("{:x}", Sha256::digest(label.as_bytes()))
}

struct Fixture {
    user: i64,
    domain: i64,
    mailbox: i64,
}

fn db_text(e: tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.to_string())
        .unwrap_or_else(|| e.to_string())
}

const CLEAN: &str = "DELETE FROM orphaned_message_blobs;
    DELETE FROM work_items WHERE kind IN ('blob.s3_reap_retry','blob.promote_recover','blob.promote_verify');
    DELETE FROM work_dead_letters WHERE kind IN ('blob.s3_reap_retry','blob.promote_recover','blob.promote_verify');
    DELETE FROM messages WHERE message_id LIKE 'gofree-blobs2-%';
    DELETE FROM blobs WHERE NOT public.blob_has_live_reference(sha256) OR minio_ref LIKE 'gofree-b2/%';";

async fn fixture(owner: &Client) -> Result<Fixture, BoxError> {
    owner.batch_execute(CLEAN).await.map_err(db_text)?;
    owner.batch_execute("DELETE FROM mailboxes WHERE email='gofree-blobs2-a@gofree-blobs2.test'; DELETE FROM users WHERE username='gofree-blobs2-a'; DELETE FROM domains WHERE name='gofree-blobs2.test'").await?;
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name) VALUES ('gofree-blobs2.test') RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let user: i64 = owner.query_one("INSERT INTO users(username,domain_id,email,display_name) VALUES ('gofree-blobs2-a',$1,'gofree-blobs2-a@gofree-blobs2.test','A') RETURNING id", &[&domain]).await?.get(0);
    let mailbox: i64 = owner.query_one("INSERT INTO mailboxes(user_id,domain_id,email,display_name,is_primary) VALUES ($1,$2,'gofree-blobs2-a@gofree-blobs2.test','A',true) RETURNING id", &[&user, &domain]).await?.get(0);
    Ok(Fixture {
        user,
        domain,
        mailbox,
    })
}

async fn reset(owner: &Client) -> Result<(), BoxError> {
    owner.batch_execute(CLEAN).await.map_err(db_text)?;
    Ok(())
}

async fn teardown(owner: &Client, fixture: &Fixture) {
    let _ = reset(owner).await;
    let _ = owner
        .batch_execute(&format!(
            "DELETE FROM mailboxes WHERE id={}; DELETE FROM users WHERE id={}; DELETE FROM domains WHERE id={}",
            fixture.mailbox, fixture.user, fixture.domain
        ))
        .await;
}

async fn column(owner: &Client, sql: &str) -> Result<Vec<String>, BoxError> {
    Ok(owner
        .query(sql, &[])
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect())
}

fn expect_deletes(s3: &DriveS3, mut expected: Vec<String>) {
    let mut actual = vec![];
    let mut probes = std::collections::BTreeMap::<String, Vec<String>>::new();
    for request in s3.take_log() {
        if request["method"] == "GET" {
            // Version and staging listings are read-only.
            continue;
        }
        let path = request["path"].as_str().unwrap();
        if path.starts_with("/mailblobs/tmp/blob-upload/.cond-delete-probe-") {
            probes
                .entry(path.to_owned())
                .or_default()
                .push(request["method"].as_str().unwrap().to_owned());
            continue;
        }
        assert_eq!(request["method"], "DELETE");
        assert!(request.get("query").is_none());
        actual.push(path.strip_prefix("/mailblobs/").unwrap().to_owned());
    }
    // The backend ignores If-Match and reports success on the conditional
    // probe. Its final cleanup is idempotent and scoped to the same key.
    for operations in probes.values() {
        assert_eq!(operations, &["PUT", "DELETE", "DELETE"]);
    }
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

async fn approval_orphans(
    owner: &mut Client,
    user: i64,
    worker: &BlobCleanup,
    s3: &DriveS3,
) -> Result<(), BoxError> {
    let mut retained = Vec::new();
    let mut deleted = Vec::new();
    let tx = owner.transaction().await?;
    let insert = "INSERT INTO public.approval_requests
                  (consumer_type, requester_user_id, subject, payload, status,
                   approver_kind, approver_ref, expires_at)
                  VALUES ($1, $2, 'gc-orphan', jsonb_build_object('p_raw_ref', $3::text) ||
                          CASE WHEN $4 THEN '{\"evidence\":{}}'::jsonb ELSE '{}'::jsonb END,
                          $5, 'user', $2, now() + interval '1 day')";
    let external = "mail.external_send";
    for (status, live) in [
        ("pending", true),
        ("approved", true),
        ("applied", false),
        ("denied", false),
        ("expired", false),
        ("apply_failed", false),
        ("cancelled", false),
        ("skipped", false),
    ] {
        for delegated in [false, true] {
            for prefix in ["", "blobs/"] {
                let digest = sha(&format!("approval-{status}-{delegated}-{prefix}"));
                let key = format!("{prefix}{digest}");
                tx.execute(insert, &[&external, &user, &key, &delegated, &status])
                    .await?;
                if live {
                    retained.push(key);
                    // An approval for one spelling cannot protect the other object.
                    deleted.push(if prefix.is_empty() {
                        format!("blobs/{digest}")
                    } else {
                        digest
                    });
                } else {
                    deleted.push(key);
                }
            }
        }
    }
    // A terminal duplicate cannot release a live key. An unrelated consumer cannot pin one.
    let unrelated = format!("blobs/{}", sha("approval-other-consumer"));
    let shared = retained
        .iter()
        .find(|key| key.starts_with("blobs/"))
        .ok_or("missing prefixed approval fixture")?;
    tx.execute(insert, &[&external, &user, shared, &false, &"denied"])
        .await?;
    tx.execute(
        insert,
        &[
            &"mail.group_moderation",
            &user,
            &unrelated,
            &false,
            &"pending",
        ],
    )
    .await?;
    deleted.push(unrelated);
    tx.execute(
        "INSERT INTO public.orphaned_message_blobs(raw_ref)
         SELECT unnest($1::text[] || $2::text[])",
        &[&retained, &deleted],
    )
    .await?;
    tx.commit().await?;
    for key in retained.iter().chain(&deleted) {
        s3.put(key, b"mime", HOUR);
    }
    worker.tick().await;
    owner
        .execute(
            "DELETE FROM public.approval_requests
              WHERE requester_user_id = $1 AND subject = 'gc-orphan'",
            &[&user],
        )
        .await?;
    expect_deletes(s3, deleted);
    retained.sort();
    assert_eq!(s3.keys(), retained);
    assert!(column(owner, "SELECT raw_ref FROM orphaned_message_blobs")
        .await?
        .is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_cleanup_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("blob-cleanup-tick") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let s3 = DriveS3::start().await;
    let fx = fixture(&owner).await?;
    let store = Arc::new(S3Store::new(
        &format!("http://127.0.0.1:{}", s3.addr.port()),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);
    let worker = BlobCleanup::new(WorkerPool::from_dsn(db.worker_dsn(), 4)?, store);

    let result: Result<(), BoxError> = async {
        // An empty queue must not create work or issue a delete.
        reset(&owner).await?;
        s3.reset();
        worker.tick().await;
        let orphans = "SELECT raw_ref FROM orphaned_message_blobs ORDER BY 1";
        let blobs = "SELECT sha256 FROM blobs WHERE minio_ref LIKE 'gofree-b2/%' ORDER BY 1";
        assert!(column(&owner,orphans).await?.is_empty());
        assert!(column(&owner,blobs).await?.is_empty());
        assert!(s3.keys().is_empty());
        expect_deletes(&s3, vec![]);

        approval_orphans(&mut owner, fx.user, &worker, &s3).await?;
        s3.reset();

        // The first pass should try every unreferenced object, including
        // a missing key. Inline messages and referenced objects must never
        // reach DELETE. Only failures may be retried on the second pass.
        let refused = format!("inbound/{}", sha("refused"));
        let flaky = sha("flaky");
        let missing = format!("inbound/{}", sha("no-object"));
        let referenced_ref = format!("inbound/{}", sha("referenced"));
        let candidates = vec![
            format!("inbound/{}",sha("in")),
            format!("blobs/{}",sha("out")),
            sha("bare"),
            format!("dmarc/{}.eml",sha("report")),
            "system:welcome:42".into(),
            "dsn/7/8".into(),
            "weird key+plus/é".into(),
            refused.clone(),flaky.clone(),missing.clone(),
        ];
        for key in candidates.iter().chain([&referenced_ref]) {
            owner.execute("INSERT INTO orphaned_message_blobs(raw_ref) VALUES ($1)", &[key]).await?;
            if key != &missing {
                s3.put(key, b"x", HOUR);
            }
        }
        owner
            .batch_execute("INSERT INTO orphaned_message_blobs(raw_ref) VALUES (E'Message-ID: <inline@x.test>\\r\\nSubject: draft\\r\\n\\r\\nbody'), (E'single\\nbreak')")
            .await?;
        owner
            .execute(
                "INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes) VALUES ($1,1,'gofree-blobs2-ref','a@x.test','t',$2,1)",
                &[&fx.mailbox, &referenced_ref],
            )
            .await?;
        s3.reject_delete(&refused);
        s3.flaky_delete(&flaky, 1);
        worker.tick().await;
        expect_deletes(&s3, candidates);
        let mut retry = vec![refused.clone(), flaky.clone()];
        retry.sort();
        let mut pending = column(&owner,orphans).await?;
        pending.sort();
        assert_eq!(pending, retry);
        worker.tick().await;
        expect_deletes(&s3,retry);
        assert_eq!(column(&owner, orphans).await?.as_slice(), std::slice::from_ref(&refused));
        assert!(column(&owner,blobs).await?.is_empty());
        let mut retained = vec![refused, referenced_ref];
        retained.sort();
        assert_eq!(s3.keys(), retained);

        // Mark-and-sweep uses the canonical digest and two grace periods.
        //    - young unreferenced (<24h) stays active
        //    - live referenced (>48h, avatar_sha256) stays active
        //    - unreferenced >48h + past cooldown purges from DB & S3
        //    - flaky S3 delete leaves durable purging row and succeeds on retry tick
        //    - bare 64-hex in `orphaned_message_blobs` that exists in `public.blobs`
        //      is dequeued WITHOUT bypassing Mark-and-Sweep grace!
        reset(&owner).await?;
        s3.reset();
        let sha_young = sha("ms-young-1h");
        let sha_live = sha("ms-live-avatar");
        let sha_due = sha("ms-due-purge");
        let sha_flaky = sha("ms-flaky-purge");
        for (digest, age) in [
            (&sha_young, "1 hour"),
            (&sha_live, "72 hours"),
            (&sha_due, "72 hours"),
            (&sha_flaky, "72 hours"),
        ] {
            owner
                .execute(
                    &format!(
                        "INSERT INTO public.blobs(sha256,minio_ref,size_bytes,created_at) \
                         VALUES ($1,'gofree-b2/'||$1,5,now()-interval '{age}')"
                    ),
                    &[digest],
                )
                .await?;
            s3.put(digest, b"hello", HOUR);
        }
        owner
            .execute(
                "UPDATE public.users SET avatar_sha256 = $1 WHERE id = $2",
                &[&sha_live, &fx.user],
            )
            .await?;
        // Pre-age reclaim_eligible past 24h cooldown for due + flaky.
        for digest in [&sha_due, &sha_flaky] {
            owner
                .execute(
                    "INSERT INTO public.blob_gc_state(blob_sha256,gc_state,reclaim_eligible_at,last_touched_at) \
                     VALUES ($1,'reclaim_eligible',now()-interval '25 hours',now()-interval '72 hours')",
                    &[digest],
                )
                .await?;
        }
        // Put young canonical blob in orphaned_message_blobs too — MUST NOT bypass Mark-and-Sweep!
        owner
            .execute(
                "INSERT INTO public.orphaned_message_blobs(raw_ref) VALUES ($1)",
                &[&sha_young],
            )
            .await?;
        s3.flaky_delete(&sha_flaky, 1);

        // Tick 1: due purges, flaky fails in Tx 2B leaving durable purging, young & live untouched.
        worker.tick().await;
        let keys_t1 = s3.keys();
        assert!(!keys_t1.contains(&sha_due), "due blob must be deleted from S3 on tick 1");
        assert!(keys_t1.contains(&sha_young), "young blob must be protected by 24h grace");
        assert!(keys_t1.contains(&sha_live), "live avatar blob must be protected");
        assert!(keys_t1.contains(&sha_flaky), "flaky blob must stay in S3 after failed delete");
        let flaky_state: String = owner
            .query_one(
                "SELECT gc_state FROM public.blob_gc_state WHERE blob_sha256 = $1",
                &[&sha_flaky],
            )
            .await?
            .get(0);
        assert_eq!(flaky_state, "purging", "failed S3 delete must leave durable purging state");

        // Tick 2: flaky retries and purges cleanly.
        worker.tick().await;
        let keys_t2 = s3.keys();
        assert!(!keys_t2.contains(&sha_flaky), "flaky blob must purge on retry tick 2");
        assert!(keys_t2.contains(&sha_young), "young blob must remain intact");
        assert!(keys_t2.contains(&sha_live), "live avatar blob must remain intact");

        let mut survivors = vec![sha_young,sha_live];
        survivors.sort();
        assert_eq!(column(&owner,blobs).await?, survivors);
        assert!(column(&owner,orphans).await?.is_empty());
        owner
            .execute("UPDATE public.users SET avatar_sha256 = NULL WHERE id = $1", &[&fx.user])
            .await?;
        Ok(())
    }
    .await;

    teardown(&owner, &fx).await;
    result
}

/// The retired reference-count queue and its replacement share the same
/// observable obligations for due objects, cooldown, duplicate keys and retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canonical_batches_and_retries_include_shared_orphans() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("blob-batches") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let s3 = DriveS3::start().await;
    let store = Arc::new(S3Store::new(
        &format!("http://127.0.0.1:{}", s3.addr.port()),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);
    let worker = BlobCleanup::new(WorkerPool::from_dsn(db.worker_dsn(), 4)?, store);
    reset(&owner).await?;
    let result=async{
        let missing=sha("no-object");
        let shared=sha("shared");
        let raw=format!("inbound/{}",sha("raw"));
        let once=sha("flaky-once");
        let twice=sha("flaky-twice");
        let stuck=sha("stuck");
        let cooling=sha("not-due");
        let newly_marked=sha("unqueued");
        let mut due=vec![sha("due"),sha("grace-over"),sha("alone"),sha("fine"),
            missing.clone(),shared.clone(),once.clone(),twice.clone(),stuck.clone()];
        due.extend((0..6).map(|n|sha(&format!("many-{n}"))));
        for key in due.iter().chain([&cooling,&newly_marked]){
            owner.execute(
                "INSERT INTO blobs(sha256,minio_ref,size_bytes,created_at)
                 VALUES($1,'gofree-b2/'||$1,1,now()-interval '72 hours')",&[key],
            ).await?;
            if key!=&newly_marked{
                let hours=if key==&cooling {1_i32} else {25};
                owner.execute(
                    "INSERT INTO blob_gc_state(blob_sha256,gc_state,reclaim_eligible_at,last_touched_at)
                     VALUES ($1,'reclaim_eligible',now()-make_interval(hours=>$2),now()-interval '72 hours')",
                    &[key,&hours],
                ).await?;
            }
            if key!=&missing{s3.put(key,b"x",HOUR);}
        }
        owner.execute("INSERT INTO orphaned_message_blobs(raw_ref) VALUES ($1),($2)", &[&shared,&raw]).await?;
        s3.put(&raw,b"x",HOUR);
        s3.flaky_delete(&once,1);
        s3.flaky_delete(&twice,2);
        s3.reject_delete(&stuck);

        // A canonical key which is also a raw orphan passes the canonical
        // sweep first. The later orphan DELETE is safe on an absent object.
        due.extend([shared,raw]);
        for (attempts,pending) in [
            (due,vec![once.clone(),twice.clone(),stuck.clone()]),
            (vec![once,twice.clone(),stuck.clone()],vec![twice.clone(),stuck.clone()]),
            (vec![twice,stuck.clone()],vec![stuck.clone()]),
            (vec![stuck.clone()],vec![stuck]),
        ]{
            worker.tick().await;
            expect_deletes(&s3,attempts);
            let mut keys=pending.clone();
            keys.extend([cooling.clone(),newly_marked.clone()]);
            keys.sort();
            assert_eq!(s3.keys(),keys);
            assert_eq!(column(&owner,"SELECT sha256 FROM blobs WHERE minio_ref LIKE 'gofree-b2/%' ORDER BY 1").await?,keys);
            assert!(column(&owner,"SELECT raw_ref FROM orphaned_message_blobs").await?.is_empty());
            for key in keys {
                let row=owner.query_one("SELECT gc_state FROM blob_gc_state WHERE blob_sha256=$1",&[&key]).await?;
                assert_eq!(row.get::<_,&str>(0),if pending.contains(&key){"purging"}else{"reclaim_eligible"});
            }
        }
        Ok(())
    }.await;
    reset(&owner).await?;
    result
}
