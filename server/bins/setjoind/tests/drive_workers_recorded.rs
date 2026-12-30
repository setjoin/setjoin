//! Exercise Drive maintenance and preview workers with isolated PostgreSQL,
//! a loopback S3 service and a deterministic local preview executable.
use crate::{common::BoxError, fake_s3::DriveS3};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::{
    blob_store::S3Store,
    drive_workers::{DriveMaintenance, DrivePreview, PreviewBounds},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// A seeded version: its SQL statements and the S3 objects it needs.
type Seeded = (Vec<String>, Vec<(String, Vec<u8>, i64)>);
const HOUR: i64 = 3600;
const REGULAR: i64 = 9_400_001;
const GXP_COMPLIANCE: i64 = 9_400_002;
const GXP_DEFAULT: i64 = 9_400_003;

fn sha(label: &str) -> String {
    format!("{:x}", Sha256::digest(label.as_bytes()))
}

#[derive(Default)]
struct Case {
    name: String,
    /// SQL statements; `{sha:label}` becomes the label's SHA-256, `{u}` the fixture user.
    seed: Vec<String>,
    /// `(key, body, age in seconds)`; keys take `{sha:label}` too.
    objects: Vec<(String, Vec<u8>, i64)>,
    reject_delete: Vec<String>,
    reject_retention: Vec<String>,
    deny_list: bool,
    ticks: u32,
    no_retention: bool,
    /// Preview only: run the worker's `Run` loop (inert check) instead of one tick.
    run_loop: bool,
    bounds: Option<(u64, u64)>,
}

fn maintenance_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    // Zero-ref chunk GC, the sweep's own enqueue and every GC branch.
    cases.push(Case {
        name: "drive-maint-gc".into(),
        seed: vec![
            "INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,ref_count) VALUES ('g','{sha:gc-delete}',7777,'drive/g/{sha:gc-delete}',0),('g','{sha:gc-dequeue}',7777,'drive/g/{sha:gc-dequeue}',1),('g','{sha:gc-swept}',7777,'drive/g/{sha:gc-swept}',0),('g','{sha:gc-claimed}',7777,'drive/g/{sha:gc-claimed}',0),('g','{sha:gc-oldclaim}',7777,'drive/g/{sha:gc-oldclaim}',0),('g','{sha:gc-s3fail}',7777,'drive/g/{sha:gc-s3fail}',0),('g','{sha:gc-legacy}',7777,'legacy/blob-one',0),('g','{sha:gc-live}',7777,'drive/g/{sha:gc-live}',3)".into(),
            "INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,ref_count,retain_until) VALUES ('s9400002','{sha:gc-retained}',7777,'drive/s9400002/{sha:gc-retained}',0,'2100-05-06 07:08:09.25+00'),('s9400002','{sha:gc-expired}',7777,'drive/s9400002/{sha:gc-expired}',0,'2020-01-01 00:00:00+00')".into(),
            "INSERT INTO drive_chunk_gc_queue(scope_key,sha256) VALUES ('g','{sha:gc-delete}'),('g','{sha:gc-dequeue}'),('g','{sha:gc-s3fail}'),('g','{sha:gc-legacy}'),('s9400002','{sha:gc-retained}'),('s9400002','{sha:gc-expired}')".into(),
            "INSERT INTO drive_upload_claims(scope_key,sha256,user_id,claimed_at) VALUES ('g','{sha:gc-claimed}',{u},now()-interval '1 day'),('g','{sha:gc-oldclaim}',{u},now()-interval '8 days')".into(),
            "INSERT INTO drive_changes(space_id,seq,node_id,op,at) VALUES (9400001,1,1,'create',now()-interval '100 days'),(9400001,2,1,'update',now()-interval '1 day')".into(),
        ],
        objects: [
            ("drive/g/{sha:gc-delete}", 30 * HOUR),
            ("drive/g/{sha:gc-s3fail}", 30 * HOUR),
            ("legacy/blob-one", 30 * HOUR),
            ("drive/g/{sha:gc-live}", 30 * HOUR),
        ]
        .into_iter()
        .map(|(k, a)| (k.to_owned(), b"x".to_vec(), a))
        .collect(),
        reject_delete: vec!["drive/g/{sha:gc-s3fail}".into()],
        ..Default::default()
    });
    // tmp/upload reaper plus the canonical-orphan reaper (key grammar, age,
    // registration and storage-delete failure).
    let mut reap = Case {
        name: "drive-maint-reap".into(),
        seed: vec![
            "INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,ref_count) VALUES ('g','{sha:registered}',7777,'drive/g/{sha:registered}',1)".into(),
        ],
        reject_delete: vec![
            "tmp/upload/old-fail".into(),
            "drive/s9400002/{sha:locked}".into(),
        ],
        ..Default::default()
    };
    for (key, age) in [
        ("tmp/upload/old1", 48 * HOUR),
        ("tmp/upload/fresh", HOUR),
        ("tmp/upload/old-fail", 48 * HOUR),
        ("tmp/upload/nested/old2", 48 * HOUR),
        ("tmp/other/old", 48 * HOUR),
        ("drive/g/{sha:orphan}", 48 * HOUR),
        ("drive/g/{sha:registered}", 48 * HOUR),
        ("drive/g/{sha:fresh}", HOUR),
        ("drive/s9400002/{sha:orphan2}", 48 * HOUR),
        ("drive/s9400002/{sha:locked}", 48 * HOUR),
        // Noncanonical scopes must survive the sweep without a DELETE attempt.
        ("drive/s+9400002/{sha:signed}", 48 * HOUR),
        ("drive/s0/{sha:zero}", 48 * HOUR),
        ("drive/s09/{sha:leading}", 48 * HOUR),
        ("drive/x/{sha:badscope}", 48 * HOUR),
        ("drive/g/NOTHEX", 48 * HOUR),
        ("drive/g/{sha:deep}/extra", 48 * HOUR),
        ("drive/top-level", 48 * HOUR),
        ("other/g/{sha:elsewhere}", 48 * HOUR),
    ] {
        reap.objects.push((key.to_owned(), b"x".to_vec(), age));
    }
    cases.push(reap);
    // A full inventory page: 203 stale orphans over two ticks, so the second
    // starts after the 200th key (the process-local cursor).
    let mut page = Case {
        name: "drive-maint-pages".into(),
        ticks: 2,
        ..Default::default()
    };
    for i in 0..203 {
        page.objects.push((
            format!("drive/g/{{sha:orphan-{i:03}}}"),
            b"x".to_vec(),
            48 * HOUR,
        ));
    }
    cases.push(page);
    // WORM retries: modes, the default mode, an applied chunk, a rejected
    // retention call and a non-GXP scope.
    let worm = |name: &str, no_retention: bool| {
        Case {
        name: name.into(),
        seed: vec![
            "INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,ref_count,retain_until,worm_applied_until) VALUES ('s9400002','{sha:w-null}',7777,'drive/s9400002/{sha:w-null}',1,'2030-01-02 03:04:05.123456+00',NULL),('s9400002','{sha:w-stale}',7777,'drive/s9400002/{sha:w-stale}',1,'2030-01-02 03:04:05+00','2029-01-01 00:00:00+00'),('s9400002','{sha:w-applied}',7777,'drive/s9400002/{sha:w-applied}',1,'2030-01-02 03:04:05+00','2030-01-02 03:04:05+00'),('s9400002','{sha:w-rejected}',7777,'drive/s9400002/{sha:w-rejected}',1,'2100-06-07 08:09:10.5+00',NULL),('s9400003','{sha:w-default}',7777,'drive/s9400003/{sha:w-default}',1,'2101-03-04 05:06:07.000001+00',NULL),('g','{sha:w-regular}',7777,'drive/g/{sha:w-regular}',1,'2030-01-02 03:04:05+00',NULL)".into(),
            "INSERT INTO drive_nodes(id,space_id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9500091,9400002,'file','governed.bin',{u});
             INSERT INTO drive_files(node_id,space_id) VALUES (9500091,9400002);
             INSERT INTO drive_file_versions(id,file_node_id,space_id,content_sha256,size_bytes,author_user_id) OVERRIDING SYSTEM VALUE
                VALUES (9600091,9500091,9400002,'{sha:w-versions}',15554,{u});
             INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,retain_until) VALUES
                ('g','{sha:w-global}',7777,'drive/g/{sha:w-global}','2100-06-07 08:09:10.5+00'),
                ('g','{sha:w-preview}',7777,'drive/g/{sha:w-preview}','2100-06-07 08:09:10.5+00');
             INSERT INTO drive_version_chunks(version_id,stream,ordinal,scope_key,chunk_sha256) VALUES
                (9600091,'content',0,'g','{sha:w-global}'),(9600091,'content',1,'g','{sha:w-global}'),
                (9600091,'preview',0,'g','{sha:w-preview}')".into(),
        ],
        reject_retention: vec!["drive/s9400002/{sha:w-rejected}".into()],
        no_retention,
        ..Default::default()
    }
    };
    cases.push(worm("drive-maint-worm", false));
    cases.push(worm("drive-maint-no-retention", true));
    // Storage listing refused: both steps log and carry on; DB work still runs.
    cases.push(Case {
        name: "drive-maint-list-denied".into(),
        seed: vec![
            "INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref,ref_count) VALUES ('g','{sha:ld-gc}',7777,'drive/g/{sha:ld-gc}',0)".into(),
        ],
        objects: vec![("tmp/upload/old1".into(), b"x".to_vec(), 48 * HOUR)],
        deny_list: true,
        ..Default::default()
    });
    cases
}

/// `DRIVE_PREVIEW_CMD`: behaviour keyed by the first four source bytes.
const PREVIEW_CMD: &str = "case \"$(head -c 4 {in})\" in FAIL) echo boom >&2; exit 3;; EMPT) : > {outdir}/o.pdf;; NOPD) echo x > {outdir}/o.txt;; BIGG) head -c 5000000 /dev/zero > {outdir}/o.pdf;; *) { printf '%s' '%PDF-1.4 '; cat {in}; } > {outdir}/o.pdf;; esac";

/// A pending version `n` in `space` whose content is `chunks` `(label, body)`.
fn version(n: i64, space: i64, chunks: &[(&str, &str)]) -> Seeded {
    let scope = if space == REGULAR {
        "g".to_owned()
    } else {
        format!("s{space}")
    };
    let node = 9_500_000 + n;
    let ver = 9_600_000 + n;
    let mut sql = vec![
        format!("INSERT INTO drive_nodes(id,space_id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES ({node},{space},'file','f{n}.docx',{{u}})"),
        format!("INSERT INTO drive_files(node_id,space_id) VALUES ({node},{space})"),
        format!("INSERT INTO drive_file_versions(id,file_node_id,space_id,content_sha256,size_bytes,author_user_id,preview_status) OVERRIDING SYSTEM VALUE VALUES ({ver},{node},{space},'{{sha:v{n}}}',1,{{u}},'pending')"),
    ];
    let mut objects = Vec::new();
    for (ordinal, (label, body)) in chunks.iter().enumerate() {
        sql.push(format!("INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref) VALUES ('{scope}','{{sha:{label}}}',{},'drive/{scope}/{{sha:{label}}}') ON CONFLICT DO NOTHING", body.len()));
        sql.push(format!("INSERT INTO drive_version_chunks(version_id,stream,ordinal,scope_key,chunk_sha256) VALUES ({ver},'content',{ordinal},'{scope}','{{sha:{label}}}')"));
        objects.push((
            format!("drive/{scope}/{{sha:{label}}}"),
            body.as_bytes().to_vec(),
            HOUR,
        ));
    }
    (sql, objects)
}

fn preview_case(name: &str, versions: Vec<Seeded>) -> Case {
    let mut case = Case {
        name: name.into(),
        ..Default::default()
    };
    for (sql, objects) in versions {
        case.seed.extend(sql);
        case.objects.extend(objects);
    }
    case
}

fn preview_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    cases.push(preview_case(
        "drive-preview-render",
        vec![
            version(1, REGULAR, &[("hello", "hello")]),
            version(2, GXP_COMPLIANCE, &[("bigg", "BIGG")]),
            version(3, REGULAR, &[("part-a", "part-a|"), ("part-b", "part-b")]),
            version(4, GXP_DEFAULT, &[("hello-gxp", "hello gxp")]),
        ],
    ));
    cases.push(preview_case(
        "drive-preview-failures",
        vec![
            version(1, REGULAR, &[("fail", "FAIL: no")]),
            version(2, REGULAR, &[("empty", "EMPTY")]),
            version(3, REGULAR, &[("nopdf", "NOPDF")]),
            version(4, REGULAR, &[]),
            {
                // A manifest chunk whose object is absent from storage.
                let (sql, _) = version(5, REGULAR, &[("missing", "gone")]);
                (sql, vec![])
            },
        ],
    ));
    cases.push(preview_case(
        "drive-preview-batch",
        (1..=7)
            .map(|n| {
                version(
                    n,
                    REGULAR,
                    &[(
                        ["b1", "b2", "b3", "b4", "b5", "b6", "b7"][n as usize - 1],
                        "batch",
                    )],
                )
            })
            .collect(),
    ));
    let mut states = preview_case(
        "drive-preview-states",
        vec![version(1, REGULAR, &[("st", "state")])],
    );
    for (n, status) in [(2, "none"), (3, "ready"), (4, "failed"), (5, "unsupported")] {
        let (mut sql, objects) = version(n, REGULAR, &[("st-other", "other")]);
        sql[2] = sql[2].replace("'pending'", &format!("'{status}'"));
        states.seed.extend(sql);
        states.objects.extend(objects);
    }
    cases.push(states);
    // Input and output admission bounds.
    let mut bounds = preview_case(
        "drive-preview-bounds",
        vec![
            version(1, REGULAR, &[("small", "tiny")]),
            version(2, REGULAR, &[("declared", "0123456789abcdef")]),
            {
                // Declared 4 bytes, stored 16: the streamed copy trips the bound.
                let (mut sql, objects) = version(3, REGULAR, &[("lying", "0123456789abcdef")]);
                sql.push("UPDATE drive_chunks SET size_bytes=4 WHERE sha256='{sha:lying}'".into());
                (sql, objects)
            },
            version(4, REGULAR, &[("bigout", "BIGG")]),
        ],
    );
    bounds.bounds = Some((12, 100));
    cases.push(bounds);
    // No command: Run returns at once and nothing is claimed.
    let mut inert = preview_case(
        "drive-preview-inert",
        vec![version(1, REGULAR, &[("idle", "idle")])],
    );
    inert.run_loop = true;
    cases.push(inert);
    cases
}

struct Fixture {
    user: i64,
    domain: i64,
}

fn render(fixture: &Fixture, text: &str) -> String {
    let mut out = text.replace("{u}", &fixture.user.to_string());
    while let Some(start) = out.find("{sha:") {
        let end = start + out[start..].find('}').expect("sha placeholder");
        let label = out[start + 5..end].to_owned();
        let hash = sha(&label);
        out.replace_range(start..=end, &hash);
    }
    out
}

async fn fixture(owner: &Client) -> Result<Fixture, BoxError> {
    cleanup_all(owner).await;
    owner.batch_execute("DELETE FROM users WHERE username='gofree-drive5-a'; DELETE FROM domains WHERE name='gofree-drive5.test'").await?;
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name) VALUES ('gofree-drive5.test') RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let user: i64 = owner.query_one("INSERT INTO users(username,domain_id,email,display_name) VALUES ('gofree-drive5-a',$1,'gofree-drive5-a@gofree-drive5.test','A') RETURNING id", &[&domain]).await?.get(0);
    owner.batch_execute(&format!("INSERT INTO drive_spaces(id,name,classification,owner_user_id,retention_days,worm_mode) OVERRIDING SYSTEM VALUE VALUES ({REGULAR},'g5-regular','regular',{user},NULL,NULL),({GXP_COMPLIANCE},'g5-gxp','gxp',{user},30,'compliance'),({GXP_DEFAULT},'g5-secure','secure',{user},NULL,NULL)")).await?;
    Ok(Fixture { user, domain })
}

/// Clears everything a case seeds (ids in the reserved 94/95/96 million
/// ranges). Every zero-ref chunk and queue row goes too: the sweep acts on the
/// whole table. Replica role skips the WORM trigger (GXP versions are immutable
/// inside retention) and the FK checks, so each table is cleared explicitly and
/// the chunks the fixture versions referenced are removed before their links.
fn clean_sql(user: &str, spaces: bool) -> String {
    format!(
        "SET session_replication_role = replica;
         DELETE FROM drive_chunks WHERE sha256 IN (SELECT chunk_sha256 FROM drive_version_chunks WHERE version_id BETWEEN 9600000 AND 9699999);
         DELETE FROM drive_version_chunks WHERE version_id BETWEEN 9600000 AND 9699999;
         DELETE FROM drive_file_versions WHERE id BETWEEN 9600000 AND 9699999;
         DELETE FROM drive_files WHERE node_id BETWEEN 9500000 AND 9599999;
         DELETE FROM drive_nodes WHERE id BETWEEN 9500000 AND 9599999;
         DELETE FROM drive_changes WHERE space_id IN ({REGULAR},{GXP_COMPLIANCE},{GXP_DEFAULT});
         DELETE FROM drive_upload_claims WHERE user_id IN ({user});
         DELETE FROM drive_chunk_gc_queue;
         DELETE FROM drive_chunks WHERE ref_count=0 OR size_bytes=7777;
         {}
         SET session_replication_role = origin;",
        if spaces {
            format!("DELETE FROM drive_acl_generations WHERE space_id IN ({REGULAR},{GXP_COMPLIANCE},{GXP_DEFAULT}); DELETE FROM drive_spaces WHERE id IN ({REGULAR},{GXP_COMPLIANCE},{GXP_DEFAULT});")
        } else {
            String::new()
        }
    )
}

async fn reset(owner: &Client, fixture: &Fixture) -> Result<(), BoxError> {
    owner
        .batch_execute(&clean_sql(&fixture.user.to_string(), false))
        .await
        .map_err(db_text)?;
    let foreign: i64 = owner
        .query_one(
            "SELECT count(*) FROM drive_file_versions WHERE preview_status='pending'",
            &[],
        )
        .await?
        .get(0);
    if foreign != 0 {
        return Err(format!(
            "{foreign} foreign pending Drive versions would be rendered by the tick"
        )
        .into());
    }
    Ok(())
}

fn db_text(e: tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.to_string())
        .unwrap_or_else(|| e.to_string())
}

async fn cleanup_all(owner: &Client) {
    let user = "SELECT id FROM users WHERE username='gofree-drive5-a'";
    if let Err(e) = owner.batch_execute(&clean_sql(user, true)).await {
        eprintln!("drive worker cleanup failed: {}", db_text(e));
    }
}

async fn teardown(owner: &Client, fixture: &Fixture) {
    cleanup_all(owner).await;
    let _ = owner
        .batch_execute(&format!(
            "DELETE FROM users WHERE id={}; DELETE FROM domains WHERE id={}",
            fixture.user, fixture.domain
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

#[derive(Clone, Debug, PartialEq)]
struct Chunk {
    scope: String,
    sha: String,
    bytes: i64,
    refs: i64,
    until: Option<String>,
    applied: Option<String>,
}

type Chunks = BTreeMap<String, Chunk>;

async fn chunks(owner: &Client) -> Result<Chunks, BoxError> {
    let mut chunks = Chunks::new();
    for row in owner.query(
        "SELECT storage_ref,scope_key,sha256,size_bytes::bigint,ref_count::bigint, \
         to_char(retain_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US'),\
         to_char(worm_applied_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') \
         FROM drive_chunks WHERE size_bytes=7777 OR sha256 IN \
         (SELECT chunk_sha256 FROM drive_version_chunks WHERE version_id BETWEEN 9600000 AND 9699999)",&[]).await?{
        let previous=chunks.insert(row.get(0),Chunk{scope:row.get(1),sha:row.get(2),bytes:row.get(3),refs:row.get(4),until:row.get(5),applied:row.get(6)});
        assert!(previous.is_none(),"duplicate storage reference");
    }
    Ok(chunks)
}

fn check_inventory(s3: &DriveS3, expected: &BTreeMap<String, Vec<u8>>) {
    assert_eq!(s3.keys(), expected.keys().cloned().collect::<Vec<_>>());
    for (key, bytes) in expected {
        assert!(
            s3.bytes(key).as_ref() == Some(bytes),
            "incorrect object bytes for {key}"
        );
    }
}
fn inventory_calls(page: Option<&str>) -> Vec<Value> {
    let first = json!({"list-type":"2","max-keys":"200","prefix":"drive/"});
    let tmp = json!({"list-type":"2","prefix":"tmp/upload/"});
    if let Some(last) = page {
        let mut continuation = first.clone();
        continuation["continuation-token"] = json!(last);
        let mut second = first.clone();
        second["start-after"] = json!(last);
        vec![first, continuation, tmp.clone(), second, tmp]
    } else {
        vec![first, tmp]
    }
}

async fn check_maintenance(
    owner: &Client,
    fixture: &Fixture,
    s3: &DriveS3,
    case: &Case,
    mut expected: Chunks,
    mut objects: BTreeMap<String, Vec<u8>>,
) -> Result<(), BoxError> {
    let mut deletes = Vec::new();
    let mut locks = BTreeMap::new();
    let mut gc_queue = Vec::new();
    let mut claims = Vec::new();
    let mut journal = Vec::new();
    let mut page = None;
    let key = |s: &str| render(fixture, s);
    match case.name.as_str() {
        "drive-maint-gc" => {
            for label in [
                "gc-delete",
                "gc-swept",
                "gc-oldclaim",
                "gc-s3fail",
                "gc-legacy",
                "gc-expired",
            ] {
                let dead = expected
                    .iter()
                    .find(|(_, chunk)| chunk.sha == sha(label))
                    .unwrap()
                    .0
                    .clone();
                expected.remove(&dead).unwrap();
                deletes.push(dead);
            }
            // The refused canonical delete leaves an orphan for the inventory pass.
            deletes.push(key("drive/g/{sha:gc-s3fail}"));
            locks.insert(key("drive/s9400002/{sha:gc-retained}"), "COMPLIANCE");
            gc_queue.push(format!("s9400002|{}", sha("gc-retained")));
            claims.push(format!("g|{}", sha("gc-claimed")));
            journal.push(format!("{REGULAR}|2"));
        }
        "drive-maint-reap" => {
            deletes.extend(
                [
                    "tmp/upload/old1",
                    "tmp/upload/nested/old2",
                    "tmp/upload/old-fail",
                    "drive/g/{sha:orphan}",
                    "drive/s9400002/{sha:orphan2}",
                    "drive/s9400002/{sha:locked}",
                ]
                .map(key),
            );
        }
        "drive-maint-pages" => {
            assert_eq!(objects.len(), 203);
            page = objects.keys().nth(199).cloned();
            deletes.extend(objects.keys().cloned());
        }
        "drive-maint-worm" => {
            for label in ["w-null", "w-stale", "w-rejected"] {
                locks.insert(format!("drive/s9400002/{}", sha(label)), "COMPLIANCE");
            }
            locks.insert(key("drive/s9400003/{sha:w-default}"), "GOVERNANCE");
            locks.insert(key("drive/g/{sha:w-global}"), "COMPLIANCE");
        }
        "drive-maint-no-retention" => {}
        "drive-maint-list-denied" => {
            let unclaimed = key("drive/g/{sha:ld-gc}");
            expected.remove(&unclaimed).unwrap();
            deletes.push(unclaimed);
        }
        name => panic!("unhandled maintenance case {name}"),
    }
    let failed: Vec<_> = case.reject_delete.iter().map(|s| key(s)).collect();
    for object in &deletes {
        if !failed.contains(object) {
            objects.remove(object);
        }
    }
    let mut listed = Vec::new();
    let mut deleted = Vec::new();
    for request in s3.take_log() {
        let object = request["path"]
            .as_str()
            .unwrap()
            .strip_prefix("/mailblobs/")
            .unwrap();
        match request["method"].as_str().unwrap() {
            "GET" => {
                assert!(object.is_empty());
                listed.push(request["query"].clone());
            }
            "DELETE" => {
                assert!(request.get("query").is_none());
                deleted.push(object.to_owned());
            }
            "PUT" => {
                assert_eq!(request["query"], json!({"retention":""}));
                let mode = locks.remove(object).expect("unexpected retention request");
                let chunk = expected.get_mut(object).unwrap();
                let until = chunk
                    .until
                    .as_ref()
                    .unwrap()
                    .trim_end_matches('0')
                    .trim_end_matches('.');
                let body = request["body"].as_str().unwrap();
                assert!(
                    body.contains(&format!(
                        "<Mode>{mode}</Mode><RetainUntilDate>{until}Z</RetainUntilDate>"
                    )),
                    "{body}"
                );
                if !case.reject_retention.iter().any(|s| key(s) == object) {
                    chunk.applied.clone_from(&chunk.until);
                }
            }
            _ => panic!("unexpected S3 call {request}"),
        }
    }
    assert!(locks.is_empty(), "missing retention calls {locks:?}");
    assert_eq!(listed, inventory_calls(page.as_deref()));
    deleted.sort();
    deletes.sort();
    assert_eq!(deleted, deletes);
    check_inventory(s3, &objects);
    assert_eq!(chunks(owner).await?, expected);
    assert_eq!(
        column(
            owner,
            "SELECT scope_key||'|'||sha256 FROM drive_chunk_gc_queue ORDER BY 1"
        )
        .await?,
        gc_queue
    );
    assert_eq!(column(owner,&format!("SELECT scope_key||'|'||sha256 FROM drive_upload_claims WHERE user_id={} ORDER BY 1",fixture.user)).await?,claims);
    assert_eq!(column(owner,"SELECT space_id||'|'||seq FROM drive_changes WHERE space_id IN (9400001,9400002,9400003) ORDER BY 1").await?,journal);
    Ok(())
}
#[derive(Debug, PartialEq)]
struct Version {
    id: i64,
    space: i64,
    status: String,
    digest: Option<String>,
    content: Vec<String>,
    preview: Vec<String>,
}

async fn versions(owner: &Client) -> Result<Vec<Version>, BoxError> {
    let mut versions = Vec::new();
    for row in owner.query("SELECT id,space_id,preview_status,preview_sha256 FROM drive_file_versions WHERE id BETWEEN 9600000 AND 9699999 ORDER BY id",&[]).await?{
        let mut version=Version{id:row.get(0),space:row.get(1),status:row.get(2),digest:row.get(3),content:Vec::new(),preview:Vec::new()};
        for link in owner.query("SELECT stream,ordinal,scope_key,chunk_sha256 FROM drive_version_chunks WHERE version_id=$1 ORDER BY stream,ordinal",&[&version.id]).await?{
            let stream=match link.get::<_,&str>(0){
                "content"=>&mut version.content, "preview"=>&mut version.preview, other=>panic!("unknown version stream {other}"),
            };
            assert_eq!(link.get::<_,i32>(1),stream.len() as i32);
            stream.push(format!("drive/{}/{}",link.get::<_,&str>(2),link.get::<_,&str>(3)));
        }
        versions.push(version);
    }
    Ok(versions)
}

/// Build the sidecar's deterministic output from its input bytes. Cases with
/// rejected metadata must fail before a GET. A bad stream still requires a GET.
async fn check_previews(
    owner: &Client,
    s3: &DriveS3,
    case: &Case,
    mut before: Vec<Version>,
    mut expected: Chunks,
    mut objects: BTreeMap<String, Vec<u8>>,
) -> Result<(), BoxError> {
    let mut calls = Vec::new();
    let mut quota = 5;
    for v in &mut before {
        if case.run_loop || quota == 0 || v.status != "pending" {
            continue;
        }
        quota -= 1;
        let mut source = Vec::new();
        let bad_declaration = case.name == "drive-preview-bounds" && v.id == 9_600_002;
        if !bad_declaration {
            for key in &v.content {
                calls.push(json!({"method":"GET","path":format!("/mailblobs/{key}")}));
                if let Some(part) = objects.get(key) {
                    source.extend_from_slice(part);
                }
            }
        }
        if case.name == "drive-preview-failures"
            || (case.name == "drive-preview-bounds" && v.id != 9_600_001)
        {
            v.status = "failed".into();
            continue;
        }
        assert!(!source.is_empty());
        let pdf = if source == b"BIGG" {
            vec![0u8; 5_000_000]
        } else {
            [b"%PDF-1.4 ".as_slice(), &source].concat()
        };
        v.status = "ready".into();
        v.digest = Some(format!("{:x}", Sha256::digest(&pdf)));
        let scope = if v.space == REGULAR {
            "g".to_owned()
        } else {
            format!("s{}", v.space)
        };
        for block in pdf.chunks(4 * 1024 * 1024) {
            let digest = format!("{:x}", Sha256::digest(block));
            let key = format!("drive/{scope}/{digest}");
            calls.push(json!({"method":"PUT","path":format!("/mailblobs/{key}"),
                "content_type":"application/pdf","body_sha256":digest,"body_len":block.len()}));
            objects.insert(key.clone(), block.to_vec());
            expected
                .entry(key.clone())
                .or_insert_with(|| Chunk {
                    scope: scope.clone(),
                    sha: digest,
                    bytes: block.len() as i64,
                    refs: 0,
                    until: None,
                    applied: None,
                })
                .refs += 1;
            v.preview.push(key);
        }
    }
    assert_eq!(calls, s3.take_log());
    check_inventory(s3, &objects);
    assert_eq!(before, versions(owner).await?);
    assert_eq!(chunks(owner).await?, expected);
    Ok(())
}

async fn run_case(
    db: &Db,
    owner: &Client,
    fixture: &Fixture,
    s3: &DriveS3,
    case: &Case,
    preview: bool,
) -> Result<(), BoxError> {
    reset(owner, fixture).await?;
    s3.reset();
    let mut objects = BTreeMap::new();
    for sql in &case.seed {
        let sql = render(fixture, sql);
        owner
            .batch_execute(&sql)
            .await
            .map_err(|e| format!("seed `{sql}`: {}", db_text(e)))?;
    }
    for (key, body, age) in &case.objects {
        let key = render(fixture, key);
        s3.put(&key, body, *age);
        objects.insert(key, body.clone());
    }
    for key in &case.reject_delete {
        s3.reject_delete(&render(fixture, key));
    }
    for key in &case.reject_retention {
        s3.reject_retention(&render(fixture, key));
    }
    if case.deny_list {
        s3.deny_list();
    }
    let initial = chunks(owner).await?;
    let store = Arc::new(S3Store::new(
        &format!("http://127.0.0.1:{}", s3.addr.port()),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);
    let worker_pool = WorkerPool::from_dsn(db.worker_dsn(), 2)?;
    if preview {
        let before = versions(owner).await?;
        let command = if case.run_loop {
            String::new()
        } else {
            PREVIEW_CMD.into()
        };
        let mut worker = DrivePreview::new(worker_pool, store, command);
        if let Some((source, output)) = case.bounds {
            worker = worker.with_bounds(PreviewBounds { source, output });
        }
        if case.run_loop {
            let finished = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                worker.run_until(std::future::pending()),
            )
            .await;
            finished.expect("disabled preview worker must stop immediately");
        } else {
            worker.tick().await;
        }
        check_previews(owner, s3, case, before, initial, objects).await
    } else {
        let worker = DriveMaintenance::new(worker_pool, store, !case.no_retention);
        for _ in 0..case.ticks.max(1) {
            worker.tick().await;
        }
        check_maintenance(owner, fixture, s3, case, initial, objects).await
    }
}

async fn mixed_chat_retry(
    db: &Db,
    owner: &Client,
    fixture: &Fixture,
    s3: &DriveS3,
) -> Result<(), BoxError> {
    use futures_util::FutureExt;
    reset(owner, fixture).await?;
    let mut setup = db.connect().await?;
    let tx = setup.transaction().await?;
    let actor = fixture.user;
    let enabled: bool = tx
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat_compliance' FOR UPDATE",
            &[],
        )
        .await?
        .get(0);
    tx.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.chat_compliance'",
        &[],
    )
    .await?;
    let role: i64 = tx
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions)
        VALUES(gen_random_uuid()::text,ARRAY['chat.compliance_manage']) RETURNING id",
            &[],
        )
        .await?
        .get(0);
    tx.execute(
        "INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES ($1,$2)",
        &[&actor, &role],
    )
    .await?;
    let channel: i64 = tx
        .query_one(
            "INSERT INTO chat_channels(kind,name,created_by)
        VALUES('channel','Drive worker retention',$1) RETURNING id",
            &[&actor],
        )
        .await?
        .get(0);
    let message: i64 = tx
        .query_one(
            "INSERT INTO chat_messages(channel_id,seq,author_id,body)
        VALUES($1,1,$2,'shared object') RETURNING id",
            &[&channel, &actor],
        )
        .await?
        .get(0);
    tx.batch_execute(&render(fixture,
        "UPDATE drive_spaces SET classification='gxp',retention_days=90,worm_mode='governance'
           WHERE id=9400003 AND owner_user_id={u};
         INSERT INTO drive_nodes(id,space_id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES
           (9500092,9400003,'file','drive.bin',{u}),(9500093,9400001,'file','chat.bin',{u}),
           (9500094,9400001,'file','only.bin',{u});
         INSERT INTO drive_files(node_id,space_id) VALUES (9500092,9400003),(9500093,9400001),(9500094,9400001);
         INSERT INTO drive_file_versions(id,file_node_id,space_id,content_sha256,size_bytes,author_user_id)
           OVERRIDING SYSTEM VALUE VALUES (9600092,9500092,9400003,'{sha:drive-chat}',10,{u}),
             (9600093,9500093,9400001,'{sha:drive-chat}',10,{u}),
             (9600094,9500094,9400001,'{sha:chat-only}',9,{u});
         INSERT INTO drive_chunks(scope_key,sha256,size_bytes,storage_ref) VALUES
           ('g','{sha:drive-chat}',10,'drive/g/{sha:drive-chat}'),
           ('g','{sha:chat-only}',9,'drive/g/{sha:chat-only}');
         INSERT INTO drive_version_chunks(version_id,ordinal,scope_key,chunk_sha256) VALUES
           (9600092,0,'g','{sha:drive-chat}'),(9600093,0,'g','{sha:drive-chat}'),
           (9600094,0,'g','{sha:chat-only}');
         UPDATE drive_chunks SET retain_until='2100-06-07 08:09:10.5+00',
           worm_applied_until='2100-06-07 08:09:10.500001+00'
           WHERE scope_key='g' AND sha256='{sha:drive-chat}'"
    )).await?;
    tx.execute("INSERT INTO chat_message_attachments(channel_id,message_id,file_node_id,version_id,filename,size_bytes,ordinal)
        VALUES($1,$2,9500093,9600093,'chat.bin',10,0),($1,$2,9500094,9600094,'only.bin',9,1)",
        &[&channel,&message]).await?;
    tx.batch_execute("SET LOCAL ROLE setjoin_worker").await?;
    tx.query_one(
        "SELECT rust_chat_classify_channel($1,$2,'gxp',60,'compliance')",
        &[&actor, &channel],
    )
    .await?;
    tx.batch_execute("RESET ROLE").await?;
    // Restore the switch and the fixture's authorization before publishing
    // the classified channel to a new worker connection.
    tx.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat_compliance'",
        &[&enabled],
    )
    .await?;
    tx.execute(
        "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
        &[&actor, &role],
    )
    .await?;
    tx.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    tx.commit().await?;

    let exercise = async {
        const UNTIL: &str = "2100-06-07T08:09:10.500001";
        let key = format!("drive/g/{}", sha("drive-chat"));
        let chat = format!("drive/g/{}", sha("chat-only"));
        let mut expected = chunks(owner).await?;
        assert_eq!(expected[&key].until.as_deref(), Some(UNTIL));
        assert!(expected[&key].applied.is_none());
        assert!(expected[&chat].until.is_some() && expected[&chat].applied.is_none());
        for attempt in 0..3 {
            // Restart with the same database after a rejected Object Lock.
            if attempt < 2 {
                s3.reset();
                s3.put(&key, b"drive-chat", HOUR);
                s3.put(&chat, b"chat-only", HOUR);
                if attempt == 0 {
                    s3.reject_retention(&key);
                }
            }
            let store = Arc::new(S3Store::new(
                &format!("http://127.0.0.1:{}", s3.addr.port()),
                "mailblobs",
                "test-access",
                "test-secret",
            )?);
            let worker =
                DriveMaintenance::new(WorkerPool::from_dsn(db.worker_dsn(), 2)?, store, true);
            worker.tick().await;
            let calls = s3.take_log();
            let inventory: Vec<_> = calls
                .iter()
                .filter(|r| r["method"] == "GET")
                .map(|r| r["query"].clone())
                .collect();
            assert_eq!(inventory, inventory_calls(None));
            assert_eq!(calls.len(), if attempt < 2 { 3 } else { 2 });
            if attempt < 2 {
                let put = &calls[2];
                assert_eq!(put["method"], "PUT");
                assert_eq!(put["path"], format!("/mailblobs/{key}"));
                assert_eq!(put["query"], json!({"retention":""}));
                assert!(put["body"].as_str().unwrap().contains(&format!(
                    "<Mode>COMPLIANCE</Mode><RetainUntilDate>{UNTIL}Z</RetainUntilDate>"
                )));
            }
            if attempt == 1 {
                expected.get_mut(&key).unwrap().applied = Some(UNTIL.to_owned());
            }
            assert_eq!(chunks(owner).await?, expected);
            assert_eq!(s3.bytes(&key).as_deref(), Some(b"drive-chat".as_slice()));
            assert_eq!(s3.bytes(&chat).as_deref(), Some(b"chat-only".as_slice()));
        }
        Ok::<(), BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    let cleanup = setup.transaction().await?;
    cleanup
        .batch_execute("SET LOCAL session_replication_role=replica")
        .await?;
    cleanup
        .execute(
            "DELETE FROM chat_message_attachments WHERE channel_id=$1 AND message_id=$2",
            &[&channel, &message],
        )
        .await?;
    cleanup
        .execute(
            "DELETE FROM chat_messages WHERE channel_id=$1 AND id=$2",
            &[&channel, &message],
        )
        .await?;
    cleanup
        .execute(
            "DELETE FROM chat_audit_log WHERE channel_id=$1 AND user_id=$2",
            &[&channel, &actor],
        )
        .await?;
    cleanup
        .execute(
            "DELETE FROM chat_channels WHERE id=$1 AND created_by=$2",
            &[&channel, &actor],
        )
        .await?;
    cleanup.commit().await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn run_all(prefix: &str, preview: bool, cases: Vec<Case>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case(prefix) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    assert_eq!(cases.len(), 6);
    let s3 = DriveS3::start().await;
    let fixture = fixture(&owner).await?;
    for case in &cases {
        eprintln!("checking {}", case.name);
        run_case(&db, &owner, &fixture, &s3, case, preview).await?;
    }
    let result = if preview {
        Ok(())
    } else {
        mixed_chat_retry(&db, &owner, &fixture, &s3).await
    };
    teardown(&owner, &fixture).await;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drive_maintenance_seed_plus_one_tick() -> Result<(), BoxError> {
    run_all("drive-maintenance-tick", false, maintenance_cases()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drive_preview_seed_plus_one_tick() -> Result<(), BoxError> {
    run_all("drive-preview-tick", true, preview_cases()).await
}
