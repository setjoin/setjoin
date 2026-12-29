//! PG17 two-session contention. Clone a loaded test template because both
//! purge and maintenance intentionally process the whole database.
#![forbid(unsafe_code)]

use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_postgres::{types::ToSql, Client, Config, NoTls, Row};

type Call<'a> = (&'static str, &'a [i64]);

fn checked<T>(result: Result<T, tokio_postgres::Error>) -> T {
    result.unwrap_or_else(|err| {
        let code = err.code().map_or("transport", |code| code.code());
        assert_ne!(code, "40P01", "Drive/Chat deadlock: {err:?}");
        panic!("unexpected PostgreSQL error {code}: {err:?}");
    })
}

async fn connect(config: &Config) -> Client {
    let (client, connection) = checked(config.connect(NoTls).await);
    tokio::spawn(async move {
        let _ = connection.await;
    });
    checked(
        client
            .batch_execute(
                "SET default_transaction_isolation='read committed';
                 SET lock_timeout='6s'; SET statement_timeout='12s'",
            )
            .await,
    );
    client
}

async fn run(client: &Client, (sql, ids): Call<'_>) -> Vec<Row> {
    let params: Vec<_> = ids.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
    checked(client.query(sql, &params).await)
}

async fn id(client: &Client, sql: &'static str, args: &[i64]) -> i64 {
    let rows = run(client, (sql, args)).await;
    assert_eq!(rows.len(), 1);
    rows[0].get(0)
}

// Stop the second reducer at the actual shared lock. Run the first reducer
// while the second is waiting, so an inverted earlier lock forms a real
// cycle. A fast return without contention also fails the test.
async fn contend(a: &Client, b: &Client, gate: Call<'_>, first: Call<'_>, second: Call<'_>) {
    contend_result(a, b, gate, first, second, None).await;
}

async fn contend_result(
    a: &Client,
    b: &Client,
    gate: Call<'_>,
    first: Call<'_>,
    second: Call<'_>,
    expected: Option<&str>,
) {
    let pid: i32 = checked(b.query_one("SELECT pg_backend_pid()", &[]).await).get(0);
    checked(
        a.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await,
    );
    run(a, gate).await;
    let params: Vec<_> = second.1.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
    let waiter = b.query(second.0, &params);
    tokio::pin!(waiter);
    let overlap = async {
        loop {
            let blocked: bool = checked(
                a.query_one(
                    "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))",
                    &[&pid],
                )
                .await,
            )
            .get(0);
            if blocked {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = &mut waiter => {
            checked(result);
            panic!("no contention for {}", second.0);
        }
        _ = overlap => {}
    }
    run(a, first).await;
    checked(a.batch_execute("COMMIT").await);
    match (waiter.await, expected) {
        (Err(err), Some(code)) if err.code().is_some_and(|state| state.code() == code) => {}
        (result, expected) => {
            checked(result);
            assert!(expected.is_none(), "missing {expected:?} for {}", second.0);
        }
    }
}

const CHANNEL: &str =
    "SELECT pg_advisory_xact_lock(hashtext('chat_hold_chan_' || $1::bigint::text))";
const USER: &str = "SELECT pg_advisory_xact_lock(hashtext('chat_hold_user_' || $1::bigint::text))";
const ADD: &str = "SELECT chat_member_add($1,$2,$3)";
const CUSTODIAN: &str = "SELECT chat_case_hold_set($1,$2,$3,NULL,'custodian')";
const RELEASE: &str = "SELECT chat_case_hold_release($1,$2,'released')";
const ALARMS: &str = "SELECT drive_alarm_evaluate()";
const MAINTAIN: &str = "SELECT drive_maintenance_sweep()";
const MOVE: &str = "SELECT drive_node_move($1,$2,$3)";
const TREE: &str = "SELECT drive_tree_lock($1)";
const PURGE: &str = "SELECT * FROM chat_purge_expired(1000,false)";
const LABEL: &str = "SELECT drive_version_label_set($1,$2,'retain')";
const TAG: &str = "SELECT drive_version_set_delete_protection($1,$2,true)";
const DESTROY: &str = "SELECT drive_node_destroy_hard($1)";
const UNLINK: &str = "DELETE FROM drive_version_chunks WHERE version_id=$1 AND stream='content'";
const SEND: &str = "SELECT (chat_message_send($1,$2,'attached',NULL,'{}'::bigint[],NULL,
    jsonb_build_array(jsonb_build_object('name','attached.txt','size',0,
    'sha256',repeat('a',64),'manifest','[]'::jsonb)))->>'messageId')::bigint";

async fn channel(c: &Client, owner: i64) -> i64 {
    let cid = id(
        c,
        "INSERT INTO chat_channels(kind,name,created_by,retention_days)
         VALUES('channel',gen_random_uuid()::text,$1,5) RETURNING id",
        &[owner],
    )
    .await;
    run(
        c,
        (
            "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'owner')",
            &[cid, owner],
        ),
    )
    .await;
    cid
}

async fn membership(a: &Client, b: &Client, owner: i64, member: i64, case_id: i64) {
    let cid = channel(a, owner).await;
    run(
        a,
        (
            "INSERT INTO chat_messages(channel_id,seq,author_id,body,created_at)
             VALUES($1,1,$2,'expired',now()-interval '10 days')",
            &[cid, owner],
        ),
    )
    .await;
    contend(
        a,
        b,
        (CHANNEL, &[cid]),
        ("SELECT * FROM chat_purge_expired(1000,false)", &[]),
        (ADD, &[owner, cid, member]),
    )
    .await;
    let row = &run(
        a,
        (
            "SELECT last_purged_seq,chat_member_role(id,$2),
                    (SELECT count(*) FROM chat_messages WHERE channel_id=$1)
             FROM chat_channels WHERE id=$1",
            &[cid, member],
        ),
    )
    .await[0];
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, String>(1), "member");
    assert_eq!(row.get::<_, i64>(2), 0);

    for add_first in [true, false] {
        let target = channel(a, owner).await;
        let hold = id(a, CUSTODIAN, &[owner, case_id, member]).await;
        let add_ids = [owner, target, member];
        let release_ids = [owner, hold];
        let add: Call<'_> = (ADD, &add_ids);
        let release: Call<'_> = (RELEASE, &release_ids);
        let (first, second) = if add_first {
            (add, release)
        } else {
            (release, add)
        };
        contend(a, b, (USER, &[member]), first, second).await;
        let row = &run(
            a,
            (
                "SELECT chat_hold_active($1), EXISTS(
                   SELECT 1 FROM chat_case_hold_channels WHERE channel_id=$1 AND hold_id=$2
                     AND source='join'), chat_member_role($1,$3)",
                &[target, hold, member],
            ),
        )
        .await[0];
        assert!(!row.get::<_, bool>(0));
        assert_eq!(row.get::<_, bool>(1), add_first);
        assert_eq!(row.get::<_, String>(2), "member");
    }
}

async fn maintenance(a: &Client, b: &Client, owner: i64) {
    let space = id(
        a,
        "SELECT drive_space_create($1,'move','regular')",
        &[owner],
    )
    .await;
    let node = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'file','move.bin')",
        &[owner, space],
    )
    .await;
    let dest = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'folder','destination')",
        &[owner, space],
    )
    .await;
    let trash = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'file','trash.bin')",
        &[owner, space],
    )
    .await;
    run(
        a,
        (
            "UPDATE drive_nodes SET deleted_at=now()-interval '40 days'
             WHERE space_id=$1 AND id=$2",
            &[space, trash],
        ),
    )
    .await;
    let cursor = id(
        a,
        "INSERT INTO drive_access_invalidations(space_id,principal_kind,resulting_epoch,reason,created_at)
         VALUES($1,'all',1,'tree_move',now()-interval '20 years') RETURNING cursor",
        &[space],
    )
    .await;
    contend(
        a,
        b,
        ("SELECT drive_tree_lock($1)", &[space]),
        (MOVE, &[owner, node, dest]),
        (MAINTAIN, &[]),
    )
    .await;
    let row = &run(
        a,
        (
            "SELECT n.parent_id,t.purged_at IS NOT NULL,g.retained_after_cursor
             FROM drive_nodes n JOIN drive_nodes t ON t.space_id=n.space_id
             JOIN drive_acl_generations g ON g.space_id=n.space_id
             WHERE n.id=$1 AND t.id=$2 AND n.space_id=$3",
            &[node, trash, space],
        ),
    )
    .await[0];
    assert_eq!(row.get::<_, i64>(0), dest);
    assert!(row.get::<_, bool>(1));
    assert!(row.get::<_, i64>(2) >= cursor);
}

// Use an actual Drive tag plus an independent version which can be removed
// only if cleanup serializes before hold acquisition.
async fn hold_races(a: &Client, b: &Client, owner: i64, case_id: i64) {
    for kind in ["direct", "case", "custodian"] {
        for hard in [false, true] {
            for hold_first in [false, true] {
                eprintln!("DPV contention {kind}, hard={hard}, hold_first={hold_first}");
                let cid = channel(a, owner).await;
                let space = id(
                    a,
                    "SELECT drive_space_create($1,gen_random_uuid()::text,'regular')",
                    &[owner],
                )
                .await;
                let file = id(
                    a,
                    "SELECT drive_node_create($1,$2,NULL,'file','protected.bin')",
                    &[owner, space],
                )
                .await;
                let mut base = 0_i64;
                for size in [11_i64, 7] {
                    // Unique, deterministic fixture keys within the cloned database.
                    run(
                        a,
                        (
                            "SELECT drive_chunk_register($1,$2,
                               lpad(to_hex($3::bigint),32,'0') || lpad(to_hex($4::bigint),32,'0'),
                               $4::bigint::integer)",
                            &[owner, space, file, size],
                        ),
                    )
                    .await;
                    base = id(
                        a,
                        "WITH chunk AS (SELECT lpad(to_hex($3::bigint),32,'0') ||
                             lpad(to_hex($4::bigint),32,'0') AS sha)
                         SELECT (drive_file_put_version($1,$2,sha,$4::bigint,NULL,
                           nullif($5::bigint,0),jsonb_build_array(jsonb_build_object(
                             'sha256',sha,'size',$4::bigint)),NULL,NULL)->>'versionId')::bigint
                         FROM chunk",
                        &[owner, file, file, size, base],
                    )
                    .await;
                }
                run(
                    a,
                    (
                        "SELECT drive_version_set_delete_protection($1,$2,true)",
                        &[owner, base],
                    ),
                )
                .await;
                // Model an existing tag at Chat binding. New tag writes are
                // deliberately forbidden on the bound record.
                run(
                    a,
                    (
                        "UPDATE drive_spaces SET chat_channel_id=$1
                         WHERE id=$2 AND owner_user_id=$3",
                        &[cid, space, owner],
                    ),
                )
                .await;
                if hard {
                    run(
                        a,
                        (
                            "UPDATE drive_nodes SET deleted_at=now(),purged_at=now()
                             WHERE id=$1 AND space_id=$2",
                            &[file, space],
                        ),
                    )
                    .await;
                }
                let target = [if hard { file } else { space }];
                let cleanup: Call<'_> = if hard {
                    ("SELECT drive_node_destroy_hard($1)", &target)
                } else {
                    ("SELECT drive_version_prune($1,0)", &target)
                };
                let direct = [owner, cid];
                let scoped = [owner, case_id, cid];
                let custodian = [owner, case_id, owner];
                let hold: Call<'_> = match kind {
                    "direct" => ("SELECT chat_channel_set_hold($1,$2,true,'direct')", &direct),
                    "case" => (
                        "SELECT chat_case_hold_set($1,$2,NULL,$3,'channel')",
                        &scoped,
                    ),
                    _ => (CUSTODIAN, &custodian),
                };
                if hold_first {
                    // The hold itself reserves the complete sorted custodian
                    // coverage. The other transaction must wait for commit
                    // and acquire a fresh statement snapshot afterwards.
                    contend(a, b, hold, ("SELECT 1", &[]), cleanup).await;
                } else {
                    contend(a, b, (CHANNEL, &[cid]), cleanup, hold).await;
                }
                let rows = run(
                    a,
                    (
                        "SELECT chat_hold_active($1),s.used_bytes,
                           (SELECT count(*) FROM drive_file_versions WHERE file_node_id=$2),
                           f.head_version_id,v.delete_protected,c.ref_count,
                           NOT EXISTS(SELECT 1 FROM drive_chunk_gc_queue q
                             WHERE q.scope_key=c.scope_key AND q.sha256=c.sha256),
                           old.ref_count
                         FROM drive_spaces s JOIN drive_files f ON s.id=f.space_id
                         JOIN drive_file_versions v ON v.id=$3 AND v.file_node_id=f.node_id
                         JOIN drive_version_chunks vc ON vc.version_id=v.id
                         JOIN drive_chunks c ON c.sha256=vc.chunk_sha256 AND c.scope_key=vc.scope_key
                         JOIN drive_chunks old ON old.scope_key='g' AND old.sha256=
                           lpad(to_hex($2::bigint),32,'0') || lpad(to_hex(11),32,'0')
                         WHERE s.id=$4 AND f.node_id=$2",
                        &[cid, file, base, space],
                    ),
                )
                .await;
                assert_eq!(rows.len(), 1);
                let row = &rows[0];
                assert!(row.get::<_, bool>(0));
                assert_eq!(row.get::<_, i64>(1), if hold_first { 18 } else { 7 });
                assert_eq!(row.get::<_, i64>(2), if hold_first { 2 } else { 1 });
                assert_eq!(row.get::<_, i64>(3), base);
                assert!(row.get::<_, bool>(4));
                assert_eq!(row.get::<_, i64>(5), 1);
                assert!(row.get::<_, bool>(6));
                assert_eq!(row.get::<_, i64>(7), i64::from(hold_first));
                if kind == "custodian" {
                    let active = id(
                        a,
                        "SELECT id FROM chat_case_holds WHERE case_id=$1
                         AND custodian_user_id=$2 AND released_at IS NULL",
                        &[case_id, owner],
                    )
                    .await;
                    run(a, (RELEASE, &[owner, active])).await;
                }
            }
        }
    }
}

// Holding the message channel while purge starts forces it to stop at L4.
// Both sending and renaming then need the bound space in the same transaction.
async fn chat_attachment_races(a: &Client, b: &Client, owner: i64) {
    for rename in [false, true] {
        let cid = channel(a, owner).await;
        let msg = id(a, SEND, &[owner, cid]).await;
        let file = id(
            a,
            "SELECT file_node_id FROM chat_message_attachments WHERE message_id=$1",
            &[msg],
        )
        .await;
        run(
            a,
            (
                "UPDATE chat_messages SET created_at=now()-interval '10 days'
                 WHERE channel_id=$1 AND id=$2",
                &[cid, msg],
            ),
        )
        .await;
        let write = if rename {
            "SELECT chat_channel_update($1,$2,'renamed')"
        } else {
            SEND
        };
        checked(
            b.batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await,
        );
        assert_eq!(
            id(
                b,
                "SELECT count(*) FROM chat_purge_expired(1000,true)
                 WHERE channel_id=$1 AND purged_count=1",
                &[cid],
            )
            .await,
            1
        );
        checked(b.batch_execute("COMMIT").await);
        contend(
            a,
            b,
            (
                "SELECT id FROM chat_channels WHERE id=$1 FOR NO KEY UPDATE",
                &[cid],
            ),
            (write, &[owner, cid]),
            (PURGE, &[]),
        )
        .await;
        let rows = run(
            a,
            (
                "SELECT s.name,c.last_purged_seq,
                   (SELECT count(*) FROM drive_nodes WHERE id=$2),
                   (SELECT count(*) FROM chat_message_attachments WHERE channel_id=c.id)
                 FROM chat_channels c JOIN drive_spaces s ON s.chat_channel_id=c.id WHERE c.id=$1",
                &[cid, file],
            ),
        )
        .await;
        assert_eq!(rows[0].get::<_, i64>(1), 1);
        assert_eq!(rows[0].get::<_, i64>(2), 0);
        assert_eq!(rows[0].get::<_, i64>(3), i64::from(!rename));
        if rename {
            assert_eq!(rows[0].get::<_, String>(0), "renamed");
        }
    }
}

struct File {
    space: i64,
    node: i64,
    version: i64,
}

async fn file_fixture(a: &Client, owner: i64) -> File {
    let space = id(
        a,
        "SELECT drive_space_create($1,gen_random_uuid()::text,'regular')",
        &[owner],
    )
    .await;
    let node = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'file','source.bin')",
        &[owner, space],
    )
    .await;
    run(
        a,
        (
            "SELECT drive_chunk_register($1,$2,lpad(to_hex($3::bigint),64,'0'),13)",
            &[owner, space, node],
        ),
    )
    .await;
    let version = id(
        a,
        "WITH chunk AS (SELECT lpad(to_hex($2::bigint),64,'0') AS sha)
         SELECT (drive_file_put_version($1,$2,sha,13,NULL,NULL,
           jsonb_build_array(jsonb_build_object('sha256',sha,'size',13)),NULL,NULL)
           ->>'versionId')::bigint FROM chunk",
        &[owner, node],
    )
    .await;
    File {
        space,
        node,
        version,
    }
}

async fn delegate_commands_reject_a_demoted_mailbox(a: &Client, owner: i64, member: i64) {
    use setjoin_drive::sql;
    checked(
        a.batch_execute(
            "BEGIN;
             CREATE TEMP TABLE mailboxes(id bigint PRIMARY KEY, user_id bigint, is_primary bool)
             ON COMMIT DROP",
        )
        .await,
    );
    run(
        a,
        (
            "INSERT INTO pg_temp.mailboxes VALUES (1,$1,true),(2,$1,false)",
            &[owner],
        ),
    )
    .await;
    let original = id(a, sql::PRIMARY_MAILBOX.sql, &[owner]).await;
    assert_eq!(original, 1);
    run(
        a,
        (
            "UPDATE pg_temp.mailboxes SET is_primary=(id=2) WHERE user_id=$1",
            &[owner],
        ),
    )
    .await;
    assert_eq!(id(a, sql::PRIMARY_MAILBOX.sql, &[owner]).await, 2);
    let grant = checked(
        a.query(
            sql::DELEGATE_GRANT.sql,
            &[
                &owner,
                &original,
                &"dpv-member@dpv-concurrency.test",
                &"read",
            ],
        )
        .await,
    );
    assert!(grant.is_empty());
    let revoke = run(a, (sql::DELEGATE_REVOKE.sql, &[owner, original, member])).await;
    assert!(revoke.is_empty());
    checked(a.batch_execute("ROLLBACK").await);
}

async fn sharing_audit_pages_break_timestamp_ties(a: &Client, domain: i64, owner: i64) {
    checked(
        a.batch_execute(
            "BEGIN;
             CREATE TEMP TABLE admin_audit_log ON COMMIT DROP AS
             SELECT * FROM public.admin_audit_log WITH NO DATA",
        )
        .await,
    );
    run(
        a,
        (
            "INSERT INTO pg_temp.admin_audit_log(id,occurred_at,user_id,action)
             SELECT n,now(),$1,'mailbox_delegate_granted' FROM generate_series(1,3) n",
            &[owner],
        ),
    )
    .await;
    for offset in 0..3 {
        let rows = run(
            a,
            (
                setjoin_drive::sql::ADMIN_SHARING_AUDIT.sql,
                &[owner, 1, offset, domain],
            ),
        )
        .await;
        assert_eq!(rows.len(), 1);
        let event: serde_json::Value = serde_json::from_str(rows[0].get(0)).unwrap();
        assert_eq!(event["id"], 3 - offset);
    }
    checked(a.batch_execute("ROLLBACK").await);
}

async fn admin_reads_respect_domain_scope(a: &Client, b: &Client, domain: i64, owner: i64) {
    use setjoin_drive::sql;
    let other = id(
        a,
        "WITH d AS (INSERT INTO domains(name,is_local) VALUES('dpv-other.test',true) RETURNING id)
         INSERT INTO users(username,domain_id,email,display_name)
         SELECT 'dpv-other',id,'dpv-other@dpv-other.test','other' FROM d RETURNING id",
        &[],
    )
    .await;
    const CREATE: &str = "SELECT drive_space_create($1,gen_random_uuid()::text,'regular')";
    let local = id(a, CREATE, &[owner]).await;
    let foreign = id(a, CREATE, &[other]).await;
    for actor in [owner, other] {
        run(
            a,
            (
                "SELECT audit_write($1,'mailbox_delegate_granted','mailbox',NULL,NULL,NULL,
                                    NULL,'sharing.manage','core')",
                &[actor],
            ),
        )
        .await;
    }
    let contains = |rows: &[Row], key: &str, expected: i64| {
        rows.iter().any(|row| {
            let item: serde_json::Value = serde_json::from_str(row.get(0)).unwrap();
            item[key].as_i64() == Some(expected)
        })
    };
    for scope in [Some(domain), None] {
        let spaces = checked(b.query(sql::ADMIN_SPACES.sql, &[&scope]).await);
        assert!(contains(&spaces, "id", local));
        assert_eq!(contains(&spaces, "id", foreign), scope.is_none());

        let audit = sql::ADMIN_SHARING_AUDIT.sql;
        let rows = checked(
            b.query(audit, &[&None::<i64>, &10_i64, &0_i64, &scope])
                .await,
        );
        assert!(contains(&rows, "userId", owner));
        assert_eq!(contains(&rows, "userId", other), scope.is_none());
        let selected = checked(b.query(audit, &[&other, &1_i64, &0_i64, &scope]).await);
        assert_eq!(selected.is_empty(), scope.is_some());
    }
}

async fn lock_watch_requires_the_nodes_space(a: &Client, b: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let other = id(
        a,
        "SELECT drive_space_create($1,gen_random_uuid()::text,'regular')",
        &[owner],
    )
    .await;
    let ops: Option<Vec<String>> = None;
    checked(
        a.query(setjoin_drive::sql::WATCH_PUT.sql, &[&owner, &f.node, &ops])
            .await,
    );
    let lookup = setjoin_drive::sql::WATCH_MATCHING_USERS.sql;
    let wrong = checked(b.query(lookup, &[&f.node, &"lock", &other]).await);
    assert!(wrong.is_empty());
    let watcher = checked(b.query_one(lookup, &[&f.node, &"lock", &f.space]).await);
    assert_eq!(watcher.get::<_, i64>(0), owner);
}

async fn watch_list_after_revocation(a: &Client, b: &Client, owner: i64, member: i64) {
    use setjoin_drive::sql;
    let f = acl_file(a, owner).await;
    run(
        a,
        (
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[owner, f.space, member],
        ),
    )
    .await;
    let ops: Option<Vec<String>> = None;
    checked(a.query(sql::WATCH_PUT.sql, &[&member, &f.node, &ops]).await);
    let watched = checked(b.query_one(sql::WATCHES_LIST.sql, &[&member]).await);
    assert_eq!(watched.get::<_, i64>(0), f.node);
    let recipient = checked(
        b.query_one(sql::WATCH_MATCHING_USERS.sql, &[&f.node, &"lock", &f.space])
            .await,
    );
    assert_eq!(recipient.get::<_, i64>(0), member);
    let delivery: &[&(dyn ToSql + Sync)] = &[&member, &"{}", &f.node, &f.space, &"lock"];
    checked(b.query_one(sql::WATCH_PG_NOTIFY.sql, delivery).await);
    run(
        a,
        (
            "SELECT drive_member_revoke($1,$2,$3)",
            &[owner, f.space, member],
        ),
    )
    .await;
    assert!(checked(b.query(sql::WATCHES_LIST.sql, &[&member]).await).is_empty());
    assert!(checked(b.query(sql::WATCH_PG_NOTIFY.sql, delivery).await).is_empty());
}

async fn age_sibling(a: &Client, owner: i64, space: i64) -> i64 {
    let sibling = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'file','expired.bin')",
        &[owner, space],
    )
    .await;
    run(
        a,
        (
            "UPDATE drive_nodes SET deleted_at=now()-interval '40 days'
             WHERE space_id=$1 AND id=$2",
            &[space, sibling],
        ),
    )
    .await;
    sibling
}

async fn acl_save_race(a: &Client, b: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let expired = age_sibling(a, owner, f.space).await;
    run(
        a,
        (
            "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1 AND owner_user_id=$2",
            &[f.space, owner],
        ),
    )
    .await;
    // Pin the generation only after acquiring the tree. A save that gets
    // the generation first would deadlock when the sweep reaches its floor.
    contend(
        a,
        b,
        (TREE, &[f.space]),
        (MAINTAIN, &[]),
        (
            "SELECT drive_file_put_version($1,$2,repeat('c',64),0,NULL,$3,'[]',NULL,NULL)",
            &[owner, f.node, f.version],
        ),
    )
    .await;
    let rows = run(
        a,
        (
            "SELECT t.purged_at IS NOT NULL,f.head_version_id,s.used_bytes
             FROM drive_spaces s JOIN drive_files f ON f.space_id=s.id
             JOIN drive_nodes t ON t.space_id=s.id WHERE f.node_id=$1 AND t.id=$2",
            &[f.node, expired],
        ),
    )
    .await;
    assert!(rows[0].get::<_, bool>(0));
    assert_ne!(rows[0].get::<_, i64>(1), f.version);
    assert_eq!(rows[0].get::<_, i64>(2), 13);
}

async fn group_grant(a: &Client, owner: i64, file: &File) -> i64 {
    let group = id(
        a,
        "INSERT INTO directory_groups(domain_id,name,kind,state,visibility)
         SELECT domain_id,gen_random_uuid()::text,'static','active','members'
         FROM users WHERE id=$1 RETURNING id",
        &[owner],
    )
    .await;
    run(
        a,
        (
            "INSERT INTO drive_acl_grants(space_id,node_id,subject_kind,subject_group_id,
               subject_generation,preset,capabilities,propagation,source,created_by)
             VALUES($1,$2,'group',$3,1,'viewer',drive_acl_preset_capabilities('viewer'),
                    'self','group',$4)",
            &[file.space, file.node, group, owner],
        ),
    )
    .await;
    group
}

async fn group_batch_race(a: &Client, b: &Client, owner: i64) {
    let low = file_fixture(a, owner).await;
    let high = file_fixture(a, owner).await;
    let low_group = group_grant(a, owner, &low).await;
    let high_group = group_grant(a, owner, &high).await;
    // The second insert names the high space first. It must wait at low
    // without holding high, which the first transaction still needs.
    contend(
        a,
        b,
        (TREE, &[low.space]),
        (
            "INSERT INTO directory_group_invalidations(group_id,generation,reason)
             VALUES($1,2,'group_update')",
            &[high_group],
        ),
        (
            "INSERT INTO directory_group_invalidations(group_id,user_id,generation,reason)
             VALUES($1,NULL,3,'group_update'),($2,$3,4,'member_add')",
            &[high_group, low_group, owner],
        ),
    )
    .await;
    let rows = run(
        a,
        (
            "SELECT count(*) FILTER (WHERE space_id=$1 AND principal_id=$3),
                    count(*) FILTER (WHERE space_id=$2 AND principal_kind='all')
             FROM drive_access_invalidations WHERE reason='group_membership'",
            &[low.space, high.space, owner],
        ),
    )
    .await;
    assert_eq!(rows[0].get::<_, i64>(0), 1);
    assert_eq!(rows[0].get::<_, i64>(1), 2);

    // Separate inserts from upstream row triggers do not share a transition
    // table. After locking high, the bridge must abort rather than wait on low.
    checked(a.batch_execute("BEGIN").await);
    run(a, (TREE, &[low.space])).await;
    checked(b.batch_execute("BEGIN").await);
    let insert = "INSERT INTO directory_group_invalidations(group_id,generation,reason)
                  VALUES($1,5,'group_update')";
    run(b, (insert, &[high_group])).await;
    let busy = b.query(insert, &[&low_group]).await.unwrap_err();
    assert_eq!(busy.code().map(|code| code.code()), Some("40001"));
    checked(b.batch_execute("ROLLBACK").await);
    checked(a.batch_execute("COMMIT").await);
}

async fn tree_pages_count_nodes_across_checkouts(a: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let sibling = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'file','z.bin')",
        &[owner, f.space],
    )
    .await;
    let branch = id(
        a,
        "SELECT drive_branch_create($1,$2,'review',$3)",
        &[owner, f.node, f.version],
    )
    .await;
    let page = async |offset: i64| {
        let row = checked(
            a.query_one(
                setjoin_drive::sql::SPACE_TREE.sql,
                &[&owner, &f.space, &None::<i64>, &false, &1_i32, &offset],
            )
            .await,
        );
        serde_json::from_str::<serde_json::Value>(row.get(0)).unwrap()
    };
    run(
        a,
        (
            "SELECT drive_file_lock($1,$2,'soft',$3)",
            &[owner, f.node, branch],
        ),
    )
    .await;
    assert_eq!(page(0).await["nodes"][0]["lock"]["branchId"], branch);
    run(
        a,
        (
            "SELECT drive_file_lock($1,$2,'hard',NULL)",
            &[owner, f.node],
        ),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_file_locks WHERE node_id=$1 AND expires_at>now()",
            &[f.node],
        )
        .await,
        2
    );
    let first = page(0).await;
    assert_eq!(first["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(first["nodes"][0]["id"], f.node);
    assert_eq!(first["nodes"][0]["lock"]["mode"], "hard");
    assert_eq!(
        first["nodes"][0]["lock"].get("branchId"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(first["hasMore"].as_bool(), Some(true));
    assert_eq!(page(1).await["nodes"][0]["id"], sibling);
}

async fn branch_and_audit_races(a: &Client, b: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let branch = id(
        a,
        "SELECT drive_branch_create($1,$2,'review',$3)",
        &[owner, f.node, f.version],
    )
    .await;
    contend(
        a,
        b,
        (TREE, &[f.space]),
        (
            "SELECT drive_file_lock($1,$2,'soft',$3)",
            &[owner, f.node, branch],
        ),
        (
            "SELECT drive_branch_resolve($1,$2,'keep_both')",
            &[owner, branch],
        ),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_file_versions WHERE space_id=$1",
            &[f.space],
        )
        .await,
        2
    );
    assert_eq!(
        id(
            a,
            "SELECT used_bytes FROM drive_spaces WHERE id=$1",
            &[f.space],
        )
        .await,
        26
    );

    contend(
        a,
        b,
        (TREE, &[f.space]),
        (TAG, &[owner, f.version]),
        (LABEL, &[owner, f.version]),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_version_labels l JOIN drive_file_versions v ON v.id=l.version_id
             WHERE v.id=$1 AND v.delete_protected AND l.label='retain'",
            &[f.version],
        )
        .await,
        1
    );

    let expired = age_sibling(a, owner, f.space).await;
    let alarm = id(
        a,
        "INSERT INTO drive_audit_alarms(space_id,action_pattern,threshold,created_by)
         VALUES($1,'label.set',1,$2) RETURNING id",
        &[f.space, owner],
    )
    .await;
    // Cleanup can commit without taking the audit key or firing the alarm.
    run(b, (MAINTAIN, &[])).await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_audit_log WHERE action='alarm.fire' AND target_id=$1",
            &[alarm]
        )
        .await,
        0
    );
    // Alarm evaluation is a new worker transaction with no tree or space pin.
    contend(
        a,
        b,
        (
            "SELECT pg_advisory_xact_lock(hashtext('drive_audit_' || $1::bigint::text))",
            &[f.space],
        ),
        (
            "SELECT drive_version_label_set($1,$2,'after-alarm')",
            &[owner, f.version],
        ),
        (ALARMS, &[]),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_audit_log l JOIN drive_nodes n ON n.space_id=l.space_id
             WHERE l.target_type='alarm' AND l.target_id=$1 AND l.action='alarm.fire'
               AND n.id=$2 AND n.purged_at IS NOT NULL",
            &[alarm, expired],
        )
        .await,
        1
    );
}

async fn preview_rechecks_chat_history(a: &Client, b: &Client, owner: i64) {
    use setjoin_drive::sql;
    let f = file_fixture(a, owner).await;
    let bound = channel(a, owner).await;
    let source = channel(a, owner).await;
    run(
        a,
        (
            "SELECT drive_preview_attach($1,repeat('c',64),
             jsonb_build_array(jsonb_build_object('sha256',repeat('c',64),'size',8)))",
            &[f.version],
        ),
    )
    .await;
    run(
        a,
        (
            "UPDATE drive_spaces SET chat_channel_id=$1 WHERE id=$2 AND owner_user_id=$3",
            &[bound, f.space, owner],
        ),
    )
    .await;
    run(
        a,
        (
            "WITH msg AS (INSERT INTO chat_messages(channel_id,seq,author_id,body)
             VALUES($1,1,$2,'preview') RETURNING id)
             INSERT INTO chat_message_attachments(channel_id,message_id,file_node_id,version_id,filename,size_bytes)
             SELECT $1,id,$3,$4,'source.bin',13 FROM msg",
            &[source, owner, f.node, f.version],
        ),
    )
    .await;
    let metadata: Call<'_> = (sql::PREVIEW_QUERY.sql, &[owner, f.version]);
    let manifest: Call<'_> = (sql::PREVIEW_MANIFEST.sql, &[f.version, owner]);
    assert_eq!(run(b, metadata).await.len(), 1);
    let raw: String = run(b, manifest).await[0].get(0);
    let chunks: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(chunks[0]["size"], 8);

    run(
        a,
        (
            "UPDATE chat_channel_members SET history_floor_seq=1 WHERE channel_id=$1 AND user_id=$2",
            &[source, owner],
        ),
    )
    .await;
    assert!(run(b, metadata).await.is_empty());
    assert_eq!(run(b, manifest).await[0].get::<_, String>(0), "[]");
}

async fn preview_races(a: &Client, b: &Client, owner: i64) {
    const PREVIEW: &str = "SELECT drive_preview_attach($1,repeat('e',64),
        jsonb_build_array(jsonb_build_object('sha256',repeat('e',64),'size',9)))";
    for replace_first in [true, false] {
        let f = file_fixture(a, owner).await;
        run(
            a,
            (
                "SELECT drive_preview_attach($1,repeat('d',64),
                 jsonb_build_array(jsonb_build_object('sha256',repeat('d',64),'size',8)))",
                &[f.version],
            ),
        )
        .await;
        run(
            a,
            (
                "UPDATE drive_nodes SET deleted_at=now(),purged_at=now()
                 WHERE id=$1 AND space_id=$2",
                &[f.node, f.space],
            ),
        )
        .await;
        if replace_first {
            contend(
                a,
                b,
                (TREE, &[f.space]),
                (PREVIEW, &[f.version]),
                (DESTROY, &[f.node]),
            )
            .await;
        } else {
            contend_result(
                a,
                b,
                (TREE, &[f.space]),
                (DESTROY, &[f.node]),
                (PREVIEW, &[f.version]),
                Some("BZ139"),
            )
            .await;
        }
        assert_eq!(
            id(
                a,
                "SELECT count(*) FROM drive_version_chunks WHERE version_id=$1",
                &[f.version],
            )
            .await,
            0
        );
        assert_eq!(
            id(
                a,
                "SELECT count(*) FROM drive_chunks c JOIN drive_chunk_gc_queue q USING(scope_key,sha256)
                 WHERE c.scope_key='g' AND c.sha256 IN (repeat('d',64),repeat('e',64))
                   AND c.ref_count=0",
                &[],
            )
            .await,
            2
        );
    }
}

async fn manifest_races(a: &Client, b: &Client, owner: i64) {
    for tag_first in [true, false] {
        let f = file_fixture(a, owner).await;
        let tag_ids = [owner, f.version];
        let unlink_ids = [f.version];
        let tag: Call<'_> = (TAG, &tag_ids);
        let unlink: Call<'_> = (UNLINK, &unlink_ids);
        let (gate, waiter) = if tag_first {
            (tag, unlink)
        } else {
            (unlink, tag)
        };
        contend_result(a, b, gate, ("SELECT 1", &[]), waiter, Some("BZ145")).await;
        let rows = run(
            a,
            (
                "SELECT v.delete_protected,c.ref_count,EXISTS(
                   SELECT 1 FROM drive_version_chunks vc WHERE vc.version_id=v.id AND vc.stream='content')
                 FROM drive_file_versions v JOIN drive_chunks c ON c.scope_key='g'
                   AND c.sha256=lpad(to_hex(v.file_node_id),64,'0') WHERE v.id=$1",
                &[f.version],
            ),
        )
        .await;
        assert_eq!(rows[0].get::<_, bool>(0), tag_first);
        assert_eq!(rows[0].get::<_, i64>(1), i64::from(tag_first));
        assert_eq!(rows[0].get::<_, bool>(2), tag_first);
    }
}

async fn prune_unlink_race(a: &Client, b: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let head = id(
        a,
        "SELECT (drive_file_put_version($1,$2,repeat('b',64),0,NULL,$3,'[]',NULL,NULL)
         ->>'versionId')::bigint",
        &[owner, f.node, f.version],
    )
    .await;
    // A direct unlink needs SHARE on the parent. Stop pruning at that
    // parent so the manifest must still be available to the unlink.
    contend(
        a,
        b,
        (
            "SELECT id FROM drive_file_versions WHERE id=$1 FOR SHARE",
            &[f.version],
        ),
        (UNLINK, &[f.version]),
        ("SELECT drive_version_prune($1,1)", &[f.space]),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_files f JOIN drive_spaces s ON s.id=f.space_id
          JOIN drive_chunks c ON c.scope_key='g' AND c.sha256=lpad(to_hex(f.node_id),64,'0')
         WHERE f.node_id=$1 AND f.head_version_id=$2 AND s.used_bytes=0 AND c.ref_count=0
           AND NOT EXISTS(SELECT 1 FROM drive_file_versions WHERE id=$3)
           AND NOT EXISTS(SELECT 1 FROM drive_version_chunks WHERE version_id=$3)",
            &[f.node, head, f.version]
        )
        .await,
        1
    );
}

async fn cross_channel_purge(a: &Client, b: &Client, owner: i64) {
    let bound = channel(a, owner).await;
    let source = channel(a, owner).await;
    let f = file_fixture(a, owner).await;
    run(
        a,
        (
            "UPDATE drive_spaces SET chat_channel_id=$1 WHERE id=$2 AND owner_user_id=$3",
            &[bound, f.space, owner],
        ),
    )
    .await;
    let msg = id(
        a,
        "INSERT INTO chat_messages(channel_id,seq,author_id,body,created_at)
         VALUES($1,1,$2,'cross channel',now()-interval '10 days') RETURNING id",
        &[source, owner],
    )
    .await;
    run(
        a,
        (
            "INSERT INTO chat_message_attachments(
               channel_id,message_id,file_node_id,version_id,filename,size_bytes)
             VALUES($1,$2,$3,$4,'source.bin',13)",
            &[source, msg, f.node, f.version],
        ),
    )
    .await;
    // Only source has expired messages. Purge must also stop at the
    // bound channel row before it can pin the attachment's space.
    contend(
        a,
        b,
        (
            "SELECT id FROM chat_channels WHERE id=$1 FOR NO KEY UPDATE",
            &[bound],
        ),
        (
            "SELECT chat_channel_update($1,$2,'cross-channel rename')",
            &[owner, bound],
        ),
        ("SELECT chat_purge_run()", &[]),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_spaces s JOIN chat_channels c ON c.id=s.chat_channel_id
         WHERE s.id=$1 AND s.name=c.name AND c.name='cross-channel rename' AND s.used_bytes=0
           AND NOT EXISTS (SELECT 1 FROM chat_messages WHERE id=$2)
           AND NOT EXISTS (SELECT 1 FROM drive_nodes WHERE id=$3)",
            &[f.space, msg, f.node]
        )
        .await,
        1
    );
}

async fn sweep_claim_race(a: &Client, b: &Client, owner: i64) {
    let f = file_fixture(a, owner).await;
    let alarm = id(
        a,
        "INSERT INTO drive_audit_alarms(space_id,action_pattern,threshold,created_by)
         VALUES($1,'version.create',1,$2) RETURNING id",
        &[f.space, owner],
    )
    .await;
    run(
        a,
        (
            "SELECT drive_chunk_register($1,$2,repeat('9',64),17)",
            &[owner, f.space],
        ),
    )
    .await;
    run(
        a,
        (
            "UPDATE drive_upload_claims SET claimed_at=now()-interval '9 days'
            WHERE user_id=$1 AND scope_key='g' AND sha256=repeat('9',64)",
            &[owner],
        ),
    )
    .await;
    // No trash or invalidations here. The global claim is the point
    // where a sweep that already fired the alarm would block the save.
    contend(
        a,
        b,
        (
            "SELECT 1 FROM drive_upload_claims WHERE user_id=$1 AND scope_key='g'
          AND sha256=repeat('9',64) FOR UPDATE",
            &[owner],
        ),
        (
            "SELECT drive_file_put_version($1,$2,repeat('9',64),17,NULL,$3,
          jsonb_build_array(jsonb_build_object('sha256',repeat('9',64),'size',17)),NULL,NULL)",
            &[owner, f.node, f.version],
        ),
        (MAINTAIN, &[]),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_spaces s JOIN drive_files f ON f.space_id=s.id
         WHERE s.id=$1 AND f.node_id=$2 AND f.head_version_id<>$3 AND s.used_bytes=30
           AND NOT EXISTS (SELECT 1 FROM drive_audit_log WHERE action='alarm.fire' AND target_id=$4)
           AND NOT EXISTS (SELECT 1 FROM drive_upload_claims WHERE user_id=$5
                            AND scope_key='g' AND sha256=repeat('9',64))",
            &[f.space, f.node, f.version, alarm, owner]
        )
        .await,
        1
    );
    run(b, (ALARMS, &[])).await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_audit_log WHERE action='alarm.fire' AND target_id=$1",
            &[alarm]
        )
        .await,
        1
    );
}

async fn sweep_global_chunk_race(a: &Client, b: &Client, owner: i64, writer: i64) {
    let purged = file_fixture(a, owner).await;
    let live = file_fixture(a, writer).await;
    // The fixture derives H from the source node. Only the first space has trash.
    run(
        a,
        (
            "UPDATE drive_nodes SET deleted_at=now()-interval '80 days',
                    purged_at=now()-interval '40 days' WHERE space_id=$1 AND id=$2",
            &[purged.space, purged.node],
        ),
    )
    .await;
    run(
        a,
        (
            "SELECT drive_chunk_register($1,$2,lpad(to_hex($3::bigint),64,'0'),13)",
            &[writer, live.space, purged.node],
        ),
    )
    .await;
    run(
        a,
        (
            "UPDATE drive_upload_claims SET claimed_at=now()-interval '9 days'
             WHERE user_id=$1 AND scope_key='g' AND sha256=lpad(to_hex($2::bigint),64,'0')",
            &[writer, purged.node],
        ),
    )
    .await;
    // Hold the expired claim for the sweep. If the waiting save has already
    // incremented H, destroying the last old reference will deadlock here.
    contend(
        b,
        a,
        (
            "SELECT 1 FROM drive_upload_claims WHERE user_id=$1 AND scope_key='g'
               AND sha256=lpad(to_hex($2::bigint),64,'0')
               AND claimed_at<now()-interval '7 days' FOR UPDATE",
            &[writer, purged.node],
        ),
        (MAINTAIN, &[]),
        (
            "WITH chunk AS (SELECT lpad(to_hex($4::bigint),64,'0') AS sha)
             SELECT drive_file_put_version($1,$2,sha,13,NULL,$3,
               jsonb_build_array(jsonb_build_object('sha256',sha,'size',13)),NULL,NULL) FROM chunk",
            &[writer, live.node, live.version, purged.node],
        ),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_files f
             JOIN drive_version_chunks vc ON vc.version_id=f.head_version_id AND vc.stream='content'
             JOIN drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
             WHERE f.space_id=$1 AND f.node_id=$2 AND f.head_version_id<>$3
               AND c.scope_key='g' AND c.sha256=lpad(to_hex($4::bigint),64,'0') AND c.ref_count=1
               AND NOT EXISTS (SELECT 1 FROM drive_nodes WHERE id=$4 AND space_id=$5)
               AND NOT EXISTS (SELECT 1 FROM drive_upload_claims WHERE user_id=$6
                               AND scope_key='g' AND sha256=c.sha256)",
            &[
                live.space,
                live.node,
                live.version,
                purged.node,
                purged.space,
                writer,
            ]
        )
        .await,
        1
    );
}

async fn acl_file(a: &Client, owner: i64) -> File {
    let f = file_fixture(a, owner).await;
    run(
        a,
        (
            "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1 AND owner_user_id=$2",
            &[f.space, owner],
        ),
    )
    .await;
    f
}

async fn upload_and_office_races(a: &Client, b: &Client, owner: i64, member: i64) {
    let f = acl_file(a, owner).await;
    let epoch = id(a, "SELECT drive_acl_epoch($1)", &[f.space]).await;
    contend_result(
        a,
        b,
        (TREE, &[f.space]),
        (
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[owner, f.space, member],
        ),
        (
            "SELECT drive_chunk_register_bound($1,$2,$3,$4,repeat('7',64),19)",
            &[owner, f.space, f.node, epoch],
        ),
        Some("BZ254"),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_upload_authorizations
        WHERE space_id=$1 AND target_node_id=$2 AND user_id=$3",
            &[f.space, f.node, owner]
        )
        .await,
        0
    );

    run(
        a,
        (
            "SELECT drive_node_rename($1,$2,'report.docx')",
            &[owner, f.node],
        ),
    )
    .await;
    let dest = id(
        a,
        "SELECT drive_node_create($1,$2,NULL,'folder','reports')",
        &[owner, f.space],
    )
    .await;
    const OPEN: &str = "SELECT office_local_open_accept($1,$2,'libreoffice','desktop')";
    contend(
        a,
        b,
        (TREE, &[f.space]),
        (MOVE, &[owner, f.node, dest]),
        (OPEN, &[member, f.node]),
    )
    .await;
    contend_result(
        a,
        b,
        (TREE, &[f.space]),
        (
            "SELECT drive_member_revoke($1,$2,$3)",
            &[owner, f.space, member],
        ),
        (OPEN, &[member, f.node]),
        Some("BZ139"),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_audit_log l JOIN drive_nodes n ON n.id=l.target_id
        WHERE l.action='office.local_open' AND l.user_id=$1 AND n.id=$2 AND n.parent_id=$3",
            &[member, f.node, dest]
        )
        .await,
        1
    );
}

async fn restore_and_worm_races(a: &Client, b: &Client, owner: i64, member: i64) {
    let f = acl_file(a, owner).await;
    run(
        a,
        (
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[owner, f.space, member],
        ),
    )
    .await;
    contend_result(
        a,
        b,
        (TREE, &[f.space]),
        (
            "SELECT drive_member_revoke($1,$2,$3)",
            &[owner, f.space, member],
        ),
        (
            "SELECT drive_file_restore_source($1,$2,$3)",
            &[member, f.node, f.version],
        ),
        Some("BZ139"),
    )
    .await;
    assert_eq!(
        id(
            a,
            "SELECT head_version_id FROM drive_files WHERE node_id=$1 AND space_id=$2",
            &[f.node, f.space]
        )
        .await,
        f.version
    );

    // An upgrade blocked behind a first application must not use the old
    // pre-lock NULL retention snapshot or inherit its governance evidence.
    contend(
        a,b,
        ("SELECT 1 FROM drive_chunks WHERE scope_key='g' AND sha256=lpad(to_hex($1::bigint),64,'0') FOR UPDATE",&[f.node]),
        ("UPDATE drive_chunks SET retain_until=now()+interval '90 days',worm_applied_until=now()+interval '90 days'
          WHERE scope_key='g' AND sha256=lpad(to_hex($1::bigint),64,'0')",&[f.node]),
        ("UPDATE drive_spaces SET classification='gxp',retention_days=30,worm_mode='compliance'
          WHERE id=$1 AND owner_user_id=$2",&[f.space,owner]),
    ).await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_chunks c
        CROSS JOIN LATERAL drive_worm_policy(c.scope_key,c.sha256) p
        WHERE c.scope_key='g' AND c.sha256=lpad(to_hex($1::bigint),64,'0')
          AND c.worm_pending AND c.worm_applied_until IS NULL
          AND p.mode='compliance' AND p.deadline>now()+interval '89 days'",
            &[f.node]
        )
        .await,
        1
    );
}

async fn mixed_chat_worm_races(a: &Client, b: &Client, owner: i64) {
    use setjoin_drive::sql;
    let grant = id(
        a,
        "INSERT INTO admin_role_groups(name,permissions)
        VALUES(gen_random_uuid()::text,ARRAY['chat.compliance_manage']) RETURNING id",
        &[],
    )
    .await;
    run(
        a,
        (
            "INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES($1,$2)",
            &[owner, grant],
        ),
    )
    .await;
    const CLASSIFY: &str = "SELECT rust_chat_classify_channel($1,$2,'gxp',60,'compliance')";
    const LOCK: &str = "SELECT 1 FROM drive_chunks WHERE scope_key='g'
        AND sha256=lpad(to_hex($1::bigint),64,'0') FOR UPDATE";
    for ack_first in [true, false] {
        let drive = file_fixture(a, owner).await;
        let chat = file_fixture(a, owner).await;
        let cid = channel(a, owner).await;
        let version = id(
            a,
            "WITH data AS (SELECT lpad(to_hex($4::bigint),64,'0') AS sha)
            SELECT (drive_file_put_version($1,$2,sha,13,NULL,$3,
            jsonb_build_array(jsonb_build_object('sha256',sha,'size',13)),NULL,NULL)
            ->>'versionId')::bigint FROM data",
            &[owner, chat.node, chat.version, drive.node],
        )
        .await;
        let message = id(
            a,
            "INSERT INTO chat_messages(channel_id,seq,author_id,body)
            VALUES($1,1,$2,'carrier') RETURNING id",
            &[cid, owner],
        )
        .await;
        run(a,("INSERT INTO chat_message_attachments(channel_id,message_id,file_node_id,version_id,filename,size_bytes)
            VALUES($1,$2,$3,$4,'mixed',13)",&[cid,message,chat.node,version])).await;
        run(a,("UPDATE drive_spaces SET classification='gxp',retention_days=90,worm_mode='governance'
            WHERE id=$1 AND owner_user_id=$2",&[drive.space,owner])).await;
        run(
            a,
            (
                "UPDATE drive_chunks SET retain_until='2100-06-07 08:09:10.5+00'
            WHERE scope_key='g' AND sha256=lpad(to_hex($1::bigint),64,'0')",
                &[drive.node],
            ),
        )
        .await;
        let sha = format!("{:064x}", drive.node);
        if ack_first {
            // The classifier must observe the slightly longer ACK committed
            // while its ordered chunk SELECT is waiting.
            contend(a,b,(LOCK,&[drive.node]),
                ("UPDATE drive_chunks SET worm_applied_until=retain_until+interval '1 microsecond'
                  WHERE scope_key='g' AND sha256=lpad(to_hex($1::bigint),64,'0')",&[drive.node]),
                (CLASSIFY,&[owner,cid])).await;
        }
        checked(
            b.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
                .await,
        );
        checked(b.query_one(sql::WORM_KEY_LOCK.sql, &[&"g", &sha]).await);
        if !ack_first {
            // Keep the transaction open across the row-lock wait and read
            // policy in the next statement, just like the retry worker.
            contend(
                a,
                b,
                (CLASSIFY, &[owner, cid]),
                ("SELECT 1", &[]),
                (LOCK, &[drive.node]),
            )
            .await;
        }
        let lock = checked(
            b.query_one(
                sql::WORM_CHUNK_LOCK.sql,
                &[&owner, &drive.node, &drive.version, &"g", &sha],
            )
            .await,
        );
        assert!(lock.get::<_, bool>(0));
        let policy = checked(b.query_one(sql::WORM_POLICY.sql, &[&"g", &sha]).await);
        let until = policy.get::<_, &str>(1);
        assert_eq!(policy.get::<_, &str>(0), "compliance");
        assert_eq!(
            until,
            if ack_first {
                "2100-06-07T08:09:10.500001Z"
            } else {
                "2100-06-07T08:09:10.500000Z"
            }
        );
        for mode in ["governance", "compliance"] {
            let receipts = checked(
                b.query(
                    sql::WORM_APPLIED.sql,
                    &[
                        &owner,
                        &drive.node,
                        &drive.version,
                        &"g",
                        &sha,
                        &mode,
                        &until,
                    ],
                )
                .await,
            );
            if mode == "governance" {
                assert!(
                    receipts.is_empty(),
                    "a stale governance ACK cannot settle compliance"
                );
            } else {
                assert_eq!(receipts.len(), 1);
                assert!(receipts[0].get::<_, bool>(0));
            }
        }
        checked(b.batch_execute("COMMIT").await);
        assert_eq!(
            id(
                a,
                "SELECT count(*) FROM chat_audit_log WHERE channel_id=$1
            AND user_id=$2 AND action='classification.change'",
                &[cid, owner]
            )
            .await,
            1
        );
    }
}

async fn leased_file(a: &Client, owner: i64, member: i64) -> (File, i64) {
    let f = acl_file(a, owner).await;
    let grant = id(
        a,
        "INSERT INTO drive_acl_grants(
        space_id,node_id,subject_user_id,preset,capabilities,propagation,created_by,max_uses)
        VALUES($1,$2,$3,'viewer',drive_acl_preset_capabilities('viewer'),'self',$4,1)
        RETURNING id",
        &[f.space, f.node, member, owner],
    )
    .await;
    run(
        a,
        (
            "SELECT drive_access_use_lease_reserve($1,$2,'download','lease-key')",
            &[member, grant],
        ),
    )
    .await;
    (f, grant)
}

const CONSUME: &str = "SELECT drive_access_use_lease_consume($1,id) FROM drive_access_use_leases
                        WHERE user_id=$1 AND grant_id=$2";

async fn revoke_races(a: &Client, b: &Client, owner: i64, member: i64) {
    // Stop consume after L5 at the grant itself. A lease-first implementation
    // would already own the lease and cause the NOWAIT probe to fail.
    let (_, grant) = leased_file(a, owner, member).await;
    contend(
        a,
        b,
        ("SELECT id FROM drive_acl_grants WHERE id=$1 FOR UPDATE", &[grant]),
        ("SELECT id FROM drive_access_use_leases WHERE grant_id=$1 AND user_id=$2 FOR UPDATE NOWAIT",
          &[grant, member]),
        (CONSUME, &[member, grant]),
    ).await;
    assert_eq!(
        id(
            a,
            "SELECT count(*) FROM drive_access_use_leases l
        JOIN drive_acl_grants g ON g.id=l.grant_id
        WHERE g.id=$1 AND g.used_count=1 AND l.user_id=$2 AND l.state='consumed'",
            &[grant, member]
        )
        .await,
        1
    );

    for sweep in [false, true] {
        let (f, grant) = leased_file(a, owner, member).await;
        let epoch = id(a, "SELECT drive_acl_epoch($1)", &[f.space]).await;
        let revoke_ids = [owner, grant, epoch];
        let revoke: Call<'_> = (
            "SELECT drive_acl_revoke($1,$2,$3,'access ended')",
            &revoke_ids,
        );
        if sweep {
            // The only cleanup candidate in the space is an expired grant.
            run(
                a,
                (
                    "INSERT INTO drive_export_grants(
                       version_id,space_id,grantee,action,token_hash,minted_by,expires_at)
                     VALUES($1,$2,$3,'download',repeat('8',64),$4,now()-interval '9 days')",
                    &[f.version, f.space, member, owner],
                ),
            )
            .await;
            run(
                a,
                (
                    "INSERT INTO drive_audit_alarms(space_id,action_pattern,threshold,created_by)
                    VALUES($1,'version.create',1,$2)",
                    &[f.space, owner],
                ),
            )
            .await;
            contend(a, b, (TREE, &[f.space]), revoke, (MAINTAIN, &[])).await;
            assert_eq!(
                id(
                    a,
                    "SELECT count(*) FROM drive_export_grants WHERE space_id=$1",
                    &[f.space]
                )
                .await,
                0
            );
        } else {
            contend_result(
                a,
                b,
                (TREE, &[f.space]),
                revoke,
                (CONSUME, &[member, grant]),
                Some("BZ254"),
            )
            .await;
        }
        assert_eq!(
            id(
                a,
                "SELECT count(*) FROM drive_access_use_leases l
             JOIN drive_acl_grants g ON g.id=l.grant_id WHERE g.id=$1 AND g.state='revoked'
             AND g.used_count=0 AND l.state='abandoned' AND l.user_id=$2",
                &[grant, member]
            )
            .await,
            1
        );
    }
}

async fn exercise(config: Config) {
    let a = connect(&config).await;
    let b = connect(&config).await;
    checked(
        a.batch_execute(
            "UPDATE feature_toggles SET enabled=true
             WHERE key IN ('feature.chat_compliance','feature.chat','feature.drive','drive.space_creation','feature.office_local_open')",
        )
        .await,
    );
    checked(
        b.batch_execute("SET SESSION AUTHORIZATION setjoin_worker")
            .await,
    );
    let domain = id(
        &a,
        "INSERT INTO domains(name,is_local) VALUES('dpv-concurrency.test',true) RETURNING id",
        &[],
    )
    .await;
    let users = run(
        &a,
        (
            "INSERT INTO users(username,domain_id,email,display_name)
             SELECT name,$1,name || '@dpv-concurrency.test',name
             FROM unnest(ARRAY['dpv-host','dpv-member']) t(name) RETURNING id",
            &[domain],
        ),
    )
    .await;
    let owner: i64 = users[0].get(0);
    let member: i64 = users[1].get(0);
    let case_id = id(
        &a,
        "INSERT INTO ediscovery_cases(name,status,created_by) VALUES('DPV','active',$1) RETURNING id",
        &[owner],
    )
    .await;
    membership(&a, &b, owner, member, case_id).await;
    chat_attachment_races(&a, &b, owner).await;
    cross_channel_purge(&a, &b, owner).await;
    prune_unlink_race(&a, &b, owner).await;
    sweep_claim_race(&a, &b, owner).await;
    sweep_global_chunk_race(&a, &b, owner, member).await;
    upload_and_office_races(&a, &b, owner, member).await;
    revoke_races(&a, &b, owner, member).await;
    maintenance(&a, &b, owner).await;
    acl_save_race(&a, &b, owner).await;
    group_batch_race(&a, &b, owner).await;
    branch_and_audit_races(&a, &b, owner).await;
    preview_races(&a, &b, owner).await;
    manifest_races(&a, &b, owner).await;
    hold_races(&a, &b, owner, case_id).await;
    restore_and_worm_races(&a, &b, owner, member).await;
    mixed_chat_worm_races(&a, &b, owner).await;
    tree_pages_count_nodes_across_checkouts(&a, owner).await;
    lock_watch_requires_the_nodes_space(&a, &b, owner).await;
    watch_list_after_revocation(&a, &b, owner, member).await;
    admin_reads_respect_domain_scope(&a, &b, domain, owner).await;
    delegate_commands_reject_a_demoted_mailbox(&a, owner, member).await;
    sharing_audit_pages_break_timestamp_ties(&a, domain, owner).await;
    preview_rechecks_chat_history(&a, &b, owner).await;
}

#[tokio::test]
async fn pg17_drive_and_chat_lock_order() {
    let Some(dsn) = std::env::var("TEST_DB_DSN").ok().filter(|s| !s.is_empty()) else {
        assert!(
            !std::env::var("REQUIRE_DB").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            "REQUIRE_DB requires TEST_DB_DSN for Drive concurrency"
        );
        eprintln!("SETJOIN-DRIVE-DB-SKIP (reason=no-dsn)");
        return;
    };
    let mut config: Config = dsn.parse().expect("invalid TEST_DB_DSN");
    let template = std::env::var("LANE_TEMPLATE_DB")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| config.get_dbname().map(str::to_owned))
        .expect("expected a schema-loaded test template");
    assert!(template
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    assert!(!matches!(
        template.as_str(),
        "postgres" | "template0" | "template1"
    ));
    config.dbname("postgres");
    let admin = connect(&config).await;
    let version = checked(admin.query_one("SHOW server_version_num", &[]).await);
    assert!(version.get::<_, String>(0).parse::<u32>().unwrap() >= 170000);
    let suffix: String = checked(
        admin
            .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])
            .await,
    )
    .get(0);
    let name = format!("dpv_concurrency_{suffix}");
    eprintln!("Creating disposable Drive concurrency database {name}");
    checked(
        admin
            .batch_execute(&format!(
                "CREATE DATABASE \"{name}\" TEMPLATE \"{template}\""
            ))
            .await,
    );
    config.dbname(&name);
    // Catch assertion failures and timeout inside the task so cleanup still runs.
    let result = tokio::spawn(timeout(Duration::from_secs(90), exercise(config))).await;
    checked(
        admin
            .batch_execute(&format!("DROP DATABASE \"{name}\" WITH (FORCE)"))
            .await,
    );
    eprintln!("Removed disposable Drive concurrency database {name}");
    result
        .expect("Drive contention task failed")
        .expect("Drive contention timed out");
}
