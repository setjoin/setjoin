//! Exercise storage refusal locally and the upload, mark and claim reducers
//! in rollback-only transactions on the disposable test database.

use std::{convert::Infallible, net::Ipv4Addr};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{server::conn::http1, service::service_fn, Method, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use setjoin_blobs::{
    file_cutover_revoke::Blob,
    gc::{is_bare_sha256, MarkResult, DEFAULT_S3_HTTP_TIMEOUT},
    retention::{self, BLOB_STAGING_PREFIX},
    sql::{ACCOUNT_UPLOAD, COMPLETE_PROMOTE_RECOVER},
    store::{BlobDeleteOutcome, ObjectStore, S3Store},
};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio_postgres::{Client, Error, NoTls, Transaction};

fn address(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn content_address_depends_on_bytes_and_is_independent_of_ownership() {
    let key = address(b"abc");
    assert_eq!(
        key,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let expected = Digest::from_hex(&key).unwrap().0;
    assert_eq!(Blob::measure(1, b"abc").sha256, expected);
    assert_eq!(Blob::measure(2, b"abc").sha256, expected);
    assert_ne!(Blob::measure(1, b"abb").sha256, expected);
    assert!(is_bare_sha256(&key));
    for invalid in [
        key.to_ascii_uppercase(),
        format!("mailblobs/{key}"),
        format!("{BLOB_STAGING_PREFIX}{key}"),
    ] {
        assert!(!is_bare_sha256(&invalid));
        assert!(Digest::from_hex(&invalid).is_err());
    }
}

#[tokio::test]
async fn locked_version_stops_sweep_before_the_delete_marker() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let store = S3Store::new(&endpoint, "mailblobs", "", "")
        .unwrap()
        .with_region("us-east-1".into());
    let key = address(b"retained version");
    let until = retention::retain_until(jiff::Timestamp::now(), 7);
    // Deliberately list the marker first. A generic denial needs independent
    // confirmation from the retention metadata for the exact version.
    let listing = format!(
        "<ListVersionsResult>
           <DeleteMarker><Key>{key}</Key><VersionId>marker</VersionId></DeleteMarker>
           <Version><Key>{key}</Key><VersionId>held</VersionId></Version>
         </ListVersionsResult>"
    );
    let requests = [
        (
            Method::GET,
            format!("/mailblobs/?versions=&prefix={key}"),
            StatusCode::OK,
            listing,
        ),
        (
            Method::DELETE,
            format!("/mailblobs/{key}?versionId=held"),
            StatusCode::FORBIDDEN,
            "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>".into(),
        ),
        (
            Method::GET,
            format!("/mailblobs/{key}?retention=&versionId=held"),
            StatusCode::OK,
            format!(
                "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
            ),
        ),
    ];
    let peer = async {
        for (method, target, status, xml) in requests {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request| {
                assert_eq!(request.method(), &method);
                assert_eq!(request.uri().path_and_query().unwrap().as_str(), target);
                let response = Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::copy_from_slice(xml.as_bytes())))
                    .unwrap();
                std::future::ready(Ok::<_, Infallible>(response))
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        }
        listener.accept().await
    };
    let outcome = tokio::select! {
        _ = peer => panic!("unexpected storage request after Object Lock confirmation"),
        result = store.delete_blob_checked(&key, DEFAULT_S3_HTTP_TIMEOUT) => result.unwrap(),
    };
    let BlobDeleteOutcome::WormLocked403 { retain_until, .. } = outcome else {
        panic!("reported a protected version as deleted");
    };
    assert_eq!(retain_until.as_deref(), Some(until.as_str()));
}

async fn test_db() -> Option<Client> {
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        if matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")) {
            panic!("REQUIRE_DB requires TEST_DB_DSN");
        }
        eprintln!("CONFORMANCE-SKIP blob_retention_sweep_e2e missing TEST_DB_DSN");
        return None;
    };
    let (client, connection) = tokio_postgres::connect(&dsn, NoTls)
        .await
        .unwrap_or_else(|_| panic!("failed to connect to TEST_DB_DSN"));
    tokio::spawn(connection);
    Some(client)
}

async fn test_tx(db: &mut Client) -> Result<Transaction<'_>, Error> {
    let tx = db.transaction().await?;
    tx.batch_execute("SELECT set_config('app.audit_hmac_key', gen_random_uuid()::text, true)")
        .await?;
    Ok(tx)
}

async fn account(tx: &Transaction<'_>) -> Result<(i64, i64), Error> {
    let row = tx
        .query_one(
            "SELECT (a->>'user_id')::bigint, (a->>'mailbox_id')::bigint
             FROM provision_account(gen_random_uuid()::text || '@retention-' || txid_current() || '.test') a",
            &[],
        )
        .await?;
    Ok((row.get(0), row.get(1)))
}

async fn upload(
    tx: &Transaction<'_>,
    user: i64,
    bytes: &[u8],
    staging: Option<&str>,
) -> Result<Value, Error> {
    let key = address(bytes);
    let reference = format!("mailblobs/{key}");
    let size = i64::try_from(bytes.len()).unwrap();
    let row = tx
        .query_one(
            ACCOUNT_UPLOAD.sql,
            &[
                &user,
                &key,
                &reference,
                &size,
                &"application/octet-stream",
                &1440_i32,
                &0_i64,
                &staging,
            ],
        )
        .await?;
    Ok(serde_json::from_str(row.get::<_, &str>(0)).unwrap())
}

async fn age(tx: &Transaction<'_>, key: &str) -> Result<(), Error> {
    let changed = tx
        .execute(
            "UPDATE blob_gc_state SET last_touched_at = now() - interval '3 days'
             WHERE blob_sha256 = $1 AND gc_state = 'active'",
            &[&key],
        )
        .await?;
    assert_eq!(changed, 1);
    Ok(())
}

async fn mark(tx: &Transaction<'_>) -> Result<MarkResult, Error> {
    let row = tx
        .query_one("SELECT public.blob_gc_mark(1440, 0, 500)::text", &[])
        .await?;
    Ok(serde_json::from_str(row.get::<_, &str>(0)).unwrap())
}

async fn check_state(
    tx: &Transaction<'_>,
    key: &str,
    state: &str,
    live: bool,
    retained: bool,
) -> Result<(), Error> {
    let row = tx
        .query_one(
            "SELECT s.gc_state, public.blob_has_live_reference(b.sha256),
                    public.blob_is_held_or_retained(b.sha256, 0),
                    s.reclaim_eligible_at IS NOT NULL, s.purging_at IS NOT NULL
             FROM blobs b JOIN blob_gc_state s ON s.blob_sha256 = b.sha256
             WHERE b.sha256 = $1 AND b.minio_ref = 'mailblobs/' || b.sha256",
            &[&key],
        )
        .await?;
    assert_eq!(row.get::<_, &str>(0), state, "{key}");
    assert_eq!(row.get::<_, bool>(1), live, "live root for {key}");
    assert_eq!(row.get::<_, bool>(2), retained, "hold for {key}");
    assert_eq!(row.get::<_, bool>(3), state != "active");
    assert_eq!(row.get::<_, bool>(4), state == "purging");
    Ok(())
}

async fn claim(tx: &Transaction<'_>, key: &str) -> Result<String, Error> {
    // Zero cooldown lets the claim see the real mark in this same transaction.
    let row = tx
        .query_one("SELECT public.blob_gc_claim_purging($1,1440,0,0)", &[&key])
        .await?;
    Ok(row.get(0))
}

#[tokio::test]
async fn dedup_keeps_one_charge_and_only_matching_recovery_releases_the_pin() -> Result<(), Error> {
    let Some(mut db) = test_db().await else {
        return Ok(());
    };
    let tx = test_tx(&mut db).await?;
    let (owner, _) = account(&tx).await?;
    let (other, _) = account(&tx).await?;
    assert_ne!(owner, other);
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    let key = address(&bytes);
    let staging = format!("{BLOB_STAGING_PREFIX}{}", &key[..32]);
    let first = upload(&tx, owner, &bytes, Some(&staging)).await?;
    assert_eq!(first["result"], "stored");
    assert_eq!(first["charged"], true);
    let work = first["promoteWorkItemId"].as_i64().unwrap();
    let replay = upload(&tx, other, &bytes, None).await?;
    assert_eq!(replay["result"], "dedup");
    assert_eq!(replay["charged"], false);
    let charges = tx
        .query_one(
            "SELECT user_id, size_bytes FROM blob_user_charges
             WHERE blob_sha256 = $1 AND user_id IN ($2, $3)",
            &[&key, &owner, &other],
        )
        .await?;
    assert_eq!(charges.get::<_, i64>(0), owner);
    assert_eq!(charges.get::<_, i64>(1), 32);

    age(&tx, &key).await?;
    bytes[0] ^= 1;
    let changed = address(&bytes);
    assert_eq!(upload(&tx, other, &bytes, None).await?["result"], "stored");
    age(&tx, &changed).await?;
    let complete = COMPLETE_PROMOTE_RECOVER.sql;
    let wrong = tx.query_one(complete, &[&work, &changed, &staging]).await?;
    assert!(!wrong.get::<_, bool>(0));
    assert!(mark(&tx).await?.marked_eligible >= 1);
    check_state(&tx, &key, "active", false, true).await?;
    check_state(&tx, &changed, "reclaim_eligible", false, false).await?;

    let done = tx.query_one(complete, &[&work, &key, &staging]).await?;
    assert!(done.get::<_, bool>(0));
    assert!(mark(&tx).await?.marked_eligible >= 1);
    check_state(&tx, &key, "reclaim_eligible", false, false).await?;
    assert_eq!(claim(&tx, &key).await?, "purging");
    check_state(&tx, &key, "purging", false, false).await?;
    tx.rollback().await
}

#[tokio::test]
async fn sweep_rechecks_late_roots_and_retention_after_mark() -> Result<(), Error> {
    let Some(mut db) = test_db().await else {
        return Ok(());
    };
    let mut tx = test_tx(&mut db).await?;
    let (owner, mailbox) = account(&tx).await?;
    let mut keys: [String; 4] = Default::default();
    for key in &mut keys {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).unwrap();
        *key = address(&bytes);
        assert_eq!(upload(&tx, owner, &bytes, None).await?["result"], "stored");
        age(&tx, key).await?;
    }
    assert!(mark(&tx).await?.marked_eligible >= 4);
    for key in &keys {
        check_state(&tx, key, "reclaim_eligible", false, false).await?;
    }
    let [raw, attachment, retained, expired] = keys;
    tx.execute(
        "INSERT INTO messages(mailbox_id,folder_id,thread_id,imap_uid,message_id,from_addr,raw_ref,held)
         VALUES ($1,get_tag_id('Inbox',$1),'gc',1001,'<live@gc.test>','sender@gc.test',$2,false),
                ($1,get_tag_id('Inbox',$1),'gc',1002,'<held@gc.test>','sender@gc.test',$3,true)",
        &[&mailbox, &raw, &"Subject: held\r\n\r\nbody"],
    )
    .await?;
    tx.execute(
        "INSERT INTO message_attachments(message_id,received_at,blob_sha256,content_type,size_bytes)
         SELECT id,received_at,$2,'application/octet-stream',32 FROM messages
         WHERE mailbox_id=$1 AND message_id='<held@gc.test>'",
        &[&mailbox, &attachment],
    )
    .await?;
    // PostgreSQL now() is stable across this transaction, including at expiry.
    tx.execute(
        "UPDATE blob_gc_state
         SET retain_until = CASE WHEN blob_sha256=$1 THEN now() + interval '1 day' ELSE now() END
         WHERE blob_sha256 IN ($1,$2)",
        &[&retained, &expired],
    )
    .await?;
    let pins = [
        (&raw, true, false),
        (&attachment, true, true),
        (&retained, false, true),
    ];
    // Replay the same stale marks through both gates independently.
    let remark = tx.transaction().await?;
    assert!(mark(&remark).await?.reactivated >= 3);
    for (key, live, held) in pins {
        check_state(&remark, key, "active", live, held).await?;
    }
    check_state(&remark, &expired, "reclaim_eligible", false, false).await?;
    remark.rollback().await?;

    for (key, live, held) in pins {
        assert_eq!(claim(&tx, key).await?, "reactivated");
        check_state(&tx, key, "active", live, held).await?;
    }
    assert_eq!(claim(&tx, &expired).await?, "purging");
    check_state(&tx, &expired, "purging", false, false).await?;

    // A storage refusal restores the claimed row. Age the touch again so the
    // WORM horizon alone has to protect it on the next mark.
    let locked = tx
        .query_one(
            "SELECT public.blob_gc_record_worm_lock($1, now() + interval '7 days')",
            &[&expired],
        )
        .await?;
    assert!(locked.get::<_, bool>(0));
    let audit = tx
        .query_one(
            "SELECT s.worm_locked_until = now() + interval '7 days',
                    a.after_state->>'reason'
             FROM blob_gc_state s JOIN admin_audit_log a
               ON a.after_state->>'sha256' = s.blob_sha256
             WHERE s.blob_sha256 = $1 AND a.action = 'blob_gc_worm_lock_detected'
               AND a.user_id IS NULL",
            &[&expired],
        )
        .await?;
    assert!(audit.get::<_, bool>(0));
    assert_eq!(audit.get::<_, &str>(1), "s3_object_lock_403");
    age(&tx, &expired).await?;
    mark(&tx).await?;
    check_state(&tx, &expired, "active", false, true).await?;
    for (key, live, held) in pins {
        check_state(&tx, key, "active", live, held).await?;
    }
    tx.rollback().await
}
