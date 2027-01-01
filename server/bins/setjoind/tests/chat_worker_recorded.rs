//! Live chat preview fetch, application and expiry with scoped credentials.
#[path = "unfurl_checks.rs"]
mod checks;
use crate::common;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;

#[tokio::test]
async fn unfurl_reap_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("chat3-unfurl-reap") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let prefix = format!("gofree-chat3-reap-{}", std::process::id());
    use sha2::{Digest, Sha256};
    let blob = format!("{:x}", Sha256::digest(format!("{prefix}-blob")));
    let hashes = (0..4)
        .map(|i| format!("{:x}", Sha256::digest(format!("{prefix}-{i}"))))
        .collect::<Vec<_>>();
    owner.execute("INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type) VALUES($1,$2,3,'image/png')",&[&blob,&format!("mailblobs/{blob}")]).await?;
    for (i, hash) in hashes.iter().enumerate() {
        let date = if i == 3 { "2099-01-01" } else { "2000-01-01" };
        let status = if i == 1 {
            "pending"
        } else if i == 2 {
            "error"
        } else {
            "ok"
        };
        let image = if i == 0 { Some(blob.clone()) } else { None };
        owner.execute("INSERT INTO chat_link_previews(url_hash,url,status,image_blob_sha256,fetched_at) VALUES($1,$2,$3,$4,$5::text::timestamptz)",&[hash,&format!("https://{prefix}.test/{i}"),&status,&image,&date]).await?;
    }
    let pool = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?;
    let receipts = common::operation_receipts(&owner).await?;
    for tick in 0..=2 {
        if tick > 0 {
            setjoin_worker_adapters::chat_workers::reap(&pool).await?;
            assert_eq!(common::operation_receipts(&owner).await?, receipts);
        }
        for (i, hash) in hashes.iter().enumerate() {
            let row = owner
                .query_opt(
                    "SELECT status,image_blob_sha256 FROM chat_link_previews WHERE url_hash=$1",
                    &[hash],
                )
                .await?;
            if tick > 0 && i < 3 {
                assert!(row.is_none(), "expired preview {i}");
                continue;
            }
            let row = row.expect("preview still cached");
            assert_eq!(row.get::<_, &str>(0), ["ok", "pending", "error", "ok"][i]);
            assert_eq!(
                row.get::<_, Option<&str>>(1),
                (i == 0).then_some(blob.as_str())
            );
        }
        let live = owner
            .query_one(
                "SELECT public.blob_has_live_reference(sha256) FROM blobs WHERE sha256=$1",
                &[&blob],
            )
            .await?;
        assert_eq!(
            live.get::<_, bool>(0),
            tick == 0,
            "preview controls the live reference, GC owns deletion"
        );
    }
    for hash in &hashes {
        owner
            .execute("DELETE FROM chat_link_previews WHERE url_hash=$1", &[hash])
            .await?;
    }
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&blob])
        .await?;
    Ok(())
}

fn token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header =
        URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let claims=URL_SAFE_NO_PAD.encode(json!({"uid":user,"email":"chat-unfurl@test","admin":true,"perms":["chat.compliance_manage"],"typ":"access","jti":"chat3-test","fam":"chat3-test","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600}).to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let sig: p256::ecdsa::Signature = key.sign(format!("{header}.{claims}").as_bytes());
    format!(
        "{header}.{claims}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

#[tokio::test]
async fn unfurl_metadata_tick() -> Result<(), BoxError> {
    run_unfurl("metadata").await
}

#[tokio::test]
async fn unfurl_fetched_tick() -> Result<(), BoxError> {
    run_unfurl("fetch").await
}

#[tokio::test]
async fn unfurl_cached_tick() -> Result<(), BoxError> {
    run_unfurl("cached").await
}

#[tokio::test]
async fn unfurl_image_tick() -> Result<(), BoxError> {
    run_unfurl("image").await
}

#[tokio::test]
async fn unfurl_redirect_tick() -> Result<(), BoxError> {
    run_unfurl("redirect").await
}

#[tokio::test]
async fn unfurl_gzip_tick() -> Result<(), BoxError> {
    run_unfurl("gzip").await
}

#[tokio::test]
async fn unfurl_rejected_fetches_cache_only_the_error() -> Result<(), BoxError> {
    for case in [
        "private_redirect",
        "userinfo_redirect",
        "redirect_cap",
        "bad_type",
        "oversize_html",
        "gzip_bomb",
        "dns_private",
    ] {
        run_unfurl(case).await?;
    }
    Ok(())
}

#[tokio::test]
async fn unfurl_image_failure_keeps_preview() -> Result<(), BoxError> {
    for case in [
        "image_private",
        "image_only_private",
        "image_wrong_type",
        "image_oversize",
    ] {
        run_unfurl(case).await?;
    }
    Ok(())
}

#[tokio::test]
async fn unfurl_pending_and_error_hits_are_inert() -> Result<(), BoxError> {
    for case in ["pending", "error"] {
        run_unfurl(case).await?;
    }
    Ok(())
}

async fn run_unfurl(case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("chat3-unfurl") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = setjoin_conformance::fixture::account(&owner, "chat3-unfurl").await?;
    let channel:i64=owner.query_one("INSERT INTO chat_channels(kind,name,visibility,created_by) VALUES('channel',$1,'private',$2) RETURNING id",&[&format!("gofree-chat3-unfurl-{}",account.user),&account.user]).await?.get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'owner')",
            &[&channel, &account.user],
        )
        .await?;
    let sent:String=owner.query_one("SELECT chat_message_send($1,$2,$3,NULL,'{}'::bigint[],NULL,'[]'::jsonb,'text',NULL)::text",&[&account.user,&channel,&"worker message"]).await?.get(0);
    let message = serde_json::from_str::<Value>(&sent)?["messageId"]
        .as_i64()
        .ok_or("message ID")?;
    let mut listener = db.listen(&format!("chat:{}", account.user)).await?;
    let mut sync_listener = db.listen("sync").await?;
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = requests.clone();
    let html=match case {
        "image_private"=>r#"<title>Picture article</title><meta property="og:image" content="http://127.0.0.1:9/private">"#,
        "image_only_private"=>r#"<meta property="og:image" content="http://127.0.0.1:9/private">"#,
        "image"|"image_wrong_type"|"image_oversize"=>r#"<title>Picture article</title><meta property="og:image" content="/cover.png">"#,
        "metadata"=>concat!(
            r#"<title>Fallback</title><script>"<meta property='og:title' content='script'>"</script>"#,
            r#"<!--<meta property='og:title' content='comment'>-->"#,
            r#"<meta property="og:title" content="wrong" content=" Named &amp; title ">"#,
            r#"<meta name="description" content="First brief"><meta property="og:description" content="Ignored second">"#,
        ),
        _=>"<title>Fetched title</title>",
    }.to_owned();
    let image_oversize = case == "image_oversize";
    let image_wrong_type = case == "image_wrong_type";
    let peer = common::fake_upstream(move |request| {
        let seen = seen.clone();
        let html = html.clone();
        async move {
            seen.lock()
                .unwrap()
                .push(json!({"method":request.method().as_str(),"uri":request.uri().to_string()}));
            let path = request.uri().path();
            if path.starts_with("/private_redirect/")
                || path.starts_with("/userinfo_redirect/")
                || path.starts_with("/redirect_cap/")
            {
                let location = if path.starts_with("/private_redirect/") {
                    "http://127.0.0.1:9/private"
                } else if path.starts_with("/userinfo_redirect/") {
                    "http://user:pass@page.test/private"
                } else {
                    "/redirect_cap/again"
                };
                return hyper::Response::builder()
                    .status(302)
                    .header("location", location)
                    .body(common::full(""))
                    .unwrap();
            }
            if path.starts_with("/bad_type/") {
                return hyper::Response::builder()
                    .header("content-type", "application/json")
                    .body(common::full("{}"))
                    .unwrap();
            }
            let html = if path.starts_with("/oversize_html/") || path.starts_with("/gzip_bomb/") {
                format!("<title>Large</title>{}", "x".repeat((2 << 20) + 1))
            } else {
                html
            };
            if request.uri().path().starts_with("/gzip/")
                || request.uri().path().starts_with("/gzip_bomb/")
            {
                use std::io::Write;
                let mut gzip =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                gzip.write_all(html.as_bytes()).unwrap();
                return hyper::Response::builder()
                    .header("content-type", "text/html")
                    .header("content-encoding", "gzip")
                    .body(common::full(gzip.finish().unwrap()))
                    .unwrap();
            }
            if request.uri().path().starts_with("/redirect/") {
                return hyper::Response::builder()
                    .status(302)
                    .header("location", "/article")
                    .body(common::full(""))
                    .unwrap();
            }
            if request.uri().path() == "/cover.png" {
                return hyper::Response::builder()
                    .header(
                        "content-type",
                        if image_wrong_type {
                            "text/plain"
                        } else {
                            "image/png"
                        },
                    )
                    .body(common::full(if image_oversize {
                        vec![b'x'; (5 << 20) + 1]
                    } else {
                        checks::IMAGE.to_vec()
                    }))
                    .unwrap();
            }
            hyper::Response::builder()
                .header("content-type", "text/html")
                .body(common::full(html))
                .unwrap()
        }
    })
    .await;
    let storage = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let s3 = checks::object_store(storage.clone()).await;
    let host = if case == "dns_private" {
        "localhost"
    } else {
        "page.test"
    };
    let url = format!("http://{host}:{}/{case}/{}", peer.port(), account.user);
    use sha2::{Digest, Sha256};
    let hash = format!("{:x}", Sha256::digest(url.as_bytes()));
    let receipts = common::operation_receipts(&owner).await?;
    if matches!(case, "cached" | "pending" | "error") {
        let status = if case == "cached" { "ok" } else { case };
        owner.execute("INSERT INTO chat_link_previews(url_hash,url,title,description,status) VALUES($1,$2,'Cached title','Cached description',$3)",&[&hash,&url,&status]).await?;
    }
    let before = owner
        .query_one(
            "SELECT payload IS NULL,seq FROM chat_messages WHERE channel_id=$1 AND id=$2",
            &[&channel, &message],
        )
        .await?;
    assert!(before.get::<_, bool>(0));
    assert_eq!(before.get::<_, i64>(1), 1);
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 1)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", "mail.test".parse()?);
    headers.insert("origin", "http://mail.test".parse()?);
    headers.insert(
        "authorization",
        format!("Bearer {}", token(account.user)).parse()?,
    );
    let actor = setjoin_authz::authorize_request(
        &exec,
        &common::recovery_keys(),
        "mailserver",
        &headers,
        "http",
    )
    .await
    .ok_or("verified worker actor")?;
    let factory = common::tx_factory(&exec, None);
    let user = factory
        .mint_user_from_authorized(&actor, "127.0.0.1")
        .await?;
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve("page.test", peer)
        .build()?;
    let store = std::sync::Arc::new(setjoin_worker_adapters::blob_store::S3Store::new(
        &format!("http://{s3}"),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);
    let unfurl = if case == "dns_private" {
        setjoin_http_adapters::chat_unfurl::Unfurl::production(factory, store)
    } else {
        setjoin_http_adapters::chat_unfurl::Unfurl::new(factory, store, client)
    };
    if matches!(case, "fetch" | "cached") {
        // The original send was admitted, but the actor lost Chat before enrichment.
        owner
            .execute(
                "INSERT INTO user_app_entitlements (user_id, app, enabled) VALUES ($1, 'chat', false)",
                &[&account.user],
            )
            .await?;
        unfurl.process(&user, message, &url).await;
        owner
            .execute(
                "DELETE FROM user_app_entitlements WHERE user_id=$1 AND app='chat'",
                &[&account.user],
            )
            .await?;
        assert!(
            requests.lock().unwrap().is_empty(),
            "revoked preview reached the provider"
        );
        assert!(
            owner
                .query_one(
                    "SELECT payload IS NULL FROM chat_messages WHERE id=$1 AND channel_id=$2",
                    &[&message, &channel],
                )
                .await?
                .get::<_, bool>(0),
            "revoked preview changed the message"
        );
    }
    unfurl.process(&user, message, &url).await;
    let preview = checks::Preview {
        case,
        hash: &hash,
        url: &url,
        channel,
        message,
        user: account.user,
    };
    preview.database(&owner).await?;
    assert_eq!(common::operation_receipts(&owner).await?, receipts);
    preview.requests(&requests.lock().unwrap(), &storage.lock().unwrap());
    // #552 emits one channel wake-up and leaves per-member channels quiet.
    assert!(listener.drain(&owner).await?.is_empty());
    let bells = sync_listener.drain(&owner).await?;
    let expected = if preview.applied() {
        vec![format!("channel:{channel}:0")]
    } else {
        Vec::new()
    };
    assert_eq!(bells, expected, "{case}");
    let image: Option<String> = owner
        .query_one(
            "SELECT (SELECT image_blob_sha256 FROM chat_link_previews WHERE url_hash=$1)",
            &[&hash],
        )
        .await?
        .get(0);
    owner
        .execute("DELETE FROM chat_link_previews WHERE url_hash=$1", &[&hash])
        .await?;
    if let Some(image) = image {
        owner
            .execute(
                "DELETE FROM blobs WHERE sha256=$1 AND NOT public.blob_has_live_reference($1)",
                &[&image],
            )
            .await?;
    }
    owner.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM chat_audit_log WHERE channel_id={channel};DELETE FROM admin_audit_log WHERE user_id={};COMMIT",account.user)).await?;
    owner
        .execute("DELETE FROM chat_messages WHERE channel_id=$1", &[&channel])
        .await?;
    owner
        .execute(
            "DELETE FROM chat_channels WHERE id=$1 AND created_by=$2",
            &[&channel, &account.user],
        )
        .await?;
    setjoin_conformance::fixture::remove(&owner, &account).await?;
    Ok(())
}

#[tokio::test]
async fn unfurl_reaper_waits_for_hourly_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("chat3-reap-cadence") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    use sha2::{Digest, Sha256};
    let expired = format!(
        "{:x}",
        Sha256::digest(format!("gofree-chat3-expired-{}", std::process::id()))
    );
    let fresh = format!(
        "{:x}",
        Sha256::digest(format!("gofree-chat3-fresh-{}", std::process::id()))
    );
    for (hash, date) in [(&expired, "2000-01-01"), (&fresh, "2099-01-01")] {
        owner.execute("INSERT INTO chat_link_previews(url_hash,url,status,fetched_at) VALUES($1,$2,'pending',$3::text::timestamptz)",&[hash,&format!("https://gofree-chat3.test/{hash}"),&date]).await?;
    }
    let receipts = common::operation_receipts(&owner).await?;
    tokio::time::pause();
    // Keep the reactor runnable while querying PostgreSQL: only explicit advance
    // moves this clock, rather than Tokio's automatic idle-time advancement.
    let keeper = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let reaper = setjoin_worker_adapters::chat_workers::UnfurlReaper::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?,
    );
    let mut run = Box::pin(reaper.run_until(async move {
        let _ = stopped.await;
    }));
    // Arm the hourly timer on the paused clock. PostgreSQL uses wall-clock
    // deadlines, which would already be expired after the simulated hour.
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let task = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(run);
        Ok::<_, std::io::Error>(())
    });
    let result = async {
        tokio::task::yield_now().await;
        if !preview_exists(&owner, &expired).await? {
            return Err("reaper ran at startup".into());
        }
        tokio::time::advance(std::time::Duration::from_secs(3599)).await;
        if !preview_exists(&owner, &expired).await? {
            return Err("reaper ran before the hour".into());
        }
        // Tokio rounds timer deadlines to milliseconds; pass the boundary by one.
        tokio::time::advance(std::time::Duration::from_millis(1001)).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while preview_exists(&owner, &expired).await? {
            if std::time::Instant::now() > deadline {
                return Err("hourly reaper did not run".into());
            }
            tokio::task::yield_now().await;
        }
        if !preview_exists(&owner, &fresh).await? {
            return Err("hourly reaper deleted a fresh preview".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    let _ = stop.send(());
    let joined = task.await;
    keeper.abort();
    let _ = keeper.await;
    tokio::time::resume();
    assert_eq!(common::operation_receipts(&owner).await?, receipts);
    owner
        .execute(
            "DELETE FROM chat_link_previews WHERE url_hash=ANY($1::text[])",
            &[&vec![expired, fresh]],
        )
        .await?;
    joined??;
    result
}
async fn preview_exists(c: &tokio_postgres::Client, hash: &str) -> Result<bool, BoxError> {
    Ok(
        c.query_one("SELECT chat_link_preview_lookup($1) IS NOT NULL", &[&hash])
            .await?
            .get(0),
    )
}
