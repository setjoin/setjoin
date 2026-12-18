//! Review notification eligibility at dispatch, including an already queued fanout.
use super::*;
use futures_util::FutureExt;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::timeout;

async fn set_chat(owner: &Client, enabled: bool) -> Result<(), BoxError> {
    owner.query_one(
        "SELECT feature_toggle_set('feature.chat', $1, 1, '127.0.0.1', 'chat dispatch fixture')",
        &[&enabled],
    ).await?;
    Ok(())
}

async fn enqueue(owner: &Client, fx: &Fixture) -> Result<i64, BoxError> {
    let row = owner
        .query_one(
            "INSERT INTO chat_push_intents(channel_id, message_id, sender_user_id, next_attempt_at)
         VALUES (9100001, 9200001, $1, now() - interval '1 second') RETURNING id",
            &[&fx.ids["s"].0],
        )
        .await?;
    Ok(row.get(0))
}

async fn settled(owner: &Client, id: i64) -> Result<(), BoxError> {
    let row = owner
        .query_one("SELECT status FROM chat_push_intents WHERE id=$1", &[&id])
        .await?;
    assert_eq!(row.get::<_, String>(0), "done");
    owner
        .execute("DELETE FROM chat_push_intents WHERE id=$1", &[&id])
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_chat_push_obeys_current_entitlement_and_switch() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("chat-dispatch") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let peer = PushPeer::start()?;
    let s3 = FakeS3::start().await;
    let fx = fixture(&owner, peer.url()).await?;
    let _config = provider_config(&peer, &s3)?;
    let (providers, _) = setjoin_push::build();
    let worker = PushIntentDrain::new(
        WorkerPool::from_dsn_with(
            db.worker_dsn(),
            2,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_secs(3),
                create: Duration::from_secs(3),
                statement: Duration::from_secs(2),
            },
        )?
        .with_audit_keys(KEY.into(), HMAC.into()),
        providers,
        None,
    );
    let initial: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    let result = AssertUnwindSafe(async {
        set_chat(&owner, true).await?;
        owner.batch_execute(&fx.render(
            "INSERT INTO chat_channels(id,kind,name,created_by) OVERRIDING SYSTEM VALUE VALUES (9100001,'channel','general',{s.u});
             INSERT INTO chat_channel_members(channel_id,user_id) VALUES (9100001,{s.u}),(9100001,{a.u}),(9100001,{d.u});
             INSERT INTO chat_messages(id,channel_id,seq,author_id,body,broadcast) OVERRIDING SYSTEM VALUE VALUES (9200001,9100001,1,{s.u},'private','channel');
             INSERT INTO push_devices(user_id,push_provider,push_token_enc) VALUES
                ({a.u},'apns',pgp_sym_encrypt('ok-apns-a','{KEY}')),
                ({a.u},'apns',pgp_sym_encrypt('ok-apns-next','{KEY}')),
                ({d.u},'apns',pgp_sym_encrypt('ok-apns-d','{KEY}'));"
        )).await?;
        let id=enqueue(&owner, &fx).await?;
        worker.tick().await;
        settled(&owner, id).await?;
        let calls=peer.take()?;
        assert_eq!(calls.len(),3);
        assert!(calls.iter().all(|c| c["status"]==200 && c["payload"]["type"]=="chat"));

        let id=enqueue(&owner, &fx).await?;
        set_chat(&owner,false).await?;
        worker.tick().await;
        settled(&owner,id).await?;
        assert!(peer.take()?.is_empty(), "Chat was disabled after enqueue");

        set_chat(&owner,true).await?;
        let id=enqueue(&owner,&fx).await?;
        let recipient=fx.ids["a"].0;
        owner.execute(
            "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES ($1,'chat',false)
             ON CONFLICT (user_id, app) DO UPDATE SET enabled=false", &[&recipient],
        ).await?;
        worker.tick().await;
        settled(&owner,id).await?;
        let calls=peer.take()?;
        assert_eq!(calls.len(),1);
        assert_eq!(calls[0]["token"],"ok-apns-d");
        owner.execute("DELETE FROM user_app_entitlements WHERE user_id=$1 AND app='chat'", &[&recipient]).await?;

        // A blocked policy lookup must never be treated as permission.
        let id=enqueue(&owner,&fx).await?;
        let tx=owner.transaction().await?;
        tx.batch_execute("LOCK TABLE user_app_entitlements IN ACCESS EXCLUSIVE MODE").await?;
        timeout(Duration::from_secs(15),worker.tick()).await?;
        tx.rollback().await?;
        settled(&owner,id).await?;
        assert!(peer.take()?.is_empty(), "failed entitlement lookup");

        // Pause the first local response. Later devices must see the new switch.
        let id=enqueue(&owner,&fx).await?;
        let barrier=TcpListener::bind("127.0.0.1:0").await?;
        std::fs::write(peer.dir.path().join("pause-next"),barrier.local_addr()?.port().to_string())?;
        let pause = async {
            let (mut conn,_) = timeout(Duration::from_secs(8),barrier.accept()).await??;
            set_chat(&owner,false).await?;
            conn.write_all(b"1").await?;
            Ok::<_,BoxError>(())
        };
        let (_,changed)=tokio::join!(worker.tick(),pause);
        changed?;
        settled(&owner,id).await?;
        let calls=peer.take()?;
        assert_eq!(calls.len(),1, "the worker must recheck before every subsequent dispatch");
        assert_eq!(calls[0]["status"],200);
        Ok::<_,BoxError>(())
    }).catch_unwind().await;
    set_chat(&owner, initial).await?;
    reset(&owner, &fx).await?;
    owner.batch_execute(&fx.render("DELETE FROM user_app_entitlements WHERE user_id IN ({ALLU}); DELETE FROM mailboxes WHERE id IN ({ALLM}); DELETE FROM users WHERE id IN ({ALLU});")).await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&fx.domain])
        .await?;
    match result {
        Ok(value) => value,
        Err(reason) => resume_unwind(reason),
    }
}
