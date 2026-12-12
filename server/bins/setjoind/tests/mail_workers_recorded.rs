//! Mail work and mailbox lifecycle exercise live workers and reducer side effects.
use crate::common::{self, BoxError};
use crate::meet_peripherals;
use common::webhook_receiver::{self as hooks, unguarded, Seen};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::mail_workers::{MailWork, MailboxLifecycle};
use tokio_postgres::Client;

const HMAC: &str = "gofree-mbox4-audit-hmac";
const MISSING_PAYLOAD: &str = "mailbox lifecycle webhook payload is missing";
const NO_DISPATCHER: &str = "webhook dispatcher is not configured";
const WORK_DISPATCHER: &str = "mail-work webhook dispatcher unavailable";
const UNAPPROVED: &str = "mail-work webhook event is not approved";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn worker_db(db: &Db) -> Result<WorkerPool, BoxError> {
    Ok(WorkerPool::from_dsn(db.worker_dsn(), 2)?.with_audit_keys(String::new(), HMAC.into()))
}

fn work_tag(mailbox: i64, id: &str, state: i64) -> Value {
    json!({"op":"updated","type":"MailWorkEvent","state":state.to_string(),"objectId":id,"accountId":mailbox.to_string(),"objectKind":"work"})
}

fn parse_notices(items: Vec<String>) -> Vec<Value> {
    items
        .iter()
        .map(|text| serde_json::from_str(text).expect("notification JSON"))
        .collect()
}

struct Work {
    id: i64,
    event: String,
    key: String,
    consumer: String,
    state: String,
    attempts: i32,
    error: Option<String>,
    receipt: Option<Value>,
    leased: Option<bool>,
    done: bool,
}

impl Work {
    fn check(&self, state: &str, attempts: i32, error: Option<&str>, receipt: Option<Value>) {
        assert_eq!(self.state, state, "{}", self.key);
        assert_eq!(self.attempts, attempts, "{}", self.key);
        assert_eq!(self.error.as_deref(), error, "{}", self.key);
        assert_eq!(self.receipt, receipt, "{}", self.key);
        assert_eq!(
            self.leased,
            (state == "claimed").then_some(true),
            "{}",
            self.key
        );
        assert_eq!(
            self.done,
            matches!(state, "completed" | "failed"),
            "{}",
            self.key
        );
    }

    fn projected(&self) {
        self.check("completed",1,None,Some(json!({"outboxId":self.id.to_string(),"eventId":self.event,"outcome":"projected","replayed":false})));
    }

    fn webhook(&self, approved: bool) {
        assert_eq!(self.consumer, "webhook");
        if approved {
            self.check(
                "completed",
                1,
                None,
                Some(json!({"outboxId":self.id,"eventId":self.event,"outcome":"enqueued"})),
            );
        } else {
            self.check("pending", 1, Some(UNAPPROVED), None);
        }
    }
}

async fn work(owner: &Client, mailbox: i64) -> Result<Vec<Work>, BoxError> {
    let rows=owner.query(
        "SELECT id,event_id::text,dedupe_key,consumer_kind,state,attempts,last_error,receipt::text,lease_until>now(),completed_at IS NOT NULL
         FROM mail_work_outbox WHERE event_id IN (SELECT id FROM mail_thread_work_events WHERE mailbox_id=$1)
         ORDER BY dedupe_key", &[&mailbox]).await?;
    Ok(rows
        .iter()
        .map(|row| Work {
            id: row.get(0),
            event: row.get(1),
            key: row.get(2),
            consumer: row.get(3),
            state: row.get(4),
            attempts: row.get(5),
            error: row.get(6),
            receipt: row
                .get::<_, Option<&str>>(7)
                .map(|s| serde_json::from_str(s).unwrap()),
            leased: row.get(8),
            done: row.get(9),
        })
        .collect())
}

async fn tick_twice(db: &Db) -> Result<(), BoxError> {
    let worker = MailWork::new(worker_db(db)?);
    worker.tick().await;
    worker.tick().await;
    Ok(())
}

async fn dispatch(db: &Db) -> Result<(), BoxError> {
    let dispatcher = unguarded(db.worker_dsn())?;
    MailWork::new(worker_db(db)?)
        .with_dispatcher(dispatcher.clone())
        .tick()
        .await;
    MailboxLifecycle::new(worker_db(db)?)
        .with_dispatcher(dispatcher.clone())
        .tick()
        .await;
    dispatcher.shutdown().await;
    Ok(())
}

async fn lifecycle_attempts(
    owner: &Client,
    mailbox: i64,
    operations: &[(String, bool)],
) -> Result<(), BoxError> {
    let rows=owner.query("SELECT e.operation_id::text,e.state,e.attempts,e.last_error,e.completed_at IS NOT NULL,
        o.state,o.attempts,o.last_error,o.completed_at IS NOT NULL
        FROM mailbox_lifecycle_effects e LEFT JOIN mailbox_lifecycle_outbox o USING(operation_id)
        WHERE e.mailbox_id=$1 AND e.effect_kind='lifecycle_webhook' ORDER BY e.operation_id", &[&mailbox]).await?;
    assert_eq!(rows.len(), operations.len());
    for (row, (id, present)) in rows.iter().zip(operations) {
        assert_eq!(row.get::<_, &str>(0), id);
        assert_eq!(
            row.get::<_, &str>(1),
            if *present { "completed" } else { "failed" }
        );
        assert_eq!(row.get::<_, i32>(2), 1);
        assert_eq!(
            row.get::<_, Option<&str>>(3),
            (!*present).then_some(MISSING_PAYLOAD)
        );
        assert_eq!(row.get::<_, bool>(4), *present);
        assert_eq!(
            row.get::<_, Option<&str>>(5),
            present.then_some("completed")
        );
        assert_eq!(row.get::<_, Option<i32>>(6), present.then_some(1));
        assert_eq!(row.get::<_, Option<&str>>(7), None);
        assert_eq!(row.get::<_, bool>(8), *present);
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_effects_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mailbox-lifecycle-effects") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-lifecycle").await?;
    let b = fixture::account(&owner, "mbox4-foreign").await?;
    let audit: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let mut notice = db.listen("mailbox_lifecycle").await?;
    let mut revocations = db.listen("session_revoke").await?;
    let result=async {
        owner.batch_execute(&format!("INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by) VALUES ({},{},'read',{}),({},{},'read',{});",a.mailbox,b.user,a.user,b.mailbox,a.user,b.user)).await?;
        for i in 1..=7 {
            let op=format!("29510000-0000-4000-8000-{i:012}");
            owner.execute("INSERT INTO mailbox_lifecycle_operations(operation_id,mailbox_id,action,actor_user_id,expected_generation,request_digest,before_digest,after_digest,result) VALUES ($1::text::uuid,$2,'suspend',$3,1,repeat('a',64),repeat('b',64),repeat('c',64),'{}')",&[&op,&a.mailbox,&a.user]).await?;
            let kinds=if i==1 {vec!["revoke_sessions","revoke_delegates","notify_clients","evict_media","lifecycle_webhook"]}else if i==2 {vec!["evict_media"]}else if i==7 {vec!["lifecycle_webhook"]}else{vec!["notify_clients"]};
            for kind in kinds {owner.execute("INSERT INTO mailbox_lifecycle_effects(operation_id,mailbox_id,effect_kind,created_at) VALUES ($1::text::uuid,$2,$3,'2026-01-01')",&[&op,&a.mailbox,&kind]).await?;}
            match i {
                1=>{owner.execute("INSERT INTO mailbox_lifecycle_outbox(operation_id,event_kind,dedupe_key,payload,created_at) VALUES ($1::text::uuid,'mailbox.suspended','mbox4-lifecycle','{\"safe\":true}','2026-01-01T12:00:00Z')",&[&op]).await?;}
                2=>{owner.execute("INSERT INTO mailbox_lifecycle_effect_targets(operation_id,room_name,identity) VALUES ($1::text::uuid,'room','user')",&[&op]).await?;}
                3=>{owner.execute("UPDATE mailbox_lifecycle_effects SET state='claimed',claimed_by='other',attempts=1,lease_until=now()+interval '1 hour' WHERE operation_id=$1::text::uuid",&[&op]).await?;}
                4=>{owner.execute("UPDATE mailbox_lifecycle_effects SET attempts=20 WHERE operation_id=$1::text::uuid",&[&op]).await?;}
                5|6=>{owner.execute("UPDATE mailbox_lifecycle_effects SET state=$2,claimed_by='expired',attempts=3,lease_until=now()-interval '1 hour' WHERE operation_id=$1::text::uuid",&[&op,&if i==5 {"claimed"}else{"failed"}]).await?;}
                _=>{}
            }
        }
        let effects_sql="SELECT operation_id::text,effect_kind,state,attempts,claimed_by,lease_until>now(),last_error,completed_at IS NOT NULL FROM mailbox_lifecycle_effects WHERE mailbox_id=$1 ORDER BY operation_id,effect_kind";
        let audit_sql="SELECT action,target_type,target_id FROM admin_audit_log WHERE id>$1 ORDER BY id";
        // Contrast the unprocessed queue with the actual worker transitions.
        let pending=owner.query(effects_sql,&[&a.mailbox]).await?;
        assert_eq!(pending.len(),11);
        assert!(pending.iter().all(|r|!r.get::<_,bool>(7)));
        assert!(owner.query(audit_sql,&[&audit]).await?.is_empty());
        assert!(notice.drain(&owner).await?.is_empty());
        assert!(revocations.drain(&owner).await?.is_empty());
        MailboxLifecycle::new(worker_db(&db)?).tick().await;
        let effects=owner.query(effects_sql,&[&a.mailbox]).await?;
        assert_eq!(effects.len(),pending.len());
        for (before,row) in pending.iter().zip(&effects){
            let op=row.get::<_,&str>(0);
            let kind=row.get::<_,&str>(1);
            assert_eq!(before.get::<_,&str>(0),op);
            assert_eq!(before.get::<_,&str>(1),kind);
            let n=op.rsplit('-').next().unwrap().parse::<i32>()?;
            let (state,attempts,error)=match (n,kind) {
                (1,"lifecycle_webhook")=>("failed",1,Some(NO_DISPATCHER)),
                (1,"evict_media"|"notify_clients"|"revoke_delegates"|"revoke_sessions")=>("completed",1,None),
                (2,"evict_media")=>("failed",1,Some("LiveKit is not configured")),
                (3,"notify_clients")=>("claimed",1,None),
                (4,"notify_clients")=>("pending",20,None),
                (5|6,"notify_clients")=>("completed",4,None),
                (7,"lifecycle_webhook")=>("failed",1,Some(MISSING_PAYLOAD)),
                _=>panic!("unexpected lifecycle operation {op} {kind}"),
            };
            assert_eq!(row.get::<_,&str>(2),state);
            assert_eq!(row.get::<_,i32>(3),attempts);
            assert_eq!(row.get::<_,Option<&str>>(4),(state=="claimed").then_some("other"));
            assert_eq!(row.get::<_,Option<bool>>(5),matches!(state,"claimed"|"failed").then_some(true));
            assert_eq!(row.get::<_,Option<&str>>(6),error);
            assert_eq!(row.get::<_,bool>(7),state=="completed");
        }
        let outbox=owner.query_one("SELECT state,attempts,last_error,completed_at IS NULL FROM mailbox_lifecycle_outbox WHERE dedupe_key='mbox4-lifecycle'",&[]).await?;
        assert_eq!(outbox.get::<_,&str>(0),"failed");
        assert_eq!(outbox.get::<_,i32>(1),1);
        assert_eq!(outbox.get::<_,&str>(2),NO_DISPATCHER);
        assert!(outbox.get::<_,bool>(3));
        let delegate=owner.query_one("SELECT mailbox_id,user_id,permission FROM mailbox_delegates WHERE mailbox_id IN ($1,$2)",&[&a.mailbox,&b.mailbox]).await?;
        assert_eq!(delegate.get::<_,i64>(0),b.mailbox);
        assert_eq!(delegate.get::<_,i64>(1),a.user);
        assert_eq!(delegate.get::<_,&str>(2),"read");
        let audit_row=owner.query_one(audit_sql,&[&audit]).await?;
        assert_eq!(audit_row.get::<_,&str>(0),"revoke_user_sessions");
        assert_eq!(audit_row.get::<_,&str>(1),"user");
        assert_eq!(audit_row.get::<_,i64>(2),a.user);
        let revocation=owner.query_one("SELECT user_id,scope,reason,to_jsonb(not_before)::text,to_jsonb(expires_at)::text FROM session_revocations WHERE user_id IN ($1,$2)",&[&a.user,&b.user]).await?;
        assert_eq!(revocation.get::<_,i64>(0),a.user);
        assert_eq!(revocation.get::<_,&str>(1),"all");
        assert_eq!(revocation.get::<_,&str>(2),"mailbox_lifecycle.suspend");
        let notices=parse_notices(notice.drain(&owner).await?);
        assert_eq!(notices,[1,5,6].map(|i|json!({"operation_id":format!("29510000-0000-4000-8000-{i:012}"),"action":"suspend","mailbox_id":a.mailbox})));
        let revs=parse_notices(revocations.drain(&owner).await?);
        let time=|i:usize|serde_json::from_str::<Value>(revocation.get(i+3)).unwrap();
        assert_eq!(revs,[json!({"user_id":a.user,"scope":"all","jti":null,"family_id":null,"not_before":time(0),"expires_at":time(1)})]);
        Ok(())
    }.await;
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle_operations WHERE actor_user_id=$1",
            &[&a.user],
        )
        .await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit}; COMMIT;")).await?;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_work_metric_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-work-metric") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-metric").await?;
    let result = async {
        owner.batch_execute(&format!("INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,actor_display_snapshot,before_state,after_state,reason,occurred_at) VALUES ('29500000-0000-4000-8000-000000000001',{},'metric-thread',1,'completed',{},'Actor','{{}}','{{}}','worker test','2026-01-02T12:00:00Z'); INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload) VALUES ('29500000-0000-4000-8000-000000000001','metric','mbox4-metric','{{}}')", a.mailbox, a.user)).await?;
        let metrics="SELECT conversation_count,completed_count,actor_cohort_count FROM mail_work_metric_daily WHERE mailbox_id=$1";
        let pending=work(&owner,a.mailbox).await?;
        assert_eq!(pending.len(),1);
        pending[0].check("pending",0,None,None);
        assert!(owner.query(metrics,&[&a.mailbox]).await?.is_empty());
        MailWork::new(worker_db(&db)?).tick().await;
        let after=work(&owner,a.mailbox).await?;
        assert_eq!(after.len(),1);
        assert_eq!(after[0].id,pending[0].id);
        assert_eq!(after[0].consumer,"metric");
        assert_eq!(after[0].key,"mbox4-metric");
        after[0].projected();
        let row=owner.query_one(metrics,&[&a.mailbox]).await?;
        assert_eq!([0,1,2].map(|i|row.get::<_,i32>(i)),[1,1,1]);
        Ok(())
    }.await;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_work_scan_and_digest_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-work-scan-digest") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-scan").await?;
    let mut tag = db.listen(&format!("tag:{}", a.mailbox)).await?;
    let mut notice = db.listen(&format!("mailwork:{}", a.user)).await?;
    let result = async {
        owner.batch_execute(&format!("
        INSERT INTO mail_thread_work(mailbox_id,thread_id,status,assignee_user_id,due_at,first_activity_at) VALUES ({},'due-thread','owned',{},'2000-01-01','1999-01-01');
        INSERT INTO mail_work_notification_preferences(mailbox_id,user_id,category,delivery) VALUES ({},{},'assignment','digest');
        INSERT INTO mail_work_digest_ledger(mailbox_id,user_id,category,window_start,dedupe_key,deliver_after) VALUES ({},{},'assignment','2000-01-01','mbox4-due-digest','2000-01-02');", a.mailbox,a.user,a.mailbox,a.user,a.mailbox,a.user)).await?;
        tick_twice(&db).await?;
        let summary=owner.query_one("SELECT thread_id,generation::bigint,sla_breached_at IS NOT NULL,last_event_id::text,(SELECT jmap_mailwork_state::bigint FROM mailboxes WHERE id=$1) FROM mail_thread_work WHERE mailbox_id=$1",&[&a.mailbox]).await?;
        let event=summary.get::<_,&str>(3);
        assert_eq!(summary.get::<_,&str>(0),"due-thread");
        assert_eq!(summary.get::<_,i64>(1),2);
        assert!(summary.get::<_,bool>(2));
        assert_eq!(summary.get::<_,i64>(4),1);
        let rows=work(&owner,a.mailbox).await?;
        assert_eq!(rows.len(),4);
        for (row,kind) in rows.iter().zip(["digest","metric","push","webhook"]){
            assert_eq!(row.key,format!("{event}:{kind}"));
            assert_eq!(row.event,event);
            assert_eq!(row.consumer,kind);
            match kind {
                "metric"=>row.projected(),
                "webhook"=>row.check("pending",2,Some(WORK_DISPATCHER),None),
                _=>row.check("completed",1,None,Some(json!({"outboxId":row.id.to_string(),"eventId":event,
                    "delivered":0,"queued":u32::from(kind=="digest"),"suppressed":u32::from(kind=="push"),"replayed":false}))),
            }
        }
        let deliveries=owner.query("SELECT category,channel,outcome,why,user_id FROM mail_work_notification_deliveries WHERE event_id=$1::text::uuid ORDER BY channel",&[&event]).await?;
        assert_eq!(deliveries.len(),2);
        for (row,expected) in deliveries.iter().zip([["digest","queued","digest_preference"],["realtime","suppressed","preference_digest"]]){
            assert_eq!(row.get::<_,&str>(0),"breach");
            assert_eq!([1,2,3].map(|i|row.get::<_,&str>(i)),expected);
            assert_eq!(row.get::<_,i64>(4),a.user);
        }
        let ledger=owner.query("SELECT category,user_id,delivered_at IS NOT NULL FROM mail_work_digest_ledger WHERE mailbox_id=$1 ORDER BY category",&[&a.mailbox]).await?;
        assert_eq!(ledger.len(),2);
        for (row,category) in ledger.iter().zip(["assignment","breach"]){
            assert_eq!(row.get::<_,&str>(0),category);
            assert_eq!(row.get::<_,i64>(1),a.user);
            assert_eq!(row.get::<_,bool>(2),category=="assignment");
        }
        let metrics=owner.query_one("SELECT conversation_count,breached_count,actor_cohort_count FROM mail_work_metric_daily WHERE mailbox_id=$1",&[&a.mailbox]).await?;
        assert_eq!([0,1,2].map(|i|metrics.get::<_,i32>(i)),[1,1,0]);
        let expected=json!({"type":"mailWorkDailyReset","why":"scheduled_digest","mailboxId":a.mailbox.to_string(),
            "reasons":{"assignment":1},"counts":{"breached":1,"mine":1,"dueSoon":0,"priorityUnread":0,"unassigned":0}});
        assert_eq!(parse_notices(notice.drain(&owner).await?),[expected]);
        assert_eq!(parse_notices(tag.drain(&owner).await?),[work_tag(a.mailbox,"due-thread",1)]);
        Ok(())
    }.await;
    owner
        .execute(
            "DELETE FROM mail_work_digest_ledger WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute("DELETE FROM tasks WHERE mailbox_id=$1", &[&a.mailbox])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_work_internal_actions_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-work-internal") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-actions").await?;
    let audit_base: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let shared:i64=owner.query_one("INSERT INTO mailboxes(domain_id,email,display_name,type) VALUES ($1,'shared-'||$1::bigint::text||'@mbox4.test','Shared','personal') RETURNING id",&[&a.domain]).await?.get(0);
    let channel:i64=owner.query_one("INSERT INTO chat_channels(kind,name,created_by) VALUES ('channel','mbox4-actions',$1) RETURNING id",&[&a.user]).await?.get(0);
    let space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces(name,owner_user_id) VALUES ('mbox4-actions',$1) RETURNING id",
            &[&a.user],
        )
        .await?
        .get(0);
    owner.execute("INSERT INTO drive_space_members(space_id,user_id,role,granted_by) VALUES ($1,$2,'manager',$2)",&[&space,&a.user]).await?;
    let node:i64=owner.query_one("INSERT INTO drive_nodes(space_id,kind,name,created_by) VALUES ($1,'folder','target',$2) RETURNING id",&[&space,&a.user]).await?.get(0);
    let mut tag = db.listen(&format!("tag:{shared}")).await?;
    let result=async {
        owner.batch_execute(&format!("INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by) VALUES ({shared},{},'full_access',{}); INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES ({channel},{},'owner'); INSERT INTO messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,subject) VALUES ({shared},1,'mbox4-action-source','a@x.test','actions','inline',1,'Internal & <sample>'); INSERT INTO mail_thread_work(mailbox_id,thread_id) VALUES ({shared},'actions');",a.user,a.user,a.user)).await?;
        for (i,kind,target,authorized) in [(1,"task",None,true),(2,"chat",Some(channel),true),(3,"drive",Some(node),true),(4,"task",None,false),(5,"chat",Some(channel),false),(6,"drive",Some(node),false)] {
            let event=format!("29500000-0000-4000-8000-{i:012}");
            owner.execute("INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,actor_display_snapshot,before_state,after_state,reason) VALUES ($1::text::uuid,$2,'actions',1,'action_requested',$3,'Actor','{}','{}','worker test')",&[&event,&shared,&a.user]).await?;
            let payload=json!({"actorUserId":if authorized {Some(a.user.to_string())} else {None},"targetId":target.map(|id|id.to_string())}).to_string();
            owner.execute("INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload) VALUES ($1::text::uuid,$2,$3,$4::text::jsonb)",&[&event,&kind,&format!("mbox4-action-{i}"),&payload]).await?;
        }
        tick_twice(&db).await?;
        let rows=work(&owner,shared).await?;
        assert_eq!(rows.len(),6);
        let task=owner.query_one("SELECT id,title,to_jsonb(categories)::text,status FROM tasks WHERE mailbox_id=$1",&[&a.mailbox]).await?;
        assert_eq!(task.get::<_,&str>(1),"Internal & <sample>");
        assert_eq!(serde_json::from_str::<Value>(task.get(2))?,json!(["shared-mail"]));
        assert_eq!(task.get::<_,&str>(3),"needs-action");
        let chat=owner.query_one("SELECT id,body,msg_type FROM chat_messages WHERE channel_id=$1",&[&channel]).await?;
        assert_eq!(chat.get::<_,&str>(1),format!("Shared mailbox work: /inbox?accountId={shared}&threadId=actions"));
        assert_eq!(chat.get::<_,&str>(2),"text");
        let links=owner.query("SELECT action_kind,target_id,result_id,event_id::text,created_by FROM mail_work_action_links WHERE mailbox_id=$1 ORDER BY event_id",&[&shared]).await?;
        assert_eq!(links.len(),3);
        let kinds=["task","chat","drive"];
        for (i,row) in rows.iter().enumerate(){
            let kind=kinds[i%3];
            assert_eq!(row.consumer,kind);
            assert_eq!(row.key,format!("mbox4-action-{}",i+1));
            assert_eq!(row.event,format!("29500000-0000-4000-8000-{:012}",i+1));
            if i>=3 {
                row.check("pending",2,Some("ERROR: mail-work internal action authority is unavailable (SQLSTATE BZ005)"),None);
                continue;
            }
            let link=&links[i];
            let target=[None,Some(channel),Some(node)][i];
            let dest=[task.get::<_,i64>(0),chat.get::<_,i64>(0),node][i];
            assert_eq!(link.get::<_,&str>(0),kind);
            assert_eq!(link.get::<_,Option<i64>>(1),target);
            assert_eq!(link.get::<_,i64>(2),dest);
            assert_eq!(link.get::<_,&str>(3),row.event);
            assert_eq!(link.get::<_,i64>(4),a.user);
            let completion=owner.query_one("SELECT id::text FROM mail_thread_work_events WHERE mailbox_id=$1 AND thread_id='actions' AND event_type='action_completed' AND after_state->>'actionKind'=$2",&[&shared,&kind]).await?;
            row.check("completed",1,None,Some(json!({"actionKind":kind,"eventId":row.event,"outboxId":row.id.to_string(),
                "completionEventId":completion.get::<_,&str>(0),"targetId":target.map(|id|id.to_string()),
                "resultId":dest.to_string(),"outcome":"completed","replayed":false})));
        }
        let state=owner.query_one("SELECT generation::bigint,(SELECT jmap_mailwork_state::bigint FROM mailboxes WHERE id=$1) FROM mail_thread_work WHERE mailbox_id=$1",&[&shared]).await?;
        assert_eq!(state.get::<_,i64>(0),4);
        assert_eq!(state.get::<_,i64>(1),3);
        assert!(owner.query("SELECT id FROM admin_audit_log WHERE id>$1",&[&audit_base]).await?.is_empty());
        assert_eq!(parse_notices(tag.drain(&owner).await?),[1,2,3].map(|state|work_tag(shared,"actions",state)));
        Ok(())
    }.await;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_base}; COMMIT;")).await?;
    owner
        .execute("DELETE FROM chat_channels WHERE id=$1", &[&channel])
        .await?;
    owner
        .execute("DELETE FROM drive_nodes WHERE id=$1", &[&node])
        .await?;
    owner
        .execute(
            "DELETE FROM drive_space_members WHERE space_id=$1",
            &[&space],
        )
        .await?;
    owner
        .execute("DELETE FROM drive_spaces WHERE id=$1", &[&space])
        .await?;
    owner
        .execute("DELETE FROM messages WHERE mailbox_id=$1", &[&shared])
        .await?;
    owner
        .execute("DELETE FROM mailboxes WHERE id=$1", &[&shared])
        .await?;
    owner
        .execute("DELETE FROM tasks WHERE mailbox_id=$1", &[&a.mailbox])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_purges_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mailbox-lifecycle-purges") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-purge").await?;
    let b = fixture::account(&owner, "mbox4-purge-approver").await?;
    let mut boxes = Vec::new();
    let result=async {
        for i in 1i32..=7 {
            let mailbox:i64=owner.query_one("INSERT INTO mailboxes(domain_id,email,display_name,type,litigation_hold) VALUES ($1,'purge-'||$2::int::text||'-'||$1::bigint::text||'@mbox4.test','Purge','personal',$3) RETURNING id",&[&a.domain,&i,&(i==2)]).await?.get(0);
            boxes.push(mailbox);
            owner.execute("UPDATE mailbox_lifecycle SET access_state='detached',delivery_state='rejecting',binding_state='retained',generation=2,retained_at=now()-interval '2 days',retention_until=now()-interval '1 day' WHERE mailbox_id=$1",&[&mailbox]).await?;
            let request=format!("29520000-0000-4000-8000-{i:012}");
            owner.execute("INSERT INTO mailbox_purge_requests(id,mailbox_id,operation_id,execute_operation_id,lifecycle_generation,preview_digest,requested_by,eligible_at,state,approved_by,reason) VALUES ($1::text::uuid,$2,$1::text::uuid,('29521000-0000-4000-8000-'||lpad($3::int::text,12,'0'))::uuid,1,repeat('a',64),$4,now()-interval '1 day','approved',$5,'mbox4 purge')",&[&request,&mailbox,&i,&a.user,&b.user]).await?;
            match i {
                3=>{owner.execute("UPDATE mailbox_lifecycle SET generation=3 WHERE mailbox_id=$1",&[&mailbox]).await?;}
                4=>{owner.execute("UPDATE mailbox_purge_requests SET eligible_at=now()+interval '1 day' WHERE id=$1::text::uuid",&[&request]).await?;}
                5=>{owner.execute("UPDATE mailbox_purge_requests SET state='claimed',claimed_by='other',attempts=1,lease_until=now()+interval '1 hour' WHERE id=$1::text::uuid",&[&request]).await?;}
                6=>{owner.execute("UPDATE mailbox_purge_requests SET attempts=20 WHERE id=$1::text::uuid",&[&request]).await?;}
                7=>{owner.execute("UPDATE mailbox_purge_requests SET state='failed',claimed_by='expired',attempts=2,lease_until=now()-interval '1 hour' WHERE id=$1::text::uuid",&[&request]).await?;}
                _=>{}
            }
        }
        let audit:i64=owner.query_one("SELECT coalesce(max(id),0) FROM admin_audit_log",&[]).await?.get(0);
        MailboxLifecycle::new(worker_db(&db)?).tick().await;
        let purges=owner.query("SELECT id::text,mailbox_id,state,attempts,claimed_by,lease_until>now(),blocker_snapshot::text FROM mailbox_purge_requests WHERE requested_by=$1 ORDER BY id",&[&a.user]).await?;
        assert_eq!(purges.len(),boxes.len());
        for (index,(row,mailbox)) in purges.iter().zip(&boxes).enumerate(){
            let n=index+1;
            assert_eq!(row.get::<_,&str>(0),format!("29520000-0000-4000-8000-{n:012}"));
            assert_eq!(row.get::<_,i64>(1),*mailbox);
            let (state,attempts)=match n{
                1=>("completed",2),
                2=>("blocked",1),
                3=>("failed",1),
                4=>("approved",0),
                5=>("claimed",1),
                6=>("approved",20),
                7=>("completed",4),
                _=>unreachable!(),
            };
            assert_eq!(row.get::<_,&str>(2),state);
            assert_eq!(row.get::<_,i32>(3),attempts);
            assert_eq!(row.get::<_,Option<&str>>(4),(n==5).then_some("other"));
            assert_eq!(row.get::<_,Option<bool>>(5),matches!(n,3|5).then_some(true));
            let blockers=serde_json::from_str::<Value>(row.get(6))?;
            match n {
                2=>assert_eq!(blockers,json!([{"count":1,"domain":"core","kind":"legal_hold","until":null}])),
                3=>assert_eq!(blockers,json!([{"code":"transient_failure","detail":"ERROR: purge lifecycle generation is stale (SQLSTATE BZ304)","domain":"worker"}])),
                _=>assert_eq!(blockers,json!([])),
            }
            let live=owner.query_opt("SELECT email,EXISTS(SELECT 1 FROM mailbox_lifecycle WHERE mailbox_id=$1) FROM mailboxes WHERE id=$1",&[mailbox]).await?;
            if state=="completed" {assert!(live.is_none());}
            else {
                let live=live.expect("retained mailbox");
                assert_eq!(live.get::<_,&str>(0),format!("purge-{n}-{}@mbox4.test",a.domain));
                assert!(live.get::<_,bool>(1));
            }
        }
        let tombstones=owner.query("SELECT mailbox_id,purge_request_id::text,message_count::bigint,blob_count::bigint,evidence_digest FROM mailbox_tombstones WHERE purged_by=$1 ORDER BY purge_request_id",&[&a.user]).await?;
        let operations=owner.query("SELECT operation_id::text,action,result::text FROM mailbox_lifecycle_operations WHERE actor_user_id=$1 ORDER BY operation_id",&[&a.user]).await?;
        let effects=owner.query("SELECT operation_id::text,effect_kind,state,attempts FROM mailbox_lifecycle_effects WHERE operation_id IN (SELECT operation_id FROM mailbox_lifecycle_operations WHERE actor_user_id=$1) ORDER BY operation_id",&[&a.user]).await?;
        let audits=owner.query("SELECT action,target_type,target_id FROM admin_audit_log WHERE id>$1 ORDER BY id",&[&audit]).await?;
        assert_eq!([tombstones.len(),operations.len(),effects.len(),audits.len()],[2;4]);
        for (i,n) in [1,7].into_iter().enumerate(){
            let mailbox=boxes[n-1];
            let request=format!("29520000-0000-4000-8000-{n:012}");
            let execute=format!("29521000-0000-4000-8000-{n:012}");
            let tomb=&tombstones[i];
            assert_eq!(tomb.get::<_,i64>(0),mailbox);
            assert_eq!(tomb.get::<_,&str>(1),request);
            assert_eq!(tomb.get::<_,i64>(2),0);
            assert_eq!(tomb.get::<_,i64>(3),0);
            let digest=tomb.get::<_,&str>(4);
            assert_eq!(digest.len(),64);
            assert!(digest.bytes().all(|b|b.is_ascii_hexdigit()));
            assert_eq!(operations[i].get::<_,&str>(0),execute);
            assert_eq!(operations[i].get::<_,&str>(1),"purge_execute");
            let result=serde_json::from_str::<Value>(operations[i].get(2))?;
            assert_eq!(result,json!({"mailboxId":mailbox.to_string(),"evidenceDigest":digest,"purgeRequestId":request,"state":"completed","messageCount":0,"blobCount":0,"replayed":false}));
            assert_eq!(effects[i].get::<_,&str>(0),execute);
            assert_eq!(effects[i].get::<_,&str>(1),"lifecycle_webhook");
            assert_eq!(effects[i].get::<_,&str>(2),"pending");
            assert_eq!(effects[i].get::<_,i32>(3),0);
            assert_eq!(audits[i].get::<_,&str>(0),"mailbox_purged");
            assert_eq!(audits[i].get::<_,&str>(1),"mailbox");
            assert_eq!(audits[i].get::<_,i64>(2),mailbox);
        }
        Ok(())
    }.await;
    owner
        .execute(
            "DELETE FROM mailbox_tombstones WHERE purged_by=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mailbox_purge_requests WHERE requested_by=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle_operations WHERE actor_user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle WHERE mailbox_id=ANY($1)",
            &[&boxes],
        )
        .await?;
    owner
        .execute("DELETE FROM mailboxes WHERE id=ANY($1)", &[&boxes])
        .await?;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_media_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    for mode in ["success", "not-found", "error"] {
        lifecycle_media(mode).await?;
    }
    Ok(())
}
async fn lifecycle_media(mode: &str) -> Result<(), BoxError> {
    let name = format!("mailbox-lifecycle-media-{mode}");
    let Some(db) = Db::for_case(&name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-media").await?;
    let fake = meet_peripherals::Fake::start().await;
    match mode {
        "not-found" | "not-found-horizon" => fake.fail(Some("RemoveParticipant")),
        "error" => fake.fail_with("RemoveParticipant", 403, "permission_denied"),
        "malformed" => fake.fail_with("RemoveParticipant", 200, "malformed"),
        _ => {}
    }
    let result=async {
        let op="29530000-0000-4000-8000-000000000001";
        owner.execute("INSERT INTO mailbox_lifecycle_operations(operation_id,mailbox_id,action,actor_user_id,expected_generation,request_digest,before_digest,after_digest,result) VALUES ($1::text::uuid,$2,'suspend',$3,1,repeat('a',64),repeat('b',64),repeat('c',64),'{}')",&[&op,&a.mailbox,&a.user]).await?;
        owner.execute("INSERT INTO mailbox_lifecycle_effects(operation_id,mailbox_id,effect_kind) VALUES ($1::text::uuid,$2,'evict_media')",&[&op,&a.mailbox]).await?;
        owner.execute("INSERT INTO mailbox_lifecycle_effect_targets(operation_id,room_name,identity,evict_until,completed_at) VALUES ($1::text::uuid,'a-room','u:one',NULL,NULL),($1::text::uuid,'z-room','u:two','2000-01-01',NULL),($1::text::uuid,'completed-room','u:gone',NULL,now())",&[&op]).await?;
        if mode=="complete-fault" {owner.batch_execute("CREATE OR REPLACE FUNCTION mbox4_refuse_complete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state='completed' AND NEW.effect_kind='evict_media' THEN RAISE EXCEPTION 'mbox4 completion refused' USING ERRCODE='55000'; END IF; RETURN NEW; END $$; CREATE TRIGGER mbox4_refuse_complete BEFORE UPDATE ON mailbox_lifecycle_effects FOR EACH ROW EXECUTE FUNCTION mbox4_refuse_complete();").await?;}
        // Bound without listen: refuses TCP while preventing ephemeral port reuse.
        let refused=tokio::net::TcpSocket::new_v4()?;
        refused.bind("127.0.0.1:0".parse()?)?;
        let addr=if mode=="transport" {refused.local_addr()?}else{fake.addr};
        let url=format!("http://{addr}");
            if mode.contains("horizon") {owner.execute("UPDATE mailbox_lifecycle_effect_targets SET evict_until=now()+interval '2 seconds' WHERE operation_id=$1::text::uuid AND room_name='a-room'",&[&op]).await?;}
            MailboxLifecycle::new(worker_db(&db)?).with_media(&url,meet_peripherals::KEY,meet_peripherals::SECRET).tick().await;
        let row=owner.query_one("SELECT state,attempts,last_error,completed_at IS NOT NULL FROM mailbox_lifecycle_effects WHERE mailbox_id=$1",&[&a.mailbox]).await?;
        let fail=matches!(mode,"error"|"malformed"|"transport");
        let status=if fail{"failed"}else if mode=="complete-fault"{"claimed"}else{"completed"};
        assert_eq!(row.get::<_,&str>(0),status,"{mode}");
        assert_eq!(row.get::<_,i32>(1),1);
        assert_eq!(row.get::<_,bool>(3),status=="completed");
        let error=row.get::<_,Option<&str>>(2);
        match mode {
            "error"=>assert_eq!(error,Some("twirp error permission_denied: injected")),
            "malformed"=>{
                let error=error.unwrap();
                assert!(error.contains("unmarshal proto response")&&error.contains("invalid wire-format data"),"{error}");
            }
            "transport"=>{
                let error=error.unwrap();
                assert!(error.contains("RemoveParticipant") && error.contains(&addr.to_string()) && error.contains("connection refused"),"{error}");
            }
            _=>assert_eq!(error,None),
        }
        let targets=owner.query("SELECT room_name,identity,completed_at IS NOT NULL FROM mailbox_lifecycle_effect_targets WHERE operation_id=$1::text::uuid ORDER BY room_name",&[&op]).await?;
        let seeded=[("a-room","u:one"),("completed-room","u:gone"),("z-room","u:two")];
        assert_eq!(targets.len(),seeded.len());
        for (row,(room,user)) in targets.iter().zip(seeded){
            assert_eq!(row.get::<_,&str>(0),room);
            assert_eq!(row.get::<_,&str>(1),user);
            assert_eq!(row.get::<_,bool>(2),room=="completed-room"||!fail);
        }
        let mut calls=Vec::new();
        if mode!="transport" {calls.push(seeded[0]);}
        if mode.contains("horizon"){calls.push(seeded[0]);}
        if !fail {calls.push(seeded[2]);}
        let actual=fake.drain();
        assert_eq!(actual.len(),calls.len(),"{mode}");
        for (call,(room,user)) in actual.iter().zip(calls){
            assert_eq!(call,&json!({"body":{"room":room,"identity":user},"grant":{"room":room,"roomAdmin":true},"service":"livekit.RoomService","method":"RemoveParticipant"}));
        }
        Ok(())
    }.await;
    if mode == "complete-fault" {
        owner.batch_execute("DROP TRIGGER IF EXISTS mbox4_refuse_complete ON mailbox_lifecycle_effects; DROP FUNCTION IF EXISTS mbox4_refuse_complete();").await?;
    }
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle_operations WHERE actor_user_id=$1",
            &[&a.user],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_media_horizon_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    for mode in ["horizon", "not-found-horizon"] {
        lifecycle_media(mode).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_completion_fault_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    lifecycle_media("complete-fault").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_media_transport_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    lifecycle_media("transport").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_work_retry_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-work-retry") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-retry").await?;
    let result=async {
        let event="29540000-0000-4000-8000-000000000001";
        owner.execute("INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,actor_display_snapshot,before_state,after_state,reason,occurred_at) VALUES ($1::text::uuid,$2,'retry',1,'completed',$3,'Actor','{}','{}','worker test','2026-01-02T12:00:00Z')",&[&event,&a.mailbox,&a.user]).await?;
        for (i,attempts) in [(1i32,0i32),(2,9),(3,99),(4,1),(5,1)] {
            let key=format!("mbox4-retry-{i}");
            owner.execute("INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload,attempts) VALUES ($1::text::uuid,'webhook',$2,'{\"eventType\":\"completed\"}',$3)",&[&event,&key,&attempts]).await?;
            if i==4 || i==5 {owner.execute("UPDATE mail_work_outbox SET state='claimed',lease_until=now()+CASE WHEN $2 THEN interval '1 hour' ELSE interval '-1 hour' END WHERE dedupe_key=$1",&[&key,&(i==4)]).await?;}
        }
        tick_twice(&db).await?;
        let rows=work(&owner,a.mailbox).await?;
        assert_eq!(rows.len(),5);
        for (row,index) in rows.iter().zip(1..=5){
            assert_eq!(row.key,format!("mbox4-retry-{index}"));
            assert_eq!(row.event,event);
            assert_eq!(row.consumer,"webhook");
            match index{
                1=>row.check("pending",2,Some(WORK_DISPATCHER),None),
                2=>row.check("failed",10,Some(WORK_DISPATCHER),None),
                3=>row.check("failed",100,Some(WORK_DISPATCHER),None),
                4=>row.check("claimed",1,None,None),
                5=>row.check("pending",3,Some(WORK_DISPATCHER),None),
                _=>unreachable!(),
            }
        }
        Ok(())
    }.await;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_workers_empty_webhook_dispatcher_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-workers-empty-webhooks") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-empty-webhooks").await?;
    let result=async {
        owner.execute("INSERT INTO webhook_subscriptions(user_id,url,secret,event_types,scope) VALUES ($1,'http://127.0.0.1:1','test-secret-only','[\"message.received\"]','organization'),($1,'http://127.0.0.1:1','test-secret-only','[\"mailwork.completed\",\"mailbox.suspended\"]','self')",&[&a.user]).await?;
        let event="29550000-0000-4000-8000-000000000001";
        owner.execute("INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,actor_display_snapshot,before_state,after_state,reason,occurred_at) VALUES ($1::text::uuid,$2,'webhooks',1,'completed',$3,'Actor','{}','{}','worker test','2026-01-02T12:00:00Z')",&[&event,&a.mailbox,&a.user]).await?;
        for (i,kind) in ["claimed","assigned","reassigned","handed_off","completed","sla_breached","unapproved"].iter().enumerate() {
            let payload=json!({"eventType":kind,"mailboxId":a.mailbox,"threadId":"webhooks","generation":1}).to_string();
            owner.execute("INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload) VALUES ($1::text::uuid,'webhook',$2,$3::text::jsonb)",&[&event,&format!("mbox4-empty-{i}"),&payload]).await?;
        }
        let op="29551000-0000-4000-8000-000000000001";
        owner.execute("INSERT INTO mailbox_lifecycle_operations(operation_id,mailbox_id,action,actor_user_id,expected_generation,request_digest,before_digest,after_digest,result) VALUES ($1::text::uuid,$2,'suspend',$3,1,repeat('a',64),repeat('b',64),repeat('c',64),'{}')",&[&op,&a.mailbox,&a.user]).await?;
        owner.execute("INSERT INTO mailbox_lifecycle_effects(operation_id,mailbox_id,effect_kind) VALUES ($1::text::uuid,$2,'lifecycle_webhook')",&[&op,&a.mailbox]).await?;
        owner.execute("INSERT INTO mailbox_lifecycle_outbox(operation_id,event_kind,dedupe_key,payload) VALUES ($1::text::uuid,'mailbox.suspended','mbox4-empty-lifecycle','{\"safe\":true}')",&[&op]).await?;
        dispatch(&db).await?;
        let rows=work(&owner,a.mailbox).await?;
        assert_eq!(rows.len(),7);
        for (i,row) in rows.iter().enumerate(){
            assert_eq!(row.event,event);
            assert_eq!(row.key,format!("mbox4-empty-{i}"));
            row.webhook(i<6);
        }
        lifecycle_attempts(&owner,a.mailbox,&[(op.to_owned(),true)]).await?;
        assert!(owner.query("SELECT id FROM webhook_deliveries",&[]).await?.is_empty());
        Ok(())
    }.await;
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle_operations WHERE actor_user_id=$1",
            &[&a.user],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_lifecycle_media_malformed_response_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    lifecycle_media("malformed").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_workers_webhook_delivery_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mail-workers-webhook-delivery") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox4-webhook-delivery").await?;
    let seen: Seen = Seen::default();
    let hook = hooks::receiver(seen.clone()).await;
    let result = async {
        hooks::clear(&owner).await?;
        let all = r#"["mailwork.claimed","mailwork.assigned","mailwork.handed_off","mailwork.completed","mailwork.sla_breached","mailbox.suspended","mailbox.resumed","mailbox.detached","mailbox.reconnected","mailbox.purge_scheduled","mailbox.purge_cancelled","mailbox.purged"]"#;
        for (path, scope, active, types) in [
            ("/all", "organization", true, all),
            ("/completed", "organization", true, r#"["mailwork.completed"]"#),
            ("/self", "self", true, all),
            ("/inactive", "organization", false, all),
        ] {
            hooks::subscribe(&owner, a.user, hook, path, types, scope, active).await?;
        }
        let kinds = [
            json!({"eventType":"claimed","mailboxId":a.mailbox,"threadId":"t<b>&\u{e9}","generation":1}),
            json!({"eventType":"assigned","mailboxId":a.mailbox,"threadId":"t1","generation":2.5}),
            json!({"eventType":"reassigned","mailboxId":a.mailbox,"threadId":"t2","generation":12345678901234567890u64}),
            json!({"eventType":"handed_off","mailboxId":a.mailbox,"threadId":"t3","secret":"must-not-leak"}),
            json!({"eventType":"completed","mailboxId":a.mailbox,"threadId":"t4","generation":0.0000001}),
            json!({"eventType":"sla_breached","mailboxId":a.mailbox,"threadId":null,"generation":3}),
            json!({"eventType":"unapproved","mailboxId":a.mailbox,"threadId":"t6","generation":1}),
            json!({"mailboxId":a.mailbox,"threadId":"t7"}),
        ];
        for (i, payload) in kinds.iter().enumerate() {
            let event = format!("29590000-0000-4000-8000-{:012}", i + 1);
            owner.execute("INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,actor_display_snapshot,before_state,after_state,reason,occurred_at) VALUES ($1::text::uuid,$2,$3,1,'completed',$4,'Actor','{}','{}','worker test','2026-01-02T12:00:00Z')",&[&event,&a.mailbox,&format!("wh{i}"),&a.user]).await?;
            owner.execute("INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload) VALUES ($1::text::uuid,'webhook',$2,$3::text::jsonb)",&[&event,&format!("mbox-wh-{i}"),&payload.to_string()]).await?;
        }
        let lifecycle = [
            ("suspend", "mailbox.suspended", Some(r#"{"mailboxId":"1","generation":"1","event":"mailbox.suspended"}"#), "2026-01-02T12:00:00.123456Z"),
            ("resume", "mailbox.resumed", Some(r#"{"z":"<tag> & \u00fcn\u00ef","mailboxId":"1","generation":"2","event":"mailbox.resumed"}"#), "2026-01-02T12:00:00Z"),
            ("detach_retain", "mailbox.detached", Some(r#"{"mailboxId":"1","generation":"3","event":"mailbox.detached"}"#), "2026-01-02T12:00:00.5+02:00"),
            ("reconnect", "mailbox.reconnected", None, "2026-01-02T12:00:00Z"),
            ("purge_execute", "mailbox.purged", Some(r#"{"a":{"b":[1,2.5,"x"],"aa":null},"event":"mailbox.purged"}"#), "2026-12-31T23:59:59.000001Z"),
        ];
        for (i, (action, kind, payload, created)) in lifecycle.iter().enumerate() {
            let op = format!("29591000-0000-4000-8000-{:012}", i + 1);
            let generation = i as i64 + 1;
            owner.execute("INSERT INTO mailbox_lifecycle_operations(operation_id,mailbox_id,action,actor_user_id,expected_generation,request_digest,before_digest,after_digest,result) VALUES ($1::text::uuid,$2,$3,$4,$5,repeat('a',64),repeat('b',64),repeat('c',64),'{}')",&[&op,&a.mailbox,action,&a.user,&generation]).await?;
            owner.execute("INSERT INTO mailbox_lifecycle_effects(operation_id,mailbox_id,effect_kind) VALUES ($1::text::uuid,$2,'lifecycle_webhook')",&[&op,&a.mailbox]).await?;
            if let Some(payload) = payload {
                owner.execute("INSERT INTO mailbox_lifecycle_outbox(operation_id,event_kind,dedupe_key,payload,created_at) VALUES ($1::text::uuid,$2,$3,$4::text::jsonb,$5::text::timestamptz)",&[&op,kind,&format!("mbox-wh-lc-{i}"),payload,created]).await?;
            }
        }
        dispatch(&db).await?;
        let operations:Vec<_>=lifecycle.iter().enumerate().map(|(i,(_,_,data,_))|
            (format!("29591000-0000-4000-8000-{:012}",i+1),data.is_some())).collect();
        lifecycle_attempts(&owner,a.mailbox,&operations).await?;
        let rows=work(&owner,a.mailbox).await?;
        assert_eq!(rows.len(),kinds.len());
        let approved=["mailwork.claimed","mailwork.assigned","mailwork.assigned","mailwork.handed_off","mailwork.completed","mailwork.sla_breached"];
        let mut events=Vec::new();
        for (i,(row,payload)) in rows.iter().zip(&kinds).enumerate(){
            let event=format!("29590000-0000-4000-8000-{:012}",i+1);
            assert_eq!(row.key,format!("mbox-wh-{i}"));
            assert_eq!(row.event,event);
            row.webhook(i<approved.len());
            if let Some(&kind)=approved.get(i){
                let data=json!({"mailboxId":a.mailbox,"threadId":payload["threadId"],"eventId":event,
                    "eventType":payload["eventType"],"generation":payload["generation"]});
                let paths:&'static [&'static str]=if kind=="mailwork.completed"{&["/all","/completed"]}else{&["/all"]};
                events.push(crate::delivered::Event{id:Some(event),source:"urn:setjoin:mailwork",kind,data,paths});
            }
        }
        for ((id,_),(_,kind,data,created)) in operations.iter().zip(lifecycle){
            let Some(data)=data else{continue};
            let row=owner.query_one("SELECT request_body->>'time' FROM webhook_deliveries WHERE event_id=$1",&[id]).await?;
            assert_eq!(row.get::<_,&str>(0),created.parse::<jiff::Timestamp>()?.to_string());
            events.push(crate::delivered::Event{id:Some(id.clone()),source:"mailserver/lifecycle",kind,
                data:serde_json::from_str(data)?,paths:&["/all"]});
        }
        let full_generation=owner.query_one("SELECT request_body#>>'{data,generation}' FROM webhook_deliveries WHERE event_id='29590000-0000-4000-8000-000000000003'",&[]).await?;
        assert_eq!(full_generation.get::<_,&str>(0),"12345678901234567890","mail-work must preserve u64 generation");
        crate::delivered::check(&owner,&seen,events).await
    }.await;
    let _ = hooks::clear(&owner).await;
    owner
        .execute(
            "DELETE FROM mailbox_lifecycle_operations WHERE actor_user_id=$1",
            &[&a.user],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}
