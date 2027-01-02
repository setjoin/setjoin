//! Exchange T06. Extend the single-entry checks in sql/tests/identity_connector_pipeline.pg
//! to a partially provisioned page. Resume is a reducer call in the same transaction.
use super::{APPLY, BEGIN, FINISH};
use serde_json::{json, Value};
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_directory_sync::ldap::new_uuid;

#[tokio::test]
async fn partial_provisioning_preserves_the_committed_usn_until_finish() -> Result<(), BoxError> {
    let db = Db::for_case("exchange_t06_ad_staging").expect("requires conformance database");
    let mut conn = db.connect().await?;
    let tx = conn.transaction().await?;
    let instance = new_uuid();
    let domain = format!("{instance}.example.org");
    tx.execute(
        "INSERT INTO domains(name,is_local) VALUES($1,true)",
        &[&domain],
    )
    .await?;
    let source = tx
        .query_one(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state)
             SELECT $1,'T06 AD staging',kind,capabilities,'active' FROM identity_sources
             WHERE source_key='legacy:ad' RETURNING id,generation",
            &[&instance],
        )
        .await?;
    let id: i64 = source.get(0);
    let generation: i64 = source.get(1);
    assert!(tx
        .query_one(
            "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
            &[&id, &generation, &instance],
        )
        .await?
        .get::<_, bool>(0));

    let upsert = |subject: &str, local: &str, usn: &str| {
        json!({
            "objectKey": subject, "immutableSubject": subject,
            "payload": {
                "operation": "upsert", "email": format!("{local}@{domain}"),
                "enabled": true, "cursorValue": usn
            }
        })
    };
    let apply = async |batch: &str, subject: &str| -> Result<i64, BoxError> {
        let row = tx
            .query_one(APPLY, &[&id, &generation, &batch, &subject])
            .await?;
        assert_eq!(row.get::<_, String>(0), "applied");
        Ok(row.get(1))
    };
    let finish = async |batch: &str| -> Result<bool, BoxError> {
        Ok(tx
            .query_one(FINISH, &[&id, &generation, &batch, &instance])
            .await?
            .get(0))
    };
    let checkpoint = async || -> Result<Value, BoxError> {
        let row = tx
            .query_one(
                "SELECT jsonb_build_object(
                    'committed',s.committed_cursor,'pending',s.pending_cursor,
                    'commits',(SELECT count(*) FROM identity_link_events
                               WHERE source_id=s.id AND action='source_cursor_committed')
                 )::text FROM identity_sources s WHERE s.id=$1 AND s.generation=$2",
                &[&id, &generation],
            )
            .await?;
        Ok(serde_json::from_str(row.get::<_, &str>(0))?)
    };
    let resume = async || -> Result<Value, BoxError> {
        let row = tx
            .query_one(
                "SELECT identity_source_batch_resume($1,$2,$3::text::uuid)::text",
                &[&id, &generation, &instance],
            )
            .await?;
        Ok(serde_json::from_str(row.get::<_, &str>(0))?)
    };

    let prior = new_uuid();
    let member = new_uuid();
    let rows = json!([upsert(&member, "member", "99")]).to_string();
    assert_eq!(
        tx.query_one(BEGIN, &[&id, &generation, &prior, &"99", &rows, &instance])
            .await?
            .get::<_, i32>(0),
        1
    );
    let user = apply(&prior, &member).await?;
    assert!(finish(&prior).await?);
    assert_eq!(
        checkpoint().await?,
        json!({"committed":{"usn":"99"}, "pending":null, "commits":1})
    );

    // The first object has the page's maximum USN. Committing it on apply
    // would skip the second member on the next incremental search.
    let batch = new_uuid();
    let newcomer = new_uuid();
    let rows = json!([
        upsert(&newcomer, "newcomer", "101"),
        upsert(&member, "member", "100")
    ])
    .to_string();
    assert_eq!(
        tx.query_one(BEGIN, &[&id, &generation, &batch, &"101", &rows, &instance])
            .await?
            .get::<_, i32>(0),
        2
    );
    let pending = json!({"committed":{"usn":"99"}, "pending":{"usn":"101"}, "commits":1});
    assert_eq!(checkpoint().await?, pending);
    assert_ne!(apply(&batch, &newcomer).await?, user);
    assert_eq!(checkpoint().await?, pending);
    assert!(!finish(&batch).await?);
    assert_eq!(checkpoint().await?, pending);

    // A late finish for the older page must leave the new page pending.
    assert!(finish(&prior).await?);
    assert_eq!(checkpoint().await?, pending);
    let remaining = resume().await?;
    assert_eq!(remaining["found"].as_bool(), Some(true));
    assert_eq!(remaining["batchId"], batch);
    assert_eq!(remaining["entryCount"], 2);
    assert_eq!(remaining["objectKeys"], json!([member]));
    assert_eq!(apply(&batch, &member).await?, user);
    let drained = resume().await?;
    assert_eq!(drained["found"].as_bool(), Some(true));
    assert_eq!(drained["batchId"], batch);
    assert_eq!(drained["entryCount"], 2);
    assert_eq!(drained["objectKeys"], json!([]));
    assert_eq!(checkpoint().await?, pending);

    assert!(finish(&batch).await?);
    let completed = json!({"committed":{"usn":"101"}, "pending":null, "commits":2});
    assert_eq!(checkpoint().await?, completed);
    // A delayed receipt for the previous batch reports success for that
    // batch without moving the source back or appending another event.
    assert!(finish(&prior).await?);
    assert_eq!(checkpoint().await?, completed);
    assert_eq!(resume().await?["found"].as_bool(), Some(false));
    tx.rollback().await?;
    Ok(())
}
