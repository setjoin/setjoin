#![forbid(unsafe_code)]

use setjoin_conformance::harness::{BoxError, Db};
use setjoin_contracts::ids::Generation;
use setjoin_directory_sync::{
    ad::{client::domain_to_base_dn, AdClient, ClientConfig},
    ad_diff_planner::{
        plan_ad_diff, AdBatch, AdEntry, Change, Identity, PlanError, SetjoinAccount,
    },
    ldap_delta_cookie_guard::{ConnectorState, Denial, Guard, Live, Policy, Scope, Version},
};

#[test]
fn configured_discovery_requires_tls_and_an_immutable_subject() {
    let mut config = ClientConfig {
        host: "dc.example.org".into(),
        port: 636,
        transport: "ldaps".into(),
        base_dn: domain_to_base_dn("example.org"),
        subject_attribute: "objectGUID".into(),
        ..Default::default()
    };
    assert_eq!(config.base_dn, "DC=example,DC=org");
    assert_eq!(
        AdClient::configured(&config).unwrap().hosts(),
        ["dc.example.org"]
    );
    config.subject_attribute = "mail".into();
    assert!(AdClient::configured(&config).is_err());
    config.subject_attribute = "objectGUID".into();
    config.transport = "ldap".into();
    assert!(AdClient::configured(&config).is_err());
}

#[test]
fn consumed_delta_requires_both_watermarks_to_advance() {
    let live = Live {
        scope: Scope {
            tenant_id: 1,
            connector_id: 2,
        },
        version: Version {
            generation: Generation(7),
            epoch: 41,
        },
        state: ConnectorState::Active,
        policy: Policy {
            max_cookie_bytes: 32,
            ttl_seconds: 60,
        },
    };
    let mut guard = Guard::new(live.scope, &[7; 32]).unwrap();
    let first = guard.issue(live, b"first", 100).unwrap();
    assert_eq!(guard.consume(live, &first, b"first", 101), Ok(()));
    for (generation, epoch) in [(7, 41), (6, 42), (7, 42), (8, 40), (8, 41)] {
        let stale = Live {
            version: Version {
                generation: Generation(generation),
                epoch,
            },
            ..live
        };
        assert_eq!(
            guard.issue(stale, b"next", 102).err(),
            Some(Denial::Replay),
            "generation {generation}, epoch {epoch}"
        );
    }
    let next = Live {
        version: Version {
            generation: Generation(8),
            epoch: 42,
        },
        ..live
    };
    let second = guard.issue(next, b"next", 102).unwrap();
    assert_eq!(
        guard.consume(next, &first, b"next", 103),
        Err(Denial::InvalidSeal)
    );
    assert_eq!(guard.consume(next, &second, b"next", 103), Ok(()));
}

fn entry(id: u8) -> AdEntry {
    AdEntry {
        object_guid: [id; 16],
        identity: Identity {
            upn: None,
            primary_smtp: format!("user{id}@example.org"),
            proxy_addresses: vec![],
        },
        disabled: false,
    }
}

#[test]
fn only_a_complete_snapshot_infers_loss_and_new_users_cannot_dilute_it() {
    let inventory = [1, 2, 3, 4, 5, 6].map(|id| SetjoinAccount {
        user_id: i64::from(id),
        object_guid: (id != 6).then_some([id; 16]),
        identity: entry(id).identity,
        disabled: id == 5,
        local_aliases: vec![],
    });
    let rows = [entry(1), entry(2), entry(3), entry(7)];
    let delta = AdBatch::Incremental {
        upserts: &rows,
        deleted: &[],
    };
    assert_eq!(
        plan_ad_diff(&inventory, delta, 0),
        Ok(vec![Change::Create(entry(7))])
    );

    let snapshot = AdBatch::FullSnapshot(&rows);
    assert_eq!(
        plan_ad_diff(&inventory, snapshot, 24),
        Err(PlanError::DeleteLimitExceeded {
            deleting: 1,
            active: 4,
            max_delete_pct: 24
        })
    );
    assert_eq!(
        plan_ad_diff(&inventory, snapshot, 25),
        Ok(vec![
            Change::Disable {
                user_id: 4,
                object_guid: [4; 16]
            },
            Change::Create(entry(7)),
        ])
    );

    let disabled = AdEntry {
        disabled: true,
        ..entry(3)
    };
    assert_eq!(
        plan_ad_diff(
            &inventory,
            AdBatch::Incremental {
                upserts: &[disabled],
                deleted: &[[4; 16]],
            },
            25
        ),
        Err(PlanError::DeleteLimitExceeded {
            deleting: 2,
            active: 4,
            max_delete_pct: 25
        })
    );
}

#[test]
fn mail_less_entry_blocks_the_entire_plan() {
    let mut invalid = entry(2);
    invalid.identity.primary_smtp.clear();
    let rows = [entry(1), invalid];
    assert_eq!(
        plan_ad_diff(&[], AdBatch::FullSnapshot(&rows), 0),
        Err(PlanError::InvalidAddress)
    );
}

const CREATE_SOURCE: &str = r#"
    INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state)
    VALUES ('ad-' || gen_random_uuid()::text, 'AD fixture', 'ad',
            '{"provision_lifecycle":true,"stable_immutable_subject":true,"groups":true}', 'active')
    RETURNING id, generation"#;

#[tokio::test]
async fn scim_delta_pages_resume_inside_a_timestamp_tie() -> Result<(), BoxError> {
    use setjoin_directory_sync::{scim, sql::SCIM_USERS_SYNC_LIST};

    let db = Db::for_case("scim_delta_tie").expect("requires conformance database");
    let mut client = db.connect().await?;
    let tx = client.transaction().await?;
    let source: i64 = tx.query_one(CREATE_SOURCE, &[]).await?.get(0);
    let domain: i64 = tx
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES ('delta.example.org',true) RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let mut ids = Vec::new();
    for name in ["first", "second", "third"] {
        let user: i64 = tx
            .query_one(
                "INSERT INTO users(username,domain_id,email,display_name,enabled,created_at,updated_at)
                 VALUES ($1::text,$2,$1 || '@delta.example.org',$1,true,
                         '2026-10-01T12:00:00Z','2026-10-01T12:00:00.123456Z')
                 RETURNING id",
                &[&name, &domain],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO user_identity_links(user_id,source_id,external_subject,purposes,state,link_method)
             VALUES ($1,$2,$3,ARRAY['provision'],'active','hard_anchor')",
            &[&user, &source, &name],
        )
        .await?;
        ids.push(user);
    }
    let sql = SCIM_USERS_SYNC_LIST.sql;
    let mut cursor = "2026-10-01T12:00:00.123455Z".to_owned();
    for id in ids {
        let row = tx.query_one(sql, &[&source, &cursor, &1_i64]).await?;
        let user = scim::user_row(&row).expect("valid SCIM row");
        assert_eq!(user.id, id);
        let token = scim::sync_token(source, &user.updated_nano);
        cursor = scim::decode_sync_token(&token, source).expect("valid SCIM cursor");
    }
    for boundary in [cursor.as_str(), "2026-10-01T12:00:00.123456Z"] {
        assert!(tx
            .query(sql, &[&source, &boundary, &1_i64])
            .await?
            .is_empty());
    }
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
async fn ca_membership_cannot_grant_directory_access_at_the_same_group_id() -> Result<(), BoxError>
{
    let Some(db) = Db::for_case("ad_group_namespace") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let tx = client.transaction().await?;
    let source = tx.query_one(CREATE_SOURCE, &[]).await?;
    let id: i64 = source.get(0);
    let generation: i64 = source.get(1);
    let domain: i64 = tx
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES ('groups.example.org',true) RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let user: i64 = tx
        .query_one(
            "INSERT INTO users(username,domain_id,email,display_name,enabled)
         VALUES ('member',$1,'member@groups.example.org','Member',true) RETURNING id",
            &[&domain],
        )
        .await?
        .get(0);
    let group: i64 = tx
        .query_one(
            "SELECT directory_group_source_upsert($1,$2,'team',$3,'Team')",
            &[&id, &generation, &domain],
        )
        .await?
        .get(0);
    tx.execute(
        "INSERT INTO user_group_members(user_id,group_id) VALUES ($1,$2)",
        &[&user, &group],
    )
    .await?;
    let membership = "SELECT directory_group_effective_member($1,$2),
        EXISTS (SELECT 1 FROM user_group_members WHERE user_id=$1 AND group_id=$2)";
    let before = tx.query_one(membership, &[&user, &group]).await?;
    assert!(!before.get::<_, bool>(0));
    assert!(before.get::<_, bool>(1));

    tx.execute(
        "INSERT INTO mailboxes(user_id,domain_id,email,display_name,type,is_primary)
         VALUES ($1,$2,'member@groups.example.org','Member','personal',true)",
        &[&user, &domain],
    )
    .await?;
    tx.execute("INSERT INTO user_identity_links(user_id,source_id,external_subject,purposes,state,link_method)
        VALUES ($1,$2,'anchor',ARRAY['provision'],'active','hard_anchor')", &[&user,&id]).await?;
    for expected in [true, false] {
        let members = if expected { vec!["anchor"] } else { vec![] };
        let count: i64 = tx
            .query_one(
                "SELECT directory_group_source_reconcile_members($1,$2,'team',$3::text[])",
                &[&id, &generation, &members],
            )
            .await?
            .get(0);
        assert_eq!(count, i64::from(expected));
        let row = tx.query_one(membership, &[&user, &group]).await?;
        assert_eq!(row.get::<_, bool>(0), expected);
        assert!(row.get::<_, bool>(1));
    }
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
async fn mail_less_quarantine_is_lease_fenced_and_counted_once_per_page() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("ad_quarantine_fence") else {
        return Ok(());
    };
    let mut client = db.connect().await?;
    let tx = client.transaction().await?;
    let source = tx.query_one(CREATE_SOURCE, &[]).await?;
    let id: i64 = source.get(0);
    let generation: i64 = source.get(1);
    let instance: String = tx
        .query_one("SELECT gen_random_uuid()::text", &[])
        .await?
        .get(0);
    let lease = tx
        .query_one(
            "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
            &[&id, &generation, &instance],
        )
        .await?;
    assert!(lease.get::<_, bool>(0));

    let record = "SELECT identity_source_quarantine_record($1,$2,$3::text::uuid,
        jsonb_build_array(item,item)) FROM (
          SELECT jsonb_build_object('objectKey','mail-less',
            'reasonCode','NO_USABLE_MAIL_ATTRIBUTE',
            'subjectDigest',encode(digest('mail-less','sha256'),'hex')) AS item
        ) AS page";
    tx.batch_execute("SAVEPOINT foreign_lease").await?;
    let foreign = "00000000-0000-4000-8000-000000000001";
    let err = tx
        .query_one(record, &[&id, &generation, &foreign])
        .await
        .unwrap_err();
    assert_eq!(err.code().map(|code| code.code()), Some("BZ229"));
    tx.batch_execute("ROLLBACK TO SAVEPOINT foreign_lease")
        .await?;

    for traversal in 1_i64..=2 {
        let result = tx.query_one(record, &[&id, &generation, &instance]).await?;
        assert_eq!(result.get::<_, i32>(0), 1);
        let evidence = tx
            .query_one(
                "SELECT q.occurrences::bigint, q.last_generation, s.committed_cursor IS NULL
             FROM identity_source_quarantines q JOIN identity_sources s ON s.id=q.source_id
             WHERE q.source_id=$1 AND q.object_key='mail-less'
               AND q.reason_code='NO_USABLE_MAIL_ATTRIBUTE'",
                &[&id],
            )
            .await?;
        assert_eq!(evidence.get::<_, i64>(0), traversal);
        assert_eq!(evidence.get::<_, i64>(1), generation);
        assert!(evidence.get::<_, bool>(2));
    }
    tx.rollback().await?;
    Ok(())
}
