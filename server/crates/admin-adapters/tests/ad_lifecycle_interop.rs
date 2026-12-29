//! AD planning and the PostgreSQL reducers used by the normalized directory worker.
//! Reducer cases roll back their fixtures. Each normalized export case commits
//! through the worker in a dedicated clone of the idle lane template.
#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_admin_adapters::directory_sync::source_config;
use setjoin_admin_identity::idv2_source::RuntimeConfig;
use setjoin_authz::policy::eval::{evaluate, Context, Policy, Snapshot};
use setjoin_conformance::harness::Db;
use setjoin_directory_sync::{
    ad::{
        client::{domain_to_base_dn, known_manager_subjects},
        guid_from_string, guid_to_string, AdClient, AdUser, ClientConfig,
    },
    ad_diff_planner::{
        plan_ad_diff, AdBatch, AdEntry, Change, Identity, ObjectGuid, PlanError, SetjoinAccount,
    },
    ldap::{client::entry_disabled, new_uuid},
};
use setjoin_pg::{Param, Row, Type, WorkerPool, WorkerTx};

#[path = "ad_lifecycle_interop/ad_export.rs"]
mod ad_export;

// scripts/ci/server-rust-parallel-lane.sh::sweep_lane_dbs must also be
// able to recover this clone if the whole test process is interrupted.
fn export_clone_name(prefix: &str) -> Option<String> {
    if !prefix.contains("_e2e_")
        || prefix.len() > 63 - 24
        || !prefix
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return None;
    }
    let suffix = new_uuid().replace('-', "");
    Some(format!("{prefix}{}", &suffix[..24]))
}

#[test]
fn normalized_ad_export_clone_names_follow_lane_sweep() {
    let longest = format!("{}_e2e_", "a".repeat(34));
    for prefix in ["gofree_e2e_lane_", longest.as_str()] {
        let name = export_clone_name(prefix).unwrap();
        let suffix = name.strip_prefix(prefix).unwrap();
        assert!(name.len() <= 63);
        assert_eq!(suffix.len(), 24);
        assert!(suffix
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    }
    for prefix in [
        "",
        "ad_export_",
        "ad_e2e",
        "ad_e2e_.*",
        "ad_e2e_\"",
        "ad_e2e_\n",
        "ad_e2e_é",
    ] {
        assert!(export_clone_name(prefix).is_none());
    }
    assert!(export_clone_name(&format!("{longest}x")).is_none());
}

async fn in_export_clone<F>(
    db: &Db,
    run: impl FnOnce(url::Url, String) -> F + Send + 'static,
) -> (String, Result<(), tokio::task::JoinError>)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let prefix = std::env::var("LANE_DB_PREFIX").expect("requires an isolated LANE_DB_PREFIX");
    let clone = export_clone_name(&prefix)
        .expect("LANE_DB_PREFIX needs _e2e_ and at most 39 ASCII letters, digits or underscores");
    let mut worker = url::Url::parse(db.worker.as_deref().expect("explicit DB_WORKER_DSN"))
        .expect("worker database URL");
    let template = std::env::var("LANE_TEMPLATE_DB").expect("requires an idle LANE_TEMPLATE_DB");
    assert!(
        (1..=63).contains(&template.len())
            && template
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !matches!(template.as_str(), "postgres" | "template0" | "template1"),
        "expected a dedicated schema-loaded test template"
    );
    let admin = db.connect().await.expect("test lane connection");
    let assigned = worker.path().trim_start_matches('/');
    assert!(
        admin
            .query_one(
                "SELECT current_database()::text=$1 AND current_database()::text<>$2
            AND current_setting('server_version_num')::integer >= 170000
            AND EXISTS (SELECT FROM pg_database WHERE datname::text=$2)
            AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname::text=$2)",
                &[&assigned, &template],
            )
            .await
            .unwrap()
            .get::<_, bool>(0),
        "expected matching lane databases and a separate idle PG17+ template"
    );

    worker.set_path(&clone);
    eprintln!("Creating disposable AD export database {clone}");
    admin
        .batch_execute(&format!(
            "CREATE DATABASE \"{clone}\" TEMPLATE \"{template}\""
        ))
        .await
        .expect("create isolated AD export clone");
    // Unwind any assertion failure inside the task before disposing of this clone.
    let target = clone.clone();
    let result = tokio::spawn(async move {
        tokio::time::timeout(std::time::Duration::from_secs(90), run(worker, target))
            .await
            .expect("AD export replay timed out");
    })
    .await;
    admin
        .batch_execute(&format!("DROP DATABASE \"{clone}\" WITH (FORCE)"))
        .await
        .expect("remove isolated AD export clone");
    eprintln!("Removed disposable AD export database {clone}");
    (clone, result)
}

#[tokio::test]
async fn normalized_ad_export_replay() {
    let domain = ad_export::validate_snapshots();
    let db = Db::for_case("normalized_ad_export_replay").expect("requires a disposable PG lane");
    let (_, result) = in_export_clone(&db, move |worker, clone| {
        ad_export::exercise(worker, clone, domain)
    })
    .await;
    result.expect("AD export replay failed");
}

#[tokio::test]
async fn normalized_ad_mailbox_insert_failure_resumes_once() {
    let db = Db::for_case("normalized_ad_mailbox_insert_failure_resumes_once")
        .expect("requires a disposable PG lane");
    let owner = url::Url::parse(&db.dsn).expect("fixture database URL");
    let (clone, result) = in_export_clone(&db, move |worker, clone| {
        ad_export::mailbox_recovery(worker, clone, owner)
    })
    .await;
    assert_clone_removed(&db, &clone).await;
    result.expect("AD mailbox recovery failed");
}

async fn assert_clone_removed(db: &Db, clone: &str) {
    let observer = db.connect().await.expect("fresh lane observer");
    assert!(
        observer
            .query_opt(
                "SELECT 1 FROM pg_database WHERE datname::text=$1",
                &[&clone]
            )
            .await
            .unwrap()
            .is_none(),
        "AD export clone left behind"
    );
}

#[tokio::test]
async fn normalized_ad_export_clone_cleanup_after_setup_failure() {
    let db = Db::for_case("normalized_ad_export_clone_cleanup_after_setup_failure")
        .expect("requires a disposable PG lane");
    let (clone, result) = in_export_clone(&db, |worker, target| async move {
        let pool = WorkerPool::from_dsn(worker.as_str(), 1).expect("worker pool");
        let mut tx = pool.begin_read_write().await.unwrap();
        one(
            &mut tx,
            "SELECT 1 WHERE current_database()::text=$1 AND current_user='setjoin_worker'",
            &[(&target, Type::TEXT)],
        )
        .await;
        panic!("injected AD export setup failure");
    })
    .await;
    assert_clone_removed(&db, &clone).await;
    let panic = result
        .expect_err("setup failure must propagate")
        .into_panic();
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"injected AD export setup failure")
    );
}

const DOMAIN: &str = "example.com";
const BASE: &str = "DC=example,DC=com";
const USER: i64 = 41;
const GUID: ObjectGuid = [1; 16];

#[test]
fn root_dse_default_naming_context_survives_catalog_projection() {
    // The fixture supplies the discovery result. Configuration must preserve
    // the domain partition even when another naming context appears first.
    let root_dse = json!({
        "namingContexts": ["CN=Configuration,DC=example,DC=com", BASE],
        "defaultNamingContext": [BASE]
    });
    let derived = domain_to_base_dn(DOMAIN);
    let base = root_dse["namingContexts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .find(|dn| *dn == derived)
        .unwrap();
    assert_eq!(root_dse["defaultNamingContext"][0], base);
    let source = source_config(RuntimeConfig {
        kind: "ad".into(),
        host: "directory.example.com".into(),
        port: 636,
        transport: "ldaps".into(),
        base_dn: base.into(),
        subject_attribute: "objectGUID".into(),
        ..Default::default()
    });
    assert_eq!(source.base_dn, BASE);
    let config = ClientConfig {
        host: source.host,
        port: source.port,
        transport: source.transport,
        base_dn: source.base_dn,
        subject_attribute: source.subject_attribute,
        ..Default::default()
    };
    assert_eq!(
        AdClient::configured(&config).unwrap().hosts(),
        &["directory.example.com"]
    );
    let mut missing = config.clone();
    missing.base_dn.clear();
    assert!(AdClient::configured(&missing).is_err());
    let mut missing = config;
    missing.subject_attribute.clear();
    assert!(AdClient::configured(&missing).is_err());
}

fn entry() -> AdEntry {
    AdEntry {
        object_guid: GUID,
        identity: Identity {
            upn: Some("alex@example.com".into()),
            primary_smtp: "alex@example.com".into(),
            proxy_addresses: vec!["team@example.com".into()],
        },
        disabled: entry_disabled("", "", "512"),
    }
}

fn account() -> SetjoinAccount {
    SetjoinAccount {
        user_id: USER,
        object_guid: Some(GUID),
        identity: entry().identity,
        disabled: false,
        local_aliases: vec![],
    }
}

async fn one(tx: &mut WorkerTx, sql: &str, params: &[Param<'_>]) -> Row {
    let rows = tx.query(sql, params).await.unwrap();
    assert_eq!(rows.len(), 1, "expected one row for {sql}");
    rows.into_iter().next().unwrap()
}

struct Directory {
    tx: WorkerTx,
    source: i64,
    generation: i64,
    instance: String,
    domain: i64,
}

#[derive(Debug, PartialEq, Eq)]
struct Access {
    enabled: bool,
    session: bool,
    renewable: bool,
    revocation: Option<i64>,
    reason: Option<String>,
}

impl Directory {
    async fn provision(guid: ObjectGuid) -> Option<(Self, i64)> {
        let db = Db::for_case("ad_lifecycle_interop")?;
        let pool = WorkerPool::from_dsn(db.worker.as_deref().expect("DB_WORKER_DSN"), 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        let instance = new_uuid();
        let name = format!("{instance}.example.com");
        let domain = one(
            &mut tx,
            "INSERT INTO domains(name,is_local) VALUES($1,true) RETURNING id",
            &[(&name, Type::TEXT)],
        )
        .await
        .get(0);
        let source = one(
            &mut tx,
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state)
             SELECT $1,'AD interop',kind,capabilities,'active' FROM identity_sources
             WHERE source_key='legacy:ad' RETURNING id,generation",
            &[(&instance, Type::TEXT)],
        )
        .await;
        let source_id = source.get(0);
        let generation = source.get(1);
        assert!(one(
            &mut tx,
            "SELECT identity_source_lease_acquire($1,$2,$3::text::uuid,45)",
            &[
                (&source_id, Type::INT8),
                (&generation, Type::INT8),
                (&instance, Type::TEXT)
            ],
        )
        .await
        .get::<_, bool>(0));

        let mut directory = Self {
            tx,
            source: source_id,
            generation,
            instance,
            domain,
        };
        let (user, _) = directory
            .apply(
                guid,
                1,
                json!({"operation": "upsert", "email": format!("alex@{name}"), "enabled": true}),
            )
            .await;
        directory
            .tx
            .query(
                "INSERT INTO sessions(user_id,expires_at) VALUES($1,now()+interval '1 hour')",
                &[(&user, Type::INT8)],
            )
            .await
            .unwrap();
        directory
            .tx
            .query(
                "INSERT INTO oauth_tokens(user_id,token_hash,expires_at,family_id,token_type)
                 VALUES($1,digest(gen_random_uuid()::text,'sha256'),
                        now()+interval '1 hour',gen_random_uuid(),'refresh')",
                &[(&user, Type::INT8)],
            )
            .await
            .unwrap();
        assert_eq!(
            directory.access(user).await,
            Access {
                enabled: true,
                session: true,
                renewable: true,
                revocation: None,
                reason: None,
            }
        );
        Some((directory, user))
    }

    // Feed the inbox at the same boundary as ldap_normalized::apply_page.
    // Only identity_source_entry_apply may change the account or revoke access.
    async fn apply(
        &mut self,
        guid: ObjectGuid,
        usn: u64,
        mut payload: serde_json::Value,
    ) -> (i64, String) {
        let subject = guid_to_string(&guid);
        let batch = new_uuid();
        let cursor = json!({"usn": usn.to_string()}).to_string();
        payload["cursorValue"] = json!(usn.to_string());
        let entries = json!([{
            "objectKey": subject, "immutableSubject": subject, "payload": payload
        }])
        .to_string();
        let source: Param<'_> = (&self.source, Type::INT8);
        let generation: Param<'_> = (&self.generation, Type::INT8);
        let batch_id: Param<'_> = (&batch, Type::TEXT);
        one(
            &mut self.tx,
            "SELECT identity_source_batch_begin(
                $1,$2,$3::text::uuid,$4::text::jsonb,$5::text::jsonb,$6::text::uuid)",
            &[
                source.clone(),
                generation.clone(),
                batch_id.clone(),
                (&cursor, Type::TEXT),
                (&entries, Type::TEXT),
                (&self.instance, Type::TEXT),
            ],
        )
        .await;
        let row = one(
            &mut self.tx,
            "SELECT result->>'state', (result->>'userId')::bigint
               FROM identity_source_entry_apply($1,$2,$3::text::uuid,$4) AS result",
            &[
                source.clone(),
                generation.clone(),
                batch_id.clone(),
                (&subject, Type::TEXT),
            ],
        )
        .await;
        assert_eq!(row.get::<_, String>(0), "applied");
        assert!(one(
            &mut self.tx,
            "SELECT (identity_source_batch_finish($1,$2,$3::text::uuid,1,$4::text::uuid)
                     ->>'cursorAdvanced')::boolean",
            &[source, generation, batch_id, (&self.instance, Type::TEXT)],
        )
        .await
        .get::<_, bool>(0));
        (row.get(1), batch)
    }

    async fn reconcile(&mut self, subjects: &[String]) -> i64 {
        one(
            &mut self.tx,
            "SELECT directory_group_source_reconcile_members($1,$2,'reviewers',$3)",
            &[
                (&self.source, Type::INT8),
                (&self.generation, Type::INT8),
                (&subjects, Type::TEXT_ARRAY),
            ],
        )
        .await
        .get(0)
    }

    async fn access(&mut self, user: i64) -> Access {
        let row = one(
            &mut self.tx,
            "SELECT u.enabled,
                    EXISTS(SELECT 1 FROM sessions WHERE user_id=u.id AND expires_at>now()),
                    t.revoked_at IS NULL AND t.expires_at>now(), r.id, r.reason
               FROM users u
               JOIN oauth_tokens t ON t.user_id=u.id AND t.token_type='refresh'
               LEFT JOIN session_revocations r
                 ON r.user_id=u.id AND r.scope='all' AND r.expires_at>now()
              WHERE u.id=$1",
            &[(&user, Type::INT8)],
        )
        .await;
        Access {
            enabled: row.get(0),
            session: row.get(1),
            renewable: row.get(2),
            revocation: row.get(3),
            reason: row.get(4),
        }
    }
}

async fn assert_soft_removal(guid: ObjectGuid, batch: AdBatch<'_>) {
    let Some((mut directory, user)) = Directory::provision(guid).await else {
        return;
    };
    let mut current = [SetjoinAccount {
        user_id: user,
        object_guid: Some(guid),
        ..account()
    }];
    let changes = plan_ad_diff(&current, batch, 100).unwrap();
    let [Change::Disable {
        user_id,
        object_guid,
    }] = changes.as_slice()
    else {
        panic!("expected one soft removal, got {changes:?}")
    };
    assert_eq!((*user_id, *object_guid), (user, guid));
    let (applied, batch_id) = directory
        .apply(
            *object_guid,
            2,
            json!({"operation": "disable", "enabled": false}),
        )
        .await;
    assert_eq!(applied, *user_id);
    let revoked = directory.access(user).await;
    assert!(
        !revoked.enabled && !revoked.session && !revoked.renewable,
        "{revoked:?}"
    );
    assert!(revoked.revocation.is_some());
    assert_eq!(revoked.reason.as_deref(), Some("identity_source_disable"));
    // A duplicate delivery must not advance the user's revocation watermark.
    let replay = one(
        &mut directory.tx,
        "SELECT (identity_source_entry_apply($1,$2,$3::text::uuid,$4)->>'replayed')::boolean",
        &[
            (&directory.source, Type::INT8),
            (&directory.generation, Type::INT8),
            (&batch_id, Type::TEXT),
            (&guid_to_string(object_guid), Type::TEXT),
        ],
    )
    .await;
    assert!(replay.get::<_, bool>(0));
    assert_eq!(directory.access(user).await, revoked);
    current[0].disabled = !revoked.enabled;
    for _ in 0..3 {
        assert_eq!(plan_ad_diff(&current, batch, 0), Ok(vec![]));
    }
    directory.tx.rollback().await.unwrap();
}

#[tokio::test]
async fn disabled_account_and_deleted_guid_each_revoke_once() {
    let guid = guid_from_string(&new_uuid()).unwrap();
    assert_soft_removal(
        guid,
        AdBatch::Incremental {
            upserts: &[AdEntry {
                object_guid: guid,
                disabled: entry_disabled("", "", "514"),
                ..entry()
            }],
            deleted: &[],
        },
    )
    .await;
    assert_soft_removal(
        guid,
        AdBatch::Incremental {
            upserts: &[],
            deleted: &[guid],
        },
    )
    .await;
}

#[tokio::test]
async fn move_preserves_guid_within_scope_and_only_complete_absence_disables() {
    let guid = guid_from_string(&new_uuid()).unwrap();
    let current = [SetjoinAccount {
        object_guid: Some(guid),
        ..account()
    }];
    // Resolve the changed manager DN in each snapshot before reconciliation.
    for ou in ["Sales", "Support"] {
        let dn = format!("CN=Alex,OU={ou},{BASE}");
        let mut users = [
            AdUser {
                dn: dn.clone(),
                object_guid: guid_to_string(&guid),
                ..Default::default()
            },
            AdUser {
                manager_dn: dn,
                ..Default::default()
            },
        ];
        let (_, missing) = known_manager_subjects(&mut users);
        assert!(missing.is_empty());
        let moved = AdEntry {
            object_guid: guid_from_string(&users[1].manager_subject).unwrap(),
            ..entry()
        };
        assert_eq!(
            plan_ad_diff(&current, AdBatch::FullSnapshot(&[moved]), 0),
            Ok(vec![])
        );
    }
    let delta = AdBatch::Incremental {
        upserts: &[],
        deleted: &[],
    };
    assert_eq!(plan_ad_diff(&current, delta, 0), Ok(vec![]));
    let moved_out = AdBatch::FullSnapshot(&[]);
    assert_eq!(
        plan_ad_diff(&current, moved_out, 0),
        Err(PlanError::DeleteLimitExceeded {
            deleting: 1,
            active: 1,
            max_delete_pct: 0
        })
    );
    assert_soft_removal(guid, moved_out).await;
}

#[test]
fn rename_converges_across_delta_and_full_sync_cycles() {
    let mut current = [account()];
    let mut renamed = entry();
    renamed.identity.primary_smtp = "alex.new@example.com".into();
    renamed
        .identity
        .proxy_addresses
        .push("smtp:TEAM@example.com".into());
    let rows = [renamed];
    let delta = AdBatch::Incremental {
        upserts: &rows,
        deleted: &[],
    };
    let changes = plan_ad_diff(&current, delta, 0).unwrap();
    let [Change::Rename { user_id, entry }] = changes.as_slice() else {
        panic!("expected one rename, got {changes:?}")
    };
    assert_eq!((*user_id, entry.object_guid), (USER, GUID));
    assert_eq!(entry.identity.primary_smtp, "alex.new@example.com");
    assert_eq!(entry.identity.proxy_addresses, ["team@example.com"]);
    current[0].identity = entry.identity.clone();
    for batch in [delta, AdBatch::FullSnapshot(&rows), delta] {
        assert_eq!(plan_ad_diff(&current, batch, 0), Ok(vec![]));
    }
}

#[test]
fn missing_required_attributes_refuse_the_whole_batch() {
    assert_eq!(guid_from_string(""), None);
    let mut missing_mail = entry();
    missing_mail.identity.primary_smtp.clear();
    let missing_guid = AdEntry {
        object_guid: [0; 16],
        identity: Identity {
            upn: None,
            primary_smtp: "unbound@example.com".into(),
            proxy_addresses: vec![],
        },
        ..entry()
    };
    let valid = AdEntry {
        object_guid: [2; 16],
        identity: Identity {
            upn: None,
            primary_smtp: "other@example.com".into(),
            proxy_addresses: vec![],
        },
        ..entry()
    };
    for (invalid, error) in [
        (missing_guid, PlanError::NilGuid),
        (missing_mail, PlanError::InvalidAddress),
    ] {
        assert_eq!(
            plan_ad_diff(
                &[account()],
                AdBatch::FullSnapshot(&[valid.clone(), invalid]),
                100
            ),
            Err(error)
        );
    }
}

#[tokio::test]
async fn removed_source_membership_clears_effective_directory_membership() {
    let guid = guid_from_string(&new_uuid()).unwrap();
    let Some((mut directory, user)) = Directory::provision(guid).await else {
        return;
    };
    let group: i64 = one(
        &mut directory.tx,
        "SELECT directory_group_source_upsert($1,$2,'reviewers',$3,'Reviewers')",
        &[
            (&directory.source, Type::INT8),
            (&directory.generation, Type::INT8),
            (&directory.domain, Type::INT8),
        ],
    )
    .await
    .get(0);
    assert_eq!(directory.reconcile(&[guid_to_string(&guid)]).await, 1);

    let policies = Snapshot {
        policies: vec![Policy::from_document(json!({
            "id": 1, "state": "on", "scope_type": "global", "exclude_groups": [group],
            "conditions": {}, "actions": {"action": "block"}
        }))],
        ..Default::default()
    };
    let membership = "SELECT directory_group_effective_member($1,$2),
                             ARRAY(SELECT group_id FROM user_group_members WHERE user_id=$1)";
    let decision = |row: &Row| {
        evaluate(
            &policies,
            &Context {
                user_id: user,
                group_ids: row.get(1),
                ..Default::default()
            },
        )
        .decision
    };
    let scope: [Param<'_>; 2] = [(&user, Type::INT8), (&group, Type::INT8)];
    let directory_only = one(&mut directory.tx, membership, &scope).await;
    assert!(directory_only.get::<_, bool>(0));
    assert_eq!(decision(&directory_only), "block");

    // Seed a separate CA group membership with the same numeric id. In the
    // current schema, `user_group_members` (CaGroupId) and `directory_groups`
    // (DirectoryGroupId) are strictly disjoint namespaces: removing a source
    // directory membership clears `directory_group_effective_member` without
    // mutating `user_group_members` or revoking unrelated CA-scoped sessions.
    // Unified CA DirectoryGroupId revocation is tracked separately (#16/#17).
    one(
        &mut directory.tx,
        "INSERT INTO user_group_members(user_id,group_id)
         SELECT $1,id FROM rust_ca_resolve_user_groups(ARRAY[$2::bigint]) RETURNING group_id",
        &scope,
    )
    .await;
    let before = one(&mut directory.tx, membership, &scope).await;
    assert_eq!(before.get::<_, Vec<i64>>(1), [group]);
    assert_eq!(decision(&before), "allow");

    let live = directory.access(user).await;
    assert!(live.enabled && live.session && live.renewable && live.revocation.is_none());
    assert_eq!(directory.reconcile(&[]).await, 0);
    let after = one(&mut directory.tx, membership, &scope).await;
    assert!(!after.get::<_, bool>(0));
    let remaining: Vec<i64> = after.get(1);
    let policy = decision(&after);
    let access = directory.access(user).await;
    directory.tx.rollback().await.unwrap();
    assert_eq!(remaining, [group]);
    assert_eq!(policy, "allow");
    assert!(access.enabled && access.session && access.renewable && access.revocation.is_none());
}
