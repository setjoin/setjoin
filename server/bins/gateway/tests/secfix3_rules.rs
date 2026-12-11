//! Owner-approved security fixes of 2026-11-05 (#484). Mutants: feature
//! `oracle-mutants`, `SETJOIN_SECFIX3_MUTANT` (see scripts/dev/test-secfix3-mutants.py).
use crate::common;
use common::BoxError;
use setjoin_conformance::{fixture, harness::Db};
use std::sync::Arc;

async fn actor(
    exec: &setjoin_pg::AppPool,
    user: i64,
    extra: serde_json::Value,
) -> Result<setjoin_authz::Authorized, BoxError> {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", "mail.test".parse()?);
    headers.insert("origin", "http://mail.test".parse()?);
    headers.insert(
        "authorization",
        format!("Bearer {}", common::recovery_token_with(user, extra)).parse()?,
    );
    Ok(setjoin_authz::authorize_request(
        exec,
        &common::recovery_keys(),
        "mailserver",
        &headers,
        "http",
    )
    .await
    .ok_or("verified actor")?)
}
fn rule(name: &str) -> setjoin_edge_contract::RuleInput {
    serde_json::from_value(serde_json::json!({
        "name": name, "enabled": true, "priority": 1, "runOn": "server",
        "conditions": [], "actions": [{"type": "mark_read"}]
    }))
    .unwrap()
}
fn op() -> [u8; 16] {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&nanos.to_be_bytes());
    out[8..].copy_from_slice(
        &NEXT
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .to_be_bytes(),
    );
    out
}

fn op_hex(op: [u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(32);
    for b in op {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn ensure_eq<T: PartialEq + std::fmt::Debug>(got: T, want: T, msg: &str) -> Result<(), BoxError> {
    if got != want {
        return Err(format!("{msg}: expected {want:?}, got {got:?}").into());
    }
    Ok(())
}

async fn count_receipts(
    owner: &tokio_postgres::Client,
    command: &str,
    ops: &[String],
) -> Result<i64, BoxError> {
    if ops.is_empty() {
        return Ok(0);
    }
    Ok(owner
        .query_one(
            "SELECT count(*) FROM public.rust_operation_receipts \
             WHERE family = 'F09' AND command = $1 AND operation_id = ANY($2::text[]::uuid[])",
            &[&command, &ops],
        )
        .await?
        .get(0))
}

#[tokio::test]
async fn concurrent_personal_creates_cannot_exceed_the_rule_cap() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("secfix3-rule-cap") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "secfix3-cap").await?;
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 8)?
        .with_audit_keys("22".repeat(32), String::new());
    // The cap belongs to the database. Apply this mutant only to the private test
    // database and restore the exact reducer definition before fixture cleanup.
    let original = if setjoin_contracts::mutants::on("rules-cap-count-then-insert") {
        let sql: String = owner.query_one(
            "SELECT pg_get_functiondef('public.rule_personal_create(bigint,bigint,text,boolean,integer,text,jsonb,jsonb,boolean)'::regprocedure)",
            &[],
        ).await?.get(0);
        ensure_eq(sql.matches(">= 100 THEN").count(), 1, "cap mutant anchor")?;
        owner
            .batch_execute(&sql.replace(">= 100 THEN", ">= 2147483647 THEN"))
            .await?;
        Some(sql)
    } else {
        None
    };
    let cap = setjoin_rules::PERSONAL_RULE_CAP;
    let mut all_ops = Vec::new();
    let result = async {
        let auth = actor(&exec, a.user, serde_json::json!({})).await?;
        let tx = Arc::new(common::tx_factory(&exec, None));
        let mb = tx
            .mint_primary_mailbox_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("{e:?}"))?;
        let mutate = Arc::new(mb.require_mutate().map_err(|e| format!("{e:?}"))?);
        let tasks: Vec<_> = (0..cap + 30)
            .map(|i| {
                let (tx, mutate) = (tx.clone(), mutate.clone());
                let op_id = op();
                tokio::spawn(async move {
                    let outcome = setjoin_rules::personal_create(
                        &tx,
                        &mutate,
                        &rule(&format!("cap-{i}")),
                        op_id,
                    )
                    .await;
                    (op_hex(op_id), outcome)
                })
            })
            .collect();
        let mut committed_ops = Vec::new();
        let mut capped_ops = Vec::new();
        let mut other = 0usize;
        for t in tasks {
            let (hex, outcome) = t.await?;
            all_ops.push(hex.clone());
            match outcome {
                setjoin_pg::CommandOutcome::Committed(_) => committed_ops.push(hex),
                setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(
                    setjoin_rules::CappedError::CapReached,
                )) => capped_ops.push(hex),
                _ => other += 1,
            }
        }
        ensure_eq(other, 0, "unexpected non-cap failure on personal_create")?;
        ensure_eq(
            committed_ops.len(),
            cap.try_into()?,
            "personal_create should commit exactly 100 operations",
        )?;
        ensure_eq(
            capped_ops.len(),
            30,
            "personal_create should reject exactly 30 excess operations with CapReached",
        )?;
        let n: i64 = owner
            .query_one(
                "SELECT count(*) FROM rules WHERE mailbox_id=$1",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        ensure_eq(n, cap, "personal rule cap exceeded or under-filled")?;
        ensure_eq(
            count_receipts(&owner, "personal.create", &committed_ops).await?,
            cap,
            "expected one operation receipt per committed personal_create",
        )?;
        ensure_eq(
            count_receipts(&owner, "personal.create", &capped_ops).await?,
            0,
            "cap-rejected personal_create must roll back without an operation receipt",
        )?;
        Ok::<_, BoxError>(())
    }
    .await;
    if let Some(original) = original {
        owner.batch_execute(&original).await?;
    }
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload=$1",
            &[&format!("mailbox:{}:0:Rule", a.mailbox)],
        )
        .await?;
    if !all_ops.is_empty() {
        owner
            .execute(
                "DELETE FROM public.rust_operation_receipts \
                 WHERE family = 'F09' AND command = 'personal.create' AND operation_id = ANY($1::text[]::uuid[])",
                &[&all_ops],
            )
            .await?;
    }
    owner
        .execute("DELETE FROM rules WHERE mailbox_id=$1", &[&a.mailbox])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn concurrent_sweeps_cannot_exceed_the_active_sweep_cap() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("secfix3-sweep-cap") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "secfix3-sweep").await?;
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 8)?
        .with_audit_keys("22".repeat(32), String::new());
    let mut all_ops = Vec::new();
    let result = async {
        let auth = actor(&exec, a.user, serde_json::json!({})).await?;
        let tx = Arc::new(common::tx_factory(&exec, None));
        let mb = tx.mint_primary_mailbox_from_authorized(&auth, "127.0.0.1").await.map_err(|e| format!("{e:?}"))?;
        let mutate = Arc::new(mb.require_mutate().map_err(|e| format!("{e:?}"))?);
        let mut ids = Vec::new();
        for i in 0..8 {
            let id: i64 = owner.query_one("INSERT INTO rules(mailbox_id,name,enabled,priority,run_on,conditions,actions) VALUES($1,$2,true,1,'server','[]','[]') RETURNING id", &[&a.mailbox, &format!("sweep-{i}")]).await?.get(0);
            ids.push(id);
        }
        let tasks: Vec<_> = ids
            .into_iter()
            .map(|id| {
                let (tx, mutate) = (tx.clone(), mutate.clone());
                let op_id = op();
                tokio::spawn(async move {
                    let outcome = setjoin_rules::apply(&tx, &mutate, id, "90d", op_id).await;
                    (op_hex(op_id), outcome)
                })
            })
            .collect();
        let mut committed_ops = Vec::new();
        let mut capped_ops = Vec::new();
        let mut other = 0usize;
        for t in tasks {
            let (hex, outcome) = t.await?;
            all_ops.push(hex.clone());
            match outcome {
                setjoin_pg::CommandOutcome::Committed(_) => committed_ops.push(hex),
                setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(
                    setjoin_rules::CappedError::CapReached,
                )) => capped_ops.push(hex),
                _ => other += 1,
            }
        }
        ensure_eq(other, 0, "unexpected non-cap failure on apply")?;
        ensure_eq(
            committed_ops.len(),
            3,
            "apply should commit exactly 3 sweep operations",
        )?;
        ensure_eq(
            capped_ops.len(),
            5,
            "apply should reject exactly 5 excess operations with CapReached",
        )?;
        let n: i64 = owner.query_one("SELECT count(*) FROM public.rules_retro_sweeps WHERE mailbox_id=$1 AND status IN('pending','processing')", &[&a.mailbox]).await?.get(0);
        ensure_eq(n, 3, "active sweep cap exceeded")?;
        ensure_eq(
            count_receipts(&owner, "personal.apply", &committed_ops).await?,
            3,
            "expected one operation receipt per committed personal.apply",
        )?;
        ensure_eq(
            count_receipts(&owner, "personal.apply", &capped_ops).await?,
            0,
            "cap-rejected personal.apply must roll back without an operation receipt",
        )?;
        Ok::<_, BoxError>(())
    }.await;
    if !all_ops.is_empty() {
        owner
            .execute(
                "DELETE FROM public.rust_operation_receipts \
                 WHERE family = 'F09' AND command = 'personal.apply' AND operation_id = ANY($1::text[]::uuid[])",
                &[&all_ops],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM public.work_items WHERE kind='rules.retro_chunk' AND payload->>'sweep_id' IN
             (SELECT id::text FROM public.rules_retro_sweeps WHERE mailbox_id=$1)",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute("DELETE FROM rules WHERE mailbox_id=$1", &[&a.mailbox])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn enqueued_sweeps_count_toward_active_sweep_cap() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("secfix3-enqueued-sweep-cap") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "secfix3-enqueued-sweep").await?;
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 8)?
        .with_audit_keys("22".repeat(32), String::new());
    let mut all_ops = Vec::new();
    let result = async {
        let auth = actor(&exec, a.user, serde_json::json!({})).await?;
        let tx = common::tx_factory(&exec, None);
        let mb = tx
            .mint_primary_mailbox_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("{e:?}"))?;
        let mutate = mb.require_mutate().map_err(|e| format!("{e:?}"))?;
        let mut ids = Vec::new();
        for i in 0..4 {
            let id: i64 = owner
                .query_one(
                    "INSERT INTO rules(mailbox_id,name,enabled,priority,run_on,conditions,actions) VALUES($1,$2,true,1,'server','[]','[]') RETURNING id",
                    &[&a.mailbox, &format!("enqueued-sweep-{i}")],
                )
                .await?
                .get(0);
            ids.push(id);
        }
        let legacy: String = owner
            .query_one(
                r#"INSERT INTO public.scheduled_actions (mailbox_id, action_kind, fire_at, status, dedup_key, payload)
                 VALUES ($1, 'rules_retro', now(), 'enqueued', 'rules_retro:' || $1::bigint || ':' || $2::bigint,
                 '{"processed":2,"truncated":false}') RETURNING id::text"#,
                &[&a.mailbox, &ids[0]],
            )
            .await?
            .get(0);
        let mut committed_ops = Vec::new();
        let mut handles = Vec::new();
        for id in ids[1..3].iter().copied() {
            let op_id = op();
            let hex = op_hex(op_id);
            all_ops.push(hex.clone());
            match setjoin_rules::apply(&tx, &mutate, id, "90d", op_id).await {
                setjoin_pg::CommandOutcome::Committed(handle) => {
                    committed_ops.push(hex);
                    handles.push(handle);
                }
                other => return Err(format!("expected commit for rule {id}: {other:?}").into()),
            }
        }
        let user = tx
            .mint_user_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("{e:?}"))?;
        for (handle, expected) in [
            (&legacy, serde_json::json!({"status":"pending","processed":2,"truncated":false})),
            (&handles[0], serde_json::json!({"status":"pending","processed":0,"truncated":false,"totalEstimate":2})),
        ] {
            let raw = setjoin_rules::apply_status(&tx, &user, handle)
                .await
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing sweep status")?;
            ensure_eq(serde_json::from_str::<serde_json::Value>(&raw)?, expected, "sweep status projection")?;
        }
        for (id, expected) in [(ids[0], &legacy), (ids[1], &handles[0])] {
            let op_id = op();
            let hex = op_hex(op_id);
            all_ops.push(hex.clone());
            match setjoin_rules::apply(&tx, &mutate, id, "1y", op_id).await {
                setjoin_pg::CommandOutcome::Committed(handle) => {
                    ensure_eq(&handle, expected, "duplicate at cap must preserve the handle")?;
                    committed_ops.push(hex);
                }
                other => return Err(format!("expected a deduplicated commit for rule {id}: {other:?}").into()),
            }
        }

        let rejected_op_id = op();
        let rejected_hex = op_hex(rejected_op_id);
        all_ops.push(rejected_hex.clone());
        match setjoin_rules::apply(&tx, &mutate, ids[3], "90d", rejected_op_id).await {
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(
                setjoin_rules::CappedError::CapReached,
            )) => {}
            other => return Err(format!("expected CapReached on 4th sweep: {other:?}").into()),
        }

        let active: i64 = owner
            .query_one(
                "SELECT public.rules_retro_active_count($1)",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        ensure_eq(active, 3, "expected exactly 3 active/enqueued sweeps")?;
        let total: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.rules_retro_sweeps WHERE mailbox_id=$1",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        ensure_eq(total, 2, "expected only two new sweeps alongside the legacy handle")?;
        ensure_eq(
            count_receipts(&owner, "personal.apply", &committed_ops).await?,
            4,
            "expected one receipt per committed apply request",
        )?;
        ensure_eq(
            count_receipts(&owner, "personal.apply", &[rejected_hex]).await?,
            0,
            "cap-rejected 4th sweep must roll back with 0 receipts",
        )?;
        Ok::<_, BoxError>(())
    }
    .await;
    if !all_ops.is_empty() {
        owner
            .execute(
                "DELETE FROM public.rust_operation_receipts \
                 WHERE family = 'F09' AND command = 'personal.apply' AND operation_id = ANY($1::text[]::uuid[])",
                &[&all_ops],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM public.work_items WHERE kind='rules.retro_chunk' AND payload->>'sweep_id' IN
             (SELECT id::text FROM public.rules_retro_sweeps WHERE mailbox_id=$1)",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM scheduled_actions WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute("DELETE FROM rules WHERE mailbox_id=$1", &[&a.mailbox])
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn failed_authority_lookup_drops_signed_grants() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("secfix3-authority-lookup") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "secfix3-authority").await?;
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 2)?
        .with_audit_keys("22".repeat(32), String::new());
    let result = async {
        let auth = actor(
            &exec,
            a.user,
            serde_json::json!({"perms":["mail.pipeline","mail.security"],"domain_scope":7}),
        )
        .await?;
        let ctx = auth.context();
        assert_eq!(
            ctx.signed_permissions(),
            ["mail.pipeline", "mail.security"],
            "fixture must carry signed grants"
        );
        let tx = common::tx_factory(&exec, None);
        let user = tx
            .mint_user_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("{e:?}"))?;
        let kept = setjoin_rules::authority::resolve(&tx, &user, ctx)
            .await
            .map_err(|e| e.message)?;
        assert!(
            kept.allows(&setjoin_rules::authority::PIPELINE),
            "control: a non-admin keeps its claim grants"
        );
        let failed = setjoin_rules::authority::lookup_failed(ctx);
        assert!(
            !failed.allows(&setjoin_rules::authority::PIPELINE),
            "failed lookup kept signed grants"
        );
        assert!(!failed.allows(&setjoin_rules::authority::MAIL_CONSOLE));
        assert_eq!(failed.domain, None);
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &a).await?;
    result
}
