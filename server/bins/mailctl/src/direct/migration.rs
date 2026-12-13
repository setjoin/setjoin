//! One locked session from source inspection through activation.
use crate::{
    backup::recovery::{self, REMEDY},
    flags::Flags,
    package::{self, Active, Package, PackagePlan},
};
use jiff::Timestamp;
use serde_json::{json, Value};
use setjoin_backup::recovery::{instant, VerifiedSet};
use setjoin_pg::{
    operator::{LockedSchema, MigrationRelease, OperatorConnection, RecoveryContext},
    Type,
};

mod handoff;

async fn clock(db: &mut LockedSchema) -> Result<Timestamp, String> {
    let tx = db.read_only().await?;
    let rows = tx
        .query(
            "SELECT (extract(epoch FROM pg_catalog.clock_timestamp())*1000000)::bigint",
            &[],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err("missing database clock".into());
    };
    let us: i64 = row.try_get(0).map_err(|_| "invalid database clock")?;
    tx.commit().await?;
    Timestamp::from_microsecond(us).map_err(|_| "invalid database clock".into())
}

async fn registration(
    db: &mut LockedSchema,
    source: &Active,
    ctx: &RecoveryContext,
) -> Result<Value, String> {
    if !source.legacy {
        // Slice A, owner-only backup_upgrade_input() at V336 and later.
        return crate::offline::strict(db.backup_upgrade_input().await?.as_bytes());
    }
    // FORCE RLS on V179 hides these rows from the DDL login. Only the
    // isolated worker selects a UUID and the actual registering actor.
    let (dsn, password) = recovery::backup_dsn()?;
    let mut worker = OperatorConnection::connect_password(&dsn, &password).await?;
    let tx = worker.backup_snapshot().await?;
    recovery::worker(&tx).await?;
    let rows = tx
        .query(
            "SELECT recovery_set_id::text, recorded_by_user_id
           FROM public.upgrade_recovery_sets
          WHERE installation_id=$1::text::uuid AND timeline_id=$2::text::uuid
            AND schema_version=$3 AND source_release_id=$4
          ORDER BY created_at DESC, recovery_set_id DESC LIMIT 1",
            &[
                (&ctx.installation_id, Type::TEXT),
                (&ctx.timeline_id, Type::TEXT),
                (&source.schema, Type::INT4),
                (&source.version, Type::TEXT),
            ],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Ok(Value::Null);
    };
    let id: String = row.try_get(0).map_err(|_| "invalid recovery id")?;
    let actor: i64 = row.try_get(1).map_err(|_| "missing registering actor")?;
    tx.commit().await?;
    let tx = db.read_only().await?;
    let rows = tx
        .query(
            "SELECT public.upgrade_recovery_set_read($1,$2::text::uuid)::text",
            &[(&actor, Type::INT8), (&id, Type::TEXT)],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err("missing registered set".into());
    };
    let raw: String = row.try_get(0).map_err(|_| "missing registered set")?;
    tx.commit().await?;
    let row: Value = crate::offline::strict(raw.as_bytes())?;
    if row["recoverySetId"] != id {
        return Err("legacy recovery locator mismatch".into());
    }
    Ok(row)
}

async fn recheck(
    db: &mut LockedSchema,
    source: &Active,
    ctx: &RecoveryContext,
    set: &VerifiedSet,
) -> Result<(), String> {
    recovery::registered(&registration(db, source, ctx).await?, set.envelope())?;
    set.check_fresh(clock(db).await?)
}

async fn inspect(db: &LockedSchema, source: &Active, p: &Package) -> Result<PackagePlan, String> {
    let ledger = db.ledger().await?;
    let plan = PackagePlan::derive(source, p, ledger, &db.evidence().await?)?;
    if plan.committed {
        db.verify_ownership().await?;
    } else {
        db.verify_source().await?;
    }
    let registry = db.registry_digest().await?;
    if !(registry == source.registry
        || (plan.current > source.schema
            && registry == setjoin_schema::feature_registry::COMPILED_REGISTRY_DIGEST))
    {
        return Err("source feature registry mismatch".into());
    }
    if let Some(receipt) = package::receipt()? {
        if receipt.to_release_id != p.version()
            || receipt.manifest_sha256 != p.digest
            || (source.version != p.version()
                && (receipt.from_release_id != source.version
                    || receipt.from_schema != source.schema))
            || (matches!(receipt.phase.as_str(), "activating" | "confirming")
                && !plan.pending.is_empty())
        {
            return Err("conflicting package receipt".into());
        }
    }
    Ok(plan)
}

pub(super) async fn execute(f: &Flags, apply: bool) -> Result<i32, String> {
    let handoff = f.boolean("handoff");
    if f.set("package") && f.get("package").is_empty() {
        return Err("missing package directory".into());
    }
    let p = Package::admit(package::directory(f.get("package"))?)?;
    let mut db = super::lock_owner().await?;
    let active = p.active()?;
    let plan = inspect(&db, &active, &p).await?;
    let context = db.recovery_context().await?;
    if apply && !handoff && (!plan.pending.is_empty() || active.version != p.version()) {
        return Err("managed application requires setjoinctl upgrade".into());
    }
    let required = plan.requires_recovery();
    let set = if required {
        // A failed database read or invalid database clock is an operational
        // failure. A successful lookup with no eligible proof is exit 2.
        let row = registration(&mut db, &active, &context).await?;
        let verified = recovery::verify_registered(
            &row,
            &context.installation_id,
            &context.timeline_id,
            active.schema,
            &active.version,
            clock(&mut db).await?,
        )
        .await;
        let verified = match verified {
            Ok(set) => {
                let latest = registration(&mut db, &active, &context).await?;
                let now = clock(&mut db).await?;
                recovery::registered(&latest, set.envelope())
                    .and_then(|()| set.check_fresh(now))
                    .map(|()| set)
            }
            Err(e) => Err(e),
        };
        match verified {
            Ok(set) => Some(set),
            Err(e) => {
                eprintln!("Recovery point unavailable: {e}\n{REMEDY}");
                None
            }
        }
    } else {
        None
    };
    let manifest = set.as_ref().map(|s| &s.envelope().manifest);
    let id = manifest.map(|m| m.recovery_set_id.as_str());
    let expiry = manifest.map(|m| m.expires_at.as_str());
    db.check_lock().await?;
    p.valid_at(clock(&mut db).await?)?;
    p.valid_at(Timestamp::now())?;
    if let Some(receipt) = package::receipt()? {
        if id.is_some()
            && receipt
                .recovery_set_id
                .as_deref()
                .is_some_and(|r| Some(r) != id)
        {
            return Err(format!("receipt references different evidence\n{REMEDY}"));
        }
    }
    if !apply {
        println!(
            "{}",
            json!({"version":p.version(),"manifestSha256":p.digest,"current":plan.current,"expected":plan.expected,
           "pending":plan.pending,"crossedMigrations":plan.crossed_migrations,"crossedReleases":plan.crossed_releases,
           "requiresRecoveryPoint":required,"recoverySetId":id,"expiresAt":expiry})
        );
    }
    if required && set.is_none() {
        return Ok(2);
    }
    if !apply {
        return Ok(0);
    }
    if handoff {
        handoff::exchange(
            json!({"event":"prepared","manifestSha256":p.digest,"current":plan.current,"expected":plan.expected,
            "requiresRecoveryPoint":required,"recoverySetId":id,"expiresAt":expiry}),
            "continue",
            &p.digest,
        )?;
    }
    p.recheck()?;
    if p.active()? != active
        || db.recovery_context().await? != context
        || inspect(&db, &active, &p).await? != plan
    {
        return Err("source changed during handoff".into());
    }
    let mut until = p.expires()?;
    if let Some(set) = &set {
        recheck(&mut db, &active, &context, set)
            .await
            .map_err(|e| format!("{e}\n{REMEDY}"))?;
        until = until.min(instant(&set.envelope().manifest.expires_at)?);
    }
    p.valid_at(clock(&mut db).await?)?;
    let release = MigrationRelease {
        release_id: p.version().into(),
        manifest_digest: p.digest.clone(),
        valid_until: until.into(),
    };
    // LockedSchema checks SQL clock_timestamp() against valid_until inside
    // the transaction before every step, including unflagged steps.
    let before_step = |_: i32| {
        let now = Timestamp::now();
        p.valid_at(now)?;
        if let Some(set) = &set {
            set.check_fresh(now).map_err(|e| format!("{e}\n{REMEDY}"))?;
        }
        Ok(())
    };
    let batch = if required {
        plan.versions.len().max(1)
    } else {
        1
    };
    for steps in plan.versions.chunks(batch) {
        db.apply_batch(steps, Some(&release), before_step)
            .await
            .map_err(|e| {
                if required && e.contains("expired") {
                    format!("{e}\n{REMEDY}")
                } else {
                    e
                }
            })?;
    }
    db.provision_and_verify().await?;
    if db.recovery_context().await? != context {
        return Err("installation identity changed during migration".into());
    }
    p.valid_at(clock(&mut db).await?)?;
    p.valid_at(Timestamp::now())?;
    if handoff {
        handoff::exchange(
            json!({"event":"schemaReady","manifestSha256":p.digest,"expected":plan.expected}),
            "activated",
            &p.digest,
        )?;
        db.verify_target().await?;
        p.valid_at(clock(&mut db).await?)?;
        p.valid_at(Timestamp::now())?;
        if !p.is_active()? || db.recovery_context().await? != context {
            return Err("activated generation or database differs from target".into());
        }
    } else {
        println!("database schema is up to date (version {})", plan.expected)
    }
    Ok(0)
}
