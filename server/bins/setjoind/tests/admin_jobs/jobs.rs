//! Verify each mutation against the original targets and job lifecycle.
use super::{diagnostics, BoxError, Case, Client, Ids, Row};
use serde_json::{json, Value};

pub(super) const BULK_FAILURE:&str = "bulk_role_job_apply: ERROR: insert or update on table \"admin_role_assignments\" violates foreign key constraint \"admin_role_assignments_user_id_fkey\" (SQLSTATE 23503)";
pub(super) const POLICY_FAILURE:&str = "ERROR: eap: rendered address username.eap@gofree-ajw2.test is not in a local domain (SQLSTATE BZ078)";

pub(super) async fn bulk(
    db: &Client,
    case: &Case,
    ids: &Ids,
    after: bool,
    audit: &[Row],
) -> Result<(), BoxError> {
    let label = case.label;
    let jobs=db.query("SELECT id,op,actor_id,role_id,user_ids,status,processed,total,error,results::text FROM bulk_role_jobs WHERE id BETWEEN 880000 AND 880099 ORDER BY id",&[]).await?;
    let expected = match label {
        "drain-assign-revoke" => 4,
        "role-deleted" | "reducer-raise-marks-error" | "revoke-members-and-actor-lacks-perms" => 2,
        "stale-running-reclaimed" => 1,
        "empty-queue" => 0,
        _ => panic!("unknown bulk job {label}"),
    };
    assert_eq!(jobs.len(), expected);
    let members = label == "revoke-members-and-actor-lacks-perms";
    let mut grants = if members {
        ids.t[..2].to_vec()
    } else {
        Vec::new()
    };
    let mut audit_entries = audit.iter();
    for (i, row) in jobs.iter().enumerate() {
        let id = 880001 + i as i64;
        let revoke = matches!(
            (label, i),
            ("drain-assign-revoke", 1) | ("revoke-members-and-actor-lacks-perms", 0)
        );
        let targets = match (label, i) {
            ("drain-assign-revoke" | "revoke-members-and-actor-lacks-perms", 0) => ids.t.to_vec(),
            ("reducer-raise-marks-error", 0) => vec![ids.t[0], 999999999],
            ("reducer-raise-marks-error", 1) | ("drain-assign-revoke", 2 | 3) => vec![ids.t[1]],
            ("stale-running-reclaimed", _) => ids.t[..2].to_vec(),
            _ => vec![ids.t[0]],
        };
        let role = match (label, i) {
            ("role-deleted", 0) => 880099,
            ("revoke-members-and-actor-lacks-perms", 1) => 880003,
            _ => 880002,
        };
        assert_eq!(row.get::<_, i64>("id"), id);
        assert_eq!(row.get::<_, i64>("actor_id"), ids.act);
        assert_eq!(row.get::<_, i64>("role_id"), role);
        assert_eq!(
            row.get::<_, &str>("op"),
            if revoke { "revoke" } else { "assign" }
        );
        assert_eq!(row.get::<_, Vec<i64>>("user_ids"), targets);
        assert_eq!(row.get::<_, i32>("total"), targets.len() as i32);

        let mut results = vec![];
        let (status, error) = match (label, i, after) {
            ("drain-assign-revoke", 2, _) => ("done", None),
            ("drain-assign-revoke", 3, _) => ("error", None),
            ("stale-running-reclaimed", _, false) => ("running", None),
            (_, _, false) | ("reducer-raise-marks-error", 1, _) => ("queued", None),
            ("reducer-raise-marks-error", 0, true) => ("error", Some(BULK_FAILURE)),
            ("role-deleted", 0, true) => ("error", Some("role no longer exists")),
            ("revoke-members-and-actor-lacks-perms", 1, true) => (
                "error",
                Some("actor no longer holds all permissions this role grants"),
            ),
            _ => {
                for user in targets {
                    if user == ids.t[2] || revoke {
                        let reason = if user == ids.t[2] {
                            "out_of_scope"
                        } else {
                            "domination"
                        };
                        results.push(json!({"userId":user,"status":"blocked","reason":reason}));
                    } else {
                        results.push(json!({"userId":user,"status":"assigned","reason":null}));
                        grants.push(user);
                        let event = audit_entries.next().expect("every grant is audited");
                        assert_eq!(event.get::<_, &str>("action"), "bulk_role_assign");
                        assert_eq!(event.get::<_, &str>("target_type"), "admin_role_assignment");
                        assert_eq!(event.get::<_, i64>("target_id"), user);
                        assert_eq!(event.get::<_, &str>("notes"), format!("bulk job {id}"));
                        assert_eq!(
                            json_column(event, "after_state")?,
                            json!({"role_group_id":role,"expires_at":null,"scope_type":null})
                        );
                    }
                }
                ("done", None)
            }
        };
        assert_eq!(row.get::<_, &str>("status"), status);
        assert_eq!(row.get::<_, Option<&str>>("error"), error);
        assert_eq!(row.get::<_, i32>("processed"), results.len() as i32);
        assert_eq!(json_column(row, "results")?, json!(results));
    }
    assert!(audit_entries.next().is_none());
    let rows=db.query("SELECT user_id,role_group_id,granted_by,expires_at IS NULL FROM admin_role_assignments WHERE role_group_id BETWEEN 880000 AND 880099 ORDER BY role_group_id,user_id",&[]).await?;
    assert_eq!(rows.len(), grants.len() + 1);
    for (i, (row, user)) in rows
        .iter()
        .zip(std::iter::once(ids.act).chain(grants))
        .enumerate()
    {
        assert_eq!(row.get::<_, i64>(0), user);
        assert_eq!(row.get::<_, i64>(1), if i == 0 { 880001 } else { 880002 });
        assert_eq!(row.get::<_, i64>(2), ids.act);
        assert!(row.get::<_, bool>(3));
    }
    Ok(())
}

pub(super) fn json_column(row: &Row, column: &str) -> Result<Value, BoxError> {
    Ok(serde_json::from_str(row.get::<_, &str>(column))?)
}

pub(super) async fn restored_addresses(db: &Client, ids: &Ids) -> Result<(), BoxError> {
    let mut people = [ids.act, ids.t[0], ids.t[1], ids.t[2], ids.person];
    people.sort_unstable();
    let rows = db
        .query(
            "SELECT u.id
             FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.domain_id=u.domain_id
             JOIN domains d ON d.id=m.domain_id
             WHERE u.id=ANY($1) AND m.is_primary
               AND m.email=u.email AND u.email=u.username||'@'||d.name
               AND NOT EXISTS (SELECT 1 FROM aliases a WHERE a.mailbox_id=m.id)
               AND NOT EXISTS (SELECT 1 FROM field_policy f WHERE f.user_id=u.id AND f.field='email')
               AND (SELECT count(*) FROM mailbox_address_claims c WHERE c.mailbox_id=m.id)=1
               AND EXISTS (SELECT 1 FROM mailbox_address_claims c WHERE c.mailbox_id=m.id
                           AND c.normalized_address=lower(m.email) AND c.address_kind='primary' AND c.claim_state='active')
             ORDER BY u.id",
            &[&people.as_slice()],
        )
        .await?;
    let restored: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
    assert_eq!(restored, people);
    Ok(())
}

pub(super) async fn addresses(
    db: &Client,
    case: &Case,
    ids: &Ids,
    after: bool,
) -> Result<(), BoxError> {
    let label = case.label;
    let jobs=db.query("SELECT id,policy_id,status,applied,total,error FROM eap_apply_jobs WHERE id BETWEEN 880000 AND 880099 ORDER BY id",&[]).await?;
    let count = match label {
        "empty-queue" => 0,
        "policy-always-active" | "stale-running-reclaimed" => 1,
        "reducer-error-marks-error" => 2,
        "apply-and-drain" => 3,
        _ => panic!("unknown address job {label}"),
    };
    let applied = after && matches!(count, 1 | 3);
    assert_eq!(jobs.len(), count);
    for (i, row) in jobs.iter().enumerate() {
        let (state, total, error) = match (label, i, after) {
            (_, 2, _) => ("done", None, None),
            ("stale-running-reclaimed", _, false) => ("running", None, None),
            (_, _, false) | ("reducer-error-marks-error", 1, _) => ("queued", None, None),
            ("reducer-error-marks-error", 0, true) => ("error", None, Some(POLICY_FAILURE)),
            _ => ("done", Some(if i == 0 { 4 } else { 0 }), None),
        };
        assert_eq!(row.get::<_, i64>("id"), 880001 + i as i64);
        assert_eq!(
            row.get::<_, Option<i64>>("policy_id"),
            (label == "apply-and-drain" && i == 0).then_some(880001)
        );
        assert_eq!(row.get::<_, &str>("status"), state);
        assert_eq!(row.get::<_, i32>("applied"), total.unwrap_or_default());
        assert_eq!(row.get::<_, Option<i32>>("total"), total);
        assert_eq!(row.get::<_, Option<&str>>("error"), error);
    }
    let people = [ids.act, ids.t[0], ids.t[1], ids.t[2], ids.person];
    let rows=db.query("SELECT m.user_id,m.id,m.email,u.email FROM users u JOIN mailboxes m ON m.user_id=u.id WHERE u.id=ANY($1) ORDER BY m.id",&[&people.as_slice()]).await?;
    assert_eq!(rows.len(), people.len());
    let mut rank = 0;
    for ((row, user), local) in rows
        .iter()
        .zip(people)
        .zip(["act", "t1", "t2", "t3", "person"])
    {
        assert_eq!(row.get::<_, i64>(0), user);
        let domain = if user == ids.t[2] {
            "gofree-ajw2.test"
        } else {
            "gofree-ajw.test"
        };
        let prior = format!("gofree-ajw-{local}@{domain}");
        let changed = applied && user != ids.t[2];
        let address = if changed {
            rank += 1;
            let suffix = if rank == 1 {
                String::new()
            } else {
                rank.to_string()
            };
            format!("username.eap{suffix}@{domain}")
        } else {
            prior.clone()
        };
        assert_eq!(row.get::<_, &str>(2), address);
        assert_eq!(row.get::<_, &str>(3), address);
        let mailbox = row.get::<_, i64>(1);
        let aliases = db
            .query("SELECT email FROM aliases WHERE mailbox_id=$1", &[&mailbox])
            .await?;
        let fields = db
            .query(
                "SELECT field,policy FROM field_policy WHERE user_id=$1",
                &[&user],
            )
            .await?;
        assert_eq!(aliases.len(), usize::from(changed));
        assert_eq!(fields.len(), usize::from(changed));
        if changed {
            assert_eq!(aliases[0].get::<_, &str>(0), prior);
            assert_eq!(fields[0].get::<_, &str>(0), "email");
            assert_eq!(fields[0].get::<_, &str>(1), "local_only");
        }
    }
    Ok(())
}

pub(super) async fn operations(
    db: &Client,
    case: &Case,
    ids: &Ids,
    after: bool,
    audit: &[Row],
) -> Result<(), BoxError> {
    let label = case.label;
    let jobs = db
        .query(
            "SELECT id::text,kind,actor_user_id,state,attempt_count,failure_count,
        worker_id IS NOT NULL AS leased,lease_expires_at IS NOT NULL AS has_expiry,next_action,
        progress::text,artifact,artifact_sha256,artifact_manifest::text,redaction_counts::text,
        completed_at IS NOT NULL AS finished,expires_at,source_id
        FROM identity_jobs WHERE id::text LIKE 'aaaaaaaa-0000-4000-8000-%' ORDER BY id",
            &[],
        )
        .await?;
    assert_eq!(
        jobs.len(),
        match label {
            "empty-queue" => 0,
            "oldest-first-one-per-tick" => 2,
            _ => 1,
        }
    );
    assert_eq!(
        audit.len(),
        usize::from(after && label == "diagnostics-source-artifact")
    );
    for (i, row) in jobs.iter().enumerate() {
        let id = format!("aaaaaaaa-0000-4000-8000-{:012}", i + 1);
        let attempted = after && i == 0;
        let diagnostic = label.starts_with("diagnostics");
        let exhausted = label == "diagnostics-failure-budget-exhausted";
        let retry = attempted
            && matches!(
                label,
                "backfill-invalid-cursor-fails-retryable" | "diagnostics-bad-scope-fails"
            );
        let running = attempted && exhausted;
        let completed = attempted && !retry && !exhausted;
        let failures = if exhausted { 20 } else { i32::from(retry) };
        assert_eq!(row.get::<_, &str>("id"), id);
        assert_eq!(row.get::<_, i64>("actor_user_id"), ids.act);
        assert_eq!(
            row.get::<_, Option<i64>>("source_id"),
            diagnostic.then_some(880001)
        );
        assert_eq!(
            row.get::<_, &str>("kind"),
            if diagnostic {
                "diagnostics"
            } else {
                "upgrade_backfill"
            }
        );
        assert_eq!(row.get::<_, i32>("attempt_count"), i32::from(attempted));
        assert_eq!(row.get::<_, i32>("failure_count"), failures);
        assert_eq!(row.get::<_, bool>("leased"), running);
        assert_eq!(row.get::<_, bool>("has_expiry"), running);
        assert_eq!(row.get::<_, bool>("finished"), completed);
        assert_eq!(
            row.get::<_, &str>("state"),
            if running {
                "running"
            } else if completed {
                "completed"
            } else {
                "queued"
            }
        );
        assert_eq!(
            row.get::<_, &str>("next_action"),
            if completed { "none" } else { "wait" }
        );

        let mut progress = match label {
            "backfill-accumulates-cursor" | "oldest-first-one-per-tick" => {
                json!({"processed":7,"linksObserved":3,"conflictsRecorded":0,"nextAfterUserId":"9999999999"})
            }
            "backfill-items" => {
                json!({"processed":0,"linksObserved":0,"conflictsRecorded":0,"nextAfterUserId":(ids.person-1).to_string()})
            }
            "backfill-invalid-cursor-fails-retryable" => json!({"nextAfterUserId":"not-a-number"}),
            _ if diagnostic => json!({"processed":0,"failed":0}),
            _ => panic!("unknown job {label}"),
        };
        if retry {
            progress["lastErrorCode"] = json!("IDENTITY_JOB_EXECUTION");
        }
        if completed && diagnostic {
            let size = diagnostics::check(db, row, &audit[0]).await?;
            progress = json!({"processed":2,"failed":0,"bytes":size});
        } else {
            for key in ["artifact", "artifact_sha256"] {
                assert!(row.get::<_, Option<&[u8]>>(key).is_none());
            }
            for key in ["artifact_manifest", "redaction_counts"] {
                assert!(row.get::<_, Option<&str>>(key).is_none());
            }
            if completed {
                if label == "backfill-items" {
                    progress = json!({"processed":1,"linksObserved":1,"conflictsRecorded":0,"nextAfterUserId":ids.person.to_string()});
                }
                progress["complete"] = json!(true);
                progress["items"] = Value::Null;
            }
        }
        assert_eq!(json_column(row, "progress")?, progress);
    }

    let results=db.query("SELECT job_id::text,sequence,user_id,state,result::text FROM identity_job_results WHERE job_id::text LIKE 'aaaaaaaa-0000-4000-8000-%' ORDER BY job_id,sequence",&[]).await?;
    assert_eq!(
        results.len(),
        usize::from(after && label == "backfill-items")
    );
    for result in &results {
        assert_eq!(
            result.get::<_, &str>(0),
            "aaaaaaaa-0000-4000-8000-000000000001"
        );
        assert_eq!(result.get::<_, i64>(1), 1);
        assert_eq!(result.get::<_, i64>(2), ids.person);
        assert_eq!(result.get::<_, &str>(3), "completed");
        assert_eq!(
            json_column(result, "result")?,
            json!({"linksObserved":1,"conflictsRecorded":0})
        );
    }
    Ok(())
}
