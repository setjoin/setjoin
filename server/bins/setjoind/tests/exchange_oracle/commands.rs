//! Build the expected committed operation from the two tenant fixtures.
//! Generated identities must name exactly one new row in the intended table.
use super::*;
use sha2::{Digest, Sha256};
use state::Effects;

fn created(e: &mut Effects, fx: &Fx, action: &str) -> Result<Value, BoxError> {
    let s = &fx.spec;
    let (row, id, resource, table, command) = if action == "create-project" {
        let (id, created) = e.inserted("projects")?;
        let time = e.time.check(&created["created_at"])?;
        let row = json!({"id":id,"domain_id":fx.a.domain,"name":"Created Project","state":"active",
            "retention_until":null,"created_by":fx.a.user,"created_at":time,"updated_at":time});
        let command = format!(
            r#"{{"domainId":{},"name":"Created Project","retentionUntil":null}}"#,
            fx.a.domain
        );
        e.events
            .push(json!({"event":"project.created","projectId":id}));
        (row, id, "project", "projects", command)
    } else {
        let (id, created) = e.inserted("runs")?;
        let time = e.time.check(&created["created_at"])?;
        let row = json!({"id":id,"project_id":fx.pa,"generation":2,"state":"created","support_cell_id":s["supportCellId"],
          "support_cell_digest":s["supportCellDigest"],"registry_version":s["registryVersion"],"registry_digest":s["registryDigest"],
          "catalog_version":s["catalogVersion"],"collector_version":s["collectorVersion"],"checkpoint":{},"error_code":null,"created_by":fx.a.user,
          "created_at":time,"updated_at":time,"completed_at":null});
        let command = format!(
            r#"{{"supportCellId":{},"supportCellDigest":{},"registryVersion":{},"registryDigest":{},"catalogVersion":{},"collectorVersion":{}}}"#,
            s["supportCellId"],
            s["supportCellDigest"],
            s["registryVersion"],
            s["registryDigest"],
            s["catalogVersion"],
            s["collectorVersion"]
        );
        e.events
            .push(json!({"event":"run.created","projectId":fx.pa,"runId":id}));
        (row, id, "run", "runs", command)
    };
    e.add(table, &row)?;
    let operation = format!("{resource}.create");
    let timestamp = e.time.check(&e.actual["idempotency"][0]["created_at"])?;
    e.add(
        "idempotency",
        &json!({"idempotency_key":plan::KEY,"actor_id":fx.a.user,
        "operation":operation,"payload_sha256":format!("{:x}",Sha256::digest(command.as_bytes())),
        "result":row,"created_at":timestamp}),
    )?;
    e.audit_write(fx.a.user, &operation, resource, id, &row, None);
    Ok(row)
}

async fn resolve(
    c: &tokio_postgres::Client,
    fx: &Fx,
    registry: &Value,
    e: &mut Effects,
) -> Result<Value, BoxError> {
    let (id, actual) = e.inserted("claims")?;
    let capabilities = registry["capabilities"]
        .as_array()
        .ok_or("registry capability list")?
        .iter()
        .map(|v| v["id"].as_str().ok_or("registry capability id"))
        .collect::<Result<Vec<_>, _>>()?;
    if capabilities.is_empty() {
        return Err("registry must contain capabilities".into());
    }
    // Registry order is the database collation, which also orders punctuation.
    let capabilities: Vec<String> = c
        .query_one(
            "SELECT array_agg(capability ORDER BY capability) FROM unnest($1::text[]) capability",
            &[&capabilities],
        )
        .await?
        .get(0);
    let rows = capabilities
        .into_iter()
        .map(|id| {
            json!({"capabilityId":id,"mapping":"none","decision":"pending",
        "assessmentState":"unassessed","evidenceTier":"unassessed","claimState":"unassessed"})
        })
        .collect::<Vec<_>>();
    let projection = json!({"schemaVersion":"setjoin.exchange.claim-snapshot/v1","phase":"V1A","replacementReady":false,
        "runId":fx.ra,"runGeneration":1,"registryDigest":fx.spec["registryDigest"],"supportCellDigest":fx.spec["supportCellDigest"],
        "supportCellStale":false,"rows":rows});
    // The digest covers the database's jsonb text representation of the expected
    // projection, including the generated run id.
    let canonical: String = c
        .query_one("SELECT $1::text::jsonb::text", &[&projection.to_string()])
        .await?
        .get(0);
    let digest = format!("{:x}", Sha256::digest(canonical.as_bytes()));
    let row = json!({"id":id,"run_id":fx.ra,"run_generation":1,"registry_digest":fx.spec["registryDigest"],
        "support_cell_digest":fx.spec["supportCellDigest"],"projection":projection,"projection_digest":digest,
        "resolved_by":fx.a.user,"resolved_at":e.time.check(&actual["resolved_at"])?,"invalidated_at":null,"invalidation_reason":null});
    e.add("claims", &row)?;
    Ok(row)
}

pub async fn apply(
    c: &tokio_postgres::Client,
    fx: &Fx,
    registry: &Value,
    e: &mut Effects,
    action: &str,
    kind: &str,
) -> Result<(u16, Value), BoxError> {
    let actor = fx.a.user;
    let run = fx.ra;
    Ok(match (action, kind) {
        ("create-project" | "create-run", "success") => (201, created(e, fx, action)?),
        ("create-project" | "create-run", "repeat") => {
            let mut response = e.expected["idempotency"][0]["result"].clone();
            if response["id"].as_i64().is_none() {
                return Err("missing idempotency result".into());
            }
            response["replayed"] = json!(true);
            (201, response)
        }
        ("transition", "success" | "generation-clash") => {
            let row = e.advance_run(fx, "preflight")?;
            e.audit_write(actor, "run.transition", "run", run, &row, None);
            e.events
                .push(json!({"event":"run.transition","runId":run,"state":"preflight"}));
            (200, row)
        }
        ("decision", "success") => {
            let (id, actual) = e.inserted("decisions")?;
            let row = json!({"id":id,"run_id":run,"capability_id":"EX-CALENDAR-VISIBILITY","outcome_mapping":"native",
                "decision":"accepted","reason":"reviewed migration","waiver_expires_at":null,"actor_id":actor,
                "decided_at":e.time.check(&actual["decided_at"])?});
            e.add("decisions", &row)?;
            let updated = e.advance_run(fx, "partial")?;
            let claim = check::row_mut(&mut e.expected["claims"], "run_id", &json!(run))?;
            claim["invalidated_at"] = updated["updated_at"].clone();
            claim["invalidation_reason"] = json!("decision_changed");
            e.audit_write(
                actor,
                "decision.set",
                "run",
                run,
                &row,
                Some("reviewed migration"),
            );
            e.events.push(
                json!({"event":"decision.set","runId":run,"capabilityId":"EX-CALENDAR-VISIBILITY"}),
            );
            (200, row)
        }
        ("attestation", "success" | "repeat") => {
            let row = if kind == "repeat" {
                check::row_mut(&mut e.expected["attestations"], "run_id", &json!(run))?.clone()
            } else {
                let (id, actual) = e.inserted("attestations")?;
                let row = json!({"id":id,"run_id":run,"kind":"handling","subject_digest":"b".repeat(64),
                    "statement":{"basis":"independent review","count":1},"actor_id":actor,"issued_at":e.time.check(&actual["issued_at"])?,"revoked_at":null});
                e.add("attestations", &row)?;
                row
            };
            e.audit_write(actor, "attestation.create", "run", run, &row, None);
            e.events
                .push(json!({"event":"attestation.created","runId":run,"kind":"handling"}));
            (201, row)
        }
        ("resolve", "success" | "repeat") => {
            let row = if kind == "repeat" {
                check::row_mut(&mut e.expected["claims"], "run_id", &json!(run))?.clone()
            } else {
                resolve(c, fx, registry, e).await?
            };
            e.audit_write(
                actor,
                "claim.resolve",
                "run",
                run,
                &json!({"projectionDigest":row["projection_digest"]}),
                None,
            );
            (201, row)
        }
        ("delete", "success" | "repeat") => {
            let (id, actual) = e.inserted("deletions")?;
            let time = e.time.check(&actual["requested_at"])?;
            let row = json!({"id":id,"project_id":fx.pa,"run_id":null,"artifact_id":null,"scope":"project",
                "state":"requested","reason":"retention expired","requested_by":actor,"requested_at":time,"updated_at":time});
            e.add("deletions", &row)?;
            let key = json!(fx.pa);
            let updated = e
                .time
                .check(&check::row_mut(&mut e.actual["projects"], "id", &key)?["updated_at"])?;
            let project = check::row_mut(&mut e.expected["projects"], "id", &key)?;
            project["state"] = json!("deletion_pending");
            project["updated_at"] = updated;
            e.audit_write(
                actor,
                "delete.request",
                "project",
                fx.pa,
                &row,
                Some("retention expired"),
            );
            e.events
                .push(json!({"event":"deletion.requested","projectId":fx.pa,"scope":"project"}));
            (202, row)
        }
        _ => return Err(format!("missing Exchange command expectation {action}/{kind}").into()),
    })
}
