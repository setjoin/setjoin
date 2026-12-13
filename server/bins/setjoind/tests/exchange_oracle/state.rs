//! The seed belongs to two tenants. Every call checks its entire committed
//! result, including all rows belonging to the second tenant.
use super::*;
use tokio_postgres::Client;

pub async fn state(c: &Client, fx: &Fx) -> Result<Value, BoxError> {
    let domains = [fx.a.domain, fx.b.domain];
    let actors = [fx.a.user, fx.b.user];
    let mut out = json!({});
    for (name, table, scope, sort) in [
        ("projects", "projects", "domain_id", "id"),
        ("runs", "runs", "project_id", "id"),
        ("idempotency", "idempotency", "actor_id", "idempotency_key"),
        ("deletions", "deletion_requests", "project_id", "id"),
        ("receipts", "receipts", "created_by", "id"),
        ("artifacts", "artifacts", "run_id", "id"),
        ("claims", "claim_snapshots", "run_id", "id"),
        ("decisions", "decisions", "run_id", "id"),
        ("attestations", "attestations", "run_id", "id"),
        ("evidence", "evidence", "run_id", "id"),
        ("publications", "publications", "run_id", "id"),
        (
            "tombstones",
            "tombstones",
            "run_id",
            "run_id,artifact_digest",
        ),
    ] {
        let scope_ids = match scope {
            "domain_id" => domains.to_vec(),
            "actor_id" | "created_by" => actors.to_vec(),
            key => out[if key == "project_id" {
                "projects"
            } else {
                "runs"
            }]
            .as_array()
            .ok_or("missing parent rows")?
            .iter()
            .map(|row| row["id"].as_i64().ok_or("parent id"))
            .collect::<Result<Vec<_>, _>>()?,
        };
        // Only the allow-listed identifiers above enter SQL.
        let sql=format!("SELECT to_jsonb(x)::text FROM exchange_assessment_{table} x WHERE {scope}=ANY($1) ORDER BY {sort}");
        let rows = c
            .query(&sql, &[&scope_ids])
            .await?
            .into_iter()
            .map(|row| serde_json::from_str::<Value>(&row.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?;
        out[name] = Value::Array(rows);
    }
    let operations = c
        .query(
            "SELECT to_jsonb(r)::text FROM rust_operation_receipts r \
         WHERE family='F05' ORDER BY committed_at,operation_id",
            &[],
        )
        .await?;
    out["operations"] = Value::Array(
        operations
            .into_iter()
            .map(|row| serde_json::from_str(&row.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?,
    );
    Ok(out)
}

async fn now(c: &Client) -> Result<jiff::Timestamp, BoxError> {
    let time: String = c
        .query_one("SELECT to_jsonb(clock_timestamp())#>>'{}'", &[])
        .await?
        .get(0);
    Ok(time.parse()?)
}

pub async fn audit_start(c: &Client) -> Result<i64, BoxError> {
    Ok(
        c.query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0),
    )
}

pub struct Span(jiff::Timestamp, jiff::Timestamp);
impl Span {
    pub fn check(&self, t: &Value) -> Result<Value, BoxError> {
        let v: jiff::Timestamp = t.as_str().ok_or("expected timestamp")?.parse()?;
        if v < self.0 || v > self.1 {
            return Err("timestamp outside operation".into());
        }
        Ok(t.clone())
    }
}

pub struct Effects {
    pub expected: Value,
    pub actual: Value,
    pub audit: Vec<Value>,
    pub events: Vec<Value>,
    pub changed: Vec<Value>,
    pub time: Span,
}

pub struct Watch {
    before: Value,
    start: jiff::Timestamp,
    audit: i64,
    events: setjoin_conformance::harness::Listener,
    changed: setjoin_conformance::harness::Listener,
}

impl Watch {
    pub async fn start(db: &Db, c: &Client, fx: &Fx) -> Result<Self, BoxError> {
        Ok(Self {
            before: state(c, fx).await?,
            audit: audit_start(c).await?,
            events: db.listen("exchange_assessment").await?,
            changed: db.listen("exchange_assessment_changed").await?,
            start: now(c).await?,
        })
    }
    pub async fn finish(&self, c: &Client, fx: &Fx) -> Result<Effects, BoxError> {
        Ok(Effects {
            time: Span(self.start, now(c).await?),
            expected: self.before.clone(),
            actual: state(c, fx).await?,
            audit: vec![],
            events: vec![],
            changed: vec![],
        })
    }

    pub async fn verify(mut self, c: &Client, mut effects: Effects) -> Result<(), BoxError> {
        check::same("Exchange state", &effects.expected, &effects.actual)?;
        let audit = c
            .query(
                "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
                &[&self.audit],
            )
            .await?;
        if audit.len() != effects.audit.len() {
            return Err(format!(
                "expected {} audit entries, got {}",
                effects.audit.len(),
                audit.len()
            )
            .into());
        }
        for (want, row) in effects.audit.iter_mut().zip(audit) {
            let value: Value = serde_json::from_str(&row.get::<_, String>(0))?;
            if value["id"].as_i64().is_none_or(|id| id <= self.audit)
                || value["checksum"].as_str().is_none_or(str::is_empty)
            {
                return Err("invalid audit sequence or checksum".into());
            }
            want["id"] = value["id"].clone();
            want["occurred_at"] = effects.time.check(&value["occurred_at"])?;
            want["checksum"] = value["checksum"].clone();
            check::same("Exchange audit", want, &value)?;
        }
        for (name, listener, want) in [
            ("exchange_assessment", &mut self.events, effects.events),
            (
                "exchange_assessment_changed",
                &mut self.changed,
                effects.changed,
            ),
        ] {
            let got = listener
                .drain(c)
                .await?
                .iter()
                .map(|s| serde_json::from_str(s))
                .collect::<Result<Vec<Value>, _>>()?;
            check::same(name, &Value::Array(want), &Value::Array(got))?;
        }
        Ok(())
    }
}

impl Effects {
    /// The command receipt is distinct from a signed artifact or deletion receipt.
    /// Stored artifact replies and the audited reducer's no-op create path
    /// both leave the first receipt unchanged.
    pub fn command(&mut self, action: &str, kind: &str, status: u16) -> Result<(), BoxError> {
        let name = match (action, kind) {
            (_, "denied") => "console.denied",
            ("create-project", "reason-required") => "exchange.reason_missing",
            _ if status >= 400 => return Ok(()),
            ("registry" | "projects" | "runs" | "audit", _)
            | ("create-project" | "create-run" | "bundle" | "publish", "repeat") => return Ok(()),
            ("create-project", _) => "exchange.project.create",
            ("create-run", _) => "exchange.run.create",
            ("transition", _) => "exchange.run.transition",
            ("attestation", _) => "exchange.attestation.create",
            ("decision", _) => "exchange.decision.set",
            ("resolve", _) => "exchange.claim.resolve",
            ("delete", _) => "exchange.delete.request",
            ("bundle", _) => "exchange.artifact.commit",
            ("publish", _) => "exchange.publication.create",
            _ => return Err(format!("unknown Exchange command {action}").into()),
        };
        let index = self.expected["operations"]
            .as_array()
            .ok_or("missing command list")?
            .len();
        let row = &self.actual["operations"][index];
        let id = row["operation_id"]
            .as_str()
            .ok_or("missing command receipt")?;
        if id == "00000000-0000-0000-0000-000000000000" {
            return Err("empty command id".into());
        }
        let expected = json!({"operation_id":id,"family":"F05","command":name,
            "committed_at":self.time.check(&row["committed_at"])?});
        self.add("operations", &expected)
    }

    pub fn audit_write(
        &mut self,
        actor: i64,
        action: &str,
        target: &str,
        id: i64,
        data: &Value,
        notes: Option<&str>,
    ) {
        self.audit.push(json!({
            "user_id":actor,"action":format!("exchange.assessment.{action}"),
            "target_type":format!("exchange_assessment_{target}"),"target_id":id,
            "before_state":null,"after_state":data,"ip":null,"notes":notes
        }));
    }
    pub fn inserted(&self, table: &str) -> Result<(i64, &Value), BoxError> {
        let n = self.expected[table]
            .as_array()
            .ok_or("missing expected collection")?
            .len();
        let rows = self.actual[table]
            .as_array()
            .ok_or("missing actual collection")?;
        if rows.len() != n + 1 {
            return Err(format!("{table} must gain exactly one row").into());
        }
        let id = rows[n]["id"]
            .as_i64()
            .filter(|id| *id > 0)
            .ok_or("generated id")?;
        if rows[..n].iter().any(|r| r["id"] == id) {
            return Err("duplicate generated id".into());
        }
        Ok((id, &rows[n]))
    }
    pub fn add(&mut self, table: &str, row: &Value) -> Result<(), BoxError> {
        self.expected[table]
            .as_array_mut()
            .ok_or("expected collection")?
            .push(row.clone());
        Ok(())
    }
    pub fn advance_run(&mut self, fx: &Fx, state: &str) -> Result<Value, BoxError> {
        let key = json!(fx.ra);
        let time = self
            .time
            .check(&check::row_mut(&mut self.actual["runs"], "id", &key)?["updated_at"])?;
        let run = check::row_mut(&mut self.expected["runs"], "id", &key)?;
        run["updated_at"] = time;
        run["generation"] = json!(2);
        run["state"] = json!(state);
        Ok(run.clone())
    }
}
