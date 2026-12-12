//! Read the complete operation window on both test accounts. The HTTP handler
//! and the worker use separate application and worker connections.
use super::*;
use setjoin_conformance::harness::Listener;
use tokio_postgres::Client;

async fn snapshot(c: &Client, fx: &Fx) -> Result<Value, BoxError> {
    let users = vec![fx.a.user, fx.b.user];
    let boxes = vec![fx.a.mailbox, fx.b.mailbox];
    let mut state = json!({});
    for (name,sql,ids) in [
        ("jobs","SELECT to_jsonb(j)::text FROM migration_jobs j WHERE j.user_id=ANY($1) ORDER BY id",&users),
        ("mailboxes","SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id",&boxes),
        ("messages","SELECT to_jsonb(m)::text FROM messages m WHERE m.mailbox_id=ANY($1) ORDER BY id",&boxes),
        ("membership","SELECT to_jsonb(mt)::text FROM message_tags mt JOIN messages m ON m.id=mt.message_id AND m.received_at=mt.received_at WHERE m.mailbox_id=ANY($1) ORDER BY mt.message_id,mt.tag_id",&boxes),
        ("ledger","SELECT to_jsonb(l)::text FROM imap_membership_uid_ledger l JOIN tags t ON t.id=l.tag_id WHERE t.mailbox_id=ANY($1) ORDER BY l.message_id,l.tag_id",&boxes),
        ("tags","SELECT to_jsonb(t)::text FROM tags t WHERE t.mailbox_id=ANY($1) ORDER BY id",&boxes),
        ("calendars","SELECT to_jsonb(x)::text FROM calendars x WHERE mailbox_id=ANY($1) ORDER BY id",&boxes),
        ("books","SELECT to_jsonb(x)::text FROM addressbooks x WHERE mailbox_id=ANY($1) ORDER BY id",&boxes),
        ("events","SELECT to_jsonb(e)::text FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=ANY($1) ORDER BY e.id",&boxes),
        ("contacts","SELECT to_jsonb(c)::text FROM contacts c JOIN addressbooks b ON b.id=c.addressbook_id WHERE b.mailbox_id=ANY($1) ORDER BY c.id",&boxes),
        ("reconcile","SELECT to_jsonb(r)::text FROM migration_thread_reconcile_jobs r JOIN migration_jobs j ON j.id=r.job_id WHERE j.user_id=ANY($1) ORDER BY r.job_id",&users),
        ("instances","SELECT to_jsonb(i)::text FROM migration_source_instances i JOIN migration_jobs j ON j.id=i.job_id WHERE j.user_id=ANY($1) ORDER BY i.job_id",&users),
        ("objects","SELECT to_jsonb(o)::text FROM migration_source_objects o JOIN migration_source_instances i ON i.id=o.source_instance_id JOIN migration_jobs j ON j.id=i.job_id WHERE j.user_id=ANY($1) ORDER BY i.job_id,o.object_type,o.source_object_id",&users),
        ("operations","SELECT to_jsonb(o)::text FROM migration_object_operations o JOIN migration_jobs j ON j.id=o.job_id WHERE j.user_id=ANY($1) ORDER BY o.job_id,o.object_type,o.source_object_id",&users),
        ("checkpoints","SELECT to_jsonb(c)::text FROM migration_checkpoints c JOIN migration_jobs j ON j.id=c.job_id WHERE j.user_id=ANY($1) ORDER BY c.job_id,c.scope_key,c.cursor_kind",&users),
        ("consents","SELECT to_jsonb(x)::text FROM m365_consent_states x WHERE actor_user_id=ANY($1) ORDER BY id",&users),
    ]{
        let rows=c.query(sql,&[ids]).await?.iter().map(|row|serde_json::from_str(&row.get::<_,String>(0))).collect::<Result<Vec<Value>,_>>()?;
        state[name]=Value::Array(rows);
    }
    let receipts = c
        .query(
            "SELECT to_jsonb(r)::text FROM rust_operation_receipts r \
         WHERE family='F05' ORDER BY committed_at,operation_id",
            &[],
        )
        .await?;
    state["receipts"] = Value::Array(
        receipts
            .into_iter()
            .map(|row| serde_json::from_str(&row.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let keys = plan::KEYS.map(String::from).to_vec();
    let rows = c
        .query(
            "SELECT to_jsonb(s)::text FROM system_config s WHERE key=ANY($1) ORDER BY key",
            &[&keys],
        )
        .await?;
    let mut profiles = json!({});
    for row in rows {
        let v: Value = serde_json::from_str(&row.get::<_, String>(0))?;
        let key = v["key"].as_str().ok_or("missing profile key")?.to_owned();
        profiles[&key] = v;
    }
    state["profiles"] = profiles;
    state["audit_policy"] = serde_json::from_str(
        &c.query_one(
            "SELECT to_jsonb(p)::text FROM audit_policy p WHERE id=1",
            &[],
        )
        .await?
        .get::<_, String>(0),
    )?;
    Ok(state)
}

pub async fn audit_start(c: &Client) -> Result<i64, BoxError> {
    Ok(
        c.query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0),
    )
}
async fn now(c: &Client) -> Result<jiff::Timestamp, BoxError> {
    let time: String = c
        .query_one("SELECT to_jsonb(clock_timestamp())#>>'{}'", &[])
        .await?
        .get(0);
    Ok(time.parse()?)
}

pub struct Changes {
    pub expected: Value,
    pub actual: Value,
    pub audit: Vec<Value>,
    pub notify: Value,
    pub io: Vec<Value>,
    pub keys: Vec<String>,
    start: jiff::Timestamp,
    end: jiff::Timestamp,
}

impl Changes {
    pub fn timestamp(&self, t: &Value) -> Result<Value, BoxError> {
        let v: jiff::Timestamp = t.as_str().ok_or("expected timestamp")?.parse()?;
        if v < self.start || v > self.end {
            return Err("timestamp outside migration operation".into());
        }
        Ok(t.clone())
    }

    pub fn note(&mut self, name: &str, mailbox: i64, v: Value) -> Result<(), BoxError> {
        let channel = format!("{name}:{mailbox}");
        self.notify[&channel]
            .as_array_mut()
            .ok_or("unexpected channel")?
            .push(v);
        Ok(())
    }

    pub fn add(&mut self, name: &str, v: Value) -> Result<(), BoxError> {
        self.expected[name]
            .as_array_mut()
            .ok_or("missing collection")?
            .push(v);
        Ok(())
    }

    pub fn identity(&self, name: &str) -> Result<i64, BoxError> {
        let id = self.next(name)?["id"]
            .as_i64()
            .ok_or("expected numeric id")?;
        let last = self.expected[name]
            .as_array()
            .and_then(|rows| rows.last())
            .and_then(|row| row["id"].as_i64())
            .unwrap_or_default();
        if id <= last {
            return Err(format!("expected new {name} identity").into());
        }
        Ok(id)
    }

    pub fn next(&self, name: &str) -> Result<Value, BoxError> {
        let n = self.expected[name]
            .as_array()
            .ok_or("expected collection")?
            .len();
        self.actual[name]
            .get(n)
            .cloned()
            .ok_or_else(|| format!("missing new {name} row").into())
    }

    pub fn receipt(&mut self, command: &str) -> Result<(), BoxError> {
        let receipt = self.next("receipts")?;
        if receipt["operation_id"]
            .as_str()
            .is_none_or(|id| id.len() != 36 || id == "00000000-0000-0000-0000-000000000000")
        {
            return Err("missing migration receipt id".into());
        }
        self.add(
            "receipts",
            json!({
                "operation_id":receipt["operation_id"],"family":"F05","command":command,
                "committed_at":self.timestamp(&receipt["committed_at"])?,
            }),
        )
    }

    pub fn denial(&mut self, fx: &Fx, label: &str, path: &str) {
        let permission = if label.ends_with("foreign") {
            format!(
                "org-wide-only surface (domain-scoped principal; domain={})",
                fx.a.domain
            )
        } else {
            "mail.pipeline".into()
        };
        let target = path.split_once('?').map_or(path, |(head, _)| head);
        self.audit.push(json!({"user_id":null,"action":"console.denied","target_type":"console","target_id":null,
            "before_state":{"actor":"x@test","target":target,"missingPermission":permission},"after_state":null,
            "notes":target,"ip":null}));
    }

    pub fn consent(&mut self, fx: &Fx, code: u16, full: bool) -> Result<(), BoxError> {
        let actual = check::row_mut(
            &mut self.actual["consents"],
            "actor_user_id",
            &json!(fx.a.user),
        )?;
        let time = actual["consumed_at"].clone();
        let time = self.timestamp(&time)?;
        check::row_mut(
            &mut self.expected["consents"],
            "actor_user_id",
            &json!(fx.a.user),
        )?["consumed_at"] = time;
        self.receipt("migration.m365.consume")?;
        if code == 302 {
            self.receipt("migration.m365.complete")?;
            use setjoin_mailboxes::migration::{unseal, Unsealed};
            let key = "m365.app";
            let open = |v: &Value| match unseal(&v["value"].to_string(), &plan::root()) {
                Unsealed::Plain(v) => Ok(v),
                _ => Err("missing sealed Microsoft 365 profile"),
            };
            let actual = &self.actual["profiles"][key];
            let before = &self.expected["profiles"][key];
            let mut desired = open(before)?;
            desired["tenant_id"] = json!("candidate");
            check::same("verified tenant identity", &desired, &open(actual)?)?;
            if actual["value"] == before["value"] || actual["encrypted"] != true {
                return Err("profile not replaced".into());
            }
            let updated = self.timestamp(&actual["updated_at"])?;
            let expected = &mut self.expected["profiles"][key];
            expected["value"] = actual["value"].clone();
            expected["updated_at"] = updated;
            if full {
                self.audit.push(json!({"user_id":fx.a.user,"action":"m365_consent_completed","target_type":"system_config",
                "target_id":null,"ip":null,"before_state":null,"after_state":null,"notes":"tenant=candidate cloud=global"}));
            }
        }
        Ok(())
    }
}

pub struct Window {
    state: Value,
    listeners: Vec<(String, Listener)>,
    keys: Vec<String>,
    start: jiff::Timestamp,
    audit: i64,
}

impl Window {
    pub async fn begin(
        db: &Db,
        c: &Client,
        fx: &Fx,
        s3: &fake_s3::DriveS3,
    ) -> Result<Self, BoxError> {
        let state = snapshot(c, fx).await?;
        let mut listeners = vec![];
        for mailbox in [fx.a.mailbox, fx.b.mailbox] {
            for event in ["calendar", "contact", "email", "tag", "thread"] {
                let channel = format!("{event}:{mailbox}");
                let listener = db.listen(&channel).await?;
                listeners.push((channel, listener));
            }
        }
        Ok(Self {
            state,
            listeners,
            keys: s3.keys(),
            audit: audit_start(c).await?,
            start: now(c).await?,
        })
    }

    pub async fn finish(&self, c: &Client, fx: &Fx) -> Result<Changes, BoxError> {
        let mut notify = json!({});
        for (channel, _) in &self.listeners {
            notify[channel] = json!([]);
        }
        Ok(Changes {
            expected: self.state.clone(),
            actual: snapshot(c, fx).await?,
            audit: vec![],
            notify,
            io: vec![],
            keys: self.keys.clone(),
            start: self.start,
            end: now(c).await?,
        })
    }

    pub async fn verify(
        self,
        c: &Client,
        s3: &fake_s3::DriveS3,
        mut e: Changes,
    ) -> Result<(), BoxError> {
        check::same("migration state", &e.expected, &e.actual)?;
        check::same("S3 operations", &json!(e.io), &json!(s3.take_log()))?;
        e.keys.sort_unstable();
        e.keys.dedup();
        check::same("retained objects", &json!(e.keys), &json!(s3.keys()))?;
        let rows = c
            .query(
                "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
                &[&self.audit],
            )
            .await?;
        if rows.len() != e.audit.len() {
            return Err(format!(
                "expected {} migration audit entries, got {}",
                e.audit.len(),
                rows.len()
            )
            .into());
        }
        for (row, want) in rows.iter().zip(&e.audit) {
            let v: Value = serde_json::from_str(&row.get::<_, String>(0))?;
            if v["id"].as_i64().is_none_or(|n| n <= self.audit)
                || v["checksum"].as_str().is_none_or(str::is_empty)
            {
                return Err("invalid migration audit metadata".into());
            }
            let mut expected = want.clone();
            expected["id"] = v["id"].clone();
            expected["checksum"] = v["checksum"].clone();
            expected["occurred_at"] = e.timestamp(&v["occurred_at"])?;
            check::same("migration audit", &expected, &v)?;
        }
        for (channel, mut listener) in self.listeners {
            let observed = listener
                .drain(c)
                .await?
                .iter()
                .map(|s| serde_json::from_str(s))
                .collect::<Result<Vec<Value>, _>>()?;
            check::same(&channel, &e.notify[&channel], &Value::Array(observed))?;
        }
        Ok(())
    }
}
