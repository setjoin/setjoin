//! Compare committed, scoped rows with an independent copy of the fixture.
//! No timestamp, ID or other field is erased from unchanged rows.
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    harness::{BoxError, Db, Listener},
};
use tokio_postgres::Client;

pub type Result<T> = std::result::Result<T, BoxError>;

/// Table names and predicates are test constants. Only fixture IDs cross the
/// bind boundary. Include both principals and every delegated mailbox.
pub struct Scope {
    pub mailboxes: Vec<i64>,
    pub users: Vec<i64>,
    tables: Vec<(&'static str, &'static str)>,
}

impl Scope {
    pub fn new(mailboxes: Vec<i64>, users: Vec<i64>) -> Self {
        Self {
            mailboxes,
            users,
            tables: vec![
                ("mailboxes", "id=ANY($1)"),
                ("mailbox_audit_log", "mailbox_id=ANY($1)"),
                ("admin_audit_log", "user_id=ANY($2)"),
                ("jmap_entity_state", "mailbox_id=ANY($1)"),
                ("jmap_changes_journal", "mailbox_id=ANY($1)"),
            ],
        }
    }
    pub fn mailbox(&mut self, names: &[&'static str]) {
        self.tables
            .extend(names.iter().map(|&name| (name, "mailbox_id=ANY($1)")));
    }
    pub fn include(&mut self, name: &'static str, predicate: &'static str) {
        self.tables.push((name, predicate));
    }
    pub fn mail(&mut self) {
        self.mailbox(&["messages", "tags"]);
        self.include("message_attachments", "(message_id,received_at) IN (SELECT id,received_at FROM messages WHERE mailbox_id=ANY($1))");
        self.include(
            "imap_membership_uid_ledger",
            "tag_id IN (SELECT id FROM tags WHERE mailbox_id=ANY($1))",
        );
        self.include(
            "message_tags",
            "tag_id IN (SELECT id FROM tags WHERE mailbox_id=ANY($1))",
        );
    }
    pub async fn rows(&self, db: &Client) -> Result<Value> {
        let mut snapshot = json!({});
        let sql = self.tables.iter().map(|(table, filter)| format!(
            "SELECT '{table}', coalesce(jsonb_agg(to_jsonb(t)), '[]'::jsonb)::text FROM {table} AS t WHERE {filter}"
        )).collect::<Vec<_>>().join(" UNION ALL ");
        for row in db.query(&sql, &[&self.mailboxes, &self.users]).await? {
            let name: &str = row.try_get(0)?;
            if snapshot.get(name).is_some() {
                return Err(format!("duplicate table {name}").into());
            }
            snapshot[name] = serde_json::from_str(row.try_get(1)?)?;
        }
        Ok(snapshot)
    }
    pub async fn watch(&self, db: &Db, owner: &Client, channels: &[String]) -> Result<Watch> {
        let mut listeners = Vec::new();
        for name in channels {
            listeners.push((name.clone(), db.listen(name).await?));
        }
        let before = self.rows(owner).await?;
        Ok(Watch {
            listeners,
            before,
            start: now(owner).await?,
        })
    }
}

async fn now(owner: &Client) -> Result<jiff::Timestamp> {
    let raw: String = owner
        .query_one("SELECT to_jsonb(clock_timestamp()) #>> '{}'", &[])
        .await?
        .try_get(0)?;
    Ok(raw.parse()?)
}

pub struct Watch {
    listeners: Vec<(String, Listener)>,
    before: Value,
    start: jiff::Timestamp,
}
impl Watch {
    pub async fn finish(self, scope: &Scope, owner: &Client) -> Result<Effects> {
        self.collect(scope, owner, false).await
    }
    /// WebSocket writes run with the production notify worker. Avoid a
    /// second drainer when observing the notifications that worker sent.
    pub async fn finish_live(self, scope: &Scope, owner: &Client) -> Result<Effects> {
        self.collect(scope, owner, true).await
    }
    async fn collect(self, scope: &Scope, owner: &Client, live: bool) -> Result<Effects> {
        let end = now(owner).await?;
        let mut events = vec![];
        for (name, mut listener) in self.listeners {
            let messages = if live {
                listener.drain_raw(owner).await?
            } else {
                listener.drain(owner).await?
            };
            for payload in messages {
                let data = serde_json::from_str(&payload).unwrap_or_else(|_| json!(payload));
                events.push(json!([name, data]));
            }
        }
        let after = scope.rows(owner).await?;
        if after["admin_audit_log"] != self.before["admin_audit_log"] {
            let valid: bool = owner
                .query_one(
                    "SELECT coalesce(bool_and(a.checksum IS NOT NULL AND a.checksum=public.audit_row_hash(
                    a.id,a.occurred_at,a.user_id,a.ip,a.action,a.target_type,a.target_id,
                    a.before_state,a.after_state,a.notes,
                    (SELECT checksum FROM admin_audit_log p WHERE p.id<a.id ORDER BY p.id DESC LIMIT 1))),false)
                 FROM admin_audit_log a WHERE a.user_id=ANY($1)",
                    &[&scope.users],
                )
                .await?
                .try_get(0)?;
            if !valid {
                return Err("invalid admin audit chain".into());
            }
        }
        Ok(Effects {
            wanted: self.before.clone(),
            before: self.before,
            after,
            start: self.start,
            end,
            events,
            expected_events: vec![],
        })
    }
}

pub struct Effects {
    pub before: Value,
    pub after: Value,
    pub wanted: Value,
    pub start: jiff::Timestamp,
    pub end: jiff::Timestamp,
    pub events: Vec<Value>,
    pub expected_events: Vec<Value>,
}

pub fn matches(row: &Value, key: &Value) -> bool {
    key.as_object()
        .is_some_and(|obj| !obj.is_empty() && obj.iter().all(|(k, v)| row.get(k) == Some(v)))
}
pub fn rows<'a>(state: &'a Value, table: &str) -> Result<&'a [Value]> {
    Ok(state[table]
        .as_array()
        .ok_or_else(|| format!("missing table: {table}"))?)
}

fn index(state: &Value, table: &str, key: &Value) -> Result<usize> {
    let mut candidates = rows(state, table)?
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r, key));
    let (index, _) = candidates
        .next()
        .ok_or_else(|| format!("missing {table} row by {}", keys(key)))?;
    if candidates.next().is_some() {
        return Err(format!("multiple {table} rows by {}", keys(key)).into());
    }
    Ok(index)
}
fn keys(value: &Value) -> String {
    value
        .as_object()
        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(","))
        .unwrap_or_default()
}
pub fn one<'a>(state: &'a Value, table: &str, key: &Value) -> Result<&'a Value> {
    Ok(&state[table][index(state, table, key)?])
}

impl Effects {
    pub fn original(&self, table: &str, key: Value) -> Result<Value> {
        Ok(one(&self.before, table, &key)?.clone())
    }
    pub fn committed(&self, table: &str, key: Value) -> Result<Value> {
        Ok(one(&self.after, table, &key)?.clone())
    }
    /// Find an allocated ID by independently known fields. Repeats can
    /// allocate another row even when every submitted value is the same.
    pub fn allocated(&self, table: &str, key: Value) -> Result<Value> {
        let originals = rows(&self.before, table)?;
        let mut fresh = rows(&self.after, table)?.iter().filter(|row| {
            matches(row, &key)
                && row["id"].is_number()
                && !originals.iter().any(|prior| prior["id"] == row["id"])
        });
        let row = fresh
            .next()
            .ok_or_else(|| format!("missing new {table} by {}", keys(&key)))?;
        if fresh.next().is_some() {
            return Err(format!("duplicate new {table} by {}", keys(&key)).into());
        }
        Ok(row.clone())
    }
    pub fn stamp(&self, value: &Value) -> Result<Value> {
        let when: jiff::Timestamp = value.as_str().ok_or("expected timestamp")?.parse()?;
        if when < self.start || when > self.end {
            return Err("timestamp outside request".into());
        }
        Ok(value.clone())
    }
    pub fn patch(&mut self, table: &str, key: Value, fields: Value) -> Result<()> {
        let i = index(&self.wanted, table, &key)?;
        let row = self.wanted[table][i]
            .as_object_mut()
            .ok_or("expected row")?;
        for (k, v) in fields.as_object().ok_or("expected changes")? {
            *row.get_mut(k)
                .ok_or_else(|| format!("unknown column {table}.{k}"))? = v.clone();
        }
        Ok(())
    }
    pub fn bump(&mut self, table: &str, key: Value, field: &str, delta: i64) -> Result<i64> {
        let n = one(&self.wanted, table, &key)?[field]
            .as_i64()
            .ok_or_else(|| format!("missing {table}.{field}"))?
            + delta;
        self.patch(table, key, json!({field:n}))?;
        Ok(n)
    }
    pub fn delete(&mut self, table: &str, key: Value) -> Result<Value> {
        let i = index(&self.wanted, table, &key)?;
        Ok(self.wanted[table]
            .as_array_mut()
            .ok_or("expected table")?
            .remove(i))
    }
    /// Declare every non-null column. Unspecified optional columns must be
    /// present as SQL NULL. The key must select exactly one committed row.
    pub fn insert(&mut self, table: &str, key: Value, fields: Value) -> Result<Value> {
        if rows(&self.wanted, table)?.iter().any(|r| matches(r, &key)) {
            return Err(format!("expected fresh {table} key {}", keys(&key)).into());
        }
        let record = self.committed(table, key.clone())?;
        let mut expected = key;
        for (k, v) in fields.as_object().ok_or("expected new row fields")? {
            expected[k] = v.clone();
        }
        for name in record.as_object().ok_or("expected row")?.keys() {
            if expected.get(name).is_none() {
                expected[name] = Value::Null;
            }
        }
        check::same(table, &expected, &record)?;
        self.wanted[table]
            .as_array_mut()
            .ok_or("expected table")?
            .push(expected);
        Ok(record)
    }
    pub fn notify(&mut self, channel: impl AsRef<str>, payload: Value) {
        self.expected_events
            .push(json!([channel.as_ref(), payload]));
    }
    pub fn verify(&self) -> Result<()> {
        // Each channel has a separate listener. Draining them cannot
        // establish a total order between channels. Preserve order within each.
        let ordered = |events: &[Value]| {
            let mut sorted = events.to_owned();
            sorted.sort_by(|a, b| a[0].as_str().cmp(&b[0].as_str()));
            Value::Array(sorted)
        };
        check::same(
            "notifications",
            &ordered(&self.expected_events),
            &ordered(&self.events),
        )?;
        compare_tables(&self.wanted, &self.after)?;
        Ok(())
    }
    pub fn unchanged(&self) -> bool {
        self.expected_events.is_empty() && self.wanted == self.before
    }
}

pub fn uuid(value: &Value) -> Result<&str> {
    let id = value.as_str().ok_or("expected UUID")?;
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
    {
        return Err("invalid allocated UUID".into());
    }
    Ok(id)
}

pub fn generated_id(row: &Value) -> Result<i64> {
    row["id"]
        .as_i64()
        .filter(|&i| i > 0)
        .ok_or_else(|| "missing positive row id".into())
}

/// Tables are bags, while notifications, method calls and JSON arrays are
/// sequences. Keep multiplicity, nested array order and every column intact.
pub fn compare_tables(want: &Value, got: &Value) -> Result<()> {
    for (name, w) in want.as_object().ok_or("expected tables")? {
        let g = got
            .get(name)
            .ok_or_else(|| format!("missing table {name}"))?;
        if g == w {
            continue;
        }
        let ordered = |v: &Value| -> Result<Value> {
            let mut records = v.as_array().ok_or("expected records")?.clone();
            records.sort_by_cached_key(Value::to_string);
            Ok(Value::Array(records))
        };
        check::same(name, &ordered(w)?, &ordered(g)?)?;
    }
    if got.as_object().ok_or("missing tables")?.len()
        != want.as_object().ok_or("missing tables")?.len()
    {
        return Err("unexpected tables".into());
    }
    Ok(())
}

#[test]
fn rows_compare_owners_timestamps_ids_and_multiplicity() {
    let records = json!({"mail":[{"id":11,"box":3,"at":"t1"},{"id":12,"box":9,"at":"t2"}]});
    let a = &records["mail"][0];
    let b = &records["mail"][1];
    compare_tables(&records, &json!({"mail":[b,a]})).unwrap();
    for bad in [
        json!([a]),
        json!([a, b, b]),
        json!([a,{"id":13,"box":9,"at":"t2"}]),
        json!([a,{"id":12,"box":3,"at":"t2"}]),
        json!([a,{"id":12,"box":9,"at":"t3"}]),
    ] {
        assert!(compare_tables(&records, &json!({"mail":bad})).is_err());
    }
}
