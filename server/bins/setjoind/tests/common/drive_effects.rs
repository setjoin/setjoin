//! Drive transaction invariants shared by the space, version and governance suites.
use crate::common::BoxError;
use crate::drive_checks::{push, rows, uuid, Window};
use serde_json::{json, Value};
use setjoin_conformance::check;

#[test]
fn duplicate_rows_and_extra_state_bumps_are_detected() -> Result<(), BoxError> {
    let state = json!({"spaces":[{"id":1,"change_seq":12}],"changes":[{"space_id":1,"seq":12}]});
    let mut duplicate = state.clone();
    push(&mut duplicate, "changes", json!({"space_id":1,"seq":12}))?;
    assert!(one(&duplicate, "changes", |_| true).is_err());
    assert!(same_rows(&state, &duplicate).is_err());
    duplicate["changes"] = state["changes"].clone();
    duplicate["spaces"][0]["change_seq"] = json!(13);
    assert!(same_rows(&state, &duplicate).is_err());
    Ok(())
}

pub fn one<'a>(
    state: &'a Value,
    table: &str,
    matches: impl Fn(&Value) -> bool,
) -> Result<&'a Value, BoxError> {
    let mut iter = rows(state, table)?.iter().filter(|r| matches(r));
    let row = iter.next().ok_or_else(|| format!("missing {table} row"))?;
    if iter.next().is_some() {
        return Err(format!("ambiguous {table} row").into());
    }
    Ok(row)
}
pub fn id(state: &Value, table: &str, key: &str, number: i64) -> Result<usize, BoxError> {
    let found = one(state, table, |r| r[key] == number)?;
    Ok(rows(state, table)?
        .iter()
        .position(|r| std::ptr::eq(r, found))
        .unwrap())
}
pub fn new_id(before: &Value, after: &Value, table: &str) -> Result<i64, BoxError> {
    let old = rows(before, table)?;
    let new = one(after, table, |r| !old.iter().any(|b| b["id"] == r["id"]))?;
    let number = new["id"].as_i64().ok_or("missing generated id")?;
    if number <= 0
        || old
            .iter()
            .any(|b| b["id"].as_i64().is_some_and(|n| n >= number))
    {
        return Err(format!("non-monotonic {table} id").into());
    }
    Ok(number)
}
/// SQL table membership is unordered. Keep duplicates and every nested array in its original order.
pub fn same_rows(expected: &Value, actual: &Value) -> Result<(), BoxError> {
    fn sorted(state: &Value) -> Value {
        let mut sorted = state.clone();
        for table in sorted.as_object_mut().unwrap().values_mut() {
            if let Some(rows) = table.as_array_mut() {
                rows.sort_by_cached_key(Value::to_string);
            }
        }
        sorted
    }
    Ok(check::same(
        "Drive rows",
        &sorted(expected),
        &sorted(actual),
    )?)
}
pub fn utc(value: &Value) -> Result<String, BoxError> {
    Ok(value
        .as_str()
        .ok_or("missing database timestamp")?
        .parse::<jiff::Timestamp>()?
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string())
}

pub struct Effects<'a> {
    pub wanted: Value,
    pub actual: &'a Value,
    pub window: Window,
    pub drive: Vec<Value>,
    pub access: Vec<Value>,
}
impl<'a> Effects<'a> {
    pub fn new(before: &Value, actual: &'a Value, window: Window) -> Self {
        Self {
            wanted: before.clone(),
            actual,
            window,
            drive: Vec::new(),
            access: Vec::new(),
        }
    }
    pub fn change(&mut self, space: i64, node: i64, op: &str) -> Result<(), BoxError> {
        let index = id(&self.wanted, "spaces", "id", space)?;
        let seq = self.wanted["spaces"][index]["change_seq"].as_i64().unwrap() + 1;
        let event = one(self.actual, "changes", |r| {
            r["space_id"] == space && r["seq"] == seq
        })?;
        let at = self.window.time(event, "at")?;
        self.wanted["spaces"][index]["change_seq"] = json!(seq);
        push(
            &mut self.wanted,
            "changes",
            json!({"space_id":space,"seq":seq,"node_id":node,"op":op,"at":at}),
        )?;
        self.drive.push(json!({"spaceId":space,"seq":seq}));
        Ok(())
    }
    pub fn audit(
        &mut self,
        space: i64,
        user: i64,
        action: &str,
        target: (&str, i64),
        before: Value,
        after: Value,
    ) -> Result<(), BoxError> {
        self.audit_with_notes(space, user, action, target, (before, after), Value::Null)
    }
    pub fn audit_with_notes(
        &mut self,
        space: i64,
        user: i64,
        action: &str,
        (kind, target): (&str, i64),
        (before, after): (Value, Value),
        notes: Value,
    ) -> Result<(), BoxError> {
        let id = rows(&self.wanted, "audit")?
            .iter()
            .filter(|r| r["space_id"] == space)
            .map(|r| r["id"].as_i64().unwrap())
            .max()
            .unwrap_or(0)
            + 1;
        let row = one(self.actual, "audit", |r| {
            r["space_id"] == space && r["id"] == id
        })?;
        let at = self.window.time(row, "occurred_at")?;
        push(
            &mut self.wanted,
            "audit",
            json!({"id":id,"space_id":space,"user_id":user,"action":action,"target_type":kind,"target_id":target,"before_state":before,"after_state":after,"occurred_at":at,"ip":null,"notes":notes}),
        )
    }
    pub fn invalidate(
        &mut self,
        space: i64,
        user: Option<i64>,
        anchor: Option<i64>,
        reason: &str,
    ) -> Result<(), BoxError> {
        let kind = if user.is_some() { "user" } else { "all" };
        let i = id(&self.wanted, "generations", "space_id", space)?;
        let epoch = self.wanted["generations"][i]["epoch"].as_i64().unwrap() + 1;
        let row = one(self.actual, "invalidations", |r| {
            r["space_id"] == space && r["resulting_epoch"] == epoch
        })?;
        let stamp = self.window.time(row, "created_at")?;
        let cursor = row["cursor"]
            .as_i64()
            .ok_or("missing invalidation cursor")?;
        let token = uuid(&row["scan_token"])?;
        assert!(
            cursor > 0
                && rows(&self.wanted, "invalidations")?
                    .iter()
                    .all(|r| r["cursor"].as_i64().unwrap() < cursor && r["scan_token"] != token)
        );
        self.wanted["generations"][i]["epoch"] = json!(epoch);
        self.wanted["generations"][i]["updated_at"] = stamp.clone();
        push(
            &mut self.wanted,
            "invalidations",
            json!({"cursor":cursor,"scan_token":token,"principal_kind":kind,"principal_id":user,"principal_group_id":null,"space_id":space,"anchor_node_id":anchor,"resulting_epoch":epoch,"reason":reason,"created_at":stamp}),
        )?;
        self.access.push(json!({"spaceId":space.to_string(),"cursor":cursor.to_string(),"epoch":epoch.to_string(),"principalKind":kind}));
        Ok(())
    }
    pub fn rate(&mut self, key: &str) -> Result<(), BoxError> {
        let row = one(self.actual, "rate", |r| r["key"] == key)?;
        let minute = row["window_start"]
            .as_str()
            .ok_or("missing counter timestamp")?
            .parse::<jiff::Timestamp>()?;
        assert!(minute.as_second() % 60 == 0 && minute.subsec_nanosecond() == 0);
        assert!(
            minute.as_second() / 60 >= self.window.start.as_second() / 60
                && minute.as_second() / 60 <= self.window.end.as_second() / 60
        );
        let old = self.wanted["rate"].as_array_mut().unwrap();
        let mut count = 1;
        if let Some(i) = old.iter().position(|r| r["key"] == key) {
            let prev = old.remove(i);
            assert!(prev["blocked_until"].is_null());
            if prev["window_start"] == row["window_start"] {
                count += prev["count"].as_i64().unwrap();
            }
        }
        old.push(json!({"key":key,"count":count,"window_start":row["window_start"],"blocked_until":null}));
        Ok(())
    }
}
/// A Drive problem must match the endpoint's precise error mapping. Some storage
/// errors deliberately carry no instance or language negotiation.
pub fn problem(status: u16, path: &str, detail: &str, slug: &str, code: &str) -> (u16, Value) {
    let mut body = check::problem(status, path, detail);
    if !slug.is_empty() {
        body["type"] = json!(format!("https://setjoin.com/problems/drive/{slug}"));
    }
    if !code.is_empty() {
        body["code"] = json!(code);
    }
    (status, body)
}
