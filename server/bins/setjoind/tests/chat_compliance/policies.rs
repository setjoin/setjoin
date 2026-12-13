//! The policy table and its public response use two PostgreSQL timestamp formats.
use super::*;
use chat_contract::append;
use views::timestamp;

const POLICY: &str = "chat.policy";
const FIRST: i64 = 962001;

fn effective_at(value: &Value) -> Result<String, BoxError> {
    let utc = timestamp(value)?.to_string();
    Ok(utc.trim_end_matches('Z').replace('T', " ") + "+00")
}

fn week_later(value: &Value) -> Result<Value, BoxError> {
    let stamp = timestamp(value)?.checked_add(jiff::SignedDuration::from_hours(168))?;
    Ok(json!(
        stamp.to_string().trim_end_matches('Z').to_owned() + "+00:00"
    ))
}

impl Call<'_> {
    pub(super) fn policy(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            (_, "write-failure") => self.error(500, "database error"),
            ("update" | "delete", "invalid") => self.error(400, "invalid policy id"),
            ("create", "invalid") | ("update", "invalid-kind") => {
                self.error(422, "appliesTo must be one of channel, dm, group_dm, all")
            }
            (_, "zero-days") => self.error(422, "durationDays must be a positive integer"),
            ("create", "empty-name") => self.error(422, "name is required"),
            ("update", "missing") => self.error(404, "policy not found").command(POLICY),
            ("delete", "repeat") if self.index > 0 => {
                self.error(404, "policy not found").command(POLICY)
            }
            ("delete", "exposure" | "wrong-confirm") => {
                Expected::json(409, json!({"code":"exposure","exposedChannels":1})).command(POLICY)
            }
            ("delete", "success" | "commit-after" | "confirm" | "repeat" | "audit-failure") => {
                self.before["policies"]
                    .as_array_mut()
                    .ok_or("policies")?
                    .retain(|p| p["id"] != FIRST);
                self.policy_result(Expected::empty(POLICY), FIRST, Value::Null)
            }
            ("create", "success" | "commit-after" | "audit-failure" | "repeat") => self.create()?,
            (
                "update",
                "success"
                | "commit-after"
                | "repeat"
                | "grace-repeat"
                | "grace-shorten"
                | "grace-lengthen"
                | "grace-disable-shield"
                | "audit-failure",
            ) => self.update()?,
            _ => return Err("unknown policy case".into()),
        };
        Ok(expected)
    }

    fn policy_result(&self, response: Expected, id: i64, state: Value) -> Expected {
        if self.label == "audit-failure" {
            return response;
        }
        let action = format!("chat_retention_policy_{}", self.action);
        let mut audit = self.core(&action, "chat_retention_policy", id);
        audit["after_state"] = state;
        response.audit(audit)
    }

    fn create(&mut self) -> Result<Expected, BoxError> {
        let id = 962101 + i64::try_from(self.index)?;
        let at = self
            .window
            .generated(&self.after["policies"][self.index + 1]["created_at"])?;
        let effective = week_later(&at)?;
        append(
            &mut self.before["policies"],
            json!({
                "id":id,"name":"Policy <A>","applies_to":"all","duration_days":30,"enabled":true,
                "created_at":at,"updated_at":at,"effective_at":effective
            }),
        )?;
        let body = json!({"id":id,"effectiveAt":effective_at(&effective)?});
        Ok(self.policy_result(
            Expected::json(201, body).command(POLICY),
            id,
            json!({
                "id":id,"name":"Policy <A>","appliesTo":"all","durationDays":30,"enabled":true
            }),
        ))
    }

    fn update(&mut self) -> Result<Expected, BoxError> {
        // The 30-day fallback exposes a channel if its 90-day shield
        // disappears. Repeating a pending reduction must preserve its date.
        let (name, days, enabled, more) = match self.label {
            "grace-lengthen" => ("Longer", 180, true, false),
            "grace-disable-shield" => ("Disabled", 90, false, true),
            _ => ("Updated <P>", 45, true, self.index == 0),
        };
        let at = self
            .window
            .generated(&self.after["policies"][0]["updated_at"])?;
        let row = check::row_mut(&mut self.before["policies"], "id", &json!(FIRST))?;
        if timestamp(&at)? <= timestamp(&row["updated_at"])? {
            return Err("policy timestamp did not advance".into());
        }
        row["updated_at"] = at;
        row["name"] = json!(name);
        row["duration_days"] = json!(days);
        row["enabled"] = json!(enabled);
        if more {
            row["effective_at"] = week_later(&row["updated_at"])?;
        }
        let body = json!({"effectiveAt":effective_at(&row["effective_at"])?});
        Ok(self.policy_result(Expected::json(200,body).command(POLICY),FIRST,json!({
            "id":FIRST,"name":name,"appliesTo":"channel","durationDays":days,"enabled":enabled,"moreDestructive":more
        })))
    }
}
