//! Case hold, release and per-channel audit transactions.
use super::*;
use chat_contract::append;

impl Call<'_> {
    pub(super) fn rejected(&self, code: &str) -> Expected {
        let (status, body) = chat_contract::reducer_problem(self.path, code);
        Expected::json(status, body)
    }

    pub(super) fn act(
        &mut self,
        at: &Value,
        action: &str,
        old: Value,
        mut new: Value,
        notes: Option<&str>,
    ) -> Result<(), BoxError> {
        let rows = &mut self.before["acts"];
        let index = rows.as_array().ok_or("channel audits")?.len();
        let digest = self.after["acts"][index]["after_state"]["_checksum"]
            .as_str()
            .ok_or("missing channel checksum")?;
        if digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            || rows
                .as_array()
                .is_some_and(|rs| rs.iter().any(|r| r["after_state"]["_checksum"] == digest))
        {
            return Err("invalid or reused channel checksum".into());
        }
        // state() verifies the complete PostgreSQL chain, including this pin.
        new["_checksum"] = json!(digest);
        append(
            rows,
            json!({
                "channel_id":961001,"id":index+1,"occurred_at":at,"user_id":self.f.a.user,
                "ip":null,"action":action,"target_type":"channel","target_id":961001,
                "before_state":old,"after_state":new,"notes":notes
            }),
        )
    }

    pub(super) fn oversight(
        &self,
        result: Expected,
        action: &str,
        kind: &str,
        target: i64,
    ) -> Expected {
        let result = result.command("chat.oversight");
        if self.label == "audit-failure" {
            return result;
        }
        result.audit(self.core(action, kind, target))
    }

    pub(super) fn holds(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            ("hold", "invalid" | "empty-reason" | "missing-channel") | ("release", "missing") => {
                self.rejected("BZ197")
            }
            ("release", "repeat") if self.index > 0 => self.rejected("BZ197"),
            ("hold", "closed") => self.rejected("BZ198"),
            ("release", "invalid") => self.error(400, "invalid hold id"),
            (
                "hold",
                "success"
                | "repeat"
                | "custodian"
                | "unreachable-custodian"
                | "commit-after"
                | "audit-failure",
            ) => {
                if self.index == 0 {
                    self.place_hold()?;
                }
                self.oversight(
                    Expected::json(201, json!({"holdId":965101})),
                    "chat_case_hold_set",
                    "chat_case_hold",
                    965101,
                )
            }
            (
                "release",
                "success" | "repeat" | "empty-reason" | "closed" | "other-hold" | "audit-failure"
                | "commit-after",
            ) => {
                let at = self
                    .window
                    .generated(&self.after["holds"][0]["released_at"])?;
                let hold = check::row_mut(&mut self.before["holds"], "id", &json!(965101))?;
                hold["released_at"] = at.clone();
                hold["released_by"] = json!(self.f.a.user);
                if self.label != "other-hold" {
                    let reason = if self.label == "empty-reason" {
                        ""
                    } else {
                        "Release <evidence>"
                    };
                    self.act(
                        &at,
                        "hold.release",
                        json!({"caseId":970001,"holdId":965101}),
                        json!({}),
                        Some(reason),
                    )?;
                }
                self.oversight(
                    Expected::json(204, Value::Null),
                    "chat_case_hold_release",
                    "chat_case_hold",
                    965101,
                )
            }
            _ => return Err("unknown hold fixture".into()),
        };
        Ok(expected)
    }

    fn place_hold(&mut self) -> Result<(), BoxError> {
        let at = self
            .window
            .generated(&self.after["holds"][0]["created_at"])?;
        let actor = self.f.a.user;
        // The organization-wide grant accepts a custodian with no current
        // memberships. No channel receives a coverage row or channel audit.
        if self.label == "unreachable-custodian" {
            return append(
                &mut self.before["holds"],
                json!({
                    "id":965101,"case_id":970001,"custodian_user_id":0,"channel_id":null,
                    "reason":"Not reachable","created_by":actor,"created_at":at,"released_at":null,"released_by":null
                }),
            );
        }
        let custodian = self.label == "custodian";
        let (scope, reason) = if custodian {
            ("custodian", "Custodian evidence")
        } else {
            ("channel", "Hold <evidence>")
        };
        append(
            &mut self.before["holds"],
            json!({
                "id":965101,"case_id":970001,"custodian_user_id":custodian.then_some(actor),"channel_id":(!custodian).then_some(961001),
                "reason":reason,"created_by":actor,"created_at":at,"released_at":null,"released_by":null
            }),
        )?;
        append(
            &mut self.before["coverage"],
            json!({
                "hold_id":965101,"channel_id":961001,"source":"snapshot","added_at":at
            }),
        )?;
        self.act(
            &at,
            "hold.set",
            Value::Null,
            json!({"caseId":970001,"holdId":965101,"scope":scope}),
            Some(reason),
        )
    }
}
