//! Public list views, permission denials, case-list audit and purge timing.
use super::*;

pub(super) fn timestamp(value: &Value) -> Result<jiff::Timestamp, BoxError> {
    Ok(value.as_str().ok_or("timestamp")?.parse()?)
}

impl Call<'_> {
    pub(super) fn denied(&self) -> Expected {
        let permission = match self.action {
            "read" | "export" | "search" => "chat.ediscovery",
            "create" | "update" | "delete" | "hold" | "release" => "chat.compliance_manage",
            _ => "chat.compliance_view|chat.compliance_manage",
        };
        let mut audit = chat_contract::audit(None, "console.denied", "console", None);
        audit["notes"] = json!(self.path);
        audit["before_state"] =
            json!({"actor":"compl3@test","target":self.path,"missingPermission":permission});
        Expected::error(403, "Forbidden").audit(audit)
    }

    pub(super) fn view(&self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            (_, "query-failure" | "last-invalid" | "last-null") => {
                self.error(500, "database error")
            }
            // Project the exact rows already verified on the previous call.
            ("policies", "readback") => {
                let mut list = Vec::new();
                for row in self.before["policies"].as_array().ok_or("policies")? {
                    list.push(json!({
                        "id":row["id"], "name":row["name"], "appliesTo":row["applies_to"],
                        "durationDays":row["duration_days"], "enabled":row["enabled"],
                        "effectiveAt":policies::effective_at(&row["effective_at"])?,
                        "createdAt":policies::effective_at(&row["created_at"])?,
                        "updatedAt":policies::effective_at(&row["updated_at"])?
                    }));
                }
                Expected::json(200, Value::Array(list))
            }
            ("cases", "readback") => Expected::json(
                200,
                json!([
                    {"id":970002,"name":"Follow-up","status":"active"},
                    {"id":970001,"name":"Investigation","status":"active"}
                ]),
            ),
            ("holds", "readback") => {
                let mut list = Vec::new();
                for row in self.before["holds"].as_array().ok_or("holds")? {
                    let mut hold = json!({
                        "id":965101, "caseId":970001, "channelId":961001, "reason":row["reason"],
                        "createdBy":self.f.a.user, "createdAt":timestamp(&row["created_at"])?.to_string(),
                        "channels":1
                    });
                    if !row["released_at"].is_null() {
                        hold["releasedAt"] = json!(timestamp(&row["released_at"])?.to_string());
                        hold["releasedBy"] = json!(self.f.a.user);
                    }
                    list.push(hold);
                }
                Expected::json(200, Value::Array(list)).audit(self.core(
                    "chat_case_hold_list",
                    "ediscovery_case",
                    970001,
                ))
            }
            ("policies", "success" | "invalid" | "head") => Expected::json(
                200,
                json!([{
                    "id":962001,"name":"Shield <A>","appliesTo":"channel","durationDays":90,"enabled":true,
                    "effectiveAt":"2025-01-01 00:00:00+00","createdAt":"2025-01-01 00:00:00+00","updatedAt":"2025-01-01 00:00:00+00"
                }]),
            ),
            ("cases", "success" | "invalid" | "head") => Expected::json(
                200,
                json!([{"id":970001,"name":"Investigation","status":"active"}]),
            ),
            ("holds", "fresh") => Expected::json(200, json!([])).audit(self.core(
                "chat_case_hold_list",
                "ediscovery_case",
                970002,
            )),
            ("holds", "invalid") => self.error(400, "caseId is required"),
            ("holds", "success" | "repeat" | "head" | "audit-failure") => {
                let created = timestamp(&self.before["holds"][0]["created_at"])?;
                let list = Expected::json(
                    200,
                    json!([{
                        "id":965101,"caseId":970001,"channelId":961001,"reason":"Hold evidence",
                        "createdBy":self.f.a.user,"createdAt":created.to_string(),"channels":1
                    }]),
                );
                if self.label == "audit-failure" {
                    list
                } else {
                    list.audit(self.core("chat_case_hold_list", "ediscovery_case", 970001))
                }
            }
            ("preview", "success" | "invalid" | "head") => Expected::json(
                200,
                json!({
                    "channels":[{"channelId":961001,"purgedCount":1,"idFrom":966001,"idTo":966001,"retentionDays":90}],
                    "totalChannels":1,"totalMessages":1
                }),
            ),
            ("overview", "success" | "invalid" | "head" | "last-run") => self.overview()?,
            _ => return Err("unknown chat compliance view".into()),
        };
        Ok(expected)
    }

    fn overview(&self) -> Result<Expected, BoxError> {
        let last = if self.label == "last-run" {
            let stamp = timestamp(&self.before["runs"][0]["occurred_at"])?;
            let occurred_at = jiff::Timestamp::from_second(stamp.as_second())?.to_string();
            json!({"channels":2,"messages":7,"drained":true,"occurredAt":occurred_at})
        } else {
            Value::Null
        };
        // Purge starts at 02:50 in the host time zone.
        let local = jiff::tz::TimeZone::system();
        let start = self.window.since.to_zoned(local.clone());
        let mut next = start.date().at(2, 50, 0, 0).to_zoned(local.clone())?;
        if next <= start {
            next = start.date().tomorrow()?.at(2, 50, 0, 0).to_zoned(local)?;
        }
        let next = if next.offset() == jiff::tz::Offset::UTC {
            next.timestamp().to_string()
        } else {
            next.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
        };
        Ok(Expected::json(
            200,
            json!({
                "channelsUnderHold":[{"id":961001,"kind":"channel","name":"compl3-channel","legalHoldReason":"Matter <O>","caseHolds":null}],
                "channelsWithOverrides":[{"id":961001,"kind":"channel","name":"compl3-channel","retentionDays":180}],
                "gxpChannels":[],"lastPurgeRun":last,"nextRunAt":next
            }),
        ))
    }
}
