//! Four separate settings are written by a single transaction.
//! Delivery-attempt retention is independent of the four public fields.
use super::*;

impl Call<'_> {
    pub(super) fn logs(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            ("log_get", "success" | "invalid" | "probe") => Expected::json(
                200,
                json!({
                    "messageTraceDays":2,"mailboxAuditLogDays":3,"authEventDays":4,"webhookDeliveryDays":5
                }),
            ),
            ("log_get", "updated") => Expected::json(
                200,
                json!({
                    "messageTraceDays":7, "mailboxAuditLogDays":null, "authEventDays":null, "webhookDeliveryDays":30
                }),
            ),
            ("log_get", "broken-config" | "missing-config") => Expected::json(
                200,
                json!({
                    "messageTraceDays":null,"mailboxAuditLogDays":null,"authEventDays":null,"webhookDeliveryDays":null
                }),
            ),
            ("log_set", "invalid" | "bad-json" | "null" | "folded" | "alias" | "probe") => {
                self.error(400, "invalid JSON")
            }
            ("log_get", "blocked")
            | ("log_set", "config-failure")
            | ("log_prune", "query-failure") => self.error(500, "database error"),
            ("log_set", "success" | "repeat") => {
                let updated = self.after["config"]
                    .as_array()
                    .ok_or("log settings")?
                    .iter()
                    .find(|r| r["key"] == "log_retention_message_trace_days")
                    .ok_or("message trace retention")?;
                let stamp = self.window.generated(&updated["updated_at"])?;
                for (setting, value) in [
                    ("message_trace", 7),
                    ("mailbox_audit", 0),
                    ("auth_event", 0),
                    ("webhook_delivery", 30),
                ] {
                    let key = format!("log_retention_{setting}_days");
                    let row = check::row_mut(&mut self.before["config"], "key", &json!(key))?;
                    row["value"] = json!(value);
                    row["updated_at"] = stamp.clone();
                    self.notifications.push((
                        "config_changed".into(),
                        json!({"key":key,"encrypted":false,"operation":"update"}),
                    ));
                }
                Expected::empty()
            }
            ("log_prune", "success" | "invalid" | "repeat" | "probe") => {
                let count = if matches!(self.label, "repeat" | "probe") {
                    0
                } else {
                    1
                };
                self.before["traces"] = json!([]);
                Expected::json(
                    200,
                    json!([
                        {"table":"message_trace","deleted":count},
                        {"table":"auth_event_log","deleted":0},
                        {"table":"webhook_deliveries","deleted":0},
                        {"table":"delivery_attempts","deleted":0}
                    ]),
                )
            }
            _ => return Err("unhandled log retention input".into()),
        };
        Ok(expected)
    }
}
