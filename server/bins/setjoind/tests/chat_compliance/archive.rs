//! Case-bound ZIP authorization, committed chain pins and actual object I/O.
use super::*;
use chat_contract::signed_get;

pub(super) fn attached(label: &str) -> bool {
    label.starts_with("attachments") && label != "attachments-false"
}
fn query(label: &str) -> Value {
    let channels = if label == "duplicate-channels" {
        vec![961001, 961001]
    } else {
        vec![961001]
    };
    json!({"channels":channels,"includeAttachments":attached(label)})
}

impl Call<'_> {
    pub(super) fn export(&mut self) -> Result<Expected, BoxError> {
        let expected = match self.label {
            "invalid" | "locale" => self.error(400, "invalid caseId"),
            "empty-channels" => self.error(400, "channels is required"),
            "closed" => self.rejected("BZ198"),
            "missing-case" | "missing-channel" | "mixed-missing" => self.rejected("BZ197"),
            "scheduled-bad"
            | "head-scheduled-bad"
            | "scheduled-second-bad"
            | "bad-coverage"
            | "coverage-offset24"
            | "coverage-null"
            | "coverage-null-entry"
            | "coverage-no-start"
            | "coverage-no-reason"
            | "coverage-bad-reason"
            | "attachments-missing"
            | "attachments-no-modified"
            | "attachments-corrupt" => self.error(500, "failed to export chat evidence"),
            "case-name-failure" => self.error(500, "database error"),
            "attachments-late-corrupt"
            | "success"
            | "repeat"
            | "head"
            | "large"
            | "head-large"
            | "audit-failure"
            | "commit-after"
            | "scheduled"
            | "federated-hub"
            | "federated-spoke"
            | "federated-dm"
            | "federated-empty"
            | "coverage-offset"
            | "coverage-empty"
            | "attachments"
            | "attachments-false"
            | "revisions"
            | "huge-json"
            | "duplicate-channels"
            | "nonmember" => Expected::artifact(),
            _ => return Err("unknown ZIP case".into()),
        };
        if expected.status < 500 && expected.status != 200 {
            return Ok(expected);
        }
        let query = query(self.label);
        let (id, at) = self.record(&query, 0)?;
        for _ in query["channels"].as_array().ok_or("export channels")? {
            self.act(
                &at,
                "export.run",
                Value::Null,
                json!({
                    "caseId":970001,"searchId":id,"query":query
                }),
                None,
            )?;
        }
        Ok(self.oversight(
            expected,
            "chat_ediscovery_export",
            "ediscovery_case",
            970001,
        ))
    }

    pub(super) async fn archive(&self, reply: &Reply, head: Option<usize>) -> Result<(), BoxError> {
        let disposition = reply.header("content-disposition")?;
        let stamp = disposition
            .strip_prefix("attachment; filename=chat-ediscovery-case970001-")
            .and_then(|s| s.strip_suffix(".zip"))
            .ok_or("invalid ZIP filename")?;
        let t = jiff::civil::DateTime::strptime("%Y%m%d-%H%M%S", stamp)?
            .to_zoned(jiff::tz::TimeZone::UTC)?;
        self.window.generated(&json!(t.timestamp().to_string()))?;
        let expected = format!(
            "attachment; filename=chat-ediscovery-case970001-{}.zip",
            t.strftime("%Y%m%d-%H%M%S")
        );
        let extra = [("content-disposition", expected.as_str())];
        if let Some(get_length) = head {
            // HEAD itself records another export. Its timestamp, search ID
            // and chain pin differ, so the compressed length can change.
            // Preserve the GET framing class and require enough room for the
            // two local file headers, central directory and end record.
            let advertised = if get_length <= 2048 {
                let n = reply.header("content-length")?.parse::<usize>()?;
                let minimum =
                    2 * (30 + 46) + 2 * ("messages.jsonl".len() + "manifest.json".len()) + 22;
                if !(minimum..=2048).contains(&n) {
                    return Err("invalid HEAD ZIP length".into());
                }
                n
            } else {
                get_length
            };
            return reply.head(REQUEST_ID, 200, "application/zip", advertised, &extra);
        }
        reply.api(REQUEST_ID, 200, Some("application/zip"), &extra)?;
        if self.label != "attachments-late-corrupt" {
            return self.zip(&reply.bytes, query(self.label)).await;
        }
        if !reply.bytes.starts_with(b"PK\x03\x04")
            || !reply
                .bytes
                .windows(14)
                .any(|part| part == b"messages.jsonl")
        {
            return Err("interrupted export lacks the ZIP messages entry".into());
        }
        if reply.bytes.windows(4).any(|part| part == b"PK\x05\x06") {
            return Err("interrupted export included a ZIP central directory".into());
        }
        Ok(())
    }
}

impl Fixture<'_> {
    pub(super) fn objects(&self, label: &str) -> Result<(), BoxError> {
        let mut expected = Vec::new();
        if attached(label) {
            expected.push(signed_get("/mailblobs/?location="));
            expected.push(signed_get("/mailblobs/compl3-chunk-A"));
            if !matches!(label, "attachments-missing" | "attachments-no-modified") {
                expected.push(signed_get("/mailblobs/compl3-chunk-B"));
            }
        }
        let seen = std::mem::take(&mut *self.calls.lock().unwrap());
        check::same(
            "signed evidence object reads",
            &Value::Array(expected),
            &Value::Array(seen),
        )?;
        Ok(())
    }
}
