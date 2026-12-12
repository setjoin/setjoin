//! Case-bound searches and full channel reads, including raw numeric payloads.
use super::*;

impl Call<'_> {
    pub(super) fn evidence(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            ("search", "invalid" | "locale" | "locale-invalid") => {
                self.error(400, "terms is required")
            }
            ("read", "invalid") => self.error(400, "caseId is required"),
            ("read", "bad-case") => self.error(400, "invalid caseId"),
            ("read", "bad-limit") => self.error(400, "invalid limit"),
            ("read", "bad-before") => self.error(400, "invalid beforeId"),
            ("read", "encoded-mount") => Expected::json(404, Value::Null),
            (_, "missing-case" | "missing-channel" | "locale-reducer") => self.rejected("BZ197"),
            (_, "closed") => self.rejected("BZ198"),
            ("search", "limit-overflow") => self.error(500, "database error"),
            (
                "search",
                "success" | "repeat" | "nonmember" | "commit-after" | "audit-failure" | "han"
                | "han-mark" | "null-channels" | "date-from" | "date-to" | "date-offset"
                | "revision",
            ) => self.search()?,
            (
                "read",
                "success" | "repeat" | "nonmember" | "commit-after" | "audit-failure" | "head"
                | "zero-limit" | "before" | "huge-json" | "encoded-id" | "revisions",
            ) => self.read()?,
            _ => return Err("unknown evidence case".into()),
        };
        Ok(expected)
    }

    pub(super) fn record(&mut self, query: &Value, count: usize) -> Result<(i64, Value), BoxError> {
        let id = 964101 + i64::try_from(self.index)?;
        let at = self
            .window
            .generated(&self.after["searches"][self.index]["executed_at"])?;
        chat_contract::append(
            &mut self.before["searches"],
            json!({
                "id":id,"case_id":970001,"kind":self.action,"query":query,
                "result_count":count,"executed_by":self.f.a.user,"executed_at":at
            }),
        )?;
        Ok((id, at))
    }

    fn search(&mut self) -> Result<Expected, BoxError> {
        let (terms, excerpt, matched) = match self.label {
            "han" => ("机", "机密记录", "body"),
            "han-mark" => ("々", "々abc", "body"),
            "revision" => ("Prior", "Prior <A>", "revision"),
            _ => ("oracle", "Evidence oracle <A>", "body"),
        };
        let mut query = json!({"terms":terms});
        if self.label != "null-channels" {
            query["channelIds"] = json!([961001]);
        }
        match self.label {
            "date-from" => query["dateFrom"] = json!("2021-01-01"),
            "date-to" => query["dateTo"] = json!("2019-01-01T00:00:00Z"),
            "date-offset" => query["dateFrom"] = json!("2020-01-01T08:00:00.000000000+08:00"),
            _ => {}
        }
        let mut hits = Vec::new();
        if !matches!(self.label, "date-from" | "date-to") {
            hits.push(json!({"messageId":966001,"channelId":961001,"authorId":self.f.a.user,"federatedSenderAddr":null,
                "createdAt":"2020-01-01T00:00:00+00:00","deleted":false,"matchedIn":[matched],"excerpt":excerpt}));
        }
        let count = hits.len();
        let (id, at) = self.record(&query, count)?;
        if count > 0 {
            self.act(
                &at,
                "search.run",
                Value::Null,
                json!({"caseId":970001,"searchId":id,"query":query,"resultCount":count}),
                None,
            )?;
        }
        let body = json!({"searchId":id,"hits":hits,"scheduledHits":[],"resultCount":count});
        Ok(self.oversight(
            Expected::json(200, body),
            "chat_ediscovery_search",
            "ediscovery_case",
            970001,
        ))
    }

    fn read(&mut self) -> Result<Expected, BoxError> {
        let before = (self.label == "before").then_some(966001);
        let limit = if self.label == "zero-limit" { 1 } else { 100 };
        let query = json!({"channelId":961001,"beforeId":before,"limit":limit});
        let mut messages = Vec::new();
        if before.is_none() {
            messages.push(message(self.f.a.user, self.label));
        }
        let count = messages.len();
        let (id, at) = self.record(&query, count)?;
        let range = json!({"beforeId":before,"limit":limit});
        self.act(
            &at,
            "search.run",
            Value::Null,
            json!({"caseId":970001,"searchId":id,"range":range,"resultCount":count}),
            None,
        )?;
        let body = json!({"channelId":961001,"lastPurgedSeq":0,"purgeActs":[],"scheduledRows":[],"messages":messages});
        Ok(self.oversight(
            Expected::json(200, body),
            "chat_ediscovery_read",
            "channel",
            961001,
        ))
    }
}

pub(super) fn message(actor: i64, label: &str) -> Value {
    let (id, seq, text) = if label == "zero-limit" {
        (966002, 2, "Second oracle")
    } else {
        (966001, 1, "Evidence oracle <A>")
    };
    let revisions = if label == "revisions" {
        json!([{"id":967001,"priorBody":"Prior <A>","editedBy":actor,"createdAt":"2020-01-01T00:00:00+00:00"}])
    } else {
        json!([])
    };
    let mut message = json!({
        "messageId":id,"channelId":961001,"authorId":actor,"federatedSenderAddr":null,
        "seq":seq,"createdAt":"2020-01-01T00:00:00+00:00","editedAt":null,"deletedAt":null,
        "msgType":"text","body":text,"payload":null,"revisions":revisions,
        "reactions":[],"attachments":[],"poll":null
    });
    if label == "huge-json" {
        // An expected decimal spelling, compared with the unquoted token.
        message["payload"] = json!({"enormous":format!("1{}","0".repeat(1000))});
    }
    message
}

pub(super) fn huge_message(reply: &Reply, wanted: &Value) -> Result<(), BoxError> {
    reply.api(REQUEST_ID, 200, Some("application/json"), &[])?;
    raw_evidence(&reply.bytes, wanted)
}

/// Walk the same keys as the expected message without converting the
/// 1001-digit payload to f64. Every level checks exact cardinality and keys.
pub(super) fn raw_evidence(bytes: &[u8], wanted: &Value) -> Result<(), BoxError> {
    use setjoin_http_wire::input::Fields;
    let Fields(fields) = serde_json::from_slice::<Fields>(bytes)?;
    let required = wanted.as_object().ok_or("evidence object")?;
    if fields.len() != required.len() {
        return Err("unexpected evidence fields".into());
    }
    for (key, value) in fields {
        let expected = required.get(&key).ok_or("unknown evidence field")?;
        match key.as_str() {
            "messages" => {
                let array: Vec<&serde_json::value::RawValue> = serde_json::from_str(value.get())?;
                if array.len() != 1 {
                    return Err("expected one raw message".into());
                }
                raw_evidence(array[0].get().as_bytes(), &expected[0])?;
            }
            "payload" => raw_evidence(value.get().as_bytes(), expected)?,
            "enormous" => {
                if Some(value.get()) != expected.as_str() {
                    return Err("raw number lost precision".into());
                }
            }
            _ => check::same(
                &key,
                expected,
                &setjoin_http_wire::input::parse_json(value.get().as_bytes())?,
            )?,
        }
    }
    Ok(())
}
