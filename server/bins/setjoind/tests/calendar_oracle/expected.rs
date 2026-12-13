//! Booking page and availability views, subscription projections and failures.
use super::{World, REQUEST_ID};
use crate::calendar_mail_checks::{row, Reply};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check;

pub(super) fn refused(
    reply: &Reply,
    path: &str,
    route: &str,
    label: &str,
) -> Result<bool, BoxError> {
    enum Refusal {
        Bare(u16, &'static str),
        Instance(u16, &'static str),
        Reducer(&'static str),
    }
    use Refusal::*;
    let reason = match (route, label) {
        (_, "toggle-off" | "disabled" | "unknown-slug") => Bare(404, "not found"),
        ("pages-put", "invalid-input" | "empty" | "oversize" | "trailing") => {
            Bare(400, "invalid JSON")
        }
        ("pages-put", "slug-invalid") => Instance(400, "invalid booking page fields"),
        ("pages-put", "repeat" | "bad-id" | "scalar" | "null-body" | "duplicate-slug")
        | ("public-slots", "bad-date") => Instance(500, "request failed"),
        ("pages-delete", "invalid-input" | "bad-id") => Bare(400, "id is required"),
        ("pages-put" | "pages-delete", "cross-tenant") | ("pages-delete", "repeat") => {
            Reducer("BZ134")
        }
        ("public-slots", "invalid-input") | ("public-meta", "suffix-quirk") => {
            Instance(400, "from and to are required")
        }
        ("public-slots", "range" | "reversed")
        | ("public-book", "missing-answer" | "no-answers-field") => Reducer("BZ135"),
        ("public-book", "repeat") => Reducer("BZ136"),
        ("public-book", "unparseable-email") => Bare(400, "invalid email"),
        ("public-book", "bad-start" | "null-name-folded" | "fractional-comma") => {
            Bare(400, "invalid start")
        }
        ("public-book", "oversize") => Bare(413, "request body too large"),
        ("public-book" | "public-cancel" | "public-confirm", "invalid-input" | "type-error") => {
            Bare(400, "invalid JSON")
        }
        ("public-cancel" | "public-confirm", "unknown-token" | "repeat") => Reducer("BZ137"),
        ("subs-delete", "invalid-input") => Bare(400, "invalid id"),
        ("subs-delete", "cross-tenant" | "repeat" | "missing") => {
            Bare(404, "subscription not found")
        }
        ("subs-create", "invalid-input") => Bare(400, "invalid request body"),
        ("subs-create", "no-url") => Bare(400, "url is required"),
        ("subs-create", "bad-scheme" | "private-url") => Bare(400, "couldn't reach that URL"),
        _ => return Ok(false),
    };
    let path = setjoin_http_wire::query::segment_path(path);
    match reason {
        Bare(status, detail) => {
            reply.json(REQUEST_ID, status, &check::problem(status, "", detail), &[])?
        }
        Instance(status, detail) => reply.json(
            REQUEST_ID,
            status,
            &check::problem(status, &path, detail),
            &[("content-language", "en")],
        )?,
        Reducer(code) => {
            let (status, detail, tip) = match code {
                "BZ134" => (
                    404,
                    "notFound",
                    "Refresh the target identifier and retry only if the resource still exists.",
                ),
                "BZ135" => (
                    400,
                    "invalidArguments",
                    "Correct the request fields and retry.",
                ),
                "BZ136" | "BZ137" => (
                    409,
                    "conflict",
                    "Refresh current state, resolve the conflict, and retry.",
                ),
                _ => return Err("unknown booking error".into()),
            };
            let mut want = check::problem(status, &path, detail);
            want["type"] = json!(format!(
                "https://setjoin.com/problems/reducer/{}",
                code.to_ascii_lowercase()
            ));
            want["code"] = json!(code);
            want["remediation"] = json!(tip);
            want["retryable"] = json!(false);
            reply.json(REQUEST_ID, status, &want, &[("content-language", "en")])?;
        }
    }
    Ok(true)
}

impl World {
    pub(super) fn pages(&self, state: &Value, other: bool) -> Result<Value, BoxError> {
        let ids = if other {
            vec![self.page_b]
        } else {
            vec![self.page_a, self.page_off, self.page_uni]
        };
        let mut pages = Vec::new();
        for id in ids {
            let p = row(&state["pages"], "id", &json!(id))?;
            pages.push(json!({"id":id.to_string(),"slug":p["slug"],"title":p["title"],"description":"desc",
                "durationMinutes":60,"bufferMinutes":0,"maxPerDay":8,"minNoticeMinutes":0,"maxAdvanceDays":365,
                "availability":[{"dow":1,"start":"09:00","end":"12:00"}],
                "questions":[{"id":"q1","label":"Topic","required":true}],"timezone":"UTC","enabled":id!=self.page_off}));
        }
        Ok(Value::Array(pages))
    }

    pub(super) fn meta(&self) -> Value {
        json!({"slug":"cal1-a-page","title":"Intro call","description":"desc","durationMinutes":60,
        "timezone":"UTC","questions":[{"id":"q1","label":"Topic","required":true}],"ownerName":self.display.as_deref().unwrap_or_default()})
    }

    pub(super) fn slots(&self) -> Value {
        let time = |h: i32| format!("{}T{h:02}:00:00+00:00", self.d);
        Value::Array(
            (9..12)
                .map(|hour| json!({"start":time(hour),"end":time(hour+1)}))
                .collect(),
        )
    }

    pub(super) fn subscriptions(&self, other: bool) -> Value {
        let (id, cal, suffix) = if other {
            (self.sub_b, "953002", "b")
        } else {
            (self.sub_a, "953001", "a")
        };
        json!({"subscriptions":[{"id":id,"calendarId":cal,"calendarName":format!("cal1-sub-{suffix}"),
            "url":format!("https://feeds.example.org/{suffix}.ics"),"lastFetchAt":"2026-10-01T00:00:00Z",
            "lastStatus":"ok","lastError":null,"refreshIntervalMinutes":15}]})
    }

    pub(super) fn busy(&self, label: &str, reply: &Reply) -> Result<(), BoxError> {
        let bad = match label {
            "invalid-input" | "type-error" => "invalid request body",
            "no-entities" => "at least one user_id or room_id is required",
            "too-many" => "batch is limited to 100 entities per request",
            "missing-start" => "start is required",
            "missing-end" => "end is required",
            "bad-start" | "extra-text" => "invalid start",
            "bad-end" | "end-day" | "fractional-offset" => "invalid end",
            "reversed" => "start must be before end",
            "window" => "free/busy window is limited to 366 days per request",
            _ => "",
        };
        if !bad.is_empty() {
            return reply.json(REQUEST_ID, 400, &check::problem(400, "", bad), &[]);
        }
        let entry = |id: i64, email: &str, kind: &str, hidden: bool| {
            let times = if hidden {
                json!([])
            } else {
                json!([{"start":format!("{}T10:00:00Z",self.d),
                     "end":format!("{}T11:30:00Z",self.d),"status":"busy"}])
            };
            json!({"entity_id":id.to_string(),"email":email,"type":kind,"intervals":times})
        };
        let owner = entry(self.cal_a, &self.email_a, "user", false);
        let results = match label {
            "rooms" => vec![owner, entry(self.room, &self.email_a, "room", false)],
            "unknown-ids" => vec![],
            "open-by-default" | "cross-tenant" => vec![entry(
                self.cal_b,
                &self.email_b,
                "user",
                label == "cross-tenant",
            )],
            "success" | "fractional-strict" => vec![owner],
            _ => return Err("unexpected free/busy label".into()),
        };
        reply.json(REQUEST_ID, 200, &json!({"results":results}), &[])
    }
}
