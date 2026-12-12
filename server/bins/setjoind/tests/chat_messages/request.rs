//! Public member paths, literal invalid inputs and identity-free command forms.
use super::{json, BoxError, Fixture};

impl Fixture<'_> {
    pub(super) fn endpoint(
        &self,
        route: &str,
        case: &str,
    ) -> Result<(&'static str, String), BoxError> {
        let base = "/api/chat";
        let message = self.message;
        let user = self.user;
        let other = self.other;
        let channel = self.channel;
        let (method, path) = match route {
            "image" => {
                let method = if matches!(case, "head" | "head_large") {
                    "HEAD"
                } else {
                    "GET"
                };
                (method, format!("{base}/unfurl/image/{}", self.image_hash))
            }
            "poll_results" => (
                "GET",
                format!("{base}/polls/{}/results", self.poll.ok_or("poll id")?),
            ),
            "poll_close" => (
                "POST",
                format!("{base}/polls/{}/close", self.poll.ok_or("poll id")?),
            ),
            "poll_vote" => (
                "POST",
                format!("{base}/polls/{}/vote", self.poll.ok_or("poll id")?),
            ),
            "cancel" => (
                "DELETE",
                format!("{base}/scheduled/{}", self.action.ok_or("scheduled id")?),
            ),
            "scheduled" => ("GET", format!("{base}/scheduled")),
            "pin" => ("POST", format!("{base}/messages/{message}/pin")),
            "reaction" => ("POST", format!("{base}/messages/{message}/reactions")),
            "saves" => ("GET", format!("{base}/saves")),
            "save" => ("POST", format!("{base}/messages/{message}/save")),
            "edit" => ("PATCH", format!("{base}/messages/{message}")),
            "delete" => ("DELETE", format!("{base}/messages/{message}")),
            "thread" => ("GET", format!("{base}/messages/{message}/thread")),
            "my-threads" => ("GET", format!("{base}/my-threads?limit=5")),
            "search" if matches!(case, "han" | "han-contract") => {
                ("GET", format!("{base}/search?q=%E8%81%8A%E5%A4%A9"))
            }
            "search" => (
                "GET",
                format!("{base}/search?q=root&in={channel}&from={user}"),
            ),
            _ => return Err("unknown chat route".into()),
        };
        let path = match case {
            "invalid" => match route {
                "saves" => format!("{base}/saves?limit=not-an-integer&userId={other}"),
                "thread" => format!("{base}/messages/bad/thread"),
                "save" => format!("{base}/messages/bad/save"),
                "my-threads" => format!("{base}/my-threads?limit=bad"),
                "search" => format!("{base}/search?q="),
                "image" => format!("{base}/unfurl/image/not-a-sha256"),
                "poll_results" => format!("{base}/polls/bad/results"),
                "poll_close" => format!("{base}/polls/bad/close"),
                "poll_vote" => format!("{base}/polls/bad/vote"),
                "cancel" => format!("{base}/scheduled/bad"),
                "scheduled" => format!("{base}/scheduled?userId={other}&limit=bad"),
                "pin" => format!("{base}/messages/bad/pin"),
                "reaction" | "edit" => path,
                "delete" => format!("{base}/messages/bad"),
                _ => return Err("invalid case missing".into()),
            },
            "wrapped" => format!("{base}/scheduled/x{}y", self.action.ok_or("scheduled id")?),
            "encoded_invalid" => format!("{base}/messages/%80/thread"),
            "encoded_mount" => "/a%70i/chat/saves".into(),
            "app_denied" => format!("{base}/saves?userId={other}"),
            "bad_channel" => format!("{base}/search?q=root&in=no"),
            "bad_author" => format!("{base}/search?q=root&from=no"),
            "bad_before" => format!("{base}/search?q=root&before=no"),
            _ => path,
        };
        Ok((method, path))
    }

    pub(super) fn requests<'a>(
        &self,
        route: &str,
        case: &'a str,
        mailbox: i64,
    ) -> Vec<(&'a str, String)> {
        let options = self.options;
        let raw = match (route, case) {
            ("edit", "folded") => r#"{"BODY":"edited"}"#.into(),
            ("edit", "trailing") => r#"{"body":"edited"}{}"#.into(),
            ("edit", "null") => "null".into(),
            ("edit", "oversize") => format!("{{\"body\":\"{}\"}}", "x".repeat(1 << 20)),
            ("edit", "unicode") => r#"{"body":"\ud800"}"#.into(),
            ("edit", "invalid") | ("poll_vote", "invalid_json") => "{".into(),
            ("poll_vote", "invalid") => {
                json!({"optionId": options[0], "userId": self.other}).to_string()
            }
            ("poll_vote", "folded") => format!(r#"{{"OPTIONID":{}}}"#, options[0]),
            ("poll_vote", "duplicate") => format!(
                r#"{{"optionId":{},"option\u0049d":{}}}"#,
                options[0], options[1]
            ),
            ("poll_vote", "duplicate_null") => {
                format!(r#"{{"optionId":{},"OPTIONID":null}}"#, options[0])
            }
            ("reaction", "missing") => "{}".into(),
            ("reaction", "invalid") => r#"{"emoji":7}"#.into(),
            // First require refusal of the literal identity-bearing payload.
            // Then exercise the authorized and unauthorized public command.
            ("edit" | "poll_vote" | "reaction", "success" | "contract" | "foreign" | "repeat") => {
                let canonical = match route {
                    "edit" => json!({"body":"chat3 edited"}),
                    "reaction" => json!({"emoji":"👍"}),
                    "poll_vote" => json!({"optionId":options[0]}),
                    _ => unreachable!(),
                };
                let mut extra = canonical.clone();
                extra["userId"] = json!(self.other);
                if route == "edit" {
                    extra["mailboxId"] = json!(mailbox);
                }
                return vec![
                    ("extra_identity", extra.to_string()),
                    (case, canonical.to_string()),
                ];
            }
            ("edit" | "poll_vote" | "reaction", _) => unreachable!("missing chat input"),
            _ => String::new(),
        };
        vec![(case, raw)]
    }
}
