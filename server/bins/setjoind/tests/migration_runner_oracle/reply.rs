//! Public outcomes for migration requests. Control responses deliberately
//! distinguish terminal jobs, inactive jobs and jobs which never existed.
use super::*;

pub const REQUEST_ID: &str = "migration-runner-test";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Denied,
    Invalid(u16, &'static str),
    Probe,
    Callback(u16, &'static str),
    Scheduled,
    CalendarConflict,
    Stalled,
    Cancelled,
    Paused,
    Running,
    Continue,
}

impl Outcome {
    pub fn creates_job(self) -> bool {
        matches!(
            self,
            Self::Scheduled | Self::Stalled | Self::CalendarConflict
        )
    }

    pub fn consumes_consent(self, label: &str) -> bool {
        matches!(self, Self::Callback(302, _))
            || matches!(label, "verify-failure" | "no-config" | "bad-config")
    }
}

pub fn outcome(action: &str, label: &str, again: bool) -> Result<Outcome, BoxError> {
    use Outcome::*;
    if matches!(
        label,
        "denied" | "wrong-perm" | "foreign" | "ews-foreign" | "m365-foreign"
    ) {
        return Ok(Denied);
    }
    let invalid = |s| Invalid(400, s);
    let unavailable = |s| Invalid(502, s);
    let inactive = Invalid(409, "job is not running");
    let terminal = Invalid(409, "job is in terminal state and cannot be retried");
    let cannot_resume = Invalid(409, "job is not running or paused");
    let result = match (action, label) {
        ("callback", "success" | "head" | "repeat") if !again => Callback(302, ""),
        (
            "callback",
            "expired" | "fabricated" | "other-actor" | "no-cookie" | "mismatch" | "no-state"
            | "repeat",
        ) => Callback(400, "invalid or expired state"),
        ("callback", "no-tenant" | "denied-consent") => {
            Callback(400, "Admin consent was not granted")
        }
        ("callback", "description") => Callback(400, "Denied by fixture"),
        ("callback", "verify-failure") => Callback(
            500,
            "M365 test connection failed: no users found in tenant — verify permissions",
        ),
        ("callback", "no-config") => Callback(400, "M365 config not found"),
        ("callback", "bad-config") => Callback(500, "failed to read M365 config"),
        (
            "start" | "test-connection",
            "over-limit"
            | "duplicate-target-key"
            | "unknown-target-key"
            | "case-keys"
            | "bad-json"
            | "typed"
            | "empty-body"
            | "array-body"
            | "positional"
            | "positional-target"
            | "port-float"
            | "null-targets"
            | "ews-invalid"
            | "m365-invalid"
            | "trailing"
            | "duplicate",
        ) => invalid("invalid JSON body"),
        ("start" | "test-connection", "bad-type" | "no-type") => {
            invalid("source_type must be one of imap, ews, m365")
        }
        ("start" | "test-connection", "ews-ip") => {
            invalid("URL is not allowed (must be http/https to a public host)")
        }
        ("start" | "test-connection", "ews-http") => {
            invalid("EWS server URL must use https scheme")
        }
        ("start", "no-targets") => {
            invalid("targets[] is required (at least one source/target pair)")
        }
        ("start", "no-host") => invalid("imap_host is required"),
        ("start", "empty-source" | "empty-target") => {
            invalid("every target needs source_email and target_email")
        }
        ("start", "ews-no-url") => invalid("ews_url is required"),
        ("start", "unknown-target") => {
            invalid("failed to create any migration jobs: no mailbox found for nobody@nowhere.test")
        }
        ("start", "m365-no-config") => {
            invalid("M365 global config not found — admin must configure it first")
        }
        ("start", "ews-repeat") if again => CalendarConflict,
        (
            "start",
            "success"
            | "repeat"
            | "multi"
            | "bare"
            | "no-port"
            | "bad-login"
            | "ews-success"
            | "ews-repeat"
            | "ews-contacts-only"
            | "m365-success"
            | "m365-repeat"
            | "m365-china"
            | "m365-calendar-failure"
            | "m365-contact-failure",
        ) => Scheduled,
        (
            "test-connection",
            "success" | "repeat" | "at-limit" | "login" | "ews-success" | "ews-repeat"
            | "ews-negotiate" | "m365-success" | "m365-repeat",
        ) => Probe,
        ("test-connection", "no-host") => invalid("host is required"),
        ("test-connection", "ews-no-url") => invalid("url is required"),
        ("test-connection", "m365-no-config") => {
            invalid("M365 config not found — save client ID and secret first")
        }
        ("test-connection", "bad-login" | "list-only-user") => {
            unavailable("connection failed: imap login: Authentication failed.")
        }
        ("test-connection", "private" | "loopback" | "metadata") => unavailable(concat!(
            "connection failed: IMAP destination is not allowed: ",
            "URL is not allowed (must be http/https to a public host)"
        )),
        ("test-connection", "refused") => unavailable(concat!(
            "connection failed: IMAP destination is not allowed: ",
            "dial tcp 152.42.219.185:1: connect: connection refused"
        )),
        ("test-connection", "ews-http-error") => unavailable("connection failed: EWS HTTP 403"),
        ("test-connection", "m365-http-error") => unavailable(concat!(
            "connection failed: graph test connection: m365 token: ",
            "oauth2: cannot fetch token: 403 Forbidden\nResponse: refused"
        )),
        ("retry" | "cancel" | "pause" | "resume", "missing" | "zero" | "negative") => {
            Invalid(404, "job not found")
        }
        (
            "retry" | "cancel" | "pause" | "resume",
            "invalid" | "huge" | "ews-invalid" | "m365-invalid",
        ) => invalid("invalid job id"),
        ("cancel", "running") => Cancelled,
        ("pause", "running") => Paused,
        ("retry", "running") => Invalid(409, "job is already running"),
        ("resume", "running") => Running,
        ("retry", "failed" | "completed" | "repeat" | "ews-success" | "m365-success") => terminal,
        (
            "cancel" | "pause",
            "failed" | "completed" | "repeat" | "ews-success" | "m365-success",
        ) => inactive,
        ("cancel", "plus") => Invalid(404, "job not found"),
        ("resume", "repeat" | "upload-ics-repeat" | "upload-vcf-repeat") if again => cannot_resume,
        ("resume", "ews-success" | "m365-success") => cannot_resume,
        ("retry", "pending") | ("resume", "paused" | "pending" | "repeat") => Continue,
        ("resume", upload) if upload.starts_with("upload-") => Continue,
        _ => return Err(format!("missing migration outcome {action}/{label}").into()),
    };
    Ok(result)
}

pub async fn verify(
    response: Response<hyper::body::Incoming>,
    result: Outcome,
    head: bool,
    job: Option<i64>,
) -> Result<(), BoxError> {
    use Outcome::*;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes_unchecked(response).await;
    let mut extra = vec![];
    let (want, media, body) = match result {
        Callback(code, msg) => {
            extra.push((
                "set-cookie",
                "m365_oauth_state=; Path=/admin/migration/m365; Max-Age=0; HttpOnly; SameSite=Lax",
            ));
            let (media, text) = if code == 302 {
                extra.push(("location", "/admin/migration?m365_connected=true"));
                (
                    "text/html; charset=utf-8",
                    if head {
                        String::new()
                    } else {
                        "<a href=\"/admin/migration?m365_connected=true\">Found</a>.\n\n".to_owned()
                    },
                )
            } else {
                ("text/plain; charset=utf-8", format!("{msg}\n"))
            };
            if bytes.as_ref() != text.as_bytes() {
                return Err("consent callback response differs".into());
            }
            (code, Some(media), None)
        }
        Denied => (
            403,
            Some("application/problem+json"),
            Some(check::problem(403, "", "Forbidden")),
        ),
        Invalid(code, msg) => (
            code,
            Some("application/problem+json"),
            Some(check::problem(code, "", msg)),
        ),
        Probe => (200, Some("application/json"), Some(json!({"ok":true}))),
        Scheduled | CalendarConflict | Stalled => (
            201,
            Some("application/json"),
            Some(json!({"ids":[job.ok_or("no scheduled job")?],"status":"pending"})),
        ),
        Cancelled => (204, None, None),
        Paused | Running | Continue => (202, None, None),
    };
    if head {
        if status != want || !bytes.is_empty() {
            return Err("unexpected callback HEAD response".into());
        }
        check::header(&headers, "content-type", media)?;
        check::header(&headers, "content-length", None)?;
        check::header(&headers, "transfer-encoding", None)?;
    } else {
        check::reply(status, &headers, &bytes, want, media)?;
    }
    check::api_headers(&headers, REQUEST_ID, &extra)?;
    if let Some(body) = body {
        if status >= 400 {
            common::problem_bytes::check(status, &bytes)?;
        }
        if !bytes.ends_with(b"\n") {
            return Err("missing migration JSON newline".into());
        }
        let actual: Value = setjoin_http_wire::input::parse_json(&bytes)?;
        check::same("migration response", &body, &actual)?;
    } else if media.is_none() && !bytes.is_empty() {
        return Err("unexpected command body".into());
    }
    Ok(())
}
