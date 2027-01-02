//! Live Drive versioning HTTP expectations. Derive every projection from the rows
//! seeded before the request, then assert exactly the committed changes separately.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
#[path = "drive_b_reads.rs"]
mod reads;
#[path = "drive_b_writes.rs"]
mod writes;

pub(super) struct VersionRequest<'a> {
    pub seed: &'a fixture::Seed,
    pub route: &'a str,
    pub case: &'a str,
    pub path: &'a str,
    pub attempt: usize,
    pub email: &'a str,
    pub other: i64,
}
type Expected = (u16, Value);
const REQUEST_ID: &str = "drive3-versions";
const SHA: &str = "84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882";
impl VersionRequest<'_> {
    fn owner(&self) -> i64 {
        self.seed.account.user
    }
    fn invalid(&self, detail: &str) -> Expected {
        problem(400, self.path, detail, "", "")
    }
    fn failure(&self) -> Option<Expected> {
        let path = self.path;
        let missing = || problem(404, path, "notFound", "not-found", "BZ139");
        let denied = || problem(403, path, "forbidden", "forbidden", "BZ140");
        let unprocessable = || problem(422, path, "unprocessable", "invalid-arguments", "BZ141");
        let branch_error = || problem(409, path, "conflict", "branch-error", "BZ150");
        let grant_error = || problem(409, path, "conflict", "invalid-grant", "BZ146");
        let json_error = || {
            problem(
                400,
                if self.route == "office_local_open" {
                    ""
                } else {
                    path
                },
                "invalid JSON",
                "",
                "",
            )
        };
        let cursor_error = || {
            problem(
                400,
                path,
                "history cursor is invalid or expired",
                "invalid-cursor",
                "BZ141",
            )
        };
        let office_missing = || problem(404, path, "notFound", "office-not-found", "BZ321");
        Some(match (self.route, self.case) {
            (_, "feature_off" | "office_off" | "local_off") => {
                problem(404, "", "not found", "", "")
            }
            (_, "commit_before" | "commit_after") => {
                problem(503, "", "commit outcome unknown", "", "")
            }
            ("consume_export", "metadata_fault") => problem(404, "", "content not found", "", ""),
            (_, "fault" | "audit_fault" | "partial_rows" | "scope_corrupt" | "scope_refused") => {
                problem(500, path, "request failed", "", "")
            }
            (_, "invalid_utf8") => problem(400, "", "invalid URL encoding", "", ""),
            (
                _,
                "bad_json"
                | "null_body"
                | "language"
                | "json_trailer"
                | "duplicate"
                | "trailing_document"
                | "large_trailer"
                | "oversize_value"
                | "oversize_body"
                | "oversize_whitespace",
            ) => json_error(),
            (
                "create_branch" | "create_alarm" | "resolve_branch" | "set_label" | "office_launch"
                | "office_local_open" | "request_export" | "put_version" | "patch_branch"
                | "update_alarm",
                "foreign",
            ) => json_error(),
            ("search" | "audit_actions", "foreign") => return None,
            ("list_branches", "foreign") => problem(404, path, "file not found", "", ""),
            ("verify_audit" | "list_alarms", "foreign") => {
                let mut r = problem(
                    403,
                    path,
                    if self.route == "list_alarms" {
                        "drive.manage required"
                    } else {
                        "drive.view required"
                    },
                    "",
                    "",
                );
                r.1["type"] = json!("https://setjoin.com/errors/forbidden");
                r
            }
            ("content" | "list_versions", "foreign") => missing(),
            ("office_choices" | "office_revoke", "foreign") => office_missing(),
            ("consume_export", "foreign" | "invalid") => grant_error(),
            (
                "create_alarm" | "delete_alarm" | "update_alarm" | "audit" | "trash"
                | "purge_restore",
                "foreign" | "other_account",
            ) => denied(),
            (_, "foreign" | "other_account") => missing(),
            ("remove_label" | "delete_alarm" | "purge_restore", "repeat") if self.attempt == 1 => {
                missing()
            }
            ("create_branch" | "resolve_branch", "repeat") if self.attempt == 1 => branch_error(),
            ("consume_export", "repeat") if self.attempt == 1 => grant_error(),
            (_, "bad_platform") => problem(
                400,
                path,
                "invalidArguments",
                "office-invalid-arguments",
                "BZ322",
            ),
            (_, "bad_launch") => problem(400, "", "invalid launch id", "", ""),
            (_, "invalid_editor") => {
                problem(409, "", "Office provider launch URL is invalid", "", "")
            }
            (_, "invalid_value" | "empty_query") => unprocessable(),
            (_, "bad_field") => self.invalid("invalid patch field"),
            (_, "no_fields" | "both") => problem(
                422,
                path,
                "exactly one of name or status is required",
                "invalid-arguments",
                "BZ141",
            ),
            (_, "bad_limit") => problem(
                422,
                path,
                "limit must be between 1 and 100",
                "invalid-arguments",
                "BZ141",
            ),
            (_, "bad_cursor") => cursor_error(),
            ("history", "page") if self.attempt == 2 => cursor_error(),
            (_, "protected") => problem(
                403,
                path,
                "secure/gxp original content requires a governed export grant",
                "export-required",
                "",
            ),
            (_, "multi_range" | "invalid_range") => {
                problem(416, "", "invalid or multipart Range", "", "")
            }
            (_, "quota") => problem(413, path, "overQuota", "quota-exceeded", "BZ148"),
            (_, "locked" | "branch_checkout") => {
                let mut r = problem(423, path, "conflict", "locked", "BZ149");
                r.1["holderId"] = json!(self.other);
                r
            }
            (_, "missing_tier") => {
                self.invalid("tier=2 required (tier-1 member trash is GET .../tree?deleted=1)")
            }
            (_, "bad_source") => self.invalid("invalid version id"),
            (_, "encoded_id") => self.invalid("invalid file id"),
            (_, "bad_max") => self.invalid("invalid max"),
            (_, "bad_before") => self.invalid("invalid beforeId"),
            (_, "bad_node") => self.invalid("invalid node"),
            (_, "bad_actor") => self.invalid("invalid actor"),
            (_, "bad_from") => self.invalid("invalid from"),
            (_, "bad_to") => self.invalid("invalid to"),
            ("list_alarms" | "audit_actions", "invalid") => return None,
            ("create_alarm" | "request_export", "invalid") => json_error(),
            (route, "invalid") => self.invalid(match route {
                "activity" => "invalid max",
                "search" => "invalid space",
                "audit" => "space is required",
                "verify_audit" | "trash" => "invalid space id",
                "list_versions" | "put_version" | "restore_version" | "purge_restore" => {
                    "invalid node id"
                }
                "set_label" | "remove_label" | "content" => "invalid version id",
                "patch_branch" | "resolve_branch" => "invalid branch id",
                "delete_alarm" | "update_alarm" => "invalid alarm id",
                "history" | "office_launch" | "office_revoke" | "office_local_open"
                | "office_choices" | "list_branches" | "create_branch" => "invalid file id",
                _ => panic!("unmapped invalid request {route}"),
            }),
            _ => return None,
        })
    }
    pub(super) fn verify(
        &self,
        e: &mut Effects<'_>,
        reply: &Reply,
        calls: &[Value],
        issued: &mut HashSet<String>,
    ) -> Result<(), BoxError> {
        let failure = self.failure();
        if let Some((status, _)) = failure.as_ref() {
            assert_eq!(reply.status, *status, "{} {}", self.route, self.case);
        }
        if self.route == "consume_export" && (failure.is_none() || self.case == "metadata_fault") {
            self.consume(e)?;
        }
        if self.case == "commit_after" {
            self.create_branch(e)?;
        }
        if self.case == "branch_checkout" {
            // The checkout commits. The rejected save contributes no effects.
            let file = self.seed.node;
            let space = self.seed.space;
            let branch = e.wanted["file_locks"][0]["branch_id"]
                .as_i64()
                .ok_or("checkout branch")?;
            e.audit(
                space,
                self.other,
                "lock.acquire",
                ("node", file),
                Value::Null,
                json!({"mode":"hard","branchId":branch}),
            )?;
            let at =
                rows(&e.wanted, "audit")?.last().ok_or("checkout audit")?["occurred_at"].clone();
            let lock = one(e.actual, "file_locks", |r| r["node_id"] == file)?;
            let expires = e.window.expires(lock, "expires_at", &at, 8 * 3600)?;
            e.wanted["file_locks"][0]["mode"] = json!("hard");
            e.wanted["file_locks"][0]["expires_at"] = expires;
            e.drive
                .push(json!({"spaceId":space,"kind":"lock","nodeId":file}));
        }
        if self.case == "invalid_editor" {
            self.launch(e, None, issued)?;
        }
        if matches!(self.route, "content" | "consume_export") && failure.is_none() {
            return self.content(e, reply, calls);
        }
        if self.route == "audit" && self.case.starts_with("csv") {
            check::same("CSV storage calls", &json!([]), &json!(calls))?;
            return self.csv(e, reply);
        }
        assert!(!reply.failed, "interrupted JSON response");
        let data = if reply.raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&reply.raw)?
        };
        let (status, body) = if let Some(f) = failure {
            f
        } else {
            match self.route {
                "create_branch" => (201, self.create_branch(e)?),
                "patch_branch" | "set_label" | "remove_label" | "purge_restore" => {
                    self.update(e)?;
                    (204, Value::Null)
                }
                "resolve_branch" => (200, self.resolve(e)?),
                "create_alarm" | "update_alarm" | "delete_alarm" => self.alarm(e)?,
                "put_version" | "restore_version" => (201, self.save_version(e, calls)?),
                "request_export" => (200, self.export(e, &data, issued)?),
                "office_launch" => (201, self.launch(e, Some(&data), issued)?),
                "office_revoke" | "office_local_open" => (200, self.office(e)?),
                _ => (200, self.read(e, &data)?),
            }
        };
        if self.case.starts_with("scope_") {
            let src = format!("/mailblobs/drive/g/{SHA}");
            let dest = format!("/mailblobs/drive/s{}/{SHA}", self.seed.space);
            let get = |path: &str| json!({"method":"GET","path":path,"query":null,"range":null,"bodyBytes":0,"signatureValid":true});
            let mut expected = vec![];
            if self.attempt == 0 {
                expected.push(get(&src));
                if self.case != "scope_corrupt" {
                    expected.push(get(&dest));
                    expected.push(get(&src));
                    expected.push(json!({"method":"PUT","path":dest,"query":null,"range":null,"bodyBytes":10,"signatureValid":true}));
                }
                if self.case == "scope_copy" {
                    expected.push(get(&dest));
                    let until = e.window.deadline(
                        calls.last().ok_or("missing retention call")?,
                        "until",
                        30 * 86400,
                    )?;
                    expected.push(json!({"method":"PUT","path":dest,"query":"retention=","mode":"COMPLIANCE","until":until,"signatureValid":true}));
                }
            }
            check::same(
                "verified scope restore calls",
                &json!(expected),
                &json!(calls),
            )?;
        } else if !self.case.starts_with("worm_") {
            check::same("unexpected storage calls", &json!([]), &json!(calls))?;
        }
        let media = match status {
            204 => None,
            400.. => Some("application/problem+json"),
            _ => Some("application/json"),
        };
        check::reply(reply.status, &reply.headers, &reply.raw, status, media)?;
        check::same("Drive response", &body, &data)?;
        if status == 416 {
            return download_headers(&reply.headers, &[]);
        }
        let mut extras = vec![];
        if body["instance"].as_str().is_some_and(|s| !s.is_empty()) {
            extras.push((
                "content-language",
                if self.case == "language" {
                    "zh-Hans"
                } else {
                    "en"
                },
            ));
        }
        Ok(check::api_headers(&reply.headers, REQUEST_ID, &extras)?)
    }
    fn content(&self, e: &mut Effects<'_>, reply: &Reply, calls: &[Value]) -> Result<(), BoxError> {
        let consuming = self.route == "consume_export";
        if self.case == "revoked" {
            let user = self.other;
            let i = id(&e.wanted, "members", "user_id", user)?;
            e.wanted["members"].as_array_mut().unwrap().remove(i);
        }
        if self.case == "revoked" || (self.case == "audit_repeat" && self.attempt == 0) {
            let actor = if self.case == "revoked" {
                self.other
            } else {
                self.owner()
            };
            e.audit(
                self.seed.space,
                actor,
                "view",
                ("version", self.seed.version),
                Value::Null,
                json!({}),
            )?;
        }
        let head = matches!(self.case, "head" | "head_framing") || self.attempt == 2;
        let range = match (self.case, self.attempt) {
            ("range", _) | ("framing", 1) => Some((2, 5)),
            ("open_range", _) => Some((2, 9)),
            _ => None,
        };
        let (lo, hi) = range.unwrap_or((0, 9));
        let payload = if self.case == "json_bytes" {
            b"{ \"a\": 1 }"
        } else {
            b"0123456789"
        };
        let interrupted = matches!(self.case, "storage_missing" | "revoked");
        let wanted: &[u8] = if head || interrupted {
            b""
        } else {
            &payload[lo..=hi]
        };
        assert_eq!(
            reply.failed, interrupted,
            "incomplete stream should be explicit"
        );
        assert_eq!(reply.raw, wanted);
        assert_eq!(reply.status, if range.is_some() { 206 } else { 200 });
        let mime = if self.case == "dirty_type" {
            "text/plain  X-Drive-Probe: value"
        } else {
            "application/octet-stream"
        };
        check::header(&reply.headers, "content-type", Some(mime))?;
        check::header(
            &reply.headers,
            "content-length",
            Some(&(hi - lo + 1).to_string()),
        )?;
        check::header(&reply.headers, "transfer-encoding", None)?;
        if consuming {
            check::api_headers(
                &reply.headers,
                REQUEST_ID,
                &[(
                    "content-disposition",
                    r#"attachment; filename="proposal.docx""#,
                )],
            )?;
        } else if range.is_some() {
            download_headers(
                &reply.headers,
                &[("content-range", &format!("bytes {lo}-{hi}/10"))],
            )?;
        } else {
            download_headers(&reply.headers, &[])?;
        }
        let expected = if self.case == "revoked" {
            json!([])
        } else {
            json!([{"method":"GET","path":format!("/mailblobs/drive/g/{SHA}"),"query":null,"bodyBytes":0,"range":range.map(|_|format!("bytes={lo}-{hi}")),"signatureValid":true}])
        };
        Ok(check::same("content S3", &expected, &json!(calls))?)
    }
}

// Inline original bytes use their own sandbox CSP, including on failed ranges.
fn download_headers(headers: &hyper::HeaderMap, extras: &[(&str, &str)]) -> Result<(), BoxError> {
    let fixed = [
        ("x-request-id", REQUEST_ID),
        ("content-disposition", "inline"),
        ("accept-ranges", "bytes"),
        ("content-security-policy", "default-src 'none'; sandbox"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()",
        ),
        ("cache-control", "no-store"),
    ];
    for &(key, value) in fixed.iter().chain(extras) {
        check::header(headers, key, Some(value))?;
    }
    let date = headers.get("date").ok_or("missing date")?.to_str()?;
    httpdate::parse_http_date(date)?;
    check::header(headers, "date", Some(date))?;
    assert_eq!(headers.len(), fixed.len() + extras.len() + 3);
    Ok(())
}
