//! Opt-in Drive Git discovery and LFS batch helpers. The caller selects the
//! endpoint, bounds the body while reading it and supplies live repository access.
//! No request field can select the authenticated actor or grant access.
#![forbid(unsafe_code)]

use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::Digest;
use setjoin_http_wire::input::{parse_json, Object};
use std::collections::BTreeMap;

pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Git's limit includes the four hexadecimal length bytes.
pub const MAX_PKT_BYTES: usize = 65_520;
pub const LFS_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";

#[derive(Default)]
pub struct DriveGitHandler {
    pub enabled: bool,
    /// Derived from verified credentials and the admitted Drive space.
    pub authenticated: Option<AuthorityKey>,
}

/// Supplied only after a live read grant for the exact repository. The key
/// compares actor, space and generation, and cannot establish a grant itself.
#[derive(Clone, Copy)]
pub struct RepositoryAccess {
    pub current: AuthorityKey,
    pub can_write: bool,
}

pub struct GitRef<'a> {
    pub name: &'a str,
    pub oid: &'a str,
}

impl DriveGitHandler {
    fn admit(
        &self,
        request: &Request<&[u8]>,
        access: RepositoryAccess,
        method: Method,
    ) -> Result<(), StatusCode> {
        if !self.enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        let key = self.authenticated.ok_or(StatusCode::UNAUTHORIZED)?;
        if !matches!(key.scope, ResourceScope::Drive(_))
            || key.check_current(access.current).is_err()
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if request.method() != method {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if request.body().len() > MAX_BODY_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(())
    }

    /// GET info/refs for a single smart HTTP service.
    pub fn info_refs(
        &self,
        request: &Request<&[u8]>,
        access: RepositoryAccess,
        refs: &[GitRef<'_>],
    ) -> Response<Vec<u8>> {
        if let Err(status) = self.admit(request, access, Method::GET) {
            return refusal(status, "GET");
        }
        if !request.body().is_empty() {
            return refusal(StatusCode::BAD_REQUEST, "GET");
        }
        let (service, media) = match request.uri().query() {
            Some("service=git-upload-pack") => (
                "git-upload-pack",
                "application/x-git-upload-pack-advertisement",
            ),
            Some("service=git-receive-pack") if access.can_write => (
                "git-receive-pack",
                "application/x-git-receive-pack-advertisement",
            ),
            Some("service=git-receive-pack") => return refusal(StatusCode::FORBIDDEN, "GET"),
            _ => return refusal(StatusCode::BAD_REQUEST, "GET"),
        };
        match advertisement(service, refs) {
            Some(bytes) => response(StatusCode::OK, media, bytes),
            None => refusal(StatusCode::INTERNAL_SERVER_ERROR, "GET"),
        }
    }

    /// POST objects/batch. Only the caller can supply per-object actions or
    /// errors for the checked repository. This helper never issues transfer URLs.
    pub fn lfs_batch(
        &self,
        request: &Request<&[u8]>,
        access: RepositoryAccess,
        resolve: impl FnOnce(&LfsBatch) -> Result<Vec<Value>, StatusCode>,
    ) -> Response<Vec<u8>> {
        if let Err(status) = self.admit(request, access, Method::POST) {
            return refusal(status, "POST");
        }
        if !lfs_content_type(request.headers()) {
            return refusal(StatusCode::UNSUPPORTED_MEDIA_TYPE, "POST");
        }
        let Ok(Object(batch)) = parse_json::<Object<LfsBatch>>(request.body()) else {
            return refusal(StatusCode::BAD_REQUEST, "POST");
        };
        if batch.operation == Operation::Upload && !access.can_write {
            return refusal(StatusCode::FORBIDDEN, "POST");
        }
        if !batch.supported() {
            return refusal(StatusCode::UNPROCESSABLE_ENTITY, "POST");
        }
        let objects = match resolve(&batch) {
            Ok(objects) if batch.matches_results(&objects) => objects,
            Err(status) if status.is_client_error() || status.is_server_error() => {
                return refusal(status, "POST")
            }
            _ => return refusal(StatusCode::INTERNAL_SERVER_ERROR, "POST"),
        };
        #[derive(Serialize)]
        struct BatchResponse {
            transfer: &'static str,
            objects: Vec<Value>,
        }
        match serde_json::to_vec(&BatchResponse {
            transfer: "basic",
            objects,
        }) {
            Ok(bytes) => response(StatusCode::OK, LFS_MEDIA_TYPE, bytes),
            Err(_) => refusal(StatusCode::INTERNAL_SERVER_ERROR, "POST"),
        }
    }
}

#[derive(Deserialize)]
pub struct LfsBatch {
    pub operation: Operation,
    pub objects: Vec<Object<LfsObject>>,
    #[serde(rename = "ref")]
    pub reference: Option<Object<LfsRef>>,
    hash_algo: Option<String>,
    transfers: Option<Vec<String>>,
}

impl LfsBatch {
    fn supported(&self) -> bool {
        !self.objects.is_empty()
            && self
                .objects
                .iter()
                .all(|Object(o)| Digest::from_hex(&o.oid).is_ok())
            && self
                .reference
                .as_ref()
                .is_none_or(|Object(r)| safe_head(&r.name))
            && self.hash_algo.as_deref().is_none_or(|s| s == "sha256")
            && self
                .transfers
                .as_ref()
                .is_none_or(|ts| ts.iter().any(|t| t == "basic"))
    }

    fn matches_results(&self, results: &[Value]) -> bool {
        self.objects.len() == results.len()
            && self.objects.iter().zip(results).all(|(Object(o), result)| {
                result.get("oid").and_then(Value::as_str) == Some(o.oid.as_str())
                    && result.get("size").and_then(Value::as_u64) == Some(o.size)
            })
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub enum Operation {
    Download,
    Upload,
}

// A derived unit enum would also accept a JSON object such as {"upload":null}.
impl TryFrom<String> for Operation {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "download" => Ok(Self::Download),
            "upload" => Ok(Self::Upload),
            _ => Err("unsupported LFS operation"),
        }
    }
}

#[derive(Deserialize)]
pub struct LfsObject {
    pub oid: String,
    pub size: u64,
}

#[derive(Deserialize)]
pub struct LfsRef {
    pub name: String,
}

pub(crate) fn lfs_content_type(headers: &hyper::HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some((media, param)) = value.split_once(';') else {
        return value.trim().eq_ignore_ascii_case(LFS_MEDIA_TYPE);
    };
    media.trim().eq_ignore_ascii_case(LFS_MEDIA_TYPE)
        && (param.trim().eq_ignore_ascii_case("charset=utf-8")
            || param.trim().eq_ignore_ascii_case("charset=\"utf-8\""))
}

fn response(status: StatusCode, media: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut out = Response::new(body);
    *out.status_mut() = status;
    out.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(media));
    out
}

fn refusal(status: StatusCode, allow: &'static str) -> Response<Vec<u8>> {
    let mut out = response(status, "text/plain", Vec::new());
    match status {
        StatusCode::UNAUTHORIZED => {
            out.headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        StatusCode::METHOD_NOT_ALLOWED => {
            out.headers_mut()
                .insert(ALLOW, HeaderValue::from_static(allow));
        }
        _ => {}
    }
    out
}

/// Check framing only. Flush, delimiter and response-end occupy four bytes.
/// Payloads may be binary and the command determines where a flush is required.
pub fn validate_pkt_lines(mut bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES {
        return false;
    }
    while !bytes.is_empty() {
        let Some(header) = bytes.first_chunk::<4>() else {
            return false;
        };
        let mut len = 0;
        for &byte in header {
            let Some(digit) = char::from(byte).to_digit(16) else {
                return false;
            };
            len = len * 16 + digit as usize;
        }
        if len == 3 || len > MAX_PKT_BYTES {
            return false;
        }
        let Some(rest) = bytes.get(len.max(4)..) else {
            return false;
        };
        bytes = rest;
    }
    true
}

fn safe_head(name: &str) -> bool {
    let Some(branch) = name.strip_prefix("refs/heads/") else {
        return false;
    };
    !branch.starts_with('-')
        && !branch.contains("..")
        && branch.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.ends_with(".lock")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

fn packet(out: &mut Vec<u8>, line: &str) -> Option<()> {
    let len = line.len().checked_add(4)?;
    if len > MAX_PKT_BYTES || out.len() + len > MAX_BODY_BYTES - 4 {
        return None;
    }
    out.extend_from_slice(format!("{len:04x}").as_bytes());
    out.extend_from_slice(line.as_bytes());
    Some(())
}

fn advertisement(service: &str, refs: &[GitRef<'_>]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    packet(&mut out, &format!("# service={service}\n"))?;
    out.extend_from_slice(b"0000");
    let mut heads = BTreeMap::new();
    let width = refs.first().map_or(40, |r| r.oid.len());
    let algorithm = match width {
        40 => "sha1",
        64 => "sha256",
        _ => return None,
    };
    // Bound the sorting buffer before collecting all heads. Each line needs
    // four length bytes, a space and a newline in addition to the name and OID.
    let mut remaining = MAX_BODY_BYTES - out.len() - 4;
    for GitRef { name, oid } in refs {
        remaining = remaining.checked_sub(name.len() + width + 6)?;
        if name.len() > MAX_PKT_BYTES
            || !safe_head(name)
            || oid.len() != width
            || !oid
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || oid.bytes().all(|b| b == b'0')
            || heads.insert(*name, *oid).is_some()
        {
            return None;
        }
    }
    let caps = format!("\0object-format={algorithm}");
    for (index, (name, oid)) in heads.into_iter().enumerate() {
        let suffix = if index == 0 { caps.as_str() } else { "" };
        packet(&mut out, &format!("{oid} {name}{suffix}\n"))?;
    }
    out.extend_from_slice(b"0000");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};

    const OID: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn admitted() -> (DriveGitHandler, RepositoryAccess) {
        let current = AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
            generation: Generation(3),
        };
        (
            DriveGitHandler {
                enabled: true,
                authenticated: Some(current),
            },
            RepositoryAccess {
                current,
                can_write: false,
            },
        )
    }

    fn discovery(service: &str) -> Request<&'static [u8]> {
        Request::get(format!("/info/refs?service={service}"))
            .body(&[][..])
            .unwrap()
    }

    fn post(body: &[u8]) -> Request<&[u8]> {
        Request::post("/objects/batch")
            .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
            .body(body)
            .unwrap()
    }

    fn batch(operation: &str) -> Value {
        json!({"operation": operation, "objects": [{"oid": SHA256, "size": 7}]})
    }

    fn check(reply: &Response<Vec<u8>>, status: u16) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        if status != 200 {
            assert!(reply.body().is_empty());
        }
    }

    #[test]
    fn gate_precedes_auth_and_request_validation() {
        let (_, access) = admitted();
        let mut handler = DriveGitHandler::default();
        let invalid = post(b"invalid");
        for status in [404, 401] {
            check(&handler.info_refs(&invalid, access, &[]), status);
            check(
                &handler.lfs_batch(&invalid, access, |_| unreachable!()),
                status,
            );
            handler.enabled = true;
        }
    }

    #[test]
    fn both_endpoints_require_matching_live_drive_scope() {
        let (mut handler, mut access) = admitted();
        let key = access.current;
        let user = ResourceScope::User(key.actor);
        for authenticated in [
            AuthorityKey {
                actor: ActorId::new(2).unwrap(),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(1).unwrap()),
                ..key
            },
            AuthorityKey {
                generation: Generation(2),
                ..key
            },
            AuthorityKey { scope: user, ..key },
        ] {
            handler.authenticated = Some(authenticated);
            if authenticated.scope == user {
                access.current = authenticated;
            }
            check(
                &handler.info_refs(&discovery("git-upload-pack"), access, &[]),
                403,
            );
            check(
                &handler.lfs_batch(&post(b"{}"), access, |_| unreachable!()),
                403,
            );
        }
    }

    #[test]
    fn discovery_is_byte_exact_sorted_and_framed() {
        let (handler, access) = admitted();
        let request = discovery("git-upload-pack");
        let mut refs = [
            GitRef {
                name: "refs/heads/z",
                oid: OID,
            },
            GitRef {
                name: "refs/heads/a",
                oid: OID,
            },
        ];
        let reply = handler.info_refs(&request, access, &refs);
        check(&reply, 200);
        assert_eq!(
            reply.headers()[CONTENT_TYPE],
            "application/x-git-upload-pack-advertisement"
        );
        let expected = format!("001e# service=git-upload-pack\n0000004d{OID} refs/heads/a\0object-format=sha1\n003a{OID} refs/heads/z\n0000");
        assert_eq!(reply.body(), expected.as_bytes());
        assert!(validate_pkt_lines(reply.body()));
        refs.reverse();
        assert_eq!(
            handler.info_refs(&request, access, &refs).body(),
            reply.body()
        );
        check(
            &handler.info_refs(
                &discovery("git-upload-pack&service=git-receive-pack"),
                access,
                &refs,
            ),
            400,
        );
        check(&handler.info_refs(&post(b""), access, &refs), 405);
    }

    #[test]
    fn invalid_heads_never_produce_partial_advertisements() {
        let (handler, access) = admitted();
        let request = discovery("git-upload-pack");
        let main = "refs/heads/main";
        for name in [
            main,
            "HEAD",
            "refs/tags/x",
            "refs/heads/",
            "refs/heads/../x",
            "refs/heads/a..b",
            "refs/heads/.x",
            "refs/heads/-x",
            "refs/heads/x.lock/y",
            "refs/heads/x.",
            "refs/heads/x//y",
            "refs/heads/x y",
            "refs/heads/x\n0000",
            "refs/heads/x\0cap",
            "refs/heads/x@{y",
            "refs/heads/x\\y",
            "refs/heads/x:y",
        ] {
            let refs = [
                GitRef {
                    name: main,
                    oid: OID,
                },
                GitRef { name, oid: OID },
            ];
            check(&handler.info_refs(&request, access, &refs), 500);
        }
        for oid in ["bad", &"0".repeat(40), &"g".repeat(40), SHA256] {
            let refs = [
                GitRef {
                    name: main,
                    oid: OID,
                },
                GitRef {
                    name: "refs/heads/b",
                    oid,
                },
            ];
            check(&handler.info_refs(&request, access, &refs), 500);
        }
    }

    #[test]
    fn framing_checks_every_header_and_declared_length() {
        assert!(validate_pkt_lines(
            b"00000001000200040005\xff000ahello\n0000"
        ));
        for invalid in [
            "", "000", "0003", "+005a", " 005a", "0x05a", "0g05a", "0005", "0000abcd", "0005a000",
        ] {
            assert!(!validate_pkt_lines(invalid.as_bytes()), "{invalid:?}");
        }
        let mut packet = vec![0; MAX_PKT_BYTES];
        packet[..4].copy_from_slice(b"fff0");
        assert!(validate_pkt_lines(&packet));
        packet.push(0);
        packet[..4].copy_from_slice(b"fff1");
        assert!(!validate_pkt_lines(&packet));
        assert!(!validate_pkt_lines(&vec![b'0'; MAX_BODY_BYTES + 4]));
    }

    #[test]
    fn batch_checks_media_and_limit_before_decoding() {
        let (handler, access) = admitted();
        for value in [
            "application/json",
            "application/vnd.git-lfs+jsonx",
            "application/vnd.git-lfs+json; charset=latin1",
        ] {
            let mut request = post(b"{}");
            request
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(value));
            check(
                &handler.lfs_batch(&request, access, |_| unreachable!()),
                415,
            );
        }
        let mut request = post(b"{}");
        request
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(LFS_MEDIA_TYPE));
        check(
            &handler.lfs_batch(&request, access, |_| unreachable!()),
            415,
        );
        request.headers_mut().remove(CONTENT_TYPE);
        check(
            &handler.lfs_batch(&request, access, |_| unreachable!()),
            415,
        );
        let mut bytes = batch("download").to_string().into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        let mut request = post(&bytes);
        request.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Application/Vnd.Git-Lfs+Json; charset=UTF-8"),
        );
        let reply = handler.lfs_batch(&request, access, |batch| {
            let Object(object) = &batch.objects[0];
            assert_eq!(object.oid, SHA256);
            assert_eq!(object.size, 7);
            Ok(vec![json!({"oid": SHA256, "size": 7})])
        });
        check(&reply, 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], LFS_MEDIA_TYPE);
        assert_eq!(
            parse_json::<Value>(reply.body()).unwrap(),
            json!({"transfer":"basic","objects":[{"oid":SHA256,"size":7}]})
        );
        bytes.push(b' ');
        check(
            &handler.lfs_batch(&post(&bytes), access, |_| unreachable!()),
            413,
        );
    }

    #[test]
    fn batch_rejects_malformed_documents_and_unsupported_objects() {
        let (handler, access) = admitted();
        let valid = batch("download").to_string();
        for body in [
            format!("{valid}{{}}"),
            valid.replace("\"download\"", r#""download","operation":"upload""#),
            valid.replace("\"download\"", "\"other\""),
            valid.replace("\"download\"", r#"{"download":null}"#),
            valid.replace("\"size\":7", "\"size\":-1"),
            format!(r#"{{"operation":"download","objects":[["{SHA256}",7]]}}"#),
        ] {
            check(
                &handler.lfs_batch(&post(body.as_bytes()), access, |_| unreachable!()),
                400,
            );
        }
        for body in [
            valid.replace(SHA256, OID),
            valid.replace(SHA256, &"Z".repeat(64)),
            valid.replacen('{', r#"{"ref":{"name":"refs/heads/../x"},"#, 1),
            valid.replacen('{', r#"{"transfers":["unknown"],"#, 1),
            valid.replacen('{', r#"{"hash_algo":"sha1","#, 1),
        ] {
            check(
                &handler.lfs_batch(&post(body.as_bytes()), access, |_| unreachable!()),
                422,
            );
        }
    }

    #[test]
    fn writes_require_an_explicit_grant() {
        let (handler, mut access) = admitted();
        let request = discovery("git-receive-pack");
        let upload = batch("upload").to_string();
        let upload = post(upload.as_bytes());
        check(&handler.info_refs(&request, access, &[]), 403);
        check(&handler.lfs_batch(&upload, access, |_| unreachable!()), 403);
        access.can_write = true;
        let refs = [GitRef {
            name: "refs/heads/release/v1.0",
            oid: SHA256,
        }];
        let reply = handler.info_refs(&request, access, &refs);
        check(&reply, 200);
        assert!(validate_pkt_lines(reply.body()));
        assert!(reply.body().ends_with(b"\0object-format=sha256\n0000"));
        check(
            &handler.lfs_batch(&upload, access, |_| Err(StatusCode::SERVICE_UNAVAILABLE)),
            503,
        );
        check(&handler.lfs_batch(&upload, access, |_| Ok(vec![])), 500);
        check(
            &handler.lfs_batch(&upload, access, |_| {
                Ok(vec![json!({"oid":SHA256, "size":8})])
            }),
            500,
        );
    }
}
