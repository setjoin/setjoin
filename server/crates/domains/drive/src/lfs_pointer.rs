//! Git LFS v1 pointers and the SHA-256/basic subset of the batch API.
//! Pointer sizes span u64. Transfer caps apply to batch documents, raw
//! entries and unique content. Actions allow HTTPS with unescaped paths.
//! Pure validation only. A digest is neither proof of possession nor a grant
//! to read a blob. Callers must independently authorize any transfer target.
#![forbid(unsafe_code)]

use serde_json::{Map, Value};
use setjoin_contracts::{json::parse_json, rfc3339::parse_strict};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fmt, str::FromStr};

const VERSION: &str = "version https://git-lfs.github.com/spec/v1";
pub(crate) const EMPTY_OID: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const MAX_POINTER_BYTES: usize = 1024;
pub const MAX_BATCH_BYTES: usize = 1 << 20;
pub const MAX_BATCH_OBJECTS: usize = 100;
/// Same per-object ceiling as the canonical blob PUT handler.
pub const MAX_OBJECT_BYTES: u64 = 100 << 20;
pub const MAX_BATCH_CONTENT_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LfsError {
    LimitExceeded,
    InvalidPointer,
    InvalidOid,
    InvalidSize,
    InvalidBatch,
    ConflictingObject,
    ResponseMismatch,
    InvalidAction,
}

impl fmt::Display for LfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LimitExceeded => "LFS size or count limit exceeded",
            Self::InvalidPointer => "invalid LFS v1 pointer",
            Self::InvalidOid => "invalid SHA-256 object ID",
            Self::InvalidSize => "invalid LFS object size",
            Self::InvalidBatch => "invalid LFS batch document",
            Self::ConflictingObject => "conflicting entries for one LFS object",
            Self::ResponseMismatch => "LFS response does not match request",
            Self::InvalidAction => "invalid LFS transfer action",
        })
    }
}

impl std::error::Error for LfsError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LfsPointer {
    oid: String,
    pub size: u64,
}

impl LfsPointer {
    /// Batch OIDs omit the pointer file's algorithm prefix.
    pub fn new(oid: &str, size: u64) -> Result<Self, LfsError> {
        if oid.len() != 64 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(LfsError::InvalidOid);
        }
        Ok(Self {
            oid: oid.to_ascii_lowercase(),
            size,
        })
    }

    pub fn oid(&self) -> &str {
        &self.oid
    }

    /// SeaweedFS/S3 whole blobs are keyed by bare lowercase SHA-256.
    /// Never incorporate a repository path, ref, action URL or chunk scope.
    pub fn s3_key(&self) -> &str {
        self.oid()
    }

    pub fn matches_content(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && format!("{:x}", Sha256::digest(bytes)) == self.oid
    }
}

/// Accept an omitted final LF, but no CR, extra lines or extension fields.
pub fn parse_pointer(input: &[u8]) -> Result<LfsPointer, LfsError> {
    if input.len() > MAX_POINTER_BYTES {
        return Err(LfsError::LimitExceeded);
    }
    let text = std::str::from_utf8(input).map_err(|_| LfsError::InvalidPointer)?;
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    if lines.next() != Some(VERSION) {
        return Err(LfsError::InvalidPointer);
    }
    let oid = lines
        .next()
        .and_then(|line| line.strip_prefix("oid sha256:"))
        .ok_or(LfsError::InvalidPointer)?;
    let size = lines
        .next()
        .and_then(|line| line.strip_prefix("size "))
        .ok_or(LfsError::InvalidPointer)?;
    if lines.next().is_some() {
        return Err(LfsError::InvalidPointer);
    }
    if !size.bytes().all(|b| b.is_ascii_digit()) || (size.len() > 1 && size.starts_with('0')) {
        return Err(LfsError::InvalidSize);
    }
    LfsPointer::new(oid, size.parse().map_err(|_| LfsError::InvalidSize)?)
}

impl FromStr for LfsPointer {
    type Err = LfsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_pointer(text.as_bytes())
    }
}

impl fmt::Display for LfsPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{VERSION}\noid sha256:{}\nsize {}\n",
            self.oid, self.size
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Upload,
    Download,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BatchRequest {
    operation: Operation,
    ref_name: Option<String>,
    objects: Vec<LfsPointer>,
}

impl BatchRequest {
    pub fn operation(&self) -> Operation {
        self.operation
    }

    pub fn ref_name(&self) -> Option<&str> {
        self.ref_name.as_deref()
    }

    /// Unique objects in first appearance order.
    pub fn objects(&self) -> &[LfsPointer] {
        &self.objects
    }
}

type Fields = Map<String, Value>;

fn fields<'a>(value: &'a Value, allowed: &[&str]) -> Result<&'a Fields, LfsError> {
    value
        .as_object()
        .filter(|map| map.keys().all(|key| allowed.contains(&key.as_str())))
        .ok_or(LfsError::InvalidBatch)
}

fn batch(input: &[u8]) -> Result<Value, LfsError> {
    if input.len() > MAX_BATCH_BYTES {
        return Err(LfsError::LimitExceeded);
    }
    let doc = parse_json::<Value>(input).map_err(|_| LfsError::InvalidBatch)?;
    if doc.get("hash_algo").is_some_and(|algo| algo != "sha256") {
        return Err(LfsError::InvalidBatch);
    }
    Ok(doc)
}

fn objects(map: &Fields) -> Result<&[Value], LfsError> {
    let items = map
        .get("objects")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .ok_or(LfsError::InvalidBatch)?;
    // Count wire entries before deduplication.
    if items.len() > MAX_BATCH_OBJECTS {
        return Err(LfsError::LimitExceeded);
    }
    Ok(items)
}

fn object_pointer(map: &Fields) -> Result<LfsPointer, LfsError> {
    let oid = map
        .get("oid")
        .and_then(Value::as_str)
        .ok_or(LfsError::InvalidOid)?;
    let size = map
        .get("size")
        .and_then(Value::as_u64)
        .ok_or(LfsError::InvalidSize)?;
    if size > MAX_OBJECT_BYTES {
        return Err(LfsError::LimitExceeded);
    }
    let pointer = LfsPointer::new(oid, size)?;
    if pointer.oid().bytes().all(|b| b == b'0') {
        return Err(LfsError::InvalidOid);
    }
    if (size == 0) != (pointer.oid() == EMPTY_OID) {
        return Err(LfsError::InvalidSize);
    }
    Ok(pointer)
}

fn ref_name(value: &Value) -> Result<String, LfsError> {
    let name = fields(value, &["name"])?
        .get("name")
        .and_then(Value::as_str)
        .ok_or(LfsError::InvalidBatch)?;
    if name.len() > 1024
        || name.starts_with('-')
        || name.contains("..")
        || name.ends_with('.')
        || name.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || part.ends_with(".lock")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    {
        return Err(LfsError::InvalidBatch);
    }
    Ok(name.to_owned())
}

/// Validate a complete JSON request and collapse repeated OIDs of equal size.
pub fn validate_batch_request(input: &[u8]) -> Result<BatchRequest, LfsError> {
    let doc = batch(input)?;
    let map = fields(
        &doc,
        &["operation", "transfers", "ref", "objects", "hash_algo"],
    )?;
    let operation = match map.get("operation").and_then(Value::as_str) {
        Some("upload") => Operation::Upload,
        Some("download") => Operation::Download,
        _ => return Err(LfsError::InvalidBatch),
    };
    if let Some(value) = map.get("transfers") {
        let transfers = value.as_array().ok_or(LfsError::InvalidBatch)?;
        if !transfers.iter().any(|t| t == "basic")
            || !transfers.iter().all(|t| {
                t.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                })
            })
        {
            return Err(LfsError::InvalidBatch);
        }
    }
    let ref_name = map.get("ref").map(ref_name).transpose()?;
    let mut seen = HashMap::new();
    let mut unique = Vec::new();
    let mut total = 0u64;
    for item in objects(map)? {
        let pointer = object_pointer(fields(item, &["oid", "size"])?)?;
        if let Some(previous) = seen.insert(pointer.oid.clone(), pointer.size) {
            if previous != pointer.size {
                return Err(LfsError::ConflictingObject);
            }
            continue;
        }
        total = total
            .checked_add(pointer.size)
            .filter(|&n| n <= MAX_BATCH_CONTENT_BYTES)
            .ok_or(LfsError::LimitExceeded)?;
        unique.push(pointer);
    }
    Ok(BatchRequest {
        operation,
        ref_name,
        objects: unique,
    })
}

// URLs and headers may contain signed values. Keep them out of Debug output.
#[derive(PartialEq, Eq)]
pub struct Action {
    pub href: String,
    pub headers: HashMap<String, String>,
    pub expires_in: Option<u64>,
    pub expires_at: Option<String>,
}

#[derive(PartialEq, Eq)]
pub enum BatchOutcome {
    AlreadyPresent,
    Transfer {
        authenticated: bool,
        action: Action,
        verify: Option<Action>,
    },
    Error {
        code: u16,
        message: String,
    },
}

// Restrict paths to unescaped segments. S3 signatures may use encoded
// separators in the query, which is never used to derive a storage key.
fn valid_href(href: &str) -> bool {
    let Some((authority, target)) = href
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    let host = match authority.split_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n > 0) =>
        {
            host
        }
        Some(_) => return false,
        None => authority,
    };
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
    if path
        .split('/')
        .any(|s| matches!(s, "" | "." | "..") || !s.bytes().all(unreserved))
    {
        return false;
    }
    let mut bytes = query.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !matches!(
                (bytes.next(), bytes.next()),
                (Some(b'2'), Some(b'F' | b'f' | b'B' | b'b' | b'0'))
                    | (Some(b'3'), Some(b'D' | b'd'))
            ) {
                return false;
            }
        } else if !unreserved(b) && !b"&=+".contains(&b) {
            return false;
        }
    }
    !query.contains("..")
}

fn action(value: &Value) -> Result<Action, LfsError> {
    let map = fields(value, &["href", "header", "expires_in", "expires_at"])?;
    let href = map
        .get("href")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 8192 && valid_href(s))
        .ok_or(LfsError::InvalidAction)?;
    let mut headers = HashMap::new();
    if let Some(value) = map.get("header") {
        let entries = value
            .as_object()
            .filter(|h| h.len() <= 32)
            .ok_or(LfsError::InvalidAction)?;
        for (key, value) in entries {
            let text = value
                .as_str()
                .filter(|s| s.len() <= 8192 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
                .ok_or(LfsError::InvalidAction)?;
            let name = key.to_ascii_lowercase();
            if name.is_empty()
                || name.len() > 128
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "te"
                        | "trailer"
                        | "upgrade"
                        | "keep-alive"
                        | "proxy-connection"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                )
                || headers.insert(name, text.to_owned()).is_some()
            {
                return Err(LfsError::InvalidAction);
            }
        }
    }
    let expires_in = map
        .get("expires_in")
        .map(|v| v.as_u64().ok_or(LfsError::InvalidAction))
        .transpose()?;
    let expires_at = map
        .get("expires_at")
        .map(|v| {
            v.as_str()
                .filter(|s| parse_strict(s).is_some())
                .map(str::to_owned)
                .ok_or(LfsError::InvalidAction)
        })
        .transpose()?;
    Ok(Action {
        href: href.to_owned(),
        headers,
        expires_in,
        expires_at,
    })
}

fn outcome(map: &Fields, operation: Operation) -> Result<BatchOutcome, LfsError> {
    let authenticated = map
        .get("authenticated")
        .map(|v| v.as_bool().ok_or(LfsError::InvalidBatch))
        .transpose()?
        .unwrap_or(false);
    if let Some(error) = map.get("error") {
        if map.contains_key("actions") {
            return Err(LfsError::InvalidBatch);
        }
        let error = fields(error, &["code", "message"])?;
        let code = error
            .get("code")
            .and_then(Value::as_u64)
            .filter(|n| (400..=599).contains(n))
            .ok_or(LfsError::InvalidBatch)?;
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
            .ok_or(LfsError::InvalidBatch)?;
        return Ok(BatchOutcome::Error {
            code: code as u16,
            message: message.to_owned(),
        });
    }
    let Some(actions) = map.get("actions") else {
        return match operation {
            Operation::Upload => Ok(BatchOutcome::AlreadyPresent),
            Operation::Download => Err(LfsError::InvalidAction),
        };
    };
    let (actions, name) = match operation {
        Operation::Upload => (fields(actions, &["upload", "verify"])?, "upload"),
        Operation::Download => (fields(actions, &["download"])?, "download"),
    };
    Ok(BatchOutcome::Transfer {
        authenticated,
        action: action(actions.get(name).ok_or(LfsError::InvalidAction)?)?,
        verify: actions.get("verify").map(action).transpose()?,
    })
}

/// A response must cover exactly the bounded request, including sizes.
/// Equal repeated outcomes collapse. A per-object error is a valid outcome.
pub fn validate_batch_response(
    input: &[u8],
    request: &BatchRequest,
) -> Result<HashMap<LfsPointer, BatchOutcome>, LfsError> {
    let doc = batch(input)?;
    let map = fields(&doc, &["transfer", "objects", "hash_algo"])?;
    if map.get("transfer").is_some_and(|v| v != "basic") {
        return Err(LfsError::InvalidBatch);
    }
    let mut results = HashMap::new();
    for item in objects(map)? {
        let obj = fields(item, &["oid", "size", "authenticated", "actions", "error"])?;
        let pointer = object_pointer(obj)?;
        if !request.objects.contains(&pointer) {
            return Err(LfsError::ResponseMismatch);
        }
        let result = outcome(obj, request.operation)?;
        if let Some(previous) = results.get(&pointer) {
            if previous != &result {
                return Err(LfsError::ConflictingObject);
            }
        } else {
            results.insert(pointer, result);
        }
    }
    if results.len() != request.objects.len() {
        return Err(LfsError::ResponseMismatch);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const HREF: &str = "https://storage.example/objects/abc";

    fn request(operation: &str, objects: Value) -> Result<BatchRequest, LfsError> {
        let doc = json!({"operation":operation, "objects":objects});
        validate_batch_request(doc.to_string().as_bytes())
    }

    fn response(
        request: &BatchRequest,
        objects: Value,
    ) -> Result<HashMap<LfsPointer, BatchOutcome>, LfsError> {
        let doc = json!({"transfer":"basic", "objects":objects});
        validate_batch_response(doc.to_string().as_bytes(), request)
    }

    #[test]
    fn canonical_pointer_and_whole_blob_key() {
        let text =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{ABC}\nsize 3\n");
        let pointer = text.parse::<LfsPointer>().unwrap();
        assert_eq!(pointer.to_string(), text);
        assert_eq!(pointer.s3_key(), ABC);
        assert!(pointer.matches_content(b"abc"));
        assert!(!pointer.matches_content(b"abd"));
        assert!(!pointer.matches_content(b"abcd"));
        assert!(LfsPointer::new(EMPTY, 0).unwrap().matches_content(b""));
        for size in [0, 1, u64::MAX] {
            let p = LfsPointer::new(&ABC.to_ascii_uppercase(), size).unwrap();
            assert_eq!(p.oid(), ABC);
            assert_eq!(p.to_string().trim_end().parse(), Ok(p));
        }
    }

    #[test]
    fn reject_noncanonical_fields_and_injection() {
        let valid = format!("{VERSION}\noid sha256:{ABC}\nsize 3\n");
        for text in [
            valid.replace("v1", "v2"),
            valid.replace("sha256", "sha1"),
            valid.replace('\n', "\r\n"),
            valid.replace(ABC, &"a".repeat(63)),
            valid.replace(ABC, &"a".repeat(65)),
            valid.replace(ABC, &"g".repeat(64)),
            valid.replace(ABC, &format!("../{}", "a".repeat(61))),
            format!("{VERSION}\nsize 3\noid sha256:{ABC}\n"),
            format!("{valid}\n"),
            format!("{valid}size 4\n"),
            format!("{valid}path ../x\n"),
        ] {
            assert!(parse_pointer(text.as_bytes()).is_err());
        }
        for size in [
            "",
            " 3",
            "3 ",
            "03",
            "+3",
            "-1",
            "1.0",
            "18446744073709551616",
        ] {
            let text = format!("{VERSION}\noid sha256:{ABC}\nsize {size}\n");
            assert_eq!(parse_pointer(text.as_bytes()), Err(LfsError::InvalidSize));
        }
        assert!(parse_pointer(&[0xff]).is_err());
        assert_eq!(
            parse_pointer(&[0; MAX_POINTER_BYTES + 1]),
            Err(LfsError::LimitExceeded)
        );
    }

    #[test]
    fn request_normalizes_and_deduplicates_in_order() {
        let mut doc = json!({
            "operation":"upload", "transfers":["basic", "ssh"], "hash_algo":"sha256",
            "ref":{"name":"refs/heads/main"},
            "objects":[{"oid":ABC, "size":3}, {"oid":EMPTY, "size":0},
                       {"oid":ABC.to_uppercase(), "size":3}]
        });
        let req = validate_batch_request(doc.to_string().as_bytes()).unwrap();
        assert_eq!(req.operation(), Operation::Upload);
        assert_eq!(req.ref_name(), Some("refs/heads/main"));
        assert_eq!(
            req.objects(),
            &[
                LfsPointer::new(ABC, 3).unwrap(),
                LfsPointer::new(EMPTY, 0).unwrap()
            ]
        );
        doc["objects"][2]["size"] = json!(4);
        assert_eq!(
            validate_batch_request(doc.to_string().as_bytes()),
            Err(LfsError::ConflictingObject)
        );
    }

    #[test]
    fn closed_and_unambiguous_batch_documents() {
        let valid = json!({"operation":"download", "objects":[{"oid":ABC, "size":3}]});
        let duplicate = format!(
            r#"{{"operation":"upload","oper\u0061tion":"download","objects":[{{"oid":"{ABC}","size":3}}]}}"#
        );
        assert!(validate_batch_request(duplicate.as_bytes()).is_err());
        assert!(validate_batch_request(format!("{valid} null").as_bytes()).is_err());
        for (key, bad) in [
            ("operation", json!("verify")),
            ("transfers", json!(["ssh"])),
            ("hash_algo", json!("sha1")),
            ("path", json!("../x")),
            ("objects", json!([])),
            ("objects", json!([{"oid":ABC, "size":-1}])),
            ("objects", json!([{"oid":ABC, "size":3.0}])),
            ("objects", json!([{"oid":ABC, "size":"3"}])),
            (
                "objects",
                json!([{"oid":format!("sha256:{ABC}"), "size":3}]),
            ),
            ("ref", json!({"name":"refs/../other"})),
            ("ref", json!({"name":"refs/%2e%2e/other"})),
            ("ref", json!({"name":"main\r\nX: y"})),
            ("ref", json!({"name":"-main"})),
            ("ref", json!({"name":"--help"})),
        ] {
            let mut doc = valid.clone();
            doc[key] = bad;
            assert!(validate_batch_request(doc.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn batch_rejects_zero_oid_and_inconsistent_empty_object_sizes() {
        for op in ["upload", "download"] {
            assert_eq!(
                request(op, json!([{"oid":"0".repeat(64), "size":1}])),
                Err(LfsError::InvalidOid)
            );
            assert_eq!(
                request(op, json!([{"oid":ABC, "size":0}])),
                Err(LfsError::InvalidSize)
            );
            assert_eq!(
                request(op, json!([{"oid":EMPTY.to_ascii_uppercase(), "size":1}])),
                Err(LfsError::InvalidSize)
            );
            assert!(request(op, json!([{"oid":EMPTY, "size":0}])).is_ok());
        }
    }

    #[test]
    fn cap_wire_bytes_raw_count_and_unique_content_separately() {
        let item = json!({"oid":ABC, "size":MAX_OBJECT_BYTES});
        let req = request(
            "upload",
            Value::Array(vec![item.clone(); MAX_BATCH_OBJECTS]),
        )
        .unwrap();
        assert_eq!(req.objects().len(), 1);
        let too_many = Value::Array(vec![item; MAX_BATCH_OBJECTS + 1]);
        assert_eq!(
            request("upload", too_many.clone()),
            Err(LfsError::LimitExceeded)
        );
        assert!(matches!(
            response(&req, too_many),
            Err(LfsError::LimitExceeded)
        ));
        let oversized = vec![b' '; MAX_BATCH_BYTES + 1];
        assert_eq!(
            validate_batch_request(&oversized),
            Err(LfsError::LimitExceeded)
        );
        assert!(matches!(
            validate_batch_response(&oversized, &req),
            Err(LfsError::LimitExceeded)
        ));
        assert_eq!(
            request("upload", json!([{"oid":ABC, "size":MAX_OBJECT_BYTES + 1}])),
            Err(LfsError::LimitExceeded)
        );
        let mut items: Vec<_> = (1..=10)
            .map(|n| json!({"oid":format!("{n:064x}"), "size":MAX_OBJECT_BYTES}))
            .collect();
        let remaining = MAX_BATCH_CONTENT_BYTES - 10 * MAX_OBJECT_BYTES;
        items.push(json!({"oid":"b".repeat(64), "size":remaining}));
        assert!(request("upload", json!(items)).is_ok());
        items.push(json!({"oid":ABC, "size":1}));
        assert_eq!(
            request("upload", json!(items)),
            Err(LfsError::LimitExceeded)
        );
    }

    #[test]
    fn upload_accepts_already_present_and_verify_outcomes() {
        let present = json!({"oid":EMPTY, "size":0});
        let req = request("upload", json!([present, {"oid":ABC, "size":3}])).unwrap();
        let transfer = json!({"oid":ABC, "size":3, "authenticated":true, "actions":{
            "upload":{"href":format!("{HREF}?scope=objects%2Fwrite"), "header":{"X-Test":"abc"}, "expires_in":60},
            "verify":{"href":"https://storage.example/verify", "expires_at":"2030-01-01T00:00:00Z"}
        }});
        let results = response(&req, json!([transfer, present, transfer])).unwrap();
        assert_eq!(results.len(), 2);
        assert!(matches!(
            results[&req.objects()[0]],
            BatchOutcome::AlreadyPresent
        ));
        assert!(
            matches!(&results[&req.objects()[1]], BatchOutcome::Transfer {
            authenticated:true, action, verify:Some(_)
        } if action.headers["x-test"] == "abc" && action.expires_in == Some(60))
        );
        assert!(response(&req, json!([transfer])).is_err());
        assert!(response(&req, json!([transfer, present, {"oid":ABC, "size":3}])).is_err());
    }

    #[test]
    fn download_requires_matching_object_and_action_or_error() {
        let item = json!({"oid":ABC, "size":3});
        let req = request("download", json!([item])).unwrap();
        let download = json!({"download":{"href":HREF}});
        let error = json!({"code":404, "message":"Missing"});
        assert!(response(&req, json!([{"oid":ABC, "size":3, "actions":download}])).is_ok());
        let results = response(&req, json!([{"oid":ABC, "size":3, "error":error}])).unwrap();
        assert!(matches!(
            results[&req.objects()[0]],
            BatchOutcome::Error { code: 404, .. }
        ));
        for bad in [
            item,
            json!({"oid":"b".repeat(64), "size":3, "actions":download}),
            json!({"oid":ABC, "size":4, "actions":download}),
            json!({"oid":ABC, "size":3, "actions":{"upload":{"href":HREF}}}),
            json!({"oid":ABC, "size":3, "actions":download, "error":error}),
            json!({"oid":ABC, "size":3, "error":{"code":200,"message":"OK"}}),
        ] {
            assert!(response(&req, json!([bad])).is_err());
        }
    }

    #[test]
    fn response_rejects_unsupported_negotiation_and_oversized_objects() {
        let req = request("upload", json!([{"oid":ABC, "size":3}])).unwrap();
        for bad in [
            json!({"transfer":"ssh", "objects":[{"oid":ABC, "size":3}]}),
            json!({"hash_algo":"sha1", "objects":[{"oid":ABC, "size":3}]}),
            json!({"objects":[{"oid":ABC, "size":3, "actions":{"verify":{"href":HREF}}}]}),
        ] {
            assert!(validate_batch_response(bad.to_string().as_bytes(), &req).is_err());
        }
        let oversized = json!([{"oid":ABC, "size":u64::MAX}]);
        assert!(matches!(
            response(&req, oversized),
            Err(LfsError::LimitExceeded)
        ));
    }

    #[test]
    fn rejects_hop_by_hop_action_headers_case_insensitively() {
        for name in [
            "TE",
            "Trailer",
            "UpGrade",
            "Keep-Alive",
            "Proxy-Connection",
            "Proxy-Authenticate",
            "pRoXy-Authorization",
        ] {
            let value = json!({"href":HREF, "header":{(name):"value"}});
            assert!(matches!(action(&value), Err(LfsError::InvalidAction)));
        }
    }

    #[test]
    fn reject_traversal_and_header_injection_in_actions() {
        let req = request("download", json!([{"oid":ABC, "size":3}])).unwrap();
        for bad in [
            json!({"href":"https://storage.example/../x"}),
            json!({"href":"https://storage.example/%2E%2e/x"}),
            json!({"href":"https://storage.example/x%252f..%252fy"}),
            json!({"href":"https://storage.example/a\\..\\x"}),
            json!({"href":"https://storage.example/x?q=%0d%0aX"}),
            json!({"href":"https://storage.example/x\r\nX: y"}),
            json!({"href":"https://user@storage.example/x"}),
            json!({"href":HREF, "header":{"X-Test":"a\r\nX: b"}}),
            json!({"href":HREF, "header":{"X\nTest":"a"}}),
            json!({"href":HREF, "header":{"X":"a","x":"b"}}),
            json!({"href":HREF, "header":{"Host":"other.example"}}),
            json!({"href":HREF, "expires_at":"tomorrow"}),
        ] {
            let objects = json!([{"oid":ABC,"size":3,"actions":{"download":bad}}]);
            assert!(response(&req, objects).is_err());
        }
    }
}
