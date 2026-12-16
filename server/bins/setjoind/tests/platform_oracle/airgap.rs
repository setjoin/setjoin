//! Independent offline-update signing and on-disk observation for #455.
use crate::common::{admin_cases as admin, BoxError};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
use std::{io::Write, path::PathBuf};
pub const UPLOADED: &[u8] = b"Setjoin offline update replacement\n";
pub const PAYLOAD: &[u8] = b"Setjoin offline update fixture\n";
pub struct Fixture {
    pub root: PathBuf,
    pub metadata: String,
    pub expiry: String,
    pub upload_metadata: String,
}
impl Fixture {
    pub fn new(user: i64, mode: &str) -> Result<Self, BoxError> {
        let ledger = std::env::var("GOFREE_RESOURCE_LEDGER").ok();
        let base = std::env::var_os("GOFREE_AIRGAP_FIXTURE_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                ledger
                    .as_ref()
                    .and_then(|path| std::path::Path::new(path).parent())
                    .map(std::path::Path::to_owned)
                    .unwrap_or_else(std::env::temp_dir)
            });
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = base.join(format!("gofree-plat2b-airgap-{user}-{nonce}"));
        if let Some(ledger) = ledger {
            writeln!(
                std::fs::OpenOptions::new().append(true).open(ledger)?,
                "Owned airgap fixture {} (removed by Drop)",
                root.display()
            )?;
        }
        std::fs::create_dir(&root)?;
        let mut fixture = Self {
            root,
            metadata: String::new(),
            upload_metadata: String::new(),
            expiry: (jiff::Timestamp::now()
                + jiff::SignedDuration::from_hours(if mode == "expired" { -1 } else { 24 }))
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
        };
        std::fs::create_dir(fixture.root.join("store"))?;
        let key =
            Ed25519KeyPair::from_seed_unchecked(&[45; 32]).map_err(|_| "oracle Ed25519 key")?;
        let public = STANDARD_NO_PAD.encode(key.public_key().as_ref());
        std::fs::write(fixture.root.join("trust.json"),json!({"schema_version":1,"purpose":"offline-update","keys":[{"id":"offline-oracle","algorithm":"ed25519","public_key":public,"test_only":false}]}).to_string())?;
        let hash = format!("{:x}", Sha256::digest(PAYLOAD));
        // The signature covers the ordered target fields, including the empty signature slot.
        let unsigned=format!("{{\"schema_version\":1,\"metadata_version\":1,\"expires_at\":\"{}\",\"slug\":\"linux-amd64\",\"version\":\"1.2.3\",\"platform\":\"desktop\",\"filename\":\"bundle.bin\",\"size_bytes\":{},\"sha256\":\"{hash}\",\"key_id\":\"offline-oracle\",\"signature\":\"\"}}",fixture.expiry,PAYLOAD.len());
        let mut signature = STANDARD_NO_PAD.encode(key.sign(unsigned.as_bytes()).as_ref());
        if mode == "tampered" {
            signature.replace_range(0..1, if signature.starts_with('A') { "B" } else { "A" });
        }
        fixture.metadata = unsigned.replace(
            "\"signature\":\"\"",
            &format!("\"signature\":\"{signature}\""),
        );
        let upload_hash = format!("{:x}", Sha256::digest(UPLOADED));
        let version = if matches!(mode, "rollback") { 1 } else { 2 };
        let unsigned_upload = unsigned
            .replace(
                "\"metadata_version\":1",
                &format!("\"metadata_version\":{version}"),
            )
            .replace("\"version\":\"1.2.3\"", "\"version\":\"1.2.4\"")
            .replace(
                "\"filename\":\"bundle.bin\"",
                "\"filename\":\"bundle-v2.bin\"",
            )
            .replace(&hash, &upload_hash)
            .replace(
                &format!("\"size_bytes\":{}", PAYLOAD.len()),
                &format!("\"size_bytes\":{}", UPLOADED.len()),
            );
        let mut signature = STANDARD_NO_PAD.encode(key.sign(unsigned_upload.as_bytes()).as_ref());
        if mode == "bad-signature" {
            signature.replace_range(0..1, if signature.starts_with('A') { "B" } else { "A" });
        }
        fixture.upload_metadata = unsigned_upload.replace(
            "\"signature\":\"\"",
            &format!("\"signature\":\"{signature}\""),
        );
        let bundle = json!({"version":"1.2.3","platform":"desktop","slug":"linux-amd64","filename":"bundle.bin","sha256":hash,"size_bytes":PAYLOAD.len(),"uploaded_at":"2026-10-01T00:00:00Z","metadata_version":1,"expires_at":fixture.expiry,"key_id":"offline-oracle","target_metadata":fixture.metadata});
        std::fs::write(
            fixture.root.join("store/linux-amd64.json"),
            bundle.to_string(),
        )?;
        std::fs::write(fixture.root.join("store/linux-amd64_bundle.bin"), PAYLOAD)?;
        let modified = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(
                "2026-10-01T00:00:00Z"
                    .parse::<jiff::Timestamp>()?
                    .as_second() as u64,
            );
        std::fs::File::options()
            .write(true)
            .open(fixture.root.join("store/linux-amd64_bundle.bin"))?
            .set_times(std::fs::FileTimes::new().set_modified(modified))?;
        if mode == "no-roots" {
            std::fs::remove_file(fixture.root.join("trust.json"))?;
        }
        Ok(fixture)
    }
    pub fn snapshot(&self) -> Result<Files, BoxError> {
        use std::os::unix::fs::PermissionsExt;
        let mut files = Files::new();
        for dir in [self.root.clone(), self.root.join("store")] {
            for item in std::fs::read_dir(dir)? {
                let path = item?.path();
                if path == self.root.join("store") {
                    continue;
                }
                let stat = std::fs::symlink_metadata(&path)?;
                if !stat.is_file() {
                    return Err("unexpected non-file in update fixture".into());
                }
                files.insert(
                    path.strip_prefix(&self.root)?
                        .to_str()
                        .ok_or("fixture filename")?
                        .to_owned(),
                    (stat.permissions().mode() & 0o777, std::fs::read(path)?),
                );
            }
        }
        Ok(files)
    }

    fn published(
        &self,
        raw: &admin::Reply,
        before: &Files,
        started: jiff::Timestamp,
    ) -> Result<(), BoxError> {
        let mut files = self.snapshot()?;
        let mut retained = before.clone();
        retained
            .remove("store/linux-amd64_bundle.bin")
            .ok_or("original payload")?;
        retained
            .remove("store/linux-amd64.json")
            .ok_or("original sidecar")?;
        let (mode, bytes) = files
            .remove("store/linux-amd64_bundle-v2.bin")
            .ok_or("missing published payload")?;
        if mode != 0o600 || bytes != UPLOADED {
            return Err("incorrect published bytes or file mode".into());
        }
        let (mode, metadata) = files
            .remove("store/linux-amd64.json")
            .ok_or("missing published sidecar")?;
        if mode != 0o640 {
            return Err("metadata must be 0640".into());
        }
        let (_, floor) = files
            .remove("store.floor")
            .ok_or("missing rollback floor")?;
        check::same(
            "rollback floor",
            &json!({"linux-amd64":2}),
            &serde_json::from_slice(&floor)?,
        )?;
        if files != retained {
            return Err("unexpected file retained or changed by upload".into());
        }
        let stored: Value = setjoin_http_wire::input::parse_json(&metadata)?;
        let uploaded = stored["uploaded_at"]
            .as_str()
            .ok_or("missing upload time")?
            .parse::<jiff::Timestamp>()?;
        if uploaded < started || uploaded > jiff::Timestamp::now() {
            return Err("file timestamp outside upload window".into());
        }
        let expected = json!({
            "version":"1.2.4","platform":"desktop","slug":"linux-amd64","filename":"bundle-v2.bin",
            "sha256":format!("{:x}",Sha256::digest(UPLOADED)),"size_bytes":UPLOADED.len(),
            "uploaded_at":stored["uploaded_at"],"metadata_version":2,"expires_at":self.expiry,
            "key_id":"offline-oracle","target_metadata":self.upload_metadata
        });
        check::same("published metadata", &expected, &stored)?;
        raw.expect(200, &expected)
    }

    pub fn verify(
        &self,
        request: Request<'_>,
        before: &Files,
        started: jiff::Timestamp,
    ) -> Result<(), BoxError> {
        let Request {
            action,
            label,
            repeat,
            reply,
        } = request;
        if action == "airgap-upload" && matches!(label, "success" | "repeat") && !repeat {
            return self.published(reply, before, started);
        }
        if &self.snapshot()? != before {
            return Err("offline store changed unexpectedly".into());
        }
        match (action,label){
            (_,"invalid-encoding"|"denied")|("airgap-upload","scoped")=>Ok(()), // General request checks run in the caller.
            ("airgap-feed","success"|"scoped"|"invalid-query")=>reply.expect(200,&json!({
                "updates":[{"version":"1.2.3","slug":"linux-amd64","url":"/updates/linux-amd64/bundle.bin",
                    "sha256":format!("{:x}",Sha256::digest(PAYLOAD)),"size_bytes":PAYLOAD.len()}]
            })),
            ("airgap-feed","invalid"|"head")|("airgap-file","head")=>{
                if reply.status!=405||!reply.bytes.is_empty(){return Err("HEAD must return a bodyless 405".into());}
                check::header(&reply.headers,"content-length",Some(&"method not allowed\n".len().to_string()))?;
                check::header(&reply.headers,"content-type",Some(TEXT))?;
                Ok(check::api_headers(&reply.headers,admin::REQUEST,&[])?)
            }
            ("airgap-file","invalid"|"expired"|"tampered")=>plain(reply,404,"404 page not found"),
            ("airgap-file",_)=>download(reply,label),
            ("airgap-upload",_)=>{
                let (status,message)=match label{
                    "invalid"=>(400,"file too large or invalid multipart form"),
                    "repeat"|"rollback"=>(409,"offline target metadata rollback detected"),
                    "missing-slug"=>(400,"slug is required"),
                    "traversal"=>(400,"invalid slug"),
                    "no-roots"=>(503,"offline update trust roots are not installed"),
                    "bad-metadata"=>(400,"signed offline target metadata is required"),
                    "bad-signature"=>(400,"offline target signature verification failed"),
                    "hash-mismatch"=>(400,"offline target metadata does not match uploaded bytes"),
                    _=>return Err("unknown offline upload".into())
                };
                plain(reply,status,message)
            }
            _=>Err("unknown offline route".into())
        }
    }
}

pub type Files = std::collections::BTreeMap<String, (u32, Vec<u8>)>;
pub struct Request<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub repeat: bool,
    pub reply: &'a admin::Reply,
}

const TEXT: &str = "text/plain; charset=utf-8";
fn plain(reply: &admin::Reply, status: u16, text: &str) -> Result<(), BoxError> {
    check::reply(
        reply.status,
        &reply.headers,
        &reply.bytes,
        status,
        Some(TEXT),
    )?;
    check::api_headers(&reply.headers, admin::REQUEST, &[])?;
    if reply.bytes != format!("{text}\n").as_bytes() {
        return Err("offline error text differs".into());
    }
    Ok(())
}

/// Download replies carry a sandbox policy and retain the file disposition on
/// conditional responses and range errors.
fn download(reply: &admin::Reply, label: &str) -> Result<(), BoxError> {
    let binary = Some("application/octet-stream");
    let multipart;
    let (status, content_type, bytes): (u16, _, &[u8]) = match label {
        "success" | "scoped" | "oversized-ranges" => (200, binary, PAYLOAD),
        "malformed-range" => (416, Some(TEXT), b"invalid range\n"),
        "multipart" => {
            let media = reply
                .headers
                .get("content-type")
                .ok_or("missing multipart type")?
                .to_str()?;
            let boundary = media
                .strip_prefix("multipart/byteranges; boundary=")
                .ok_or("missing range boundary")?;
            if boundary.len() != 60
                || !boundary
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err("invalid range boundary".into());
            }
            // Ask for the second word first. Neither sorting nor coalescing is valid here.
            let size = PAYLOAD.len();
            multipart = format!(
                "--{boundary}\r\nContent-Range: bytes 8-14/{size}\r\nContent-Type: application/octet-stream\r\n\r\noffline\r\n\
                 --{boundary}\r\nContent-Range: bytes 0-6/{size}\r\nContent-Type: application/octet-stream\r\n\r\nSetjoin\r\n\
                 --{boundary}--\r\n"
            );
            (206, Some(media), multipart.as_bytes())
        }
        "range" => (206, binary, &PAYLOAD[8..=14]),
        "not-modified" => (304, None, &[]),
        "bad-range" => (416, Some(TEXT), b"invalid range: failed to overlap\n"),
        _ => return Err("unknown download".into()),
    };
    check::reply(
        reply.status,
        &reply.headers,
        &reply.bytes,
        status,
        content_type,
    )?;
    if reply.bytes != bytes {
        return Err("download contents differ".into());
    }
    let range = match label {
        "range" => Some(format!("bytes 8-14/{}", PAYLOAD.len())),
        "bad-range" => Some(format!("bytes */{}", PAYLOAD.len())),
        _ => None,
    };
    let headers = &reply.headers;
    let date = headers
        .get("date")
        .ok_or("missing download date")?
        .to_str()?;
    httpdate::parse_http_date(date)?;
    let fields=[
        ("date",Some(date)),
        ("x-request-id",Some(admin::REQUEST)),
        ("x-content-type-options",Some("nosniff")),
        ("x-frame-options",Some("DENY")),
        ("referrer-policy",Some("strict-origin-when-cross-origin")),
        ("cross-origin-opener-policy",Some("same-origin")),
        ("permissions-policy",Some("camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()")),
        ("cache-control",Some("no-store")),
        ("content-security-policy",Some("default-src 'none'; sandbox")),
        ("content-disposition",Some("attachment; filename=\"bundle.bin\"")),
        ("last-modified",(status!=416).then_some("Thu, 01 Oct 2026 00:00:00 GMT")),
        ("accept-ranges",matches!(status,200|206).then_some("bytes")),
        ("content-range",range.as_deref()),
    ];
    for (name, wanted) in fields {
        check::header(headers, name, wanted)?;
    }
    let count = fields.iter().filter(|(_, v)| v.is_some()).count()
        + usize::from(content_type.is_some())
        + usize::from(status != 304);
    if headers.len() != count {
        return Err("unexpected download headers".into());
    }
    Ok(())
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
