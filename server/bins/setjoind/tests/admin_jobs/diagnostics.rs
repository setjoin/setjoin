//! Verify the downloaded ZIP independently of the worker's encoder.
use super::{jobs::json_column, BoxError, Client, Row};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(super) async fn check(db: &Client, row: &Row, audit: &Row) -> Result<usize, BoxError> {
    let bytes = row.get::<_, &[u8]>("artifact");
    let digest = Sha256::digest(bytes);
    assert_eq!(row.get::<_, &[u8]>("artifact_sha256"), &digest[..]);
    let (manifest, evidence) = unzip(bytes)?;
    let id = row.get::<_, &str>("id");
    let created = manifest["createdAt"]
        .as_str()
        .ok_or("no creation instant")?
        .parse::<jiff::Timestamp>()?;
    assert_eq!(manifest, json_column(row, "artifact_manifest")?);
    assert_eq!(
        manifest,
        json!({
            "manifestVersion":"1","createdAt":created.to_string(),"jobId":id,
            "redactionPolicy":"identity-diagnostics-v1",
            "scope":{"sourceId":"880001","transitionId":null,"sinceSeconds":3600},
            "files":["evidence.jsonl"]
        })
    );
    assert_eq!(
        json_column(row, "redaction_counts")?,
        json!({
            "emails":1,"credentials":1,"externalSubjects":1,"personalProfiles":1,"rawAssertions":1
        })
    );
    assert_eq!(audit.get::<_, &str>("action"), "identity.diagnostics.ready");
    assert_eq!(audit.get::<_, &str>("target_type"), "identity_job");
    assert!(audit.get::<_, Option<i64>>("target_id").is_none());
    assert_eq!(
        audit.get::<_, &str>("notes"),
        "sanitized diagnostic bundle ready"
    );
    let logged = json_column(audit, "after_state")?;
    let expiry = logged["expiresAt"].as_str().ok_or("no artifact expiry")?;
    let expiry_matches = db
        .query_one(
            "SELECT expires_at=$2::text::timestamptz FROM identity_jobs WHERE id::text=$1",
            &[&id, &expiry],
        )
        .await?;
    assert!(expiry_matches.get::<_, bool>(0));
    assert_eq!(
        logged,
        json!({"jobId":id,"byteCount":bytes.len(),"sha256":format!("{digest:x}"),"expiresAt":expiry})
    );

    assert_eq!(evidence.len(), 2);
    assert_eq!(
        evidence[0],
        json!({
            "type":"source","sourceId":"880001","sourceKey":"gofree-ajw-src","kind":"local",
            "state":"active","generation":"1","mappingVersion":"1","readMode":"shadow",
            "lastSuccessAt":null,"lastFailureAt":null,"lastErrorCode":null,
            "inbox":{"pending":0,"quarantined":0},"divergences":{"critical":0,"expectedAmbiguity":0}
        })
    );
    // At collection time our diagnostic job was running. The query now sees it completed.
    let jobs=db.query_one("SELECT count(*) FILTER(WHERE state='queued'),count(*) FILTER(WHERE state='running') FROM identity_jobs",&[]).await?;
    let effects=db.query_one("SELECT count(*) FILTER(WHERE state<>'completed'),count(*) FILTER(WHERE state='failed') FROM identity_transition_effects",&[]).await?;
    let candidates=db.query_one("SELECT count(*) FILTER(WHERE status='pending'),count(*) FILTER(WHERE status='deferred') FROM identity_match_candidates",&[]).await?;
    assert_eq!(
        evidence[1],
        json!({
            "type":"boundedMetrics","sinceSeconds":3600,
            "jobs":{"queued":jobs.get::<_,i64>(0),"running":1+jobs.get::<_,i64>(1)},
            "transitions":{"pendingEffects":effects.get::<_,i64>(0),"failedEffects":effects.get::<_,i64>(1)},
            "candidates":{"pending":candidates.get::<_,i64>(0),"deferred":candidates.get::<_,i64>(1)}
        })
    );
    Ok(bytes.len())
}

fn le16(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}
fn le32(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize
}

fn unzip(bytes: &[u8]) -> Result<(Value, Vec<Value>), BoxError> {
    let end = bytes.len().checked_sub(22).ok_or("zip too short")?;
    assert_eq!(le32(bytes, end), 0x0605_4b50);
    assert_eq!(le16(bytes, end + 8), 2);
    assert_eq!(le16(bytes, end + 10), 2);
    assert_eq!(le16(bytes, end + 20), 0);
    let directory = le32(bytes, end + 16);
    assert_eq!(directory + le32(bytes, end + 12), end);
    let mut at = directory;
    let mut local = 0;
    let mut contents = Vec::new();
    for name in ["manifest.json", "evidence.jsonl"] {
        assert_eq!(le32(bytes, at), 0x0201_4b50);
        assert_eq!(le16(bytes, at + 4), 0x0314); // Unix creator, ZIP 2.0
        assert_eq!(le16(bytes, at + 6), 20);
        assert_eq!(le16(bytes, at + 8), 8); // data descriptor
        assert_eq!(le16(bytes, at + 10), 8); // DEFLATE
        assert_eq!(le16(bytes, at + 12), 0);
        assert_eq!(le16(bytes, at + 14), 0xec21); // legacy DOS date wrapping 1970-01-01
        let crc = le32(bytes, at + 16);
        let size = le32(bytes, at + 20);
        let plain = le32(bytes, at + 24);
        let extra = [0x55, 0x54, 5, 0, 1, 0, 0, 0, 0]; // extended timestamp at Unix epoch
        assert_eq!(le16(bytes, at + 28), name.len());
        assert_eq!(le16(bytes, at + 30), extra.len());
        assert_eq!(le16(bytes, at + 32), 0);
        assert_eq!(le32(bytes, at + 38), 0o100600 << 16);
        assert_eq!(le32(bytes, at + 42), local);
        assert_eq!(&bytes[at + 46..][..name.len()], name.as_bytes());
        assert_eq!(bytes[at + 46 + name.len()..][..extra.len()], extra);
        assert_eq!(le32(bytes, local), 0x0403_4b50);
        assert_eq!(&bytes[local + 4..local + 14], &bytes[at + 6..at + 16]);
        assert_eq!(&bytes[local + 14..local + 26], &[0; 12]);
        let start = local + 30 + name.len() + extra.len();
        assert_eq!(&bytes[local + 26..local + 30], &bytes[at + 28..at + 32]);
        assert_eq!(
            &bytes[local + 30..start],
            &bytes[at + 46..at + 46 + name.len() + extra.len()]
        );
        let mut inflated = Vec::new();
        flate2::read::DeflateDecoder::new(&bytes[start..][..size]).read_to_end(&mut inflated)?;
        let mut sum = flate2::Crc::new();
        sum.update(&inflated);
        assert_eq!(sum.sum() as usize, crc);
        assert_eq!(inflated.len(), plain);
        let descriptor = start + size;
        assert_eq!(le32(bytes, descriptor), 0x0807_4b50);
        assert_eq!(
            &bytes[descriptor + 4..descriptor + 16],
            &bytes[at + 16..at + 28]
        );
        let text = String::from_utf8(inflated)?;
        assert!(text.ends_with('\n'));
        assert_eq!(text.contains("\": "), name.ends_with(".jsonl"));
        contents.push(text);
        local = descriptor + 16;
        at += 46 + name.len() + extra.len();
    }
    assert_eq!(local, directory);
    assert_eq!(at, end);
    let manifest = serde_json::from_str(&contents[0])?;
    let evidence = contents[1]
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    Ok((manifest, evidence))
}
