//! Verify staging, Drive promotion and cleanup from the seeded recording bytes.
use super::{
    peers::{SfuState, Storage},
    rows::State,
};
use crate::common::BoxError;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::Client;

const CHUNK: usize = 4 * 1024 * 1024;
type Objects = BTreeMap<String, (Vec<u8>, i64)>;

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn source(case: &str) -> Option<&'static str> {
    match case {
        "recording-vanished-complete" | "recording-vanished-failed" => {
            Some("meet-egress/9-vanish.mp4")
        }
        "ingest-success" | "ingest-recording" => Some("meet-egress/5-ingest.mp4"),
        "reap-staging" => Some("meet-egress/4-active.mp4"),
        _ => None,
    }
}

fn promoted(case: &str) -> bool {
    matches!(case, "ingest-success" | "recording-vanished-complete")
}

pub(super) fn storage(case: &str, initial: &Objects, peers: &SfuState) {
    use Storage::*;
    let mut want = vec![Location];
    let mut final_keys: BTreeSet<_> = initial.keys().cloned().collect();
    let mut uploads = BTreeSet::new();
    if let Some(key) = source(case) {
        if matches!(
            case,
            "recording-vanished-complete" | "recording-vanished-failed" | "reap-staging"
        ) {
            want.push(Head(key.into()));
        }
        if let Some((bytes, _)) = initial.get(key) {
            want.push(Head(key.into()));
            for (index, block) in bytes.chunks(CHUNK).enumerate() {
                let start = index * CHUNK;
                let end = start + block.len() - 1;
                want.push(Read(key.into(), format!("bytes={start}-{end}")));
                let Some(Upload(temp, _, _)) = peers.s3_ops.get(want.len()) else {
                    panic!(
                        "expected an upload for {case} after {want:?}, got {:?}",
                        peers.s3_ops
                    );
                };
                let suffix = temp.strip_prefix("tmp/upload/").expect("upload prefix");
                assert!(suffix.len() == 32 && suffix.bytes().all(|c| c.is_ascii_hexdigit()));
                assert!(uploads.insert(temp), "reused staging key {temp}");
                let digest = hash(block);
                want.push(Upload(temp.clone(), digest.clone(), block.len()));
                if promoted(case) {
                    let dest = format!("drive/g/{digest}");
                    want.push(Copy(temp.clone(), dest.clone()));
                    assert!(
                        peers
                            .objects
                            .get(&dest)
                            .is_some_and(|(data, _)| data.as_slice() == block),
                        "wrong promoted bytes at {dest}"
                    );
                    final_keys.insert(dest);
                }
                want.push(Delete(temp.clone()));
            }
            if promoted(case) {
                want.push(Delete(key.into()));
                assert!(final_keys.remove(key));
            }
        }
    }
    want.push(List("meet-egress/".into()));
    if case == "reap-staging" {
        for key in [
            "meet-egress/1-ready.mp4",
            "meet-egress/2-old-failed.mp4",
            "meet-egress/6-orphan-old.mp4",
        ] {
            want.push(Delete(key.into()));
            assert!(final_keys.remove(key));
        }
    }
    assert_eq!(
        peers.s3_ops, want,
        "S3 order, ranges, hashes and destinations for {case}"
    );
    assert_eq!(
        peers.objects.keys().cloned().collect::<BTreeSet<_>>(),
        final_keys
    );
    for name in final_keys {
        if let Some(original) = initial.get(&name) {
            assert!(
                peers.objects[&name] == *original,
                "unexpected write to {name}"
            );
        }
    }
}

pub(super) async fn drive(
    c: &Client,
    case: &str,
    initial: &Objects,
    after: &State,
) -> Result<(), BoxError> {
    let meeting = after.meeting["id"].as_i64().unwrap();
    let files = c.query(
        "SELECT n.id,n.name,n.kind,v.id,v.size_bytes,v.content_sha256,v.content_type,v.note,v.device_label,
                v.author_user_id,f.head_version_id,v.chunk_size,n.space_id=v.space_id
           FROM meeting_recordings r JOIN drive_nodes n ON n.id=r.file_node_id
           JOIN drive_files f ON f.node_id=n.id JOIN drive_file_versions v ON v.file_node_id=n.id
          WHERE r.meeting_id=$1 AND v.author_user_id=$2",
        &[&meeting, &after.meeting["owner_user_id"].as_i64().unwrap()],
    ).await?;
    if !promoted(case) {
        assert!(files.is_empty(), "unexpected Drive files");
        return Ok(());
    }
    let [file] = files.as_slice() else {
        panic!("expected one version, got {}", files.len())
    };
    let bytes = &initial[source(case).unwrap()].0;
    let rec = &after.recordings[0];
    let version = rec["version_id"].as_i64().unwrap();
    let title = after.meeting["title"].as_str().unwrap();
    let started = rec["started_at"]
        .as_str()
        .unwrap()
        .parse::<Timestamp>()?
        .to_zoned(jiff::tz::TimeZone::system());
    let name = format!(
        "Recording — {title} — {} (#{}).mp4",
        started.strftime("%Y-%m-%d %H:%M"),
        rec["id"]
    );
    assert_eq!(file.get::<_, i64>(0), rec["file_node_id"].as_i64().unwrap());
    assert_eq!(file.get::<_, &str>(1), name);
    assert_eq!(file.get::<_, &str>(2), "file");
    assert_eq!(file.get::<_, i64>(3), version);
    assert_eq!(file.get::<_, i64>(4), bytes.len() as i64);
    assert_eq!(file.get::<_, &str>(5), hash(bytes));
    assert_eq!(file.get::<_, &str>(6), "video/mp4");
    assert_eq!(file.get::<_, &str>(7), "meeting recording ingest");
    assert_eq!(file.get::<_, &str>(8), "meet-egress");
    assert_eq!(file.get::<_, i64>(9), rec["started_by"].as_i64().unwrap());
    assert_eq!(file.get::<_, i64>(10), version);
    assert_eq!(file.get::<_, i32>(11), CHUNK as i32);
    assert!(file.get::<_, bool>(12));
    let chunks = c.query(
        "SELECT v.stream,v.ordinal,v.scope_key,v.chunk_sha256,c.size_bytes,c.storage_ref,c.ref_count
           FROM drive_version_chunks v
           JOIN drive_chunks c ON c.scope_key=v.scope_key AND c.sha256=v.chunk_sha256
          WHERE v.version_id=$1 ORDER BY v.ordinal",
        &[&version],
    ).await?;
    assert_eq!(chunks.len(), bytes.len().div_ceil(CHUNK));
    for (index, (row, block)) in chunks.iter().zip(bytes.chunks(CHUNK)).enumerate() {
        let digest = hash(block);
        assert_eq!(row.get::<_, &str>(0), "content");
        assert_eq!(row.get::<_, i32>(1), index as i32);
        assert_eq!(row.get::<_, &str>(2), "g");
        assert_eq!(row.get::<_, &str>(3), digest);
        assert_eq!(row.get::<_, i32>(4), block.len() as i32);
        assert_eq!(row.get::<_, &str>(5), format!("drive/g/{digest}"));
        assert_eq!(row.get::<_, i64>(6), 1);
    }
    Ok(())
}
