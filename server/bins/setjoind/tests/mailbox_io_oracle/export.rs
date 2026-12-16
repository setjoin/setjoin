//! Validate every exported member, including missing objects and streaming framing.
use super::{plan::Plan, zip_entries, BoxError, REQUEST_ID};
use crate::calendar_mail_checks::{Reply, Window};
use serde_json::{json, Value};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};

pub(super) fn check_export(
    reply: &Reply,
    plan: &Plan,
    label: &str,
    log: &[Value],
    window: &Window,
) -> Result<(), BoxError> {
    let mbox = matches!(
        label,
        "success-mbox" | "mbox-folder" | "empty-mbox" | "missing-object-mbox"
    );
    let (media, disp) = if mbox {
        ("application/mbox", "attachment; filename=\"export.mbox\"")
    } else {
        ("application/zip", "attachment; filename=\"export.zip\"")
    };
    if label == "large" {
        if reply.status != 200 || reply.body.len() <= 2048 {
            return Err("expected large streamed export".into());
        }
        check::header(&reply.headers, "content-type", Some(media))?;
        check::header(&reply.headers, "content-length", None)?;
        check::api_headers(
            &reply.headers,
            REQUEST_ID,
            &[
                ("content-disposition", disp),
                ("transfer-encoding", "chunked"),
            ],
        )?;
    } else {
        reply.api(
            REQUEST_ID,
            200,
            Some(media),
            &[("content-disposition", disp)],
        )?;
    }
    let mut calls = vec![];
    let mut entries = vec![];
    let mut bytes = reply.body.as_ref();
    for (i, seed) in plan
        .seeds
        .iter()
        .rev()
        .filter(|s| !matches!(label, "folder" | "mbox-folder") || s.tag == Some("Projects"))
        .enumerate()
    {
        let digest = format!("{:x}", Sha256::digest(&seed.body));
        calls.push(json!({"method":"GET","path":format!("/mailblobs/{digest}")}));
        let data = if seed.stored {
            seed.body.as_slice()
        } else {
            &[]
        };
        if mbox {
            let end = bytes
                .iter()
                .position(|b| *b == b'\n')
                .ok_or("missing mbox separator")?;
            let stamp = std::str::from_utf8(&bytes[..end])?
                .strip_prefix(&format!("From {} ", seed.message_id))
                .ok_or("mbox sender")?;
            let time = jiff::civil::DateTime::strptime("%a, %d %b %Y %H:%M:%S UTC", stamp)?
                .in_tz("UTC")?
                .timestamp();
            if !(window.0.as_second()..=window.1.as_second()).contains(&time.as_second())
                || time.strftime("%a, %d %b %Y %H:%M:%S UTC").to_string() != stamp
            {
                return Err("mbox timestamp outside export".into());
            }
            bytes = bytes[end + 1..]
                .strip_prefix(data)
                .and_then(|rest| rest.strip_prefix(b"\n"))
                .ok_or("wrong mbox object bytes")?;
        } else {
            let stem = match (label, seed.message_id) {
                ("long-id", _) => "a".repeat(80),
                (_, r"<e3/odd:id\x@example.com>") => "e3_odd_id_x@example.com".to_owned(),
                (_, id) => id.trim_matches(['<', '>']).to_owned(),
            };
            let mut crc = flate2::Crc::new();
            crc.update(data);
            entries.push(json!({
                "name":format!("{}_{}.eml",i+1,stem), "method":8, "flags":8, "local_flags":8,
                "version_made_by":20,"version_needed":20,"dos_time":0,"dos_date":0,
                "crc32":format!("{:08x}",crc.sum()),"crc_matches":true,
                "size":data.len(),"inflated_size":data.len(),"extra_len":0,"comment_len":0,"external_attrs":0,
                "local_dos_time":0,"local_dos_date":0,"data":std::str::from_utf8(data)?
            }));
        }
    }
    check::same("export object requests", &json!(calls), &json!(log))?;
    if mbox {
        if !bytes.is_empty() {
            return Err("extra mbox bytes".into());
        }
    } else {
        check::same(
            "exported entries",
            &json!(entries),
            &json!(zip_entries(bytes)?),
        )?;
    }
    Ok(())
}
