//! Independent ZIP decoding and expected file contents for one export.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    method: u16,
    base64: String,
}

impl Entry {
    fn read(&self, name: &str) -> Result<Vec<u8>, BoxError> {
        if self.name != name || self.method != 8 {
            return Err("unexpected ZIP filename or compression".into());
        }
        Ok(STANDARD.decode(&self.base64)?)
    }
}

async fn entries(bytes: &[u8]) -> Result<Vec<Entry>, BoxError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/chat-compliance/zip_observation.py");
    let mut child = tokio::process::Command::new("python3")
        .args(["-I", "-B"])
        .arg(path)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("ZIP reader stdin")?
        .write_all(bytes)
        .await?;
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err("independent ZIP, CRC or content verification failed".into());
    }
    Ok(setjoin_http_wire::input::parse_json(&output.stdout)?)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

impl Call<'_> {
    pub(super) async fn zip(&self, bytes: &[u8], query: Value) -> Result<(), BoxError> {
        let files = common::within(entries(bytes)).await?;
        let with_files = archive::attached(self.label);
        let count = if with_files { 3 } else { 2 };
        if files.len() != count {
            return Err("incorrect number of evidence entries".into());
        }
        let messages = files[0].read("messages.jsonl")?;
        let binary = [export_fixture::A, export_fixture::B].concat();
        let hash = digest(&binary);
        if with_files && files[1].read(&format!("attachments/{hash}"))? != binary {
            return Err("attachment content differs".into());
        }
        self.messages(&messages, &hash).await?;
        let raw = files[count - 1].read("manifest.json")?;
        if !raw.ends_with(b"\n") {
            return Err("missing manifest line ending".into());
        }
        let manifest: Value = setjoin_http_wire::input::parse_json(&raw)?;
        let at = self.window.generated(&manifest["executedAt"])?;
        if views::timestamp(&at)?.to_string() != at.as_str().ok_or("executedAt")? {
            return Err("manifest timestamp is not canonical UTC".into());
        }
        let head = self.before["acts"]
            .as_array()
            .and_then(|v| v.last())
            .ok_or("export act")?;
        let copies = query["channels"].as_array().ok_or("channel list")?.len();
        let mut channels = Vec::new();
        for i in 0..copies {
            channels.push(json!({
                "channelId":961001,"messageCount":1,"revisionCount":usize::from(self.label=="revisions"),
                "scheduledCount":if self.label=="scheduled"{2}else{0},
                "attachmentCount":if self.label.starts_with("attachments"){2}else{0},
                "chainHead":{"id":head["id"],"checksum":head["after_state"]["_checksum"]},
                "lastPurgedSeq":0,"purgeActs":[],"exportActId":self.index+i+1
            }));
        }
        let mut expected = json!({
            "caseId":970001,"caseName":"Investigation","query":query,"exportedBy":self.f.a.user,
            "executedAt":at,"searchId":964101+self.index,"channels":channels,"messagesSha256":digest(&messages),
            "disclaimers":disclaimers(self.label),
        });
        if let Some(room) = room(self.label) {
            expected["federatedRooms"] = json!([room]);
        }
        check::same("ZIP manifest", &expected, &manifest)?;
        Ok(())
    }

    async fn messages(&self, file: &[u8], hash: &str) -> Result<(), BoxError> {
        let actor = self.f.a.user;
        let mut message = evidence::message(actor, self.label);
        if matches!(self.label, "large" | "head-large") {
            message["body"] = json!(export_fixture::large_body());
        }
        if self.label.starts_with("attachments") {
            let files = ["One.bin", "Two.bin"]
                .into_iter()
                .enumerate()
                .map(|(i, name)| {
                    json!({
                        "id":963301+i,"filename":name,"contentType":null,"sizeBytes":29,
                        "fileNodeId":963101,"versionId":963201+i,"sha256":hash
                    })
                })
                .collect::<Vec<_>>();
            message["attachments"] = json!(files);
        }
        // The contract emits the unmodified PostgreSQL jsonb line. Ask
        // PostgreSQL to render our independent fixture values with its
        // canonical whitespace, key order and arbitrary-precision number.
        let render = if self.label == "huge-json" {
            "SELECT jsonb_set($1::text::jsonb,'{payload,enormous}',($1::text::jsonb#>>'{payload,enormous}')::jsonb)::text"
        } else {
            "SELECT $1::text::jsonb::text"
        };
        let raw: String = self
            .f
            .owner
            .query_one(render, &[&message.to_string()])
            .await?
            .get(0);
        let file = std::str::from_utf8(file)?
            .strip_suffix('\n')
            .ok_or("JSONL final newline")?;
        let mut lines = file.split('\n');
        let copies = if self.label == "duplicate-channels" {
            2
        } else {
            1
        };
        for _ in 0..copies {
            if lines.next() != Some(&raw) {
                return Err("ZIP message line differs".into());
            }
        }
        if self.label == "scheduled" {
            for expected in [
                json!({"type":"scheduledSend","scheduledActionId":"29100000-0000-0000-0000-000000000001",
                    "channelId":961001,"authorId":actor,"status":"pending","fireAt":"2100-01-02T03:04:05.12Z","body":"Pending <A>"}),
                json!({"type":"scheduledSend","scheduledActionId":"29100000-0000-0000-0000-000000000002",
                    "channelId":961001,"authorId":null,"status":"failed","fireAt":"2100-01-02T00:00:00Z","body":null}),
            ] {
                let row = lines.next().ok_or("scheduled evidence row")?;
                check::same(
                    "scheduled evidence",
                    &expected,
                    &setjoin_http_wire::input::parse_json(row.as_bytes())?,
                )?;
            }
        }
        if lines.next().is_some() {
            return Err("unexpected JSONL row".into());
        }
        Ok(())
    }
}

fn room(label: &str) -> Option<Value> {
    if !matches!(
        label,
        "federated-hub"
            | "federated-spoke"
            | "federated-empty"
            | "coverage-offset"
            | "coverage-empty"
    ) {
        return None;
    }
    let gap = if label == "coverage-offset" {
        json!({"from":"2021-01-01T00:00:00.01+08:00","to":"2021-01-02T00:00:00Z","reason":"backpressure"})
    } else {
        json!({"from":"2021-01-01T00:00:00Z","to":"2021-01-02T00:00:00Z","reason":"backpressure"})
    };
    let intervals = if label == "coverage-empty" {
        vec![]
    } else {
        vec![gap]
    };
    let members = if label == "federated-empty" {
        Value::Null
    } else {
        json!([
            {"domain":"alpha.example","joinedAt":"2020-01-01T00:00:00Z","knownMissingIntervals":intervals},
            {"domain":"beta.example","joinedAt":"2020-02-01T00:00:00Z","removedAt":"2022-03-01T00:00:00Z","removedReason":"revoked",
             "knownMissingIntervals":[{"from":"2022-03-01T00:00:00Z","to":null,"reason":"revoked"}]}
        ])
    };
    Some(json!({
        "channelId":961001,"roomId":"compl3-room","hubDomain":"hub.example","isHub":label!="federated-spoke","members":members
    }))
}

// Exact custody notices are part of the delivered case record. Verify both
// their wording and their applicability to the channel's federation role.
fn disclaimers(label: &str) -> Vec<&'static str> {
    let mut notices=vec![
        "Chain heads pin the per-channel audit-chain state at export time; verify with the chain verifier and retain off-box.",
        "This record begins above the recorded purge floors. lastPurgedSeq is provenance only, never a replayable cursor (seq is re-stamped on edit).",
        "The audit chain proves what the destroyedElems leaves say and nothing more: it does not prove that a specific held message was not destroyed, and no claim is made about records that never existed.",
    ];
    match label{
        "federated-spoke"=>notices.push("One or more exported channels are spoke mirrors of federated multi-org rooms. This archive is THIS organization's copy of every message it accepted while actively receiving, from its join date forward; delivery gaps (if any) are listed per member organization in this manifest. Other member organizations hold independent copies governed by their own retention. The hub organization (hub.example) holds the hub's record of messages it accepted and relayed."),
        "federated-hub"|"federated-empty"|"coverage-offset"|"coverage-empty"=>notices.push("One or more exported channels are federated multi-org rooms for which THIS organization is the hub. This archive is the hub's record of messages it accepted and relayed (messages refused at ingest never entered it); member organizations hold independent copies of what each accepted while actively receiving, governed by their own retention — per-member coverage boundaries are listed in this manifest."),
        "federated-dm"=>{},
        _=>return notices,
    }
    notices.push("Federation transport queues are delivery residue, not an archive: they may retain redacted delivery envelopes, and undelivered message bodies queued to unreachable member organizations, after local purge; see the retention policy.");
    notices.push(
        "Ephemeral typing signals are not archived and are excluded from eDiscovery by design.",
    );
    notices
}
