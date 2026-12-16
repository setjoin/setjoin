//! Expected import content comes from the submitted files and their MIME fields.
use super::{
    plan::{self, Plan},
    BoxError,
};
use crate::calendar_mail_checks::{increment, row, Window};
use serde_json::{json, Value};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};

pub(super) struct Import {
    pub filename: &'static str,
    pub failed: Value,
    pub imported: usize,
    messages: Vec<Message>,
}

struct Message {
    raw: Vec<u8>,
    fields: Option<Value>,
}

// The test fixture always supplies a single file as the last part.
fn upload(p: &Plan) -> Vec<u8> {
    let header = b"Content-Type: application/octet-stream\r\n\r\n";
    let start = p
        .body
        .windows(header.len())
        .position(|w| w == header)
        .unwrap()
        + header.len();
    p.body[start..]
        .strip_suffix(b"\r\n------mbox5boundary--\r\n")
        .unwrap()
        .to_vec()
}

fn message(raw: Vec<u8>, id: &str, sender: &str, subject: &str, text: &str) -> Message {
    Message {
        raw,
        fields: Some(json!({
            "message_id":id,"subject":subject,"from_addr":sender,"from_name":"",
            "to_addrs":[],"cc_addrs":[],"bcc_addrs":[],"in_reply_to":"","references_hdr":"",
            "body_text":text,"body_html":"","is_read":false,"is_flagged":false,"list_id":null,
            "is_deleted":false,"is_draft":false,"is_answered":false,"has_attachments":false,
        })),
    }
}

impl Message {
    fn set(mut self, fields: Value) -> Self {
        self.fields
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        self
    }
    fn plain() -> Self {
        message(
            plan::PLAIN.as_bytes().to_vec(),
            "<plain-1@example.com>",
            "alice@example.com",
            "Hello",
            "Hello body\r\n\r\nsecond para",
        )
        .set(json!({
            "from_name":"Alice","received_at":"2006-01-02T15:04:05+00:00",
            "to_addrs":[{"email":"bob@example.com"},{"name":"C, D","email":"c@d.co"}],
            "cc_addrs":[{"email":"e@f.co"}]
        }))
    }
    fn multi(raw: Vec<u8>) -> Self {
        message(
            raw,
            "<multi-1@example.com>",
            "j@example.de",
            "Hello World",
            "plain part",
        )
        .set(json!({
            "from_name":"J\u{fc}rgen","received_at":"1994-11-06T08:49:37+00:00",
            "to_addrs":[{"email":"x@y.co"}],"body_html":"<p>html part</p>"
        }))
    }
    fn noid() -> Self {
        message(
            plan::NOID.as_bytes().to_vec(),
            "",
            "carol@example.com",
            "No id, no date",
            "body without ids",
        )
    }
    fn latin() -> Self {
        let mut body = plan::latin2();
        body.push(b'\n');
        message(
            body,
            "<latin2-1@example.pl>",
            "p@example.pl",
            "caf\u{e9}",
            "\u{105}\u{107}\u{119} body",
        )
    }
    fn sjis() -> Self {
        message(
            plan::sjis(),
            "<sjis-1@example.jp>",
            "j@example.jp",
            "",
            "\u{65e5}\u{672c}",
        )
    }
    fn last(mut self) -> Self {
        self.raw.push(b'\n');
        self
    }
    fn failed(raw: Vec<u8>) -> Self {
        Self { raw, fields: None }
    }
}

pub(super) fn expected(p: &Plan, label: &str) -> Result<Import, BoxError> {
    use Message as M;
    let mut failed = Value::Null;
    let generic = "Import failed for this message. The file may be malformed.";
    let (filename, messages) = match label {
        "success-eml" | "repeat" | "shared" | "global" | "folder-query" => {
            ("one.eml", vec![M::plain()])
        }
        "trailing-slash-name" => ("inside.eml", vec![M::plain()]),
        "folder" | "folder-form" => ("f.eml", vec![M::plain()]),
        "success-mbox" => (
            "box.mbox",
            vec![
                M::plain(),
                M::noid(),
                M::multi(plan::MULTI.as_bytes().to_vec()),
                M::latin(),
                M::sjis().last(),
            ],
        ),
        "success-zip" => (
            "mail.ZIP",
            vec![
                M::plain(),
                M::noid(),
                M::multi(plan::MULTI.as_bytes().to_vec()),
            ],
        ),
        "zip-corrupt" => {
            failed = json!([{"error":"Invalid ZIP file. The file may be corrupted."}]);
            ("bad.zip", vec![])
        }
        "zip-bad-entry" => {
            failed = json!([{"file":"a.eml","error":"Failed to process file inside ZIP."}]);
            ("crc.zip", vec![M::noid()])
        }
        "zip-empty" => ("empty.zip", vec![]),
        "zip-invalid-name" => {
            failed = json!([{"index":1,"error":"Invalid UTF-8 ZIP entry name."}]);
            ("invalid-name.zip", vec![M::plain()])
        }
        "zip-odd-name" => ("odd.zip", vec![M::plain()]),
        "charsets" => {
            failed = json!([{"index":4,"error":generic}]);
            let gbk=message(b"From: g@example.cn\r\nMessage-ID: <gbk-1@e.cn>\r\nContent-Type: text/plain; charset=gbk\r\n\r\n\xc4\xe3\xba\xc3\r\n".to_vec(),"<gbk-1@e.cn>","g@example.cn","","\u{4f60}\u{597d}");
            let koi=message(b"From: k@example.ru\r\nMessage-ID: <koi-1@e.ru>\r\nContent-Type: text/plain; charset=koi8-r\r\n\r\n\xf0\xd2\xc9\xd7\xc5\xd4\r\n".to_vec(),"<koi-1@e.ru>","k@example.ru","","\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}");
            let bad=M::failed(b"From: u@example.com\r\nMessage-ID: <bogus-1@e.com>\r\nContent-Type: text/plain; charset=bogus\r\n\r\ncaf\xe9\r\n\n".to_vec());
            ("cs.mbox", vec![M::latin(), M::sjis(), gbk, koi, bad])
        }
        "headers" | "headers-valid-cc" => (
            "h.eml",
            vec![message(
                upload(p),
                "<headers-1@e.com>",
                "john@example.com",
                "caf\u{e9} au lait",
                "body",
            )
            .set(json!({
                "from_name":"Doe, John","received_at":"1994-11-06T08:49:37+00:00",
                "cc_addrs": if label == "headers-valid-cc" {
                    json!([{"email":"a@b.co"},{"email":"middle@example.org"},{"email":"c@d.co"}])
                } else {
                    // Invalid address lists are indivisible. Never guess recipients at commas.
                    json!([])
                },
                "bcc_addrs":[{"name":"Hidden","email":"h@d.co"}],
                "in_reply_to":"<a@b>","references_hdr":"<a@b> <c@d>"
            }))],
        ),
        "headers-odd" => (
            "odd.eml",
            vec![message(
                upload(p),
                "<odd-1@e.com>",
                "a@[192.168.0.1]",
                "Re: =?bogus?Q?x?=",
                "rfc2822 date is not an http date",
            )
            .set(json!({"to_addrs":[{"name":"Zo\u{eb}","email":"z@ex\u{e4}mple.com"}]}))],
        ),
        "lf-eml" => ("lf.eml", vec![M::multi(upload(p))]),
        "nul-body" | "invalid-utf8" => {
            failed = json!([{"error":generic}]);
            (
                if label == "nul-body" {
                    "nul.eml"
                } else {
                    "bad.eml"
                },
                vec![M::failed(upload(p))],
            )
        }
        "empty-eml" => ("empty.eml", vec![message(vec![], "", "", "", "")]),
        "mbox-empty" => ("empty.mbox", vec![]),
        "mbox-no-separator" => ("plain.mbox", vec![M::plain().last()]),
        "mbox-short-from" => (
            "short.mbox",
            vec![
                message(b"From \nSubject: x\n\nbody\n".to_vec(), "", "", "x", "body"),
                message(
                    b"Subject: y\nMessage-ID: <y@e.com>\n\nbody y\n\n".to_vec(),
                    "<y@e.com>",
                    "",
                    "y",
                    "body y",
                ),
            ],
        ),
        _ => return Err("unclassified import".into()),
    };
    let imported = messages.iter().filter(|m| m.fields.is_some()).count();
    Ok(Import {
        filename,
        failed,
        imported,
        messages,
    })
}

fn generated_key(entry: &Value, prefix: &str) -> Result<String, BoxError> {
    let path = entry["path"].as_str().ok_or("missing object path")?;
    let hex = path
        .strip_prefix(prefix)
        .ok_or("wrong temporary object namespace")?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid generated object key".into());
    }
    Ok(path.to_owned())
}

fn put(path: &str, data: &[u8], kind: &str) -> Value {
    json!({"path":path,"method":"PUT","content_type":kind,"body_len":data.len(),"body_sha256":format!("{:x}",Sha256::digest(data))})
}

impl Import {
    pub(super) fn storage(&self, log: &[Value], repeated: bool) -> Result<Vec<String>, BoxError> {
        let mut calls = vec![];
        let mut keys = vec![];
        let mut temporary = std::collections::HashSet::new();
        for (i, m) in self.messages.iter().enumerate() {
            let key = format!("{:x}", Sha256::digest(&m.raw));
            let path = format!("/mailblobs/{key}");
            let first = log.get(calls.len()).ok_or("missing staging PUT")?;
            let stage = generated_key(first, "/mailblobs/tmp/blob-upload/")?;
            if !temporary.insert(stage.clone()) {
                return Err("reused staging key".into());
            }
            calls.push(put(&stage, &m.raw, "message/rfc822"));
            calls.push(put(&path, &m.raw, "message/rfc822"));
            calls.push(json!({"method":"GET","path":"/mailblobs/","query":{"versions":"","prefix":stage.strip_prefix("/mailblobs/").unwrap()}}));
            // The test store is unversioned and advertises no conditional delete.
            // The client probes that capability once per store.
            if i == 0 && !repeated {
                let probe = generated_key(
                    log.get(calls.len()).ok_or("missing probe PUT")?,
                    "/mailblobs/tmp/blob-upload/.cond-delete-probe-",
                )?;
                calls.push(put(&probe, b"probe", "application/octet-stream"));
                calls.push(json!({"method":"DELETE","path":probe}));
                calls.push(json!({"method":"DELETE","path":probe}));
            }
            calls.push(json!({"method":"DELETE","path":stage}));
            if m.fields.is_some() {
                calls.push(json!({"method":"HEAD","path":path}));
            }
            keys.push(key);
        }
        check::same("import storage", &Value::Array(calls), &json!(log))?;
        Ok(keys)
    }

    pub(super) fn apply(
        self,
        expected: &mut Value,
        after: &Value,
        window: &Window,
        mailbox: i64,
        folder: bool,
    ) -> Result<Vec<Value>, BoxError> {
        let mut notices = vec![];
        let tag_name = if folder { "Projects" } else { "Inbox" };
        let mut previous = expected["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["id"].as_i64())
            .max()
            .unwrap_or(0);
        let modseq = row(&expected["mailboxes"], "id", &json!(mailbox))?["jmap_email_state"]
            .as_i64()
            .ok_or("missing email state")?
            + 1;
        for m in self.messages {
            let Some(mut fields) = m.fields else {
                continue;
            };
            let reference = format!("{:x}", Sha256::digest(&m.raw));
            let saved = after["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| {
                    r["mailbox_id"] == mailbox
                        && r["raw_ref"] == reference
                        && r["id"].as_i64().is_some_and(|id| id > previous)
                })
                .ok_or("missing imported message")?;
            previous = saved["id"].as_i64().unwrap();
            let tag = expected["tags"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|r| r["name"] == tag_name && r["mailbox_id"] == mailbox)
                .ok_or("missing target tag")?;
            fields["id"] = json!(previous);
            fields["mailbox_id"] = json!(mailbox);
            fields["raw_ref"] = json!(reference);
            fields["size_bytes"] = json!(m.raw.len());
            fields["folder_id"] = tag["id"].clone();
            fields["imap_uid"] = tag["imap_uid_next"].clone();
            if fields["message_id"] == "" {
                let (random, epoch) = saved["message_id"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("<imported-"))
                    .and_then(|s| s.strip_suffix('>'))
                    .and_then(|s| s.split_once('@'))
                    .ok_or("missing generated Message-ID")?;
                if random.len() != 32
                    || !random.bytes().all(|c| c.is_ascii_hexdigit())
                    || !(window.0.as_second()..=window.1.as_second())
                        .contains(&epoch.parse::<i64>()?)
                {
                    return Err("invalid generated Message-ID".into());
                }
                fields["message_id"] = saved["message_id"].clone();
            }
            fields["thread_id"] = json!(fields["message_id"]
                .as_str()
                .unwrap()
                .trim_matches(['<', '>']));
            if fields.get("received_at").is_none() {
                fields["received_at"] = window.stamp(&saved["received_at"])?;
            }
            fields["sent_at"] = fields["received_at"].clone();
            let membership = row(&after["memberships"], "message_id", &fields["id"])?;
            let stamp = window.stamp(&membership["added_at"])?;
            tag["updated_at"] = stamp.clone();
            tag["size_bytes"] = json!(tag["size_bytes"].as_u64().unwrap() + m.raw.len() as u64);
            for name in ["total_count", "unread_count", "jmap_state"] {
                increment(&mut tag[name])?;
            }
            // import_message assigns the message UID, then the trigger allocates its membership UID.
            let membership_uid = increment(&mut tag["imap_uid_next"])?;
            increment(&mut tag["imap_uid_next"])?;
            tag["imap_modseq"] = json!(modseq);
            notices.push(json!({"event":"imported","message_id":previous,"tag_id":tag["id"]}));
            let membership = json!({
                "message_id":previous,"tag_id":tag["id"],"received_at":fields["received_at"],
                "added_at":stamp,"added_by":"import","is_primary":true,"imap_uid":membership_uid,
                "imap_modseq":modseq,"snooze_until":null,"scheduled_at":null
            });
            expected["memberships"]
                .as_array_mut()
                .unwrap()
                .push(membership);
            expected["messages"].as_array_mut().unwrap().push(fields);
        }
        Ok(notices)
    }
}
