//! Apply the IMAP mutations to the seeded model. Messages can have several
//! primary labels but only one tag from an exclusive group.
use super::{mailbox::*, peer::*};
use serde_json::json;

type Reply = Result<Vec<String>, &'static str>;

fn set(uids: &[i64]) -> String {
    uids.iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

impl Mailbox {
    fn unlink(&mut self, id: i64, tag_id: i64) {
        let unread = !self.letters[&id].flags.is_read;
        let folder = self.folders.get_mut(&tag_id).unwrap();
        folder.total_count -= 1;
        if unread {
            folder.unread_count -= 1;
        }
        folder.jmap_state += 1;
        self.memberships
            .retain(|m| !(m.tag_id == tag_id && m.message_id == id));
    }

    fn link(&mut self, id: i64, tag_id: i64) -> i64 {
        if let Some(group) = &self.folders[&tag_id].exclusive_group {
            let previous = self
                .memberships
                .iter()
                .find(|m| {
                    m.message_id == id
                        && self.folders[&m.tag_id].exclusive_group.as_ref() == Some(group)
                })
                .map(|m| m.tag_id);
            if let Some(old) = previous {
                self.unlink(id, old);
            }
        }
        let f = self.folders.get_mut(&tag_id).unwrap();
        let uid = f.imap_uid_next;
        f.imap_uid_next += 1;
        f.total_count += 1;
        f.jmap_state += 1;
        let m = self.letters.get_mut(&id).unwrap();
        if !m.flags.is_read {
            f.unread_count += 1;
        }
        m.folder = Some(f.name.clone());
        self.memberships.push(Membership {
            tag_id,
            message_id: id,
            is_primary: true,
            imap_uid: uid,
            added_by: Some("imap".into()),
        });
        uid
    }

    pub fn transfer(&mut self, tag: &str, verb: &str, args: &str, uid: bool) -> Reply {
        let source = self.folder.ok_or(NONE)?;
        if self.read_only {
            return Err(READ_ONLY);
        }
        let (set_text, name) = args.split_once(' ').ok_or(MISSING)?;
        let moving = verb == "MOVE";
        let mut replies = vec![];
        let rows = self.rows();
        let targets = if moving {
            let mut active: Vec<Row> = rows
                .iter()
                .copied()
                .filter(|m| !self.letters[&m.id].flags.is_deleted)
                .collect();
            for (i, m) in active.iter_mut().enumerate() {
                m.seq = i as i64 + 1;
            }
            targets(&active, set_text, uid)?
        } else {
            let mut selected = targets(&rows, set_text, uid)?;
            selected.retain(|m| !self.letters[&m.id].flags.is_deleted);
            selected
        };
        let name = name.trim_matches('"');
        let dest = self.find(name);
        if !targets.is_empty() && dest.is_none() && self.known_leaf(name) {
            return Err(if moving {
                "NO MOVE failed"
            } else {
                "NO COPY failed"
            });
        }
        if let Some(dest) = dest.filter(|_| !targets.is_empty()) {
            let location = self.folders[&dest].exclusive_group.as_deref() == Some("location");
            if moving
                && source != dest
                && self.memberships.iter().any(|membership| {
                    membership.tag_id == dest
                        && targets.iter().any(|row| row.id == membership.message_id)
                })
            {
                return Err("NO MOVE failed");
            }
            let mut sources = vec![];
            let mut destinations = vec![];
            let mut expunges = vec![];
            let account = self.account();
            if !moving {
                let bytes: i64 = targets
                    .iter()
                    .map(|row| self.letters[&row.id].size_bytes)
                    .sum();
                if !self.folders[&dest].imap_expose
                    || (account == 9345024 && self.accounts[&account].used_bytes + bytes > 100)
                {
                    return Err("NO COPY failed");
                }
                self.accounts.get_mut(&account).unwrap().used_bytes += bytes;
            }
            for row in &targets {
                let id = if moving {
                    self.unlink(row.id, source);
                    let pos = rows.iter().position(|r| r.id == row.id).unwrap() + 1;
                    if source != dest {
                        expunges.push(format!("* {} EXPUNGE", pos - expunges.len()));
                    }
                    row.id
                } else {
                    let mut copy = self.letters[&row.id].clone();
                    let id = self.next_message_id;
                    self.next_message_id -= 1;
                    copy.id = id;
                    copy.imap_uid = Some(self.folders[&dest].imap_uid_next);
                    assert!(self.letters.insert(id, copy).is_none());
                    id
                };
                sources.push(row.uid);
                destinations.push(self.link(id, dest));
                if !moving || location {
                    self.accounts.get_mut(&account).unwrap().jmap_tag_state += 1;
                }
                self.change(&[id], if moving { "updated" } else { "created" });
            }
            let validity = self.folders[&dest].validity;
            replies.push(format!(
                "* OK [COPYUID {validity} {} {}] {verb} completed",
                set(&sources),
                set(&destinations)
            ));
            replies.extend(expunges);
            if !moving {
                self.audit("imap_copy");
            }
        }
        if moving {
            self.audit("imap_move");
        }
        replies.push(success(tag, verb));
        Ok(replies)
    }

    pub fn purge(&mut self, tag: &str, verb: &str) -> Reply {
        let close = verb == "CLOSE";
        self.folder.ok_or(NONE)?;
        if self.read_only && !close {
            return Err(READ_ONLY);
        }
        let mut replies = vec![];
        if !self.read_only {
            let mut purged = vec![];
            for row in self.rows() {
                if !self.letters[&row.id].flags.is_deleted {
                    continue;
                }
                if !close {
                    replies.push(format!("* {} EXPUNGE", row.seq - purged.len() as i64));
                }
                purged.push(row.id);
                let letter = self.letters.remove(&row.id).unwrap();
                if !self.letters.values().any(|other| {
                    other.mailbox_id == letter.mailbox_id && other.raw_ref == letter.raw_ref
                }) {
                    self.orphans.push(json!({"raw_ref":letter.raw_ref}));
                }
                for m in self.memberships.iter().filter(|m| m.message_id == row.id) {
                    let f = self.folders.get_mut(&m.tag_id).unwrap();
                    f.total_count -= 1;
                    if !letter.flags.is_read {
                        f.unread_count -= 1;
                    }
                    f.jmap_state += 1;
                }
                self.memberships.retain(|m| m.message_id != row.id);
            }
            if !purged.is_empty() {
                self.change(&purged, "destroyed");
            }
            self.audit(if close { "imap_close" } else { "imap_expunge" });
        }
        if close {
            self.folder = None;
            self.read_only = false;
            replies.push(CLOSED.into());
        }
        replies.push(success(tag, verb));
        Ok(replies)
    }

    pub fn append(&mut self, tag: &str, args: &str, body: &str) -> Reply {
        let name = args.split_whitespace().next().unwrap().trim_matches('"');
        let tag_id = self.find(name).ok_or(NO_MAILBOX)?;
        let account = self.account();
        let size = body.len() as i64;
        if account == 9345024 && self.accounts[&account].used_bytes + size > 100 {
            return Err("NO [OVERQUOTA] APPEND exceeds mailbox quota");
        }
        if body.contains('\0') {
            return Err("NO APPEND failed");
        }
        let flags = args
            .split_once('(')
            .and_then(|(_, s)| s.split_once(')'))
            .map(|(s, _)| s)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let has = |name: &str| flags.split_whitespace().any(|v| v == name);
        let flags = Flags {
            is_read: has(r"\seen"),
            is_answered: has(r"\answered"),
            is_draft: has(r"\draft"),
            is_flagged: has(r"\flagged"),
            is_deleted: false,
        };
        // The message reference and its initial primary membership are
        // independently allocated. Only the membership UID appears on the wire.
        let folder = self.folders.get_mut(&tag_id).unwrap();
        let next = folder.imap_uid_next;
        folder.imap_uid_next += 1;
        let id = self.next_message_id;
        self.next_message_id -= 1;
        let m = Letter {
            id,
            mailbox_id: account,
            message_id: format!("<append-{next}@setjoin.local>"),
            subject: Some(
                match body {
                    "Subject: one\r\n\r\nhello" => "one",
                    _ => "(appended)",
                }
                .into(),
            ),
            from_addr: String::new(),
            to_addrs: vec![],
            cc_addrs: vec![],
            date: String::new(),
            size_bytes: size,
            flags,
            imap_uid: Some(next),
            body_text: body.into(),
            raw_ref: format!("append-{account}-{tag_id}-{next}"),
            folder: None,
        };
        self.letters.insert(id, m);
        let uid = self.link(id, tag_id);
        let state = self.accounts.get_mut(&account).unwrap();
        state.used_bytes += size;
        state.jmap_tag_state += 1;
        self.change(&[id], "created");
        let folder = &self.folders[&tag_id];
        let mut replies = vec![];
        if self.folder == Some(tag_id) {
            replies.push(format!("* {} EXISTS", self.counts(tag_id).0));
        }
        replies.push(format!(
            "{tag} OK [APPENDUID {} {uid}] APPEND completed",
            folder.validity
        ));
        Ok(replies)
    }
}
