//! An independent client view over the two disposable mailbox fixtures.
//! Read only fixture inputs before opening the listener. Subsequent protocol
//! writes advance the model in memory. Query their effects only for assertions.
use super::peer::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::Client;

pub const NONE: &str = "NO No mailbox selected";
pub const READ_ONLY: &str = "NO [READ-ONLY] Mailbox selected as read-only";
pub const MISSING: &str = "BAD Missing arguments";
pub const INVALID: &str = "BAD Invalid sequence number";

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Flags {
    pub is_read: bool,
    pub is_flagged: bool,
    pub is_answered: bool,
    pub is_draft: bool,
    pub is_deleted: bool,
}

impl Flags {
    pub fn names(&self) -> String {
        [
            (self.is_read, r"\Seen"),
            (self.is_flagged, r"\Flagged"),
            (self.is_answered, r"\Answered"),
            (self.is_draft, r"\Draft"),
            (self.is_deleted, r"\Deleted"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect::<Vec<_>>()
        .join(" ")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Letter {
    #[serde(skip_serializing)]
    pub id: i64,
    pub mailbox_id: i64,
    pub message_id: String,
    pub subject: Option<String>,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    #[serde(skip_serializing)]
    pub cc_addrs: Vec<String>,
    #[serde(skip_serializing)]
    pub date: String,
    pub size_bytes: i64,
    #[serde(flatten)]
    pub flags: Flags,
    pub imap_uid: Option<i64>,
    pub body_text: String,
    pub raw_ref: String,
    pub folder: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Folder {
    #[serde(skip_serializing)]
    pub id: i64,
    #[serde(skip_serializing)]
    pub validity: i64,
    #[serde(skip_serializing)]
    pub exclusive_group: Option<String>,
    pub mailbox_id: i64,
    pub name: String,
    pub tag_type: String,
    pub sort_order: i64,
    pub imap_expose: bool,
    pub imap_name: Option<String>,
    pub parent: Option<String>,
    pub total_count: i64,
    pub unread_count: i64,
    pub imap_uid_next: i64,
    pub jmap_state: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Membership {
    pub tag_id: i64,
    pub message_id: i64,
    pub is_primary: bool,
    pub imap_uid: i64,
    pub added_by: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Account {
    pub id: i64,
    pub used_bytes: i64,
    pub jmap_email_state: i64,
    pub jmap_tag_state: i64,
}

#[derive(Debug)]
pub struct Mailbox {
    pub first: i64,
    // Match the creation order, independent of the database sequence's start
    // or gaps. A purged synthetic identity must never be reused.
    pub next_message_id: i64,
    pub letters: BTreeMap<i64, Letter>,
    pub folders: BTreeMap<i64, Folder>,
    pub memberships: Vec<Membership>,
    pub accounts: BTreeMap<i64, Account>,
    pub audit: Vec<Value>,
    pub journal: Vec<Value>,
    pub orphans: Vec<Value>,
    pub actor: Option<i64>,
    pub folder: Option<i64>,
    pub read_only: bool,
    pub closed: bool,
}

pub async fn projection<T: DeserializeOwned>(
    owner: &Client,
    sql: &str,
    args: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Vec<T> {
    let rows = owner
        .query(&format!("SELECT to_jsonb(r)::text FROM ({sql}) r"), args)
        .await
        .unwrap();
    rows.iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).unwrap())
        .collect()
}

const LETTER:&str="SELECT m.id,m.mailbox_id,m.message_id,m.subject,m.from_addr,m.to_addrs,m.cc_addrs,m.size_bytes,
    m.is_read,m.is_flagged,m.is_answered,m.is_draft,m.is_deleted,m.imap_uid,m.body_text,m.raw_ref,
    to_char(m.received_at AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS') || ' +0000' AS date,t.name AS folder
    FROM messages m LEFT JOIN tags t ON t.id=m.folder_id WHERE m.mailbox_id BETWEEN $1 AND $2";

impl Mailbox {
    pub async fn seeded(owner: &Client, first: i64) -> Self {
        let last = first + 8;
        let args: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&first, &last];
        let folders:Vec<Folder>=projection(owner,"SELECT t.id,t.mailbox_id,t.name,t.imap_uid_validity AS validity,
            t.exclusive_group,t.tag_type,t.sort_order,t.imap_expose,t.imap_name,p.name AS parent,
            t.total_count,t.unread_count,t.imap_uid_next,t.jmap_state FROM tags t LEFT JOIN tags p ON p.id=t.parent_id
            WHERE t.mailbox_id BETWEEN $1 AND $2",args).await;
        let letters: Vec<Letter> = projection(owner, LETTER, args).await;
        let memberships:Vec<Membership>=projection(owner,"SELECT mt.message_id,mt.tag_id,mt.is_primary,mt.imap_uid,mt.added_by
            FROM message_tags mt JOIN tags t ON t.id=mt.tag_id WHERE t.mailbox_id BETWEEN $1 AND $2",args).await;
        let accounts: Vec<Account> = projection(
            owner,
            "SELECT id,used_bytes,jmap_email_state,jmap_tag_state FROM mailboxes
            WHERE id BETWEEN $1 AND $2",
            args,
        )
        .await;
        assert_eq!(
            (accounts.len(), letters.len(), memberships.len()),
            match first {
                9344021 => (2, 9, 11),
                9345021 => (4, 10, 12),
                _ => panic!("unknown fixture"),
            }
        );
        let model = Self {
            first,
            next_message_id: -1,
            letters: letters.into_iter().map(|m| (m.id, m)).collect(),
            folders: folders.into_iter().map(|f| (f.id, f)).collect(),
            memberships,
            accounts: accounts.into_iter().map(|a| (a.id, a)).collect(),
            audit: vec![],
            journal: vec![],
            orphans: vec![],
            actor: None,
            folder: None,
            read_only: false,
            closed: false,
        };
        let inbox = model
            .folders
            .values()
            .find(|f| f.mailbox_id == first && f.name == "Inbox")
            .unwrap();
        assert_eq!(
            (
                inbox.validity,
                inbox.total_count,
                inbox.unread_count,
                inbox.imap_uid_next
            ),
            (1111, 6, 4, 21)
        );
        model
    }

    /// These actions insert individual input messages during the session.
    /// Do not read counters or other application state again.
    pub async fn inserted_fixture(&mut self, owner: &Client, id: i64) {
        let mut rows: Vec<Letter> = projection(
            owner,
            &format!("{LETTER} AND m.id=$3"),
            &[&self.first, &self.first, &id],
        )
        .await;
        assert_eq!(rows.len(), 1);
        let m = rows.pop().unwrap();
        let id = m.id;
        assert!(!m.flags.is_read && !self.letters.contains_key(&id));
        let tag_id = self.find("Inbox").unwrap();
        let folder = self.folders.get_mut(&tag_id).unwrap();
        let uid = m.imap_uid.unwrap_or(folder.imap_uid_next);
        folder.imap_uid_next = folder.imap_uid_next.max(uid + 1);
        folder.total_count += 1;
        folder.unread_count += 1;
        folder.jmap_state += 1;
        self.memberships.push(Membership {
            tag_id,
            message_id: id,
            imap_uid: uid,
            is_primary: true,
            added_by: None,
        });
        self.letters.insert(id, m);
    }

    pub fn account(&self) -> i64 {
        self.actor.unwrap() + 10
    }

    // Model the wire view independently of the persistent tag counters.
    // A retained deleted message still occupies a sequence number.
    pub fn counts(&self, tag_id: i64) -> (i64, i64) {
        self.memberships
            .iter()
            .filter(|link| link.tag_id == tag_id && link.is_primary)
            .map(|link| &self.letters[&link.message_id])
            .filter(|letter| letter.mailbox_id == self.folders[&tag_id].mailbox_id)
            .fold((0, 0), |(total, unread), letter| {
                (total + 1, unread + i64::from(!letter.flags.is_read))
            })
    }

    pub fn select(&mut self, tag: &str, verb: &str, name: &str) -> Vec<String> {
        if self.actor.is_none() {
            return vec![format!("{tag} {NO_AUTH}")];
        }
        let mut lines = vec![];
        if self.folder.take().is_some() {
            lines.push(CLOSED.into());
        }
        self.read_only = false;
        let id = self.find(name.trim_matches('"'));
        if let Some(folder) = id.map(|id| &self.folders[&id]).filter(|f| f.imap_expose) {
            self.read_only = verb == "EXAMINE";
            self.folder = id;
            lines.extend(selected(
                tag,
                self.read_only,
                self.counts(folder.id).0,
                folder.validity,
                folder.imap_uid_next,
            ));
        } else {
            lines.push(format!("{tag} {NO_MAILBOX}"));
        }
        lines
    }

    pub fn audit(&mut self, action: &str) {
        self.audit.push(
            json!({"mailbox_id":self.account(),"actor_user_id":self.actor.unwrap(),
            "action":action,"message_id":null}),
        );
    }

    pub fn rows(&self) -> Vec<Row> {
        let selected = self.folder.unwrap();
        let mut rows: Vec<_> = self
            .memberships
            .iter()
            .filter(|m| m.tag_id == selected && m.is_primary)
            .map(|m| Row {
                id: m.message_id,
                uid: m.imap_uid,
                seq: 0,
            })
            .collect();
        rows.sort_by_key(|m| (m.uid, m.id));
        for (index, row) in rows.iter_mut().enumerate() {
            row.seq = index as i64 + 1;
        }
        rows
    }

    pub fn change_flags(&mut self, id: i64, flags: Flags) {
        let before = &self.letters[&id].flags;
        if before.is_read != flags.is_read {
            for link in self.memberships.iter().filter(|m| m.message_id == id) {
                let f = self.folders.get_mut(&link.tag_id).unwrap();
                f.unread_count += if flags.is_read { -1 } else { 1 };
                f.jmap_state += 1;
            }
        }
        self.letters.get_mut(&id).unwrap().flags = flags;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub id: i64,
    pub uid: i64,
    pub seq: i64,
}

/// Evaluate a client set against the ordered rows. Reversed ranges select
/// the same rows. Overlap never duplicates replies or mutations.
pub fn targets(rows: &[Row], set: &str, uid: bool) -> Result<Vec<Row>, &'static str> {
    let key = |row: &Row| if uid { row.uid } else { row.seq };
    let number = |s: &str| match s {
        "*" => Ok(rows.last().map(key).unwrap_or(1)),
        "" => Err(INVALID),
        _ if s.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9']) => {
            s.parse::<i64>().map_err(|_| INVALID)
        }
        _ => Err(INVALID),
    };
    let mut ids = BTreeSet::new();
    for part in set.split(',') {
        let (low, high) = part.split_once(':').unwrap_or((part, part));
        let (a, b) = (number(low)?, number(high)?);
        for row in rows {
            if (a.min(b)..=a.max(b)).contains(&key(row)) {
                ids.insert(row.id);
            }
        }
    }
    Ok(rows
        .iter()
        .filter(|m| ids.contains(&m.id))
        .copied()
        .collect())
}
