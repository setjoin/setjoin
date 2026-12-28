//! Protocol expectations for the common subset of the message and folder
//! scripts. Evaluate the questions those scripts ask on the fixture data.
use super::{mailbox::*, peer::*};
use serde_json::json;

type Reply = Result<Vec<String>, &'static str>;

fn literal(m: &Letter) -> String {
    let mut fields = vec![
        format!("Date: {}", m.date),
        format!("From: {}", m.from_addr),
        format!("To: {}", m.to_addrs.join(", ")),
    ];
    if !m.cc_addrs.is_empty() {
        fields.push(format!("Cc: {}", m.cc_addrs.join(", ")));
    }
    fields.extend([
        format!("Subject: {}", m.subject.as_ref().unwrap()),
        format!("Message-ID: {}", m.message_id),
        "MIME-Version: 1.0".into(),
        "Content-Type: text/plain; charset=utf-8".into(),
        String::new(),
        m.body_text.clone(),
    ]);
    let text = fields.join("\r\n");
    format!("BODY[] {{{}}}\r\n{text}", text.len())
}

fn envelope(m: &Letter) -> String {
    let address = |addr: &str| {
        let (local, host) = addr.split_once('@').unwrap();
        format!(r#"((NIL NIL "{local}" "{host}"))"#)
    };
    let from = address(&m.from_addr);
    assert_eq!(m.to_addrs.len(), 1);
    assert!(m.cc_addrs.is_empty());
    let to = address(&m.to_addrs[0]);
    format!(
        r#"ENVELOPE ("{}" "{}" {from} {from} {from} {to} NIL NIL NIL "{}")"#,
        m.date,
        m.subject.as_ref().unwrap(),
        m.message_id
    )
}

impl Mailbox {
    pub fn command(&mut self, line: &str) -> Option<Vec<String>> {
        if line.contains('\t') {
            return Some(vec!["* BAD Invalid command".into()]);
        }
        let (tag, rest) = line.split_once(' ')?;
        let (verb, args) = rest.split_once(' ').unwrap_or((rest, ""));
        let verb = verb.to_ascii_uppercase();
        let args = args.trim();
        let result = match verb.as_str() {
            "LOGIN" => {
                assert!(self.actor.is_none());
                let user = args.trim_start_matches('"').split_once('@').unwrap().0;
                self.actor = Some(
                    self.first - 10
                        + match user {
                            "alice" => 0,
                            "bob" => 1,
                            "dave" => 2,
                            "erin" => 3,
                            _ => panic!("unexpected test principal"),
                        },
                );
                Ok(vec![login(tag)])
            }
            "SELECT" | "EXAMINE" => Ok(self.select(tag, &verb, args)),
            "UNSELECT" => {
                self.folder = None;
                self.read_only = false;
                Ok(vec![CLOSED.into(), success(tag, &verb)])
            }
            "LOGOUT" => {
                self.closed = true;
                Ok(vec!["* BYE Logging out".into(), success(tag, &verb)])
            }
            "NOOP" | "LSUB" | "ENABLE" => Ok(vec![success(tag, &verb)]),
            "NAMESPACE" => Ok(vec![
                r#"* NAMESPACE (("" "/")) NIL NIL"#.into(),
                success(tag, &verb),
            ]),
            "UID" | "FETCH" | "SEARCH" | "STORE" if self.folder.is_none() => Err(NONE),
            "UID" => {
                if let Some((sub, params)) = args.split_once(' ') {
                    match sub.to_ascii_uppercase().as_str() {
                        "FETCH" => self.fetch(tag, params.trim_start(), true),
                        "STORE" => self.store(tag, params.trim_start(), true),
                        "SEARCH" => self.search(tag, params.trim_start(), true),
                        "COPY" | "MOVE" => return None,
                        _ => Err("BAD Unknown UID command"),
                    }
                } else {
                    Err(MISSING)
                }
            }
            "FETCH" => self.fetch(tag, args, false),
            "STORE" => self.store(tag, args, false),
            "SEARCH" => self.search(tag, args, false),
            _ => return None,
        };
        Some(result.unwrap_or_else(|reason| vec![format!("{tag} {reason}")]))
    }

    fn fetch(&mut self, tag: &str, args: &str, uid: bool) -> Reply {
        if args.is_empty() {
            return Err(MISSING);
        }
        let (set, items) = args.split_once(' ').unwrap_or((args, ""));
        let targets = targets(&self.rows(), set, uid)?;
        if items.is_empty() {
            return Err("BAD Missing FETCH items");
        }
        let mut reply = vec![];
        for target in targets {
            let id = target.id;
            let m = &self.letters[&id];
            let flags = format!("FLAGS ({})", m.flags.names());
            let data = match items {
                "(UID)" => format!("UID {}", target.uid),
                "(FLAGS)" if uid => format!("UID {} {flags}", target.uid),
                "(FLAGS)" => flags,
                "(FLAGS UID)" => format!("{flags} UID {}", target.uid),
                "(ENVELOPE)" => envelope(m),
                "BODY[]" => {
                    let mut data = literal(m);
                    if !self.read_only && !m.flags.is_read {
                        let mut flags = m.flags.clone();
                        flags.is_read = true;
                        data.push_str(&format!(" FLAGS ({})", flags.names()));
                        self.change_flags(id, flags);
                    }
                    data
                }
                _ => panic!("unexpected FETCH items {items}"),
            };
            reply.push(format!("* {} FETCH ({data})", target.seq));
        }
        self.audit("imap_fetch");
        reply.push(success(tag, "FETCH"));
        Ok(reply)
    }

    fn search(&self, tag: &str, args: &str, uid: bool) -> Reply {
        let query = args.to_ascii_lowercase();
        match query.as_str() {
            "" => return Err("BAD Empty SEARCH criteria"),
            "from" | "subject" | "from x subject" | "header message-id" | "header" | "keyword" => {
                return Err("BAD Missing SEARCH argument")
            }
            "header message-id x y z" => return Err("BAD Unsupported or invalid SEARCH key"),
            r#"subject """hello""""# => {
                return Err("BAD Unexpected string where SEARCH key expected")
            }
            _ => {}
        }
        let mut matches = vec![];
        for row in self.rows() {
            let m = &self.letters[&row.id];
            let f = &m.flags;
            let subject = m
                .subject
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let keyword = |word: &str| {
                self.memberships
                    .iter()
                    .any(|l| l.message_id == row.id && self.folders[&l.tag_id].name == word)
            };
            let test = match query.as_str() {
                "all" | "since 1-jan-2020" | "subject \"\"" => true,
                "seen" | "return (all) seen" | "(seen)" => f.is_read,
                "unseen" | "new" | "not seen" => !f.is_read,
                "recent" => false,
                "deleted" => f.is_deleted,
                "undeleted" => !f.is_deleted,
                "answered" => f.is_answered,
                "unanswered" => !f.is_answered,
                "flagged" => f.is_flagged,
                "unflagged" => !f.is_flagged,
                "draft" => f.is_draft,
                "undraft" => !f.is_draft,
                "deleted unseen" => f.is_deleted && !f.is_read,
                "seen flagged" => f.is_read && f.is_flagged,
                "seen unflagged" => f.is_read && !f.is_flagged,
                "unseen unflagged" => !f.is_read && !f.is_flagged,
                "or seen flagged" => f.is_read || f.is_flagged,
                "larger 1000" => m.size_bytes > 1000,
                "uid 3:5" => (3..=5).contains(&row.uid),
                "1:3" => row.seq <= 3,
                "keyword label" if args.ends_with("label") => keyword("label"),
                "keyword label" | "keyword \"label\"" => keyword("Label"),
                "keyword label unseen" => keyword("Label") && !f.is_read,
                "keyword project" => keyword("Project"),
                "keyword nope" => keyword("Nope"),
                "header message-id <mid-5@imap2.test>" => m.message_id == "<mid-5@imap2.test>",
                "header \"message-id\" \"<mid-3@imap2.test>\"" => {
                    m.message_id == "<mid-3@imap2.test>"
                }
                "header subject hello" | "charset utf-8 subject hello" => subject.contains("hello"),
                r#"subject "quote \"me\"""# => subject.contains("quote \"me\""),
                _ => {
                    let (field, term) = query.split_once(' ').expect("unsupported fixture query");
                    let term = term.trim_matches('"');
                    let body = m.body_text.to_ascii_lowercase();
                    let from = m.from_addr.to_ascii_lowercase();
                    match field {
                        "subject" => subject.contains(term),
                        "body" => body.contains(term),
                        "from" => from.contains(term),
                        "text" => [&subject, &body, &from]
                            .iter()
                            .any(|field| field.contains(term)),
                        _ => panic!("unknown search {query}"),
                    }
                }
            };
            if test {
                matches.push(if uid { row.uid } else { row.seq }.to_string());
            }
        }
        let answer = if query == "return (all) seen" {
            let mut line = format!(r#"* ESEARCH (TAG "{tag}")"#);
            if uid {
                line.push_str(" UID");
            }
            if !matches.is_empty() {
                line.push_str(&format!(" ALL {}", matches.join(",")));
            }
            line
        } else if matches.is_empty() {
            "* SEARCH".to_owned()
        } else {
            format!("* SEARCH {}", matches.join(" "))
        };
        Ok(vec![answer, success(tag, "SEARCH")])
    }

    fn store(&mut self, tag: &str, args: &str, uid: bool) -> Reply {
        if self.read_only {
            return Err(READ_ONLY);
        }
        let (set, rest) = args.split_once(' ').ok_or(MISSING)?;
        let (op, flags) = rest.split_once(' ').ok_or(MISSING)?;
        let targets = targets(&self.rows(), set, uid)?;
        let op = op.to_ascii_uppercase();
        let mode = op.trim_end_matches(".SILENT");
        if !matches!(mode, "FLAGS" | "+FLAGS" | "-FLAGS") {
            return Err("BAD Unknown STORE operator");
        }
        if flags.starts_with('(') != flags.ends_with(')') {
            return Err("BAD Invalid flag list");
        }
        let flags = flags.trim_matches(['(', ')']).to_ascii_lowercase();
        let changes: Vec<_> = flags.split_whitespace().collect();
        if changes.iter().any(|v| {
            !matches!(
                *v,
                r"\seen" | r"\flagged" | r"\answered" | r"\draft" | r"\deleted"
            )
        }) {
            return Err("BAD Unsupported flag");
        }
        let update = |name: &str, was: bool| {
            if changes.contains(&name) {
                mode != "-FLAGS"
            } else {
                mode != "FLAGS" && was
            }
        };
        let mut replies = vec![];
        for row in targets {
            let f = &self.letters[&row.id].flags;
            let new = Flags {
                is_read: update(r"\seen", f.is_read),
                is_flagged: update(r"\flagged", f.is_flagged),
                is_draft: update(r"\draft", f.is_draft),
                is_answered: update(r"\answered", f.is_answered),
                is_deleted: update(r"\deleted", f.is_deleted),
            };
            if !op.ends_with(".SILENT") {
                replies.push(format!(
                    "* {} FETCH (UID {} FLAGS ({}))",
                    row.seq,
                    row.uid,
                    new.names()
                ));
            }
            if f.is_deleted != new.is_deleted {
                let account = self.account();
                let bytes = self.letters[&row.id].size_bytes;
                let usage = &mut self.accounts.get_mut(&account).unwrap().used_bytes;
                *usage = if new.is_deleted {
                    (*usage - bytes).max(0)
                } else {
                    *usage + bytes
                };
                self.change(
                    &[row.id],
                    if new.is_deleted {
                        "destroyed"
                    } else {
                        "created"
                    },
                );
            }
            self.change_flags(row.id, new);
        }
        self.audit("imap_store");
        replies.push(success(tag, "STORE"));
        Ok(replies)
    }

    /// One mailbox state transition may publish several journal rows.
    pub fn change(&mut self, ids: &[i64], operation: &str) {
        assert!(!ids.is_empty());
        let mailbox_id = self.account();
        let state = &mut self.accounts.get_mut(&mailbox_id).unwrap().jmap_email_state;
        *state += 1;
        for id in ids {
            self.journal.push(json!({"mailbox_id":mailbox_id,"state_seq":*state,"op":operation,"datatype":"email","entity":id}));
        }
    }
}
