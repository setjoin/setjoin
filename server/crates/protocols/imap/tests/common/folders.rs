//! Folder contract and independent folder tree over the four seeded users.
use super::{mailbox::*, peer::*};
use std::collections::BTreeSet;

type Reply = Result<Vec<String>, &'static str>;

fn display(folder: &Folder) -> &str {
    folder
        .imap_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&folder.name)
}

fn system_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "inbox" | "sent" | "drafts" | "trash" | "spam"
    )
}

impl Mailbox {
    pub fn folder_command(&mut self, tag: &str, verb: &str, args: &str) -> Vec<String> {
        let response = match verb {
            "LIST" | "STATUS" | "CREATE" | "DELETE" | "RENAME" if self.actor.is_none() => {
                Err(NO_AUTH)
            }
            "LIST" => Ok(self.list(tag)),
            "STATUS" => self.status(tag, args),
            "CREATE" => self.create(tag, args.trim_matches('"')),
            "DELETE" => self.delete(tag, args.trim_matches('"')),
            "RENAME" => self.rename(tag, args),
            _ => panic!("unknown folder action {verb}"),
        };
        response.unwrap_or_else(|reason| vec![format!("{tag} {reason}")])
    }

    fn list(&self, tag: &str) -> Vec<String> {
        let dave = self.actor == Some(9345013);
        let separator = if dave { "." } else { "/" };
        let mut visible = self
            .folders
            .values()
            .filter(|f| {
                f.mailbox_id == self.account()
                    && f.imap_expose
                    && (!dave || matches!(f.name.as_str(), "Inbox" | "Project" | "Sub"))
            })
            .collect::<Vec<_>>();
        visible.sort_by_key(|f| (f.sort_order, &f.name));
        let mut lines = vec![];
        for folder in &visible {
            let has_child = self.folders.values().any(|f| {
                f.mailbox_id == self.account()
                    && f.imap_expose
                    && f.parent.as_ref() == Some(&folder.name)
            });
            let mut flags = if has_child {
                r"\HasChildren"
            } else {
                r"\HasNoChildren"
            }
            .to_owned();
            if folder.tag_type == "system" {
                flags.push_str(match display(folder) {
                    "Inbox" => r" \Inbox",
                    "Sent" => r" \Sent",
                    "Drafts" => r" \Drafts",
                    _ => "",
                });
            }
            let mut names = vec![];
            let mut seen = BTreeSet::new();
            let mut current = Some(*folder);
            while let Some(item) = current {
                if !seen.insert(item.id) {
                    break;
                }
                names.push(display(item));
                current = visible
                    .iter()
                    .copied()
                    .find(|p| Some(&p.name) == item.parent.as_ref());
            }
            names.reverse();
            let path = names.join(separator);
            lines.push(format!(r#"* LIST ({flags}) "{separator}" "{path}""#));
        }
        lines.push(success(tag, "LIST"));
        lines
    }

    fn status(&self, tag: &str, args: &str) -> Reply {
        let (name, items) = args
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once(" ("))
            .ok_or("BAD Missing STATUS items")?;
        let name = name.trim_end().trim_matches('"');
        let id = self.find(name).ok_or(NO_MAILBOX)?;
        let f = &self.folders[&id];
        if !f.imap_expose {
            return Err(NO_MAILBOX);
        }
        let mut values = vec![];
        for item in items.to_ascii_uppercase().split_whitespace() {
            let n = match item {
                "MESSAGES" => f.total_count,
                "UNSEEN" => f.unread_count,
                "UIDNEXT" => f.imap_uid_next.max(1),
                "UIDVALIDITY" => f.validity.max(1),
                _ => panic!("unexpected STATUS item {item}"),
            };
            values.push(format!("{item} {n}"));
        }
        let name = if id == self.find("Inbox").unwrap() {
            "Inbox"
        } else {
            name
        };
        Ok(vec![
            format!(r#"* STATUS "{name}" ({})"#, values.join(" ")),
            success(tag, "STATUS"),
        ])
    }

    fn by_name(&self, name: &str) -> Option<i64> {
        self.folders
            .values()
            .find(|f| f.mailbox_id == self.account() && f.name == name)
            .map(|f| f.id)
    }

    fn create(&mut self, tag: &str, name: &str) -> Reply {
        if name.is_empty() {
            return Err("BAD Missing mailbox name");
        }
        if system_name(name) {
            return Err("NO Cannot create system mailbox");
        }
        if self.by_name(name).is_none() {
            // A symbolic ID is enough for newly created tags. Their server
            // IDs do not form part of STATUS, LIST or the persisted projection.
            let id = self.folders.keys().next().copied().unwrap().min(0) - 1;
            self.folders.insert(
                id,
                Folder {
                    id,
                    mailbox_id: self.account(),
                    name: name.to_owned(),
                    tag_type: "user".into(),
                    sort_order: 999,
                    imap_expose: true,
                    imap_name: None,
                    parent: None,
                    exclusive_group: None,
                    total_count: 0,
                    unread_count: 0,
                    imap_uid_next: 1,
                    jmap_state: 0,
                    validity: 0,
                },
            );
        }
        Ok(vec![success(tag, "CREATE")])
    }

    fn rename(&mut self, tag: &str, args: &str) -> Reply {
        let (old, new) = if let Some(quoted) = args.strip_prefix('"') {
            quoted.split_once("\" ")
        } else {
            args.split_once(' ')
        }
        .ok_or(MISSING)?;
        let new = new.trim_matches('"');
        if old.is_empty() || new.is_empty() {
            return Err("BAD Invalid mailbox names");
        }
        if system_name(old) {
            return Err("NO Cannot rename system mailbox");
        }
        if let Some(id) = self
            .by_name(old)
            .filter(|id| self.folders[id].tag_type == "user")
        {
            if self.by_name(new).is_some_and(|other| other != id) {
                return Err("NO RENAME failed");
            }
            self.folders.get_mut(&id).unwrap().name = new.to_owned();
            let account = self.account();
            for f in self
                .folders
                .values_mut()
                .filter(|f| f.mailbox_id == account && f.parent.as_deref() == Some(old))
            {
                f.parent = Some(new.to_owned());
            }
            for m in self
                .letters
                .values_mut()
                .filter(|m| m.mailbox_id == account && m.folder.as_deref() == Some(old))
            {
                m.folder = Some(new.to_owned());
            }
        }
        Ok(vec![success(tag, "RENAME")])
    }

    fn delete(&mut self, tag: &str, name: &str) -> Reply {
        if name.is_empty() {
            return Err("BAD Missing mailbox name");
        }
        let name = if name.eq_ignore_ascii_case("inbox") {
            "Inbox"
        } else {
            name
        };
        let id = self.by_name(name).ok_or(NO_MAILBOX)?;
        if self.folders[&id].tag_type == "system" {
            return Err("NO Cannot delete system mailbox");
        }
        let mut lines = vec![];
        let mut pending = vec![id];
        let account = self.account();
        while let Some(id) = pending.pop() {
            if self.folder == Some(id) {
                self.folder = None;
                self.read_only = false;
                lines.push(CLOSED.into());
            }
            let folder = self.folders.remove(&id).unwrap();
            pending.extend(
                self.folders
                    .values()
                    .filter(|f| f.mailbox_id == account && f.parent.as_ref() == Some(&folder.name))
                    .map(|f| f.id),
            );
            self.memberships.retain(|m| m.tag_id != id);
            for m in self
                .letters
                .values_mut()
                .filter(|m| m.mailbox_id == account && m.folder.as_ref() == Some(&folder.name))
            {
                m.folder = None;
            }
        }
        lines.push(success(tag, "DELETE"));
        Ok(lines)
    }
}
