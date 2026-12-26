//! Shared admission rules for Exchange and Graph mail.
use super::{ItemKind, MailFlags, SourceItem};
use std::collections::{HashSet, VecDeque};

const MAX_DEPTH: usize = 32;
pub(super) const MAX_FOLDERS: usize = 10_000;

#[derive(Clone, Debug)]
pub(super) struct Folder {
    pub id: String,
    pub path: Vec<String>,
    pub kind: ItemKind,
}

impl Folder {
    pub fn assign(&self, item: &mut SourceItem) -> Result<(), String> {
        let leaf = self.path.last().ok_or("missing folder path")?;
        item.folder_id.clone_from(&self.id);
        item.folder_path.clone_from(&self.path);
        if item.kind == ItemKind::Mail && item.change != super::Change::Delete {
            item.tags.insert(0, leaf.clone());
        }
        Ok(())
    }
}

/// The root is implicit. Every returned ID is admitted exactly once across
/// parents and pages, including leaves and folders we do not import.
#[derive(Default)]
pub(super) struct FolderTree {
    seen: HashSet<String>,
    pending: VecDeque<Folder>,
    pub folders: Vec<Folder>,
}

impl FolderTree {
    pub fn next_parent(&mut self) -> Option<Folder> {
        self.pending.pop_front()
    }

    pub fn add(
        &mut self,
        parent: Option<&Folder>,
        id: &str,
        name: &str,
        kind: Option<ItemKind>,
        has_children: bool,
    ) -> Result<(), String> {
        validate_id(id)?;
        if self.seen.len() >= MAX_FOLDERS {
            return Err("folder count exceeds limit".into());
        }
        if !self.seen.insert(id.to_owned()) {
            return Err("folder cycle or duplicate folder id".into());
        }
        let mut path = parent.map(|p| p.path.clone()).unwrap_or_default();
        if path.len() >= MAX_DEPTH {
            return Err("folder depth exceeds limit".into());
        }
        validate_label(name)?;
        let segment = if parent.is_none() && kind == Some(ItemKind::Mail) {
            match name.to_ascii_lowercase().as_str() {
                "inbox" => "Inbox",
                "drafts" => "Drafts",
                "sent" | "sentitems" => "Sent",
                "trash" | "deleteditems" => "Trash",
                "spam" | "junkemail" => "Spam",
                "archive" => "Archive",
                "outbox" => name,
                _ => super::folder_i18n::NAMES
                    .iter()
                    .find_map(|&(source, tag)| (source == name).then_some(tag))
                    .unwrap_or(name),
            }
        } else {
            name
        };
        path.push(segment.to_owned());
        // A non-mail container may still contain supported descendants.
        let folder = Folder {
            id: id.into(),
            path,
            kind: kind.unwrap_or(ItemKind::Mail),
        };
        if has_children {
            self.pending.push_back(folder.clone());
        }
        if kind.is_some() {
            self.folders.push(folder);
        }
        Ok(())
    }
}

/// Tag names are unique per mailbox. Qualify each level so equally named
/// children of separate parents cannot collapse onto the same tag.
pub(super) fn tag_path(path: &[String]) -> Vec<String> {
    let mut prefix = String::new();
    path.iter()
        .map(|part| {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&part.replace('%', "%25").replace('/', "%2F"));
            prefix.clone()
        })
        .collect()
}

pub(super) fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 4096
        || id.trim() != id
        || matches!(id, "." | "..")
        || id.contains(char::is_control)
    {
        return Err("invalid Microsoft object id".into());
    }
    Ok(())
}

fn validate_label(name: &str) -> Result<(), String> {
    if name.trim().is_empty() || name.len() > 1024 || name.contains(char::is_control) {
        return Err("invalid folder or category name".into());
    }
    Ok(())
}

fn timestamp(raw: &str) -> Result<jiff::Timestamp, String> {
    if setjoin_contracts::rfc3339::parse_strict(raw).is_none_or(|p| p.year == 0) {
        return Err("invalid Microsoft mail timestamp".into());
    }
    raw.parse()
        .map_err(|_| "invalid Microsoft mail timestamp".into())
}

pub(super) fn mail_state<'a>(
    item: &mut SourceItem,
    is_read: bool,
    is_flagged: bool,
    received: Option<&str>,
    sent: Option<&str>,
    categories: impl IntoIterator<Item = Result<&'a str, String>>,
) -> Result<(), String> {
    if received.is_none() && sent.is_none() {
        return Err("Microsoft mail omitted both timestamps".into());
    }
    item.flags = MailFlags {
        is_read,
        is_flagged,
        received_at: received.map(timestamp).transpose()?,
        sent_at: sent.map(timestamp).transpose()?,
    };
    for category in categories {
        let name = category?;
        validate_label(name)?;
        item.tags.push(name.to_owned());
    }
    Ok(())
}

/// Keep the provider's bytes intact. Reject empty or non-message downloads
/// before handing them to the permissive MIME field extractor.
pub(super) fn validate_mail(raw: &[u8]) -> Result<(), String> {
    let mut header = false;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let Some(line) = line.strip_suffix(b"\n") else {
            break;
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() && header {
            return Ok(());
        }
        if line.contains(&0) || line.contains(&b'\r') {
            break;
        }
        if header && matches!(line.first(), Some(b' ' | b'\t')) {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            break;
        };
        if colon == 0 || !line[..colon].iter().all(u8::is_ascii_graphic) {
            break;
        }
        header = true;
    }
    Err("invalid Microsoft mail MIME content".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_apply_to_the_whole_walk_including_leaves() {
        let mut tree = FolderTree::default();
        for i in 0..MAX_FOLDERS {
            tree.add(None, &i.to_string(), "Folder", Some(ItemKind::Mail), false)
                .unwrap();
        }
        assert!(tree
            .add(None, "overflow", "Folder", Some(ItemKind::Mail), false)
            .is_err());
        let mut tree = FolderTree::default();
        for i in 0..MAX_DEPTH {
            let parent = tree.next_parent();
            tree.add(
                parent.as_ref(),
                &i.to_string(),
                "Next",
                Some(ItemKind::Mail),
                true,
            )
            .unwrap();
        }
        let parent = tree.next_parent().unwrap();
        assert_eq!(parent.path.len(), MAX_DEPTH);
        assert!(tree
            .add(Some(&parent), "deep", "Next", Some(ItemKind::Mail), false)
            .is_err());
    }

    #[test]
    fn nested_names_do_not_alias_system_tags_or_literal_slashes() {
        assert_eq!(
            tag_path(&["Team".into(), "Inbox".into()]),
            ["Team", "Team/Inbox"]
        );
        assert_eq!(tag_path(&["Team/Inbox".into()]), ["Team%2FInbox"]);
        assert_eq!(tag_path(&["Team%2FInbox".into()]), ["Team%252FInbox"]);
    }

    #[test]
    fn mime_requires_headers_and_a_boundary() {
        for bad in [
            "",
            "not mail",
            "Subject: truncated",
            "Subject: truncated\r\n",
            "X: a\0b\n\n",
            "<html>error</html>\n\n",
        ] {
            assert!(validate_mail(bad.as_bytes()).is_err());
        }
        validate_mail(b"Subject: folded\r\n text\r\n\r\n\xff").unwrap();
    }
}
