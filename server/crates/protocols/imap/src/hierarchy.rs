//! Resolve wire names only in owned mailboxes. Revalidate an existing
//! read selection by ID with the current actor's grants and subscriptions.
use crate::{
    list_status_guard::{MAX_DEPTH, MAX_VISIBLE_FOLDERS},
    messages::failure,
    session::{canonical_mailbox, Session},
    special_use_mapper::MAX_NAME_BYTES,
};
use setjoin_pg::{MailboxTx, ReadOnly, ReadWrite, Row, StatementFailure, Type};
use std::collections::{HashMap, HashSet};

// Both scopes use the transaction actor's settings, including after a
// transfer of ownership. Build two static statements so the permission for
// an existing selection cannot be supplied by a client or a name lookup.
macro_rules! tree_query {
    ($scope:literal) => {
        concat!(
            "\
    SELECT t.id, t.mailbox_id, t.parent_id, mb.is_primary, t.tag_type = 'system', \
           t.exclusive_group, t.imap_uid_validity, \
           CASE WHEN octet_length(t.name) <= $3 THEN t.name ELSE '' END, \
           CASE WHEN octet_length(t.imap_name) > $3 THEN '' ELSE NULLIF(t.imap_name, '') END, \
           CASE WHEN octet_length(s.folder_separator) <= $3 OR s.user_id IS NULL \
                THEN COALESCE(NULLIF(s.folder_separator, ''), '/') ELSE '' END, \
           t.imap_expose AND (s.user_id IS NULL OR s.expose_all OR NOT s.show_subscribed_only \
                             OR COALESCE(t.id = ANY(s.exposed_tag_ids), FALSE)) \
      FROM tags t JOIN mailboxes mb ON mb.id = t.mailbox_id AND mb.enabled \
      JOIN users u ON u.id = $1 AND u.enabled \
      LEFT JOIN user_imap_settings s ON s.user_id = u.id \
     WHERE ",
            $scope,
            " \
       AND COALESCE(s.imap_enabled, TRUE) AND mailbox_lifecycle_access_allowed(mb.id) \
     ORDER BY t.sort_order, t.name, t.id LIMIT $4"
        )
    };
}

// A NULL mailbox is used only with a verified UserPrincipal for discovery.
const TREE_SQL: &str = tree_query!("mb.user_id = $1 AND ($2::bigint IS NULL OR t.mailbox_id = $2)");
const SELECTED_READ_SQL: &str = tree_query!(
    "t.mailbox_id = $2 AND (mb.user_id = $1 OR public.rls_mailbox_delegate_for_current_user( \
         mb.id, ARRAY['read','full_access']))"
);

/// The same composite message join and primary predicate as FETCH/SEARCH.
/// Deleted marks stay in sequence space until their memberships are purged.
pub(crate) const COUNTS_SQL: &str = "\
    SELECT count(*), count(*) FILTER (WHERE NOT m.is_read) \
      FROM messages m JOIN message_tags mt ON (mt.message_id, mt.received_at) = (m.id, m.received_at) \
     WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary";

const NAME_LIMIT: i32 = MAX_NAME_BYTES as i32;
const ROW_LIMIT: i64 = MAX_VISIBLE_FOLDERS as i64 + 1;

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct Folder {
    pub id: i64,
    pub mailbox: i64,
    pub name: String,
    pub group: Option<String>,
    pub validity: i64,
    pub system: bool,
    pub separator: String,
    pub path: String,
    pub parent: Option<i64>,
    primary: bool,
    alias: Option<String>,
    visible: bool,
    chain: Vec<i64>,
}

impl Folder {
    pub fn display(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }

    fn decode(row: Row) -> Result<Self, StatementFailure> {
        let bad = |_| failure("invalid IMAP hierarchy row");
        Ok(Self {
            id: row.try_get(0).map_err(bad)?,
            mailbox: row.try_get(1).map_err(bad)?,
            parent: row.try_get(2).map_err(bad)?,
            primary: row.try_get(3).map_err(bad)?,
            system: row.try_get(4).map_err(bad)?,
            group: row.try_get(5).map_err(bad)?,
            validity: row.try_get(6).map_err(bad)?,
            name: row.try_get(7).map_err(bad)?,
            alias: row.try_get(8).map_err(bad)?,
            separator: row.try_get(9).map_err(bad)?,
            visible: row.try_get(10).map_err(bad)?,
            path: String::new(),
            chain: Vec::new(),
        })
    }

    /// Lock only after the mailbox and the command's existing parent locks.
    /// COPY in particular must acquire publication locks in the reducer first.
    /// Re-read in a new statement after any wait, including the subscription
    /// settings and name collisions with tags outside the original chain.
    pub async fn revalidate(
        &self,
        tx: &mut MailboxTx<ReadWrite>,
        target: &str,
        source: Option<&Folder>,
    ) -> Result<(), StatementFailure> {
        let actor = tx.actor().get();
        let mailbox = tx.mailbox().get();
        let mut keys = self.chain.clone();
        if let Some(src) = source {
            keys.extend_from_slice(&src.chain);
        }
        tx.query(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND id = ANY($2::bigint[]) \
             ORDER BY id FOR SHARE",
            &[(&mailbox, Type::INT8), (&keys, Type::INT8_ARRAY)],
        )
        .await?;
        tx.query(
            "SELECT user_id FROM user_imap_settings WHERE user_id = $1 FOR SHARE",
            &[(&actor, Type::INT8)],
        )
        .await?;
        let tree = Tree::write(tx).await?;
        tree.verify(target, self)?;
        if let Some(src) = source {
            if tree.selected(src.id)? != src {
                return Err(failure("stale IMAP source folder"));
            }
        }
        Ok(())
    }
}

pub(crate) struct Tree {
    entries: Vec<Folder>,
    by_id: HashMap<i64, usize>,
    // None marks a collision. Repeated spellings of one tag are harmless.
    names: HashMap<String, Option<usize>>,
}

impl Session {
    pub(crate) async fn owned_folders(&self) -> Result<Tree, StatementFailure> {
        let factory = self
            .tx_factory()
            .ok_or_else(|| failure("missing IMAP session"))?;
        let user = self
            .user_principal()
            .ok_or_else(|| failure("missing IMAP actor"))?;
        let rows = factory
            .run_user_read_pipelined(
                user,
                TREE_SQL,
                &[
                    (&self.user_id, Type::INT8),
                    (&None::<i64>, Type::INT8),
                    (&NAME_LIMIT, Type::INT4),
                    (&ROW_LIMIT, Type::INT8),
                ],
            )
            .await?;
        Tree::decode(rows)
    }
}

impl Tree {
    /// Recheck the bound tag, never resolve a name or expose a delegate's
    /// inventory to SELECT, STATUS, LIST, APPEND or a mutation.
    pub async fn require_selected_read(
        tx: &mut MailboxTx<ReadOnly>,
        tag: i64,
    ) -> Result<(), StatementFailure> {
        let (actor, mailbox) = (tx.actor().get(), tx.mailbox().get());
        let rows = tx
            .query(
                SELECTED_READ_SQL,
                &[
                    (&actor, Type::INT8),
                    (&mailbox, Type::INT8),
                    (&NAME_LIMIT, Type::INT4),
                    (&ROW_LIMIT, Type::INT8),
                ],
            )
            .await?;
        Self::decode(rows)?.selected(tag)?;
        Ok(())
    }

    pub async fn read(tx: &mut MailboxTx<ReadOnly>) -> Result<Self, StatementFailure> {
        let (actor, mailbox) = (tx.actor().get(), tx.mailbox().get());
        Self::decode(
            tx.query(
                TREE_SQL,
                &[
                    (&actor, Type::INT8),
                    (&mailbox, Type::INT8),
                    (&NAME_LIMIT, Type::INT4),
                    (&ROW_LIMIT, Type::INT8),
                ],
            )
            .await?,
        )
    }

    pub async fn write(tx: &mut MailboxTx<ReadWrite>) -> Result<Self, StatementFailure> {
        let (actor, mailbox) = (tx.actor().get(), tx.mailbox().get());
        Self::decode(
            tx.query(
                TREE_SQL,
                &[
                    (&actor, Type::INT8),
                    (&mailbox, Type::INT8),
                    (&NAME_LIMIT, Type::INT4),
                    (&ROW_LIMIT, Type::INT8),
                ],
            )
            .await?,
        )
    }

    fn decode(rows: Vec<Row>) -> Result<Self, StatementFailure> {
        if rows.len() > MAX_VISIBLE_FOLDERS {
            return Err(failure("IMAP hierarchy too large"));
        }
        Self::build(
            rows.into_iter()
                .map(Folder::decode)
                .collect::<Result<_, _>>()?,
        )
    }

    fn build(mut entries: Vec<Folder>) -> Result<Self, StatementFailure> {
        let by_id: HashMap<_, _> = entries.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        if by_id.len() != entries.len() {
            return Err(failure("duplicate IMAP folder identity"));
        }
        for i in 0..entries.len() {
            let leaf = &entries[i];
            let mut chain = Vec::new();
            let mut parts = Vec::new();
            let mut visible = valid_component(&leaf.separator);
            let mut current = Some(leaf.id);
            let mut length = 0;
            while let Some(id) = current {
                let Some(node) = by_id.get(&id).map(|idx| &entries[*idx]) else {
                    break;
                };
                if node.mailbox != leaf.mailbox
                    || chain.len() >= MAX_DEPTH
                    || chain.contains(&id)
                    || !valid_component(node.name.as_str())
                    || !valid_component(node.display())
                {
                    break;
                }
                visible &= node.visible;
                length += node.display().len()
                    + if parts.is_empty() {
                        0
                    } else {
                        leaf.separator.len()
                    };
                if length > MAX_NAME_BYTES {
                    break;
                }
                chain.push(id);
                parts.push(node.display());
                current = node.parent;
            }
            if current.is_some() {
                entries[i].visible = false;
                continue;
            }
            parts.reverse();
            entries[i].path = parts.join(&entries[i].separator);
            entries[i].visible = visible;
            entries[i].chain = chain;
        }
        // Resolve system duplicates deterministically even when a secondary
        // tag sorts first. Preserve the original order for LIST.
        let mut names = HashMap::new();
        for primary in [true, false] {
            for (i, folder) in entries
                .iter()
                .enumerate()
                .filter(|(_, f)| f.visible && f.primary == primary)
            {
                for key in [folder.path.as_str(), folder.name.as_str(), folder.display()] {
                    let slot = names.entry(canonical_mailbox(key)).or_insert(Some(i));
                    let Some(other) = *slot else { continue };
                    let previous = &entries[other];
                    let same_system_folder = previous.primary
                        && !folder.primary
                        && previous.system
                        && folder.system
                        && previous.name == folder.name;
                    if other != i && !same_system_folder {
                        *slot = None;
                    }
                }
            }
        }
        // A qualified lookup is valid only if every published prefix names
        // that exact ancestor. An ambiguous parent suppresses its subtree.
        let published: HashSet<_> = entries
            .iter()
            .enumerate()
            .filter_map(|(i, f)| {
                (f.visible && names.get(&canonical_mailbox(&f.path)) == Some(&Some(i)))
                    .then_some(f.id)
            })
            .collect();
        for f in &mut entries {
            f.visible &= f.chain.iter().all(|id| published.contains(id));
        }
        Ok(Self {
            entries,
            by_id,
            names,
        })
    }

    pub fn list_delimiter(&self) -> Option<&str> {
        // Every row carries the same user setting, even with no subscriptions.
        // The LIST response requires a single QUOTED-CHAR (RFC 9051 §9).
        let separator = self.entries.first()?.separator.as_str();
        (valid_component(separator) && separator.chars().count() == 1).then_some(separator)
    }

    pub fn published(&self) -> impl Iterator<Item = &Folder> {
        self.entries.iter().filter(|f| f.visible)
    }

    pub fn selected(&self, id: i64) -> Result<&Folder, StatementFailure> {
        self.by_id
            .get(&id)
            .map(|idx| &self.entries[*idx])
            .filter(|f| f.visible)
            .ok_or_else(|| failure("selected IMAP folder unavailable"))
    }

    pub fn resolve(&self, name: &str) -> Result<Option<&Folder>, StatementFailure> {
        let key = canonical_mailbox(name);
        match self.names.get(&key) {
            Some(Some(idx)) if self.entries[*idx].visible => Ok(Some(&self.entries[*idx])),
            None if !self
                .entries
                .iter()
                .any(|f| !f.visible && (f.name == key || f.display() == key || f.path == key)) =>
            {
                Ok(None)
            }
            _ => Err(failure("ambiguous or hidden IMAP folder")),
        }
    }

    pub fn verify(&self, name: &str, expected: &Folder) -> Result<(), StatementFailure> {
        if self.resolve(name)? != Some(expected) {
            return Err(failure("stale IMAP folder address"));
        }
        Ok(())
    }
}

fn valid_component(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME_BYTES && !s.chars().any(char::is_control)
}

/// Read one quoted string and return the untouched suffix. Backslash quotes
/// only backslash and double quote. Never trim a partial or malformed name.
pub(crate) fn quoted_name(raw: &str) -> Option<(String, &str)> {
    let mut chars = raw.strip_prefix('"')?.chars();
    let mut name = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some((canonical_mailbox(&name), chars.as_str())),
            '\\' => match chars.next()? {
                escaped @ ('"' | '\\') => name.push(escaped),
                _ => return None,
            },
            c if c.is_control() => return None,
            c => name.push(c),
        }
    }
    None
}

pub(crate) fn mailbox_name(raw: &str) -> Option<String> {
    if raw.starts_with('"') {
        let (name, tail) = quoted_name(raw)?;
        return tail.is_empty().then_some(name);
    }
    let reserved = [' ', '(', ')', '{', '%', '*', '"', '\\'];
    if raw.contains(reserved) || raw.chars().any(char::is_control) {
        return None;
    }
    Some(canonical_mailbox(raw))
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: i64, name: &str, parent: Option<i64>) -> Folder {
        Folder {
            id,
            mailbox: 1,
            name: name.into(),
            group: None,
            validity: 1,
            system: false,
            separator: "/".into(),
            path: String::new(),
            parent,
            primary: true,
            alias: None,
            visible: true,
            chain: vec![],
        }
    }

    #[test]
    fn missing_deep_and_ambiguous_paths_never_turn_into_roots() {
        let mut rows: Vec<_> = (1..=33)
            .rev()
            .map(|i| node(i, &format!("n{i}"), (i > 1).then_some(i - 1)))
            .collect();
        rows.push(node(34, "UnknownParent", Some(999)));
        rows.push(node(35, "A", None));
        rows.push(node(36, "B", Some(35)));
        rows.push(node(37, "A/B", None));
        let tree = Tree::build(rows).unwrap();
        assert!(tree.selected(32).is_ok());
        for name in ["n33", "UnknownParent", "A/B", "B"] {
            assert!(tree.resolve(name).is_err(), "{name}");
        }
        assert_eq!(tree.resolve("A").unwrap().unwrap().id, 35);
        assert!(tree.resolve("Unknown").unwrap().is_none());
    }

    #[test]
    fn owner_scope_prefers_the_primary_system_inbox_and_rejects_other_collisions() {
        let mut rows = vec![];
        for id in [3, 2, 1] {
            let mut inbox = node(id, "Inbox", None);
            inbox.system = true;
            inbox.mailbox = id;
            inbox.primary = id == 1;
            rows.push(inbox);
            let mut other = node(id + 3, "Reports", None);
            other.mailbox = id;
            other.primary = id == 1;
            rows.push(other);
        }
        rows.push(node(7, "Crossed", Some(2)));
        let tree = Tree::build(rows).unwrap();
        assert_eq!(tree.resolve("iNbOx").unwrap().unwrap().id, 1);
        assert!(tree.resolve("Reports").is_err());
        assert!(tree.resolve("Crossed").is_err());
        assert_eq!(tree.published().count(), 1);
    }

    #[test]
    fn list_delimiter_requires_a_valid_setting_even_with_no_published_folders() {
        assert_eq!(Tree::build(vec![]).unwrap().list_delimiter(), None);
        for (separator, expected) in [
            ("", None),
            ("::", None),
            ("\r", None),
            ("\\", Some("\\")),
            ("\"", Some("\"")),
            ("。", Some("。")),
        ] {
            let mut folder = node(1, "Unsubscribed", None);
            folder.visible = false;
            folder.separator = separator.into();
            let tree = Tree::build(vec![folder]).unwrap();
            assert_eq!(tree.published().count(), 0);
            assert_eq!(tree.list_delimiter(), expected, "{separator:?}");
        }
    }

    #[test]
    fn escaped_names_round_trip_and_malformed_quotes_fail_closed() {
        for name in [r#"a "quoted" label"#, r"p\q\", "  A  B  ", "[Gmail]/Trash"] {
            let wire = format!("\"{}\"", escape(name));
            assert_eq!(mailbox_name(&wire).as_deref(), Some(name));
        }
        for raw in [r#""bad\q""#, r#""open\""#, r#""short"tail"#, "\"x\ry\""] {
            assert_eq!(mailbox_name(raw), None);
        }
        for sql in [TREE_SQL, SELECTED_READ_SQL, COUNTS_SQL] {
            assert_eq!(setjoin_pg::statement::admit_select(sql), Ok(()));
        }
    }
}
