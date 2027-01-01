//! Folder hierarchy and status, mutable folder operations and the
//! selected mailbox's purge and close behavior (#345).
use crate::hierarchy::{escape, mailbox_name, quoted_name, Tree};
use crate::messages::{failure, valid_uid};
use crate::session::Session;
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, Rejection, StatementFailure, Type};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

/// Bound for the one CLOSE/EXPUNGE/folder-mutation transaction.
const PURGE_DEADLINE: Duration = Duration::from_secs(30);

enum DeleteAbort {
    NotFound,
    System,
    Failed,
}

impl From<StatementFailure> for DeleteAbort {
    fn from(_: StatementFailure) -> Self {
        DeleteAbort::Failed
    }
}

/// Case-insensitive comparison for selected names.
pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

fn is_system_name(lower: &str) -> bool {
    matches!(lower, "inbox" | "sent" | "drafts" | "trash" | "spam")
}

fn folder_argument(raw: &str) -> Option<(String, &str)> {
    if raw.starts_with('"') {
        return quoted_name(raw);
    }
    let (name, rest) = raw.split_at(raw.find(' ').unwrap_or(raw.len()));
    Some((mailbox_name(name)?, rest))
}

fn special_use(name: &str) -> &'static str {
    match name.to_lowercase().as_str() {
        "inbox" => " \\Inbox",
        "sent" => " \\Sent",
        "drafts" => " \\Drafts",
        "trash" => " \\Trash",
        "spam" | "junk" => " \\Junk",
        _ => "",
    }
}

// Return whether the word was an empty quoted string and the unconsumed suffix.
fn list_word(raw: &str) -> Option<(bool, &str)> {
    if raw.starts_with('"') {
        let (name, tail) = quoted_name(raw)?;
        return Some((name.is_empty(), tail));
    }
    // Unlike a mailbox atom, a LIST pattern can contain '*' and '%'.
    let (atom, tail) = raw.split_at(raw.find([' ', ')']).unwrap_or(raw.len()));
    let reserved = ['(', '{', '"', '\\'];
    if atom.is_empty() || atom.contains(reserved) || atom.chars().any(char::is_control) {
        return None;
    }
    Some((false, tail))
}

// Consume exactly one group. Options can nest (e.g. STATUS (MESSAGES)),
// while a pattern list is flat and requires at least one pattern.
fn list_group(raw: &str, patterns: bool) -> Option<&str> {
    let mut rest = raw.strip_prefix('(')?;
    if !patterns && rest.starts_with(')') {
        return rest.strip_prefix(')');
    }
    let mut depth = 1usize;
    loop {
        if let Some(tail) = rest.strip_prefix('(') {
            if patterns {
                return None;
            }
            depth += 1;
            rest = tail;
            continue;
        }
        rest = list_word(rest)?.1;
        while let Some(tail) = rest.strip_prefix(')') {
            depth -= 1;
            if depth == 0 {
                return Some(tail);
            }
            rest = tail;
        }
        rest = rest.strip_prefix(' ')?.trim_start_matches(' ');
    }
}

// RFC 5258 §3 distinguishes basic delimiter discovery from extended LIST.
// The personal namespace has an empty reference and an unnamed root.
fn list_delimiter_requested(args: &str) -> Option<bool> {
    if args.is_empty() {
        return Some(false);
    }
    let extended = args.starts_with('(');
    let args = if extended {
        list_group(args, false)?
            .strip_prefix(' ')?
            .trim_start_matches(' ')
    } else {
        args
    };
    let (reference, rest) = folder_argument(args)?;
    let pattern = rest.strip_prefix(' ')?.trim_start_matches(' ');
    let (empty, tail) = if pattern.starts_with('(') {
        (false, list_group(pattern, true)?)
    } else {
        list_word(pattern)?
    };
    if tail.is_empty() {
        return Some(!extended && reference.is_empty() && empty);
    }
    let options = tail.strip_prefix(' ')?.trim_start_matches(' ');
    let (keyword, list) = options.split_once(' ')?;
    (keyword.eq_ignore_ascii_case("RETURN")
        && list_group(list.trim_start_matches(' '), false)?.is_empty())
    .then_some(false)
}

fn status_items(raw: &str) -> Result<Vec<&'static str>, &'static str> {
    let mut items = Vec::new();
    for token in raw.split(' ').filter(|s| !s.is_empty()) {
        let item = crate::list_status_guard::canonical_status_item(token)
            .ok_or("BAD Unknown STATUS item")?;
        items.push(item);
    }
    if items.is_empty() {
        return Err("BAD Missing STATUS items");
    }
    Ok(items)
}

impl Session {
    async fn listing_hierarchy(&self) -> Option<(Tree, String)> {
        let tree = self.owned_folders().await.ok()?;
        let separator = escape(tree.list_delimiter()?);
        Some((tree, separator))
    }

    pub(crate) async fn namespace(&mut self, tag: &str) {
        let separator = if self.authed {
            let Some((_, separator)) = self.listing_hierarchy().await else {
                self.reply(tag, "NO Server error");
                return;
            };
            separator
        } else {
            "/".to_owned()
        };
        self.reply("*", &format!("NAMESPACE ((\"\" \"{separator}\")) NIL NIL"));
        self.reply(tag, "OK NAMESPACE completed");
    }

    pub(crate) async fn list(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let Some(delimiter_only) = list_delimiter_requested(args) else {
            self.reply(tag, "BAD Invalid LIST arguments");
            return;
        };
        let Some((tree, separator)) = self.listing_hierarchy().await else {
            self.reply(tag, "NO Server error");
            return;
        };
        if delimiter_only {
            self.reply("*", &format!("LIST (\\Noselect) \"{separator}\" \"\""));
        } else {
            self.list_folders(&tree, &separator);
        }
        self.reply(tag, "OK LIST completed");
    }

    fn list_folders(&mut self, tree: &Tree, separator: &str) {
        let parents: HashSet<_> = tree.published().filter_map(|f| f.parent).collect();
        for folder in tree.published() {
            let mut flags = String::from(if parents.contains(&folder.id) {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            });
            if folder.system {
                flags.push_str(special_use(folder.display()));
            }
            let path = escape(&folder.path);
            self.reply("*", &format!("LIST ({flags}) \"{separator}\" \"{path}\""));
        }
    }

    pub(crate) async fn status(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let Some((mailbox, items)) = args.strip_suffix(')').and_then(|s| s.rsplit_once(" ("))
        else {
            self.reply(tag, "BAD Missing STATUS items");
            return;
        };
        let Some(folder) = mailbox_name(mailbox.trim_end_matches(' ')) else {
            self.reply(tag, "BAD Invalid mailbox name");
            return;
        };
        let items = match status_items(items) {
            Ok(items) => items,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        let snap = match self.folder_snapshot(&folder, None).await {
            Ok(snap) => snap,
            Err(msg) => {
                self.reply(tag, msg);
                return;
            }
        };
        let mut data = Vec::with_capacity(items.len());
        for &item in &items {
            let value = match item {
                "MESSAGES" => snap.total,
                "UNSEEN" => snap.unread,
                "UIDVALIDITY" if valid_uid(snap.uid_validity) => snap.uid_validity,
                "UIDNEXT" if valid_uid(snap.next_uid) => snap.next_uid,
                "UIDVALIDITY" | "UIDNEXT" => {
                    self.reply(tag, "NO Server error");
                    return;
                }
                "HIGHESTMODSEQ" => snap.highest_modseq,
                _ => {
                    self.reply(tag, "BAD Unknown STATUS item");
                    return;
                }
            };
            data.push(format!("{item} {value}"));
        }
        if items.contains(&"HIGHESTMODSEQ") {
            // RFC 7162 §3.1 enables CONDSTORE only for a valid request.
            self.activate_condstore().await;
        }
        let folder = escape(&folder);
        self.reply("*", &format!("STATUS \"{folder}\" ({})", data.join(" ")));
        self.reply(tag, "OK STATUS completed");
    }

    pub(crate) async fn create(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let Some((name, "")) = folder_argument(args) else {
            self.reply(tag, "BAD Invalid mailbox name");
            return;
        };
        if name.is_empty() {
            self.reply(tag, "BAD Missing mailbox name");
            return;
        }
        // Reserve the five built-in system names.
        if is_system_name(&name.to_lowercase()) {
            self.reply(tag, "NO Cannot create system mailbox");
            return;
        }
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            self.reply(tag, "NO Cannot find mailbox");
            return;
        };
        let mailbox = mutate_cap.mailbox().get();
        let envelope = self.mailbox_envelope(&mutate_cap, name.as_bytes());
        let outcome = tx_factory
            .run_mailbox_write_pipelined(
                &mutate_cap,
                &envelope,
                Instant::now() + PURGE_DEADLINE,
                "INSERT INTO tags (mailbox_id, name, tag_type, sort_order, imap_expose) \
                 VALUES ($1, $2, 'user', 999, TRUE) ON CONFLICT (mailbox_id, name) DO NOTHING",
                &[(&mailbox, Type::INT8), (&name, Type::TEXT)],
                |_| Ok(()),
            )
            .await;
        if !matches!(outcome, CommandOutcome::Committed(())) {
            self.reply(tag, "NO CREATE failed");
            return;
        }
        self.reply(tag, "OK CREATE completed");
    }

    pub(crate) async fn delete(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let Some((name, "")) = folder_argument(args) else {
            self.reply(tag, "BAD Invalid mailbox name");
            return;
        };
        if name.is_empty() {
            self.reply(tag, "BAD Missing mailbox name");
            return;
        }
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            self.reply(tag, "NO Cannot find mailbox");
            return;
        };
        let mailbox = mutate_cap.mailbox().get();
        let envelope = self.mailbox_envelope(&mutate_cap, name.as_bytes());
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + PURGE_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| -> Result<i64, DeleteAbort> {
                    let rows = tx
                        .query(
                            "SELECT id, tag_type FROM tags WHERE mailbox_id = $1 AND name = $2",
                            &[(&mailbox, Type::INT8), (&name, Type::TEXT)],
                        )
                        .await?;
                    let [row] = rows.as_slice() else {
                        return Err(DeleteAbort::NotFound);
                    };
                    let id: i64 = row.try_get(0).map_err(|_| DeleteAbort::Failed)?;
                    let kind: String = row.try_get(1).map_err(|_| DeleteAbort::Failed)?;
                    if kind == "system" {
                        return Err(DeleteAbort::System);
                    }
                    let deleted = tx
                        .query(
                            "DELETE FROM tags WHERE mailbox_id = $1 AND name = $2 \
                             AND id = $3 AND tag_type = 'user' RETURNING id",
                            &[
                                (&mailbox, Type::INT8),
                                (&name, Type::TEXT),
                                (&id, Type::INT8),
                            ],
                        )
                        .await?;
                    let [deleted] = deleted.as_slice() else {
                        return Err(DeleteAbort::Failed);
                    };
                    deleted.try_get(0).map_err(|_| DeleteAbort::Failed)
                },
            )
            .await;
        let deleted = match outcome {
            CommandOutcome::Committed(id) => id,
            CommandOutcome::RolledBack(Rejection::Body(DeleteAbort::NotFound)) => {
                self.reply(tag, "NO No such mailbox");
                return;
            }
            CommandOutcome::RolledBack(Rejection::Body(DeleteAbort::System)) => {
                self.reply(tag, "NO Cannot delete system mailbox");
                return;
            }
            _ => {
                self.reply(tag, "NO DELETE failed");
                return;
            }
        };
        if self.mailbox_id == mailbox && self.tag_id == deleted {
            self.reply("*", "OK [CLOSED] Previous mailbox closed");
            self.reset_selected();
        }
        self.reply(tag, "OK DELETE completed");
    }

    pub(crate) async fn rename(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let Some((old, rest)) = folder_argument(args) else {
            self.reply(tag, "BAD Invalid mailbox names");
            return;
        };
        let Some(rest) = rest.strip_prefix(' ') else {
            self.reply(tag, "BAD Missing arguments");
            return;
        };
        let Some((new, "")) = folder_argument(rest.trim_start_matches(' ')) else {
            self.reply(tag, "BAD Invalid mailbox names");
            return;
        };
        if old.is_empty() || new.is_empty() {
            self.reply(tag, "BAD Invalid mailbox names");
            return;
        }
        if is_system_name(&old.to_lowercase()) {
            self.reply(tag, "NO Cannot rename system mailbox");
            return;
        }
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            self.reply(tag, "NO Cannot find mailbox");
            return;
        };
        let mailbox = mutate_cap.mailbox().get();
        let envelope = self.mailbox_envelope(&mutate_cap, args.as_bytes());
        let outcome = tx_factory
            .run_mailbox_write_pipelined(
                &mutate_cap,
                &envelope,
                Instant::now() + PURGE_DEADLINE,
                "UPDATE tags SET name = $1 WHERE mailbox_id = $2 AND name = $3 AND tag_type = 'user'",
                &[
                    (&new, Type::TEXT),
                    (&mailbox, Type::INT8),
                    (&old, Type::TEXT),
                ],
                |_| Ok(()),
            )
            .await;
        if !matches!(outcome, CommandOutcome::Committed(())) {
            self.reply(tag, "NO RENAME failed");
            return;
        }
        if equal_fold(&old, &self.selected) {
            self.selected = new;
        }
        self.reply(tag, "OK RENAME completed");
    }

    /// One scoped transaction that purges the selected folder's `\Deleted`
    /// messages through the reducer (`jmap_email_purge(..., TRUE)`), parses the
    /// actually purged IDs (excluding litigation-held `notPurged` rows), and
    /// returns the committed sequence/UID announcements + new `HIGHESTMODSEQ`.
    async fn purge_deleted(&mut self, all_rows: bool) -> Option<PurgeOutcome> {
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            return None;
        };
        let envelope = self.mailbox_envelope(&mutate_cap, b"imap-purge-deleted");
        let (tag_id, mailbox, uid) = (self.tag_id, mutate_cap.mailbox().get(), self.uid_column());
        let qresync = self.qresync_enabled;
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + PURGE_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| -> Result<PurgeOutcome, StatementFailure> {
                    // Canonical #481 lock order: mailboxes -> messages.
                    let mb_rows = tx
                        .query(
                            "SELECT (COALESCE(jmap_email_state, 0) + 1)::bigint \
                             FROM mailboxes WHERE id = $1 FOR UPDATE",
                            &[(&mailbox, Type::INT8)],
                        )
                        .await?;
                    let [mb] = mb_rows.as_slice() else {
                        return Err(failure("missing purge mailbox"));
                    };
                    let before_modseq = mb.try_get::<_, i64>(0)
                        .map_err(|_| failure("invalid purge MODSEQ"))?;
                    // Recheck the selected folder and actor after obtaining the
                    // mailbox lock, even if no marked messages remain.
                    let actor = tx.actor().get();
                    let selected = tx.query(
                        "SELECT t.id FROM tags t \
                         JOIN mailboxes mb ON mb.id = t.mailbox_id AND mb.enabled \
                         JOIN users u ON u.id = $3 AND u.enabled \
                         WHERE t.id = $1 AND t.mailbox_id = $2 AND t.imap_expose \
                           AND mailbox_lifecycle_access_allowed(mb.id) \
                           AND (mb.user_id = u.id OR rls_mailbox_delegate_for_current_user( \
                                 mb.id, ARRAY['full_access']))",
                        &[(&tag_id, Type::INT8), (&mailbox, Type::INT8), (&actor, Type::INT8)],
                    ).await?;
                    if selected.len() != 1 {
                        return Err(failure("selected purge folder unavailable"));
                    }
                    Tree::write(tx).await?.selected(tag_id)?;
                    let order = if all_rows {
                        format!("ORDER BY {uid}")
                    } else {
                        String::new()
                    };
                    let filter = if all_rows { "" } else { " AND m.is_deleted = TRUE" };
                    let rows = tx
                        .query(
                            &format!(
                                "SELECT m.id, m.is_deleted, {uid} FROM messages m \
                                 JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
                                 WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE{filter} {order}"
                            ),
                            &[(&tag_id, Type::INT8), (&mailbox, Type::INT8)],
                        )
                        .await?;
                    let mut entries = Vec::<(i64, i64)>::with_capacity(rows.len());
                    let mut candidate_ids = Vec::<i64>::new();
                    for row in &rows {
                        let bad = |_| failure("invalid purge candidate");
                        let id = row.try_get(0).map_err(bad)?;
                        let deleted: bool = row.try_get(1).map_err(bad)?;
                        let row_uid = row.try_get::<_, Option<i64>>(2).map_err(bad)?.unwrap_or(0);
                        if deleted {
                            candidate_ids.push(id);
                        }
                        entries.push((id, row_uid));
                    }
                    let (purged_set, highest_modseq) = if candidate_ids.is_empty() {
                        (HashSet::new(), before_modseq)
                    } else {
                        let purge_rows = tx
                            .query(
                                "SELECT jmap_email_purge($1, $2::bigint[], TRUE)::text",
                                &[(&mailbox, Type::INT8), (&candidate_ids, Type::INT8_ARRAY)],
                            )
                            .await?;
                        let [row] = purge_rows.as_slice() else {
                            return Err(failure("missing purge result"));
                        };
                        let text: &str = row.try_get(0).map_err(|_| failure("invalid purge result"))?;
                        validate_purge_result(mailbox, before_modseq, &candidate_ids, text)?
                    };
                    let mut announced = Vec::new();
                    let mut vanished_uids = Vec::new();
                    if all_rows && !purged_set.is_empty() {
                        let (mut current, mut gone) = (0i64, 0i64);
                        for (id, row_uid) in entries {
                            current += 1;
                            if purged_set.contains(&id) {
                                announced.push((current - gone).max(1));
                                if qresync {
                                    if !valid_uid(row_uid) {
                                        return Err(failure("invalid VANISHED UID"));
                                    }
                                    vanished_uids.push(row_uid);
                                }
                                gone += 1;
                            }
                        }
                    }
                    Ok(PurgeOutcome {
                        announced,
                        vanished_uids,
                        before_modseq,
                        highest_modseq,
                    })
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(res) => Some(res),
            _ => None,
        }
    }

    pub(crate) async fn expunge(&mut self, tag: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        if self.read_only {
            self.reply(tag, "NO [READ-ONLY] Mailbox selected as read-only");
            return;
        }
        let Some(res) = self.purge_deleted(true).await else {
            self.reply(tag, "NO Server error");
            return;
        };
        // Emit untagged VANISHED / EXPUNGE strictly AFTER tx.commit() succeeded.
        if self.qresync_enabled {
            if !res.vanished_uids.is_empty() {
                let formatted = crate::messages::format_uid_set(&res.vanished_uids);
                self.reply("*", &format!("VANISHED {formatted}"));
            }
        } else {
            for seq in &res.announced {
                self.out
                    .extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
            }
        }
        // RFC 7162 §6: only emit [HIGHESTMODSEQ <n>] when EXPUNGE actually
        // expunged at least one message AND no unseen concurrent flag mutation
        // advanced the mailbox ahead of this session's observed MODSEQ.
        let can_emit_highestmodseq = self.condstore_enabled
            && !res.announced.is_empty()
            && self
                .selected_highest_modseq
                .is_some_and(|seen| res.before_modseq <= seen);
        if can_emit_highestmodseq {
            self.selected_highest_modseq = Some(res.highest_modseq);
            self.reply(
                tag,
                &format!(
                    "OK [HIGHESTMODSEQ {}] EXPUNGE completed",
                    res.highest_modseq
                ),
            );
        } else {
            self.reply(tag, "OK EXPUNGE completed");
        }
        self.audit("imap_expunge").await;
    }

    /// RFC 3501 §6.4.2 / RFC 9051 §6.4.2: expunges `\Deleted` messages only
    /// when selected read-write (never after EXAMINE). Only a confirmed purge
    /// permits the read-write close audit and deselection (#231).
    pub(crate) async fn close(&mut self, tag: &str) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        if !self.read_only {
            if self.purge_deleted(false).await.is_none() {
                // A lost COMMIT reply is not proof of either outcome. Keep the
                // selection so a client can inspect it before retrying CLOSE.
                self.reply(tag, "NO Server error");
                return;
            }
            self.audit("imap_close").await;
        }
        self.reply("*", "OK [CLOSED] Previous mailbox closed");
        self.reset_selected();
        self.reply(tag, "OK CLOSE completed");
    }
}

struct PurgeOutcome {
    announced: Vec<i64>,
    vanished_uids: Vec<i64>,
    before_modseq: i64,
    highest_modseq: i64,
}

/// Every candidate must be accounted for exactly once before commit. A
/// non-hold refusal rolls back even the successful items in this IMAP batch.
fn validate_purge_result(
    mailbox: i64,
    before_modseq: i64,
    candidates: &[i64],
    text: &str,
) -> Result<(HashSet<i64>, i64), StatementFailure> {
    let invalid = || failure("purge refused or incomplete");
    let result: serde_json::Value =
        setjoin_contracts::json::parse_json(text.as_bytes()).map_err(|_| invalid())?;
    let removed = result["purged"].as_array().ok_or_else(invalid)?;
    let refused = result["notPurged"].as_object().ok_or_else(invalid)?;
    let mut pending: HashMap<_, _> = candidates.iter().map(|&id| (id.to_string(), id)).collect();
    let account_id = mailbox.to_string();
    if pending.len() != candidates.len()
        || result["accountId"].as_str() != Some(account_id.as_str())
    {
        return Err(invalid());
    }
    let mut purged = HashSet::with_capacity(removed.len());
    for item in removed {
        let id = item.as_str().ok_or_else(invalid)?;
        purged.insert(pending.remove(id).ok_or_else(invalid)?);
    }
    for (id, error) in refused {
        if error["type"] != "litigation_hold" || pending.remove(id).is_none() {
            return Err(invalid());
        }
    }
    // The reducer bumps email state once iff a message was removed.
    let highest_modseq = before_modseq
        .checked_add(i64::from(!purged.is_empty()))
        .ok_or_else(invalid)?;
    if !pending.is_empty() || before_modseq < 1 {
        return Err(invalid());
    }
    let state = (highest_modseq - 1).to_string();
    if result["newState"].as_str() != Some(state.as_str()) {
        return Err(invalid());
    }
    Ok((purged, highest_modseq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn list_delimiter_discovery_is_specific_to_two_empty_arguments() {
        assert_eq!(list_delimiter_requested("\"\" \"\""), Some(true));
        assert_eq!(list_delimiter_requested("\"\"   \"\""), Some(true));
        for args in [
            "",
            "x   y",
            "\"\" *",
            "\"\" Team/%",
            r#""A \"desk\" \\ Root" "Sub folder""#,
            "\"\" \"*\"",
            "\"Team\" \"\"",
            "\"\" (\"\")",
            "(SUBSCRIBED) \"\" \"\"",
            "\"\" \"\" RETURN (CHILDREN)",
        ] {
            assert_eq!(list_delimiter_requested(args), Some(false), "{args}");
        }
    }

    #[test]
    fn list_rejects_malformed_arguments_before_listing_folders() {
        for args in [
            "\"\"",
            "\"\"\"\"",
            "\"\"\t\"\"",
            r#""bad\q" "*""#,
            r#""" "bad\q""#,
            r#""" "open"#,
            r#""" "escaped\""#,
            r#""" "pattern"tail"#,
            r#""" "" extra"#,
        ] {
            assert_eq!(list_delimiter_requested(args), None, "{args}");
        }
    }

    #[test]
    fn extended_list_checks_quoted_patterns_and_complete_groups() {
        for args in [
            r#"(SUBSCRIBED) "" "bad\q""#,
            r#"(SUBSCRIBED "" "*""#,
            r#""" ("open)"#,
            r#""" ("a""b")"#,
            r#""" ("a" "b") extra"#,
            r#""" * RETURN (CHILDREN))"#,
            r#""" * RETURN (STATUS (MESSAGES)"#,
        ] {
            assert_eq!(list_delimiter_requested(args), None, "{args}");
        }
        let valid = r#"(SUBSCRIBED) "" ("a)\"b" "c\\d" %) RETURN (STATUS (MESSAGES UIDNEXT))"#;
        assert_eq!(list_delimiter_requested(valid), Some(false));
    }

    #[test]
    fn status_validates_the_entire_projection_before_mailbox_lookup() {
        assert_eq!(status_items("  "), Err("BAD Missing STATUS items"));
        for raw in ["MESSAGES UNKNOWN", "MESSAGES\tHIGHESTMODSEQ", "\"UNSEEN\""] {
            assert_eq!(status_items(raw), Err("BAD Unknown STATUS item"), "{raw}");
        }
        assert_eq!(
            status_items("uidnext  Messages unseen"),
            Ok(vec!["UIDNEXT", "MESSAGES", "UNSEEN"])
        );
    }

    #[test]
    fn purge_requires_exact_disjoint_results_and_the_committed_state() {
        let held = json!({"type": "litigation_hold"});
        let mixed = json!({
            "accountId": "7", "newState": "12", "purged": ["2"], "notPurged": {"1": held}
        });
        let validate = |payload: &serde_json::Value| {
            validate_purge_result(7, 12, &[1, 2], &payload.to_string())
        };
        assert_eq!(validate(&mixed).unwrap(), (HashSet::from([2]), 13));
        let all_held = json!({
            "accountId": "7", "newState": "11", "purged": [], "notPurged": {"1": held, "2": held}
        });
        assert_eq!(validate(&all_held).unwrap(), (HashSet::new(), 12));
        for (field, value) in [
            ("newState", json!("11")),
            ("newState", json!(12)),
            ("newState", json!("012")),
            ("accountId", json!("8")),
            ("accountId", json!(7)),
            ("accountId", json!("07")),
            ("purged", json!(null)),
            ("purged", json!([])),
            ("purged", json!(["2", "2"])),
            ("purged", json!(["1", "2"])),
            ("purged", json!(["3"])),
            ("purged", json!(["02"])),
            ("notPurged", json!(null)),
            ("notPurged", json!({})),
            ("notPurged", json!({"2":held})),
            ("notPurged", json!({"3":held})),
            ("notPurged", json!({"1":{"type":"notFound"}})),
            ("notPurged", json!({"1":{"type":"invalidArguments"}})),
        ] {
            let mut bad = mixed.clone();
            bad[field] = value;
            assert!(validate(&bad).is_err(), "accepted {bad}");
        }
        for field in ["accountId", "newState"] {
            let mut missing = mixed.clone();
            assert!(missing.as_object_mut().unwrap().remove(field).is_some());
            assert!(validate(&missing).is_err(), "accepted {missing}");
        }
        assert!(validate_purge_result(7, 12, &[1, 2, 2], &mixed.to_string()).is_err());
        assert!(validate_purge_result(7, i64::MAX, &[1, 2], &mixed.to_string()).is_err());
    }
}
