//! Folder hierarchy and status, mutable folder operations and the
//! selected mailbox's purge and close behavior (#345).
use crate::messages::failure;
use crate::session::{split_args, Session};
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

impl Session {
    pub(crate) async fn list(&mut self, tag: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let (Some(tx_factory), Some(user_principal)) = (self.tx_factory(), self.user_principal())
        else {
            self.reply(tag, "NO Server error");
            return;
        };
        // Without a settings row, LIST includes all exposed folders.
        // Run under UserPrincipal (app.current_user_id only) so secondary owned
        // mailboxes' exposed tags remain visible under V287 FORCE RLS on `tags`.
        let (mut expose_all, mut sub_only, mut exposed, mut separator) =
            (false, false, Vec::<i64>::new(), String::new());
        if let Ok(rows) = tx_factory
            .run_user_read_pipelined(
                user_principal,
                "SELECT COALESCE(expose_all, FALSE), COALESCE(show_subscribed_only, TRUE), \
                 COALESCE(exposed_tag_ids, '{}'), COALESCE(folder_separator, '/') \
                 FROM user_imap_settings WHERE user_id = $1",
                &[(&self.user_id, Type::INT8)],
            )
            .await
        {
            if let Some(row) = rows.first() {
                expose_all = row.try_get(0).unwrap_or(false);
                sub_only = row.try_get(1).unwrap_or(false);
                exposed = row.try_get(2).unwrap_or_default();
                separator = row.try_get(3).unwrap_or_default();
            }
        }
        if separator.is_empty() {
            separator = "/".into();
        }
        let Ok(rows) = tx_factory
            .run_user_read_pipelined(
                user_principal,
                "SELECT t.id, COALESCE(NULLIF(t.imap_name, ''), t.name), t.parent_id, \
                 COALESCE((SELECT COUNT(*) FROM tags child WHERE child.parent_id = t.id \
                           AND child.imap_expose = TRUE), 0)::bigint, COALESCE(t.tag_type, '') \
                 FROM tags t JOIN mailboxes m ON m.id = t.mailbox_id \
                 WHERE m.user_id = $1 AND t.imap_expose = TRUE \
                 ORDER BY t.sort_order, t.name",
                &[(&self.user_id, Type::INT8)],
            )
            .await
        else {
            self.reply(tag, "NO Server error");
            return;
        };
        // First collect all exposed tags so parent paths resolve cleanly even
        // for top-level tags with NULL parent_id (#231) or when a child sorts
        // before its parent.
        struct TagEntry {
            id: i64,
            name: String,
            parent_id: Option<i64>,
            children: i64,
            tag_type: String,
        }
        let mut entries = Vec::with_capacity(rows.len());
        let mut by_id: HashMap<i64, (String, Option<i64>)> = HashMap::with_capacity(rows.len());
        for row in &rows {
            let (Ok(id), Ok(name)) = (row.try_get::<_, i64>(0), row.try_get::<_, String>(1)) else {
                self.reply(tag, "NO Server error");
                return;
            };
            let parent_id: Option<i64> = row.try_get(2).ok().flatten();
            let children: i64 = row.try_get(3).unwrap_or(0);
            let tag_type: String = row.try_get(4).unwrap_or_default();
            by_id.insert(id, (name.clone(), parent_id));
            entries.push(TagEntry {
                id,
                name,
                parent_id,
                children,
                tag_type,
            });
        }
        let mut paths: HashMap<i64, String> = HashMap::with_capacity(entries.len());
        for entry in &entries {
            let visible = !(sub_only && !expose_all) || exposed.contains(&entry.id);
            if !visible {
                continue;
            }
            let path = if let Some(pid) = entry.parent_id.filter(|&p| p > 0) {
                if let Some(prefix) = paths.get(&pid) {
                    format!("{prefix}{separator}{}", entry.name)
                } else {
                    // Walk ancestors with visited-set cycle guard when parent sorted later
                    // or wasn't emitted directly.
                    let mut chain = vec![entry.name.as_str()];
                    let mut visited = std::collections::HashSet::from([entry.id]);
                    let mut cur = Some(pid);
                    while let Some(id) = cur.filter(|&p| p > 0) {
                        if visited.len() >= 33 || !visited.insert(id) {
                            break;
                        }
                        if let Some((pname, grand)) = by_id.get(&id) {
                            if !(sub_only && !expose_all) || exposed.contains(&id) {
                                chain.push(pname.as_str());
                                cur = *grand;
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    chain.reverse();
                    chain.join(&separator)
                }
            } else {
                entry.name.clone()
            };
            paths.insert(entry.id, path.clone());
            let mut flags = String::from(if entry.children > 0 {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            });
            if entry.tag_type == "system" {
                flags.push_str(special_use(&entry.name));
            }
            self.reply("*", &format!("LIST ({flags}) \"{separator}\" \"{path}\""));
        }
        self.reply(tag, "OK LIST completed");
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
        let folder = crate::session::canonical_mailbox(mailbox.trim_end().trim_matches('"'));
        if folder.is_empty() {
            self.reply(tag, "NO No such mailbox");
            return;
        }
        let items = items
            .split_ascii_whitespace()
            .map(str::to_ascii_uppercase)
            .collect::<Vec<_>>();
        if items.is_empty() {
            self.reply(tag, "BAD Missing STATUS items");
            return;
        }
        let (Some(tx_factory), Some(user_principal)) = (self.tx_factory(), self.user_principal())
        else {
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let rows = tx_factory
            .run_user_read_pipelined(
                user_principal,
                "SELECT COALESCE(t.total_count, 0)::bigint, COALESCE(t.unread_count, 0)::bigint, \
                 COALESCE(t.imap_uid_validity, 0)::bigint, COALESCE(t.imap_uid_next, 1)::bigint, \
                 (COALESCE(m.jmap_email_state, 0) + 1)::bigint \
                 FROM tags t JOIN mailboxes m ON m.id = t.mailbox_id \
                 WHERE m.user_id = $1 AND (t.name = $2 OR t.imap_name = $2) \
                   AND t.imap_expose = TRUE LIMIT 1",
                &[(&self.user_id, Type::INT8), (&folder, Type::TEXT)],
            )
            .await;
        let Some(row) = rows.ok().and_then(|r| r.into_iter().next()) else {
            self.reply(tag, "NO No such mailbox");
            return;
        };
        let (Ok(total), Ok(unread), Ok(mut validity), Ok(mut next)) = (
            row.try_get::<_, i64>(0),
            row.try_get::<_, i64>(1),
            row.try_get::<_, i64>(2),
            row.try_get::<_, i64>(3),
        ) else {
            self.reply(tag, "NO Server error");
            return;
        };
        let highest_modseq: i64 = row.try_get::<_, i64>(4).unwrap_or(1).max(1);
        if validity == 0 {
            validity = 1;
        }
        if next < 1 {
            next = 1;
        }
        let mut data = Vec::with_capacity(items.len());
        for item in &items {
            let value = match item.as_str() {
                "MESSAGES" => total,
                "UNSEEN" => unread,
                "UIDVALIDITY" => validity,
                "UIDNEXT" => next,
                "HIGHESTMODSEQ" => highest_modseq,
                _ => {
                    self.reply(tag, "BAD Unknown STATUS item");
                    return;
                }
            };
            data.push(format!("{item} {value}"));
        }
        if items.iter().any(|item| item == "HIGHESTMODSEQ") {
            // RFC 7162 §3.1 enables CONDSTORE only for a valid request.
            self.activate_condstore().await;
        }
        let folder = folder.replace('\\', "\\\\").replace('"', "\\\"");
        self.reply("*", &format!("STATUS \"{folder}\" ({})", data.join(" ")));
        self.reply(tag, "OK STATUS completed");
    }

    pub(crate) async fn create(&mut self, tag: &str, args: &str) {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return;
        }
        let name = crate::session::canonical_mailbox(args.trim_matches('"'));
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
        let name = crate::session::canonical_mailbox(args.trim_matches('"'));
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
                async |tx: &mut MailboxTx<ReadWrite>| -> Result<(), DeleteAbort> {
                    let rows = tx
                        .query(
                            "SELECT tag_type FROM tags WHERE mailbox_id = $1 AND name = $2",
                            &[(&mailbox, Type::INT8), (&name, Type::TEXT)],
                        )
                        .await?;
                    let Some(kind) = rows
                        .first()
                        .and_then(|r| r.try_get::<_, String>(0).ok())
                    else {
                        return Err(DeleteAbort::NotFound);
                    };
                    if kind == "system" {
                        return Err(DeleteAbort::System);
                    }
                    tx.execute(
                        "DELETE FROM tags WHERE mailbox_id = $1 AND name = $2 AND tag_type = 'user'",
                        &[(&mailbox, Type::INT8), (&name, Type::TEXT)],
                    )
                    .await?;
                    Ok(())
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(()) => {}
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
        }
        if equal_fold(&name, &self.selected) {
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
        let parts = split_args(args);
        if parts.len() < 2 {
            self.reply(tag, "BAD Missing arguments");
            return;
        }
        let old = parts[0].trim_matches('"').to_string();
        let new = parts[1].trim_matches('"').to_string();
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
                                if row_uid > 0 {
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
    if pending.len() != candidates.len() || result["accountId"] != mailbox.to_string() {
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
    if !pending.is_empty()
        || before_modseq < 1
        || result["newState"] != (highest_modseq - 1).to_string()
    {
        return Err(invalid());
    }
    Ok((purged, highest_modseq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
            ("accountId", json!("8")),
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
        assert!(validate_purge_result(7, 12, &[1, 2, 2], &mixed.to_string()).is_err());
        assert!(validate_purge_result(7, i64::MAX, &[1, 2], &mixed.to_string()).is_err());
    }
}
