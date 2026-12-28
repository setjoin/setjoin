//! APPEND over the selected IMAP session (#345).
use crate::session::{canonical_mailbox, Session};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, StatementFailure, Type};
use std::time::{Duration, Instant};

const APPEND_DEADLINE: Duration = Duration::from_secs(60);
const MAX_LITERAL: i64 = 50_000_000;

const DEST_BY_MAILBOX_SQL: &str = "SELECT t.id, t.mailbox_id, t.name, t.imap_uid_validity, \
     COALESCE((imap_membership_uid_readiness(t.id)->>'ready')::boolean,FALSE) \
     FROM tags t \
     WHERE t.mailbox_id = $1 AND (t.name = $2 OR t.imap_name = $2)";

const DEST_BY_USER_SQL: &str = "SELECT t.id, t.mailbox_id, t.name, t.imap_uid_validity, \
     COALESCE((imap_membership_uid_readiness(t.id)->>'ready')::boolean,FALSE) \
     FROM tags t JOIN mailboxes mb ON mb.id = t.mailbox_id \
     WHERE mb.user_id = $1 AND (t.name = $2 OR t.imap_name = $2) \
     ORDER BY mb.is_primary DESC LIMIT 1";

enum Abort {
    OverQuota,
    Failed,
}

impl From<StatementFailure> for Abort {
    fn from(_: StatementFailure) -> Self {
        Abort::Failed
    }
}

struct Dest {
    tag_id: i64,
    mailbox: i64,
    name: String,
    validity: i64,
    membership: bool,
}

/// Consume the mailbox and its separator before looking for flags. The prefix
/// still includes the space before the literal (even when there are no flags).
fn append_mailbox(prefix: &str) -> Option<(String, &str)> {
    let Some(quoted) = prefix.strip_prefix('"') else {
        let (name, rest) = prefix.split_once(' ')?;
        if name.is_empty()
            || name.contains(['(', ')', '{', '%', '*', '"', '\\'])
            || name.chars().any(char::is_control)
        {
            return None;
        }
        return Some((canonical_mailbox(name), rest.trim_start_matches(' ')));
    };

    let mut chars = quoted.chars();
    let mut name = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let rest = chars.as_str().strip_prefix(' ')?.trim_start_matches(' ');
                // A stray quote in the name must not redirect the literal to
                // a shorter mailbox. Only flags or a date can follow it.
                if name.is_empty() || (!rest.is_empty() && !rest.starts_with(['(', '"'])) {
                    return None;
                }
                return Some((canonical_mailbox(&name), rest));
            }
            '\\' => match chars.next()? {
                escaped @ ('\\' | '"') => name.push(escaped),
                _ => return None,
            },
            '\0' | '\r' | '\n' => return None,
            _ => name.push(ch),
        }
    }
    None
}

/// Consume the entire suffix before inviting the client to send any bytes.
/// A flag list and an internal date are each optional, in that order.
fn append_options(mut options: &str) -> Result<[bool; 4], &'static str> {
    const BAD_FLAGS: &str = "BAD Invalid flag list";
    const BAD_ARGS: &str = "BAD Invalid APPEND arguments";
    let mut flags = [false; 4];
    if let Some(list) = options.strip_prefix('(') {
        let (list, tail) = list.split_once(')').ok_or(BAD_FLAGS)?;
        options = tail
            .strip_prefix(' ')
            .ok_or(BAD_FLAGS)?
            .trim_start_matches(' ');
        if !list.is_empty() {
            for flag in list.split(' ') {
                let atom = flag.strip_prefix('\\').unwrap_or(flag);
                if atom.is_empty()
                    || !atom
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
                {
                    return Err(BAD_FLAGS);
                }
                match flag.to_ascii_uppercase().as_str() {
                    "\\SEEN" => flags[0] = true,
                    "\\FLAGGED" => flags[1] = true,
                    "\\ANSWERED" => flags[2] = true,
                    "\\DRAFT" => flags[3] = true,
                    // Preserve the existing treatment of other well-formed flags.
                    _ => {}
                }
            }
        }
    }
    if options.contains(['(', ')']) {
        return Err(BAD_FLAGS);
    }
    if !options.is_empty() {
        let date = options
            .strip_suffix(' ')
            .and_then(|s| s.trim_end_matches(' ').strip_prefix('"'))
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(BAD_ARGS)?;
        crate::multiappend_batch_plan::validate_internal_date(date).map_err(|_| BAD_ARGS)?;
    }
    Ok(flags)
}

/// Index the top-level Subject without rewriting the literal in body_text.
/// Use the same bounded header boundary as FETCH, including for bare text.
fn append_subject(body: &str) -> Option<String> {
    let wire = body.as_bytes();
    let end = crate::messages::header_end(wire).ok()?;
    let raw = String::from_utf8(setjoin_mime::header_value(&wire[..end], "Subject")).ok()?;
    if raw.is_empty() {
        return None;
    }
    validate_unfolded_value(&raw).ok()?;
    if !raw.contains("=?") {
        return Some(raw);
    }

    // RFC 2047 discards whitespace only between adjacent encoded words.
    // Leave unsupported words intact and reject decoded controls in metadata.
    let mut subject = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    let mut previous_encoded = false;
    while !rest.is_empty() {
        let token = rest.trim_start_matches([' ', '\t']);
        let (word, tail) = token.split_at(token.find([' ', '\t']).unwrap_or(token.len()));
        let decoded = setjoin_mime::decode_word(word.as_bytes()).ok();
        if !previous_encoded || decoded.is_none() {
            subject.push_str(&rest[..rest.len() - token.len()]);
        }
        previous_encoded = decoded.is_some();
        subject.push_str(std::str::from_utf8(decoded.as_deref().unwrap_or(word.as_bytes())).ok()?);
        rest = tail;
    }
    validate_unfolded_value(&subject).ok()?;
    Some(subject)
}

fn dest_row(row: &setjoin_pg::Row) -> Option<Dest> {
    Some(Dest {
        tag_id: row.try_get(0).ok()?,
        mailbox: row.try_get(1).ok()?,
        name: row.try_get(2).ok()?,
        validity: row.try_get(3).ok()?,
        membership: row.try_get(4).ok()?,
    })
}

impl Session {
    async fn append_destination(&self, name: &str) -> Option<Dest> {
        let tx_factory = self.tx_factory()?;
        if let Some(read_cap) = self.read_cap() {
            let first = tx_factory
                .run_mailbox_read_pipelined(
                    &read_cap,
                    DEST_BY_MAILBOX_SQL,
                    &[(&self.mailbox_id, Type::INT8), (&name, Type::TEXT)],
                )
                .await
                .ok()
                .and_then(|rows| rows.first().and_then(dest_row));
            if first.is_some() {
                return first;
            }
        }
        // An APPEND issued before SELECT bound a mailbox — or targeting another
        // owned mailbox while a different folder is selected — resolves under
        // UserPrincipal so secondary/primary owned tags remain visible under V287 FORCE RLS.
        let user_principal = self.user_principal()?;
        tx_factory
            .run_user_read_pipelined(
                user_principal,
                DEST_BY_USER_SQL,
                &[(&self.user_id, Type::INT8), (&name, Type::TEXT)],
            )
            .await
            .ok()
            .and_then(|rows| rows.first().and_then(dest_row))
    }

    /// Returns false when the connection must end before the literal is read.
    pub(crate) async fn append(&mut self, tag: &str, args: &str) -> bool {
        if !self.authed {
            self.reply(tag, "NO Authentication required");
            return true;
        }
        if self.read_only {
            self.reply(tag, "NO [READ-ONLY] Mailbox selected as read-only");
            return true;
        }
        if !args.ends_with('}') {
            self.reply(tag, "BAD Expected literal size");
            return true;
        }
        let brace = args.rfind('{');
        let size_text = match brace {
            Some(i) => &args[i + 1..args.len() - 1],
            None => &args[..args.len() - 1],
        };
        let size = match size_text.parse::<i64>().ok() {
            Some(n) if n > 0 && n <= MAX_LITERAL => n,
            _ => {
                self.reply(tag, "BAD Invalid literal size");
                return true;
            }
        };
        let Some(brace) = brace else {
            self.reply(tag, "BAD Invalid literal size");
            return true;
        };
        let prefix = &args[..brace];
        if prefix.trim().is_empty() {
            self.reply(tag, "BAD mailbox required");
            return true;
        }
        let Some((mailbox_name, options)) = append_mailbox(prefix) else {
            self.reply(tag, "BAD Invalid mailbox name");
            return true;
        };

        let flags = match append_options(options) {
            Ok(flags) => flags,
            Err(message) => {
                self.reply(tag, message);
                return true;
            }
        };

        self.out.extend_from_slice(b"+ Ready for literal data\r\n");
        if !self.flush().await {
            return false;
        }
        let literal = tokio::time::timeout(
            crate::conn::READ_TIMEOUT,
            self.conn.read_exact(size as usize),
        )
        .await;
        let Ok(Ok(literal)) = literal else {
            self.reply(tag, "NO Failed to read message data");
            return true;
        };
        // The line ending after the literal; its errors are ignored.
        let _ = tokio::time::timeout(crate::conn::READ_TIMEOUT, self.conn.read_line()).await;
        let Some(dest) = self.append_destination(&mailbox_name).await else {
            self.reply(tag, "NO No such mailbox");
            return true;
        };
        let body = String::from_utf8(literal).ok();
        let uid = self.append_in_tx(&dest, size, flags, args, body).await;
        match uid {
            Ok((uid, count)) => {
                // EXISTS describes only the selected mailbox. The committed
                // destination count includes the newly allocated membership.
                if self.tag_id == dest.tag_id && self.mailbox_id == dest.mailbox {
                    self.reply("*", &format!("{count} EXISTS"));
                }
                self.reply(
                    tag,
                    &format!("OK [APPENDUID {} {uid}] APPEND completed", dest.validity),
                );
            }
            Err(Abort::OverQuota) => self.reply(tag, "NO [OVERQUOTA] APPEND exceeds mailbox quota"),
            Err(Abort::Failed) => self.reply(tag, "NO APPEND failed"),
        }
        true
    }

    async fn append_in_tx(
        &self,
        dest: &Dest,
        size: i64,
        flags: [bool; 4],
        args: &str,
        body: Option<String>,
    ) -> Result<(i64, i64), Abort> {
        let subject = body.as_deref().and_then(append_subject);
        let subject = subject.as_deref().unwrap_or("(appended)");
        let tx_factory = self.tx_factory().ok_or(Abort::Failed)?;
        let (mutate_cap, envelope) = self
            .mutate_cap_for(dest.mailbox, args.as_bytes())
            .await
            .ok_or(Abort::Failed)?;
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + APPEND_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| -> Result<(i64, i64), Abort> {
                    // Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/quota updates.
                    tx.execute(
                        "SELECT 1 FROM mailboxes WHERE id = $1 FOR UPDATE",
                        &[(&dest.mailbox, Type::INT8)],
                    )
                    .await?;
                    // Quota first: check available space.
                    let within = tx
                        .query(
                            "SELECT check_quota($1, $2)",
                            &[(&dest.mailbox, Type::INT8), (&size, Type::INT8)],
                        )
                        .await?;
                    match within.first().and_then(|r| r.try_get::<_, Option<bool>>(0).ok()) {
                        Some(Some(true)) => {}
                        Some(Some(false)) => return Err(Abort::OverQuota),
                        _ => return Err(Abort::Failed),
                    }
                    let next: i64 = tx
                        .query(
                            "SELECT next_imap_uid_for_tag($1)",
                            &[(&dest.tag_id, Type::INT8)],
                        )
                        .await?
                        .first()
                        .and_then(|r| r.try_get::<_, Option<i64>>(0).ok().flatten())
                        .ok_or(Abort::Failed)?;
                    let body = body.as_deref().ok_or(Abort::Failed)?;
                    let message_id = format!("<append-{next}@setjoin.local>");
                    // Scope raw_ref and thread_id by (mailbox_id, tag_id, uid) so
                    // APPENDed rows never collide across mailboxes or folders and
                    // jmap_email_purge blob dedup stays isolated (#231).
                    let thread = format!("append-{}-{}-{next}", dest.mailbox, dest.tag_id);
                    let inserted = tx
                        .query(
                            "INSERT INTO messages (mailbox_id, folder_id, imap_uid, message_id, subject, \
                             from_addr, to_addrs, thread_id, raw_ref, \
                             is_read, is_flagged, is_answered, is_draft, body_text, size_bytes, received_at) \
                             VALUES ($1, $2, $3, $4, $5, $6, '[]'::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, NOW()) \
                             RETURNING id, received_at::text",
                            &[
                                (&dest.mailbox, Type::INT8),
                                (&dest.tag_id, Type::INT8),
                                (&next, Type::INT8),
                                (&message_id, Type::TEXT),
                                (&subject, Type::TEXT),
                                (&"", Type::TEXT),
                                (&thread, Type::TEXT),
                                (&thread, Type::TEXT),
                                (&flags[0], Type::BOOL),
                                (&flags[1], Type::BOOL),
                                (&flags[2], Type::BOOL),
                                (&flags[3], Type::BOOL),
                                (&body, Type::TEXT),
                                (&size, Type::INT8),
                            ],
                        )
                        .await?;
                    let row = inserted.first().ok_or(Abort::Failed)?;
                    let (msg_id, recv): (i64, String) =
                        (row.try_get(0).map_err(|_| Abort::Failed)?, row.try_get(1).map_err(|_| Abort::Failed)?);
                    tx.execute(
                        "SELECT tag_message($1, $2::text::timestamptz, $3, $4, 'imap', TRUE)",
                        &[
                            (&msg_id, Type::INT8),
                            (&recv, Type::TEXT),
                            (&dest.name, Type::TEXT),
                            (&dest.mailbox, Type::INT8),
                        ],
                    )
                    .await?;
                    let membership = tx.query(
                        "SELECT mt.imap_uid, t.total_count::bigint FROM message_tags mt \
                         JOIN tags t ON t.id = mt.tag_id \
                         WHERE mt.message_id = $1 AND mt.received_at = $2::text::timestamptz \
                           AND mt.tag_id = $3 AND t.mailbox_id = $4",
                        &[
                            (&msg_id, Type::INT8),
                            (&recv, Type::TEXT),
                            (&dest.tag_id, Type::INT8),
                            (&dest.mailbox, Type::INT8),
                        ],
                    )
                    .await?;
                    let membership=membership.first().ok_or(Abort::Failed)?;
                    let uid=if dest.membership {
                        membership.try_get::<_,i64>(0).map_err(|_|Abort::Failed)?
                    } else {next};
                    let count=membership.try_get::<_,i64>(1).map_err(|_|Abort::Failed)?;
                    tx.execute(
                        "UPDATE mailboxes SET used_bytes = used_bytes + $1 WHERE id = $2",
                        &[(&size, Type::INT8), (&dest.mailbox, Type::INT8)],
                    )
                    .await?;
                    tx.execute(
                        "SELECT notify_state_change($1, $2, $3, 'created')",
                        &[
                            (&dest.mailbox, Type::INT8),
                            (&dest.tag_id, Type::INT8),
                            (&msg_id, Type::INT8),
                        ],
                    )
                    .await?;
                    Ok((uid,count))
                },
            )
            .await;
        match outcome {
            CommandOutcome::Committed(uid) => Ok(uid),
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(Abort::OverQuota)) => {
                Err(Abort::OverQuota)
            }
            _ => Err(Abort::Failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{append_mailbox, append_options, append_subject};

    #[test]
    fn append_indexes_only_safe_top_level_subjects() {
        for (literal, expected) in [
            ("sUbJeCt: SJ78-4F28\r\n\r\nbody", "SJ78-4F28"),
            ("Subject: café\r\n\t组\r\n\r\nbody", "café 组"),
            (
                "Subject: Re:  =?UTF-8?Q?caf=C3=A9?=\r\n =?UTF-8?B?5Lit?= test\r\n\r\n",
                "Re:  café中 test",
            ),
            (
                "Subject: =?x-unknown?Q?literal?=\r\n\r\n",
                "=?x-unknown?Q?literal?=",
            ),
        ] {
            assert_eq!(append_subject(literal).as_deref(), Some(expected));
        }
        for literal in [
            "just text",
            "Subject: unterminated",
            "Subject: \r\n\r\nbody",
            "From: a@example.org\r\n\r\nSubject: body only",
            "Subject: =?UTF-8?Q?bad=0D=0Ainjection?=\r\n\r\n",
            "Subject: =?UTF-8?Q?bad=00value?=\r\n\r\n",
        ] {
            assert_eq!(append_subject(literal), None);
        }
        assert_eq!(
            append_subject(&format!("Subject: {}\r\n\r\n", "x".repeat(65536))),
            None
        );
    }

    #[test]
    fn append_mailbox_preserves_quoted_edges_and_consumes_exactly_one_name() {
        for (wire, name, options) in [
            ("inbox ", "Inbox", ""),
            ("\"INbox\" ", "Inbox", ""),
            (r#""  A  B  "   (\Seen) "#, "  A  B  ", r"(\Seen) "),
            (r#""A\\B\"C\\" "#, "A\\B\"C\\", ""),
            (
                r#""() ) (" " 4-Mar-2025 10:20:30 +0000" "#,
                "() ) (",
                "\" 4-Mar-2025 10:20:30 +0000\" ",
            ),
        ] {
            assert_eq!(append_mailbox(wire), Some((name.to_owned(), options)));
        }
        for wire in ["\"open\\", "\"name\"", "A\"B ", r#""A\(B" "#] {
            assert!(append_mailbox(wire).is_none(), "{wire:?}");
        }
    }

    #[test]
    fn append_accepts_only_one_flag_list_and_one_valid_date_in_order() {
        for options in ["", "() ", r#"" 4-Mar-2025 10:20:30 +0000" "#] {
            assert_eq!(append_options(options), Ok([false; 4]), "{options:?}");
        }
        assert_eq!(
            append_options(r#"(\seen \Flagged $Label)  "29-Feb-2024 23:59:59 -0330" "#),
            Ok([true, true, false, false])
        );
        for invalid in [
            r"(\Seen ",
            r"\Seen) ",
            r"((\Seen)) ",
            r"(\Seen) (\Draft) ",
            r"(\Seen)) ",
            r#"("Inbox") "#,
            r#"(\Seen)"04-Mar-2025 10:20:30 +0000" "#,
            r#"(\Seen) "Project" "#,
            r#""Project" "#,
            r#""29-Feb-2025 00:00:00 +0000" "#,
            r#""04-Mar-2025 24:00:00 +0000" "#,
            r#""04-Mar-2025 10:20:30 +0060" "#,
            r#""04-Mar-2025 10:20:30 +0000" (\Draft) "#,
            r#""04-Mar-2025 10:20:30 +0000" "04-Mar-2025 10:20:30 +0000" "#,
            r#""04-Mar-2025 10:20:30 +0000"junk "#,
            r#""04-Mar-2025 10:20:30 +0000""#,
            r"(\Seen)",
        ] {
            assert!(append_options(invalid).is_err(), "{invalid:?}");
        }
    }
}
