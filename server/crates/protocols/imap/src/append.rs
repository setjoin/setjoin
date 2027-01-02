//! APPEND over the selected IMAP session (#345).
use crate::{
    hierarchy::{quoted_name, Folder, Tree, COUNTS_SQL},
    multiappend_batch_plan::{parse_internal_date, InternalDate},
    session::{canonical_mailbox, Session},
};
use setjoin_mime::header_folding_abuse_guard::{validate_headers, validate_unfolded_value};
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, StatementFailure, Type};
use std::time::{Duration, Instant};

const APPEND_DEADLINE: Duration = Duration::from_secs(60);

enum Abort {
    OverQuota,
    Failed,
}

impl From<StatementFailure> for Abort {
    fn from(_: StatementFailure) -> Self {
        Abort::Failed
    }
}

/// Consume the mailbox and its separator before looking for flags. The prefix
/// still includes the space before the literal (even when there are no flags).
fn append_mailbox(prefix: &str) -> Option<(String, &str)> {
    if !prefix.starts_with('"') {
        let (name, rest) = prefix.split_once(' ')?;
        if name.is_empty()
            || name.contains(['(', ')', '{', '%', '*', '"', '\\'])
            || name.chars().any(char::is_control)
        {
            return None;
        }
        return Some((canonical_mailbox(name), rest.trim_start_matches(' ')));
    };

    let (name, rest) = quoted_name(prefix)?;
    let rest = rest.strip_prefix(' ')?.trim_start_matches(' ');
    if name.is_empty() || (!rest.is_empty() && !rest.starts_with(['(', '"'])) {
        return None;
    }
    Some((name, rest))
}

#[derive(Debug, Eq, PartialEq)]
struct AppendOptions<'a> {
    flags: [bool; 4],
    internal_date: Option<InternalDate<'a>>,
}

/// Consume the entire suffix before inviting the client to send any bytes.
/// A flag list and an internal date are each optional, in that order.
fn append_options(mut options: &str) -> Result<AppendOptions<'_>, &'static str> {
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
    let internal_date = if options.is_empty() {
        None
    } else {
        let date = options
            .strip_suffix(' ')
            .and_then(|s| s.trim_end_matches(' ').strip_prefix('"'))
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(BAD_ARGS)?;
        Some(parse_internal_date(date).map_err(|_| BAD_ARGS)?)
    };
    Ok(AppendOptions {
        flags,
        internal_date,
    })
}

/// Preserve one outer Message-ID for IMAP display and search only. Match
/// the MIME journal's 512-byte ceiling, including the enclosing brackets.
fn append_message_id(body: &str) -> Option<String> {
    let wire = body.as_bytes();
    let headers = &wire[..crate::messages::header_end(wire).ok()?];
    // Establish CRLF framing, singleton uniqueness and field bounds before
    // using the first-match unfolded value. Never scan a body or subpart.
    validate_headers(headers).ok()?;
    let value = setjoin_mime::header_value(headers, "Message-ID");

    // Locate the first non-CFWS byte. A display name, group, or an ID
    // appearing only inside a comment cannot supply the required token.
    let mut bytes = value.iter().copied().enumerate();
    let mut depth = 0usize;
    let start = loop {
        let (offset, byte) = bytes.next()?;
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1)?,
            b'\\' if depth > 0 => {
                bytes.next()?;
            }
            b' ' | b'\t' => {}
            _ if depth > 0 => {}
            b'<' => break offset,
            _ => return None,
        }
    };
    let candidate = &value[start..];
    // The shared parser consumes exactly one address and trailing CFWS.
    // Require byte equality so neither internal folds nor syntax repaired
    // by the address parser can change the spelling of the stored ID.
    let parsed = setjoin_mime::parse_address(candidate).ok()?;
    if !parsed.address.is_ascii() || parsed.address.len() > 510 {
        return None;
    }
    let token = candidate.get(..parsed.address.len() + 2)?;
    if token.strip_prefix(b"<")?.strip_suffix(b">")? != parsed.address.as_slice() {
        return None;
    }
    String::from_utf8(token.to_vec()).ok()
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
        let decoded = match setjoin_mime::decode_word(word.as_bytes()) {
            Ok(bytes) => Some(bytes),
            Err(setjoin_mime::WordError::Charset) => None,
            Err(setjoin_mime::WordError::Invalid)
                if word.starts_with("=?") && word.ends_with("?=") =>
            {
                return None;
            }
            Err(setjoin_mime::WordError::Invalid) => None,
        };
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

impl Session {
    async fn append_destination(&self, name: &str) -> Option<Folder> {
        // Prefer the currently selected mailbox. A collision or a hidden
        // destination there must never redirect to another owned mailbox.
        if self.selected_mailbox() {
            let mut tx = self
                .tx_factory()?
                .begin_mailbox_read_repeatable(&self.read_cap()?)
                .await
                .ok()?;
            let tree = Tree::read(&mut tx).await;
            tx.finish().await.ok()?;
            if let Some(folder) = tree.ok()?.resolve(name).ok()? {
                return Some(folder.clone());
            }
        }
        self.owned_folders()
            .await
            .ok()?
            .resolve(name)
            .ok()?
            .cloned()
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
        let Some(brace) = args.rfind('{') else {
            self.reply(tag, "BAD Invalid literal size");
            return true;
        };
        let Ok(size) = crate::append_literal_cap_guard::literal_size(&args[brace..]) else {
            self.reply(tag, "BAD Invalid literal size");
            return true;
        };
        if size > crate::connection_budget::MAX_LITERAL_BYTES {
            self.reply(tag, "BAD Invalid literal size");
            return true;
        }
        let size = size as i64;
        let prefix = &args[..brace];
        if prefix.trim().is_empty() {
            self.reply(tag, "BAD mailbox required");
            return true;
        }
        let Some((mailbox_name, options)) = append_mailbox(prefix) else {
            self.reply(tag, "BAD Invalid mailbox name");
            return true;
        };

        let options = match append_options(options) {
            Ok(options) => options,
            Err(message) => {
                self.reply(tag, message);
                return true;
            }
        };

        // Pin the original address without holding a lease while waiting.
        // Keep the existing literal exchange for well-formed unknown names.
        let dest = self.append_destination(&mailbox_name).await;
        self.out.extend_from_slice(b"+ Ready for literal data\r\n");
        if !self.flush().await {
            return false;
        }
        let mut closed = self.close_rx.clone();
        let data = tokio::select! {
            biased;
            _ = closed.wait_for(|v| *v) => return false,
            result = tokio::time::timeout(crate::conn::READ_TIMEOUT, async {
                let body = self.conn.read_exact(size as usize).await?;
                let end = self.conn.read_line().await?;
                Ok::<_, crate::conn::LineError>((body, end))
            }) => result,
        };
        let Ok(Ok((literal, end))) = data else {
            self.reply(tag, "NO Failed to read message data");
            self.flush().await;
            return false;
        };
        if end != b"\r\n" {
            self.reply(tag, "BAD Invalid APPEND arguments");
            return true;
        }
        let Some(dest) = dest else {
            self.reply(tag, "NO No such mailbox");
            return true;
        };
        let body = String::from_utf8(literal).ok();
        let uid = self
            .append_in_tx(&dest, &mailbox_name, size, options, args, body)
            .await;
        match uid {
            Ok((uid, count)) => {
                // EXISTS describes only the selected mailbox. The committed
                // destination count includes the newly allocated membership.
                if self.tag_id == dest.id && self.mailbox_id == dest.mailbox {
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
        dest: &Folder,
        target: &str,
        size: i64,
        options: AppendOptions<'_>,
        args: &str,
        body: Option<String>,
    ) -> Result<(i64, i64), Abort> {
        let body = body
            .as_deref()
            .filter(|raw| !raw.as_bytes().contains(&0))
            .ok_or(Abort::Failed)?;
        let flags = options.flags;
        let (local, zone) = options
            .internal_date
            .map(|date| (date.local, date.zone))
            .unzip();
        let imap_append_message_id = append_message_id(body);
        let subject = append_subject(body);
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
                    dest.revalidate(tx, target, None).await?;
                    let membership_mode: bool = tx.query(
                        "SELECT (imap_membership_uid_readiness(t.id)->>'ready')::boolean \
                         FROM tags t WHERE t.id = $1 AND t.mailbox_id = $2 AND t.imap_expose",
                        &[(&dest.id, Type::INT8), (&dest.mailbox, Type::INT8)],
                    ).await?.first().and_then(|r| r.try_get(0).ok()).ok_or(Abort::Failed)?;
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
                            &[(&dest.id, Type::INT8)],
                        )
                        .await?
                        .first()
                        .and_then(|r| r.try_get::<_, Option<i64>>(0).ok().flatten())
                        .ok_or(Abort::Failed)?;
                    // DSN deduplication and other server-side lookups must
                    // never trust the external ID from the APPEND literal.
                    let message_id = format!("<append-{next}@setjoin.local>");
                    // Scope raw_ref and thread_id by (mailbox_id, tag_id, uid) so
                    // APPENDed rows never collide across mailboxes or folders and
                    // jmap_email_purge blob dedup stays isolated (#231).
                    let thread = format!("append-{}-{}-{next}", dest.mailbox, dest.id);
                    let inserted = tx
                        .query(
                            "INSERT INTO messages (mailbox_id, folder_id, imap_uid, message_id, subject, \
                             from_addr, to_addrs, thread_id, raw_ref, \
                             is_read, is_flagged, is_answered, is_draft, body_text, size_bytes, received_at, \
                             imap_append_message_id, imap_internal_date, imap_internal_zone) \
                             VALUES ($1, $2, $3, $4, $5, $6, '[]'::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), \
                                     $15, $16::text::timestamp, $17) \
                             RETURNING id, received_at::text",
                            &[
                                (&dest.mailbox, Type::INT8),
                                (&dest.id, Type::INT8),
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
                                (&imap_append_message_id, Type::TEXT),
                                (&local, Type::TEXT),
                                (&zone, Type::TEXT),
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
                        "SELECT mt.imap_uid, t.imap_uid_next FROM message_tags mt \
                         JOIN tags t ON t.id = mt.tag_id \
                         WHERE mt.message_id = $1 AND mt.received_at = $2::text::timestamptz \
                           AND mt.tag_id = $3 AND t.mailbox_id = $4 AND mt.is_primary",
                        &[
                            (&msg_id, Type::INT8),
                            (&recv, Type::TEXT),
                            (&dest.id, Type::INT8),
                            (&dest.mailbox, Type::INT8),
                        ],
                    )
                    .await?;
                    let [membership] = membership.as_slice() else {
                        return Err(Abort::Failed);
                    };
                    let uid = if membership_mode {
                        membership.try_get::<_, i64>(0).map_err(|_| Abort::Failed)?
                    } else {
                        next
                    };
                    let uid_next = membership.try_get::<_, i64>(1).map_err(|_| Abort::Failed)?;
                    if !crate::messages::valid_uid(dest.validity)
                        || !crate::messages::valid_uid(uid)
                        || !crate::messages::valid_uid(uid_next)
                        || uid_next <= uid
                    {
                        return Err(Abort::Failed);
                    }
                    let count = if self.tag_id == dest.id && self.mailbox_id == dest.mailbox {
                        tx.query(COUNTS_SQL, &[(&dest.id, Type::INT8), (&dest.mailbox, Type::INT8)])
                            .await?.first().and_then(|r| r.try_get::<_, i64>(0).ok())
                            .ok_or(Abort::Failed)?
                    } else {
                        0
                    };
                    tx.execute(
                        "UPDATE mailboxes SET used_bytes = used_bytes + $1 WHERE id = $2",
                        &[(&size, Type::INT8), (&dest.mailbox, Type::INT8)],
                    )
                    .await?;
                    tx.execute(
                        "SELECT notify_state_change($1, $2, $3, 'created')",
                        &[
                            (&dest.mailbox, Type::INT8),
                            (&dest.id, Type::INT8),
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
    use super::{
        append_mailbox, append_message_id, append_options, append_subject, AppendOptions,
        InternalDate,
    };

    #[test]
    fn append_message_id_keeps_one_exact_token_and_ignores_exterior_comments() {
        for field in [
            "Message-ID: <Case.1+tag@EXAMPLE.test>",
            "mEsSaGe-iD:\r\n\t<Case.1+tag@EXAMPLE.test>\t ",
            "Message-ID: (nested (left) \\) <decoy@else.test>)\r\n <Case.1+tag@EXAMPLE.test>\r\n\t(right \\( continued)",
            "Message-ID: (a)(b)<Case.1+tag@EXAMPLE.test>(c)(d)",
        ] {
            let raw = format!("Subject: example\r\n{field}\r\n\r\nMessage-ID: <body@else.test>");
            assert_eq!(append_message_id(&raw).as_deref(), Some("<Case.1+tag@EXAMPLE.test>"));
        }
        let max = format!("<{}@t>", "a".repeat(508));
        assert_eq!(max.len(), 512);
        assert_eq!(
            append_message_id(&format!("Message-ID: {max}\r\n\r\n")),
            Some(max)
        );
    }

    #[test]
    fn append_message_id_never_repairs_or_searches_for_an_embedded_token() {
        for value in [
            "",
            "id@example.test",
            "<no-domain>",
            "<@example.test>",
            "<a@>",
            "<a..b@example.test>",
            "<id@example..test>",
            "<id@@example.test>",
            "<id@ example.test>",
            "< id@example.test>",
            "<id@\r\n example.test>",
            "<id@example.test> extra",
            "name <id@example.test>",
            "\"\" <id@example.test>",
            "<id@example.test> <two@example.test>",
            "(<comment@example.test>)",
            "(unclosed <id@example.test>",
            "odd) <id@example.test>",
            "<id@example.test> (unclosed",
            "<id@example.test> (unclosed\\)",
            "<id@example.test> (ok) garbage",
            "<café@example.test>",
            "=?UTF-8?Q?<id@example.test>?=",
            "<bad\0id@example.test>",
        ] {
            assert_eq!(
                append_message_id(&format!("Message-ID: {value}\r\n\r\nbody")),
                None,
                "{value:?}"
            );
        }
        for raw in [
            "Message-ID: <id@example.test>\r\nMESSAGE-id: <id@example.test>\r\n\r\n",
            "Message-ID: \r\nMessage-ID: <id@example.test>\r\n\r\n",
            "Message-ID: <id@example.test>\r\n Message-ID: <two@example.test>\r\n\r\n",
            "Message-ID: <id@example.test>\r\nMessage-ID : <two@example.test>\r\n\r\n",
            "Message-ID: <id@example.test>\n\n",
            "Message-ID: <id@example.test>\r\n",
            "Subject: hello\r\n\r\nMessage-ID: <body@example.test>\r\n",
            "Content-Type: message/rfc822\r\n\r\nMessage-ID: <nested@example.test>\r\n\r\n",
        ] {
            assert_eq!(append_message_id(raw), None, "{raw:?}");
        }
        assert_eq!(
            append_message_id(&format!("Message-ID: <{}@t>\r\n\r\n", "a".repeat(509))),
            None
        );
        let oversized = format!(
            "Message-ID: <id@example.test>\r\n{}\r\n",
            format!("X: {}\r\n", "a".repeat(900)).repeat(74)
        );
        assert_eq!(append_message_id(&oversized), None);
    }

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
        for options in ["", "() "] {
            assert_eq!(
                append_options(options),
                Ok(AppendOptions {
                    flags: [false; 4],
                    internal_date: None,
                }),
                "{options:?}"
            );
        }
        assert_eq!(
            append_options(r#"" 4-Mar-2025 10:20:30 +0000" "#),
            Ok(AppendOptions {
                flags: [false; 4],
                internal_date: Some(InternalDate {
                    local: "2025-03-04 10:20:30".into(),
                    zone: "+0000",
                }),
            })
        );
        assert_eq!(
            append_options(r#"(\seen \Flagged $Label)  "29-Feb-2024 23:59:59 -0330" "#),
            Ok(AppendOptions {
                flags: [true, true, false, false],
                internal_date: Some(InternalDate {
                    local: "2024-02-29 23:59:59".into(),
                    zone: "-0330",
                }),
            })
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
