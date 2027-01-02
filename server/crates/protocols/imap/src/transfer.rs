//! COPY, MOVE and their UID variants. Each transfer keeps source order
//! and runs the complete change in one scoped transaction (#345).
use crate::{
    hierarchy::{mailbox_name, Folder, Tree},
    messages::{parse_seq_set, resolve_seq_set, valid_uid, Msg},
    session::Session,
};
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, StatementFailure, Type};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

const TRANSFER_DEADLINE: Duration = Duration::from_secs(30);
const MAX_COPY_MESSAGES: usize = 4096;

enum Abort {
    Failed,
}

impl From<StatementFailure> for Abort {
    fn from(_: StatementFailure) -> Self {
        Abort::Failed
    }
}

#[derive(Default)]
struct Moved {
    validity: i64,
    sources: Vec<i64>,
    destinations: Vec<i64>,
    expunged_seqs: Vec<i64>,
    self_move: bool,
    count: usize,
}

fn uid_set(uids: &[i64]) -> String {
    uids.iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

struct Input {
    ids: Vec<i64>,
    recvs: Vec<String>,
    sources: Vec<i64>,
}

// Read exactly one destination. Joining words or trimming quotes can turn an
// invalid command into a write to a different, perfectly valid mailbox.
fn transfer_arguments(args: &str, mov: bool) -> Result<(&str, String), &'static str> {
    let invalid = if mov {
        "BAD Invalid MOVE destination"
    } else {
        "BAD Invalid COPY destination"
    };
    let (set, raw) = args.split_once(' ').ok_or("BAD Missing arguments")?;
    if set.trim() != set {
        return Err("BAD Invalid sequence number");
    }
    let raw = raw.trim_start_matches(' ');
    if raw.is_empty() {
        return Err("BAD Missing arguments");
    }
    if !raw.starts_with('"')
        && !raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\".contains(&b))
    {
        return Err(invalid);
    }
    let name = mailbox_name(raw)
        .filter(|name| !name.is_empty())
        .ok_or(invalid)?;
    Ok((set, name))
}

/// Compute positions and both forms of '*' over the complete selected view.
/// Filter deleted targets only afterwards. Collapse overlapping ranges as a
/// multirange so a large folder or a reversed range never expands on the client.
async fn copy_selection(
    tx: &mut MailboxTx<ReadWrite>,
    mailbox: i64,
    tag_id: i64,
    membership: bool,
    ranges: &[crate::messages::Range],
    is_uid: bool,
) -> Result<Input, Abort> {
    let (lower, upper): (Vec<_>, Vec<_>) = ranges.iter().map(|r| (r.lo, r.hi)).unzip();
    let limit = MAX_COPY_MESSAGES as i64 + 1;
    let rows = tx
        .query(
            "WITH folder AS ( \
               SELECT m.id, m.received_at, m.is_deleted, \
                      CASE WHEN $3 THEN mt.imap_uid ELSE m.imap_uid END AS uid \
                 FROM messages m JOIN message_tags mt \
                   ON (mt.message_id, mt.received_at) = (m.id, m.received_at) \
                WHERE m.mailbox_id = $1 AND mt.tag_id = $2 AND mt.is_primary \
             ), numbered AS MATERIALIZED ( \
               SELECT *, row_number() OVER (ORDER BY uid NULLS LAST, id, received_at) AS seq \
                 FROM folder \
             ), bounds AS ( \
               SELECT coalesce(nullif(r.lo, -1), f.star) AS lo, coalesce(nullif(r.hi, -1), f.star) AS hi \
                 FROM unnest($5::bigint[], $6::bigint[]) r(lo, hi) \
                 CROSS JOIN (SELECT max(CASE WHEN $4 THEN uid ELSE seq END) AS star FROM numbered) f \
             ), requested AS ( \
               SELECT range_agg(int8range(least(lo, hi), greatest(lo, hi), '[]')) AS spans FROM bounds \
             ) \
             SELECT n.id, n.received_at::text, n.uid FROM numbered n CROSS JOIN requested r \
              WHERE NOT n.is_deleted AND (CASE WHEN $4 THEN n.uid ELSE n.seq END) <@ r.spans \
              ORDER BY n.seq LIMIT $7",
            &[
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
                (&membership, Type::BOOL),
                (&is_uid, Type::BOOL),
                (&lower, Type::INT8_ARRAY),
                (&upper, Type::INT8_ARRAY),
                (&limit, Type::INT8),
            ],
        )
        .await?;
    if rows.len() > MAX_COPY_MESSAGES {
        return Err(Abort::Failed);
    }
    let mut input = Input {
        ids: Vec::with_capacity(rows.len()),
        recvs: Vec::with_capacity(rows.len()),
        sources: Vec::with_capacity(rows.len()),
    };
    for row in rows {
        input.ids.push(row.try_get(0).map_err(|_| Abort::Failed)?);
        input.recvs.push(row.try_get(1).map_err(|_| Abort::Failed)?);
        input
            .sources
            .push(row.try_get(2).map_err(|_| Abort::Failed)?);
    }
    Ok(input)
}

async fn copy_in_tx(
    tx: &mut MailboxTx<ReadWrite>,
    source: &Folder,
    dest: &Folder,
    target: &str,
    input: Input,
) -> Result<Moved, Abort> {
    let (mailbox, tag_id, dest_id, validity) = (source.mailbox, source.id, dest.id, dest.validity);
    if !valid_uid(validity)
        || !input.sources.iter().copied().all(valid_uid)
        || input.sources.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(Abort::Failed);
    }
    let rows = tx
        .query(
            "SELECT ordinal, source_id, source_received_at::text, source_uid, \
                    destination_id, destination_received_at::text, destination_uid, destination_uidvalidity \
               FROM public.imap_batch_copy($1, $2, $3, $4::bigint[], $5::text[]::timestamptz[], $6::bigint[]) \
              ORDER BY ordinal",
            &[
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
                (&dest_id, Type::INT8),
                (&input.ids, Type::INT8_ARRAY),
                (&input.recvs, Type::TEXT_ARRAY),
                (&input.sources, Type::INT8_ARRAY),
            ],
        )
        .await?;
    if rows.len() != input.ids.len() {
        return Err(Abort::Failed);
    }

    // A copied identity must be fresh across the whole batch, including other sources.
    let mut ids: HashSet<_> = input.ids.iter().copied().collect();
    let mut copies = Vec::with_capacity(rows.len());
    let mut destinations = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let bad = |_| Abort::Failed;
        let ordinal: i64 = row.try_get(0).map_err(bad)?;
        let source_id: i64 = row.try_get(1).map_err(bad)?;
        let source_date: &str = row.try_get(2).map_err(bad)?;
        let source_uid: i64 = row.try_get(3).map_err(bad)?;
        let copy_id: i64 = row.try_get(4).map_err(bad)?;
        let copy_date: &str = row.try_get(5).map_err(bad)?;
        let copy_uid: i64 = row.try_get(6).map_err(bad)?;
        let copy_validity: i64 = row.try_get(7).map_err(bad)?;
        if ordinal != idx as i64 + 1
            || source_id != input.ids[idx]
            || source_date != input.recvs[idx]
            || source_uid != input.sources[idx]
            || copy_id <= 0
            || !ids.insert(copy_id)
            || copy_date != source_date
            || !valid_uid(copy_uid)
            || copy_uid == i64::from(u32::MAX)
            || destinations.last().is_some_and(|prev| *prev >= copy_uid)
            || (tag_id == dest_id && input.sources.binary_search(&copy_uid).is_ok())
            || copy_validity != validity
        {
            return Err(Abort::Failed);
        }
        copies.push(copy_id);
        destinations.push(copy_uid);
    }

    // Recheck the name under the reducer's tag lock. A concurrent rename must
    // not redirect this command. Verify the destination's own effective UIDs.
    dest.revalidate(tx, target, Some(source)).await?;
    if destination_uids(tx, dest, &copies, &input.recvs, None).await? != destinations {
        return Err(Abort::Failed);
    }
    Ok(Moved {
        validity,
        sources: input.sources,
        destinations,
        count: rows.len(),
        ..Moved::default()
    })
}

/// Resolve COPYUID in source order under the destination's own UID mode.
/// A MOVE also needs a matching membership receipt for every original identity.
async fn destination_uids(
    tx: &mut MailboxTx<ReadWrite>,
    dest: &Folder,
    ids: &[i64],
    recvs: &[String],
    inserted: Option<&HashMap<(i64, String), i64>>,
) -> Result<Vec<i64>, Abort> {
    if !valid_uid(dest.validity)
        || recvs.len() != ids.len()
        || inserted.is_some_and(|rows| rows.len() != ids.len())
    {
        return Err(Abort::Failed);
    }
    let visible = tx
        .query(
            "WITH dest AS MATERIALIZED (\
               SELECT id, imap_uid_next, (public.imap_membership_uid_readiness(id)->>'ready')::boolean AS ready \
                 FROM tags WHERE mailbox_id = $1 AND id = $2 AND imap_uid_validity = $3 \
                    AND imap_expose\
             ) \
             SELECT CASE WHEN d.ready THEN mt.imap_uid ELSE m.imap_uid END, mt.imap_uid, d.imap_uid_next \
               FROM unnest($4::bigint[], $5::text[]::timestamptz[]) WITH ORDINALITY AS i(mid, rat, ord) \
               JOIN messages m ON m.id = i.mid AND m.received_at = i.rat AND m.mailbox_id = $1 \
               JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
               JOIN dest d ON d.id = mt.tag_id \
              WHERE mt.is_primary AND NOT m.is_deleted AND d.ready IS NOT NULL \
                AND (d.ready OR NOT EXISTS ( \
                    SELECT 1 FROM messages other JOIN message_tags link \
                      ON (link.message_id, link.received_at) = (other.id, other.received_at) \
                     WHERE other.mailbox_id = $1 AND link.tag_id = d.id AND link.is_primary \
                       AND other.imap_uid = m.imap_uid \
                       AND (other.id, other.received_at) <> (m.id, m.received_at) \
                )) ORDER BY i.ord",
            &[
                (&dest.mailbox, Type::INT8),
                (&dest.id, Type::INT8),
                (&dest.validity, Type::INT8),
                (&ids, Type::INT8_ARRAY),
                (&recvs, Type::TEXT_ARRAY),
            ],
        )
        .await?;
    if visible.len() != ids.len() {
        return Err(Abort::Failed);
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let mut uids = Vec::with_capacity(ids.len());
    for (idx, row) in visible.iter().enumerate() {
        let uid = row.try_get::<_, i64>(0).map_err(|_| Abort::Failed)?;
        let next = row.try_get::<_, i64>(2).map_err(|_| Abort::Failed)?;
        if !valid_uid(uid) || !valid_uid(next) || uid >= next || !seen.insert(uid) {
            return Err(Abort::Failed);
        }
        if let Some(receipts) = inserted {
            let assigned = row.try_get::<_, i64>(1).map_err(|_| Abort::Failed)?;
            if receipts.get(&(ids[idx], recvs[idx].clone())) != Some(&assigned) {
                return Err(Abort::Failed);
            }
        }
        uids.push(uid);
    }
    Ok(uids)
}

async fn memberships(
    tx: &mut MailboxTx<ReadWrite>,
    sql: &str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<HashMap<(i64, String), i64>, StatementFailure> {
    let rows = tx.query(sql, params).await?;
    let mut out = HashMap::with_capacity(rows.len());
    for row in &rows {
        // Require a destination UID for every new membership.
        let uid = row
            .try_get::<_, Option<i64>>(2)
            .ok()
            .flatten()
            .ok_or_else(|| crate::messages::failure("row scan failed"))?;
        let bad = |_| crate::messages::failure("invalid MOVE identity");
        let key = (row.try_get(0).map_err(bad)?, row.try_get(1).map_err(bad)?);
        if !valid_uid(uid) || out.insert(key, uid).is_some() {
            return Err(crate::messages::failure("invalid MOVE membership"));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn transfer_in_tx(
    tx: &mut MailboxTx<ReadWrite>,
    mov: bool,
    tag_id: i64,
    mailbox: i64,
    membership: bool,
    ranges: &[crate::messages::Range],
    is_uid: bool,
    target: &str,
) -> Result<Moved, Abort> {
    let mut moved = Moved::default();
    // Pin both identities before waiting. COPY leaves all locking to the
    // reducer until its publication, mailbox and message locks are held.
    let tree = Tree::write(tx).await?;
    let source = tree.selected(tag_id)?;
    let destination = tree.resolve(target);
    if matches!(&destination, Ok(None)) {
        return Ok(moved);
    }
    if !mov {
        let input = copy_selection(tx, mailbox, tag_id, membership, ranges, is_uid).await?;
        if input.ids.is_empty() {
            return Ok(moved);
        }
        let dest = destination?.ok_or(Abort::Failed)?;
        return copy_in_tx(tx, source, dest, target, input).await;
    }

    let actor = tx.actor().get();
    let mailbox_rows = tx
        .query(
            "SELECT id FROM mailboxes WHERE id = $1 AND user_id = $2 AND enabled FOR UPDATE",
            &[(&mailbox, Type::INT8), (&actor, Type::INT8)],
        )
        .await?;
    if mailbox_rows.len() != 1 {
        return Err(Abort::Failed);
    }
    let rows = tx
        .query(
            "SELECT m.id, CASE WHEN $3 THEN mt.imap_uid ELSE m.imap_uid END AS source_uid, \
                    m.received_at::text, m.is_deleted FROM messages m \
             JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at \
             WHERE mt.tag_id = $1 AND m.mailbox_id = $2 AND mt.is_primary = TRUE \
             ORDER BY source_uid NULLS LAST, m.id",
            &[
                (&tag_id, Type::INT8),
                (&mailbox, Type::INT8),
                (&membership, Type::BOOL),
            ],
        )
        .await?;
    // Unexpunged \Deleted rows still occupy positions and can be the
    // sequence or UID '*' endpoint. Resolve the set before skipping them.
    // A NULL imap_uid no longer fails the entire mailbox (#227); it decodes as 0.
    let mut snapshot = Vec::with_capacity(rows.len());
    let mut recvs = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let (Ok(id), Ok(uid), Ok(recv), Ok(deleted)) = (
            row.try_get::<_, i64>(0),
            row.try_get::<_, Option<i64>>(1),
            row.try_get::<_, &str>(2),
            row.try_get::<_, bool>(3),
        ) else {
            return Err(Abort::Failed);
        };
        snapshot.push(Msg {
            id,
            uid: uid.unwrap_or(0),
            seq: idx as i64 + 1,
            deleted,
            ..Msg::default()
        });
        recvs.push(recv);
    }
    let mut targets = resolve_seq_set(ranges, &snapshot, is_uid);
    targets.retain(|m| !m.deleted);
    if targets.is_empty() {
        return Ok(moved);
    }
    let dest = destination?.ok_or(Abort::Failed)?;
    if targets.iter().any(|m| !valid_uid(m.uid))
        || targets.windows(2).any(|pair| pair[0].uid >= pair[1].uid)
    {
        return Err(Abort::Failed);
    }
    let dest_id = dest.id;
    let group = &dest.group;
    moved.validity = dest.validity;
    moved.self_move = dest_id == tag_id;
    let input = Input {
        ids: targets.iter().map(|m| m.id).collect(),
        recvs: targets
            .iter()
            .map(|m| recvs[m.seq as usize - 1].to_owned())
            .collect(),
        sources: targets.iter().map(|m| m.uid).collect(),
    };
    moved.sources = input.sources.clone();
    // Each preceding removal shifts subsequent EXPUNGE positions down by one.
    moved.expunged_seqs = targets
        .iter()
        .enumerate()
        .map(|(gone, m)| m.seq - gone as i64)
        .collect();

    // Canonical order: mailbox, selected messages and memberships, then
    // tags. Check all source identities again before any removal.
    let locked = tx
        .query(
            "SELECT m.id FROM messages m \
         JOIN message_tags mt ON (mt.message_id, mt.received_at) = (m.id, m.received_at) \
         JOIN unnest($1::bigint[], $2::text[]::timestamptz[], $3::bigint[]) i(mid, rat, uid) \
           ON (m.id, m.received_at) = (i.mid, i.rat) \
         WHERE m.mailbox_id = $4 AND mt.tag_id = $5 AND mt.is_primary AND NOT m.is_deleted \
           AND COALESCE(CASE WHEN $6 THEN mt.imap_uid ELSE m.imap_uid END, 0) = i.uid \
         ORDER BY m.id, m.received_at FOR UPDATE OF m, mt",
            &[
                (&input.ids, Type::INT8_ARRAY),
                (&input.recvs, Type::TEXT_ARRAY),
                (&input.sources, Type::INT8_ARRAY),
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
                (&membership, Type::BOOL),
            ],
        )
        .await?;
    if locked.len() != input.ids.len() {
        return Err(Abort::Failed);
    }
    dest.revalidate(tx, target, Some(source)).await?;

    // For a self-MOVE between identical locations the reducer itself
    // replaces the old membership. Leave it visible until the swap so
    // a UID change cannot look like a return to Inbox.
    if !moved.self_move || group.as_deref() != Some("location") {
        tx.execute(
            "DELETE FROM message_tags mt \
             USING messages m, \
                   unnest($1::bigint[], $2::text[]::timestamptz[]) WITH ORDINALITY AS u(mid, rat, ord) \
             WHERE mt.message_id = m.id AND mt.received_at = m.received_at \
               AND m.mailbox_id = $3 AND mt.tag_id = $4 AND mt.is_primary = TRUE \
               AND mt.message_id = u.mid AND mt.received_at = u.rat",
            &[
                (&input.ids, Type::INT8_ARRAY),
                (&input.recvs, Type::TEXT_ARRAY),
                (&mailbox, Type::INT8),
                (&tag_id, Type::INT8),
            ],
        )
        .await?;
    }
    if group.as_deref() == Some("location") {
        let base_state: i64 = tx
            .query(
                "SELECT COALESCE(jmap_email_state, 0)::bigint FROM mailboxes WHERE id = $1",
                &[(&mailbox, Type::INT8)],
            )
            .await?
            .first()
            .and_then(|r| r.try_get::<_, i64>(0).ok())
            .unwrap_or(0);
        let inserted = memberships(
            tx,
            "SELECT out_message_id, out_received_at::text, out_imap_uid \
             FROM imap_batch_move_location($1::bigint[], $2::text[]::timestamptz[], $3, $4, 'imap')",
            &[
                (&input.ids, Type::INT8_ARRAY),
                (&input.recvs, Type::TEXT_ARRAY),
                (&dest.name, Type::TEXT),
                (&mailbox, Type::INT8),
            ],
        )
        .await?;
        // Record explicit source-folder removal metadata (collection_id = source tag_id,
        // imap_uid = source_uid) on the bumped journal rows so QRESYNC VANISHED
        // deterministically attributes the move to the source folder (#554).
        for (idx, (id, src_uid)) in input.ids.iter().zip(&input.sources).enumerate() {
            let seq = base_state + idx as i64 + 1;
            tx.execute(
                "SELECT append_email_change($1, $2, $3, 'updated', $4, $5)",
                &[
                    (&mailbox, Type::INT8),
                    (&seq, Type::INT8),
                    (id, Type::INT8),
                    (&tag_id, Type::INT8),
                    (src_uid, Type::INT8),
                ],
            )
            .await?;
        }
        moved.destinations =
            destination_uids(tx, dest, &input.ids, &input.recvs, Some(&inserted)).await?;
        moved.count = input.ids.len();
        return Ok(moved);
    }
    let inserted = memberships(
        tx,
        "WITH input AS (\
           SELECT u.mid, u.rat, u.ord \
             FROM unnest($1::bigint[], $2::text[]::timestamptz[]) WITH ORDINALITY AS u(mid, rat, ord)\
         ), inserted AS (\
           INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary) \
           SELECT i.mid, i.rat, $3, 'imap', TRUE \
             FROM input i JOIN messages m ON m.id = i.mid AND m.received_at = i.rat \
            WHERE m.mailbox_id = $4 \
            ORDER BY i.ord \
           RETURNING message_id, received_at, imap_uid\
         ) \
         SELECT ins.message_id, ins.received_at::text, ins.imap_uid \
           FROM inserted ins JOIN input i ON i.mid = ins.message_id AND i.rat = ins.received_at \
          ORDER BY i.ord",
        &[
            (&input.ids, Type::INT8_ARRAY),
            (&input.recvs, Type::TEXT_ARRAY),
            (&dest_id, Type::INT8),
            (&mailbox, Type::INT8),
        ],
    )
    .await?;
    moved.destinations =
        destination_uids(tx, dest, &input.ids, &input.recvs, Some(&inserted)).await?;
    // A non-location MOVE needs a precise 'updated' delta and source removal
    // metadata for QRESYNC at the same state sequence.
    let tag_arg: Option<i64> = None;
    for (id, src_uid) in input.ids.iter().zip(&input.sources) {
        let st_rows = tx
            .query(
                "SELECT notify_state_change($1, $2, $3, 'updated')",
                &[
                    (&mailbox, Type::INT8),
                    (&tag_arg, Type::INT8),
                    (id, Type::INT8),
                ],
            )
            .await?;
        if let Some(state_seq) = st_rows.first().and_then(|r| r.try_get::<_, i64>(0).ok()) {
            tx.execute(
                "SELECT append_email_change($1, $2, $3, 'updated', $4, $5)",
                &[
                    (&mailbox, Type::INT8),
                    (&state_seq, Type::INT8),
                    (id, Type::INT8),
                    (&tag_id, Type::INT8),
                    (src_uid, Type::INT8),
                ],
            )
            .await?;
        }
    }
    moved.count = input.ids.len();
    Ok(moved)
}

impl Session {
    /// MOVE removes the source membership in the transfer transaction.
    pub(crate) async fn transfer(&mut self, tag: &str, args: &str, is_uid: bool, mov: bool) {
        if !self.selected_mailbox() {
            self.reply(tag, "NO No mailbox selected");
            return;
        }
        if self.read_only {
            self.reply(tag, "NO [READ-ONLY] Mailbox selected as read-only");
            return;
        }
        let (set, target) = match transfer_arguments(args, mov) {
            Ok(parsed) => parsed,
            Err(message) => {
                self.reply(tag, message);
                return;
            }
        };
        let ranges = parse_seq_set(set);
        if ranges.is_empty() {
            self.reply(tag, "BAD Invalid sequence number");
            return;
        }
        let verb = if mov { "MOVE" } else { "COPY" };
        let (Some(tx_factory), Some(mutate_cap)) = (self.tx_factory(), self.mutate_cap()) else {
            self.reply(tag, &format!("NO {verb} failed"));
            return;
        };
        let envelope = self.mailbox_envelope(&mutate_cap, args.as_bytes());
        let (tag_id, mailbox, membership) = (
            self.tag_id,
            mutate_cap.mailbox().get(),
            self.use_membership_uid,
        );
        let outcome = tx_factory
            .run_mailbox_write(
                &mutate_cap,
                &envelope,
                Instant::now() + TRANSFER_DEADLINE,
                async |tx: &mut MailboxTx<ReadWrite>| {
                    transfer_in_tx(
                        tx, mov, tag_id, mailbox, membership, &ranges, is_uid, &target,
                    )
                    .await
                },
            )
            .await;
        let CommandOutcome::Committed(moved) = outcome else {
            self.reply(tag, &format!("NO {verb} failed"));
            return;
        };
        if moved.count > 0 {
            self.out.extend_from_slice(
                format!(
                    "* OK [COPYUID {} {} {}] {verb} completed\r\n",
                    moved.validity,
                    uid_set(&moved.sources),
                    uid_set(&moved.destinations)
                )
                .as_bytes(),
            );
            // RFC 9051 §6.4.8 / RFC 7162 §3.2.10: after commit, announce source removal
            // unless this was a self-MOVE to the same selected folder (UIDs remain present).
            if mov && !moved.self_move {
                if self.qresync_enabled {
                    let formatted = crate::messages::format_uid_set(&moved.sources);
                    if !formatted.is_empty() {
                        self.reply("*", &format!("VANISHED {formatted}"));
                    }
                } else {
                    for seq in &moved.expunged_seqs {
                        self.out
                            .extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
                    }
                }
            }
        }
        self.reply(tag, &format!("OK {verb} completed"));
        if mov {
            self.audit("imap_move").await;
        }
    }
}
