//! Strict RFC 5256 REFERENCES planning for an authorized, committed search
//! snapshot. The caller supplies the selection independently of the rows.
//! No mailbox reads, grant decisions, session changes or wire output.
//!
//! Validate the entire header graph, including competing inferences, before
//! allowing the RFC projection to select parents or prune missing ancestors.
//! Both the graph and the resulting preorder forest use flat storage.
#![forbid(unsafe_code)]

use crate::sort_thread::{self, Message, ThreadError, ThreadNode};
use std::{borrow::Cow, collections::HashMap, fmt};

pub use crate::sort_thread::{MAX_THREAD_DEPTH, MAX_THREAD_NODES};

pub const MAX_ID_BYTES: usize = 998;
pub const MAX_SUBJECT_BYTES: usize = 4096;
pub const MAX_REFERENCE_HEADER_BYTES: usize = 16_384;
pub const MAX_TOTAL_HEADER_BYTES: usize = 8 * 1024 * 1024;
/// Counts every ID in References and In-Reply-To, including unused fallbacks.
pub const MAX_TOTAL_REFERENCES: usize = 131_072;
pub const MAX_ROOTS_PER_SUBJECT: usize = 256;
pub const MAX_SUBJECT_MERGES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    /// Membership UIDs are local to the selected folder tag.
    pub folder_id: i64,
}

/// Supply unfolded fields. An empty Message-ID denotes an anonymous message.
/// ID lists contain angle-bracketed IDs with optional whitespace and comments.
/// Malformed lists are refused in full, never threaded from a valid prefix.
#[derive(Clone, Copy)]
pub struct ScopedMessage<'a> {
    pub scope: Scope,
    pub message: Message<'a>,
}

impl fmt::Debug for ScopedMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedMessage")
            .field("scope", &self.scope)
            .field("uid", &self.message.uid)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub scope: Scope,
    /// Sent-date order (INTERNALDATE fallback), then ascending membership UID.
    /// Only a grouping root can have no UID.
    pub nodes: Vec<ThreadNode>,
    pub subject_merges: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidScope,
    ScopeMismatch,
    InvalidUid,
    InvalidHeader,
    HeaderLimit,
    ReferenceLimit,
    NodeLimit,
    DepthLimit,
    Cycle,
    SubjectMergeLimit,
    InconsistentTree,
}

impl From<ThreadError> for PlanError {
    fn from(error: ThreadError) -> Self {
        match error {
            ThreadError::InvalidUid => Self::InvalidUid,
            ThreadError::NodeLimit => Self::NodeLimit,
            ThreadError::DepthLimit => Self::DepthLimit,
            ThreadError::InconsistentTree => Self::InconsistentTree,
        }
    }
}

fn charge(
    total: &mut usize,
    amount: usize,
    limit: usize,
    error: PlanError,
) -> Result<(), PlanError> {
    *total = total
        .checked_add(amount)
        .filter(|n| *n <= limit)
        .ok_or(error)?;
    Ok(())
}

fn check_headers(rows: &[ScopedMessage<'_>]) -> Result<(), PlanError> {
    let mut total = 0;
    for row in rows {
        let m = &row.message;
        for (field, limit) in [
            (m.message_id, MAX_ID_BYTES),
            (m.references, MAX_REFERENCE_HEADER_BYTES),
            (m.in_reply_to, MAX_REFERENCE_HEADER_BYTES),
            (m.subject, MAX_SUBJECT_BYTES),
        ] {
            charge(
                &mut total,
                field.len(),
                MAX_TOTAL_HEADER_BYTES,
                PlanError::HeaderLimit,
            )?;
            if field.len() > limit {
                return Err(PlanError::HeaderLimit);
            }
            if field.chars().any(|ch| ch.is_control() && ch != '\t') {
                return Err(PlanError::InvalidHeader);
            }
        }
    }
    Ok(())
}

fn dot_atom(text: &str) -> bool {
    text.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
    })
}

// Use the same case-sensitive identity as sort_thread. Only syntactic
// quotes and quoted-pair escapes disappear. A domain literal may contain '@'.
fn identity(id: &str) -> Result<Cow<'_, str>, PlanError> {
    let local = if let Some(literal_id) = id.strip_suffix(']') {
        let (local, body) = literal_id
            .rsplit_once("@[")
            .ok_or(PlanError::InvalidHeader)?;
        if body.is_empty()
            || !body
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'[' | b']' | b'\\'))
        {
            return Err(PlanError::InvalidHeader);
        }
        local
    } else {
        let (local, domain) = id.rsplit_once('@').ok_or(PlanError::InvalidHeader)?;
        if !dot_atom(domain) {
            return Err(PlanError::InvalidHeader);
        }
        local
    };
    if dot_atom(local) {
        return Ok(Cow::Borrowed(id));
    }
    let mut chars = local
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(PlanError::InvalidHeader)?
        .chars();
    let mut key = String::with_capacity(id.len());
    while let Some(ch) = chars.next() {
        let ch = match ch {
            '\\' => chars.next().ok_or(PlanError::InvalidHeader)?,
            '"' => return Err(PlanError::InvalidHeader),
            _ => ch,
        };
        if !ch.is_ascii_graphic() && !matches!(ch, ' ' | '\t') {
            return Err(PlanError::InvalidHeader);
        }
        key.push(ch);
    }
    key.push_str(id.strip_prefix(local).ok_or(PlanError::InvalidHeader)?);
    Ok(Cow::Owned(key))
}

// Consume exactly one complete token. Never treat brackets in a comment,
// quoted local part or domain literal as a new reference.
fn next_id<'a>(input: &mut &'a str) -> Result<Option<Cow<'a, str>>, PlanError> {
    let mut chars = input.char_indices();
    let mut comments = 0usize;
    let mut start = None;
    let mut delimiter = None;
    while let Some((offset, ch)) = chars.next() {
        if let Some(end) = delimiter {
            if ch == '\\' {
                chars.next();
            } else if ch == end {
                delimiter = None;
            }
        } else if let Some(begin) = start {
            match ch {
                '"' => delimiter = Some('"'),
                '[' => delimiter = Some(']'),
                '>' => {
                    let end = offset.checked_add(1).ok_or(PlanError::HeaderLimit)?;
                    let id = input.get(begin..offset).ok_or(PlanError::InvalidHeader)?;
                    if id.len().checked_add(2).is_none_or(|n| n > MAX_ID_BYTES) {
                        return Err(PlanError::HeaderLimit);
                    }
                    *input = input.get(end..).ok_or(PlanError::InvalidHeader)?;
                    return identity(id).map(Some);
                }
                '<' => return Err(PlanError::InvalidHeader),
                _ => {}
            }
        } else {
            match ch {
                '(' => comments = comments.checked_add(1).ok_or(PlanError::HeaderLimit)?,
                ')' => comments = comments.checked_sub(1).ok_or(PlanError::InvalidHeader)?,
                '\\' if comments > 0 => {
                    chars.next();
                }
                _ if comments > 0 => {}
                ' ' | '\t' => {}
                '<' => start = Some(offset.checked_add(1).ok_or(PlanError::HeaderLimit)?),
                _ => return Err(PlanError::InvalidHeader),
            }
        }
    }
    if comments != 0 || start.is_some() {
        return Err(PlanError::InvalidHeader);
    }
    *input = "";
    Ok(None)
}

#[derive(Default)]
struct Node {
    children: Vec<usize>,
    incoming: usize,
    depth: usize,
}

fn node(nodes: &mut [Node], index: usize) -> Result<&mut Node, PlanError> {
    nodes.get_mut(index).ok_or(PlanError::InconsistentTree)
}

// Kahn's algorithm checks even disconnected components and missing IDs.
// Depth is the longest path from any source, with the source at level zero.
fn check_paths(mut nodes: Vec<Node>) -> Result<(), PlanError> {
    let mut ready: Vec<_> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| (n.incoming == 0).then_some(i))
        .collect();
    let mut remaining = nodes.len();
    while let Some(index) = ready.pop() {
        remaining = remaining
            .checked_sub(1)
            .ok_or(PlanError::InconsistentTree)?;
        let parent = node(&mut nodes, index)?;
        let next = parent.depth.checked_add(1).ok_or(PlanError::DepthLimit)?;
        for child in std::mem::take(&mut parent.children) {
            if next >= MAX_THREAD_DEPTH {
                return Err(PlanError::DepthLimit);
            }
            let target = node(&mut nodes, child)?;
            target.depth = target.depth.max(next);
            target.incoming = target
                .incoming
                .checked_sub(1)
                .ok_or(PlanError::InconsistentTree)?;
            if target.incoming == 0 {
                ready.push(child);
            }
        }
    }
    if remaining != 0 {
        return Err(PlanError::Cycle);
    }
    Ok(())
}

// Validate and charge both lists even when References takes precedence.
// Only the first In-Reply-To ID can add an edge.
fn references<'a>(
    row: &Message<'a>,
    total: &mut usize,
    path: &mut Vec<Cow<'a, str>>,
) -> Result<(), PlanError> {
    path.clear();
    let mut refs = row.references;
    while let Some(id) = next_id(&mut refs)? {
        charge(total, 1, MAX_TOTAL_REFERENCES, PlanError::ReferenceLimit)?;
        // Reserve one level for the message itself.
        if path
            .len()
            .checked_add(1)
            .is_none_or(|n| n >= MAX_THREAD_DEPTH)
        {
            return Err(PlanError::DepthLimit);
        }
        path.push(id);
    }
    let mut reply = row.in_reply_to;
    while let Some(id) = next_id(&mut reply)? {
        charge(total, 1, MAX_TOTAL_REFERENCES, PlanError::ReferenceLimit)?;
        if path.is_empty() {
            path.push(id);
        }
    }
    Ok(())
}

fn check_graph(rows: &[&Message<'_>]) -> Result<(), PlanError> {
    let mut ids = HashMap::new();
    let mut nodes = Vec::with_capacity(rows.len());
    // Reserve all real nodes first. The lowest UID owns a duplicate ID.
    for (index, row) in rows.iter().enumerate() {
        let mut field = row.message_id;
        if let Some(id) = next_id(&mut field)? {
            if next_id(&mut field)?.is_some() {
                return Err(PlanError::InvalidHeader);
            }
            ids.entry(id).or_insert(index);
        }
        nodes.push(Node::default());
    }

    let mut total = 0;
    let mut path = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        references(row, &mut total, &mut path)?;
        let mut child = index;
        for id in path.drain(..).rev() {
            let parent = match ids.entry(id) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    if nodes.len() >= MAX_THREAD_NODES {
                        return Err(PlanError::NodeLimit);
                    }
                    let dummy = nodes.len();
                    nodes.push(Node::default());
                    *entry.insert(dummy)
                }
            };
            charge(
                &mut node(&mut nodes, child)?.incoming,
                1,
                MAX_TOTAL_REFERENCES,
                PlanError::ReferenceLimit,
            )?;
            node(&mut nodes, parent)?.children.push(child);
            child = parent;
        }
    }
    check_paths(nodes)
}

// A subjectless pass gives the actual pruned roots. With a grouping root,
// its first child supplies the subject. Count only nonempty equal bases,
// never descendants that already belong to the same reference thread.
fn subject_merges(rows: &[&Message<'_>], forest: &[ThreadNode]) -> Result<usize, PlanError> {
    let mut counts = HashMap::new();
    let mut merges = 0;
    let mut iter = forest.iter().peekable();
    while let Some(root) = iter.next() {
        if root.depth != 0 {
            continue;
        }
        let uid = root
            .uid
            .or_else(|| iter.peek().and_then(|child| child.uid))
            .ok_or(PlanError::InconsistentTree)?;
        let index = rows
            .binary_search_by_key(&uid, |row| row.uid)
            .map_err(|_| PlanError::InconsistentTree)?;
        let row = rows.get(index).ok_or(PlanError::InconsistentTree)?;
        let base = sort_thread::base_subject(row.subject);
        if base.is_empty() {
            continue;
        }
        let count = counts.entry(base.to_uppercase()).or_insert(0);
        charge(
            count,
            1,
            MAX_ROOTS_PER_SUBJECT,
            PlanError::SubjectMergeLimit,
        )?;
        if *count > 1 {
            charge(
                &mut merges,
                1,
                MAX_SUBJECT_MERGES,
                PlanError::SubjectMergeLimit,
            )?;
        }
    }
    Ok(merges)
}

/// Reject the entire snapshot on any scope, graph or budget error. The RFC
/// projection also enforces node and depth limits after subject grouping.
pub fn plan_thread_references(
    scope: Scope,
    messages: &[ScopedMessage<'_>],
) -> Result<Plan, PlanError> {
    if scope.tenant_id <= 0 || scope.mailbox_id <= 0 || scope.folder_id <= 0 {
        return Err(PlanError::InvalidScope);
    }
    if messages.len() > MAX_THREAD_NODES {
        return Err(PlanError::NodeLimit);
    }
    if messages.iter().any(|row| row.scope != scope) {
        return Err(PlanError::ScopeMismatch);
    }
    check_headers(messages)?;
    let mut rows: Vec<_> = messages.iter().map(|row| &row.message).collect();
    rows.sort_unstable_by_key(|row| row.uid);
    let mut previous = 0;
    for row in &rows {
        if row.uid <= previous {
            return Err(PlanError::InvalidUid);
        }
        previous = row.uid;
    }
    check_graph(&rows)?;
    let mut projection: Vec<_> = rows
        .iter()
        .map(|row| Message {
            subject: "",
            ..**row
        })
        .collect();
    let mut nodes = sort_thread::thread_references(&projection)?;
    let subject_merges = subject_merges(&rows, &nodes)?;
    if subject_merges != 0 {
        for (message, row) in projection.iter_mut().zip(rows) {
            message.subject = row.subject;
        }
        nodes = sort_thread::thread_references(&projection)?;
    }
    Ok(Plan {
        scope,
        nodes,
        subject_merges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SELECTED: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 11,
        folder_id: 3,
    };

    fn mail<'a>(
        uid: u32,
        message_id: &'a str,
        references: &'a str,
        subject: &'a str,
    ) -> ScopedMessage<'a> {
        ScopedMessage {
            scope: SELECTED,
            message: Message {
                uid,
                message_id,
                references,
                subject,
                ..Message::default()
            },
        }
    }

    fn plan(rows: &[ScopedMessage<'_>]) -> Result<Plan, PlanError> {
        plan_thread_references(SELECTED, rows)
    }

    fn tree(plan: &Plan) -> Vec<(Option<u32>, usize)> {
        plan.nodes
            .iter()
            .map(|node| (node.uid, node.depth))
            .collect()
    }

    #[test]
    fn scope_is_required_even_for_empty_results_and_checked_before_headers() {
        assert!(plan(&[]).unwrap().nodes.is_empty());
        for invalid in [
            Scope {
                tenant_id: 0,
                ..SELECTED
            },
            Scope {
                mailbox_id: -1,
                ..SELECTED
            },
            Scope {
                folder_id: 0,
                ..SELECTED
            },
        ] {
            assert_eq!(
                plan_thread_references(invalid, &[]),
                Err(PlanError::InvalidScope)
            );
        }
        for other in [
            Scope {
                tenant_id: 8,
                ..SELECTED
            },
            Scope {
                mailbox_id: 12,
                ..SELECTED
            },
            Scope {
                folder_id: 4,
                ..SELECTED
            },
        ] {
            let mut foreign = mail(1, "<invalid>", "", "");
            foreign.scope = other;
            assert_eq!(
                plan(&[mail(1, "<a@x>", "", ""), foreign]),
                Err(PlanError::ScopeMismatch)
            );
        }
    }

    #[test]
    fn zero_and_duplicate_membership_uids_are_refused() {
        let row = mail(u32::MAX, "", "", "");
        assert_eq!(plan(&[row, row]), Err(PlanError::InvalidUid));
        assert_eq!(plan(&[mail(0, "", "", "")]), Err(PlanError::InvalidUid));
    }

    #[test]
    fn reference_precedence_duplicate_ids_and_uid_ties_are_permutation_invariant() {
        let mut rows = [
            mail(8, "<dup@x>", "", ""),
            mail(4, "<c@x>", "<dup@x><b@x>", ""),
            mail(3, "<b@x>", "(ignored (<b@x>))", ""),
            mail(1, r#"<"d\up"@x>"#, "", ""),
            mail(2, "", "<dup@x>", ""),
            mail(u32::MAX, "", "<DUP@x>", ""),
        ];
        rows[1].message.in_reply_to = "<c@x>";
        rows[2].message.in_reply_to = "<dup@x> <b@x>";
        rows[5].message.date = Some(-1);
        let result = plan(&rows).unwrap();
        assert_eq!(result.scope, SELECTED);
        assert_eq!(
            tree(&result),
            [
                (Some(u32::MAX), 0),
                (Some(1), 0),
                (Some(2), 1),
                (Some(3), 1),
                (Some(4), 2),
                (Some(8), 0),
            ]
        );
        rows.reverse();
        assert_eq!(plan(&rows).unwrap(), result);
    }

    #[test]
    fn refuses_self_indirect_repeated_and_competing_inferred_cycles() {
        let mut reply = mail(1, "<a@x>", "", "");
        reply.message.in_reply_to = r#"<"a"@x>"#;
        assert_eq!(plan(&[reply]), Err(PlanError::Cycle));
        for refs in ["<a@x>", "<z@x><z@x>", "<z@x><y@x><z@x>"] {
            assert_eq!(plan(&[mail(1, "<a@x>", refs, "")]), Err(PlanError::Cycle));
        }
        let rows = [
            mail(1, "<a@x>", "<b@x>", ""),
            mail(2, "<b@x>", "<c@x>", ""),
            mail(3, "<c@x>", "<a@x>", ""),
            mail(4, "", "", ""),
        ];
        assert_eq!(plan(&rows), Err(PlanError::Cycle));
        // The inferred b -> a would be discarded by parent selection.
        let rows = [
            mail(1, "<a@x>", "<other@x>", ""),
            mail(2, "<b@x>", "<a@x>", ""),
            mail(3, "", "<b@x><a@x>", ""),
        ];
        assert_eq!(plan(&rows), Err(PlanError::Cycle));
    }

    #[test]
    fn valid_quoted_delimiters_and_parallel_inferences_are_not_cycles() {
        let refs = r#"(skip <a@x>) <"a>b"@x> <a@[x@y]>"#;
        let rows = [
            mail(1, r#"<"a>b"@x>"#, "", ""),
            mail(2, "", refs, ""),
            mail(3, "", refs, ""),
        ];
        assert_eq!(
            tree(&plan(&rows).unwrap()),
            [(Some(1), 0), (Some(2), 1), (Some(3), 1)]
        );
    }

    #[test]
    fn malformed_fields_do_not_yield_partial_plans() {
        for refs in [
            "<a@x> trailing",
            "<a@x> (",
            ")",
            "<a@x",
            "<a..b@x>",
            "<a@>",
            "<a@x>\r\n<b@x>",
            "<a@\0x>",
            "<a@[]>",
            r#"<"a@x>"#,
            "<é@x>",
        ] {
            assert_eq!(
                plan(&[mail(1, "", refs, "")]),
                Err(PlanError::InvalidHeader)
            );
        }
        assert_eq!(
            plan(&[mail(1, "<a@x><b@x>", "", "")]),
            Err(PlanError::InvalidHeader)
        );
        assert_eq!(
            plan(&[mail(1, "", "", "bad\nheader")]),
            Err(PlanError::InvalidHeader)
        );
    }

    #[test]
    fn both_a_single_header_and_a_path_across_rows_are_depth_bounded() {
        let ids: Vec<_> = (0..=MAX_THREAD_DEPTH).map(|i| format!("<{i}@x>")).collect();
        let refs = ids
            .iter()
            .take(MAX_THREAD_DEPTH - 1)
            .cloned()
            .collect::<String>();
        assert_eq!(plan(&[mail(1, "", &refs, "")]).unwrap().nodes.len(), 1);
        let too_deep = refs + "<end@x>";
        assert_eq!(
            plan(&[mail(1, "", &too_deep, "")]),
            Err(PlanError::DepthLimit)
        );

        // Insert ancestors last, then add one level via a subject merge.
        let mut rows: Vec<_> = (1u32..)
            .zip(ids.windows(2))
            .map(|(uid, pair)| mail(uid, &pair[0], &pair[1], ""))
            .collect();
        assert_eq!(plan(&rows), Err(PlanError::DepthLimit));
        rows.last_mut().unwrap().message.references = "";
        assert_eq!(
            plan(&rows).unwrap().nodes.last().unwrap().depth,
            MAX_THREAD_DEPTH - 1
        );
        rows.last_mut().unwrap().message.subject = "Re: topic";
        rows.push(mail(u32::MAX, "", "", "Topic"));
        assert_eq!(plan(&rows), Err(PlanError::DepthLimit));
    }

    #[test]
    fn node_budget_includes_anonymous_messages_missing_ancestors_and_subject_groups() {
        let mut rows: Vec<_> = (1u32..)
            .take(MAX_THREAD_NODES)
            .map(|uid| mail(uid, "", "", ""))
            .collect();
        rows[0].message.references = "<missing@x>";
        assert_eq!(plan(&rows), Err(PlanError::NodeLimit));
        rows[0].message.references = "";
        rows[0].message.subject = "topic";
        rows[1].message.subject = "Topic";
        assert_eq!(plan(&rows), Err(PlanError::NodeLimit));
        rows.push(mail(u32::MAX, "", "", ""));
        assert_eq!(plan(&rows), Err(PlanError::NodeLimit));
    }

    #[test]
    fn header_and_aggregate_budgets_fail_before_projection() {
        let subject = "x".repeat(MAX_SUBJECT_BYTES);
        let row = mail(1, "", "", &subject);
        assert!(plan(&[row]).is_ok());
        assert_eq!(
            plan(&vec![row; MAX_TOTAL_HEADER_BYTES / MAX_SUBJECT_BYTES + 1]),
            Err(PlanError::HeaderLimit)
        );
        let long_subject = subject + "x";
        let long_id = format!("<{}@x>", "a".repeat(MAX_ID_BYTES));
        let long_refs = " ".repeat(MAX_REFERENCE_HEADER_BYTES + 1);
        for row in [
            mail(1, "", "", &long_subject),
            mail(1, "", &long_id, ""),
            mail(1, "", &long_refs, ""),
        ] {
            assert_eq!(plan(&[row]), Err(PlanError::HeaderLimit));
        }
        let refs = (0..128).map(|i| format!("<{i}@x>")).collect::<String>();
        let mut rows: Vec<_> = (1u32..)
            .take(MAX_TOTAL_REFERENCES / 128)
            .map(|uid| mail(uid, "", &refs, ""))
            .collect();
        rows.last_mut().unwrap().message.in_reply_to = "<ignored@x>";
        assert_eq!(plan(&rows), Err(PlanError::ReferenceLimit));
    }

    #[test]
    fn merges_use_pruned_root_representatives_and_decoded_base_subjects() {
        let rows = [
            mail(1, "", "<absent@x>", "Re: =?UTF-8?Q?caf=C3=A9?="),
            mail(2, "", "<absent@x>", "different"),
            mail(3, "", "", "CAFÉ"),
            mail(4, "", "", "Re:"),
            mail(5, "", "", ""),
        ];
        let result = plan(&rows).unwrap();
        assert_eq!(result.subject_merges, 1);
        assert_eq!(
            tree(&result),
            [
                (None, 0),
                (Some(1), 1),
                (Some(2), 1),
                (Some(3), 1),
                (Some(4), 0),
                (Some(5), 0)
            ]
        );
    }

    #[test]
    fn merge_limits_count_independent_roots_per_subject_and_across_subjects() {
        let mut rows: Vec<_> = (1u32..)
            .take(MAX_ROOTS_PER_SUBJECT)
            .map(|uid| mail(uid, "", "", "topic"))
            .collect();
        rows[0].message.message_id = "<a@x>";
        rows.push(mail(u32::MAX, "", "<a@x>", "Re: topic"));
        assert_eq!(
            plan(&rows).unwrap().subject_merges,
            MAX_ROOTS_PER_SUBJECT - 1
        );
        rows.last_mut().unwrap().message.references = "";
        assert_eq!(plan(&rows), Err(PlanError::SubjectMergeLimit));

        let keys: Vec<_> = (0..=MAX_SUBJECT_MERGES).map(|i| i.to_string()).collect();
        let mut pairs: Vec<_> = (1u32..)
            .zip(keys.iter().flat_map(|s| [s, s]))
            .map(|(uid, key)| mail(uid, "", "", key))
            .collect();
        assert_eq!(plan(&pairs), Err(PlanError::SubjectMergeLimit));
        pairs.pop();
        assert_eq!(plan(&pairs).unwrap().subject_merges, MAX_SUBJECT_MERGES);
    }

    #[test]
    fn debug_omits_headers_on_success_and_refusal() {
        let row = mail(1, "<private@x>", "", "Re: confidential");
        let mut cycle = row;
        cycle.message.references = "<private@x>";
        let ok = plan(&[row]).unwrap();
        let err = plan(&[cycle]).unwrap_err();
        for text in [
            format!("{row:?}"),
            format!("{cycle:#?}"),
            format!("{ok:?}"),
            format!("{err:#?}"),
        ] {
            assert!(!text.contains("confidential"));
            assert!(!text.contains("private"));
        }
    }
}
