//! RFC 5256 projections for an already selected, authorized search result.
//! No command parsing, session changes or mailbox reads.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::HashMap;

/// Membership UID, UTC timestamps in the same units, octet size, and header
/// values. Supply only the first addr-spec for each address field, and the
/// unfolded Message-ID, References and In-Reply-To fields with angle brackets.
/// An absent or unusable sent date falls back to INTERNALDATE.
#[derive(Clone, Copy, Debug, Default)]
pub struct Message<'a> {
    pub uid: u32,
    pub arrival: i64,
    pub date: Option<i64>,
    pub size: u64,
    pub from: &'a str,
    pub to: &'a str,
    pub cc: &'a str,
    pub subject: &'a str,
    pub message_id: &'a str,
    pub references: &'a str,
    pub in_reply_to: &'a str,
}

impl Message<'_> {
    fn sent(&self) -> i64 {
        self.date.unwrap_or(self.arrival)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SortKey {
    Arrival,
    Date,
    From,
    Subject,
    Size,
    To,
    Cc,
}

/// REVERSE applies to this key alone, never to the implicit UID tie-break.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SortCriterion {
    pub key: SortKey,
    pub reverse: bool,
}

fn mailbox(address: &str) -> String {
    let local = address.rsplit_once('@').map_or(address, |(name, _)| name);
    local.to_uppercase()
}

struct SortRow<'a> {
    message: &'a Message<'a>,
    from: Option<String>,
    to: Option<String>,
    cc: Option<String>,
    subject: Option<String>,
}

/// Return matching UIDs in the order of the requested keys, most significant
/// first. An empty key list yields mailbox order. Input UIDs must be unique.
pub fn sort_messages(messages: &[Message<'_>], criteria: &[SortCriterion]) -> Vec<u32> {
    use SortKey::*;

    let needs = |key| criteria.iter().any(|criterion| criterion.key == key);
    // Transform text once per row and only for requested keys.
    let (from, to, cc, subject) = (needs(From), needs(To), needs(Cc), needs(Subject));
    let mut rows: Vec<_> = messages
        .iter()
        .map(|m| SortRow {
            message: m,
            from: from.then(|| mailbox(m.from)),
            to: to.then(|| mailbox(m.to)),
            cc: cc.then(|| mailbox(m.cc)),
            subject: subject.then(|| base_subject(m.subject).to_uppercase()),
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        for criterion in criteria {
            let order = match criterion.key {
                Arrival => a.message.arrival.cmp(&b.message.arrival),
                Date => a.message.sent().cmp(&b.message.sent()),
                From => a.from.cmp(&b.from),
                To => a.to.cmp(&b.to),
                Cc => a.cc.cmp(&b.cc),
                Subject => a.subject.cmp(&b.subject),
                Size => a.message.size.cmp(&b.message.size),
            };
            if !order.is_eq() {
                return if criterion.reverse {
                    order.reverse()
                } else {
                    order
                };
            }
        }
        a.message.uid.cmp(&b.message.uid)
    });
    rows.into_iter().map(|row| row.message.uid).collect()
}

// Match the MIME reader's supported charsets. RFC 2047 words can also
// occur next to literal text or other encoded words in a stored subject.
fn decoded_word(word: &str) -> Option<String> {
    if word.len() > 75 || !word.is_ascii() {
        return None;
    }
    let body = word.strip_prefix("=?")?.strip_suffix("?=")?;
    let (charset, rest) = body.split_once('?')?;
    let (encoding, text) = rest.split_once('?')?;
    if text.is_empty() || text.contains('?') {
        return None;
    }
    let bytes = if encoding.eq_ignore_ascii_case("B") {
        STANDARD.decode(text).ok()?
    } else if encoding.eq_ignore_ascii_case("Q") {
        let mut bytes = Vec::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            bytes.push(match c {
                '_' => b' ',
                '=' => {
                    let high = chars.next()?.to_digit(16)?;
                    let low = chars.next()?.to_digit(16)?;
                    u8::try_from((high << 4) | low).ok()?
                }
                _ => u8::try_from(c).ok()?,
            });
        }
        bytes
    } else {
        return None;
    };
    if charset.eq_ignore_ascii_case("ISO-8859-1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else if charset.eq_ignore_ascii_case("UTF-8")
        || (charset.eq_ignore_ascii_case("US-ASCII") && bytes.is_ascii())
    {
        String::from_utf8(bytes).ok()
    } else {
        None
    }
}

fn unfold(subject: &str) -> String {
    let mut result = String::new();
    let mut previous_encoded = false;
    let mut space = false;
    for word in subject
        .split([' ', '\t', '\r', '\n'])
        .filter(|s| !s.is_empty())
    {
        let decoded = decoded_word(word);
        // Ignore the separator between encoded words, preserving any
        // whitespace encoded inside them.
        space |= !previous_encoded || decoded.is_none();
        previous_encoded = decoded.is_some();
        for ch in decoded.as_deref().unwrap_or(word).chars() {
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                space = true;
                continue;
            }
            if space && !result.is_empty() {
                result.push(' ');
            }
            space = false;
            result.push(ch);
        }
    }
    result
}

fn prefix<'a>(text: &'a str, token: &str) -> Option<&'a str> {
    if text.get(..token.len())?.eq_ignore_ascii_case(token) {
        text.get(token.len()..)
    } else {
        None
    }
}

// A subj-blob cannot contain another bracket.
fn after_blob(text: &str) -> Option<&str> {
    let body = text.strip_prefix('[')?;
    let end = body.find(['[', ']', '\0'])?;
    Some(body.get(end..)?.strip_prefix(']')?.trim_start_matches(' '))
}

fn after_refwd(text: &str) -> Option<&str> {
    let rest = ["re", "fwd", "fw"]
        .into_iter()
        .find_map(|token| prefix(text, token))?
        .trim_start_matches(' ');
    after_blob(rest).unwrap_or(rest).strip_prefix(':')
}

/// Each successful step consumes at least one token. At the limit the
/// remaining subject is retained, so long inputs never collapse to a sentinel.
pub const MAX_SUBJECT_STEPS: usize = 256;

fn subject_parts(subject: &str) -> (String, bool) {
    let unfolded = unfold(subject);
    let mut text = unfolded.as_str();
    let mut reply = false;
    for _ in 0..MAX_SUBJECT_STEPS {
        text = text.trim_matches(' ');
        if let Some((before, trailer)) = text
            .len()
            .checked_sub(5)
            .and_then(|n| text.split_at_checked(n))
        {
            if trailer.eq_ignore_ascii_case("(fwd)") {
                text = before;
                reply = true;
                continue;
            }
        }
        // Consuming blobs one at a time also handles *subj-blob subj-refwd.
        if let Some(rest) = after_refwd(text) {
            text = rest;
            reply = true;
        } else if let Some(rest) = after_blob(text).filter(|rest| !rest.is_empty()) {
            text = rest;
        } else if let Some(inner) = prefix(text, "[fwd:").and_then(|s| s.strip_suffix(']')) {
            text = inner;
            reply = true;
        } else {
            break;
        }
    }
    (text.trim_matches(' ').to_owned(), reply)
}

/// RFC 5256 section 2.1, preserving the base's spelling and case.
pub fn base_subject(subject: &str) -> String {
    subject_parts(subject).0
}

/// Includes placeholders for missing references and subject-group roots.
pub const MAX_THREAD_NODES: usize = 65_536;
/// Number of levels, including the root, in a reference path or final thread.
pub const MAX_THREAD_DEPTH: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadError {
    InvalidUid,
    NodeLimit,
    DepthLimit,
    InconsistentTree,
}

/// Preorder forest. Each depth-zero item starts a thread. A node's children
/// follow at the next depth, ending when depth returns to this level or less.
/// Only a root grouping multiple messages can have no UID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadNode {
    pub uid: Option<u32>,
    pub depth: usize,
}

fn dot_atom(text: &str) -> bool {
    text.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
    })
}

// IDs compare case-sensitively. Remove syntactic quotes and quoted-pairs
// so <"abc"@example.org> and <abc@example.org> name the same container.
fn normalized_id(id: &str) -> Option<String> {
    let (local, domain) = if id.ends_with(']') {
        let (local, _) = id.rsplit_once("@[")?;
        (local, id.strip_prefix(local)?.strip_prefix('@')?)
    } else {
        id.rsplit_once('@')?
    };
    let literal = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    if !dot_atom(domain)
        && !literal.is_some_and(|s| {
            s.bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'[' | b']' | b'\\'))
        })
    {
        return None;
    }
    if dot_atom(local) {
        return Some(id.to_owned());
    }
    let mut chars = local.strip_prefix('"')?.strip_suffix('"')?.chars();
    let mut value = String::new();
    while let Some(c) = chars.next() {
        let c = match c {
            '\\' => chars.next()?,
            '"' => return None,
            _ => c,
        };
        if !c.is_ascii_graphic() && !matches!(c, ' ' | '\t') {
            return None;
        }
        value.push(c);
    }
    value.push('@');
    value.push_str(domain);
    Some(value)
}

fn message_ids(header: &str) -> impl Iterator<Item = String> + '_ {
    let mut chars = header.char_indices();
    std::iter::from_fn(move || {
        let mut start = None;
        let mut comments = 0usize;
        let mut delimiter = None;
        while let Some((offset, ch)) = chars.next() {
            if let Some(end) = delimiter {
                if ch == '\\' {
                    chars.next();
                } else if ch == end {
                    delimiter = None;
                }
                continue;
            }
            // Ignore angle brackets inside comments and quoted strings.
            match ch {
                '(' if start.is_none() => comments = comments.checked_add(1)?,
                ')' if comments > 0 => comments = comments.checked_sub(1)?,
                '\\' if comments > 0 => {
                    chars.next();
                }
                _ if comments > 0 => {}
                '"' => delimiter = Some('"'),
                '[' if start.is_some() => delimiter = Some(']'),
                '<' => start = offset.checked_add(1),
                '>' => {
                    if let Some(begin) = start.take() {
                        if let Some(id) = normalized_id(header.get(begin..offset)?) {
                            return Some(id);
                        }
                    }
                }
                _ => {}
            }
        }
        None
    })
}

type Parent = Option<usize>;

fn parent_of(parents: &[Parent], node: usize) -> Result<Parent, ThreadError> {
    parents
        .get(node)
        .copied()
        .ok_or(ThreadError::InconsistentTree)
}

// The graph starts empty. Only this operation adds edges, and it rejects
// every edge whose proposed parent already descends from its child.
fn link(parents: &mut [Parent], parent: usize, child: usize) -> Result<(), ThreadError> {
    let mut ancestor = parent;
    for _ in 1..MAX_THREAD_DEPTH {
        if ancestor == child {
            return Ok(());
        }
        match parent_of(parents, ancestor)? {
            Some(next) => ancestor = next,
            None => {
                *parents
                    .get_mut(child)
                    .ok_or(ThreadError::InconsistentTree)? = Some(parent);
                return Ok(());
            }
        }
    }
    Err(ThreadError::DepthLimit)
}

fn reference_links(rows: &[&Message<'_>]) -> Result<Vec<Parent>, ThreadError> {
    let mut ids = HashMap::new();
    // Real containers come first. The lowest UID owns a duplicate ID. All
    // other duplicates and invalid IDs keep their own anonymous containers.
    for (index, row) in rows.iter().enumerate() {
        if let Some(id) = message_ids(row.message_id).next() {
            ids.entry(id).or_insert(index);
        }
    }
    let mut parents = vec![None; rows.len()];
    for (index, row) in rows.iter().enumerate() {
        let mut refs = message_ids(row.references).peekable();
        let fallback = if refs.peek().is_none() {
            message_ids(row.in_reply_to).next()
        } else {
            None
        };
        let mut previous = None;
        for id in refs.chain(fallback) {
            let current = match ids.entry(id) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    if parents.len() >= MAX_THREAD_NODES {
                        return Err(ThreadError::NodeLimit);
                    }
                    let dummy = parents.len();
                    parents.push(None);
                    *entry.insert(dummy)
                }
            };
            // An inferred reference chain cannot replace an existing link.
            if let Some(parent) = previous {
                if parent_of(&parents, current)?.is_none() {
                    link(&mut parents, parent, current)?;
                }
            }
            previous = Some(current);
        }
        if let Some(last) = previous {
            // The message's own last reference takes precedence over inference.
            *parents
                .get_mut(index)
                .ok_or(ThreadError::InconsistentTree)? = None;
            link(&mut parents, last, index)?;
        }
    }
    Ok(parents)
}

struct Forest<'a> {
    rows: Vec<&'a Message<'a>>,
    children: Vec<Vec<usize>>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum RootKind {
    Reply,
    Original,
    Dummy,
}

fn sent_order(row: &Message<'_>) -> (i64, u32) {
    (row.sent(), row.uid)
}

impl<'a> Forest<'a> {
    fn children_mut(&mut self, index: usize) -> Result<&mut Vec<usize>, ThreadError> {
        self.children
            .get_mut(index)
            .ok_or(ThreadError::InconsistentTree)
    }

    // Only real children survive pruning. Skip each interior dummy, then
    // promote a sole surviving child of a dummy root. Empty dummies vanish.
    fn prune(&mut self, parents: &[Parent]) -> Result<Vec<usize>, ThreadError> {
        let mut roots = Vec::new();
        for index in 0..self.rows.len() {
            // Linking a new ancestor can deepen an existing subtree. Check
            // the finished path even when pruning will shorten it.
            let mut ancestor = parent_of(parents, index)?;
            let mut parent = None;
            for _ in 1..MAX_THREAD_DEPTH {
                let Some(node) = ancestor else {
                    break;
                };
                ancestor = parent_of(parents, node)?;
                if parent.is_none() && (node < self.rows.len() || ancestor.is_none()) {
                    parent = Some(node);
                }
            }
            if ancestor.is_some() {
                return Err(ThreadError::DepthLimit);
            }
            if let Some(p) = parent {
                self.children_mut(p)?.push(index);
            } else {
                roots.push(index);
            }
        }
        for (index, children) in self.children.iter_mut().enumerate().skip(self.rows.len()) {
            match children.as_slice() {
                [] => {}
                [only] => {
                    roots.push(*only);
                    children.clear();
                }
                _ => roots.push(index),
            }
        }
        self.sort_threads(&mut roots);
        Ok(roots)
    }

    fn representative(&self, root: usize) -> Option<&Message<'a>> {
        self.rows.get(root).copied().or_else(|| {
            let first = self.children.get(root)?.first()?;
            self.rows.get(*first).copied()
        })
    }

    fn sort_threads(&mut self, roots: &mut [usize]) {
        for children in &mut self.children {
            children.sort_unstable_by_key(|i| self.rows.get(*i).map(|row| sent_order(row)));
        }
        roots.sort_unstable_by_key(|i| self.representative(*i).map(sent_order));
    }

    // REFERENCES step 5. Select the preferred root before merging anything,
    // so a later original beats an earlier reply.
    fn merge_subjects(&mut self, roots: Vec<usize>) -> Result<Vec<usize>, ThreadError> {
        let mut preferred = HashMap::new();
        let mut groups = Vec::new();
        let mut merged = Vec::new();
        for root in roots {
            let row = self
                .representative(root)
                .ok_or(ThreadError::InconsistentTree)?;
            let (base, reply) = subject_parts(row.subject);
            if base.is_empty() {
                merged.push(root);
                continue;
            }
            let key = base.to_uppercase();
            let kind = if root >= self.rows.len() {
                RootKind::Dummy
            } else if reply {
                RootKind::Reply
            } else {
                RootKind::Original
            };
            let choice = preferred.entry(key.clone()).or_insert((root, kind));
            if kind > choice.1 {
                *choice = (root, kind);
            }
            groups.push((root, key, kind));
        }
        for (root, key, kind) in groups {
            let (target, target_kind) = preferred
                .get_mut(&key)
                .ok_or(ThreadError::InconsistentTree)?;
            if *target == root {
                continue;
            }
            if kind == RootKind::Dummy {
                let children = std::mem::take(self.children_mut(root)?);
                self.children_mut(*target)?.extend(children);
            } else if *target_kind == RootKind::Dummy || kind < *target_kind {
                self.children_mut(*target)?.push(root);
            } else {
                if self.children.len() >= MAX_THREAD_NODES {
                    return Err(ThreadError::NodeLimit);
                }
                let dummy = self.children.len();
                self.children.push(vec![*target, root]);
                *target = dummy;
                *target_kind = RootKind::Dummy;
            }
        }
        merged.extend(preferred.into_values().map(|(root, _)| root));
        self.sort_threads(&mut merged);
        Ok(merged)
    }

    fn flatten(&self, roots: Vec<usize>) -> Result<Vec<ThreadNode>, ThreadError> {
        let mut pending: Vec<_> = roots.into_iter().rev().map(|root| (root, 0usize)).collect();
        let mut output = Vec::with_capacity(self.rows.len());
        while let Some((index, depth)) = pending.pop() {
            if depth >= MAX_THREAD_DEPTH {
                return Err(ThreadError::DepthLimit);
            }
            let uid = self.rows.get(index).map(|row| row.uid);
            output.push(ThreadNode { uid, depth });
            let children = self
                .children
                .get(index)
                .ok_or(ThreadError::InconsistentTree)?;
            let next = depth.checked_add(1).ok_or(ThreadError::DepthLimit)?;
            pending.extend(children.iter().rev().map(|child| (*child, next)));
        }
        Ok(output)
    }
}

/// Build THREAD=REFERENCES in sent-date order, resolving ties by ascending
/// membership UID. A limit violation rejects the whole result. Construction,
/// traversal and drop all use flat storage, independent of reference depth.
pub fn thread_references(messages: &[Message<'_>]) -> Result<Vec<ThreadNode>, ThreadError> {
    if messages.len() > MAX_THREAD_NODES {
        return Err(ThreadError::NodeLimit);
    }
    let mut rows: Vec<_> = messages.iter().collect();
    rows.sort_unstable_by_key(|row| row.uid);
    let mut previous = 0;
    for row in &rows {
        if row.uid <= previous {
            return Err(ThreadError::InvalidUid);
        }
        previous = row.uid;
    }
    let parents = reference_links(&rows)?;
    let mut forest = Forest {
        rows,
        children: vec![Vec::new(); parents.len()],
    };
    let roots = forest.prune(&parents)?;
    let roots = forest.merge_subjects(roots)?;
    forest.flatten(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_subject_follows_leader_blob_trailer_and_wrapper_order() {
        for (subject, expected) in [
            ("", ""),
            (
                " \t Re[3]: [list] Fw: FWD :\tHello\r\n  World (fwd) (FWD)",
                "Hello World",
            ),
            (
                "[list][tag] Re [n] : [Fwd: Re: [FWD: Topic (fwd)]]",
                "Topic",
            ),
            ("[tag] [only]  ", "[only]"),
            ("[tag] Re:", ""),
            ("[Fwd:]", ""),
            ("[fwd: Topic] and more", "and more"),
            ("[unclosed Re: hello", "[unclosed Re: hello"),
            ("[outer[inner]] Re: test", "[outer[inner]] Re: test"),
            ("Re(2): text", "Re(2): text"),
            ("Fwdness: foo", "Fwdness: foo"),
            ("📬 Re: mail (Fw)", "📬 Re: mail (Fw)"),
            ("Re: 你好 (fwd)", "你好"),
        ] {
            assert_eq!(base_subject(subject), expected, "{subject}");
        }
    }

    #[test]
    fn encoded_words_are_decoded_before_stripping() {
        assert_eq!(
            base_subject("=?us-ascii?B?UmU6?= \r\n =?ISO-8859-1?Q?_Caf=E9?= plan"),
            "Café plan"
        );
        assert_eq!(base_subject("Fwd: =?UTF-8?Q?=E2=98=83__days?="), "☃ days");
        for bad in ["=?utf-8?Q?bad=Z?=", "=?utf-8?B?%%%?=", "=?unknown?Q?Re:?="] {
            assert_eq!(base_subject(bad), bad);
        }
    }

    #[test]
    fn subject_budget_preserves_unconsumed_text() {
        let long = "Re:".repeat(MAX_SUBJECT_STEPS + 1) + "Topic";
        assert_eq!(base_subject(&long), "Re:Topic");
        let wrappers = "[fwd:".repeat(MAX_SUBJECT_STEPS) + "Topic" + &"]".repeat(MAX_SUBJECT_STEPS);
        assert_eq!(base_subject(&wrappers), "Topic");
    }

    fn message(uid: u32) -> Message<'static> {
        Message {
            uid,
            ..Message::default()
        }
    }

    #[test]
    fn every_sort_key_uses_its_own_semantics() {
        use SortKey::*;
        let rows = [
            Message {
                arrival: -5,
                date: Some(9),
                size: 12,
                from: "Ann@z",
                to: "b@z",
                cc: "a@z",
                subject: "Re: [list] Apple",
                ..message(3)
            },
            Message {
                arrival: 1,
                date: Some(-1),
                size: 3,
                from: "ann@a",
                to: "C@a",
                cc: "",
                subject: "Zoo",
                ..message(2)
            },
            Message {
                arrival: 4,
                size: u64::MAX,
                from: "bob@x",
                to: "a@z",
                cc: "A@a",
                subject: "apple",
                ..message(1)
            },
        ];
        for (key, expected) in [
            (Arrival, [3, 2, 1]),
            (Date, [2, 1, 3]),
            (Size, [2, 3, 1]),
            (From, [2, 3, 1]),
            (To, [1, 3, 2]),
            (Cc, [2, 1, 3]),
            (Subject, [1, 3, 2]),
        ] {
            assert_eq!(
                sort_messages(
                    &rows,
                    &[SortCriterion {
                        key,
                        reverse: false
                    }]
                ),
                expected,
                "{key:?}"
            );
        }
        assert_eq!(sort_messages(&rows, &[]), [1, 2, 3]);
        assert_eq!(
            sort_messages(
                &rows,
                &[SortCriterion {
                    key: Subject,
                    reverse: true
                }]
            ),
            [2, 1, 3]
        );
    }

    #[test]
    fn reverse_does_not_leak_into_next_key_or_uid() {
        let rows = [
            Message {
                size: 2,
                arrival: 1,
                ..message(9)
            },
            Message {
                size: 2,
                arrival: 1,
                ..message(4)
            },
            Message {
                size: 2,
                arrival: 2,
                ..message(2)
            },
            message(1),
        ];
        let keys = [
            SortCriterion {
                key: SortKey::Size,
                reverse: true,
            },
            SortCriterion {
                key: SortKey::Arrival,
                reverse: false,
            },
        ];
        assert_eq!(sort_messages(&rows, &keys), [4, 9, 2, 1]);
    }

    fn mail<'a>(uid: u32, message_id: &'a str, references: &'a str) -> Message<'a> {
        Message {
            message_id,
            references,
            ..message(uid)
        }
    }

    // Zero represents a grouping dummy in expected preorder only.
    fn tree(rows: &[Message<'_>]) -> Vec<(u32, usize)> {
        thread_references(rows)
            .unwrap()
            .into_iter()
            .map(|node| (node.uid.unwrap_or_default(), node.depth))
            .collect()
    }

    #[test]
    fn references_win_then_first_valid_in_reply_to_and_lowest_duplicate_uid() {
        let mut rows = [
            mail(5, "<a@x>", ""),
            mail(1, "<a@x>", ""),
            Message {
                in_reply_to: "<a@x>",
                ..mail(3, "<c@x>", "<b@x>")
            },
            Message {
                in_reply_to: "text <bad> <\"a\"@x> <c@x>",
                ..mail(2, "<b@x>", "<@x>")
            },
            mail(4, "", "<A@x>"),
            mail(6, "invalid", "<c@x>"),
        ];
        let expected = [(1, 0), (2, 1), (3, 2), (6, 3), (4, 0), (5, 0)];
        assert_eq!(tree(&rows), expected);
        rows.reverse();
        assert_eq!(tree(&rows), expected);
    }

    #[test]
    fn message_ids_ignore_comments_and_respect_quoted_delimiters() {
        let ids: Vec<_> = message_ids(
            r#"(nested (<ignored@x>)) "<also-ignored@x>" <"a>b"@x> <a@[x@y]> <bad..id@x> <ok@x>"#,
        )
        .collect();
        assert_eq!(ids, ["a>b@x", "a@[x@y]", "ok@x"]);
    }

    #[test]
    fn cycles_self_references_and_repeated_ids_keep_every_uid_once() {
        let rows = [
            mail(1, "<a@x>", "<b@x>"),
            mail(2, "<b@x>", "<c@x>"),
            mail(3, "<c@x>", "<a@x>"),
            mail(4, "<d@x>", "<d@x>"),
            mail(5, "<e@x>", "<a@x><a@x><c@x><b@x>"),
        ];
        assert_eq!(tree(&rows), [(3, 0), (2, 1), (1, 2), (5, 2), (4, 0)]);
    }

    #[test]
    fn direct_parent_replaces_inference_but_later_inference_cannot_override_it() {
        let rows = [
            mail(1, "", "<a@x> <b@x>"),
            mail(2, "<b@x>", "<c@x>"),
            mail(3, "<a@x>", ""),
            mail(4, "<c@x>", ""),
            mail(5, "", "<a@x> <b@x>"),
        ];
        assert_eq!(tree(&rows), [(3, 0), (4, 0), (2, 1), (1, 2), (5, 2)]);
    }

    #[test]
    fn prune_interior_and_singleton_dummies_keep_branching_roots_sorted() {
        let rows = [
            Message {
                date: Some(7),
                ..mail(1, "", "<missing@x>")
            },
            Message {
                date: Some(-2),
                ..mail(2, "<b@x>", "<missing@x>")
            },
            mail(3, "", "<b@x> <gap@x>"),
            mail(4, "", "<solo@x>"),
            mail(5, "", "<b@x> <gap@x>"),
        ];
        assert_eq!(
            tree(&rows),
            [(0, 0), (2, 1), (3, 2), (5, 2), (1, 1), (4, 0)]
        );
    }

    #[test]
    fn subject_merge_prefers_original_and_groups_peers_without_merging_empty_bases() {
        let rows = [
            Message {
                subject: "[Fwd: Topic]",
                ..message(1)
            },
            Message {
                subject: "[list] topic",
                ..message(2)
            },
            Message {
                subject: "Topic (fwd)",
                ..message(3)
            },
            Message {
                subject: "other",
                ..message(4)
            },
            Message {
                subject: "OTHER",
                ..message(5)
            },
            message(6),
            Message {
                subject: "Re:",
                ..message(7)
            },
        ];
        assert_eq!(
            tree(&rows),
            [
                (2, 0),
                (1, 1),
                (3, 1),
                (0, 0),
                (4, 1),
                (5, 1),
                (6, 0),
                (7, 0)
            ]
        );
    }

    #[test]
    fn same_subject_dummy_roots_coalesce_and_absorb_real_roots() {
        let rows = [
            Message {
                subject: "topic",
                ..message(1)
            },
            Message {
                subject: "Re: topic",
                ..mail(2, "", "<d@x>")
            },
            Message {
                subject: "topic",
                ..mail(3, "", "<e@x>")
            },
            mail(4, "", "<d@x>"),
            mail(5, "", "<e@x>"),
        ];
        assert_eq!(
            tree(&rows),
            [(0, 0), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1)]
        );
    }

    #[test]
    fn depth_limit_applies_in_both_link_orders_and_after_subject_merge() {
        let ids: Vec<_> = (0..=MAX_THREAD_DEPTH).map(|i| format!("<{i}@x>")).collect();
        let mut rows: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let parent = i
                    .checked_sub(1)
                    .and_then(|p| ids.get(p))
                    .map_or("", String::as_str);
                mail(
                    u32::try_from(i.checked_add(1).unwrap()).unwrap(),
                    id,
                    parent,
                )
            })
            .collect();
        assert_eq!(thread_references(&rows), Err(ThreadError::DepthLimit));
        rows.pop();
        assert_eq!(tree(&rows).len(), MAX_THREAD_DEPTH);
        rows.first_mut().unwrap().subject = "Re: topic";
        rows.push(Message {
            subject: "topic",
            ..message(u32::MAX)
        });
        assert_eq!(thread_references(&rows), Err(ThreadError::DepthLimit));

        let reverse: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let next = i.checked_add(1).unwrap();
                let parent = ids.get(next).map_or("", String::as_str);
                mail(u32::try_from(next).unwrap(), id, parent)
            })
            .collect();
        assert_eq!(thread_references(&reverse), Err(ThreadError::DepthLimit));
    }

    #[test]
    fn pruning_cannot_hide_overlong_reference_paths() {
        // Each new message supplies a parent for the previous missing ID.
        let chains: Vec<_> = (0..MAX_THREAD_DEPTH)
            .map(|i| format!("<{}@x> <{i}@x>", i.checked_add(1).unwrap()))
            .collect();
        let rows: Vec<_> = (1u32..)
            .zip(&chains)
            .map(|(uid, refs)| mail(uid, "", refs))
            .collect();
        assert_eq!(thread_references(&rows), Err(ThreadError::DepthLimit));
    }

    #[test]
    fn no_partial_output_for_invalid_uids_or_node_exhaustion() {
        assert_eq!(tree(&[]), []);
        assert_eq!(
            thread_references(&[message(0)]),
            Err(ThreadError::InvalidUid)
        );
        assert_eq!(
            thread_references(&[message(1), message(1)]),
            Err(ThreadError::InvalidUid)
        );
        let mut rows: Vec<_> = (1..=u32::try_from(MAX_THREAD_NODES).unwrap())
            .map(message)
            .collect();
        rows.first_mut().unwrap().references = "<extra@x>";
        assert_eq!(thread_references(&rows), Err(ThreadError::NodeLimit));
        rows.push(message(u32::MAX));
        assert_eq!(thread_references(&rows), Err(ThreadError::NodeLimit));
    }
}
