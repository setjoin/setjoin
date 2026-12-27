//! RFC 5256 THREAD preflight for one authenticated selection. Serialize
//! observation and admission with changes to the selection. Supply complete,
//! committed matches in ascending membership UID order and the scan count
//! before filtering. Discard results on any change to authority or snapshot.
//!
//! Check the entire unpruned REFERENCES graph before choosing parents. Also
//! call [Admission::check_projection] after subject merging, before emission.
//! No mailbox reads, header logging, command parsing or wire output.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
pub use crate::esearch_return_cap_guard::Binding;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::{Grant, Permission};
use crate::sort_thread::ThreadNode;
use crate::sort_thread_depth_cap as cap;
use crate::thread_references_plan::{
    MAX_ID_BYTES, MAX_REFERENCE_HEADER_BYTES, MAX_SUBJECT_BYTES, MAX_TOTAL_HEADER_BYTES,
    MAX_TOTAL_REFERENCES,
};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::borrow::Cow;
use std::collections::HashMap;
use std::mem::size_of;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Levels, including the root.
    pub max_depth: usize,
    pub max_messages: usize,
    /// Per token, including angle brackets, before quote normalization.
    pub max_id_bytes: usize,
    /// Combined References and In-Reply-To tokens, even unused fallbacks.
    pub max_references_per_message: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_depth: cap::MAX_THREAD_DEPTH,
        max_messages: cap::MAX_MESSAGES,
        max_id_bytes: MAX_ID_BYTES,
        max_references_per_message: cap::MAX_THREAD_DEPTH,
    };

    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_messages).contains(&self.max_messages)
            || !(1..=ceiling.max_id_bytes).contains(&self.max_id_bytes)
            || !(1..=ceiling.max_references_per_message).contains(&self.max_references_per_message)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub eligible: bool,
    pub revoked: bool,
    pub aborted: bool,
    /// Effective rights after negative ACLs. An empty grant is revoked.
    pub rights: &'a EffectiveRights,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    References,
    OrderedSubject,
}

/// Complete token lists from unfolded headers, in original order. Reject
/// malformed fields at tokenization, never truncate or deduplicate. Supply
/// the decoded RFC 5256 base subject before case folding. None denotes a
/// missing Message-ID, never a shared anonymous container.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub folder: Folder,
    pub uid: u32,
    pub base_subject: &'a str,
    pub message_id: Option<&'a str>,
    pub references: &'a [&'a str],
    pub in_reply_to: &'a [&'a str],
}

impl Message<'_> {
    /// Split the selected chain from the remaining, validation-only IDs.
    fn ancestry(&self) -> (&[&str], &[&str]) {
        match (self.references, self.in_reply_to) {
            ([], [first, rest @ ..]) => (std::slice::from_ref(first), rest),
            (references, replies) => (references, replies),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub selected: Folder,
    pub algorithm: Algorithm,
    /// All messages examined before SEARCH filters, even on an empty result.
    pub scanned: usize,
    pub messages: &'a [Message<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidSnapshot,
    InvalidHeader,
    MessageLimit,
    IdLimit,
    ReferenceLimit,
    HeaderLimit,
    AllocationFailed,
    Graph(cap::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Longest unpruned path in levels, zero for an empty result.
    pub depth: usize,
    matched: usize,
    algorithm: Algorithm,
    max_depth: usize,
}

impl Admission {
    /// A REFERENCES subject merge can introduce one more level. Check the
    /// complete flat projection, including grouping roots, before any output.
    /// This checks shape and limits only. Admission carries no access grant.
    pub fn check_projection(&self, nodes: &[ThreadNode]) -> Result<(), Error> {
        if nodes.len() > cap::MAX_THREAD_NODES {
            return Err(Error::Graph(cap::Error::ReferenceLimit));
        }
        let mut messages = 0usize;
        let mut next_level = 0;
        for node in nodes {
            if node.depth >= self.max_depth
                || (self.algorithm == Algorithm::OrderedSubject
                    && node.depth >= cap::MAX_ORDERED_SUBJECT_DEPTH)
            {
                return Err(Error::Graph(cap::Error::DepthLimit));
            }
            if node.depth > next_level {
                return Err(Error::InvalidSnapshot);
            }
            next_level = node.depth.checked_add(1).ok_or(Error::InvalidSnapshot)?;
            match node.uid {
                Some(0) => return Err(Error::InvalidSnapshot),
                Some(_) => messages = messages.checked_add(1).ok_or(Error::InvalidSnapshot)?,
                None if self.algorithm == Algorithm::References && node.depth == 0 => {}
                None => return Err(Error::InvalidSnapshot),
            }
        }
        if messages != self.matched || (messages == 0 && !nodes.is_empty()) {
            return Err(Error::InvalidSnapshot);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Error>,
    last_now: i64,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn bind(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        require_direct_user(user, mailbox, binding)?;
        Self::new(binding, ceiling)
    }

    fn new(binding: Binding, ceiling: Policy) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record terminal evidence even when auth, time or policy is unavailable.
    /// A foreign event cannot install or discover a terminal reason.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.rights.as_grant(), Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh evidence and a monotonic timestamp for each admission.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Error> {
        self.check(live, request, now, || {
            require_direct_user(user, mailbox, live.binding)
        })
    }

    fn check(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Admission, Error> {
        self.observe(live)?;
        authorize()?;
        let folder = request.selected;
        if !live.eligible
            || !live.rights.allows(Permission::Lookup)
            || !live.rights.allows(Permission::Read)
            || folder.tenant_id != self.binding.tenant_id
            || folder.key.user_id != self.binding.user_id
            || folder.key.mailbox_id != self.binding.mailbox_id
            || folder.key.tag_id <= 0
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        live.policy.validate(self.ceiling)?;
        let admission = request.preflight(live)?;
        self.last_now = now;
        Ok(admission)
    }
}

impl Request<'_> {
    fn preflight(self, live: Snapshot<'_>) -> Result<Admission, Error> {
        let policy = live.policy;
        let matched = self.messages.len();
        if self.scanned > policy.max_messages || matched > policy.max_messages {
            return Err(Error::MessageLimit);
        }
        if matched > self.scanned {
            return Err(Error::InvalidSnapshot);
        }
        let mut previous = 0;
        let mut total_bytes = 0;
        let mut total_refs = 0;
        for row in self.messages {
            if row.folder != self.selected {
                return Err(Error::AccessDenied);
            }
            if row.uid <= previous {
                return Err(Error::InvalidSnapshot);
            }
            previous = row.uid;
            let count = row
                .references
                .len()
                .checked_add(row.in_reply_to.len())
                .filter(|&n| n <= policy.max_references_per_message)
                .ok_or(Error::ReferenceLimit)?;
            charge(
                &mut total_refs,
                count,
                MAX_TOTAL_REFERENCES,
                Error::ReferenceLimit,
            )?;
            charge(
                &mut total_bytes,
                row.base_subject.len(),
                MAX_TOTAL_HEADER_BYTES,
                Error::HeaderLimit,
            )?;
            if row.base_subject.len() > MAX_SUBJECT_BYTES {
                return Err(Error::HeaderLimit);
            }
            if row.base_subject.chars().any(forbidden) {
                return Err(Error::InvalidHeader);
            }
            for field in [row.message_id.as_slice(), row.references, row.in_reply_to] {
                let mut bytes = 0;
                for token in field {
                    if token.len() > policy.max_id_bytes {
                        return Err(Error::IdLimit);
                    }
                    charge(
                        &mut bytes,
                        token.len(),
                        MAX_REFERENCE_HEADER_BYTES,
                        Error::HeaderLimit,
                    )?;
                }
                charge(
                    &mut total_bytes,
                    bytes,
                    MAX_TOTAL_HEADER_BYTES,
                    Error::HeaderLimit,
                )?;
            }
        }

        let data = cap::Snapshot {
            folder: self.selected,
            rights: live.rights,
            mailbox_messages: self.scanned,
            matched_messages: matched,
            extra_scratch_bytes: 0,
        };
        let limits = cap::Policy {
            max_messages: policy.max_messages,
            max_depth: policy.max_depth,
            ..cap::Policy::default()
        };
        let result = match self.algorithm {
            Algorithm::References => references(data, limits, self.messages, total_refs)?,
            Algorithm::OrderedSubject => ordered_subject(data, limits, self.messages)?,
        };
        Ok(Admission {
            depth: result.depth,
            matched,
            algorithm: self.algorithm,
            max_depth: policy.max_depth,
        })
    }
}

fn charge(total: &mut usize, amount: usize, limit: usize, error: Error) -> Result<(), Error> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= limit)
        .ok_or(error)?;
    Ok(())
}

// Account for arrays that remain live alongside the graph. Temporary ID
// and subject maps are dropped before the graph traversal begins.
fn reserved<T>(data: &mut cap::Snapshot<'_>, count: usize) -> Result<Vec<T>, Error> {
    let bytes = count
        .checked_mul(size_of::<T>())
        .ok_or(Error::Graph(cap::Error::Overflow))?;
    charge(
        &mut data.extra_scratch_bytes,
        bytes,
        cap::MAX_SCRATCH_BYTES,
        Error::Graph(cap::Error::ScratchLimit),
    )?;
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| Error::AllocationFailed)?;
    Ok(items)
}

// Use the same identity as sort_thread. Message-IDs are case-sensitive,
// unlike mailbox addresses. Strip syntactic quotes and quoted-pair escapes.
fn identity(token: &str) -> Result<Cow<'_, str>, Error> {
    let id = token
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .ok_or(Error::InvalidHeader)?;
    let local = if let Some(literal) = id.strip_suffix(']') {
        let (local, domain) = literal.rsplit_once("@[").ok_or(Error::InvalidHeader)?;
        if domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'[' | b']' | b'\\'))
        {
            return Err(Error::InvalidHeader);
        }
        local
    } else {
        let (local, domain) = id.rsplit_once('@').ok_or(Error::InvalidHeader)?;
        if !dot_atom(domain) {
            return Err(Error::InvalidHeader);
        }
        local
    };
    if dot_atom(local) {
        return Ok(Cow::Borrowed(id));
    }
    let mut chars = local
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(Error::InvalidHeader)?
        .chars();
    let mut key = String::new();
    key.try_reserve_exact(id.len())
        .map_err(|_| Error::AllocationFailed)?;
    while let Some(ch) = chars.next() {
        let ch = match ch {
            '\\' => chars.next().ok_or(Error::InvalidHeader)?,
            '"' => return Err(Error::InvalidHeader),
            _ => ch,
        };
        if !ch.is_ascii_graphic() && !matches!(ch, ' ' | '\t') {
            return Err(Error::InvalidHeader);
        }
        key.push(ch);
    }
    key.push_str(id.strip_prefix(local).ok_or(Error::InvalidHeader)?);
    Ok(Cow::Owned(key))
}

fn dot_atom(text: &str) -> bool {
    text.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
    })
}

fn references(
    mut data: cap::Snapshot<'_>,
    limits: cap::Policy,
    rows: &[Message<'_>],
    total_refs: usize,
) -> Result<cap::Admission, Error> {
    let mut ids = HashMap::new();
    ids.try_reserve(rows.len())
        .map_err(|_| Error::AllocationFailed)?;
    // Register every real container before resolving forward references.
    // The lowest UID owns a duplicate. Later copies keep distinct nodes.
    for (index, row) in rows.iter().enumerate() {
        if let Some(token) = row.message_id {
            ids.entry(identity(token)?).or_insert(index);
        }
    }

    let mut nodes = rows.len();
    let mut links = reserved(&mut data, total_refs)?;
    for row in rows {
        let (chain, unused) = row.ancestry();
        for token in chain {
            let key = identity(token)?;
            let index = if let Some(&known) = ids.get(&key) {
                known
            } else {
                let placeholder = nodes;
                charge(&mut nodes, 1, cap::MAX_THREAD_NODES, Error::ReferenceLimit)?;
                ids.try_reserve(1).map_err(|_| Error::AllocationFailed)?;
                ids.insert(key, placeholder);
                placeholder
            };
            links.push(index);
        }
        // Validate all unused tokens too, without inventing extra edges.
        for token in unused {
            identity(token)?;
        }
    }
    drop(ids);

    // Borrow contiguous chains for the existing iterative longest-path
    // check. It retains competing edges and cycles through missing IDs.
    let mut chains = reserved(&mut data, rows.len())?;
    let mut rest = links.as_slice();
    for row in rows {
        let (ancestors, _) = row.ancestry();
        let len = ancestors.len();
        let (chain, tail) = rest.split_at_checked(len).ok_or(Error::InvalidSnapshot)?;
        chains.push(chain);
        rest = tail;
    }
    let placeholders = nodes
        .checked_sub(rows.len())
        .ok_or(Error::InvalidSnapshot)?;
    data.admit(
        data.folder,
        limits,
        cap::Command::References {
            chains: &chains,
            placeholders,
        },
    )
    .map_err(Error::Graph)
}

fn ordered_subject(
    mut data: cap::Snapshot<'_>,
    limits: cap::Policy,
    rows: &[Message<'_>],
) -> Result<cap::Admission, Error> {
    let mut groups = HashMap::new();
    groups
        .try_reserve(rows.len())
        .map_err(|_| Error::AllocationFailed)?;
    let mut parents = reserved(&mut data, rows.len())?;
    let mut bytes = 0;
    for (index, row) in rows.iter().enumerate() {
        for token in row
            .message_id
            .iter()
            .chain(row.references)
            .chain(row.in_reply_to)
        {
            identity(token)?;
        }
        let mut key = String::new();
        for ch in row.base_subject.chars().flat_map(char::to_uppercase) {
            let size = ch.len_utf8();
            charge(&mut bytes, size, MAX_TOTAL_HEADER_BYTES, Error::HeaderLimit)?;
            key.try_reserve(size).map_err(|_| Error::AllocationFailed)?;
            key.push(ch);
        }
        // For depth only, any representative gives the same two-level
        // shape. Sent-date ordering belongs to the actual projection.
        let root = *groups.entry(key).or_insert(index);
        parents.push((root != index).then_some(root));
    }
    drop(groups);
    data.admit(data.folder, limits, cap::Command::OrderedSubject(&parents))
        .map_err(Error::Graph)
}

fn forbidden(c: char) -> bool {
    c != '\t'
        && (c.is_control()
            || (c != ' ' && c.is_whitespace())
            || matches!(
                c,
                '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                    | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                    | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const FOLDER: Folder = Folder {
        tenant_id: BINDING.tenant_id,
        key: FolderKey {
            user_id: BINDING.user_id,
            mailbox_id: BINDING.mailbox_id,
            tag_id: 5,
        },
    };
    const A: Message<'static> = Message {
        folder: FOLDER,
        uid: 1,
        base_subject: "Topic",
        message_id: Some("<a@x>"),
        references: &[],
        in_reply_to: &[],
    };
    const B: Message<'static> = Message {
        uid: 2,
        message_id: Some("<b@x>"),
        ..A
    };
    const C: Message<'static> = Message {
        uid: 3,
        message_id: Some("<c@x>"),
        ..A
    };
    const MAX: Policy = Policy::MAX;
    const CYCLE: Error = Error::Graph(cap::Error::Cycle);
    const DEPTH: Error = Error::Graph(cap::Error::DepthLimit);

    fn reader() -> EffectiveRights {
        evaluate(DelegateRole::Reviewer.grant(), "")
    }

    fn snapshot(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            binding: BINDING,
            eligible: true,
            rights,
            revoked: false,
            aborted: false,
            policy: MAX,
        }
    }

    fn request<'a>(messages: &'a [Message<'a>]) -> Request<'a> {
        Request {
            selected: FOLDER,
            algorithm: Algorithm::References,
            scanned: messages.len(),
            messages,
        }
    }

    fn check(policy: Policy, req: Request<'_>) -> Result<Admission, Error> {
        Guard::new(BINDING, MAX)?.check(
            Snapshot {
                policy,
                ..snapshot(&reader())
            },
            req,
            0,
            || Ok(()),
        )
    }

    #[test]
    fn binding_is_checked_before_installing_or_disclosing_a_fence() -> Result<(), Error> {
        let rights = reader();
        let live = snapshot(&rights);
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, MAX), Err(Error::AccessDenied)));
        }
        for binding in [
            Binding {
                tenant_id: 7,
                ..BINDING
            },
            Binding {
                mailbox_id: 7,
                ..BINDING
            },
            Binding {
                user_id: 7,
                ..BINDING
            },
            Binding {
                generation: Generation(7),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, MAX)?;
            let other = Snapshot {
                binding,
                revoked: true,
                ..live
            };
            assert_eq!(guard.observe(other), Err(Error::AccessDenied));
            guard.observe(live)?;
            assert_eq!(
                guard.observe(Snapshot {
                    aborted: true,
                    ..live
                }),
                Err(Error::Aborted)
            );
            assert_eq!(guard.observe(other), Err(Error::AccessDenied));
            assert_eq!(guard.observe(live), Err(Error::Aborted));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_auth_time_and_policy() -> Result<(), Error> {
        let rights = reader();
        let empty = EffectiveRights::default();
        let live = snapshot(&rights);
        for (signal, reason) in [
            (
                Snapshot {
                    revoked: true,
                    aborted: true,
                    ..live
                },
                Error::Revoked,
            ),
            (
                Snapshot {
                    rights: &empty,
                    ..live
                },
                Error::Revoked,
            ),
            (
                Snapshot {
                    aborted: true,
                    ..live
                },
                Error::Aborted,
            ),
        ] {
            let mut guard = Guard::new(BINDING, MAX)?;
            let event = Snapshot {
                eligible: false,
                policy: Policy {
                    max_depth: 0,
                    ..MAX
                },
                ..signal
            };
            assert_eq!(
                guard.check(event, request(&[]), -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.check(live, request(&[]), i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(live), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
        Ok(())
    }

    #[test]
    fn selection_and_transient_denials_fail_without_advancing_time() -> Result<(), Error> {
        let rights = reader();
        let live = snapshot(&rights);
        let mut guard = Guard::new(BINDING, MAX)?;
        let req = request(&[A]);
        for remove in ["-l", "-r"] {
            let partial = evaluate(DelegateRole::Reviewer.grant(), remove);
            assert_eq!(
                guard.check(snapshot(&partial), req, 20, || Ok(())),
                Err(Error::AccessDenied)
            );
        }
        assert_eq!(
            guard.check(
                Snapshot {
                    eligible: false,
                    ..live
                },
                req,
                20,
                || Ok(())
            ),
            Err(Error::AccessDenied)
        );
        assert_eq!(
            guard.check(live, req, 20, || Err(Error::AccessDenied)),
            Err(Error::AccessDenied)
        );
        for key in [
            FolderKey {
                mailbox_id: 8,
                ..FOLDER.key
            },
            FolderKey {
                user_id: 8,
                ..FOLDER.key
            },
            FolderKey {
                tag_id: 0,
                ..FOLDER.key
            },
        ] {
            let foreign = Request {
                selected: Folder { key, ..FOLDER },
                ..request(&[])
            };
            assert_eq!(
                guard.check(live, foreign, 20, || Ok(())),
                Err(Error::AccessDenied)
            );
        }
        let other = Folder {
            key: FolderKey {
                tag_id: 6,
                ..FOLDER.key
            },
            ..FOLDER
        };
        assert_eq!(
            check(MAX, request(&[Message { folder: other, ..A }])),
            Err(Error::AccessDenied)
        );
        guard.check(live, req, 0, || Ok(()))?;
        Ok(())
    }

    #[test]
    fn no_clamping_or_clock_poisoning() -> Result<(), Error> {
        let rights = reader();
        let ceiling = Policy {
            max_depth: 3,
            max_messages: 4,
            max_id_bytes: 5,
            max_references_per_message: 6,
        };
        let live = Snapshot {
            policy: ceiling,
            ..snapshot(&rights)
        };
        let mut guard = Guard::new(BINDING, ceiling)?;
        let req = request(&[A]);
        guard.check(live, req, 1, || Ok(()))?;
        for n in [0, usize::MAX] {
            for bad in [
                Policy {
                    max_depth: n,
                    ..MAX
                },
                Policy {
                    max_messages: n,
                    ..MAX
                },
                Policy {
                    max_id_bytes: n,
                    ..MAX
                },
                Policy {
                    max_references_per_message: n,
                    ..MAX
                },
            ] {
                assert!(matches!(
                    Guard::new(BINDING, bad),
                    Err(Error::InvalidPolicy)
                ));
            }
        }
        for policy in [
            Policy {
                max_depth: 4,
                ..ceiling
            },
            Policy {
                max_messages: 5,
                ..ceiling
            },
            Policy {
                max_id_bytes: 6,
                ..ceiling
            },
            Policy {
                max_references_per_message: 7,
                ..ceiling
            },
            Policy {
                max_depth: 0,
                ..ceiling
            },
        ] {
            assert_eq!(
                guard.check(Snapshot { policy, ..live }, req, 100, || Ok(())),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                guard.check(live, req, now, || Ok(())),
                Err(Error::InvalidTime)
            );
        }
        guard.check(live, req, 2, || Ok(()))?;
        Ok(())
    }

    #[test]
    fn checks_all_components_including_quoted_aliases_and_inferred_edges() {
        let self_loop = Message {
            references: &[r#"<"a"@x>"#],
            ..A
        };
        let forward = Message {
            references: &["<c@x>"],
            ..B
        };
        let back = Message {
            in_reply_to: &["<b@x>"],
            ..C
        };
        let left = Message {
            references: &["<missing@x>", "<other@x>"],
            ..A
        };
        let right = Message {
            references: &["<other@x>", "<missing@x>"],
            ..B
        };
        for rows in [&[self_loop][..], &[A, forward, back], &[left, right]] {
            assert_eq!(check(MAX, request(rows)), Err(CYCLE));
        }
    }

    #[test]
    fn complete_path_includes_placeholders_and_only_the_rfc_fallback() -> Result<(), Error> {
        let rows = [
            Message {
                references: &["<missing@x>"],
                in_reply_to: &["<c@x>"],
                ..A
            },
            Message {
                in_reply_to: &["<a@x>", "<c@x>"],
                ..B
            },
            Message {
                references: &["<b@x>"],
                ..C
            },
        ];
        assert_eq!(
            check(
                Policy {
                    max_depth: 4,
                    ..MAX
                },
                request(&rows)
            )?
            .depth,
            4
        );
        assert_eq!(
            check(
                Policy {
                    max_depth: 3,
                    ..MAX
                },
                request(&rows)
            ),
            Err(DEPTH)
        );
        assert_eq!(
            check(
                Policy {
                    max_references_per_message: 1,
                    ..MAX
                },
                request(&rows)
            ),
            Err(Error::ReferenceLimit)
        );
        let duplicate = Message {
            uid: 2,
            references: &["<a@x>"],
            ..A
        };
        assert_eq!(check(MAX, request(&[A, duplicate]))?.depth, 2);
        Ok(())
    }

    #[test]
    fn long_chain_and_cycle_are_iterative() -> Result<(), Error> {
        let names: Vec<_> = (1..=10_000).map(|n| format!("<{n}@x>")).collect();
        let parents: Vec<_> = names.iter().map(|name| [name.as_str()]).collect();
        let mut rows: Vec<_> = (1..=10_000)
            .zip(&names)
            .zip(parents.iter().cycle().skip(1))
            .map(|((uid, id), refs)| Message {
                uid,
                message_id: Some(id),
                references: refs,
                ..A
            })
            .collect();
        assert_eq!(check(MAX, request(&rows)), Err(CYCLE));
        rows.last_mut().ok_or(Error::InvalidSnapshot)?.references = &[];
        assert_eq!(check(MAX, request(&rows)), Err(DEPTH));
        Ok(())
    }

    #[test]
    fn ordered_subject_has_siblings_and_no_grandchildren() -> Result<(), Error> {
        let rows = [
            A,
            Message {
                base_subject: "TOPIC",
                ..B
            },
            C,
        ];
        let req = Request {
            algorithm: Algorithm::OrderedSubject,
            ..request(&rows)
        };
        let admission = check(MAX, req)?;
        assert_eq!(admission.depth, 2);
        assert_eq!(
            check(
                Policy {
                    max_depth: 1,
                    ..MAX
                },
                req
            ),
            Err(DEPTH)
        );
        let mut projection = [
            ThreadNode {
                uid: Some(1),
                depth: 0,
            },
            ThreadNode {
                uid: Some(2),
                depth: 1,
            },
            ThreadNode {
                uid: Some(3),
                depth: 1,
            },
        ];
        admission.check_projection(&projection)?;
        projection[2].depth = 2;
        assert_eq!(admission.check_projection(&projection), Err(DEPTH));
        let admitted = check(
            Policy {
                max_depth: 2,
                ..MAX
            },
            request(&rows),
        )?;
        assert_eq!(admitted.check_projection(&projection), Err(DEPTH));
        assert_eq!(admitted.check_projection(&[]), Err(Error::InvalidSnapshot));
        Ok(())
    }

    #[test]
    fn count_and_id_limits_cover_unmatched_messages_and_unused_headers() -> Result<(), Error> {
        let policy = Policy {
            max_messages: 2,
            max_id_bytes: 5,
            max_references_per_message: 2,
            ..MAX
        };
        for algorithm in [Algorithm::References, Algorithm::OrderedSubject] {
            let req = Request {
                algorithm,
                scanned: 2,
                ..request(&[])
            };
            assert_eq!(check(policy, req)?.depth, 0);
            assert_eq!(
                check(policy, Request { scanned: 3, ..req }),
                Err(Error::MessageLimit)
            );
            assert_eq!(
                check(
                    policy,
                    Request {
                        messages: &[A, B],
                        ..req
                    }
                )?
                .depth,
                1 + usize::from(algorithm == Algorithm::OrderedSubject)
            );
            assert_eq!(
                check(
                    policy,
                    Request {
                        messages: &[A, A],
                        ..req
                    }
                ),
                Err(Error::InvalidSnapshot)
            );
            assert_eq!(
                check(
                    policy,
                    Request {
                        messages: &[A],
                        scanned: 0,
                        ..req
                    }
                ),
                Err(Error::InvalidSnapshot)
            );
            for row in [
                Message {
                    message_id: Some("<aa@x>"),
                    ..A
                },
                Message {
                    references: &["<aa@x>"],
                    ..A
                },
                Message {
                    references: &["<b@x>"],
                    in_reply_to: &["<aa@x>"],
                    ..A
                },
            ] {
                assert_eq!(
                    check(
                        policy,
                        Request {
                            messages: &[row],
                            ..req
                        }
                    ),
                    Err(Error::IdLimit)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn aggregate_limits_apply_before_graph_allocation() {
        let refs = ["<b@x>"; MAX.max_references_per_message];
        let rows: Vec<_> = (1..)
            .take(MAX_TOTAL_REFERENCES / refs.len() + 1)
            .map(|uid| Message {
                uid,
                in_reply_to: &refs,
                ..A
            })
            .collect();
        assert_eq!(check(MAX, request(&rows)), Err(Error::ReferenceLimit));

        let subject = "x".repeat(MAX_SUBJECT_BYTES);
        let rows: Vec<_> = (1..)
            .take(MAX_TOTAL_HEADER_BYTES / subject.len() + 1)
            .map(|uid| Message {
                uid,
                base_subject: &subject,
                message_id: None,
                ..A
            })
            .collect();
        assert_eq!(check(MAX, request(&rows)), Err(Error::HeaderLimit));
    }

    #[test]
    fn rejects_invisibles_and_malformed_ids_without_echoing_headers() -> Result<(), Error> {
        let row = Message {
            base_subject: "private\ttitle",
            ..A
        };
        check(MAX, request(&[row]))?;
        for c in [
            '\0',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("private{c}title");
            assert_eq!(
                check(
                    MAX,
                    request(&[Message {
                        base_subject: &bad,
                        ..row
                    }])
                ),
                Err(Error::InvalidHeader)
            );
            let id = format!("<private{c}@x>");
            assert_eq!(
                check(
                    MAX,
                    request(&[Message {
                        message_id: Some(&id),
                        ..row
                    }])
                ),
                Err(Error::InvalidHeader)
            );
        }
        for token in ["", "a@x", "<a..b@x>", "<a@x><b@x>", "<a@>", "<a@[]>"] {
            let bad = Message {
                references: &["<b@x>"],
                in_reply_to: &[token],
                ..row
            };
            assert_eq!(
                format!("{:?}", check(MAX, request(&[bad]))),
                "Err(InvalidHeader)"
            );
        }
        Ok(())
    }
}
