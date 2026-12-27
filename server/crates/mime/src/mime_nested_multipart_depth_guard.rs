//! Structural preflight of one complete UTF-8, CRLF-framed wire message.
//! Only CRLF may contain controls. Transfer-encoded leaves stay encoded.
//! Count every entity, including the root at depth zero. Multipart children
//! and encapsulated messages each consume one level, including digest defaults.
//!
//! The host binds the original bytes and expiring scan keys to one immutable
//! message generation. Serialize calls and persist policy, lifecycle and
//! replay evidence across processes and restarts. No wire data survives a call.
#![forbid(unsafe_code)]

use crate::content_type_param_guard as parameters;
use crate::header_folding_abuse_guard as headers;
use crate::mime_inline_cid_spoof_guard::SECURITY_PERMISSIONS;
pub use crate::mime_inline_cid_spoof_guard::{Access, Binding, State, Terminal};
use crate::multipart_boundary_cap_guard::{validate_boundary, MAX_BOUNDARY_BYTES};
use crate::nested_multipart_depth_guard::Policy as Limits;
use crate::{parse_media_type, TransferEncoding};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 1024;

pub const MIXED: u8 = 1;
pub const ALTERNATIVE: u8 = 2;
pub const RELATED: u8 = 4;
pub const DIGEST: u8 = 8;
pub const PARALLEL: u8 = 16;
pub const SIGNED: u8 = 32;
pub const ENCRYPTED: u8 = 64;
pub const REPORT: u8 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_depth: usize,
    pub max_parts: usize,
    pub max_boundary_bytes: usize,
    /// Nonempty mask of the supported multipart subtypes.
    pub allowed_subtypes: u8,
    /// Applies to message/rfc822, message/global and implicit digest wrappers.
    pub allow_embedded_messages: bool,
    pub max_ttl_seconds: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: Limits::MAX.max_wire_bytes,
        max_depth: Limits::MAX.max_depth,
        max_parts: Limits::MAX.max_parts,
        max_boundary_bytes: MAX_BOUNDARY_BYTES,
        allowed_subtypes: MIXED
            | ALTERNATIVE
            | RELATED
            | DIGEST
            | PARALLEL
            | SIGNED
            | ENCRYPTED
            | REPORT,
        allow_embedded_messages: true,
        max_ttl_seconds: 86_400,
    };

    fn validated(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_wire_bytes).contains(&self.max_wire_bytes)
            || !(1..=Self::MAX.max_depth).contains(&self.max_depth)
            || !(1..=Self::MAX.max_parts).contains(&self.max_parts)
            || !(1..=MAX_BOUNDARY_BYTES).contains(&self.max_boundary_bytes)
            || self.allowed_subtypes == 0
            || !(1..=Self::MAX.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validated()?;
        Self {
            max_wire_bytes: self.max_wire_bytes.min(live.max_wire_bytes),
            max_depth: self.max_depth.min(live.max_depth),
            max_parts: self.max_parts.min(live.max_parts),
            max_boundary_bytes: self.max_boundary_bytes.min(live.max_boundary_bytes),
            allowed_subtypes: self.allowed_subtypes & live.allowed_subtypes,
            allow_embedded_messages: self.allow_embedded_messages && live.allow_embedded_messages,
            max_ttl_seconds: self.max_ttl_seconds.min(live.max_ttl_seconds),
        }
        .validated()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Terminal evidence remains valid when the policy lookup fails.
    pub policy: Option<Policy>,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted digest of the server-issued key, with fixed exclusive expiry.
    pub scan_digest: [u8; 32],
    pub expires_at: i64,
    pub raw: &'a [u8],
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub depth: usize,
    pub parts: usize,
    pub boundaries: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    WireLimit,
    DepthLimit,
    PartLimit,
    InvalidText,
    InvalidHeaders,
    InvalidContentType,
    InvalidTransfer,
    DisallowedSubtype,
    EmbeddedMessage,
    InvalidBoundary,
    DuplicateBoundary,
    PrefixCollision,
    InvalidMultipart,
    Overflow,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME nesting rejected ({self:?})")
    }
}

impl std::error::Error for Denial {}

fn require_direct_user(access: &Access<'_>) -> Result<(), Denial> {
    // Compare actor and session generation together. The message generation
    // is an independent resource version.
    if !access.direct || access.user.0 <= 0 || access.user.1 == 0 || access.user != access.admin {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(&access)?;
    // Reuse the parity-tested security column of roles::PERM_CLASSES.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("mail.security")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the trusted host with sealed setjoin-authz principals and
/// sha2 0.10 (the host's hmac enables digest's mac feature).
#[macro_export]
macro_rules! mime_nested_multipart_depth_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::mime_nested_multipart_depth_guard::Guard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::mime_nested_multipart_depth_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin
                        .global_any($crate::mime_inline_cid_spoof_guard::SECURITY_PERMISSIONS),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct Guard<U, A, D> {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Policy,
    last_now: i64,
    receipts: Vec<(D, i64)>,
    project: Project<U, A>,
    digest: fn([u8; 32]) -> D,
}

impl<U, A, D: Eq> Guard<U, A, D> {
    /// Trusted host macro hook. Never take adapters from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        approved: Policy,
        project: Project<U, A>,
        digest: fn([u8; 32]) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.message_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: approved.validated()?,
            last_now: 0,
            receipts: Vec::new(),
            project,
            digest,
        })
    }

    /// Observe matching terminal evidence even without an actor or clock.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        self.terminal.map_or(Ok(()), |t| Err(Denial::Stopped(t)))
    }

    pub fn inspect(
        &mut self,
        user: &U,
        admin: &A,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Report, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.project)(user, admin, tenant), tenant)?;
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Commit together. Even replay, quarantine and parse failures must
        // preserve valid tightening, without consuming a new scan key.
        self.held_floor = policy;
        self.last_now = now;
        self.receipts.retain(|(_, end)| *end > now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        let key = (self.digest)(request.scan_digest);
        if key == (self.digest)([0; 32])
            || request.expires_at > MAX_UNIX_SECONDS
            || !request
                .expires_at
                .checked_sub(now)
                .is_some_and(|ttl| (1..=policy.max_ttl_seconds).contains(&ttl))
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|(seen, _)| seen == &key) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        let report = screen(request.raw, policy)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((key, request.expires_at));
        Ok(report)
    }
}

// A sorted, prefix-free dictionary for the whole tree. Stable IDs let a stack
// frame refer to a token even when a later insertion changes its sort index.
struct Boundary {
    name: Vec<u8>,
    id: usize,
}

#[derive(Default)]
struct Boundaries(Vec<Boundary>);

impl Boundaries {
    fn register(&mut self, name: Vec<u8>) -> Result<usize, Denial> {
        let id = self.0.len();
        let index = match self.0.binary_search_by(|b| b.name.cmp(&name)) {
            Ok(_) => return Err(Denial::DuplicateBoundary),
            Err(index) => index,
        };
        // A prefix conflict in either direction must touch a sort neighbor.
        let (left, right) = self.0.split_at_checked(index).ok_or(Denial::Overflow)?;
        if left.last().is_some_and(|b| name.starts_with(&b.name))
            || right.first().is_some_and(|b| b.name.starts_with(&name))
        {
            return Err(Denial::PrefixCollision);
        }
        self.0.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.0.insert(index, Boundary { name, id });
        Ok(id)
    }

    fn delimiter(&self, line: &str) -> Result<Option<(usize, bool)>, Denial> {
        let trimmed = line.trim_start_matches(' ');
        let Some(value) = trimmed.strip_prefix("--") else {
            return Ok(None);
        };
        let candidate = value.trim_end_matches(' ').as_bytes();
        // Only the greatest name <= candidate can be its prefix.
        let end = self.0.partition_point(|b| b.name.as_slice() <= candidate);
        let Some(entry) = self.0.get(..end).and_then(|s| s.last()) else {
            return Ok(None);
        };
        let Some(tail) = candidate.strip_prefix(entry.name.as_slice()) else {
            return Ok(None);
        };
        if trimmed.len() != line.len() || line.len() > headers::MAX_LINE_BYTES {
            return Err(Denial::InvalidMultipart);
        }
        match tail {
            b"" => Ok(Some((entry.id, false))),
            b"--" => Ok(Some((entry.id, true))),
            _ => Err(Denial::InvalidMultipart),
        }
    }
}

struct Frame {
    id: usize,
    child_depth: usize,
    digest: bool,
    opened: bool,
}

enum Kind {
    Leaf,
    Message,
    Multipart { name: Vec<u8>, digest: bool },
}

fn increment(n: usize) -> Result<usize, Denial> {
    n.checked_add(1).ok_or(Denial::Overflow)
}

// A single forward cursor. Payload lines are borrowed, and only open
// multipart containers require stack space.
fn screen(raw: &[u8], policy: Policy) -> Result<Report, Denial> {
    if raw.len() > policy.max_wire_bytes {
        return Err(Denial::WireLimit);
    }
    let mut rest = std::str::from_utf8(raw).map_err(|_| Denial::InvalidText)?;
    let mut names = Boundaries::default();
    let mut stack = Vec::new();
    let mut report = Report::default();
    let mut next = Some((0usize, None));

    loop {
        if let Some((depth, parent_digest)) = next.take() {
            if report.parts >= policy.max_parts {
                return Err(Denial::PartLimit);
            }
            report.parts = increment(report.parts)?;
            report.depth = report.depth.max(depth);
            let (kind, body) = read_entity(rest, parent_digest, &names, policy)?;
            rest = body;
            match kind {
                Kind::Leaf => {}
                _ if depth >= policy.max_depth => return Err(Denial::DepthLimit),
                Kind::Message => {
                    next = Some((increment(depth)?, None));
                    continue;
                }
                Kind::Multipart { name, digest } => {
                    let id = names.register(name)?;
                    stack.try_reserve(1).map_err(|_| Denial::Capacity)?;
                    stack.push(Frame {
                        id,
                        child_depth: increment(depth)?,
                        digest,
                        opened: false,
                    });
                }
            }
        }

        if rest.is_empty() {
            if !stack.is_empty() {
                return Err(Denial::InvalidMultipart);
            }
            report.boundaries = names.0.len();
            return Ok(report);
        }
        let (line, tail) = rest.split_once("\r\n").unwrap_or((rest, ""));
        rest = tail;
        check_text(line)?;
        let Some((id, closing)) = names.delimiter(line)? else {
            continue;
        };
        let frame = stack.last_mut().ok_or(Denial::InvalidMultipart)?;
        // A closed sibling or an ancestor cannot terminate the current part.
        if frame.id != id || (closing && !frame.opened) {
            return Err(Denial::InvalidMultipart);
        }
        if closing {
            stack.pop();
        } else {
            frame.opened = true;
            next = Some((frame.child_depth, Some(frame.digest)));
        }
    }
}

// Apply the shared invisible-character table to long lines without allocating
// or splitting a UTF-8 scalar. The strict profile permits only ASCII space.
fn check_text(mut value: &str) -> Result<(), Denial> {
    while !value.is_empty() {
        let end = value.floor_char_boundary(headers::MAX_FIELD_BYTES);
        let (chunk, tail) = value.split_at_checked(end).ok_or(Denial::InvalidText)?;
        headers::validate_unfolded_value(chunk).map_err(|_| Denial::InvalidText)?;
        if chunk.chars().any(|c| c != ' ' && c.is_whitespace()) {
            return Err(Denial::InvalidText);
        }
        value = tail;
    }
    Ok(())
}

#[derive(Default)]
struct Field {
    literal: String,
    collapsed: String,
}

impl Field {
    fn append(&mut self, text: &str, fold: bool) -> Result<(), Denial> {
        self.literal
            .try_reserve(text.len())
            .map_err(|_| Denial::Capacity)?;
        self.collapsed
            .try_reserve(text.len())
            .map_err(|_| Denial::Capacity)?;
        self.literal.push_str(text);
        if fold {
            // The continuation already has at least one leading space.
            self.collapsed.push(' ');
            self.collapsed.push_str(text.trim_ascii());
        } else {
            self.collapsed.push_str(text);
        }
        Ok(())
    }
}

fn read_entity<'a>(
    raw: &'a str,
    parent_digest: Option<bool>,
    names: &Boundaries,
    policy: Policy,
) -> Result<(Kind, &'a str), Denial> {
    // Only direct multipart children may omit all headers.
    let (block, body) = match (parent_digest, raw.strip_prefix("\r\n")) {
        (Some(_), Some(body)) => ("", body),
        _ => {
            headers::validate_headers(raw.as_bytes()).map_err(|_| Denial::InvalidHeaders)?;
            raw.split_once("\r\n\r\n").ok_or(Denial::InvalidHeaders)?
        }
    };
    let mut content = None;
    let mut transfer = None;
    let mut current: Option<&mut Field> = None;
    for line in block.split_terminator("\r\n") {
        check_text(line)?;
        if names.delimiter(line)?.is_some() {
            return Err(Denial::InvalidMultipart);
        }
        // The shared check has bounded each field and rejected duplicate
        // singletons, orphan continuations and hidden header names.
        let fold = line.starts_with(' ');
        let text = if fold {
            line
        } else {
            let (name, value) = line.split_once(':').ok_or(Denial::InvalidHeaders)?;
            current = if name.eq_ignore_ascii_case("Content-Type") {
                Some(content.insert(Field::default()))
            } else if name.eq_ignore_ascii_case("Content-Transfer-Encoding") {
                Some(transfer.insert(Field::default()))
            } else {
                None
            };
            value
        };
        if let Some(field) = &mut current {
            field.append(text, fold)?;
        }
    }
    let kind = classify(content, parent_digest == Some(true), policy)?;
    if let Some(encoding) = transfer {
        let token = encoding.literal.trim_ascii();
        if token.is_empty() {
            return Err(Denial::InvalidTransfer);
        }
        let encoding =
            TransferEncoding::parse(token.as_bytes()).map_err(|_| Denial::InvalidTransfer)?;
        if !matches!(kind, Kind::Leaf) && encoding != TransferEncoding::Identity {
            return Err(Denial::InvalidTransfer);
        }
    }
    Ok((kind, body))
}

fn classify(content: Option<Field>, digest: bool, policy: Policy) -> Result<Kind, Denial> {
    let default = if digest {
        "message/rfc822"
    } else {
        "text/plain"
    };
    let value = content
        .as_ref()
        .map_or(default, |field| field.literal.as_str());
    parameters::validate_content_type(value.as_bytes()).map_err(|e| match e {
        parameters::Error::Allocation => Denial::Capacity,
        _ => Denial::InvalidContentType,
    })?;
    let (kind, mut params) =
        parse_media_type(value.as_bytes()).map_err(|_| Denial::InvalidContentType)?;
    for param in params.values() {
        check_text(std::str::from_utf8(param).map_err(|_| Denial::InvalidText)?)?;
    }
    let boundary = params.remove(b"boundary".as_slice());
    let Some(subtype) = kind.strip_prefix(b"multipart/") else {
        if boundary.is_some() {
            return Err(Denial::InvalidBoundary);
        }
        return match kind.as_slice() {
            b"message/rfc822" | b"message/global" if policy.allow_embedded_messages => {
                Ok(Kind::Message)
            }
            b"message/rfc822" | b"message/global" => Err(Denial::EmbeddedMessage),
            _ => Ok(Kind::Leaf),
        };
    };
    let bit = match subtype {
        b"mixed" => MIXED,
        b"alternative" => ALTERNATIVE,
        b"related" => RELATED,
        b"digest" => DIGEST,
        b"parallel" => PARALLEL,
        b"signed" => SIGNED,
        b"encrypted" => ENCRYPTED,
        b"report" => REPORT,
        _ => return Err(Denial::DisallowedSubtype),
    };
    if policy.allowed_subtypes & bit == 0 {
        return Err(Denial::DisallowedSubtype);
    }
    let name = boundary.ok_or(Denial::InvalidBoundary)?;
    if name.len() > policy.max_boundary_bytes {
        return Err(Denial::InvalidBoundary);
    }
    validate_boundary(&name).map_err(|_| Denial::InvalidBoundary)?;
    // Require the same assembled boundary under the general walker's
    // whitespace normalization and literal RFC unfolding.
    if let Some(field) = content.filter(|f| f.literal != f.collapsed) {
        let (_, other) =
            parse_media_type(field.collapsed.as_bytes()).map_err(|_| Denial::InvalidContentType)?;
        if other.get(b"boundary".as_slice()) != Some(&name) {
            return Err(Denial::InvalidBoundary);
        }
    }
    Ok(Kind::Multipart {
        name,
        digest: bit == DIGEST,
    })
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::collections::BTreeSet;

    const MAX: Policy = Policy::MAX;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        message_id: 12,
        generation: 9,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(MAX),
    };
    const WRAPPER: &str = "Content-Type: message/rfc822\r\n\r\n";
    const LEAF: &str = "Subject: example\r\n\r\ntext";

    fn multipart(name: &str, children: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/mixed; boundary=\"{name}\"\r\n\r\n");
        for child in children {
            raw.push_str(&format!("--{name}\r\n{child}\r\n"));
        }
        raw.push_str(&format!("--{name}--"));
        raw
    }

    fn check(raw: &str) -> Result<Report, Denial> {
        screen(raw.as_bytes(), MAX)
    }

    #[test]
    fn alternating_containers_share_exact_depth_and_part_budgets() {
        let digest = multipart("d", &[&format!("\r\n{LEAF}")])
            .replace("multipart/mixed", "MuLTiPart/DIGEST");
        let raw = multipart("z", &[&format!("{WRAPPER}{digest}"), "\r\nleaf"]);
        let exact = Policy {
            max_depth: 4,
            max_parts: 6,
            max_wire_bytes: raw.len(),
            max_boundary_bytes: 1,
            ..MAX
        };
        assert_eq!(
            screen(raw.as_bytes(), exact),
            Ok(Report {
                depth: 4,
                parts: 6,
                boundaries: 2
            })
        );
        for (policy, denial) in [
            (
                Policy {
                    max_depth: 3,
                    ..exact
                },
                DepthLimit,
            ),
            (
                Policy {
                    max_parts: 5,
                    ..exact
                },
                PartLimit,
            ),
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..exact
                },
                WireLimit,
            ),
            (
                Policy {
                    allowed_subtypes: MIXED,
                    ..exact
                },
                DisallowedSubtype,
            ),
            (
                Policy {
                    allow_embedded_messages: false,
                    ..exact
                },
                EmbeddedMessage,
            ),
        ] {
            assert_eq!(screen(raw.as_bytes(), policy), Err(denial));
        }
        assert_eq!(
            screen(
                digest.as_bytes(),
                Policy {
                    allow_embedded_messages: false,
                    ..MAX
                }
            ),
            Err(EmbeddedMessage)
        );
        let global = format!("Content-Type: message/global\r\n\r\n{WRAPPER}{LEAF}");
        assert_eq!(check(&global).unwrap().depth, 2);
    }

    #[test]
    fn deep_and_wide_messages_stop_at_inclusive_hard_limits() {
        let raw = format!("{}{LEAF}", WRAPPER.repeat(MAX.max_depth));
        assert_eq!(check(&raw).unwrap().depth, MAX.max_depth);
        assert_eq!(check(&format!("{WRAPPER}{raw}")), Err(DepthLimit));
        let mut raw = LEAF.to_owned();
        for index in 0..MAX.max_depth {
            raw = multipart(&format!("a{index:02}"), &[&raw]);
        }
        assert_eq!(check(&raw).unwrap().depth, MAX.max_depth);
        assert_eq!(check(&multipart("outer", &[&raw])), Err(DepthLimit));
        let mut children = vec!["\r\n"; MAX.max_parts - 1];
        assert_eq!(
            check(&multipart("w", &children)).unwrap().parts,
            MAX.max_parts
        );
        children.push("\r\n");
        assert_eq!(check(&multipart("w", &children)), Err(PartLimit));
        assert_eq!(increment(usize::MAX), Err(Overflow));
    }

    #[test]
    fn names_remain_unique_and_prefix_free_after_close_and_across_wrappers() {
        for (a, b, error) in [
            ("abc", "abc", DuplicateBoundary),
            ("abc", "abcd", PrefixCollision),
            ("abc--", "abc", PrefixCollision),
        ] {
            let first = multipart(a, &[LEAF]);
            let inner = format!("{WRAPPER}{}", multipart(b, &[LEAF]));
            assert_eq!(check(&multipart(a, &[&inner])), Err(error));
            assert_eq!(
                check(&multipart("root", &[&first, LEAF, &inner])),
                Err(error)
            );
        }
        let a = multipart("Case", &[LEAF]);
        let b = multipart("case", &[LEAF]);
        assert_eq!(
            check(&multipart("middle", &[&a, &b])).unwrap().boundaries,
            3
        );
        assert_eq!(
            check(&multipart("middle", &[&a, "\r\n--Case--"])),
            Err(InvalidMultipart)
        );
    }

    #[test]
    fn assembled_boundary_grammar_and_octet_limits() {
        for name in [" A  b", "'()+_,-./:=?", &"b".repeat(70)] {
            assert!(check(&multipart(name, &["\r\n"])).is_ok());
        }
        for name in ["", "x ", "a@b", "x%", &"b".repeat(71)] {
            assert_eq!(check(&multipart(name, &[LEAF])), Err(InvalidBoundary));
        }
        let raw = concat!(
            "Content-Type: multipart/alternative;\r\n",
            " BOUNDARY*0*=UTF-8''%61; boundary*1=bc\r\n\r\n",
            "pre\r\n--abc  \r\n\r\nok\r\n--abc--\r\npost"
        );
        assert!(check(raw).is_ok());
        assert_eq!(check(&multipart("ab", &[raw])), Err(PrefixCollision));
        assert_eq!(
            screen(
                raw.as_bytes(),
                Policy {
                    max_boundary_bytes: 2,
                    ..MAX
                }
            ),
            Err(InvalidBoundary)
        );
        for invalid in [
            "multipart/mixed",
            "multipart/mixed; boundary=x; BOUNDARY=y",
            "multipart/mixed; boundary=x; boundary*=UTF-8''x",
            "multipart/mixed; boundary=\"a\r\n  b\"",
            "multipart/unknown; boundary=x",
            "text/plain; boundary=x",
            "text/plain; name*=UTF-8''x%C2%A0",
            "text/plain\r\n Content-Type: multipart/mixed",
            "text/plain\r\nContent-Type: multipart/mixed",
            "message/rfc822\r\nContent-Transfer-Encoding: base64",
            "multipart/mixed; boundary=x\r\nContent-Transfer-Encoding: quoted-printable",
        ] {
            let raw = format!("Content-Type: {invalid}\r\n\r\n--x\r\n\r\nok\r\n--x--");
            assert!(check(&raw).is_err());
        }
    }

    #[test]
    fn malformed_framing_cannot_supply_partial_success() {
        let valid = multipart("a", &[&multipart("b", &["\r\nbody"])]);
        for raw in [
            valid.replace("--b--\r\n", ""),
            valid.replace("--b\r\n\r\nbody\r\n", ""),
            valid.replace("--a--", ""),
            valid.replace("--b--", "--b--junk"),
            valid.replace("--b--", " --b--"),
            valid.replace("--b--", "--b--\r\n--b--"),
            valid.replace("--a--", "--a\r\nbroken\r\n--a--"),
            valid.replace("body", "body\n--a"),
            valid.replace("\r\n", "\n"),
            multipart("a", &[WRAPPER.trim_end()]),
            WRAPPER.to_owned(),
            String::new(),
        ] {
            assert!(check(&raw).is_err());
        }
    }

    #[test]
    fn reject_invisibles_in_all_wire_regions_and_decoded_parameters() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{200f}',
                '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
        {
            assert!(check(&multipart(&format!("a{c}b"), &[LEAF])).is_err());
            assert!(check(&format!("From: a{c}b\r\n\r\nok")).is_err());
            assert!(check(&multipart("x", &[&format!("\r\na{c}b")])).is_err());
            assert!(check(&format!("{}\r\na{c}b", multipart("x", &[LEAF]))).is_err());
        }
        let long = format!(
            "{LEAF}{}é\u{202e}",
            "x".repeat(headers::MAX_FIELD_BYTES - 5)
        );
        assert_eq!(check(&long), Err(InvalidText));
        for escape in ["%0C", "%E1%85%9F", "%EF%B8%8F", "%F3%A0%84%80"] {
            assert!(check(&format!(
                "Content-Type: text/plain; name*=UTF-8''x{escape}\r\n\r\n"
            ))
            .is_err());
        }
    }

    #[test]
    fn diagnostics_are_fixed_categories_and_counts_only() {
        let raw = multipart(
            "private-boundary",
            &["From: private-sender\r\n\r\nprivate-body"],
        );
        let report = check(&raw).unwrap();
        let error = check(&multipart("private", &[&raw])).unwrap_err();
        assert!(!format!("{report:?} {error:?} {error}").contains("private"));
        assert!(std::error::Error::source(&error).is_none());
    }

    struct Grants {
        permissions: BTreeSet<String>,
        classes: BTreeSet<String>,
    }

    fn grants() -> Grants {
        Grants {
            permissions: BTreeSet::from(["mail.security".into()]),
            classes: BTreeSet::from(["security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Grants, tenant: i64) -> Access<'a> {
        Access {
            user: (3, 5),
            admin: (3, 5),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    fn guard() -> Guard<bool, Grants, [u8; 32]> {
        Guard::with_host(BINDING, MAX, project, std::convert::identity).unwrap()
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: BINDING,
            scan_digest: [key; 32],
            expires_at: 10,
            raw: LEAF.as_bytes(),
        }
    }

    #[test]
    fn resource_version_is_independent_of_matching_direct_sessions() {
        let admin = grants();
        let valid = || project(&true, &admin, 7);
        assert_ne!(valid().user.1, BINDING.generation);
        assert_eq!(authorize(valid(), 7), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        for bad in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (2, 5),
                ..valid()
            },
            Access {
                admin: (3, 6),
                ..valid()
            },
            Access {
                user: (3, 0),
                admin: (3, 0),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
        ] {
            assert_eq!(authorize(bad, 7), Err(Forbidden));
        }
        let mut admin = grants();
        admin.permissions = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        assert_eq!(authorize(project(&true, &admin, 7), 7), Ok(()));
        for extra in ["users.impersonate", "audit.read", "mail.*", "unknown"] {
            admin.permissions = BTreeSet::from(["mail.security".into(), extra.into()]);
            assert_eq!(authorize(project(&true, &admin, 7), 7), Err(Forbidden));
        }
        admin.permissions = BTreeSet::from(["security.write".into()]);
        assert_eq!(authorize(project(&true, &admin, 7), 7), Err(Forbidden));
    }

    #[test]
    fn binding_then_terminal_then_authority_before_quarantine_or_input() {
        let mut guard = guard();
        let admin = grants();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let stopped = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..LIVE
        };
        let foreign = Binding {
            message_id: 13,
            ..BINDING
        };
        for live in [quarantine, stopped] {
            let bad = Request {
                binding: foreign,
                ..request(0)
            };
            assert_eq!(
                guard.inspect(&false, &admin, &live, bad, -1),
                Err(InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Live {
                    binding: foreign,
                    ..live
                }),
                Err(InvalidBinding)
            );
        }
        assert_eq!(guard.observe(&LIVE), Ok(()));
        for live in [
            LIVE,
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
        ] {
            assert_eq!(
                guard.inspect(&false, &admin, &live, request(0), i64::MAX),
                Err(Forbidden)
            );
        }
        assert_eq!(
            guard.inspect(&true, &admin, &quarantine, request(0), 1),
            Err(Quarantined)
        );
        assert!(guard.inspect(&true, &admin, &LIVE, request(1), 1).is_ok());
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            let live = Live {
                state: State::Stopped(reason),
                ..stopped
            };
            assert_eq!(
                guard.inspect(&false, &admin, &live, request(0), -1),
                Err(Stopped(reason))
            );
            assert_eq!(guard.observe(&LIVE), Err(Stopped(reason)));
        }
        for binding in [
            foreign,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 10,
                ..BINDING
            },
        ] {
            assert_eq!(
                guard.inspect(
                    &true,
                    &admin,
                    &LIVE,
                    Request {
                        binding,
                        ..request(1)
                    },
                    1
                ),
                Err(InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Live { binding, ..LIVE }),
                Err(InvalidBinding)
            );
        }
        assert_eq!(
            guard.observe(&Live {
                state: State::Stopped(Terminal::Disabled),
                ..LIVE
            }),
            Err(Stopped(Terminal::LegalHold))
        );
    }

    #[test]
    fn a_failed_scan_tightens_all_caps_despite_stale_live_policy() {
        let mut guard = guard();
        let admin = grants();
        let tight = Policy {
            max_wire_bytes: 256,
            max_parts: 2,
            max_depth: 1,
            max_boundary_bytes: 2,
            allowed_subtypes: MIXED,
            allow_embedded_messages: false,
            max_ttl_seconds: 5,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        let bad = Request {
            raw: b"",
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &live, bad, 5),
            Err(InvalidHeaders)
        );
        let wide = multipart("a", &[LEAF, LEAF]);
        let deep = multipart("a", &[&multipart("b", &[LEAF])]);
        let other = multipart("a", &[LEAF]).replace("mixed", "related");
        for (raw, error) in [
            (wide, PartLimit),
            (deep, DepthLimit),
            (other, DisallowedSubtype),
            (multipart("abc", &[LEAF]), InvalidBoundary),
            (format!("{WRAPPER}{LEAF}"), EmbeddedMessage),
            ("x".repeat(257), WireLimit),
        ] {
            let req = Request {
                raw: raw.as_bytes(),
                ..request(1)
            };
            assert_eq!(guard.inspect(&true, &admin, &LIVE, req, 5), Err(error));
            assert_eq!(guard.held_floor, tight);
        }
        let long = Request {
            expires_at: 11,
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, long, 5),
            Err(InvalidScan)
        );
        assert!(guard.inspect(&true, &admin, &LIVE, request(1), 5).is_ok());
    }

    #[test]
    fn invalid_and_disjoint_policy_or_bad_clock_cannot_expire_receipts() {
        let mut guard = guard();
        let admin = grants();
        let held = Policy {
            allowed_subtypes: MIXED,
            ..MAX
        };
        let live = Live {
            policy: Some(held),
            ..LIVE
        };
        assert!(guard.inspect(&true, &admin, &live, request(1), 2).is_ok());
        let tight = Policy {
            max_depth: 1,
            ..MAX
        };
        let disjoint = Policy {
            allowed_subtypes: RELATED,
            ..tight
        };
        assert!(disjoint.validated().is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_subtypes: 0,
                ..tight
            }),
            Some(Policy {
                max_wire_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_depth: usize::MAX,
                ..tight
            }),
            Some(Policy {
                max_parts: 0,
                ..tight
            }),
            Some(Policy {
                max_boundary_bytes: 71,
                ..tight
            }),
            Some(Policy {
                max_ttl_seconds: i64::MAX,
                ..tight
            }),
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                guard.inspect(&true, &admin, &invalid, request(2), 20),
                Err(InvalidPolicy)
            );
            assert_eq!((guard.held_floor, guard.last_now), (held, 2));
            assert_eq!(guard.receipts, [([1; 32], 10)]);
        }
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                guard.inspect(&true, &admin, &live, request(2), now),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.inspect(&false, &admin, &live, request(2), 20),
            Err(Forbidden)
        );
        assert_eq!((guard.held_floor, guard.last_now), (held, 2));
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 3),
            Err(Replay)
        );
    }

    #[test]
    fn scan_keys_are_nonzero_independent_bounded_and_reclaimed_at_expiry() {
        let mut guard = guard();
        let admin = grants();
        for req in [
            request(0),
            Request {
                expires_at: i64::MIN,
                ..request(1)
            },
            Request {
                expires_at: i64::MAX,
                ..request(1)
            },
        ] {
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, req, 1),
                Err(InvalidScan)
            );
        }
        assert!(guard.inspect(&true, &admin, &LIVE, request(1), 1).is_ok());
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 1),
            Err(Replay)
        );
        let other = Request {
            expires_at: 11,
            ..request(2)
        };
        assert!(guard.inspect(&true, &admin, &LIVE, other, 1).is_ok());
        guard.receipts.resize(MAX_RECEIPTS, ([3; 32], 10));
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(4), 2),
            Err(Capacity)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1), 10),
            Err(InvalidScan)
        );
        assert_eq!(guard.receipts, [([2; 32], 11)]);
        let next = Request {
            expires_at: 12,
            ..request(4)
        };
        assert!(guard.inspect(&true, &admin, &LIVE, next, 10).is_ok());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2046_0101_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_wire_and_sibling_prefixes(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            name in "[a-zA-Z0-9]{1,60}",
            suffix in "[a-zA-Z0-9]{1,10}",
        ) {
            if let Ok(report) = screen(&bytes, MAX) {
                prop_assert!(report.depth <= MAX.max_depth);
                prop_assert!((1..=MAX.max_parts).contains(&report.parts));
            }
            let short = multipart(&name, &[LEAF]);
            let long = multipart(&format!("{name}{suffix}"), &[LEAF]);
            for (a,b) in [(&short,&long),(&long,&short)] {
                prop_assert_eq!(check(&multipart("_", &[a,b])),Err(PrefixCollision));
            }
        }
    }
}
