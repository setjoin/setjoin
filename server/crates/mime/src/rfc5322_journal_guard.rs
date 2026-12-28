//! Stage B (#1554/#1567). Admit a complete journal copy against independent
//! transport and live authorization evidence. Neither a journal marker nor
//! a valid multipart boundary authenticates a report. No storage or delivery.
#![forbid(unsafe_code)]

use std::{borrow::Cow, fmt};

use sha2::{Digest, Sha256};

use crate::journal_envelope::{self as journal, JournalEnvelope, JournalError};
pub use crate::mime_inline_cid_spoof_guard::Access;
use crate::mime_inline_cid_spoof_guard::SECURITY_PERMISSIONS;
use crate::mime_nested_rfc822_depth_guard as mime;
pub use crate::mime_nested_rfc822_depth_guard::Policy;
use crate::nested_multipart_depth_guard::Policy as Limits;

const MAX_ROOT_HEADER_BYTES: usize = 64 << 10;

/// One immutable message. The owner is the resource owner, which can differ
/// from the authorized compliance operator.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub message_id: i64,
    pub generation: u64,
}

/// Trusted live selection for this actor, session and message only. Supply
/// None on revocation, quarantine, incomplete policy or failed lookup.
pub struct Grant {
    pub binding: Binding,
    pub actor_id: i64,
    pub session_generation: u64,
    pub policy: Policy,
}

/// Immutable queue evidence. Obtain both P1 and the P2 digest independently
/// of the proposed bytes. Never infer the envelope from visible recipients.
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub envelope: &'a JournalEnvelope<'a>,
    pub original_sha256: [u8; 32],
    pub already_journaled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    AlreadyJournaled,
    OriginalMismatch,
    EnvelopeMismatch,
    Mime(mime::Error),
    Journal(JournalError),
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Journal admission failed ({self:?})")
    }
}

impl std::error::Error for Denial {}

/// Construct from live sealed principals in the trusted host. The MIME crate
/// has no runtime dependency on the host's authorization implementation.
#[macro_export]
macro_rules! rfc5322_journal_guard {
    ($user:expr, $admin:expr, $grant:expr, $snapshot:expr $(,)?) => {{
        let user: &::setjoin_authz::principals::UserPrincipal = $user;
        let admin: &::setjoin_authz::principals::AdminPrincipal = $admin;
        let snapshot = $snapshot;
        let access = $crate::rfc5322_journal_guard::Access {
            user: (user.user().get(), user.generation().0),
            admin: (admin.actor().get(), admin.generation().0),
            direct: user.domain_id() == Some(snapshot.binding.tenant_id)
                && !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: match admin.role_group_ids() {
                [id] if *id > 0 => 1,
                _ => 0,
            },
            unconfined: admin.is_unconfined(),
            global_any: admin.global_any($crate::mime_inline_cid_spoof_guard::SECURITY_PERMISSIONS),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        };
        $crate::rfc5322_journal_guard::Guard::with_host(access, $grant, snapshot)
    }};
}

/// Use once under the same live selection that authorized the operation.
pub struct Guard<'a> {
    snapshot: Snapshot<'a>,
    policy: Policy,
}

/// Confidential archive output. A verified report borrows the entire input.
/// Its original always borrows the exact P2 octets, including terminal CRLF.
#[must_use]
pub struct Report<'a> {
    wire: Cow<'a, [u8]>,
    original: &'a [u8],
    counts: mime::Report,
}

impl Report<'_> {
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn original(&self) -> &[u8] {
        self.original
    }

    pub fn counts(&self) -> mime::Report {
        self.counts
    }
}

macro_rules! redacted {
    ($($name:ty),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " [redacted]"))
            }
        }
    )+};
}

redacted!(Binding, Grant, Snapshot<'_>, Guard<'_>, Report<'_>);

impl<'a> Guard<'a> {
    /// Host macro hook. Never populate access, grant or snapshot from a request.
    #[doc(hidden)]
    pub fn with_host(
        access: Access<'_>,
        grant: Option<Grant>,
        snapshot: Snapshot<'a>,
    ) -> Result<Self, Denial> {
        let grant = grant.ok_or(Denial::Forbidden)?;
        let binding = snapshot.binding;
        if binding.tenant_id <= 0
            || binding.owner_id <= 0
            || binding.message_id <= 0
            || binding.generation == 0
            || grant.binding != binding
            || grant.actor_id <= 0
            || grant.session_generation == 0
            || access.user != (grant.actor_id, grant.session_generation)
            || access.admin != access.user
            || !access.direct
            || access.admin_scope != Some(binding.tenant_id)
            || access.roles != 1
            || !access.unconfined
            || access.global_any
            || access
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || !access.permissions.contains("compliance.write")
            || access.permissions.len() > SECURITY_PERMISSIONS.len()
            || access
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        grant.policy.validate().map_err(Denial::Mime)?;
        if snapshot.already_journaled {
            return Err(Denial::AlreadyJournaled);
        }
        if snapshot.original_sha256 == [0; 32] {
            return Err(Denial::OriginalMismatch);
        }
        Ok(Self {
            snapshot,
            policy: grant.policy,
        })
    }

    /// Build only after checking the complete original against the queue pin.
    pub fn build<'m>(self, original: &'m [u8]) -> Result<Report<'m>, Denial> {
        let counts = self.inspect(original)?;
        let bytes = journal::build_journal_envelope(self.snapshot.envelope, original)
            .map_err(Denial::Journal)?;
        Ok(Report {
            wire: Cow::Owned(bytes),
            original,
            counts,
        })
    }

    /// Require canonical framing, exact P1 ordering and the pinned P2 bytes.
    pub fn verify<'m>(self, wire: &'m [u8]) -> Result<Report<'m>, Denial> {
        let max =
            self.policy.max_wire_bytes + journal::MAX_METADATA_BYTES + journal::MAX_FRAMING_BYTES;
        if wire.len() > max {
            return Err(Denial::Journal(JournalError::MessageSize));
        }
        let (envelope, original) =
            journal::parse_journal_envelope(wire).map_err(Denial::Journal)?;
        if &envelope != self.snapshot.envelope {
            return Err(Denial::EnvelopeMismatch);
        }
        let counts = self.inspect(original)?;
        Ok(Report {
            wire: Cow::Borrowed(wire),
            original,
            counts,
        })
    }

    fn inspect(&self, original: &[u8]) -> Result<mime::Report, Denial> {
        let mut fields_left = Limits::MAX.max_headers;
        let mut bytes_left = Limits::MAX.max_header_bytes;
        let id = self.snapshot.envelope.message_id;
        let counts = mime::inspect_with_headers(original, self.policy, |depth, block, fields| {
            fields_left = fields_left
                .checked_sub(fields)
                .ok_or(mime::Error::HeaderLimit)?;
            // The walker omits the last field's CRLF and the empty separator.
            let size = if fields == 0 { 0 } else { block.len() + 2 };
            if depth == 0 && size + 2 > MAX_ROOT_HEADER_BYTES {
                return Err(mime::Error::HeaderLimit);
            }
            bytes_left = bytes_left
                .checked_sub(size)
                .ok_or(mime::Error::HeaderLimit)?;
            check_fields(block, (depth == 0).then_some(id))
        })
        .map_err(Denial::Mime)?;
        let digest: [u8; 32] = Sha256::digest(original).into();
        if digest != self.snapshot.original_sha256 {
            return Err(Denial::OriginalMismatch);
        }
        Ok(counts)
    }
}

// The walker has already checked physical framing, folds and case-insensitive
// singleton uniqueness. Only the outer message links to the transport ID.
fn check_fields(block: &str, expected_id: Option<&str>) -> Result<(), mime::Error> {
    use mime::Error::InvalidHeaders;

    if block.is_empty() {
        return Ok(());
    }
    let unfolded = crate::unfold_headers(block.as_bytes());
    let text = std::str::from_utf8(&unfolded).map_err(|_| InvalidHeaders)?;
    let mut authors = 0;
    let mut sender = false;
    let mut message_id = None;
    for line in text.split('\n') {
        let (name, value) = line.split_once(':').ok_or(InvalidHeaders)?;
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case("Message-ID") {
            journal::message_id(value).map_err(|_| InvalidHeaders)?;
            message_id = Some(value);
        } else if name.eq_ignore_ascii_case("From") {
            authors = crate::parse_address_list_raw(value.as_bytes())
                .map_err(|_| InvalidHeaders)?
                .len();
            if authors == 0 {
                return Err(InvalidHeaders);
            }
        } else if name.eq_ignore_ascii_case("Sender") {
            crate::parse_address(value.as_bytes()).map_err(|_| InvalidHeaders)?;
            sender = true;
        } else if ["To", "Cc", "Reply-To"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
            || (name.eq_ignore_ascii_case("Bcc") && !value.is_empty())
        {
            crate::parse_address_list_raw(value.as_bytes()).map_err(|_| InvalidHeaders)?;
        } else if expected_id.is_some() && name.eq_ignore_ascii_case("X-MS-Journal-Report") {
            return Err(InvalidHeaders);
        }
    }
    if (authors > 1 && !sender)
        || (expected_id.is_some() && (authors == 0 || message_id != expected_id))
    {
        return Err(InvalidHeaders);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
