//! Owner-only RFC 8621 Email/parse admission. Keep one guard per binding and replay
//! terminal observations before reuse. Serialize publication with revocation.
//! Prepare against scoped metadata before reading content. Enforce the returned
//! limits during the MIME walk and accept the complete batch before publishing.
//! These ceilings are local resource limits. The caller still needs a current
//! read capability and must execute exactly the validated property projection.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::HashSet;

pub const MAX_BLOB_IDS: usize = 25;
pub const MAX_TOTAL_BLOB_BYTES: u64 = crate::blob_copy_quota_guard::MAX_BLOB_BYTES;
pub const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_BODY_VALUE_BYTES: usize = 1024 * 1024;
pub const MAX_PROPERTIES: usize = 64;
/// Match the MIME walk. The root is at depth zero.
pub const MAX_NESTING_DEPTH: usize = 20;
const MAX_PROPERTY_BYTES: usize = 255;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Project fresh sealed principals from the same admission for each check.
pub struct Proof {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Proof {
    pub fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.user != self.mailbox_actor
            || self.account_id != binding.account_id
            || !self.owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_blob_ids: usize,
    pub max_total_blob_bytes: u64,
    pub max_header_value_bytes: usize,
    pub max_body_value_bytes: usize,
    pub max_properties: usize,
    pub max_nesting_depth: usize,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_BLOB_IDS).contains(&self.max_blob_ids)
            || !(1..=MAX_TOTAL_BLOB_BYTES).contains(&self.max_total_blob_bytes)
            || !(1..=MAX_HEADER_VALUE_BYTES).contains(&self.max_header_value_bytes)
            || !(1..=MAX_BODY_VALUE_BYTES).contains(&self.max_body_value_bytes)
            || !(1..=MAX_PROPERTIES).contains(&self.max_properties)
            || !(1..=MAX_NESTING_DEPTH).contains(&self.max_nesting_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Readable,
    Unavailable,
    Revoked,
    Suspended,
}

/// Independent server evidence. Supply terminal states even without a policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Strictly decoded arguments. Expand default property lists and preserve
/// duplicates. Omitted byte limits use policy. Explicit zero cannot uncap a read.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub account_id: MailboxId,
    /// Original blobIds in order, encoded as lowercase SHA-256 hex.
    pub blob_ids: &'a [&'a str],
    pub properties: &'a [&'a str],
    pub body_properties: &'a [&'a str],
    /// Local maxHeaderValueBytes extension, per unfolded header value.
    pub max_header_value_bytes: Option<usize>,
    /// maxBodyValueBytes applies independently to each returned body value.
    pub max_body_value_bytes: Option<usize>,
}

/// Positive, scoped storage evidence. Never source sizes from the request.
#[derive(Clone, Copy)]
pub struct Blob {
    pub binding: Binding,
    pub sha256: Digest,
    pub bytes: u64,
}

/// Report the measured input digest and length and peak decoded UTF-8 value
/// sizes. Count both multipart and encapsulated message edges for depth.
#[derive(Clone, Copy)]
pub struct Report {
    pub input: Blob,
    pub depth: usize,
    pub header_value_bytes: usize,
    pub body_value_bytes: usize,
}

/// Fixed diagnostics only. No selectors, message text or partial results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    Suspended,
    InvalidTime,
    InvalidPolicy,
    InvalidBlobIds,
    InvalidProperties,
    HeaderTooLarge,
    BodyTooLarge,
    TooDeep,
    TooManyBytes,
    Overflow,
    Capacity,
}

fn check_properties(request: Request<'_>, limit: usize) -> Result<usize, Denial> {
    let count = request
        .properties
        .len()
        .checked_add(request.body_properties.len())
        .filter(|&n| n <= limit)
        .ok_or(Denial::InvalidProperties)?;
    let mut seen = HashSet::new();
    seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
    for list in [request.properties, request.body_properties] {
        seen.clear();
        for &name in list {
            if !(1..=MAX_PROPERTY_BYTES).contains(&name.len())
                || !name.bytes().all(|b| b.is_ascii_graphic())
                || !seen.insert(name)
            {
                return Err(Denial::InvalidProperties);
            }
        }
    }
    Ok(count)
}

fn pin(id: Digest) -> CtOutput<Sha256> {
    CtOutput::new(id.0.into())
}

struct PinnedBlob {
    digest: CtOutput<Sha256>,
    bytes: u64,
}

/// Single-use batch. Read at most the pinned sizes, in request order.
#[must_use]
pub struct Prepared {
    binding: Binding,
    blobs: Vec<PinnedBlob>,
    total_bytes: u64,
    property_count: usize,
    header_limit: usize,
    body_limit: usize,
    depth_limit: usize,
}

impl Prepared {
    pub fn blob_sizes(&self) -> impl Iterator<Item = u64> + '_ {
        self.blobs.iter().map(|blob| blob.bytes)
    }

    pub fn max_header_value_bytes(&self) -> usize {
        self.header_limit
    }

    pub fn max_body_value_bytes(&self) -> usize {
        self.body_limit
    }

    /// Check before descending into each child, including message/rfc822.
    pub fn check_depth(&self, depth: usize) -> Result<(), Denial> {
        if depth > self.depth_limit {
            return Err(Denial::TooDeep);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    last_now: i64,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless observation only. Success here grants no read authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Revoked => Denial::Revoked,
            State::Suspended => Denial::Suspended,
            State::Readable | State::Unavailable => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn authorize(&mut self, proof: &Proof, live: Live, now: i64) -> Result<Policy, Denial> {
        self.observe(live)?;
        proof.require_direct_user(self.binding)?;
        if !matches!(live.state, State::Readable) {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        Ok(policy)
    }

    /// Validate the whole request before the first scoped metadata lookup.
    /// Return None for inaccessible, missing or ambiguous records.
    pub fn prepare(
        &mut self,
        proof: &Proof,
        live: Live,
        request: Request<'_>,
        now: i64,
        mut resolve: impl FnMut(Binding, Digest) -> Option<Blob>,
    ) -> Result<Prepared, Denial> {
        let policy = self.authorize(proof, live, now)?;
        if request.account_id != self.binding.account_id {
            return Err(Denial::Forbidden);
        }
        if !(1..=policy.max_blob_ids).contains(&request.blob_ids.len()) {
            return Err(Denial::InvalidBlobIds);
        }
        let header_limit = request
            .max_header_value_bytes
            .unwrap_or(policy.max_header_value_bytes);
        let body_limit = request
            .max_body_value_bytes
            .unwrap_or(policy.max_body_value_bytes);
        if !(1..=policy.max_header_value_bytes).contains(&header_limit) {
            return Err(Denial::HeaderTooLarge);
        }
        if !(1..=policy.max_body_value_bytes).contains(&body_limit) {
            return Err(Denial::BodyTooLarge);
        }
        let property_count = check_properties(request, policy.max_properties)?;
        let empty = CtOutput::<Sha256>::new(Sha256::digest([]));
        let mut blobs: Vec<PinnedBlob> = Vec::new();
        blobs
            .try_reserve(request.blob_ids.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in request.blob_ids {
            let digest = pin(Digest::from_hex(raw).map_err(|_| Denial::InvalidBlobIds)?);
            if digest == pin(Digest([0; 32]))
                || digest == empty
                || blobs.iter().any(|b| b.digest == digest)
            {
                return Err(Denial::InvalidBlobIds);
            }
            blobs.push(PinnedBlob { digest, bytes: 0 });
        }

        for item in &mut blobs {
            let id = Digest(item.digest.clone().into_bytes().into());
            let blob = resolve(self.binding, id).ok_or(Denial::Forbidden)?;
            if blob.binding != self.binding || pin(blob.sha256) != item.digest || blob.bytes == 0 {
                return Err(Denial::Forbidden);
            }
            item.bytes = blob.bytes;
        }
        let total_bytes = blobs
            .iter()
            .try_fold(0_u64, |n, b| n.checked_add(b.bytes).ok_or(Denial::Overflow))?;
        if total_bytes > policy.max_total_blob_bytes {
            return Err(Denial::TooManyBytes);
        }
        self.last_now = now;
        Ok(Prepared {
            binding: self.binding,
            blobs,
            total_bytes,
            property_count,
            header_limit,
            body_limit,
            depth_limit: policy.max_nesting_depth,
        })
    }

    /// Recheck live authority and policy before releasing any parsed values.
    /// Require one independently measured report per pinned input, in order.
    pub fn accept(
        &mut self,
        proof: &Proof,
        live: Live,
        batch: Prepared,
        reports: &[Report],
        now: i64,
    ) -> Result<(), Denial> {
        let policy = self.authorize(proof, live, now)?;
        if batch.binding != self.binding
            || reports.len() != batch.blobs.len()
            || batch.blobs.len() > policy.max_blob_ids
            || batch.total_bytes > policy.max_total_blob_bytes
            || batch.property_count > policy.max_properties
            || batch.header_limit > policy.max_header_value_bytes
            || batch.body_limit > policy.max_body_value_bytes
            || batch.depth_limit > policy.max_nesting_depth
        {
            return Err(Denial::Forbidden);
        }
        for (report, expected) in reports.iter().zip(&batch.blobs) {
            if report.input.binding != self.binding
                || pin(report.input.sha256) != expected.digest
                || report.input.bytes != expected.bytes
            {
                return Err(Denial::Forbidden);
            }
        }
        for report in reports {
            batch.check_depth(report.depth)?;
            if report.header_value_bytes > batch.header_limit {
                return Err(Denial::HeaderTooLarge);
            }
            if report.body_value_bytes > batch.body_limit {
                return Err(Denial::BodyTooLarge);
            }
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const ID: &str = "abababababababababababababababababababababababababababababababab";
    const OTHER: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_blob_ids: 2,
        max_total_blob_bytes: 10,
        max_header_value_bytes: 8,
        max_body_value_bytes: 16,
        max_properties: 3,
        max_nesting_depth: 2,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn proof() -> Proof {
        let b = binding();
        Proof {
            domain_id: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account_id: b.account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Readable,
            policy: Some(POLICY),
        }
    }

    fn request() -> Request<'static> {
        Request {
            account_id: binding().account_id,
            blob_ids: &[ID, OTHER],
            properties: &["subject", "bodyValues"],
            body_properties: &["partId"],
            max_header_value_bytes: None,
            max_body_value_bytes: None,
        }
    }

    fn blob(sha256: Digest) -> Blob {
        Blob {
            binding: binding(),
            sha256,
            bytes: 5,
        }
    }

    fn resolve(scope: Binding, id: Digest) -> Option<Blob> {
        assert!(scope == binding());
        Some(blob(id))
    }

    fn reports() -> [Report; 2] {
        [ID, OTHER].map(|id| Report {
            input: blob(Digest::from_hex(id).unwrap()),
            depth: 2,
            header_value_bytes: 8,
            body_value_bytes: 16,
        })
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn denied(g: &mut Guard, p: &Proof, l: Live, r: Request<'_>, now: i64, reason: Denial) {
        let result = g.prepare(p, l, r, now, |_, _| panic!("unexpected lookup"));
        assert_eq!(result.err(), Some(reason));
    }

    #[test]
    fn inclusive_limits_and_omitted_caps() {
        let mut g = guard();
        let batch = g.prepare(&proof(), live(), request(), 0, resolve).unwrap();
        assert!(batch.blob_sizes().eq([5, 5]));
        assert_eq!(batch.max_header_value_bytes(), 8);
        assert_eq!(batch.max_body_value_bytes(), 16);
        assert_eq!(batch.check_depth(0), Ok(()));
        assert_eq!(batch.check_depth(2), Ok(()));
        assert_eq!(batch.check_depth(3), Err(TooDeep));
        assert_eq!(g.accept(&proof(), live(), batch, &reports(), 1), Ok(()));
        denied(&mut g, &proof(), live(), request(), 0, InvalidTime);
    }

    #[test]
    fn direct_owner_and_account_are_required_before_lookup() {
        let other = ActorId::new(5).unwrap();
        let account_id = MailboxId::new(6).unwrap();
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(Guard::new(b).err(), Some(Forbidden));
        }
        for p in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(2),
                ..proof()
            },
            Proof {
                user: (other, Generation(4)),
                mailbox_actor: (other, Generation(4)),
                ..proof()
            },
            Proof {
                mailbox_actor: (other, Generation(4)),
                ..proof()
            },
            Proof {
                mailbox_actor: (binding().user_id, Generation(0)),
                ..proof()
            },
            Proof {
                user: (binding().user_id, Generation(5)),
                ..proof()
            },
            Proof {
                account_id,
                ..proof()
            },
            Proof {
                owner: false,
                ..proof()
            },
            Proof {
                guest: true,
                ..proof()
            },
            Proof {
                impersonated: true,
                ..proof()
            },
            Proof {
                agent: true,
                ..proof()
            },
        ] {
            denied(&mut guard(), &p, live(), request(), 0, Forbidden);
        }
        denied(
            &mut guard(),
            &proof(),
            live(),
            Request {
                account_id,
                ..request()
            },
            0,
            Forbidden,
        );
    }

    #[test]
    fn binding_precedes_latches_and_matching_terminal_evidence_always_wins() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Suspended, Suspended)] {
            let mut g = guard();
            let end = Live {
                state,
                policy: None,
                ..live()
            };
            let foreign = [
                Binding {
                    tenant_id: 2,
                    ..binding()
                },
                Binding {
                    account_id: MailboxId::new(5).unwrap(),
                    ..binding()
                },
                Binding {
                    user_id: ActorId::new(5).unwrap(),
                    ..binding()
                },
                Binding {
                    generation: Generation(5),
                    ..binding()
                },
            ];
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, ..end }), Err(Forbidden));
            }
            let unavailable = Live {
                state: State::Unavailable,
                ..live()
            };
            denied(&mut g, &proof(), unavailable, request(), 0, Forbidden);
            assert_eq!(g.observe(live()), Ok(()));
            denied(
                &mut g,
                &Proof {
                    guest: true,
                    ..proof()
                },
                end,
                request(),
                -1,
                reason,
            );
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, ..end }), Err(Forbidden));
            }
            denied(&mut g, &proof(), unavailable, request(), i64::MAX, reason);
            denied(&mut g, &proof(), live(), request(), 1, reason);
            let mut independent = guard();
            assert_eq!(independent.observe(end), Err(reason));
            assert_eq!(independent.observe(live()), Err(reason));
        }
    }

    #[test]
    fn bad_policy_and_time_cannot_advance_the_clock() {
        let mut g = guard();
        for now in [-1, i64::MAX] {
            denied(&mut g, &proof(), live(), request(), now, InvalidTime);
        }
        denied(
            &mut g,
            &proof(),
            Live {
                policy: None,
                ..live()
            },
            request(),
            9,
            InvalidPolicy,
        );
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_blob_ids: 0,
                ..POLICY
            },
            Policy {
                max_blob_ids: 26,
                ..POLICY
            },
            Policy {
                max_total_blob_bytes: 0,
                ..POLICY
            },
            Policy {
                max_total_blob_bytes: MAX_TOTAL_BLOB_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_header_value_bytes: 0,
                ..POLICY
            },
            Policy {
                max_header_value_bytes: MAX_HEADER_VALUE_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_body_value_bytes: 0,
                ..POLICY
            },
            Policy {
                max_body_value_bytes: MAX_BODY_VALUE_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_properties: 0,
                ..POLICY
            },
            Policy {
                max_properties: MAX_PROPERTIES + 1,
                ..POLICY
            },
            Policy {
                max_nesting_depth: 0,
                ..POLICY
            },
            Policy {
                max_nesting_depth: MAX_NESTING_DEPTH + 1,
                ..POLICY
            },
        ] {
            denied(
                &mut g,
                &proof(),
                Live {
                    policy: Some(policy),
                    ..live()
                },
                request(),
                99,
                InvalidPolicy,
            );
        }
        let batch = g.prepare(&proof(), live(), request(), 2, resolve).unwrap();
        assert_eq!(
            g.accept(&proof(), live(), batch, &reports(), i64::MAX),
            Err(InvalidTime)
        );
        denied(&mut g, &proof(), live(), request(), 1, InvalidTime);
        assert!(g.prepare(&proof(), live(), request(), 2, resolve).is_ok());
    }

    #[test]
    fn reject_bad_selectors_and_limits_before_any_lookup() {
        fn reject(r: Request<'_>, reason: Denial) {
            denied(&mut guard(), &proof(), live(), r, 0, reason);
        }
        let zero = "0".repeat(64);
        let uppercase = OTHER.to_ascii_uppercase();
        for blob_ids in [
            &[][..],
            &[ID, OTHER, ID],
            &[ID, ID],
            &[ID, "x"],
            &[ID, &zero],
            &[ID, &uppercase],
            &[
                ID,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ],
        ] {
            reject(
                Request {
                    blob_ids,
                    ..request()
                },
                InvalidBlobIds,
            );
        }
        for n in [0, 9, usize::MAX] {
            reject(
                Request {
                    max_header_value_bytes: Some(n),
                    ..request()
                },
                HeaderTooLarge,
            );
        }
        for n in [0, 17, usize::MAX] {
            reject(
                Request {
                    max_body_value_bytes: Some(n),
                    ..request()
                },
                BodyTooLarge,
            );
        }
        let long = "x".repeat(MAX_PROPERTY_BYTES + 1);
        for properties in [
            &["a", "b", "c"][..],
            &["id", "id"],
            &[""],
            &[&long],
            &["a b"],
            &["x\u{c}"],
            &["a\u{a0}"],
            &["\u{115f}"],
            &["\u{3164}"],
            &["\u{fe00}"],
            &["\u{e0100}"],
        ] {
            reject(
                Request {
                    properties,
                    ..request()
                },
                InvalidProperties,
            );
        }
    }

    #[test]
    fn hard_count_and_property_boundaries() {
        let mut l = live();
        l.policy = Some(Policy {
            max_blob_ids: MAX_BLOB_IDS,
            max_total_blob_bytes: MAX_TOTAL_BLOB_BYTES,
            max_properties: MAX_PROPERTIES,
            ..POLICY
        });
        let ids: Vec<_> = (1..=26).map(|i| format!("{i:064x}")).collect();
        let names: Vec<_> = (1..=65).map(|i| format!("header:X-{i}")).collect();
        let mut ids: Vec<_> = ids.iter().map(String::as_str).collect();
        let mut names: Vec<_> = names.iter().map(String::as_str).collect();
        fn args<'a>(ids: &'a [&'a str], names: &'a [&'a str]) -> Request<'a> {
            Request {
                blob_ids: ids,
                properties: names,
                body_properties: &[],
                ..request()
            }
        }
        denied(
            &mut guard(),
            &proof(),
            l,
            args(&ids, &[]),
            0,
            InvalidBlobIds,
        );
        ids.pop();
        denied(
            &mut guard(),
            &proof(),
            l,
            args(&ids, &names),
            0,
            InvalidProperties,
        );
        names.pop();
        assert!(guard()
            .prepare(&proof(), l, args(&ids, &names), 0, resolve)
            .is_ok());
    }

    #[test]
    fn scoped_metadata_must_match_pins_and_fit_checked_total() {
        let mut g = guard();
        let other = Binding {
            tenant_id: 2,
            ..binding()
        };
        let b = blob(Digest::from_hex(OTHER).unwrap());
        for bad in [
            None,
            Some(Blob {
                binding: other,
                ..b
            }),
            Some(Blob {
                sha256: Digest([0; 32]),
                ..b
            }),
            Some(blob(Digest::from_hex(ID).unwrap())),
            Some(Blob { bytes: 0, ..b }),
        ] {
            let result = g.prepare(&proof(), live(), request(), 7, |_, id| {
                if pin(id) == pin(b.sha256) {
                    bad
                } else {
                    Some(blob(id))
                }
            });
            assert_eq!(result.err(), Some(Forbidden));
        }
        for (bytes, reason) in [(6, TooManyBytes), (u64::MAX, Overflow)] {
            let result = g.prepare(&proof(), live(), request(), 7, |_, id| {
                Some(Blob { bytes, ..blob(id) })
            });
            assert_eq!(result.err(), Some(reason));
        }
        assert!(g.prepare(&proof(), live(), request(), 0, resolve).is_ok());
    }

    #[test]
    fn check_complete_ordered_inputs_before_reporting_value_limits() {
        let r = Request {
            max_header_value_bytes: Some(4),
            max_body_value_bytes: Some(6),
            ..request()
        };
        let mut g = guard();
        let mut check = |reports: &[Report]| {
            let batch = g.prepare(&proof(), live(), r, 0, resolve).unwrap();
            g.accept(&proof(), live(), batch, reports, 1)
        };
        let [first, second] = reports().map(|r| Report {
            header_value_bytes: 4,
            body_value_bytes: 6,
            ..r
        });
        assert_eq!(check(&[first]), Err(Forbidden));
        assert_eq!(check(&[second, first]), Err(Forbidden));
        assert_eq!(check(&[first, first]), Err(Forbidden));
        let deep = Report { depth: 3, ..first };
        for input in [
            Blob {
                bytes: 4,
                ..second.input
            },
            Blob {
                sha256: Digest([0; 32]),
                ..second.input
            },
            Blob {
                binding: Binding {
                    generation: Generation(5),
                    ..binding()
                },
                ..second.input
            },
        ] {
            assert_eq!(check(&[deep, Report { input, ..second }]), Err(Forbidden));
        }
        assert_eq!(check(&[deep, second]), Err(TooDeep));
        assert_eq!(
            check(&[
                first,
                Report {
                    header_value_bytes: 5,
                    ..second
                }
            ]),
            Err(HeaderTooLarge)
        );
        assert_eq!(
            check(&[
                first,
                Report {
                    body_value_bytes: 7,
                    ..second
                }
            ]),
            Err(BodyTooLarge)
        );
        assert_eq!(check(&[first, second]), Ok(()));
    }

    #[test]
    fn invalid_publication_evidence_cannot_advance_time_or_reuse_authority() {
        let mut g = guard();
        let missing = Live {
            policy: None,
            ..live()
        };
        let agent = Proof {
            agent: true,
            ..proof()
        };
        for (p, l, reason) in [
            (proof(), missing, InvalidPolicy),
            (agent, live(), Forbidden),
        ] {
            let batch = g.prepare(&proof(), live(), request(), 1, resolve).unwrap();
            assert_eq!(g.accept(&p, l, batch, &reports(), 9), Err(reason));
        }
        let batch = g.prepare(&proof(), live(), request(), 1, resolve).unwrap();
        let foreign = Binding {
            generation: Generation(5),
            ..binding()
        };
        let actor = (foreign.user_id, foreign.generation);
        let p = Proof {
            user: actor,
            mailbox_actor: actor,
            ..proof()
        };
        let l = Live {
            binding: foreign,
            ..live()
        };
        let mut other = Guard::new(foreign).unwrap();
        let mut rows = reports();
        for row in &mut rows {
            row.input.binding = foreign;
        }
        assert_eq!(other.accept(&p, l, batch, &rows, 1), Err(Forbidden));
    }

    #[test]
    fn recheck_before_publication_including_intervening_revocation() {
        let mut g = guard();
        for policy in [
            Policy {
                max_blob_ids: 1,
                ..POLICY
            },
            Policy {
                max_total_blob_bytes: 9,
                ..POLICY
            },
            Policy {
                max_properties: 2,
                ..POLICY
            },
            Policy {
                max_header_value_bytes: 7,
                ..POLICY
            },
            Policy {
                max_body_value_bytes: 15,
                ..POLICY
            },
            Policy {
                max_nesting_depth: 1,
                ..POLICY
            },
        ] {
            let batch = g.prepare(&proof(), live(), request(), 0, resolve).unwrap();
            let changed = Live {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                g.accept(&proof(), changed, batch, &reports(), 9),
                Err(Forbidden)
            );
        }
        let batch = g.prepare(&proof(), live(), request(), 0, resolve).unwrap();
        let end = Live {
            state: State::Revoked,
            policy: None,
            ..live()
        };
        let guest = Proof {
            guest: true,
            ..proof()
        };
        assert_eq!(g.accept(&guest, end, batch, &[], -1), Err(Revoked));
        assert_eq!(g.observe(live()), Err(Revoked));
    }
}
