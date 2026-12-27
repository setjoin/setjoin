//! Serialize one replay window per trusted receiving tenant, domain and
//! generation across recipients and connections. Restore its history and
//! terminal state before reuse after a restart. This is an in-memory check,
//! not DKIM verification or authorization to deliver.
//!
//! Supply parsed tags from one locally verified full-body signature over
//! an unambiguous From, and independently computed pins from that verifier.
//! Reject missing or duplicate tags upstream. Never take verifier evidence,
//! policy, owner IDs or the clock from mail. Keep denials internal.
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub const MAX_BUCKETS_PER_TENANT: usize = 4096;
pub const MAX_BUCKETS_PER_USER: usize = 256;
pub const MAX_RECIPIENTS: usize = 128;
pub const MAX_AGE_SECONDS: i64 = 7 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

type Digest = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Local receiving domain record, independent of the external signer.
    pub domain_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_age_seconds: i64,
    pub max_recipients: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_age_seconds).contains(&self.max_age_seconds)
            || !(1..=ceiling.max_recipients).contains(&self.max_recipients)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub revoked: bool,
    pub disabled: bool,
}

/// SHA-256 of the canonical body and of the decoded, verified signature.
#[derive(Clone, Copy)]
pub struct Pins {
    pub body_sha256: Digest,
    pub signature_sha256: Digest,
}

#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    /// Owner resolved by the receiving service for this envelope recipient.
    pub user_id: i64,
    pub envelope_recipient: &'a str,
    pub envelope_sender: &'a str,
    /// Single parsed, signed From addr-spec. No display names or raw headers.
    pub from: &'a str,
    pub selector: &'a str,
    pub domain: &'a str,
    /// Decoded bh= and b= from the same signature as d=, s=, t= and x=.
    pub body_hash: Digest,
    pub signature: &'a [u8],
    pub signed_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidLifetime,
    InvalidPin,
    InvalidDomain,
    InvalidSelector,
    InvalidAddress,
    SenderMismatch,
    Replay,
    Capacity,
}

/// Construct in the host with sealed principals, url 2 and sha2 0.10
/// (digest's mac feature enabled by hmac). The principal's generation
/// belongs to the user, independently of the domain configuration epoch.
#[macro_export]
macro_rules! spam_dkim_replay_window_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_dkim_replay_window_guard::DkimReplayWindowGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal, tenant_id, owner| {
                user.domain_id() == Some(tenant_id)
                    && user.user().get() == owner
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
            |parts| {
                use ::sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                for part in parts {
                    hash.update(part);
                }
                hash.finalize().into()
            },
            |left, right| {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            },
        )
    };
}

struct Recipient {
    fingerprint: Digest,
    expires_at: i64,
}

struct Bucket {
    owner: i64,
    recipients: Vec<Recipient>,
    expires_at: i64,
    sealed_until: Option<i64>,
}

impl Bucket {
    fn record(
        &mut self,
        recipient: Digest,
        expires_at: i64,
        limit: usize,
        now: i64,
    ) -> Result<(), Denial> {
        // A rejected retry must never push the seal forward.
        if self.sealed_until.is_some_and(|end| now < end) {
            return Err(Denial::Replay);
        }
        self.recipients.retain(|r| r.expires_at > now);
        let count = self.recipients.len();
        let known = self
            .recipients
            .iter_mut()
            .find(|r| r.fingerprint == recipient);
        if count > limit || (count == limit && known.is_none()) {
            self.expires_at = self.expires_at.max(expires_at);
            self.sealed_until = Some(self.expires_at);
            self.recipients.clear();
            return Err(Denial::Replay);
        }
        if let Some(previous) = known {
            previous.expires_at = previous.expires_at.max(expires_at);
        } else {
            self.recipients
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            self.recipients.push(Recipient {
                fingerprint: recipient,
                expires_at,
            });
        }
        self.expires_at = self.expires_at.max(expires_at);
        Ok(())
    }
}

pub struct DkimReplayWindowGuard<User> {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    require_direct_user: fn(&User, i64, i64) -> bool,
    is_domain: fn(&str) -> bool,
    sha256: fn(&[&[u8]]) -> Digest,
    same_digest: fn(Digest, Digest) -> bool,
    buckets: HashMap<Digest, Bucket>,
}

impl<User> DkimReplayWindowGuard<User> {
    /// Trusted construction hook for the host macro. Never inject callbacks
    /// from a request or substitute comparisons on printable digests.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        require_direct_user: fn(&User, i64, i64) -> bool,
        is_domain: fn(&str) -> bool,
        sha256: fn(&[&[u8]]) -> Digest,
        same_digest: fn(Digest, Digest) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(Policy {
            max_age_seconds: MAX_AGE_SECONDS,
            max_recipients: MAX_RECIPIENTS,
        })?;
        Ok(Self {
            binding,
            held_floor: policy,
            terminal: None,
            last_now: 0,
            require_direct_user,
            is_domain,
            sha256,
            same_digest,
            buckets: HashMap::new(),
        })
    }

    /// Feed matching authority changes even without a usable clock or actor.
    /// Only revocation and disablement are terminal for the whole binding.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked {
            Denial::Revoked
        } else if live.disabled {
            Denial::Disabled
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Both t= and x= are mandatory Unix seconds. The interval is [t, x).
    /// A policy increase requires a new generation. Only verified inputs
    /// can advance the clock or alter the replay table.
    pub fn check(
        &mut self,
        live: Live,
        user: &User,
        now: i64,
        pins: Pins,
        delivery: Delivery<'_>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if delivery.user_id <= 0
            || !(self.require_direct_user)(user, self.binding.tenant_id, delivery.user_id)
        {
            return Err(Denial::Forbidden);
        }
        live.policy.validate(self.held_floor)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if !(0..=now).contains(&delivery.signed_at)
            || delivery.expires_at <= now
            || delivery.expires_at > MAX_UNIX_SECONDS
            || delivery
                .expires_at
                .checked_sub(delivery.signed_at)
                .is_none_or(|age| age > live.policy.max_age_seconds)
        {
            return Err(Denial::InvalidLifetime);
        }
        let (key, recipient) = self.fingerprints(pins, delivery)?;
        self.held_floor = live.policy;
        self.last_now = now;
        if let Some(bucket) = self.buckets.get_mut(&key).filter(|b| b.expires_at > now) {
            return bucket.record(
                recipient,
                delivery.expires_at,
                live.policy.max_recipients,
                now,
            );
        }

        // Charge the creator for one key, regardless of subsequent fanout.
        // Never evict live evidence to make room for a new signature.
        self.buckets.retain(|_, b| b.expires_at > now);
        if self.buckets.len() >= MAX_BUCKETS_PER_TENANT
            || self
                .buckets
                .values()
                .filter(|b| b.owner == delivery.user_id)
                .count()
                >= MAX_BUCKETS_PER_USER
        {
            return Err(Denial::Capacity);
        }
        self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let mut bucket = Bucket {
            owner: delivery.user_id,
            recipients: Vec::new(),
            expires_at: delivery.expires_at,
            sealed_until: None,
        };
        bucket.record(
            recipient,
            delivery.expires_at,
            live.policy.max_recipients,
            now,
        )?;
        self.buckets.insert(key, bucket);
        Ok(())
    }

    fn fingerprints(&self, pins: Pins, delivery: Delivery<'_>) -> Result<(Digest, Digest), Denial> {
        if !matches!(delivery.signature.len(), 64 | 128..=1024) {
            return Err(Denial::InvalidPin);
        }
        let signature_hash = (self.sha256)(&[delivery.signature]);
        let same = self.same_digest;
        if same(pins.body_sha256, [0; 32])
            | same(pins.signature_sha256, [0; 32])
            | !same(pins.body_sha256, delivery.body_hash)
            | !same(pins.signature_sha256, signature_hash)
        {
            return Err(Denial::InvalidPin);
        }

        let domain = delivery.domain;
        if !valid_domain(domain, self.is_domain) {
            return Err(Denial::InvalidDomain);
        }
        let selector = delivery.selector;
        if selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|n| n.checked_add(domain.len()))
            .is_none_or(|n| n > 253)
            || !selector.split('.').all(|label| {
                valid_label(label)
                    && (!label
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                        || (self.is_domain)(label))
            })
        {
            return Err(Denial::InvalidSelector);
        }
        let sender_domain = mailbox_domain(delivery.envelope_sender, self.is_domain)?;
        mailbox_domain(delivery.from, self.is_domain)?;
        mailbox_domain(delivery.envelope_recipient, self.is_domain)?;
        if !delivery.from.eq_ignore_ascii_case(delivery.envelope_sender)
            || !sender_domain.eq_ignore_ascii_case(domain)
        {
            return Err(Denial::SenderMismatch);
        }

        // NUL separates the variable-width DNS names. bh= has fixed width.
        // A different b= must not allow re-signing to split the recipient set.
        let key = (self.sha256)(&[
            lowercase(selector)?.as_bytes(),
            b"\0",
            lowercase(domain)?.as_bytes(),
            &delivery.body_hash,
        ]);
        let recipient = (self.sha256)(&[lowercase(delivery.envelope_recipient)?.as_bytes()]);
        Ok((key, recipient))
    }
}

fn lowercase(value: &str) -> Result<String, Denial> {
    let mut canonical = String::new();
    canonical
        .try_reserve(value.len())
        .map_err(|_| Denial::Capacity)?;
    canonical.push_str(value);
    canonical.make_ascii_lowercase();
    Ok(canonical)
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_domain(name: &str, is_domain: fn(&str) -> bool) -> bool {
    name.len() <= 253 && name.contains('.') && name.split('.').all(valid_label) && is_domain(name)
}

// Bare ASCII dot-atoms only. Reject controls and non-ASCII before parsing
// or folding case, including whitespace, bidi controls and invisible fillers.
fn mailbox_domain(raw: &str, is_domain: fn(&str) -> bool) -> Result<&str, Denial> {
    if raw.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = raw.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !valid_domain(domain, is_domain)
    {
        return Err(Denial::InvalidAddress);
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{DefaultHasher, Hash, Hasher};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 3,
        generation: 2,
    };
    const POLICY: Policy = Policy {
        max_age_seconds: 100,
        max_recipients: 2,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: POLICY,
        revoked: false,
        disabled: false,
    };
    const MAIL: Delivery<'static> = Delivery {
        user_id: 11,
        envelope_recipient: "First@receiver.test",
        envelope_sender: "Sender@news.example.test",
        from: "sender@NEWS.example.test",
        selector: "S1.mail",
        domain: "news.example.test",
        body_hash: [3; 32],
        signature: &[5; 64],
        signed_at: 10,
        expires_at: 110,
    };
    const SECOND: Delivery<'static> = Delivery {
        user_id: 12,
        envelope_recipient: "second@receiver.test",
        ..MAIL
    };
    const THIRD: Delivery<'static> = Delivery {
        envelope_recipient: "third@receiver.test",
        ..MAIL
    };

    // Deterministic stand-ins for the three host crates. No simulated
    // cryptography is exported or used by the production constructor.
    type Guard = DkimReplayWindowGuard<i64>;

    fn fixture_hash(parts: &[&[u8]]) -> Digest {
        let mut hash = DefaultHasher::new();
        parts.hash(&mut hash);
        let mut bytes = [0; 32];
        for chunk in bytes.as_chunks_mut::<8>().0 {
            *chunk = hash.finish().to_be_bytes();
        }
        bytes
    }

    fn new(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            |user, tenant, owner| tenant == 7 && *user == owner,
            |name| name.to_ascii_lowercase().ends_with(".test"),
            fixture_hash,
            |a, b| a == b,
        )
    }

    fn guard() -> Result<Guard, Denial> {
        new(BINDING, POLICY)
    }

    fn pins(mail: Delivery<'_>) -> Pins {
        Pins {
            body_sha256: mail.body_hash,
            signature_sha256: fixture_hash(&[mail.signature]),
        }
    }

    fn submit(g: &mut Guard, mail: Delivery<'_>, now: i64) -> Result<(), Denial> {
        g.check(LIVE, &mail.user_id, now, pins(mail), mail)
    }

    #[test]
    fn binding_precedes_both_observation_and_disclosure() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(new(binding, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                domain_id: 4,
                ..BINDING
            },
            Binding {
                generation: 3,
                ..BINDING
            },
        ] {
            let mut g = guard()?;
            let foreign = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            g.observe(LIVE)?;
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..LIVE
                }),
                Err(Disabled)
            );
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Disabled));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_bad_actor_policy_and_clock() -> Result<(), Denial> {
        for (revoked, disabled, reason) in [
            (true, false, Revoked),
            (false, true, Disabled),
            (true, true, Revoked),
        ] {
            let mut g = guard()?;
            let live = Live {
                revoked,
                disabled,
                policy: Policy {
                    max_age_seconds: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.check(live, &0, -1, pins(MAIL), MAIL), Err(reason));
            assert_eq!(submit(&mut g, MAIL, 10), Err(reason));
            assert_eq!(submit(&mut g, MAIL, i64::MAX), Err(reason));
            assert!(g.buckets.is_empty());
        }
        Ok(())
    }

    #[test]
    fn bad_scope_clock_and_policy_cannot_move_either_floor() -> Result<(), Denial> {
        let mut g = guard()?;
        let tighter = Live {
            policy: Policy {
                max_recipients: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check(tighter, &12, 90, pins(MAIL), MAIL), Err(Forbidden));
        assert_eq!(
            submit(&mut g, Delivery { user_id: 0, ..MAIL }, 90),
            Err(Forbidden)
        );
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(tighter, &11, now, pins(MAIL), MAIL),
                Err(InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_age_seconds: 0,
                ..POLICY
            },
            Policy {
                max_age_seconds: MAX_AGE_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(new(BINDING, policy), Err(InvalidPolicy)));
        }
        for policy in [
            Policy {
                max_age_seconds: 101,
                max_recipients: 1,
            },
            Policy {
                max_age_seconds: 99,
                max_recipients: 3,
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(g.check(live, &11, 90, pins(MAIL), MAIL), Err(InvalidPolicy));
        }
        assert!(g.buckets.is_empty());
        submit(&mut g, MAIL, 11)?;
        assert_eq!(submit(&mut g, MAIL, 10), Err(InvalidClock));
        g.check(tighter, &11, 12, pins(MAIL), MAIL)?;
        assert_eq!(submit(&mut g, SECOND, 13), Err(InvalidPolicy));
        assert_eq!(g.check(tighter, &12, 12, pins(SECOND), SECOND), Err(Replay));
        Ok(())
    }

    #[test]
    fn expiry_is_exclusive_and_age_is_the_entire_signed_interval() -> Result<(), Denial> {
        let mut g = guard()?;
        for (signed_at, expires_at, now) in [
            (-1, 20, 10),
            (11, 20, 10),
            (10, 10, 10),
            (10, 9, 10),
            (10, 111, 10),
            (10, 110, 110),
            (i64::MIN, i64::MAX, 10),
            (10, i64::MAX, 10),
        ] {
            let mail = Delivery {
                signed_at,
                expires_at,
                ..MAIL
            };
            assert_eq!(submit(&mut g, mail, now), Err(InvalidLifetime));
        }
        assert!(g.buckets.is_empty());
        submit(&mut g, MAIL, 10)?;
        submit(&mut g, MAIL, 109)
    }

    #[test]
    fn both_nonzero_pins_are_required_before_counting() -> Result<(), Denial> {
        let mut g = guard()?;
        let valid = pins(MAIL);
        for bad in [
            Pins {
                body_sha256: [0; 32],
                ..valid
            },
            Pins {
                signature_sha256: [0; 32],
                ..valid
            },
            Pins {
                body_sha256: [2; 32],
                ..valid
            },
            Pins {
                signature_sha256: [4; 32],
                ..valid
            },
        ] {
            assert_eq!(g.check(LIVE, &11, 90, bad, MAIL), Err(InvalidPin));
        }
        assert_eq!(
            submit(
                &mut g,
                Delivery {
                    body_hash: [0; 32],
                    ..MAIL
                },
                90
            ),
            Err(InvalidPin)
        );
        for signature in [&[][..], &[7; 64], &[5; 1025]] {
            let mail = Delivery { signature, ..MAIL };
            assert_eq!(g.check(LIVE, &11, 90, valid, mail), Err(InvalidPin));
        }
        assert!(g.buckets.is_empty());
        submit(&mut g, MAIL, 10)
    }

    #[test]
    fn case_and_resigning_do_not_split_fanout_or_extend_a_seal() -> Result<(), Denial> {
        let mut g = guard()?;
        submit(&mut g, MAIL, 10)?;
        submit(
            &mut g,
            Delivery {
                selector: "s1.MAIL",
                domain: "NEWS.EXAMPLE.TEST",
                envelope_recipient: "first@RECEIVER.test",
                ..MAIL
            },
            11,
        )?;
        submit(&mut g, SECOND, 12)?;
        let resigned = Delivery {
            signature: &[6; 64],
            ..THIRD
        };
        assert_eq!(submit(&mut g, resigned, 13), Err(Replay));
        assert_eq!(submit(&mut g, MAIL, 14), Err(Replay));
        let next = Delivery {
            signed_at: 90,
            expires_at: 190,
            ..MAIL
        };
        assert_eq!(submit(&mut g, next, 109), Err(Replay));
        assert_eq!(g.buckets.len(), 1);
        submit(&mut g, next, 110)?;
        assert_eq!(g.buckets.len(), 1);
        Ok(())
    }

    #[test]
    fn replay_is_local_to_all_three_key_components() -> Result<(), Denial> {
        let mut g = guard()?;
        submit(&mut g, MAIL, 10)?;
        submit(&mut g, SECOND, 10)?;
        assert_eq!(submit(&mut g, THIRD, 10), Err(Replay));
        for other in [
            Delivery {
                selector: "s2",
                ..THIRD
            },
            Delivery {
                body_hash: [8; 32],
                ..THIRD
            },
            Delivery {
                domain: "other.test",
                envelope_sender: "sender@other.test",
                from: "sender@other.test",
                ..THIRD
            },
        ] {
            submit(&mut g, other, 10)?;
        }
        assert_eq!(g.buckets.len(), 4);
        assert_eq!(submit(&mut g, MAIL, 11), Err(Replay));
        Ok(())
    }

    #[test]
    fn shorter_signatures_do_not_shorten_other_recipients_or_seals() -> Result<(), Denial> {
        let mut g = guard()?;
        submit(&mut g, MAIL, 10)?;
        let short = Delivery {
            expires_at: 20,
            ..SECOND
        };
        submit(&mut g, short, 11)?;
        submit(&mut g, THIRD, 20)?;
        let renewed = Delivery {
            expires_at: 30,
            ..SECOND
        };
        assert_eq!(submit(&mut g, renewed, 21), Err(Replay));
        assert_eq!(submit(&mut g, MAIL, 30), Err(Replay));
        Ok(())
    }

    #[test]
    fn crossing_signature_can_outlive_all_previous_recipients() -> Result<(), Denial> {
        let mut g = guard()?;
        submit(&mut g, MAIL, 10)?;
        submit(&mut g, SECOND, 10)?;
        let crossing = Delivery {
            signed_at: 90,
            expires_at: 190,
            ..THIRD
        };
        assert_eq!(submit(&mut g, crossing, 90), Err(Replay));
        assert_eq!(submit(&mut g, crossing, 110), Err(Replay));
        assert_eq!(submit(&mut g, crossing, 189), Err(Replay));
        let fresh = Delivery {
            signed_at: 190,
            expires_at: 290,
            ..MAIL
        };
        submit(&mut g, fresh, 190)
    }

    #[test]
    fn diagnostics_expose_only_the_denial_category() -> Result<(), Denial> {
        let mut g = guard()?;
        let forged = Delivery {
            from: "private@other.test",
            ..MAIL
        };
        assert_eq!(
            format!("{:?}", submit(&mut g, forged, 10)),
            "Err(SenderMismatch)"
        );
        let wrong = Delivery {
            signature: &[9; 64],
            ..MAIL
        };
        assert_eq!(
            format!("{:?}", g.check(LIVE, &11, 10, pins(MAIL), wrong)),
            "Err(InvalidPin)"
        );
        submit(&mut g, MAIL, 10)?;
        submit(&mut g, SECOND, 10)?;
        assert_eq!(format!("{:?}", submit(&mut g, THIRD, 10)), "Err(Replay)");
        Ok(())
    }

    #[test]
    fn sender_and_signer_must_match_exactly_after_ascii_case_folding() -> Result<(), Denial> {
        let mut g = guard()?;
        for mail in [
            Delivery {
                from: "other@news.example.test",
                ..MAIL
            },
            Delivery {
                envelope_sender: "sender@example.test",
                ..MAIL
            },
            Delivery {
                domain: "example.test",
                ..MAIL
            },
            Delivery {
                domain: "badnews.example.test",
                ..MAIL
            },
        ] {
            assert_eq!(submit(&mut g, mail, 10), Err(SenderMismatch));
        }
        assert!(g.buckets.is_empty());
        submit(&mut g, MAIL, 10)
    }

    #[test]
    fn reject_invisible_and_malformed_input_before_normalization() -> Result<(), Denial> {
        let mut g = guard()?;
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("n{c}ame.test");
            let addr = format!("l{c}ocal@receiver.test");
            for (mail, why) in [
                (
                    Delivery {
                        selector: &name,
                        ..MAIL
                    },
                    InvalidSelector,
                ),
                (
                    Delivery {
                        domain: &name,
                        ..MAIL
                    },
                    InvalidDomain,
                ),
                (
                    Delivery {
                        envelope_recipient: &addr,
                        ..MAIL
                    },
                    InvalidAddress,
                ),
                (
                    Delivery {
                        envelope_sender: &addr,
                        ..MAIL
                    },
                    InvalidAddress,
                ),
                (
                    Delivery {
                        from: &addr,
                        ..MAIL
                    },
                    InvalidAddress,
                ),
            ] {
                assert_eq!(submit(&mut g, mail, 10), Err(why));
            }
        }
        for domain in [
            "",
            "bad..test",
            "-bad.test",
            "127.1",
            "0x7f.0.0.1",
            "127.0.0.1",
        ] {
            assert_eq!(
                submit(&mut g, Delivery { domain, ..MAIL }, 10),
                Err(InvalidDomain)
            );
        }
        for selector in ["", "s..x", "s-", &"a".repeat(64), &"abc.".repeat(64)] {
            assert_eq!(
                submit(&mut g, Delivery { selector, ..MAIL }, 10),
                Err(InvalidSelector)
            );
        }
        for from in [
            "",
            "a..b@news.example.test",
            "a@@news.example.test",
            &"a".repeat(255),
        ] {
            assert_eq!(
                submit(&mut g, Delivery { from, ..MAIL }, 10),
                Err(InvalidAddress)
            );
        }
        assert!(g.buckets.is_empty());
        Ok(())
    }

    #[test]
    fn user_and_tenant_caps_recover_at_expiry_without_evicting_live_keys() -> Result<(), Denial> {
        let mut g = guard()?;
        for index in 0..MAX_BUCKETS_PER_TENANT {
            let selector = format!("s{index}");
            let user_id = 11 + (index / MAX_BUCKETS_PER_USER) as i64;
            submit(
                &mut g,
                Delivery {
                    selector: &selector,
                    user_id,
                    ..MAIL
                },
                10,
            )?;
            if index + 1 == MAX_BUCKETS_PER_USER {
                assert_eq!(submit(&mut g, MAIL, 10), Err(Capacity));
            }
        }
        let other = Delivery {
            user_id: 99,
            ..MAIL
        };
        assert_eq!(submit(&mut g, other, 10), Err(Capacity));
        submit(
            &mut g,
            Delivery {
                selector: "s0",
                ..SECOND
            },
            11,
        )?;
        assert_eq!(
            submit(
                &mut g,
                Delivery {
                    selector: "s0",
                    ..THIRD
                },
                11
            ),
            Err(Replay)
        );
        assert_eq!(g.buckets.len(), MAX_BUCKETS_PER_TENANT);
        submit(
            &mut g,
            Delivery {
                signed_at: 110,
                expires_at: 210,
                ..MAIL
            },
            110,
        )?;
        assert_eq!(g.buckets.len(), 1);
        Ok(())
    }
}
