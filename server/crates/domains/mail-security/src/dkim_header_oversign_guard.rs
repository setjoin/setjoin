//! RFC 6376 §5.4.2 coverage for one signature and one provisioned key.
//! Keep one guard per tenant, key and generation. Serialize checks and persist
//! revocation, clock and policy floors across restarts. Never pool h= entries
//! across signatures. Admission still requires separate message syntax, key,
//! body hash and signature verification on the same original bytes.
#![forbid(unsafe_code)]

use crate::dkim_canon_abuse_guard::{MAX_FIELDS, MAX_HEADER_BYTES};
use crate::dkim_key_length_floor_guard::{Owner, Scope};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};

pub const MAX_H_ENTRIES: usize = MAX_FIELDS;
const MAX_NAME_BYTES: usize = 998;

/// Independently provision the expected binding. For live evidence use the
/// actual d=, s= and SHA-256 of the validated public key for this signature.
/// The tenant and key generation come from trusted local configuration.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub generation: Generation,
    pub domain: &'a str,
    pub selector: &'a str,
    pub key_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    /// Authoritative revocation for precisely this binding.
    pub revoked: bool,
    pub policy: Policy,
}

/// Required fields must exist and be signed in full. Even optional critical
/// fields must be signed in full if repeated. From is always oversigned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Includes duplicates, extensions and deliberately absent occurrences.
    /// Must fit two From entries plus every required field, up to MAX_H_ENTRIES.
    pub max_h_entries: usize,
    pub require_subject: bool,
    pub require_date: bool,
    pub require_reply_to: bool,
    pub require_mime_version: bool,
    pub require_message_id: bool,
    pub require_to: bool,
    pub require_cc: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_h_entries: MAX_H_ENTRIES,
            require_subject: false,
            require_date: false,
            require_reply_to: false,
            require_mime_version: false,
            require_message_id: false,
            require_to: false,
            require_cc: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPin,
    Revoked,
    InvalidScope,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    HeaderLimit,
    InvalidHeader,
    Capacity,
    MissingRequiredHeader,
    UnsignedHeader,
    FromNotOversigned,
}

impl Policy {
    fn fields(self) -> [(&'static str, bool); 7] {
        [
            ("subject", self.require_subject),
            ("date", self.require_date),
            ("reply-to", self.require_reply_to),
            ("mime-version", self.require_mime_version),
            ("message-id", self.require_message_id),
            ("to", self.require_to),
            ("cc", self.require_cc),
        ]
    }

    fn validate(self) -> Result<(), Denial> {
        let required = self
            .fields()
            .iter()
            .filter(|(_, required)| *required)
            .count();
        // Allow one real From and at least one additional occurrence.
        let minimum = required.checked_add(2).ok_or(Denial::InvalidPolicy)?;
        if !(minimum..=MAX_H_ENTRIES).contains(&self.max_h_entries) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(mut self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        self.max_h_entries = self.max_h_entries.min(live.max_h_entries);
        self.require_subject |= live.require_subject;
        self.require_date |= live.require_date;
        self.require_reply_to |= live.require_reply_to;
        self.require_mime_version |= live.require_mime_version;
        self.require_message_id |= live.require_message_id;
        self.require_to |= live.require_to;
        self.require_cc |= live.require_cc;
        // Two valid policies can combine into an impossible one.
        self.validate()?;
        Ok(self)
    }
}

fn pin(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::<Sha256>::new(bytes.into());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidPin);
    }
    Ok(digest)
}

pub struct Guard<'a> {
    binding: Binding<'a>,
    held_floor: Policy,
    last_now: i64,
    revoked: bool,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding<'a>, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Owner::new(binding.domain, binding.selector).map_err(|_| Denial::InvalidBinding)?;
        pin(binding.key_sha256)?;
        policy.validate()?;
        Ok(Self {
            binding,
            held_floor: policy,
            last_now: 0,
            revoked: false,
        })
    }

    /// Feed trusted evidence even when no request, principal or clock is
    /// available. Foreign evidence can neither set nor probe this latch.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        let actual = live.binding;
        if self.binding.tenant_id != actual.tenant_id
            || self.binding.generation != actual.generation
            || !self.binding.domain.eq_ignore_ascii_case(actual.domain)
            || !self.binding.selector.eq_ignore_ascii_case(actual.selector)
        {
            return Err(Denial::InvalidBinding);
        }
        if pin(self.binding.key_sha256)? != pin(actual.key_sha256)? {
            return Err(Denial::InvalidPin);
        }
        self.revoked |= live.revoked;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Supply all original field names in wire order, retaining duplicates,
    /// and the unique unfolded h= value without the tag name or semicolon.
    /// Use a fresh direct principal and trusted UTC Unix seconds per check.
    /// Within a generation, valid policy updates can only add requirements
    /// or lower the list limit, even when the message fails coverage.
    pub fn check(
        &mut self,
        live: &Live<'_>,
        user: &UserPrincipal,
        now: i64,
        names: &[&str],
        h: &str,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        Scope::require_direct_user(user, self.binding.tenant_id)
            .map_err(|_| Denial::InvalidScope)?;
        self.admit(live.policy, now, names, h)
    }

    fn admit(&mut self, policy: Policy, now: i64, names: &[&str], h: &str) -> Result<(), Denial> {
        let floor = self.held_floor.tighten(policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // Valid authority evidence survives rejection of an untrusted message.
        self.last_now = now;
        self.held_floor = floor;
        coverage(floor, names, h)
    }
}

fn validate_name(name: &str) -> Result<(), Denial> {
    if name.len() > MAX_NAME_BYTES {
        return Err(Denial::HeaderLimit);
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return Err(Denial::InvalidHeader);
    }
    Ok(())
}

fn coverage(policy: Policy, names: &[&str], h: &str) -> Result<(), Denial> {
    if names.len() > MAX_FIELDS || h.len() > MAX_HEADER_BYTES {
        return Err(Denial::HeaderLimit);
    }
    for name in names {
        validate_name(name)?;
    }
    if h.contains(';') {
        return Err(Denial::InvalidHeader);
    }
    let entries = h.split(':');
    let len = entries.clone().count();
    if len > policy.max_h_entries {
        return Err(Denial::HeaderLimit);
    }
    let mut signed = Vec::new();
    signed
        .try_reserve_exact(len)
        .map_err(|_| Denial::Capacity)?;
    for entry in entries {
        // Only unfolded FWS is legal around a name. Never trim other controls.
        let name = entry.trim_matches([' ', '\t']);
        validate_name(name)?;
        signed.push(name);
    }

    // Each occurrence selects one more instance from the bottom up. Only
    // an excess occurrence signs the absence of another field (§5.4.2).
    let count = |list: &[&str], field: &str| {
        list.iter()
            .filter(|n| n.eq_ignore_ascii_case(field))
            .count()
    };
    let from = count(names, "from");
    if from == 0 {
        return Err(Denial::MissingRequiredHeader);
    }
    if count(&signed, "from") <= from {
        return Err(Denial::FromNotOversigned);
    }
    for (field, required) in policy.fields() {
        let present = count(names, field);
        if required && present == 0 {
            return Err(Denial::MissingRequiredHeader);
        }
        if (required || present > 1) && count(&signed, field) < present {
            return Err(Denial::UnsignedHeader);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 1,
        generation: Generation(2),
        domain: "sender.test",
        selector: "mail.01",
        key_sha256: [7; 32],
    };

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            revoked: false,
            policy: Policy::default(),
        }
    }

    #[test]
    fn from_must_exist_and_have_a_spare_entry_per_signature() {
        let policy = Policy::default();
        assert_eq!(
            coverage(policy, &[], "from:from"),
            Err(MissingRequiredHeader)
        );
        for h in ["subject", "From", "from:X-From", "from:fromx"] {
            assert_eq!(coverage(policy, &["FROM"], h), Err(FromNotOversigned));
        }
        let names = ["From", "Received", "fRoM"];
        assert_eq!(
            coverage(policy, &names, "FROM:from"),
            Err(FromNotOversigned)
        );
        assert_eq!(coverage(policy, &names, " \tFrom :FROM\t: from\t"), Ok(()));
        assert_eq!(coverage(policy, &names, "from"), Err(FromNotOversigned));
    }

    #[test]
    fn optional_singletons_are_allowed_but_critical_duplicates_need_full_coverage() {
        let policy = Policy::default();
        for (field, _) in policy.fields() {
            let upper = field.to_ascii_uppercase();
            let names = ["From", field, upper.as_str()];
            assert_eq!(coverage(policy, &["From", field], "from:from"), Ok(()));
            for h in ["from:from".to_owned(), format!("{upper}:From:from")] {
                assert_eq!(coverage(policy, &names, &h), Err(UnsignedHeader));
            }
            assert_eq!(
                coverage(policy, &names, &format!("{upper}:from:{field}:from")),
                Ok(())
            );
        }
        assert_eq!(
            coverage(policy, &["Received", "From", "received"], "from:from"),
            Ok(())
        );
    }

    #[test]
    fn each_required_name_needs_both_a_field_and_a_signature_entry() {
        let policy = Policy {
            require_subject: true,
            require_date: true,
            require_reply_to: true,
            require_mime_version: true,
            require_message_id: true,
            require_to: true,
            require_cc: true,
            max_h_entries: 9,
        };
        let names = [
            "FROM",
            "Subject",
            "Date",
            "Reply-To",
            "MIME-Version",
            "Message-ID",
            "To",
            "Cc",
        ];
        let h = format!("from:{}", names.join(":"));
        for field in names.iter().skip(1) {
            let others: Vec<_> = names.iter().copied().filter(|n| n != field).collect();
            assert_eq!(coverage(policy, &others, &h), Err(MissingRequiredHeader));
            let partial = format!("from:{}", others.join(":"));
            assert_eq!(coverage(policy, &names, &partial), Err(UnsignedHeader));
        }
        assert_eq!(coverage(policy, &names, &h), Ok(()));
    }

    #[test]
    fn never_trim_controls_or_fold_unicode_into_names() {
        let policy = Policy::default();
        for c in [
            '\0',
            '\n',
            '\r',
            '\u{b}',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            'о',
        ] {
            let bad = format!("From{c}");
            assert_eq!(
                coverage(policy, &["From", &bad], "from:from"),
                Err(InvalidHeader)
            );
            assert_eq!(
                coverage(policy, &["From"], &format!("from:from:{bad}")),
                Err(InvalidHeader)
            );
        }
        for h in [
            "",
            ":from:from",
            "from:from:",
            "from:\t:from",
            "from:from:fr om",
            "from:from:fr\tom",
            "from:from;",
        ] {
            assert_eq!(coverage(policy, &["From"], h), Err(InvalidHeader));
        }
        for bad in ["", " From", "from\t", "From:", "X-Field: value"] {
            assert_eq!(
                coverage(policy, &["from", bad], "from:from"),
                Err(InvalidHeader)
            );
        }
    }

    #[test]
    fn count_every_entry_and_bound_raw_bytes_before_trimming() {
        let policy = Policy::default();
        let h = format!("from:from{}", ":x".repeat(MAX_H_ENTRIES - 2));
        assert_eq!(coverage(policy, &["from"], &h), Ok(()));
        assert_eq!(
            coverage(policy, &["from"], &format!("{h}:x")),
            Err(HeaderLimit)
        );
        let padded = format!("from:from{}", " ".repeat(MAX_HEADER_BYTES - 9));
        assert_eq!(coverage(policy, &["from"], &padded), Ok(()));
        assert_eq!(
            coverage(policy, &["from"], &format!("{padded}\t")),
            Err(HeaderLimit)
        );
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(
            coverage(policy, &["From", &long], "from:from"),
            Err(HeaderLimit)
        );
        assert_eq!(
            coverage(policy, &["From"], &format!("from:from:{long}")),
            Err(HeaderLimit)
        );
        assert_eq!(
            coverage(policy, &["x"; MAX_FIELDS + 1], "from:from"),
            Err(HeaderLimit)
        );
    }

    #[test]
    fn invalid_owners_and_zero_pins_are_never_provisioned() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                selector: "a..b",
                ..BINDING
            },
            Binding {
                selector: "s\u{c}",
                ..BINDING
            },
            Binding {
                domain: "127.1",
                ..BINDING
            },
            Binding {
                domain: "x.test.",
                ..BINDING
            },
            Binding {
                domain: "x\u{115f}.test",
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(binding, Policy::default()).err(),
                Some(InvalidBinding)
            );
        }
        let zero = Binding {
            key_sha256: [0; 32],
            ..BINDING
        };
        assert_eq!(Guard::new(zero, Policy::default()).err(), Some(InvalidPin));
    }

    #[test]
    fn diagnostics_never_echo_owner_or_message_data() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::default())?;
        let mut foreign = live();
        foreign.binding.domain = "private.test";
        let owner = guard.observe(&foreign);
        let header = coverage(
            Policy::default(),
            &["From", "Subject: private", "To: user@private.test"],
            "from:from",
        );
        assert_eq!(
            format!("{owner:?} {header:?}"),
            "Err(InvalidBinding) Err(InvalidHeader)"
        );
        Ok(())
    }

    #[test]
    fn foreign_evidence_cannot_set_or_probe_revocation() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::default())?;
        let foreign = [
            (
                Binding {
                    tenant_id: 2,
                    ..BINDING
                },
                InvalidBinding,
            ),
            (
                Binding {
                    generation: Generation(3),
                    ..BINDING
                },
                InvalidBinding,
            ),
            (
                Binding {
                    domain: "other.test",
                    ..BINDING
                },
                InvalidBinding,
            ),
            (
                Binding {
                    selector: "mail",
                    ..BINDING
                },
                InvalidBinding,
            ),
            (
                Binding {
                    key_sha256: [8; 32],
                    ..BINDING
                },
                InvalidPin,
            ),
            (
                Binding {
                    key_sha256: [0; 32],
                    ..BINDING
                },
                InvalidPin,
            ),
        ];
        let check_foreign = |guard: &mut Guard<'_>, revoked| {
            for (binding, denial) in foreign {
                assert_eq!(
                    guard.observe(&Live {
                        binding,
                        revoked,
                        ..live()
                    }),
                    Err(denial)
                );
            }
        };
        check_foreign(&mut guard, true);
        guard.observe(&live())?;
        let mut evidence = live();
        evidence.binding.domain = "SENDER.TEST";
        evidence.binding.selector = "Mail.01";
        evidence.policy.max_h_entries = usize::MAX;
        evidence.revoked = true;
        assert_eq!(guard.observe(&evidence), Err(Revoked));
        check_foreign(&mut guard, false);
        assert_eq!(guard.observe(&live()), Err(Revoked));
        Ok(())
    }

    #[test]
    fn invalid_policy_cannot_advance_either_floor() -> Result<(), Denial> {
        let base = Policy {
            max_h_entries: 3,
            require_subject: true,
            ..Policy::default()
        };
        let mut guard = Guard::new(BINDING, base)?;
        let names = ["From", "Subject"];
        let h = "from:from:subject";
        for max_h_entries in [0, 1, 2, MAX_H_ENTRIES + 1, usize::MAX] {
            let bad = Policy {
                max_h_entries,
                ..base
            };
            assert_eq!(Guard::new(BINDING, bad).err(), Some(InvalidPolicy));
            assert_eq!(guard.admit(bad, 100, &names, h), Err(InvalidPolicy));
        }
        let incompatible = Policy {
            require_cc: true,
            ..Policy::default()
        };
        assert_eq!(
            guard.admit(incompatible, 100, &names, h),
            Err(InvalidPolicy)
        );
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.held_floor, base);
        guard.admit(base, 0, &names, h)
    }

    #[test]
    fn only_valid_clocks_advance_both_floors_even_on_denial() -> Result<(), Denial> {
        let base = Policy::default();
        let stricter = Policy {
            require_date: true,
            max_h_entries: 3,
            ..base
        };
        let mut guard = Guard::new(BINDING, base)?;
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(stricter, now, &[], ""), Err(InvalidClock));
        }
        guard.admit(base, 0, &["from"], "from:from")?;
        assert_eq!(
            guard.admit(stricter, 5, &["from"], "from:from"),
            Err(MissingRequiredHeader)
        );
        assert_eq!(guard.admit(base, 4, &[], ""), Err(ClockRegression));
        assert_eq!(
            guard.admit(base, 5, &["from"], "from:from"),
            Err(MissingRequiredHeader)
        );
        let names = ["From", "Date"];
        assert_eq!(
            guard.admit(base, 5, &names, "from:date:from:x"),
            Err(HeaderLimit)
        );
        guard.admit(base, 5, &names, "from:date:from")
    }
}
