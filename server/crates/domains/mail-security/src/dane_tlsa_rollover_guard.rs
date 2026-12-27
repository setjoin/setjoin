//! One strict RFC 7672 SMTP rollover per trusted tenant, MX and generation.
//! Provision the schedule and pins independently of DNS and the peer. Serialize
//! every attempt (including pooled sessions) through the same guard before MAIL.
//! Defer on any error. The caller owns durable fences, time across restarts,
//! authenticated resolver transport and the TLS verifier's path/identity checks.
//!
//! Require the exact signed set: current alone, both during overlap, then next
//! alone. A cached set from a different phase defers delivery. RFC 7671 digest
//! agility still applies within each usage/selector group. Use the same matching
//! type within a group if both keys must be usable during overlap.
#![forbid(unsafe_code)]

use crate::dane_tlsa_verify_guard as dane;
pub use dane::{Dnssec, Matched, TlsPeer, TlsaAnswer, TlsaRecord};
use setjoin_contracts::ids::Generation;
use sha2::{
    digest::{CtOutput, Output},
    Digest, Sha256, Sha512,
};

const SMTP: &str = "_25._tcp.";
const MAX_OVERLAP_SECS: u32 = 0x7fff_ffff;

#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub mx: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: u32,
    /// Cover at least one full cache lifetime before retiring the old pin.
    pub min_overlap_secs: u32,
}

/// Trusted evidence for this exact connection. Revocation covers the whole
/// bound rotation. Use a validating resolver for both the route and answer.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub revoked: bool,
    pub mx_authenticated: bool,
    pub answer: TlsaAnswer<'a>,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    DeadlineOverflow,
    InvalidPin,
    DuplicatePin,
    PinSetMismatch,
    Revoked,
    DnssecBogus,
    Verification(dane::Denial),
}

#[derive(PartialEq)]
enum Association {
    Sha256(CtOutput<Sha256>),
    Sha512(CtOutput<Sha512>),
}

/// The matching type is represented by the digest variant. No Full or PKIX
/// associations are admitted, even alongside an otherwise usable record.
#[derive(PartialEq)]
pub struct Pin {
    usage: u8,
    selector: u8,
    association: Association,
}

fn digest<D: Digest>(bytes: &[u8]) -> Result<CtOutput<D>, Denial> {
    let mut output = Output::<D>::default();
    if bytes.len() != output.len() {
        return Err(Denial::InvalidPin);
    }
    for (out, byte) in output.iter_mut().zip(bytes) {
        *out = *byte;
    }
    let value = CtOutput::<D>::new(output);
    if value == CtOutput::new(Output::<D>::default()) {
        return Err(Denial::InvalidPin);
    }
    Ok(value)
}

impl Pin {
    /// Supply the binary association data, exactly 32 or 64 bytes.
    pub fn new(usage: u8, selector: u8, matching: u8, bytes: &[u8]) -> Result<Self, Denial> {
        if !matches!(usage, 2 | 3) || !matches!(selector, 0 | 1) {
            return Err(Denial::InvalidPin);
        }
        let association = match matching {
            1 => Association::Sha256(digest(bytes)?),
            2 => Association::Sha512(digest(bytes)?),
            _ => return Err(Denial::InvalidPin),
        };
        Ok(Self {
            usage,
            selector,
            association,
        })
    }

    pub fn from_record(record: TlsaRecord<'_>) -> Result<Self, Denial> {
        if !matches!(record.matching, 1 | 2) || record.validate().is_err() {
            return Err(Denial::InvalidPin);
        }
        let (pairs, tail) = record.association_hex.as_bytes().as_chunks::<2>();
        let mut bytes = [0; 64];
        let decoded = bytes.get_mut(..pairs.len()).ok_or(Denial::InvalidPin)?;
        if !tail.is_empty() {
            return Err(Denial::InvalidPin);
        }
        for (out, pair) in decoded.iter_mut().zip(pairs) {
            let digits = std::str::from_utf8(pair).map_err(|_| Denial::InvalidPin)?;
            *out = u8::from_str_radix(digits, 16).map_err(|_| Denial::InvalidPin)?;
        }
        Self::new(record.usage, record.selector, record.matching, decoded)
    }
}

fn unrooted(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

impl Binding<'_> {
    fn validate(self) -> Result<(), Denial> {
        let mx = unrooted(self.mx);
        if self.tenant_id <= 0
            || self.generation == Generation(0)
            || mx.len() > 253 - SMTP.len()
            || !mx.contains('.')
            || !mx.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !matches!(url::Host::parse(mx), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(mx))
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn matches(self, other: Binding<'_>) -> bool {
        self.tenant_id == other.tenant_id
            && self.generation == other.generation
            && unrooted(self.mx).eq_ignore_ascii_case(unrooted(other.mx))
    }

    fn owns(self, owner: &str) -> bool {
        unrooted(owner)
            .split_at_checked(SMTP.len())
            .is_some_and(|(service, mx)| {
                service.eq_ignore_ascii_case(SMTP) && mx.eq_ignore_ascii_case(unrooted(self.mx))
            })
    }
}

impl Policy {
    fn validate(self, overlap_secs: u32) -> Result<(), Denial> {
        if !(1..=dane::MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(self.max_ttl_secs..=MAX_OVERLAP_SECS).contains(&self.min_overlap_secs)
            || !(self.min_overlap_secs..=MAX_OVERLAP_SECS).contains(&overlap_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fixed storage for one rotation. A new DNS answer cannot replace a pin,
/// move the cutover, relax the floor or reset a terminal observation.
pub struct RolloverGuard<'a> {
    binding: Binding<'a>,
    current: Pin,
    next: Pin,
    overlap_start: i64,
    overlap_end: i64,
    overlap_secs: u32,
    held_floor: Policy,
    last_now: i64,
    revoked: bool,
    bogus: bool,
}

impl<'a> RolloverGuard<'a> {
    /// All times are trusted UTC Unix seconds. Overlap is [start, end).
    pub fn new(
        binding: Binding<'a>,
        current: Pin,
        next: Pin,
        overlap_start: i64,
        overlap_secs: u32,
        policy: Policy,
        now: i64,
    ) -> Result<Self, Denial> {
        binding.validate()?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        policy.validate(overlap_secs)?;
        if overlap_start < 0 {
            return Err(Denial::InvalidPolicy);
        }
        let overlap_end = overlap_start
            .checked_add(i64::from(overlap_secs))
            .ok_or(Denial::DeadlineOverflow)?;
        if current == next {
            return Err(Denial::DuplicatePin);
        }
        Ok(Self {
            binding,
            current,
            next,
            overlap_start,
            overlap_end,
            overlap_secs,
            held_floor: policy,
            last_now: now,
            revoked: false,
            bogus: false,
        })
    }

    /// Feed matching terminal evidence even when the clock, policy or TLS
    /// session is unavailable. A foreign RR owner cannot poison this MX.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        // Revocation comes from the trusted rotation authority independently
        // of DNS. A DNS verdict is scoped to the exact SMTP service owner.
        let bound_answer = self.binding.owns(live.answer.owner);
        if !bound_answer && !live.revoked {
            return Err(Denial::InvalidBinding);
        }
        self.revoked |= live.revoked;
        self.bogus |= bound_answer && live.answer.dnssec == Dnssec::Bogus;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.bogus {
            return Err(Denial::DnssecBogus);
        }
        Ok(())
    }

    // Validate the complete RRset before handing it to the peer verifier.
    // Never discard a record to make a weaker digest eligible.
    fn check_pins(&self, records: &[TlsaRecord<'_>], now: i64) -> Result<(), Denial> {
        let overlap = (self.overlap_start..self.overlap_end).contains(&now);
        let required = if overlap { 2 } else { 1 };
        if records.len() != required {
            return Err(Denial::PinSetMismatch);
        }
        let mut current = false;
        let mut next = false;
        for record in records {
            let pin = Pin::from_record(*record)?;
            current |= pin == self.current;
            next |= pin == self.next;
        }
        if current != (now < self.overlap_end) || next != (now >= self.overlap_start) {
            return Err(Denial::PinSetMismatch);
        }
        Ok(())
    }

    /// Success covers only this handshake. A valid policy and clock tighten
    /// the floor even on a peer mismatch so rollback cannot revive an old pin.
    pub fn verify(
        &mut self,
        live: &Live<'_>,
        peer: Option<TlsPeer<'_>>,
        now: i64,
    ) -> Result<Matched, Denial> {
        self.observe(live)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        live.policy.validate(self.overlap_secs)?;
        let expires = live
            .answer
            .observed_at
            .checked_add(i64::from(live.answer.ttl_secs))
            .ok_or(Denial::DeadlineOverflow)?;
        if now.checked_add(i64::from(dane::MAX_TTL_SECS)).is_none() {
            return Err(Denial::InvalidClock);
        }
        let next_max_ttl = self.held_floor.max_ttl_secs.min(live.policy.max_ttl_secs);
        let next_min_overlap = self
            .held_floor
            .min_overlap_secs
            .max(live.policy.min_overlap_secs);
        if live.answer.observed_at < 0 || live.answer.observed_at > now {
            return Err(Denial::Verification(dane::Denial::InvalidTime));
        }
        if live.answer.ttl_secs == 0 || live.answer.ttl_secs > next_max_ttl {
            return Err(Denial::Verification(dane::Denial::InvalidTtl));
        }
        if now >= expires {
            return Err(Denial::Verification(dane::Denial::Expired));
        }
        if !live.mx_authenticated
            || live.answer.dnssec != Dnssec::Secure
            || !live.answer.authenticated_data
        {
            return Err(Denial::Verification(dane::Denial::DnssecRequired));
        }
        self.held_floor.max_ttl_secs = next_max_ttl;
        self.held_floor.min_overlap_secs = next_min_overlap;
        self.last_now = now;
        self.check_pins(live.answer.records, now)?;
        dane::verify(
            dane::Policy {
                tenant_id: self.binding.tenant_id,
                mode: dane::Mode::Mandatory,
                max_ttl_secs: self.held_floor.max_ttl_secs,
            },
            dane::Attempt {
                tenant_id: live.binding.tenant_id,
                mx: live.binding.mx,
                mx_authenticated: live.mx_authenticated,
                now,
            },
            live.answer,
            peer,
        )
        .map_err(Denial::Verification)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Public test certificates from dane_tlsa_guard. Simulate the TLS stack's
    // proof of possession for two independent keys.
    const CERT: &str = concat!(
        "MIIBvTCCAWOgAwIBAgIUeTsVydbKk2JhFxxWUH2SpAhMa9kwCgYIKoZIzj0EAwIw",
        "MzEXMBUGA1UECgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUu",
        "dGVzdDAgFw0yNjExMDMxMjU4MzBaGA8yMDk1MDQxNTEyNTgzMFowMzEXMBUGA1UE",
        "CgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUudGVzdDBZMBMG",
        "ByqGSM49AgEGCCqGSM49AwEHA0IABFme8wfeFa3l6j63tPkbzV70HdtDxb1KVfhg",
        "QJYT8wRJB5xrpb8Gp9WJ3ivSJUKecfUrx/t5ABoLihU6g5a01xqjUzBRMB0GA1Ud",
        "DgQWBBRLDw9lvjbFwf8EVrrNPbuqx0F4hTAfBgNVHSMEGDAWgBRLDw9lvjbFwf8E",
        "VrrNPbuqx0F4hTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIBGi",
        "SxI25ek6TMsn9qbHXjo6zsaEggo4Trl2UcNxx4obAiEA7D/adTkpQAambjZr/GEv",
        "3szZWVRFwOqP6f4Iq3S89i8=",
    );
    const OTHER_LEAF: &str = concat!(
        "MIIDBjCCAe6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAPMQ0wCwYDVQQDDARUZXN0",
        "MB4XDTI2MTIyNjE2NTExOFoXDTM2MTIyMzE2NTExOFowDzENMAsGA1UEAwwEVGVz",
        "dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL/5uG639hT1YnpmcKsL",
        "usOYDBFkFigu1g2wCP7jMHWZzYPW5JE995iE9I13A5ljoZPeNhpOXZXH6df3tUlw",
        "3CRb4i5vEWPbMjVGJCtMd9ptMSncSu2HTWfRcASJbnIe4Z3Dx0ApkGSghxa1NVjJ",
        "sdGtzrxz2N+o3lRrt7RFPe19Z5O5R0n9LJgveJIZU3FOePxCSfD4Yw/oOqBs2ofc",
        "t1h+CU1/qTnIQeDrGrcBMpoZFXT0CCMoTBG0lkYOvnyIMi9LZNKvkMpuCNUJxAev",
        "bCgCNOQsgAMa7XmUCGR1Xg+uyK3GO2bFLSpePS7eAY9czoKfLkepuNUHToUcHEZz",
        "isUCAwEAAaNtMGswDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0l",
        "BAwwCgYIKwYBBQUHAwQwNgYDVR0RBC8wLYETc2VuZGVyQGV4YW1wbGUudGVzdIEW",
        "cmVjaXBpZW50QGV4YW1wbGUudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEAWp/EtOPl",
        "ZefTiU7SmkHydYNXxM22VS8BD0qJTdU6pT0CIuKhcAd7mhfweQy8S7RoMBX5Knte",
        "H1llkJ7K5qWJW52ajI8X4of/4RdNQ/wZik1p9XIVWzdLL6/AdSvf03UtGj+Z7XiL",
        "iobkKFjkeejVqT3yasCVl+9aiOzDy1kg3UsbOd9+qz7IwAra4nfkeiI7+UA8ld2q",
        "zar0G0ZHTOGQ4GgZOszlKs/u+AgS1BHTw/dNVocmrtateEF9XuQ78/N3vU0EvJ/r",
        "0InXp26tbnFNdil4PoAHFdZmXcWiibburAOX0EF+H7ebcD1qJi2S5AyKNsgNtrUU",
        "McjkjFBcFe4Jtw==",
    );

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        mx: "mx.example.test.",
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_ttl_secs: 5,
        min_overlap_secs: 5,
    };
    const OLD: TlsaRecord<'static> = TlsaRecord {
        usage: 3,
        selector: 1,
        matching: 1,
        association_hex: "B641D8678710BFCE63D23168B444878B3EC4706F68C67FB98FF2BF99638867E5",
    };
    const NEW: TlsaRecord<'static> = TlsaRecord {
        usage: 3,
        selector: 0,
        matching: 2,
        association_hex: "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab",
    };

    fn rotation(
        next: TlsaRecord<'_>,
        start: i64,
        duration: u32,
        now: i64,
    ) -> Result<RolloverGuard<'static>, Denial> {
        RolloverGuard::new(
            BINDING,
            Pin::from_record(OLD)?,
            Pin::from_record(next)?,
            start,
            duration,
            POLICY,
            now,
        )
    }

    fn guard() -> RolloverGuard<'static> {
        rotation(NEW, 10, 10, 0).unwrap()
    }

    fn live<'a>(records: &'a [TlsaRecord<'a>], observed_at: i64) -> Live<'a> {
        Live {
            binding: Binding {
                mx: "MX.example.test",
                ..BINDING
            },
            revoked: false,
            mx_authenticated: true,
            answer: TlsaAnswer {
                owner: "_25._TCP.MX.example.test.",
                dnssec: Dnssec::Secure,
                authenticated_data: true,
                observed_at,
                ttl_secs: 5,
                records,
            },
            policy: POLICY,
        }
    }

    #[test]
    fn only_the_scheduled_authenticated_keys_work_at_each_boundary() {
        let old = STANDARD.decode(CERT).unwrap();
        let new = STANDARD.decode(OTHER_LEAF).unwrap();
        let hash = format!("{:x}", Sha512::digest(&new));
        let next = TlsaRecord {
            association_hex: &hash,
            ..NEW
        };
        let mut guard = rotation(next, 10, 10, 0).unwrap();
        let mut check = |records: &[TlsaRecord<'_>], leaf_der: &[u8], now| {
            let peer = TlsPeer {
                leaf_der,
                verified_anchors: &[],
            };
            guard.verify(&live(records, now), Some(peer), now)
        };
        let ok = Ok(Matched::DaneEe);
        let mismatch = Err(Denial::Verification(dane::Denial::Mismatch));
        let wrong_set = Err(Denial::PinSetMismatch);
        assert_eq!(check(&[OLD], &old, 0), ok);
        assert_eq!(check(&[OLD], &new, 9), mismatch);
        assert_eq!(check(&[next], &new, 9), wrong_set);
        assert_eq!(check(&[OLD, next], &new, 9), wrong_set);
        for now in [10, 19] {
            assert_eq!(check(&[OLD], &old, now), wrong_set);
            assert_eq!(check(&[next], &new, now), wrong_set);
            assert_eq!(check(&[OLD, next], &old, now), ok);
            assert_eq!(check(&[next, OLD], &new, now), ok);
        }
        assert_eq!(check(&[OLD, next], &old, 20), wrong_set);
        assert_eq!(check(&[OLD, next], &old, 19), Err(Denial::ClockRegression));
        assert_eq!(check(&[next], &old, 20), mismatch);
        assert_eq!(check(&[next], &new, 20), ok);
    }

    #[test]
    fn pin_validation_is_exact_and_nonzero_for_both_hashes() {
        for usage in [2, 3] {
            for selector in [0, 1] {
                for (matching, size) in [(1, 32), (2, 64)] {
                    for len in [0, 31, 32, 33, 63, 64, 65] {
                        let bytes = vec![1; len];
                        assert_eq!(
                            Pin::new(usage, selector, matching, &bytes).is_ok(),
                            len == size
                        );
                    }
                    assert!(Pin::new(usage, selector, matching, &vec![0; size]).is_err());
                    let zero = "00".repeat(size);
                    let record = TlsaRecord {
                        usage,
                        selector,
                        matching,
                        association_hex: &zero,
                    };
                    assert!(matches!(Pin::from_record(record), Err(Denial::InvalidPin)));
                }
            }
        }
        for bad in [
            TlsaRecord { usage: 0, ..OLD },
            TlsaRecord { usage: 1, ..OLD },
            TlsaRecord { usage: 4, ..OLD },
            TlsaRecord { selector: 2, ..OLD },
            TlsaRecord { matching: 0, ..OLD },
            TlsaRecord { matching: 3, ..OLD },
            TlsaRecord { matching: 2, ..OLD },
            TlsaRecord {
                association_hex: &"+1".repeat(32),
                ..OLD
            },
            TlsaRecord {
                association_hex: &"0".repeat(63),
                ..OLD
            },
        ] {
            assert!(matches!(Pin::from_record(bad), Err(Denial::InvalidPin)));
            for records in [[OLD, bad], [bad, OLD]] {
                assert_eq!(
                    guard().verify(&live(&records, 10), None, 10),
                    Err(Denial::InvalidPin)
                );
            }
        }
    }

    #[test]
    fn pins_cannot_be_relabelled_substituted_or_duplicated() {
        let lower = OLD.association_hex.to_ascii_lowercase();
        let same = TlsaRecord {
            association_hex: &lower,
            ..OLD
        };
        assert!(matches!(rotation(same, 0, 5, 0), Err(Denial::DuplicatePin)));
        let mut altered = String::from(NEW.association_hex);
        altered.pop();
        altered.push('c');
        for other in [
            same,
            TlsaRecord { usage: 2, ..NEW },
            TlsaRecord { selector: 1, ..NEW },
            TlsaRecord {
                association_hex: &altered,
                ..NEW
            },
        ] {
            assert_eq!(
                guard().verify(&live(&[OLD, other], 10), None, 10),
                Err(Denial::PinSetMismatch)
            );
        }
        for records in [&[][..], &[OLD, OLD], &[OLD, NEW], &[OLD, NEW, OLD]] {
            assert_eq!(
                guard().verify(&live(records, 0), None, 0),
                Err(Denial::PinSetMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_time_policy_and_transient_failures() {
        for revoked in [true, false] {
            let mut guard = guard();
            let mut terminal = live(&[], -1);
            terminal.revoked = revoked;
            terminal.mx_authenticated = false;
            terminal.policy.max_ttl_secs = 0;
            terminal.answer.dnssec = if revoked {
                Dnssec::Insecure
            } else {
                Dnssec::Bogus
            };
            let denial = if revoked {
                Denial::Revoked
            } else {
                Denial::DnssecBogus
            };
            assert_eq!(guard.verify(&terminal, None, -1), Err(denial));
            let mut clear = live(&[OLD], 0);
            assert_eq!(guard.observe(&clear), Err(denial));
            assert_eq!(guard.verify(&clear, None, -1), Err(denial));
            assert_eq!(guard.verify(&clear, None, 0), Err(denial));
            clear.binding.tenant_id = 8;
            assert_eq!(guard.observe(&clear), Err(Denial::InvalidBinding));
        }
    }

    #[test]
    fn clockless_observation_is_isolated_by_tenant_generation_and_mx() {
        let mut guard = guard();
        let mut stop = live(&[], 0);
        stop.revoked = true;
        stop.answer.dnssec = Dnssec::Bogus;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                mx: "other.example.test",
                ..BINDING
            },
        ] {
            assert_eq!(
                guard.observe(&Live { binding, ..stop }),
                Err(Denial::InvalidBinding)
            );
        }
        let clear = live(&[OLD], 0);
        assert_eq!(guard.observe(&clear), Ok(()));
        assert_eq!(guard.observe(&stop), Err(Denial::Revoked));
        assert_eq!(guard.observe(&clear), Err(Denial::Revoked));
    }

    #[test]
    fn foreign_dns_verdict_cannot_advance_time_or_latch_bogus() {
        let mut guard = guard();
        let mut foreign = live(&[NEW], 20);
        foreign.answer.dnssec = Dnssec::Bogus;
        for owner in [
            "_25._tcp.other.example.test",
            "_25._tcp.mx.example.test..",
            "_465._tcp.mx.example.test",
            "_25._udp.mx.example.test",
        ] {
            foreign.answer.owner = owner;
            assert_eq!(
                guard.verify(&foreign, None, 20),
                Err(Denial::InvalidBinding)
            );
        }
        let clear = live(&[OLD], 0);
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.observe(&clear), Ok(()));
        foreign.revoked = true;
        assert_eq!(guard.observe(&foreign), Err(Denial::Revoked));
        assert_eq!(guard.observe(&clear), Err(Denial::Revoked));
    }

    #[test]
    fn invalid_schedules_and_untrusted_time_cannot_advance_the_guard() {
        for (start, duration, now, error) in [
            (-1, 5, 0, Denial::InvalidPolicy),
            (0, 0, 0, Denial::InvalidPolicy),
            (0, 4, 0, Denial::InvalidPolicy),
            (0, u32::MAX, 0, Denial::InvalidPolicy),
            (i64::MAX - 4, 5, 0, Denial::DeadlineOverflow),
            (0, 5, -1, Denial::InvalidClock),
        ] {
            assert_eq!(rotation(NEW, start, duration, now).err(), Some(error));
        }
        assert!(rotation(NEW, i64::MAX - 5, 5, 0).is_ok());
        let mut guard = guard();
        assert_eq!(
            guard.verify(&live(&[OLD], 0), None, -1),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.verify(&live(&[NEW], i64::MAX), None, i64::MAX),
            Err(Denial::DeadlineOverflow)
        );
        assert_eq!(
            guard.verify(&live(&[OLD], 0), None, i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn invalid_policy_is_atomic_and_valid_tightening_survives_stale_policy() {
        let mut guard = guard();
        for (max_ttl_secs, min_overlap_secs) in [
            (0, 10),
            (1, 0),
            (5, 4),
            (1, 11),
            (1, u32::MAX),
            (dane::MAX_TTL_SECS + 1, u32::MAX),
        ] {
            let mut bad = live(&[NEW], 30);
            bad.policy = Policy {
                max_ttl_secs,
                min_overlap_secs,
            };
            assert_eq!(guard.verify(&bad, None, 30), Err(Denial::InvalidPolicy));
            assert_eq!(guard.last_now, 0);
            assert_eq!(guard.held_floor.max_ttl_secs, 5);
            assert_eq!(guard.held_floor.min_overlap_secs, 5);
        }
        let mut tight = live(&[OLD], 1);
        tight.policy = Policy {
            max_ttl_secs: 2,
            min_overlap_secs: 10,
        };
        tight.answer.ttl_secs = 2;
        assert_eq!(
            guard.verify(&tight, None, 1),
            Err(Denial::Verification(dane::Denial::TlsRequired))
        );
        let stale = live(&[OLD], 2);
        assert_eq!(
            guard.verify(&stale, None, 2),
            Err(Denial::Verification(dane::Denial::InvalidTtl))
        );
        assert_eq!(guard.held_floor.min_overlap_secs, 10);
    }

    #[test]
    fn dnssec_and_freshness_are_required_on_every_attempt() {
        let mut guard = guard();
        for (dnssec, ad, route) in [
            (Dnssec::Insecure, true, true),
            (Dnssec::Indeterminate, false, true),
            (Dnssec::Secure, false, true),
            (Dnssec::Secure, true, false),
        ] {
            let mut attempt = live(&[OLD], 0);
            attempt.mx_authenticated = route;
            attempt.answer.dnssec = dnssec;
            attempt.answer.authenticated_data = ad;
            assert_eq!(
                guard.verify(&attempt, None, 0),
                Err(Denial::Verification(dane::Denial::DnssecRequired))
            );
        }
        let clear = live(&[OLD], 0);
        assert_eq!(
            guard.verify(&clear, None, 4),
            Err(Denial::Verification(dane::Denial::TlsRequired))
        );
        assert_eq!(
            guard.verify(&clear, None, 5),
            Err(Denial::Verification(dane::Denial::Expired))
        );
    }

    #[test]
    fn strict_smtp_hostname_and_scope() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(binding.validate(), Err(Denial::InvalidBinding));
        }
        for mx in [
            "",
            "localhost",
            "mx..test",
            "mx.test..",
            "-mx.test",
            "mx-.test",
            "_25._tcp.mx.test",
            "*.test",
            "192.0.2.1",
            "192.0.2.1.",
            "0300.0.2.1",
            "0xc0.0.2.1",
            "192.1",
            "3221225985",
            "[::1]",
            "::1",
            "mx%2etest",
            &format!("{}.test", "a".repeat(64)),
            &format!("{}.", "mx.".repeat(90)),
        ] {
            assert_eq!(
                Binding { mx, ..BINDING }.validate(),
                Err(Denial::InvalidBinding)
            );
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let mx = format!("m{c}x.example.test");
            assert_eq!(
                Binding { mx: &mx, ..BINDING }.validate(),
                Err(Denial::InvalidBinding)
            );
        }
    }
}
