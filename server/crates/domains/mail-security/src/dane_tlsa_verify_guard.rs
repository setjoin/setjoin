//! Hash-only SMTP DANE (RFC 7672). Check each attempt before MAIL, including
//! pooled sessions. Only a verified association authenticates the peer.
//!
//! Use a trusted validating resolver over a protected channel. Bind the MX
//! route, complete TLSA answer and handshake to the same delivery attempt.
//! The resolver owns DNSSEC validation and the TLS stack proves possession
//! of the leaf key. This guard performs no I/O and caches no decisions.
#![forbid(unsafe_code)]

pub use crate::dane_tlsa_guard::{
    Matched, TlsPeer, TlsaRecord, MAX_CERTIFICATE_BYTES, MAX_RECORDS, MAX_VERIFIED_ANCHORS,
};
use sha2::{
    digest::{CtOutput, Output},
    Digest, Sha256, Sha512,
};
use x509_parser::certificate::X509Certificate;

/// Local upper bound on the remaining lifetime of resolver evidence.
pub const MAX_TTL_SECS: u32 = 86_400;
const SERVICE: &str = "_25._tcp.";
const MAX_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Mandatory,
    Opportunistic,
}

/// From the live tenant configuration, independently of the delivery target.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub mode: Mode,
    pub max_ttl_secs: u32,
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub tenant_id: i64,
    /// Actual connection target, in ASCII DNS presentation form.
    pub mx: &'a str,
    /// DNSSEC authenticated the route to this MX, including any aliases.
    pub mx_authenticated: bool,
    pub now: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dnssec {
    Secure,
    Insecure,
    Bogus,
    /// Includes timeout, truncation, incomplete answers and resolver errors.
    Indeterminate,
}

/// An empty secure RRset denotes authenticated denial of existence only.
/// Use the shortest remaining lifetime across the route, RRset and proofs
/// at observation. Use a trusted nondecreasing Unix seconds clock for both
/// timestamps and discard expired evidence.
#[derive(Clone, Copy)]
pub struct TlsaAnswer<'a> {
    pub owner: &'a str,
    pub dnssec: Dnssec,
    pub authenticated_data: bool,
    pub observed_at: i64,
    pub ttl_secs: u32,
    pub records: &'a [TlsaRecord<'a>],
}

/// Fixed codes only. Defer this MX on every error except
/// `DaneUnavailable`, which requires a separate transport policy decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTenant,
    InvalidTime,
    InvalidTtl,
    DeadlineOverflow,
    Expired,
    InvalidMx,
    WrongOwner,
    DnssecBogus,
    DnssecRequired,
    DaneUnavailable,
    NoRecords,
    TooManyRecords,
    InvalidRecord,
    TlsRequired,
    TooManyAnchors,
    InvalidCertificate,
    Mismatch,
}

fn check_owner(mx: &str, owner: &str) -> Result<(), Denial> {
    let mx = mx.strip_suffix('.').unwrap_or(mx);
    let owner = owner.strip_suffix('.').unwrap_or(owner);
    if mx.len() > MAX_NAME_BYTES - SERVICE.len()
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
        return Err(Denial::InvalidMx);
    }
    let (service, host) = owner
        .split_at_checked(SERVICE.len())
        .ok_or(Denial::WrongOwner)?;
    if !service.eq_ignore_ascii_case(SERVICE) || !host.eq_ignore_ascii_case(mx) {
        return Err(Denial::WrongOwner);
    }
    Ok(())
}

fn check_answer(
    policy: Policy,
    attempt: Attempt<'_>,
    answer: TlsaAnswer<'_>,
) -> Result<(), Denial> {
    if attempt.tenant_id <= 0 || attempt.tenant_id != policy.tenant_id {
        return Err(Denial::InvalidTenant);
    }
    if attempt.now < 0 || answer.observed_at < 0 || answer.observed_at > attempt.now {
        return Err(Denial::InvalidTime);
    }
    if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
        || !(1..=policy.max_ttl_secs).contains(&answer.ttl_secs)
    {
        return Err(Denial::InvalidTtl);
    }
    let expires_at = answer
        .observed_at
        .checked_add(i64::from(answer.ttl_secs))
        .ok_or(Denial::DeadlineOverflow)?;
    if attempt.now >= expires_at {
        return Err(Denial::Expired);
    }
    check_owner(attempt.mx, answer.owner)?;
    if !attempt.mx_authenticated {
        return Err(Denial::DnssecRequired);
    }
    if answer.records.len() > MAX_RECORDS {
        return Err(Denial::TooManyRecords);
    }
    match (answer.dnssec, answer.authenticated_data) {
        (Dnssec::Bogus, _) => return Err(Denial::DnssecBogus),
        (Dnssec::Insecure, false) if policy.mode == Mode::Opportunistic => {
            return Err(Denial::DaneUnavailable);
        }
        (Dnssec::Secure, true) => {}
        _ => return Err(Denial::DnssecRequired),
    }
    if answer.records.is_empty() {
        return Err(match policy.mode {
            Mode::Mandatory => Denial::NoRecords,
            Mode::Opportunistic => Denial::DaneUnavailable,
        });
    }
    // The sibling profile also permits Full (0). Reject it here, including
    // in a mixed rollover set, before examining any certificate.
    for record in answer.records {
        if !matches!(record.matching, 1 | 2) || record.validate().is_err() {
            return Err(Denial::InvalidRecord);
        }
    }
    Ok(())
}

fn matches_pins<'a, D: Digest>(
    selected: &[u8],
    pins: impl Iterator<Item = &'a str>,
) -> Result<bool, Denial> {
    let actual = CtOutput::<D>::new(D::digest(selected));
    let mut matched = false;
    for hex in pins {
        let mut expected = Output::<D>::default();
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() || pairs.len() != expected.len() {
            return Err(Denial::InvalidRecord);
        }
        for (byte, pair) in expected.iter_mut().zip(pairs) {
            let digits = std::str::from_utf8(pair).map_err(|_| Denial::InvalidRecord)?;
            *byte = u8::from_str_radix(digits, 16).map_err(|_| Denial::InvalidRecord)?;
        }
        matched |= actual == CtOutput::<D>::new(expected);
    }
    Ok(matched)
}

fn certificate(der: &[u8]) -> Result<X509Certificate<'_>, Denial> {
    if !(1..=MAX_CERTIFICATE_BYTES).contains(&der.len()) {
        return Err(Denial::InvalidCertificate);
    }
    let (rest, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| Denial::InvalidCertificate)?;
    if !rest.is_empty() {
        return Err(Denial::InvalidCertificate);
    }
    Ok(cert)
}

fn matches_certificate(
    records: &[TlsaRecord<'_>],
    usage: u8,
    cert: &X509Certificate<'_>,
) -> Result<bool, Denial> {
    let mut matched = false;
    for (selector, selected) in [(0, cert.as_raw()), (1, cert.public_key().raw)] {
        // RFC 7671 digest agility is independent for each usage/selector.
        let group = records
            .iter()
            .filter(|r| r.usage == usage && r.selector == selector);
        let Some(strongest) = group.clone().map(|r| r.matching).max() else {
            continue;
        };
        let pins = group
            .filter(|r| r.matching == strongest)
            .map(|r| r.association_hex);
        matched |= match strongest {
            1 => matches_pins::<Sha256>(selected, pins)?,
            2 => matches_pins::<Sha512>(selected, pins)?,
            _ => return Err(Denial::InvalidRecord),
        };
    }
    Ok(matched)
}

/// Pass `None` on missing or failed TLS. DANE-EE binds the leaf directly.
/// For DANE-TA supply only non-leaf CAs to which the TLS verifier validated
/// this exact leaf's path, constraints, validity and SMTP reference identity.
/// Never treat a raw peer chain or a list of local roots as verified anchors.
pub fn verify(
    policy: Policy,
    attempt: Attempt<'_>,
    answer: TlsaAnswer<'_>,
    peer: Option<TlsPeer<'_>>,
) -> Result<Matched, Denial> {
    check_answer(policy, attempt, answer)?;
    let peer = peer.ok_or(Denial::TlsRequired)?;
    if peer.verified_anchors.len() > MAX_VERIFIED_ANCHORS {
        return Err(Denial::TooManyAnchors);
    }
    let leaf = certificate(peer.leaf_der)?;
    let leaf_matches = matches_certificate(answer.records, 3, &leaf)?;
    let mut anchor_matches = false;
    for &anchor in peer.verified_anchors {
        if anchor == peer.leaf_der {
            return Err(Denial::InvalidCertificate);
        }
        let ca = certificate(anchor)?;
        let usage = ca.key_usage().map_err(|_| Denial::InvalidCertificate)?;
        if !ca.is_ca() || usage.is_some_and(|ku| !ku.value.key_cert_sign()) {
            return Err(Denial::InvalidCertificate);
        }
        anchor_matches |= matches_certificate(answer.records, 2, &ca)?;
    }
    if leaf_matches {
        Ok(Matched::DaneEe)
    } else if anchor_matches {
        // A pooled session can outlive the validated leaf. Only DANE-EE
        // derives its validity entirely from the authenticated association.
        let validity = leaf.validity();
        if !(validity.not_before.timestamp()..=validity.not_after.timestamp())
            .contains(&attempt.now)
        {
            return Err(Denial::InvalidCertificate);
        }
        Ok(Matched::DaneTa)
    } else {
        Err(Denial::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Public DER pair from smime_cert_chain_guard. Simulate the TLS verifier's
    // path and identity evidence. The reference hashes are independent of it.
    const LEAF: &str = concat!(
        "MIICMzCCAdqgAwIBAgIBAjAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZJc3N1ZXIw",
        "HhcNMjcwMTE1MDgwMDAwWhcNMzMwNTE4MDMzMzIwWjAPMQ0wCwYDVQQDEwRMZWFm",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwGa5miiaGRNOhQGVHDNQ",
        "wVBRrqGNNM8qfr3BYRd0yYnWsQOlCCurAicwqB2PPbuQ/CETcHE3fI1yH321kkFX",
        "qBwmqVi1nHq4rvPl5mBDeQwq2c5+UdPTT/O0jfd9OG/91Z+oNkiWOcMJX635TRRi",
        "S1RRmzTcRQdGLXrk/uFU8YGXb7ciS27ZDS9ADleaBzy+XJkdBospM6tZq2XhI3CL",
        "el4v57Cdpwm1pVPm/HwzZTODnTOy25PBkvnwrZUsCoLigfO2GjWc6cUDqTdmc7wY",
        "tuC8o0Tqb0yHuVHmc98JKwj0dSJSe5FcUrcjOnOuVJCiGM0w0zSs0qDWRivNCb5p",
        "2QIDAQABo1owWDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwQw",
        "MQYDVR0RBCowKIESb3RoZXJAZXhhbXBsZS50ZXN0gRJBbGljZUBFeGFtcGxlLnRl",
        "c3QwCgYIKoZIzj0EAwIDRwAwRAIgdv68k+NwUxjMASHjIXrHkhk86EX2UR6WnhAi",
        "BpTH73ICIFsOL3Tgw7q7Vlcw0Qfm/aTfzcd6r2FbV03UeEL3dMWh",
    );
    const CA: &str = concat!(
        "MIIB9TCB3qADAgECAgEBMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNVBAMTBFJvb3Qw",
        "HhcNMjcwMTE1MDgwMDAwWhcNMzMwNTE4MDMzMzIwWjARMQ8wDQYDVQQDEwZJc3N1",
        "ZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS/S5aHP5ll9m/3r8+nSu37tPun",
        "YQqWWQYZA1meT1p9WK34bWryVY1OBNrZinRXj1+UnQ3Rj/uezqqZlCuCnD/QoyYw",
        "JDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDANBgkqhkiG9w0B",
        "AQsFAAOCAQEAcgAfs72DYSVXzCVbCtG12zVoPu5khE6wNmHT2H+E8MU+hqmdTUJA",
        "5Bqr1E4haJ2ss85q5ilv24bsC2KxX0GJbl9uvNQ1LlkTkikjNhtGzGp5GCNCQVPV",
        "1anjc9N4TWWo9j8SIrL81W7wX96VWSPwgwPSe4zBygSyYlsQA8S3bJA4e3T2Jv+a",
        "h2IG+kSk4o/MxL6BrWkizKVYccKZH8wDcPc2G/7eyMyZzAgyL5p/mG1TwRn50zck",
        "uWVJ7/jBbuSQmmKYjGeCZyCf06TCozOMjusko+xycSoKbLS9lrjlMHyKuxwe4MCV",
        "do/AlQatDR+crRO/05CfqMO+6+t/Aljn9w==",
    );
    const LEAF_DER_256: &str = "e0c405ed7c9e5d9a3824964b4d0b8a5379fd634f04fdd92847cd9bb39575477b";
    const LEAF_SPKI_256: &str = "4b3d1a82e1c3913c952e25453afc2577e7e787be6108fa9ef29afd1d76212ea2";
    const LEAF_DER_512: &str = concat!(
        "85CD497E58529A8ED799D6EA224076A9103D07D498FBF3723684B14503CFEF08",
        "72B99DBBB8FBF6662981A5A8F4C4A2CF9A7AC253CDD58015D77074EBD09C0D9C",
    );
    const LEAF_SPKI_512: &str = concat!(
        "BB96EBC3D983379ECC7BC306485DDFF1AF7D61D13F2475B334A90E1082BBAE4E",
        "DA80B82ACD8474C08C73D436FBB612FCCD6ABFDA83162E000CF8D13117381999",
    );
    const CA_DER_256: &str = "333ea940a3fb7b5f17bcc36da89b3f929d8262550cf60cdeb5338a1b8d961b28";
    const CA_SPKI_256: &str = "696ee28dc28d8aabac747d173722c30953f105dbd04809901856033ee4c61089";
    const CA_DER_512: &str = concat!(
        "3B354C47F68E02FF75ECEBA86C1FD16E083F63ABEEAC55CB0788283DE563B2D5",
        "E86D54087731594CF0273116E778C16B2DBBF58714F50C46E911B1C4A7C0CBBB",
    );
    const CA_SPKI_512: &str = concat!(
        "BED31D3B8A7C1FF64E22459FF00EC6F3353C88F982D2552E39A814B66E4EE768",
        "DC8205DA5E1D1B140F37AEDAD2764427D6DADA1EFB69CFF05500D50FB6030534",
    );

    const POLICY: Policy = Policy {
        tenant_id: 7,
        mode: Mode::Mandatory,
        max_ttl_secs: 300,
    };
    const ATTEMPT: Attempt<'static> = Attempt {
        tenant_id: 7,
        mx: "mx.example.test.",
        mx_authenticated: true,
        now: 1_900_000_000,
    };
    const PIN: TlsaRecord<'static> = TlsaRecord {
        usage: 3,
        selector: 1,
        matching: 1,
        association_hex: LEAF_SPKI_256,
    };
    const ANSWER: TlsaAnswer<'static> = TlsaAnswer {
        owner: "_25._TCP.MX.EXAMPLE.test",
        dnssec: Dnssec::Secure,
        authenticated_data: true,
        observed_at: ATTEMPT.now,
        ttl_secs: POLICY.max_ttl_secs,
        records: &[PIN],
    };

    fn check(records: &[TlsaRecord<'_>], peer: TlsPeer<'_>) -> Result<Matched, Denial> {
        verify(
            POLICY,
            ATTEMPT,
            TlsaAnswer { records, ..ANSWER },
            Some(peer),
        )
    }

    #[test]
    fn digest_binds_exact_certificate_role_and_selector() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let ca = STANDARD.decode(CA).unwrap();
        let peer = TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[&ca],
        };
        for (selector, matching, ee_hash, ta_hash) in [
            (0, 1, LEAF_DER_256, CA_DER_256),
            (1, 1, LEAF_SPKI_256, CA_SPKI_256),
            (0, 2, LEAF_DER_512, CA_DER_512),
            (1, 2, LEAF_SPKI_512, CA_SPKI_512),
        ] {
            let ee = TlsaRecord {
                usage: 3,
                selector,
                matching,
                association_hex: ee_hash,
            };
            let ta = TlsaRecord {
                usage: 2,
                association_hex: ta_hash,
                ..ee
            };
            assert_eq!(check(&[ee], peer), Ok(Matched::DaneEe));
            assert_eq!(check(&[ta], peer), Ok(Matched::DaneTa));
            assert_eq!(
                check(
                    &[ta],
                    TlsPeer {
                        verified_anchors: &[],
                        ..peer
                    }
                ),
                Err(Denial::Mismatch)
            );
            for pin in [ee, ta] {
                for wrong in [
                    TlsaRecord {
                        selector: selector ^ 1,
                        ..pin
                    },
                    TlsaRecord {
                        usage: pin.usage ^ 1,
                        ..pin
                    },
                ] {
                    assert_eq!(check(&[wrong], peer), Err(Denial::Mismatch));
                }
                let mut altered = pin.association_hex.to_owned();
                let last = altered.pop().unwrap();
                altered.push(if last == '0' { '1' } else { '0' });
                assert_eq!(
                    check(
                        &[TlsaRecord {
                            association_hex: &altered,
                            ..pin
                        }],
                        peer
                    ),
                    Err(Denial::Mismatch)
                );
            }
        }
    }

    #[test]
    fn only_a_direct_leaf_pin_can_outlive_the_leaf_validity_window() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let ca = STANDARD.decode(CA).unwrap();
        let peer = Some(TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[&ca],
        });
        let ta = TlsaRecord {
            usage: 2,
            association_hex: CA_SPKI_256,
            ..PIN
        };
        for now in [1_799_999_999, 2_000_000_001] {
            let attempt = Attempt { now, ..ATTEMPT };
            let answer = TlsaAnswer {
                observed_at: now,
                records: &[ta],
                ..ANSWER
            };
            assert_eq!(
                verify(POLICY, attempt, answer, peer),
                Err(Denial::InvalidCertificate)
            );
            let both = TlsaAnswer {
                records: &[ta, PIN],
                ..answer
            };
            assert_eq!(verify(POLICY, attempt, both, peer), Ok(Matched::DaneEe));
        }
    }

    #[test]
    fn malformed_or_unsupported_record_invalidates_the_whole_set() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let peer = TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[],
        };
        for bad in [
            TlsaRecord { usage: 0, ..PIN },
            TlsaRecord { usage: 1, ..PIN },
            TlsaRecord { usage: 4, ..PIN },
            TlsaRecord { selector: 2, ..PIN },
            TlsaRecord { matching: 0, ..PIN },
            TlsaRecord { matching: 3, ..PIN },
            TlsaRecord { matching: 2, ..PIN },
            TlsaRecord {
                association_hex: LEAF_SPKI_512,
                ..PIN
            },
            TlsaRecord {
                association_hex: &"aa".repeat(31),
                ..PIN
            },
            TlsaRecord {
                association_hex: &"gg".repeat(32),
                ..PIN
            },
        ] {
            for records in [[PIN, bad], [bad, PIN]] {
                assert_eq!(check(&records, peer), Err(Denial::InvalidRecord));
            }
        }
        assert_eq!(check(&[PIN; MAX_RECORDS], peer), Ok(Matched::DaneEe));
        assert_eq!(
            check(&[PIN; MAX_RECORDS + 1], peer),
            Err(Denial::TooManyRecords)
        );
    }

    #[test]
    fn strongest_digest_wins_only_within_its_usage_and_selector() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let peer = TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[],
        };
        let stale = TlsaRecord {
            matching: 2,
            association_hex: CA_SPKI_512,
            ..PIN
        };
        let current = TlsaRecord {
            association_hex: LEAF_SPKI_512,
            ..stale
        };
        for pins in [[PIN, stale], [stale, PIN]] {
            assert_eq!(check(&pins, peer), Err(Denial::Mismatch));
        }
        for pins in [[stale, current], [current, stale]] {
            assert_eq!(check(&pins, peer), Ok(Matched::DaneEe));
        }
        for other in [
            TlsaRecord { usage: 2, ..stale },
            TlsaRecord {
                selector: 0,
                ..stale
            },
        ] {
            assert_eq!(check(&[PIN, other], peer), Ok(Matched::DaneEe));
        }
    }

    #[test]
    fn bogus_indeterminate_and_inconsistent_ad_never_permit_fallback() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let peer = Some(TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[],
        });
        for mode in [Mode::Mandatory, Mode::Opportunistic] {
            let policy = Policy { mode, ..POLICY };
            for (dnssec, authenticated_data, reason) in [
                (Dnssec::Bogus, false, Denial::DnssecBogus),
                (Dnssec::Bogus, true, Denial::DnssecBogus),
                (Dnssec::Indeterminate, false, Denial::DnssecRequired),
                (Dnssec::Indeterminate, true, Denial::DnssecRequired),
                (Dnssec::Secure, false, Denial::DnssecRequired),
                (Dnssec::Insecure, true, Denial::DnssecRequired),
            ] {
                let answer = TlsaAnswer {
                    dnssec,
                    authenticated_data,
                    ..ANSWER
                };
                assert_eq!(verify(policy, ATTEMPT, answer, peer), Err(reason));
            }
            let unsigned = TlsaAnswer {
                dnssec: Dnssec::Insecure,
                authenticated_data: false,
                ..ANSWER
            };
            let absent = TlsaAnswer {
                records: &[],
                ..ANSWER
            };
            let (unsigned_reason, absent_reason) = match mode {
                Mode::Mandatory => (Denial::DnssecRequired, Denial::NoRecords),
                Mode::Opportunistic => (Denial::DaneUnavailable, Denial::DaneUnavailable),
            };
            assert_eq!(
                verify(policy, ATTEMPT, unsigned, peer),
                Err(unsigned_reason)
            );
            assert_eq!(verify(policy, ATTEMPT, absent, peer), Err(absent_reason));
            let route = Attempt {
                mx_authenticated: false,
                ..ATTEMPT
            };
            assert_eq!(
                verify(policy, route, ANSWER, peer),
                Err(Denial::DnssecRequired)
            );
            assert_eq!(
                verify(policy, ATTEMPT, ANSWER, None),
                Err(Denial::TlsRequired)
            );
        }
    }

    #[test]
    fn freshness_uses_original_observation_and_exclusive_deadline() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let peer = Some(TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[],
        });
        let timed = |observed_at, ttl_secs, now| {
            let answer = TlsaAnswer {
                observed_at,
                ttl_secs,
                ..ANSWER
            };
            verify(POLICY, Attempt { now, ..ATTEMPT }, answer, peer)
        };
        assert_eq!(timed(0, 1, 0), Ok(Matched::DaneEe));
        assert_eq!(timed(10, 300, 309), Ok(Matched::DaneEe));
        assert_eq!(timed(10, 300, 310), Err(Denial::Expired));
        assert_eq!(timed(0, 1, -1), Err(Denial::InvalidTime));
        assert_eq!(timed(-1, 1, 0), Err(Denial::InvalidTime));
        assert_eq!(timed(1, 1, 0), Err(Denial::InvalidTime));
        assert_eq!(timed(i64::MAX, 1, i64::MAX), Err(Denial::DeadlineOverflow));
        assert_eq!(timed(i64::MAX - 1, 1, i64::MAX - 1), Ok(Matched::DaneEe));
        for ttl in [0, 301, u32::MAX] {
            assert_eq!(timed(0, ttl, 0), Err(Denial::InvalidTtl));
        }
        for max_ttl_secs in [0, MAX_TTL_SECS + 1, u32::MAX] {
            let policy = Policy {
                max_ttl_secs,
                ..POLICY
            };
            assert_eq!(
                verify(policy, ATTEMPT, ANSWER, peer),
                Err(Denial::InvalidTtl)
            );
        }
    }

    #[test]
    fn tenant_and_exact_smtp_owner_are_required_before_fallback() {
        let policy = Policy {
            mode: Mode::Opportunistic,
            ..POLICY
        };
        let absent = TlsaAnswer {
            records: &[],
            ..ANSWER
        };
        for tenant_id in [-1, 0, 8] {
            let attempt = Attempt {
                tenant_id,
                ..ATTEMPT
            };
            assert_eq!(
                verify(policy, attempt, absent, None),
                Err(Denial::InvalidTenant)
            );
        }
        for mx in [
            "mx..test",
            "mx.test..",
            "0x7f.1",
            "mx.-example.test",
            "mx.example.test\n",
            "mx.\u{115f}test",
            "mx.\u{fe00}test",
            "mx.\u{e0100}test",
            &"a".repeat(254),
        ] {
            let attempt = Attempt { mx, ..ATTEMPT };
            assert_eq!(
                verify(policy, attempt, absent, None),
                Err(Denial::InvalidMx)
            );
        }
        for owner in [
            "_25._tcp.example.test",
            "_25._tcp.mx.example.test.invalid",
            "_465._tcp.mx.example.test",
            "_25._udp.mx.example.test",
            "_25._tcp.mx.example.test..",
            "_25._tcpé.mx.example.test",
        ] {
            let answer = TlsaAnswer { owner, ..absent };
            assert_eq!(
                verify(policy, ATTEMPT, answer, None),
                Err(Denial::WrongOwner)
            );
        }
    }

    #[test]
    fn reject_unusable_peer_evidence_even_alongside_a_match() {
        let leaf = STANDARD.decode(LEAF).unwrap();
        let mut trailing = STANDARD.decode(CA).unwrap();
        trailing.push(0);
        let huge = vec![0; MAX_CERTIFICATE_BYTES + 1];
        for bad in [b"".as_slice(), &trailing, &huge] {
            let peer = TlsPeer {
                leaf_der: bad,
                verified_anchors: &[],
            };
            assert_eq!(check(&[PIN], peer), Err(Denial::InvalidCertificate));
        }
        for bad in [&leaf, &trailing, &huge] {
            let peer = TlsPeer {
                leaf_der: &leaf,
                verified_anchors: &[bad],
            };
            assert_eq!(check(&[PIN], peer), Err(Denial::InvalidCertificate));
        }
        let ca = STANDARD.decode(CA).unwrap();
        let reversed = TlsPeer {
            leaf_der: &ca,
            verified_anchors: &[&leaf],
        };
        assert_eq!(
            check(&[TlsaRecord { usage: 2, ..PIN }], reversed),
            Err(Denial::InvalidCertificate)
        );
        let peer = TlsPeer {
            leaf_der: &leaf,
            verified_anchors: &[ca.as_slice(); MAX_VERIFIED_ANCHORS + 1],
        };
        assert_eq!(check(&[PIN], peer), Err(Denial::TooManyAnchors));
    }
}
