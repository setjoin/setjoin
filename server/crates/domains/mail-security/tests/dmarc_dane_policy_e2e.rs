#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use dane::{Denial, Dnssec, Matched, Mode, TlsPeer, TlsaRecord};
use dmarc::{Alignment, Disposition};
use setjoin_contracts::ids::Generation;
use setjoin_mail_security::{
    dane_tlsa_verify_guard as dane, dmarc_align_policy_guard as dmarc,
    dmarc_aspf_adkim_mode_guard as txt,
};

// Public DER fixtures and independent SHA-256 pins from dane_tlsa_verify_guard.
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

const EE: TlsaRecord<'static> = TlsaRecord {
    usage: 3,
    selector: 1,
    matching: 1,
    association_hex: "4b3d1a82e1c3913c952e25453afc2577e7e787be6108fa9ef29afd1d76212ea2",
};
const TA: TlsaRecord<'static> = TlsaRecord {
    usage: 2,
    selector: 0,
    matching: 1,
    association_hex: "333ea940a3fb7b5f17bcc36da89b3f929d8262550cf60cdeb5338a1b8d961b28",
};
const POLICY: dane::Policy = dane::Policy {
    tenant_id: 1,
    mode: Mode::Mandatory,
    max_ttl_secs: 300,
};
const ATTEMPT: dane::Attempt<'static> = dane::Attempt {
    tenant_id: 1,
    mx: "mx.example.com",
    mx_authenticated: true,
    now: 1_800_000_059,
};

fn answer<'a>(records: &'a [TlsaRecord<'a>]) -> dane::TlsaAnswer<'a> {
    dane::TlsaAnswer {
        owner: "_25._tcp.MX.EXAMPLE.COM.",
        dnssec: Dnssec::Secure,
        authenticated_data: true,
        observed_at: 1_800_000_000,
        ttl_secs: 60,
        records,
    }
}

#[test]
fn only_authenticated_absence_or_insecure_dns_can_signal_unavailability() {
    use Denial::{DaneUnavailable, DnssecBogus, DnssecRequired, NoRecords};
    let optional = dane::Policy {
        mode: Mode::Opportunistic,
        ..POLICY
    };
    for (dnssec, authenticated_data, mandatory_err, optional_err) in [
        (Dnssec::Secure, true, NoRecords, DaneUnavailable),
        (Dnssec::Secure, false, DnssecRequired, DnssecRequired),
        (Dnssec::Insecure, false, DnssecRequired, DaneUnavailable),
        (Dnssec::Insecure, true, DnssecRequired, DnssecRequired),
        (Dnssec::Bogus, false, DnssecBogus, DnssecBogus),
        (Dnssec::Indeterminate, true, DnssecRequired, DnssecRequired),
    ] {
        let response = dane::TlsaAnswer {
            dnssec,
            authenticated_data,
            ..answer(&[])
        };
        for (policy, expected) in [(POLICY, mandatory_err), (optional, optional_err)] {
            assert_eq!(
                dane::verify(policy, ATTEMPT, response, None),
                Err(expected),
                "{dnssec:?} AD={authenticated_data} mode={:?}",
                policy.mode
            );
        }
    }
}

#[test]
fn matching_pin_cannot_override_route_or_freshness_checks() {
    let leaf = STANDARD.decode(LEAF).unwrap();
    let peer = Some(TlsPeer {
        leaf_der: &leaf,
        verified_anchors: &[],
    });
    let response = answer(&[EE]);
    assert_eq!(
        dane::verify(POLICY, ATTEMPT, response, peer),
        Ok(Matched::DaneEe)
    );
    assert_eq!(
        dane::verify(POLICY, ATTEMPT, response, None),
        Err(Denial::TlsRequired)
    );
    for (attempt, expected) in [
        (
            dane::Attempt {
                now: ATTEMPT.now + 1,
                ..ATTEMPT
            },
            Denial::Expired,
        ),
        (
            dane::Attempt {
                mx: "mx.example.org",
                ..ATTEMPT
            },
            Denial::WrongOwner,
        ),
        (
            dane::Attempt {
                mx_authenticated: false,
                ..ATTEMPT
            },
            Denial::DnssecRequired,
        ),
        (
            dane::Attempt {
                tenant_id: 2,
                ..ATTEMPT
            },
            Denial::InvalidTenant,
        ),
    ] {
        assert_eq!(dane::verify(POLICY, attempt, response, peer), Err(expected));
    }
}

#[test]
fn mixed_pins_require_verified_anchors_and_validate_every_record() {
    let leaf = STANDARD.decode(LEAF).unwrap();
    let ca = STANDARD.decode(CA).unwrap();
    let peer = TlsPeer {
        leaf_der: &leaf,
        verified_anchors: &[&ca],
    };
    let verify =
        |records: &[TlsaRecord<'_>]| dane::verify(POLICY, ATTEMPT, answer(records), Some(peer));
    let stale = TlsaRecord {
        association_hex: TA.association_hex,
        ..EE
    };
    assert_eq!(verify(&[stale, TA]), Ok(Matched::DaneTa));
    assert_eq!(verify(&[TA, stale, EE]), Ok(Matched::DaneEe));
    let unanchored = TlsPeer {
        verified_anchors: &[],
        ..peer
    };
    assert_eq!(
        dane::verify(POLICY, ATTEMPT, answer(&[stale, TA]), Some(unanchored)),
        Err(Denial::Mismatch)
    );
    for bad in [
        TlsaRecord { usage: 1, ..TA },
        TlsaRecord { selector: 2, ..EE },
        TlsaRecord { matching: 0, ..EE },
        TlsaRecord {
            association_hex: "ab",
            ..TA
        },
    ] {
        assert_eq!(verify(&[EE, bad]), Err(Denial::InvalidRecord));
        assert_eq!(verify(&[bad, EE]), Err(Denial::InvalidRecord));
    }
    let malformed = TlsPeer {
        verified_anchors: &[&ca, b"invalid"],
        ..peer
    };
    assert_eq!(
        dane::verify(POLICY, ATTEMPT, answer(&[EE, TA]), Some(malformed)),
        Err(Denial::InvalidCertificate)
    );
}

#[test]
fn stronger_digest_supersedes_only_the_same_usage_and_selector() {
    let leaf = STANDARD.decode(LEAF).unwrap();
    let peer = Some(TlsPeer {
        leaf_der: &leaf,
        verified_anchors: &[],
    });
    let unrelated_digest = "00".repeat(64);
    let stronger = TlsaRecord {
        matching: 2,
        association_hex: &unrelated_digest,
        ..EE
    };
    for (pin, expected) in [
        (stronger, Err(Denial::Mismatch)),
        (
            TlsaRecord {
                selector: 0,
                ..stronger
            },
            Ok(Matched::DaneEe),
        ),
        (
            TlsaRecord {
                usage: 2,
                ..stronger
            },
            Ok(Matched::DaneEe),
        ),
    ] {
        assert_eq!(
            dane::verify(POLICY, ATTEMPT, answer(&[EE, pin]), peer),
            expected
        );
    }
}

// Limit suffix rules to the reserved example domains used below.
fn suffix(name: &str) -> Option<&str> {
    match name.rsplit_once('.')? {
        (_, suffix @ ("com" | "org")) => Some(suffix),
        _ => None,
    }
}

const REQUEST: dmarc::Request<'static> = dmarc::Request {
    from_headers: &[&["mail.example.com"]],
    spf_pass: Some("bounce.example.com"),
    dkim_passes: &["example.org", "example.com"],
    sample: 49,
};

#[test]
fn admitted_txt_controls_alignment_and_subdomain_sampling_across_retries() {
    let binding = txt::Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(1),
    };
    let floor = txt::Policy {
        p: Disposition::Quarantine,
        sp: None,
        pct: 50,
        aspf: Alignment::Relaxed,
        adkim: Alignment::Relaxed,
    };
    let mut guard = txt::Guard::new(binding, floor, 1).unwrap();
    const RECORD: &str = "v=DMARC1; p=quarantine; sp=reject; aspf=s; adkim=r; pct=50";
    let live = txt::Live {
        binding,
        state: txt::State::Active,
        policy: &["unrelated", RECORD],
    };
    let parsed = guard.admit(live, 2).unwrap();
    let policy = dmarc::Policy {
        domain: "example.com",
        p: parsed.p,
        sp: parsed.sp,
        pct: parsed.pct,
        aspf: parsed.aspf,
        adkim: parsed.adkim,
    };
    let evaluate = |request| dmarc::evaluate(policy, request, suffix).unwrap();
    let aligned = evaluate(REQUEST);
    assert!(!aligned.spf_aligned && aligned.dkim_aligned && aligned.passed());
    assert_eq!(aligned.disposition, Disposition::None);

    let failure = dmarc::Request {
        dkim_passes: &["example.org"],
        ..REQUEST
    };
    let sampled = evaluate(failure);
    assert!(!sampled.passed() && sampled.sampled);
    assert_eq!(sampled.disposition, Disposition::Reject);
    let outside = evaluate(dmarc::Request {
        sample: 50,
        ..failure
    });
    assert!(!outside.passed() && !outside.sampled);
    assert_eq!(outside.disposition, Disposition::Quarantine);
    let parent = evaluate(dmarc::Request {
        from_headers: &[&["example.com"]],
        ..failure
    });
    assert_eq!(parent.disposition, Disposition::Quarantine);

    assert_eq!(
        guard.admit(
            txt::Live {
                policy: &[RECORD, RECORD],
                ..live
            },
            3
        ),
        Err(txt::Denial::MultipleRecords)
    );
    assert_eq!(
        guard.admit(
            txt::Live {
                policy: &["v=DMARC1; p=quarantine; sp=reject; pct=50"],
                ..live
            },
            4
        ),
        Err(txt::Denial::Downgrade)
    );
    assert_eq!(guard.admit(live, 5), Ok(parsed));
}

#[test]
fn aligned_spf_cannot_hide_invalid_or_ambiguous_evidence() {
    let policy = dmarc::Policy::new("example.com", Disposition::Reject);
    assert!(
        dmarc::evaluate(policy, REQUEST, suffix)
            .unwrap()
            .spf_aligned
    );
    for (request, expected) in [
        (
            dmarc::Request {
                dkim_passes: &["mail.example.com", "bad..example.com"],
                ..REQUEST
            },
            dmarc::Denial::InvalidDkimDomain,
        ),
        (
            dmarc::Request {
                from_headers: &[&["mail.example.com"], &["mail.example.com"]],
                ..REQUEST
            },
            dmarc::Denial::InvalidFromCount,
        ),
        (
            dmarc::Request {
                sample: 100,
                ..REQUEST
            },
            dmarc::Denial::InvalidSample,
        ),
    ] {
        assert_eq!(dmarc::evaluate(policy, request, suffix), Err(expected));
    }
}
