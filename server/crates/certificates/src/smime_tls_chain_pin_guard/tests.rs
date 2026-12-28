use super::*;
use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, UintRef, UtcTime},
    Encode, Tag, TagNumber,
};
use std::time::Duration;
use Denial::*;
use Purpose::*;

const START: u64 = 1_700_000_000;
const NOW: i64 = START as i64 + 10;
const END: u64 = START + 100;
const SCOPE: Scope = Scope {
    tenant_id: 7,
    owner_id: 13,
    cert_id: 19,
    generation: Generation(3),
    purpose: SmimeSigning,
};

fn owner() -> Owner {
    Owner {
        tenant: Some(7),
        id: 13,
        generation: 5,
        direct: true,
    }
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// Synthetic DER with placeholder signatures. Proof models the separate trusted adapter.
fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
    AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
}

fn seq(fields: &[&[u8]]) -> Vec<u8> {
    tagged(Tag::Sequence, &fields.concat())
}

fn explicit(n: u32, value: &[u8]) -> Vec<u8> {
    tagged(
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(n),
        },
        value,
    )
}

fn oid(value: &str) -> Vec<u8> {
    ObjectIdentifier::new(value).unwrap().to_der().unwrap()
}

fn name(n: u8) -> Vec<u8> {
    let cn = tagged(Tag::Utf8String, n.to_string().as_bytes());
    seq(&[&tagged(Tag::Set, &seq(&[&oid("2.5.4.3"), &cn]))])
}

fn ext(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let flag: &[u8] = if critical { b"\x01\x01\xff" } else { &[] };
    seq(&[&oid(id), flag, &tagged(Tag::OctetString, value)])
}

fn utc(seconds: u64) -> Vec<u8> {
    UtcTime::from_unix_duration(Duration::from_secs(seconds))
        .unwrap()
        .to_der()
        .unwrap()
}

fn algorithm() -> Vec<u8> {
    seq(&[&oid("1.2.840.113549.1.1.11"), b"\x05\x00"])
}

fn signed(tbs: &[u8]) -> Vec<u8> {
    seq(&[tbs, &algorithm(), b"\x03\x02\x00\x01"])
}

fn spki(n: u8, first: u8) -> Vec<u8> {
    let mut bytes = [0xff; 256];
    bytes[0] = first;
    bytes[1] = n;
    let modulus = UintRef::new(&bytes).unwrap().to_der().unwrap();
    let key = seq(&[&modulus, &65537u32.to_der().unwrap()]);
    seq(&[
        &seq(&[&oid("1.2.840.113549.1.1.1"), b"\x05\x00"]),
        &BitStringRef::from_bytes(&key).unwrap().to_der().unwrap(),
    ])
}

fn cert(n: u8, issuer: u8, purpose: Option<Purpose>, first: u8, from: u64, to: u64) -> Vec<u8> {
    let ca = n != 1;
    let basic: &[u8] = if ca {
        b"\x30\x03\x01\x01\xff"
    } else {
        b"\x30\x00"
    };
    let usage = match (ca, purpose) {
        (true, _) => b"\x03\x02\x01\x06",
        (_, Some(SmimeEncryption)) => b"\x03\x02\x05\x20",
        _ => b"\x03\x02\x07\x80",
    };
    let eku = purpose
        .map(|p| {
            let id = match p {
                TlsServer => "1.3.6.1.5.5.7.3.1",
                TlsClient => "1.3.6.1.5.5.7.3.2",
                _ => "1.3.6.1.5.5.7.3.4",
            };
            ext("2.5.29.37", false, &seq(&[&oid(id)]))
        })
        .unwrap_or_default();
    let extensions = seq(&[
        &ext("2.5.29.19", true, basic),
        &ext("2.5.29.15", true, usage),
        &eku,
    ]);
    // Serial 128 exercises the required DER sign octet on the leaf.
    let serial = if ca { n } else { 128 };
    signed(&seq(&[
        b"\xa0\x03\x02\x01\x02",
        &serial.to_der().unwrap(),
        &algorithm(),
        &name(issuer),
        &seq(&[&utc(from), &utc(to)]),
        &name(n),
        &spki(n, first),
        &explicit(3, &extensions),
    ]))
}

fn list(issuer: u8, number: u8, from: u64, to: Option<u64>, revoked: Option<u8>) -> Vec<u8> {
    let entries = revoked
        .map(|n| seq(&[&seq(&[&n.to_der().unwrap(), &utc(from)])]))
        .unwrap_or_default();
    let extensions = seq(&[&ext("2.5.29.20", false, &number.to_der().unwrap())]);
    signed(&seq(&[
        b"\x02\x01\x01",
        &algorithm(),
        &name(issuer),
        &utc(from),
        &to.map(utc).unwrap_or_default(),
        &entries,
        &explicit(0, &extensions),
    ]))
}

enum Proof {
    Good,
    BadPath,
    BadCrl,
    OtherSigner,
}

impl Verifier for Proof {
    fn verify_path(&self, scope: Scope, chain: &[&[u8]], _: i64) -> bool {
        assert_eq!(scope.tenant_id, SCOPE.tenant_id);
        assert!((2..=path::MAX_CHAIN_LEN).contains(&chain.len()));
        !matches!(self, Self::BadPath)
    }

    fn crl_signer(&self, _: Scope, _: &[u8], issuer: &[u8], _: &[u8]) -> Option<[u8; 32]> {
        match self {
            Self::Good => Some(hash(
                crate::certificate::parse(issuer).unwrap().public_key().raw,
            )),
            Self::OtherSigner => Some([67; 32]),
            Self::BadCrl => None,
            Self::BadPath => unreachable!(),
        }
    }
}

struct Fixture {
    scope: Scope,
    chain: [Vec<u8>; 3],
    crls: [Vec<u8>; 2],
}

impl Fixture {
    fn new(purpose: Purpose) -> Self {
        Self {
            scope: Scope { purpose, ..SCOPE },
            chain: [
                cert(1, 2, Some(purpose), 0x80, START, END),
                cert(2, 3, None, 0x80, START, END),
                cert(3, 3, None, 0x80, START, END),
            ],
            crls: [
                list(2, 9, START, Some(END), None),
                list(3, 1, START, Some(END), None),
            ],
        }
    }

    fn live(&self) -> Registration {
        Registration {
            scope: self.scope,
            leaf_sha256: hash(&self.chain[0]),
            session_generation: 5,
            status: Status::Good,
        }
    }

    fn guard(&self) -> SmimeTlsChainPinGuard {
        SmimeTlsChainPinGuard::new(
            self.scope,
            hash(&self.chain[0]),
            hash(&self.chain[2]),
            &[hash(&spki(2, 0x80)), hash(&spki(3, 0x80))],
        )
        .unwrap()
    }

    fn check(
        &self,
        guard: &mut SmimeTlsChainPinGuard,
        now: i64,
        proof: Proof,
    ) -> Result<(), Denial> {
        let request = Request {
            scope: self.scope,
            chain: &self.chain.each_ref().map(Vec::as_slice),
            crls: &self.crls.each_ref().map(Vec::as_slice),
        };
        guard.evaluate(owner(), &[self.live()], request, now, &proof)
    }

    fn fresh(&self) -> Result<(), Denial> {
        self.check(&mut self.guard(), NOW, Proof::Good)
    }
}

#[test]
fn direct_and_maximum_depth_paths_require_all_issuer_pins() {
    let f = Fixture::new(SmimeSigning);
    for len in [2, path::MAX_CHAIN_LEN as u8] {
        let mut chain = vec![f.chain[0].clone()];
        let mut lists = Vec::new();
        let mut pins = Vec::new();
        for n in 2..=len {
            chain.push(cert(n, (n + 1).min(len), None, 0x80, START, END));
            lists.push(list(n, 1, START, Some(END), None));
            pins.push(hash(&spki(n, 0x80)));
        }
        let mut guard = SmimeTlsChainPinGuard::new(
            SCOPE,
            f.live().leaf_sha256,
            hash(chain.last().unwrap()),
            &pins,
        )
        .unwrap();
        let chain: Vec<_> = chain.iter().map(Vec::as_slice).collect();
        let crls: Vec<_> = lists.iter().map(Vec::as_slice).collect();
        let request = Request {
            scope: SCOPE,
            chain: &chain,
            crls: &crls,
        };
        assert_eq!(
            guard.evaluate(owner(), &[f.live()], request, NOW, &Proof::Good),
            Ok(())
        );
        let short = Request {
            chain: &chain[1..],
            ..request
        };
        assert_eq!(
            guard.evaluate(owner(), &[f.live()], short, NOW, &Proof::Good),
            Err(InvalidChain)
        );
    }
}

#[test]
fn purpose_and_usage_must_survive_the_whole_path() {
    for purpose in [SmimeSigning, SmimeEncryption, TlsServer, TlsClient] {
        let mut f = Fixture::new(purpose);
        assert_eq!(f.fresh(), Ok(()));
        f.scope.purpose = if purpose == SmimeSigning {
            SmimeEncryption
        } else {
            SmimeSigning
        };
        assert_eq!(f.fresh(), Err(PurposeMismatch));
    }
    for index in [1, 2] {
        let mut f = Fixture::new(SmimeSigning);
        f.chain[index] = cert(index as u8 + 1, 3, Some(TlsClient), 0x80, START, END);
        assert_eq!(f.fresh(), Err(PurposeMismatch));
    }
}

#[test]
fn provisioning_rejects_empty_duplicate_and_out_of_range_bindings() {
    let new = |scope, leaf, anchor, pins: &[[u8; 32]]| {
        SmimeTlsChainPinGuard::new(scope, leaf, anchor, pins)
    };
    for bad in [0, -1, i64::MIN] {
        for scope in [
            Scope {
                tenant_id: bad,
                ..SCOPE
            },
            Scope {
                owner_id: bad,
                ..SCOPE
            },
            Scope {
                cert_id: bad,
                ..SCOPE
            },
        ] {
            assert_eq!(
                new(scope, [1; 32], [2; 32], &[[3; 32]]).unwrap_err(),
                InvalidBinding
            );
        }
    }
    let zero = Scope {
        generation: Generation(0),
        ..SCOPE
    };
    assert_eq!(
        new(zero, [1; 32], [2; 32], &[[3; 32]]).unwrap_err(),
        InvalidBinding
    );
    for (leaf, anchor) in [(0, 1), (1, 0), (1, 1)] {
        assert_eq!(
            new(SCOPE, [leaf; 32], [anchor; 32], &[[3; 32]]).unwrap_err(),
            InvalidBinding
        );
    }
    let pins = std::array::from_fn::<_, { path::MAX_CHAIN_LEN }, _>(|i| [i as u8 + 1; 32]);
    for bad in [&[][..], &[[0; 32]], &[[3; 32]; 2], &pins[..]] {
        assert_eq!(
            new(SCOPE, [1; 32], [2; 32], bad).unwrap_err(),
            InvalidBinding
        );
    }
    assert!(new(SCOPE, [1; 32], [2; 32], &pins[1..]).is_ok());
}

#[test]
fn authorization_precedes_parsing_and_foreign_events_cannot_poison_the_guard() {
    let f = Fixture::new(SmimeSigning);
    let mut guard = f.guard();
    let live = f.live();
    let request = Request {
        scope: SCOPE,
        chain: &[],
        crls: &[],
    };
    let mut denied = |actor, rows: &[Registration], req| {
        assert_eq!(
            guard.evaluate(actor, rows, req, END as i64, &Proof::Good),
            Err(Forbidden)
        );
    };
    for actor in [
        Owner {
            tenant: None,
            ..owner()
        },
        Owner {
            tenant: Some(8),
            ..owner()
        },
        Owner { id: 14, ..owner() },
        Owner {
            direct: false,
            ..owner()
        },
        Owner {
            generation: 0,
            ..owner()
        },
        Owner {
            generation: 6,
            ..owner()
        },
    ] {
        denied(actor, &[live], request);
    }
    denied(owner(), &[], request);
    denied(
        owner(),
        &[Registration {
            session_generation: 0,
            ..live
        }],
        request,
    );
    denied(
        owner(),
        &[Registration {
            leaf_sha256: [1; 32],
            ..live
        }],
        request,
    );
    for scope in [
        Scope {
            tenant_id: 8,
            ..SCOPE
        },
        Scope {
            owner_id: 14,
            ..SCOPE
        },
        Scope {
            cert_id: 20,
            ..SCOPE
        },
        Scope {
            generation: Generation(4),
            ..SCOPE
        },
        Scope {
            purpose: TlsServer,
            ..SCOPE
        },
    ] {
        let foreign = Registration {
            scope,
            status: Status::Compromised,
            ..live
        };
        denied(owner(), &[foreign], request);
        denied(owner(), &[live, foreign], request);
        denied(owner(), &[live], Request { scope, ..request });
    }
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Ok(()));
}

#[test]
fn unknown_fails_and_terminal_status_survives_good_evidence() {
    let f = Fixture::new(TlsClient);
    let mut guard = f.guard();
    for (status, expected) in [
        (Status::Unknown, Err(Unknown)),
        (Status::Good, Ok(())),
        (Status::Revoked, Err(Revoked)),
        (Status::Good, Err(Revoked)),
        (Status::Compromised, Err(Compromised)),
        (Status::Good, Err(Compromised)),
    ] {
        assert_eq!(guard.observe(Registration { status, ..f.live() }), expected);
    }
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(Compromised));
}

#[test]
fn every_certificate_requires_a_current_window_and_2048_significant_rsa_bits() {
    for index in 0..3 {
        let mut f = Fixture::new(TlsServer);
        let n = index as u8 + 1;
        let issuer = (n + 1).min(3);
        let purpose = (index == 0).then_some(TlsServer);
        for (from, to, reason) in [
            (START + 11, END, path::Denial::NotYetValid),
            (START, START + 10, path::Denial::Expired),
            (START, START + 9, path::Denial::Expired),
            (START, START, path::Denial::InvalidWindow),
        ] {
            f.chain[index] = cert(n, issuer, purpose, 0x80, from, to);
            assert_eq!(f.fresh(), Err(Certificate(reason)));
        }
        f.chain[index] = cert(n, issuer, purpose, 0x7f, START, END);
        assert_eq!(
            f.fresh(),
            Err(Certificate(path::Denial::WeakOrUnsupportedKey))
        );
    }
}

#[test]
fn expiry_fences_clock_rollback_even_on_denial() {
    let f = Fixture::new(TlsServer);
    let mut guard = f.guard();
    for bad in [i64::MIN, -1, MAX_UNIX_SECS + 1, i64::MAX] {
        assert_eq!(f.check(&mut guard, bad, Proof::Good), Err(InvalidClock));
    }
    assert_eq!(f.check(&mut guard, START as i64, Proof::Good), Ok(()));
    assert_eq!(f.check(&mut guard, END as i64 - 1, Proof::Good), Ok(()));
    assert_eq!(
        f.check(&mut guard, END as i64, Proof::Good),
        Err(Certificate(path::Denial::Expired))
    );
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(InvalidClock));
}

#[test]
fn no_leaf_only_trust_or_unpinned_self_issued_links() {
    let mut f = Fixture::new(TlsServer);
    for chain in [&[][..], &[f.chain[0].as_slice()], &[f.chain[2].as_slice()]] {
        assert_eq!(f.guard().check_chain(chain, NOW).err(), Some(InvalidChain));
    }
    let mut guard = f.guard();
    f.chain[2] = cert(3, 3, None, 0x81, START, END);
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(PinMismatch));
    assert_eq!(f.fresh(), Err(PinMismatch));
    f.chain[0] = cert(1, 1, Some(TlsServer), 0x80, START, END);
    assert_eq!(f.fresh(), Err(InvalidChain));
    f.chain[0] = cert(1, 2, Some(TlsServer), 0x80, START, END);
    f.chain[1] = cert(2, 2, None, 0x80, START, END);
    assert_eq!(f.fresh(), Err(InvalidChain));
}

#[test]
fn issuer_name_is_insufficient_and_the_exact_leaf_must_match() {
    let mut f = Fixture::new(SmimeEncryption);
    let mut guard = f.guard();
    f.chain[1] = cert(2, 3, None, 0x81, START, END);
    assert_eq!(f.fresh(), Err(PinMismatch));
    f.chain[1] = cert(2, 4, None, 0x80, START, END);
    assert_eq!(f.fresh(), Err(InvalidChain));
    f.chain[0] = cert(1, 2, Some(SmimeEncryption), 0x80, START, END + 1);
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(Forbidden));
    for malformed in [vec![], vec![0; path::MAX_CERT_DER_BYTES + 1], vec![0x30, 0]] {
        f.chain[1] = malformed;
        assert_eq!(f.fresh(), Err(InvalidChain));
    }
}

#[test]
fn unauthenticated_evidence_cannot_establish_trust_or_latch_revocation() {
    let mut f = Fixture::new(SmimeSigning);
    let mut guard = f.guard();
    f.crls[0] = list(2, 10, START, Some(END), Some(128));
    for (proof, denial) in [
        (Proof::BadPath, UnverifiedPath),
        (Proof::BadCrl, UnverifiedCrl),
        (Proof::OtherSigner, PinMismatch),
    ] {
        assert_eq!(f.check(&mut guard, NOW, proof), Err(denial));
    }
    f.crls[0] = list(2, 9, START, Some(END), Some(127));
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Ok(()));
}

#[test]
fn no_partial_or_misordered_crl_coverage() {
    let mut f = Fixture::new(TlsClient);
    let chain = f.chain.each_ref().map(Vec::as_slice);
    let first = f.crls[0].as_slice();
    for crls in [&[][..], &[first], &[first, &[]], &[first, first, first]] {
        let req = Request {
            scope: f.scope,
            chain: &chain,
            crls,
        };
        assert_eq!(
            f.guard()
                .evaluate(owner(), &[f.live()], req, NOW, &Proof::Good),
            Err(InvalidCrl)
        );
    }
    f.crls.swap(0, 1);
    assert_eq!(f.fresh(), Err(Crl(crl::Denial::Malformed)));
    f.crls.swap(0, 1);
    f.crls[1].push(0);
    assert!(matches!(f.fresh(), Err(Crl(_))));
}

#[test]
fn every_crl_needs_both_signed_dates_and_a_bounded_age() {
    let max_age = crate::crl_delta_freshness_guard::MAX_AGE_SECS as u64;
    let now = NOW as u64;
    for index in 0..2 {
        let mut f = Fixture::new(TlsClient);
        let issuer = index as u8 + 2;
        for (from, to, expected) in [
            (now, Some(now + 1), Ok(())),
            (now - max_age, Some(END), Ok(())),
            (now - max_age - 1, Some(END), Err(Crl(crl::Denial::Expired))),
            (now + 1, Some(END), Err(Crl(crl::Denial::Future))),
            (START, Some(now), Err(Crl(crl::Denial::Expired))),
            (now, Some(now), Err(Crl(crl::Denial::InvalidWindow))),
            (now, Some(START), Err(Crl(crl::Denial::InvalidWindow))),
            (START, None, Err(Crl(crl::Denial::InvalidWindow))),
        ] {
            f.crls[index] = list(issuer, 2, from, to, None);
            assert_eq!(f.fresh(), expected);
        }
    }
}

#[test]
fn revoked_leaf_or_intermediate_cannot_be_resurrected_by_a_clean_list() {
    for (index, issuer, serial) in [(0, 2, 128), (1, 3, 2)] {
        let mut f = Fixture::new(SmimeEncryption);
        let mut guard = f.guard();
        f.crls[index] = list(issuer, 10, START, Some(END), Some(serial));
        assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(Revoked));
        f.crls[index] = list(issuer, 11, START, Some(END), None);
        assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(Revoked));
    }
}

#[test]
fn crl_reuse_is_exact_and_each_issuer_has_its_own_rollback_fence() {
    let mut f = Fixture::new(TlsClient);
    let mut guard = f.guard();
    for _ in 0..2 {
        assert_eq!(f.check(&mut guard, NOW, Proof::Good), Ok(()));
    }
    for (number, issued, until) in [(8, START, END), (9, START, END + 1), (10, START - 1, END)] {
        f.crls[0] = list(2, number, issued, Some(until), None);
        assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(CrlRollback));
    }
    f.crls[0] = list(2, 10, START + 1, Some(END), None);
    f.crls[1] = list(3, 1, START, Some(END + 1), None);
    assert_eq!(f.check(&mut guard, NOW, Proof::Good), Err(CrlRollback));
    assert_eq!(
        Fixture::new(TlsClient).check(&mut guard, NOW, Proof::Good),
        Err(CrlRollback)
    );
}

#[test]
fn debug_contains_no_actor_certificate_or_list_data() {
    let f = Fixture::new(TlsClient);
    let request = Request {
        scope: f.scope,
        chain: &[&f.chain[0]],
        crls: &[&f.crls[0]],
    };
    assert_eq!(format!("{:?}", f.scope), "Scope([redacted])");
    assert_eq!(format!("{:?}", f.live()), "Registration([redacted])");
    assert_eq!(format!("{request:?}"), "Request([redacted])");
    assert_eq!(
        format!("{:?}", f.guard()),
        "SmimeTlsChainPinGuard([redacted])"
    );
}
