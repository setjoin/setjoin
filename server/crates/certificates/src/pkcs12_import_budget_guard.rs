//! Resource preflight for a DER PFX v3 with one shrouded private key and
//! X.509 certificates. Only PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC,
//! and SHA-256 MacData are admitted. Certificates must use RSA PKCS#1 v1.5
//! or ECDSA with SHA-256/384/512, or Ed25519. Nested safes are rejected.
//!
//! Cap the upload before buffering. This check neither verifies the MAC nor
//! grants trust. The importer must authenticate the same bytes and password,
//! check key ownership and certificate trust, and recheck authority at write.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, OctetStringRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use x509_parser::{asn1_rs::oid, oid_registry as ids};

pub const MAX_ARCHIVE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CERTIFICATES: usize = 16;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MIN_ITERATIONS: u32 = 2048;
pub const MAX_ITERATIONS: u32 = 1_000_000;
const MAX_CERT_BYTES: usize = 64 * 1024;
const PERMISSION: &str = "security.write";

/// All maxima are inclusive and must be nonzero and within the hard limits.
/// The total iteration budget must cover at least the MAC and key derivations,
/// each of which requires at least `MIN_ITERATIONS` rounds.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_archive_bytes: usize,
    pub max_certificates: usize,
    /// Inclusive total across the MAC, encrypted safe and shrouded key.
    pub max_iterations: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidPassword,
    ArchiveSize,
    Malformed,
    Unsupported,
    InvalidMac,
    Iterations,
    CertificateCount,
    InvalidCertificate,
    InvalidKey,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::Malformed
    }
}

type Result<T> = std::result::Result<T, Denial>;

// Only the sealed principal adapter below may supply these facts.
struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        has_permission: impl FnOnce(&str, bool) -> bool,
    ) -> Result<()> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || !self.unconfined
            || self.roles == 0
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        // A second, unrelated role could be the only unconfined assignment.
        if !has_permission(PERMISSION, self.roles > 1 || self.admin_scope.is_none()) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Supply the routed tenant and live principals from the same request.
/// For an encrypted certificate safe, the trusted callback must verify the
/// archive MAC and decrypt ONLY that safe, returning its unpadded DER or None.
/// Never call a general PFX importer here. All visible KDFs are checked first.
/// For clear certificate bags the callback is unused. Still verify the MAC
/// before using any material. No password, key or certificate is returned.
pub fn preflight<B: AsRef<[u8]>>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    tenant_id: i64,
    policy: Policy,
    archive: &[u8],
    password: &str,
    open_certificates: impl FnOnce() -> Option<B>,
) -> Result<()> {
    Access {
        user: (user.user().get(), user.generation().0),
        admin: (admin.actor().get(), admin.generation().0),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
    }
    .require_direct_user(tenant_id, |permission, global| {
        admin.require_permission(permission).is_ok() && (!global || admin.global_any(&[permission]))
    })?;
    check_archive(policy, archive, password, open_certificates)
}

fn check_archive<B: AsRef<[u8]>>(
    policy: Policy,
    archive: &[u8],
    password: &str,
    open_certificates: impl FnOnce() -> Option<B>,
) -> Result<()> {
    if !(1..=MAX_ARCHIVE_BYTES).contains(&policy.max_archive_bytes)
        || !(1..=MAX_CERTIFICATES).contains(&policy.max_certificates)
        || !(2 * MIN_ITERATIONS..=MAX_ITERATIONS).contains(&policy.max_iterations)
    {
        return Err(Denial::InvalidPolicy);
    }
    if !(1..=policy.max_archive_bytes).contains(&archive.len()) {
        return Err(Denial::ArchiveSize);
    }
    if !(1..=MAX_PASSWORD_BYTES).contains(&password.len())
        || password.contains('\0')
        || password.trim().is_empty()
    {
        return Err(Denial::InvalidPassword);
    }
    let mut budget = Budget {
        remaining: policy.max_iterations,
        certificates: 0,
        limit: policy.max_certificates,
        key: false,
        encrypted_len: None,
    };
    AnyRef::from_der(archive)?.sequence(|pfx| {
        if u32::decode(pfx)? != 3 {
            return Err(Denial::Unsupported);
        }
        let safe = pfx.sequence(|r| {
            require_oid(r, DATA)?;
            explicit(r)?
                .decode_as::<&OctetStringRef>()
                .map_err(Denial::from)
        })?;
        pfx.sequence(|r| budget.mac(r))?;
        AnyRef::from_der(safe.as_bytes())?.sequence(|entries| {
            while !entries.is_finished() {
                entries.sequence(|r| budget.content(r))?;
            }
            Ok(())
        })
    })?;
    if !budget.key {
        return Err(Denial::InvalidKey);
    }
    if let Some(len) = budget.encrypted_len {
        if budget.certificates >= budget.limit {
            return Err(Denial::CertificateCount);
        }
        let opened = open_certificates().ok_or(Denial::Malformed)?;
        let bytes = opened.as_ref();
        if !len
            .checked_sub(bytes.len())
            .is_some_and(|padding| (1..=16).contains(&padding))
        {
            return Err(Denial::Malformed);
        }
        budget.bags(bytes, true)?;
    }
    if budget.certificates == 0 {
        return Err(Denial::CertificateCount);
    }
    Ok(())
}

const DATA: &[u8] = &oid!(raw 1.2.840.113549.1.7.1);
const ENCRYPTED_DATA: &[u8] = &oid!(raw 1.2.840.113549.1.7.6);
const SHROUDED_KEY: &[u8] = &oid!(raw 1.2.840.113549.1.12.10.1.2);
const CERT_BAG: &[u8] = &oid!(raw 1.2.840.113549.1.12.10.1.3);
const X509: &[u8] = &oid!(raw 1.2.840.113549.1.9.22.1);
const SHA256: &[u8] = &oid!(raw 2.16.840.1.101.3.4.2.1);
const PBES2: &[u8] = &oid!(raw 1.2.840.113549.1.5.13);
const PBKDF2: &[u8] = &oid!(raw 1.2.840.113549.1.5.12);
const HMAC_SHA256: &[u8] = &oid!(raw 1.2.840.113549.2.9);
const AES256_CBC: &[u8] = &oid!(raw 2.16.840.1.101.3.4.1.42);

fn field<'a>(r: &mut SliceReader<'a>, tag: Tag) -> Result<&'a [u8]> {
    let value = AnyRef::decode(r)?;
    if value.tag() != tag {
        return Err(Denial::Malformed);
    }
    Ok(value.value())
}

fn context(constructed: bool) -> Tag {
    Tag::ContextSpecific {
        constructed,
        number: TagNumber(0),
    }
}

fn explicit<'a>(r: &mut SliceReader<'a>) -> Result<AnyRef<'a>> {
    Ok(AnyRef::from_der(field(r, context(true))?)?)
}

fn require_oid(r: &mut SliceReader<'_>, oid: &[u8]) -> Result<()> {
    if field(r, Tag::ObjectIdentifier)? != oid {
        return Err(Denial::Unsupported);
    }
    Ok(())
}

fn digest_algorithm(r: &mut SliceReader<'_>, oid: &[u8]) -> Result<()> {
    r.sequence(|r| {
        require_oid(r, oid)?;
        if !r.is_finished() && !AnyRef::decode(r)?.is_null() {
            return Err(Denial::Malformed);
        }
        Ok(())
    })
}

struct Budget {
    remaining: u32,
    certificates: usize,
    limit: usize,
    key: bool,
    encrypted_len: Option<usize>,
}

impl Budget {
    fn charge(&mut self, r: &mut SliceReader<'_>) -> Result<()> {
        if !(8..=64).contains(&field(r, Tag::OctetString)?.len()) {
            return Err(Denial::Malformed);
        }
        // Reject an absent MacData iteration count (DEFAULT 1), negatives,
        // noncanonical integers and overflows before any key derivation.
        let rounds = u32::decode(r).map_err(|_| Denial::Iterations)?;
        if rounds < MIN_ITERATIONS {
            return Err(Denial::Iterations);
        }
        self.remaining = self
            .remaining
            .checked_sub(rounds)
            .ok_or(Denial::Iterations)?;
        Ok(())
    }

    fn mac(&mut self, r: &mut SliceReader<'_>) -> Result<()> {
        r.sequence(|info| {
            digest_algorithm(info, SHA256)?;
            let digest: [u8; 32] = field(info, Tag::OctetString)?
                .try_into()
                .map_err(|_| Denial::InvalidMac)?;
            if CtOutput::<Sha256>::new(digest.into()) == CtOutput::new([0; 32].into()) {
                return Err(Denial::InvalidMac);
            }
            Ok(())
        })?;
        self.charge(r)
    }

    fn encryption(&mut self, r: &mut SliceReader<'_>, tag: Tag) -> Result<usize> {
        r.sequence(|alg| {
            require_oid(alg, PBES2)?;
            alg.sequence(|params| {
                params.sequence(|kdf| {
                    require_oid(kdf, PBKDF2)?;
                    kdf.sequence(|args| {
                        self.charge(args)?;
                        if Option::<u32>::decode(args)?.is_some_and(|len| len != 32) {
                            return Err(Denial::Unsupported);
                        }
                        // An omitted PRF defaults to HMAC-SHA1.
                        digest_algorithm(args, HMAC_SHA256)
                    })
                })?;
                params.sequence(|cipher| {
                    require_oid(cipher, AES256_CBC)?;
                    if field(cipher, Tag::OctetString)?.len() != 16 {
                        return Err(Denial::Malformed);
                    }
                    Ok(())
                })
            })
        })?;
        let len = field(r, tag)?.len();
        if len == 0 || !len.is_multiple_of(16) {
            return Err(Denial::Malformed);
        }
        Ok(len)
    }

    fn content(&mut self, r: &mut SliceReader<'_>) -> Result<()> {
        let kind = field(r, Tag::ObjectIdentifier)?;
        let value = explicit(r)?;
        match kind {
            DATA => self.bags(value.decode_as::<&OctetStringRef>()?.as_bytes(), false),
            ENCRYPTED_DATA if self.encrypted_len.is_none() => value.sequence(|encrypted| {
                if u32::decode(encrypted)? != 0 {
                    return Err(Denial::Unsupported);
                }
                self.encrypted_len = Some(encrypted.sequence(|info| {
                    require_oid(info, DATA)?;
                    self.encryption(info, context(false))
                })?);
                Ok(())
            }),
            _ => Err(Denial::Unsupported),
        }
    }

    fn bags(&mut self, bytes: &[u8], certificates_only: bool) -> Result<()> {
        AnyRef::from_der(bytes)?.sequence(|bags| {
            if bags.is_finished() {
                return Err(Denial::Malformed);
            }
            while !bags.is_finished() {
                bags.sequence(|bag| {
                    let kind = field(bag, Tag::ObjectIdentifier)?;
                    let value = explicit(bag)?;
                    match kind {
                        CERT_BAG => value.sequence(|cert| self.certificate(cert))?,
                        SHROUDED_KEY if !certificates_only && !self.key => {
                            value.sequence(|r| self.encryption(r, Tag::OctetString))?;
                            self.key = true;
                        }
                        _ => return Err(Denial::Unsupported),
                    }
                    // Attributes are opaque to this guard and grant no authority.
                    if !bag.is_finished() {
                        field(bag, Tag::Set)?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn certificate(&mut self, cert: &mut SliceReader<'_>) -> Result<()> {
        if self.certificates >= self.limit {
            return Err(Denial::CertificateCount);
        }
        require_oid(cert, X509)?;
        let bytes = explicit(cert)?.decode_as::<&OctetStringRef>()?.as_bytes();
        if bytes.len() > MAX_CERT_BYTES {
            return Err(Denial::InvalidCertificate);
        }
        let parsed = crate::certificate::parse(bytes).map_err(|_| Denial::InvalidCertificate)?;
        let signature = &parsed.signature_algorithm;
        let ed25519 = signature.algorithm == ids::OID_SIG_ED25519 && signature.parameters.is_none();
        if !ed25519 && !crate::key_usage_constraint_guard::sha2_rsa_pkcs1_or_ecdsa(signature) {
            return Err(Denial::Unsupported);
        }
        self.certificates = self
            .certificates
            .checked_add(1)
            .ok_or(Denial::CertificateCount)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams};
    use der::Encode;
    use proptest::{prelude::*, test_runner::RngSeed};

    const POLICY: Policy = Policy {
        max_archive_bytes: MAX_ARCHIVE_BYTES,
        max_certificates: 2,
        max_iterations: 3 * MIN_ITERATIONS,
    };

    fn access() -> Access<'static> {
        Access {
            user: (7, 1),
            admin: (7, 1),
            direct: true,
            domain: Some(4),
            admin_scope: Some(4),
            unconfined: true,
            roles: 1,
            sod: None,
        }
    }

    #[test]
    fn identity_and_scope_precede_permission_lookup() {
        for invalid in [
            Access {
                user: (0, 1),
                admin: (0, 1),
                ..access()
            },
            Access {
                user: (7, 0),
                admin: (7, 0),
                ..access()
            },
            Access {
                admin: (8, 1),
                ..access()
            },
            Access {
                admin: (7, 2),
                ..access()
            },
            Access {
                direct: false,
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(5),
                ..access()
            },
            Access {
                admin_scope: Some(5),
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(4, |_, _| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        let invalid = Access {
            domain: Some(0),
            admin_scope: None,
            ..access()
        };
        assert_eq!(
            invalid.require_direct_user(0, |_, _| unreachable!()),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn exact_permission_class_and_multi_role_confinement() {
        let scoped = |p: &str, global: bool| p == "security.write" && !global;
        assert_eq!(access().require_direct_user(4, scoped), Ok(()));
        assert_eq!(
            access().require_direct_user(4, |p, _| p == "security.read"),
            Err(Denial::Forbidden)
        );
        for (roles, admin_scope) in [(2, Some(4)), (1, None), (2, None)] {
            let grants = || Access {
                roles,
                admin_scope,
                ..access()
            };
            assert_eq!(
                grants().require_direct_user(4, scoped),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                grants().require_direct_user(4, |p, global| global && p == "security.write"),
                Ok(())
            );
        }
        for labels in [
            vec![],
            vec!["audit"],
            vec!["Security"],
            vec!["security", "system"],
            vec!["security"],
        ] {
            let classes = labels.iter().copied().map(String::from).collect();
            let actor = Access {
                sod: Some(&classes),
                ..access()
            };
            assert_eq!(
                actor.require_direct_user(4, scoped).is_ok(),
                labels == ["security"]
            );
        }
    }

    // Synthetic envelopes exercise the preflight only. The ciphertext and MAC
    // are placeholders and no private key is serialized into a fixture.
    fn tagged(tag: Tag, value: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, value).unwrap().to_der().unwrap()
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &parts.concat())
    }

    fn octets(bytes: &[u8]) -> Vec<u8> {
        tagged(Tag::OctetString, bytes)
    }

    fn id(value: &[u8]) -> Vec<u8> {
        tagged(Tag::ObjectIdentifier, value)
    }

    fn wrapped(kind: &[u8], inner: &[u8]) -> Vec<u8> {
        seq(&[&id(kind), &tagged(context(true), inner)])
    }

    fn data(entries: &[&[u8]]) -> Vec<u8> {
        wrapped(DATA, &octets(&seq(entries)))
    }

    fn mac(hash: &[u8], digest: &[u8], rounds: &[u8]) -> Vec<u8> {
        let info = seq(&[&seq(&[&id(hash), b"\x05\x00"]), &octets(digest)]);
        seq(&[&info, &octets(&[1; 8]), rounds])
    }

    fn pfx(contents: &[&[u8]], mac: &[u8]) -> Vec<u8> {
        seq(&[&3u32.to_der().unwrap(), &data(contents), mac])
    }

    fn archive(contents: &[&[u8]]) -> Vec<u8> {
        pfx(
            contents,
            &mac(SHA256, &[2; 32], &MIN_ITERATIONS.to_der().unwrap()),
        )
    }

    fn encryption(rounds: u32, prf: &[u8], cipher: &[u8]) -> Vec<u8> {
        let args = seq(&[&octets(&[3; 16]), &rounds.to_der().unwrap(), prf]);
        let kdf = seq(&[&id(PBKDF2), &args]);
        let scheme = seq(&[&id(cipher), &octets(&[4; 16])]);
        seq(&[&id(PBES2), &seq(&[&kdf, &scheme])])
    }

    fn strong(rounds: u32) -> Vec<u8> {
        encryption(rounds, &seq(&[&id(HMAC_SHA256)]), AES256_CBC)
    }

    fn key(algorithm: &[u8]) -> Vec<u8> {
        wrapped(SHROUDED_KEY, &seq(&[algorithm, &octets(&[5; 32])]))
    }

    fn certificate() -> Vec<u8> {
        let mut params = CertificateParams::new(1_700_000_001, 1_731_536_002);
        params.common_name = Some("private.example");
        let cert = generate(&params).unwrap();
        wrapped(CERT_BAG, &wrapped(X509, &octets(&cert.certificate_der)))
    }

    fn encrypted(plain: &[u8], rounds: u32) -> Vec<u8> {
        let len = plain.len() + (16 - plain.len() % 16);
        let info = seq(&[
            &id(DATA),
            &strong(rounds),
            &tagged(context(false), &vec![6; len]),
        ]);
        wrapped(ENCRYPTED_DATA, &seq(&[&0u32.to_der().unwrap(), &info]))
    }

    fn check(policy: Policy, bytes: &[u8]) -> Result<()> {
        check_archive(policy, bytes, "x", || -> Option<Vec<u8>> { unreachable!() })
    }

    #[test]
    fn certificate_bags_require_valid_signature_parameters() {
        let ed = id(&oid!(raw 1.3.101.112));
        let ec = id(&oid!(raw 1.2.840.10045.4.3.3));
        let rsa = id(&oid!(raw 1.2.840.113549.1.1.13));
        let name = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01X";
        let dates = seq(&[b"\x17\x0d230101000000Z", b"\x17\x0d240101000000Z"]);
        let mut bits = [1; 33];
        bits[0] = 0;
        let spki = seq(&[&seq(&[&ed]), &tagged(Tag::BitString, &bits)]);
        let shrouded = key(&strong(MIN_ITERATIONS));
        let preflight = |alg: &[u8]| {
            let tbs = seq(&[b"\x02\x01\x01", alg, name, &dates, name, &spki]);
            let der = seq(&[&tbs, alg, b"\x03\x02\x00\x01"]);
            let bag = wrapped(CERT_BAG, &wrapped(X509, &octets(&der)));
            check(POLICY, &archive(&[&data(&[&shrouded, &bag])]))
        };
        for alg in [seq(&[&ed]), seq(&[&ec]), seq(&[&rsa, b"\x05\x00"])] {
            assert_eq!(preflight(&alg), Ok(()));
        }
        for alg in [
            seq(&[&ed, b"\x05\x00"]),
            seq(&[&ec, b"\x05\x00"]),
            seq(&[&rsa, b"\x02\x01\x01"]),
        ] {
            assert_eq!(preflight(&alg), Err(Denial::Unsupported));
        }
    }

    #[test]
    fn inclusive_limits_and_no_policy_clamping() {
        let cert = certificate();
        let bytes = archive(&[
            &data(&[&key(&strong(MIN_ITERATIONS)), &cert]),
            &data(&[&cert]),
        ]);
        let exact = Policy {
            max_archive_bytes: bytes.len(),
            max_iterations: MIN_ITERATIONS * 2,
            ..POLICY
        };
        assert_eq!(check(exact, &bytes), Ok(()));
        assert_eq!(
            check(
                Policy {
                    max_archive_bytes: bytes.len() - 1,
                    ..exact
                },
                &bytes
            ),
            Err(Denial::ArchiveSize)
        );
        assert_eq!(
            check(
                Policy {
                    max_certificates: 1,
                    ..exact
                },
                &bytes
            ),
            Err(Denial::CertificateCount)
        );
        for policy in [
            Policy {
                max_archive_bytes: 0,
                ..POLICY
            },
            Policy {
                max_archive_bytes: MAX_ARCHIVE_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_certificates: 0,
                ..POLICY
            },
            Policy {
                max_certificates: MAX_CERTIFICATES + 1,
                ..POLICY
            },
            Policy {
                max_iterations: 2 * MIN_ITERATIONS - 1,
                ..POLICY
            },
            Policy {
                max_iterations: MAX_ITERATIONS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(check(policy, &bytes), Err(Denial::InvalidPolicy));
        }
        assert_eq!(check(POLICY, &[]), Err(Denial::ArchiveSize));
        assert_eq!(
            check(POLICY, &vec![0; MAX_ARCHIVE_BYTES + 1]),
            Err(Denial::ArchiveSize)
        );
    }

    #[test]
    fn password_is_required_and_diagnostics_are_content_free() {
        let bytes = archive(&[&data(&[&certificate(), &key(&strong(MIN_ITERATIONS))])]);
        for password in ["", "  ", "\0", "a\0b", &"x".repeat(MAX_PASSWORD_BYTES + 1)] {
            let result = check_archive(POLICY, &bytes, password, || None::<&[u8]>);
            assert_eq!(format!("{result:?}"), "Err(InvalidPassword)");
        }
        let longest = "x".repeat(MAX_PASSWORD_BYTES);
        assert_eq!(
            check_archive(POLICY, &bytes, &longest, || None::<&[u8]>),
            Ok(())
        );
    }

    #[test]
    fn missing_weak_or_malformed_mac_never_passes() {
        let entry = data(&[&certificate(), &key(&strong(MIN_ITERATIONS))]);
        let rounds = MIN_ITERATIONS.to_der().unwrap();
        for invalid in [
            Vec::new(),
            mac(&oid!(raw 1.3.14.3.2.26), &[1; 20], &rounds),
            mac(SHA256, &[0; 32], &rounds),
            mac(SHA256, &[1; 31], &rounds),
            mac(SHA256, &[1; 32], &[]),
            mac(SHA256, &[1; 32], b"\x02\x01\xff"),
            mac(SHA256, &[1; 32], &u64::MAX.to_der().unwrap()),
            mac(SHA256, &[1; 32], &u32::MAX.to_der().unwrap()),
        ] {
            assert!(check(POLICY, &pfx(&[&entry], &invalid)).is_err());
        }
    }

    #[test]
    fn rejects_rc2_triple_des_sha1_and_oversized_key_length() {
        let cert = certificate();
        for alg in [
            seq(&[&id(&oid!(raw 1.2.840.113549.1.12.1.6))]),
            seq(&[&id(&oid!(raw 1.2.840.113549.1.12.1.3))]),
            encryption(
                MIN_ITERATIONS,
                &seq(&[&id(HMAC_SHA256)]),
                &oid!(raw 1.2.840.113549.3.2),
            ),
            encryption(
                MIN_ITERATIONS,
                &seq(&[&id(HMAC_SHA256)]),
                &oid!(raw 1.2.840.113549.3.7),
            ),
            encryption(MIN_ITERATIONS, &[], AES256_CBC),
            encryption(
                MIN_ITERATIONS,
                &seq(&[&id(&oid!(raw 1.2.840.113549.2.7))]),
                AES256_CBC,
            ),
            encryption(
                MIN_ITERATIONS,
                &[u32::MAX.to_der().unwrap(), seq(&[&id(HMAC_SHA256)])].concat(),
                AES256_CBC,
            ),
        ] {
            assert!(check(POLICY, &archive(&[&data(&[&cert, &key(&alg)])])).is_err());
        }
    }

    #[test]
    fn all_kdfs_charged_before_opening_encrypted_certificates() {
        let plain = seq(&[&certificate()]);
        let safe = encrypted(&plain, MIN_ITERATIONS);
        let shrouded = data(&[&key(&strong(MIN_ITERATIONS))]);
        let bytes = archive(&[&safe, &shrouded]);
        assert_eq!(check_archive(POLICY, &bytes, "x", || Some(&plain)), Ok(()));
        assert_eq!(
            check_archive(POLICY, &bytes, "x", || None::<&[u8]>),
            Err(Denial::Malformed)
        );
        assert_eq!(
            check_archive(POLICY, &bytes, "x", || Some([0; 5])),
            Err(Denial::Malformed)
        );
        assert_eq!(
            check(
                Policy {
                    max_iterations: POLICY.max_iterations - 1,
                    ..POLICY
                },
                &bytes
            ),
            Err(Denial::Iterations)
        );
        for rounds in [0, MIN_ITERATIONS - 1, MIN_ITERATIONS + 1, u32::MAX] {
            assert_eq!(
                check(POLICY, &archive(&[&safe, &data(&[&key(&strong(rounds))])])),
                Err(Denial::Iterations)
            );
            assert_eq!(
                check(POLICY, &archive(&[&encrypted(&plain, rounds), &shrouded])),
                Err(Denial::Iterations)
            );
        }
    }

    #[test]
    fn decrypted_bags_share_counts_and_cannot_hide_more_kdfs() {
        let cert = certificate();
        let shrouded = key(&strong(MIN_ITERATIONS));
        let clear = data(&[&cert, &shrouded]);
        for (plain, denial) in [
            (seq(&[&cert, &cert]), Denial::CertificateCount),
            (seq(&[&shrouded]), Denial::Unsupported),
            (seq(&[&key(&strong(u32::MAX))]), Denial::Unsupported),
        ] {
            let bytes = archive(&[&clear, &encrypted(&plain, MIN_ITERATIONS)]);
            assert_eq!(
                check_archive(POLICY, &bytes, "x", || Some(&plain)),
                Err(denial)
            );
        }
    }

    #[test]
    fn requires_exactly_one_shrouded_key_and_complete_der() {
        let cert = certificate();
        let shrouded = key(&strong(MIN_ITERATIONS));
        for invalid in [
            data(&[&cert]),
            data(&[&shrouded]),
            data(&[&cert, &shrouded, &shrouded]),
            data(&[
                &cert,
                &shrouded,
                &wrapped(&oid!(raw 1.2.840.113549.1.12.10.1.1), &seq(&[])),
            ]),
            data(&[
                &shrouded,
                &wrapped(CERT_BAG, &wrapped(X509, &octets(b"bad"))),
            ]),
        ] {
            assert!(check(POLICY, &archive(&[&invalid])).is_err());
        }
        let mut bytes = archive(&[&data(&[&cert, &shrouded])]);
        bytes.push(0);
        assert_eq!(check(POLICY, &bytes), Err(Denial::Malformed));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0012_0001),
            ..ProptestConfig::default()
        })]
        #[test]
        fn arbitrary_envelopes_do_not_panic(raw in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = check_archive(POLICY, &raw, "x", || None::<&[u8]>);
            let _ = check_archive(POLICY, &archive(&[&data(&[&raw])]), "x", || None::<&[u8]>);
        }
    }
}
