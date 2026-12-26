//! Signed annotated tags for SHA-256 Drive repositories. Supply the live grant,
//! release patterns, resolved objects and key binding from one trusted snapshot.
//! Recheck them at the atomic ref write. Push certificates and the reflog's
//! create-only rule remain independent gates.
#![forbid(unsafe_code)]

use crate::git_pack_delta_guard::RepoScope;
use crate::git_smart_http::RefUpdate;
use crate::git_tag_policy::{Change, TagError, TagPolicy, TagTarget};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::ActorId,
};

const BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const END: &str = "-----END PGP SIGNATURE-----";

/// Full OpenPGP signing key fingerprints. Never match abbreviated key IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    V4([u8; 20]),
    V6([u8; 32]),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    Unknown,
    Never,
    Marginal,
    Full,
    Ultimate,
}

/// An independently resolved grant for this actor's signing key. The validity
/// interval is [valid_from, expires_at) in UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct SignerBinding<'a> {
    pub repo: RepoScope,
    pub actor: ActorId,
    pub email: &'a str,
    pub fingerprint: Fingerprint,
    pub trust: Trust,
    pub valid_from: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

/// Trusted OpenPGP verifier output. Times are UTC Unix seconds. Only an
/// explicitly non-expiring signature may have no expiration.
#[derive(Clone, Copy)]
pub struct VerifiedSignature {
    pub fingerprint: Fingerprint,
    pub signed_at: i64,
    pub expires_at: Option<i64>,
}

pub struct TagGpgPolicy<'a> {
    pub repo: RepoScope,
    /// Every protected pattern is an immutable release rule, even for admins.
    pub tag: TagPolicy<'a>,
    /// A repository may raise the floor from Full to Ultimate.
    pub minimum_trust: Trust,
    pub signer: SignerBinding<'a>,
}

/// Denials carry no refs, identities, object IDs, messages or verifier output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpgError {
    Denied,
    InvalidClock,
    InvalidPolicy,
    InvalidBinding,
    InsufficientTrust,
    ImmutableRelease,
    Tag(TagError),
    AnnotationRequired,
    InvalidAnnotation,
    TaggerMismatch,
    InvalidSignature,
}

impl TagGpgPolicy<'_> {
    /// Supply the authenticated tenant and authority independently of policy.
    /// Verify exactly one detached OpenPGP signature over the first byte slice
    /// using the complete armor in the second. Return None on any failure,
    /// including unavailable, ambiguous, expired or revoked key evidence.
    /// Require tagger time <= signature time <= server time in UTC seconds.
    /// A mutable deletion has no new object and still requires a live binding.
    pub fn evaluate(
        &self,
        tenant_id: i64,
        authority: AuthorityKey,
        update: &RefUpdate<'_>,
        target: Option<&TagTarget<'_>>,
        now: i64,
        verify: impl FnOnce(&[u8], &[u8]) -> Option<VerifiedSignature>,
    ) -> Result<Change, GpgError> {
        if tenant_id <= 0
            || tenant_id != self.repo.tenant_id
            || authority.scope != ResourceScope::Drive(self.repo.space_id)
            || authority != self.tag.authority
        {
            return Err(GpgError::Denied);
        }
        if now < 0 {
            return Err(GpgError::InvalidClock);
        }
        // TagPolicy checks the grant, all rules, live tip, complete object
        // chain, embedded tag name and peeled target. Never offer an override.
        let change =
            self.tag
                .evaluate(update, target, None, |_| false)
                .map_err(|error| match error {
                    TagError::ProtectedDeletion | TagError::ProtectedRewrite => {
                        GpgError::ImmutableRelease
                    }
                    other => GpgError::Tag(other),
                })?;
        if self
            .tag
            .protected_patterns
            .iter()
            .any(|p| p.chars().any(unsafe_char))
        {
            return Err(GpgError::InvalidPolicy);
        }
        if update.name.chars().any(unsafe_char) {
            return Err(GpgError::Tag(TagError::InvalidRef));
        }
        self.check_binding(now)?;
        if change == Change::Delete {
            return Ok(change);
        }
        let target = target.ok_or(GpgError::AnnotationRequired)?;
        let (outer, inner) = target
            .annotations
            .split_first()
            .ok_or(GpgError::AnnotationRequired)?;
        for body in inner {
            checked_text(body)?;
        }
        let text = checked_text(outer)?;
        let (headers, _) = text.split_once("\n\n").ok_or(GpgError::InvalidAnnotation)?;
        let tagger = headers
            .rsplit_once("\ntagger ")
            .ok_or(GpgError::InvalidAnnotation)?
            .1;
        let tagged_at = self.check_tagger(tagger, now)?;
        let (payload, signature) = split_signature(text)?;
        let signed = verify(payload, signature).ok_or(GpgError::InvalidSignature)?;
        if signed.fingerprint != self.signer.fingerprint
            || signed.signed_at < self.signer.valid_from
            || signed.signed_at < tagged_at
            || signed.signed_at > now
            || signed.expires_at.is_some_and(|end| end <= now)
        {
            return Err(GpgError::InvalidSignature);
        }
        Ok(change)
    }

    fn check_binding(&self, now: i64) -> Result<(), GpgError> {
        if self.minimum_trust < Trust::Full {
            return Err(GpgError::InvalidPolicy);
        }
        let key = self.signer;
        if key.repo != self.repo
            || key.actor != self.tag.authority.actor
            || key.revoked
            || key.valid_from < 0
            || key.valid_from > now
            || key.expires_at <= now
            || key.fingerprint == Fingerprint::V4([0; 20])
            || key.fingerprint == Fingerprint::V6([0; 32])
            || !valid_email(key.email)
        {
            return Err(GpgError::InvalidBinding);
        }
        if key.trust < self.minimum_trust {
            return Err(GpgError::InsufficientTrust);
        }
        Ok(())
    }

    fn check_tagger(&self, tagger: &str, now: i64) -> Result<i64, GpgError> {
        let invalid = GpgError::InvalidAnnotation;
        let (identity, zone) = tagger.rsplit_once(' ').ok_or(invalid)?;
        let (identity, timestamp) = identity.rsplit_once(' ').ok_or(invalid)?;
        let (name, email) = identity
            .strip_suffix('>')
            .and_then(|s| s.split_once(" <"))
            .ok_or(invalid)?;
        if name.is_empty()
            || name.trim() != name
            || name.contains(['<', '>'])
            || !timestamp.bytes().all(|b| b.is_ascii_digit())
            || !valid_zone(zone)
        {
            return Err(invalid);
        }
        let time = timestamp.parse::<i64>().map_err(|_| invalid)?;
        if time > now {
            return Err(GpgError::InvalidClock);
        }
        if !email.eq_ignore_ascii_case(self.signer.email) {
            return Err(GpgError::TaggerMismatch);
        }
        Ok(time)
    }
}

fn valid_zone(zone: &str) -> bool {
    let [b'+' | b'-', h1, h2, m1, m2] = zone.as_bytes() else {
        return false;
    };
    [h1, h2, m1, m2].into_iter().all(u8::is_ascii_digit)
        && (*h1, *h2) <= (b'2', b'3')
        && *m1 <= b'5'
}

// Accept a single ASCII dot-atom mailbox with DNS labels, without display text.
fn valid_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_{|}~\x60".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

// TagPolicy has already bounded each object and validated the header layout.
fn checked_text(body: &[u8]) -> Result<&str, GpgError> {
    let text = std::str::from_utf8(body).map_err(|_| GpgError::InvalidAnnotation)?;
    if text
        .chars()
        .any(|c| !matches!(c, '\t' | '\r' | '\n') && unsafe_char(c))
    {
        return Err(GpgError::InvalidAnnotation);
    }
    Ok(text)
}

// Preserve the final signed LF. Never trim, re-encode or normalize signed bytes.
fn split_signature(text: &str) -> Result<(&[u8], &[u8]), GpgError> {
    let invalid = GpgError::InvalidSignature;
    let start = text.find(BEGIN).ok_or(invalid)?;
    let (payload, armor) = text.split_at_checked(start).ok_or(invalid)?;
    let block = armor.strip_suffix('\n').unwrap_or(armor);
    let data = block
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or(invalid)?;
    // Git also recognizes these line prefixes as signature boundaries. An
    // earlier one would make Git and the verifier disagree on the payload.
    if !payload.ends_with('\n')
        || payload.lines().any(|line| {
            line.starts_with("-----BEGIN PGP MESSAGE-----")
                || line.starts_with("-----BEGIN SSH SIGNATURE-----")
                || line.starts_with("-----BEGIN SIGNED MESSAGE-----")
        })
        || payload.contains(END)
        || !data.starts_with('\n')
        || !data.ends_with('\n')
        || data.trim().is_empty()
        || data.contains(BEGIN)
        || data.contains(END)
    {
        return Err(invalid);
    }
    Ok((payload.as_bytes(), armor.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_lfs_lock_table::Access;
    use crate::git_pack_index::ObjectKind;
    use crate::git_tag_policy::MAX_TAG_BYTES;
    use crate::git_version_graph::Oid;
    use setjoin_contracts::ids::{Generation, SpaceId};
    use sha2::{Digest, Sha256};

    const NOW: i64 = 1_700_000_000;
    const NAME: &str = "refs/tags/release/v1";
    const OLD: Oid = Oid([1; 32]);
    const COMMIT: Oid = Oid([2; 32]);
    const SIGNED: VerifiedSignature = VerifiedSignature {
        fingerprint: Fingerprint::V4([3; 20]),
        signed_at: NOW,
        expires_at: Some(NOW + 1),
    };
    // Framing fixture only. The injected verifier supplies the trusted result.
    const ARMOR: &str = "-----BEGIN PGP SIGNATURE-----\n\nAQID\n-----END PGP SIGNATURE-----\n";

    fn policy() -> TagGpgPolicy<'static> {
        let repo = RepoScope {
            tenant_id: 4,
            space_id: SpaceId::new(5).unwrap(),
        };
        let actor = ActorId::new(6).unwrap();
        TagGpgPolicy {
            repo,
            tag: TagPolicy {
                authority: AuthorityKey {
                    actor,
                    scope: ResourceScope::Drive(repo.space_id),
                    generation: Generation(7),
                },
                access: Access::Writer,
                name: NAME,
                current: None,
                protected_patterns: &["refs/tags/release/*"],
            },
            minimum_trust: Trust::Full,
            signer: SignerBinding {
                repo,
                actor,
                email: "build@example.invalid",
                fingerprint: SIGNED.fingerprint,
                trust: Trust::Full,
                valid_from: NOW - 10,
                expires_at: NOW + 1,
                revoked: false,
            },
        }
    }

    fn payload() -> String {
        format!("object {COMMIT}\ntype commit\ntag release/v1\ntagger Build <Build@EXAMPLE.invalid> {NOW} +0000\n\nRelease\r\n\tNotes\n")
    }

    fn oid(body: &[u8]) -> String {
        let mut hash = Sha256::new();
        hash.update(format!("tag {}\0", body.len()));
        hash.update(body);
        Oid(hash.finalize().into()).to_string()
    }

    fn submit(
        p: &TagGpgPolicy<'_>,
        body: &[u8],
        verify: impl FnOnce(&[u8], &[u8]) -> Option<VerifiedSignature>,
    ) -> Result<Change, GpgError> {
        let old = p.tag.current.map(|id| id.to_string());
        let update = RefUpdate {
            name: p.tag.name,
            old: old.as_deref(),
            new: Some(&oid(body)),
        };
        let target = TagTarget {
            annotations: &[body],
            peeled: COMMIT,
            kind: ObjectKind::Commit,
        };
        p.evaluate(4, p.tag.authority, &update, Some(&target), NOW, verify)
    }

    fn check(p: &TagGpgPolicy<'_>) -> Result<Change, GpgError> {
        submit(p, (payload() + ARMOR).as_bytes(), |_, _| Some(SIGNED))
    }

    fn delete(p: &TagGpgPolicy<'_>, now: i64) -> Result<Change, GpgError> {
        let update = RefUpdate {
            name: p.tag.name,
            old: Some(&OLD.to_string()),
            new: None,
        };
        p.evaluate(4, p.tag.authority, &update, None, now, |_, _| {
            panic!("deletion has no tag object")
        })
    }

    #[test]
    fn creation_verifies_exact_bytes_including_line_endings_and_matches_mailbox() {
        let body = payload() + ARMOR;
        let result = submit(&policy(), body.as_bytes(), |bytes, armor| {
            assert_eq!(bytes, payload().as_bytes());
            assert_eq!(armor, ARMOR.as_bytes());
            Some(SIGNED)
        });
        assert_eq!(result, Ok(Change::Create));
        let mut p = policy();
        p.signer.email = "other@example.invalid";
        assert_eq!(check(&p), Err(GpgError::TaggerMismatch));
    }

    #[test]
    fn release_rules_lock_both_transitions_and_cannot_be_bypassed_as_creation() {
        let mut p = policy();
        p.tag.current = Some(OLD);
        for access in [Access::Writer, Access::Admin] {
            p.tag.access = access;
            assert_eq!(delete(&p, NOW), Err(GpgError::ImmutableRelease));
            assert_eq!(check(&p), Err(GpgError::ImmutableRelease));
        }
        let update = RefUpdate {
            name: NAME,
            old: None,
            new: Some(&COMMIT.to_string()),
        };
        assert_eq!(
            p.evaluate(4, p.tag.authority, &update, None, NOW, |_, _| None),
            Err(GpgError::Tag(TagError::StaleTip))
        );
        p.tag.protected_patterns = &["refs/tags/stable/*"];
        assert_eq!(check(&p), Ok(Change::Rewrite));
        assert_eq!(delete(&p, NOW), Ok(Change::Delete));
        p.signer.revoked = true;
        assert_eq!(delete(&p, NOW), Err(GpgError::InvalidBinding));
    }

    #[test]
    fn mutable_deletion_still_validates_scope_clock_and_every_rule() {
        let mut p = policy();
        p.tag.current = Some(OLD);
        p.tag.protected_patterns = &[];
        for now in [-1, i64::MIN] {
            assert_eq!(delete(&p, now), Err(GpgError::InvalidClock));
        }
        assert_eq!(delete(&p, i64::MAX), Err(GpgError::InvalidBinding));
        p.tag.protected_patterns = &["refs/tags/stable/*", "refs/tags/\u{2067}*"];
        assert_eq!(delete(&p, NOW), Err(GpgError::InvalidPolicy));
        p.tag.protected_patterns = &[NAME, "refs/tags/../*"];
        assert_eq!(
            delete(&p, NOW),
            Err(GpgError::Tag(TagError::InvalidPattern))
        );
        p.tag.protected_patterns = &[];
        p.tag.access = Access::Revoked;
        assert_eq!(delete(&p, NOW), Err(GpgError::Tag(TagError::Denied)));
        p.tag.access = Access::Writer;
        p.tag.authority.generation = Generation(0);
        assert_eq!(delete(&p, NOW), Err(GpgError::Tag(TagError::Denied)));
    }

    #[test]
    fn refs_are_full_canonical_bounded_and_free_of_controls() {
        let long = format!("refs/tags/{}", "a".repeat(4096));
        for name in [
            "release/v1",
            "refs/heads/v1",
            "refs/tags/",
            "refs/tags/../a",
            "refs/tags/v..1",
            "refs/tags//a",
            "refs/tags/.a",
            "refs/tags/a.lock/b",
            "refs/tags/a@{b",
            "refs/tags/a\\b",
            "refs/tags/a\tb",
            "refs/tags/a\r\nb",
            "refs/tags/a\u{061c}",
            "refs/tags/a\u{2028}",
            "refs/tags/a\u{2029}",
            "refs/tags/a\u{202e}",
            "refs/tags/a\u{2066}",
            &long,
        ] {
            let mut p = policy();
            p.tag.name = name;
            p.tag.current = Some(OLD);
            assert_eq!(delete(&p, NOW), Err(GpgError::Tag(TagError::InvalidRef)));
        }
    }

    #[test]
    fn grant_and_key_are_bound_to_tenant_repository_and_actor() {
        let mut p = policy();
        let authority = p.tag.authority;
        let other = SpaceId::new(8).unwrap();
        let update = RefUpdate {
            name: NAME,
            old: None,
            new: None,
        };
        for (tenant, request) in [
            (0, authority),
            (-1, authority),
            (9, authority),
            (
                4,
                AuthorityKey {
                    scope: ResourceScope::Drive(other),
                    ..authority
                },
            ),
            (
                4,
                AuthorityKey {
                    scope: ResourceScope::User(authority.actor),
                    ..authority
                },
            ),
            (
                4,
                AuthorityKey {
                    generation: Generation(8),
                    ..authority
                },
            ),
        ] {
            assert_eq!(
                p.evaluate(tenant, request, &update, None, NOW, |_, _| None),
                Err(GpgError::Denied)
            );
        }
        let key = p.signer;
        for binding in [
            SignerBinding {
                actor: ActorId::new(10).unwrap(),
                ..key
            },
            SignerBinding {
                repo: RepoScope {
                    tenant_id: 9,
                    ..p.repo
                },
                ..key
            },
            SignerBinding {
                repo: RepoScope {
                    space_id: other,
                    ..p.repo
                },
                ..key
            },
            SignerBinding {
                revoked: true,
                ..key
            },
            SignerBinding {
                valid_from: -1,
                ..key
            },
            SignerBinding {
                valid_from: NOW + 1,
                ..key
            },
            SignerBinding {
                expires_at: NOW,
                ..key
            },
            SignerBinding {
                expires_at: -1,
                ..key
            },
            SignerBinding {
                fingerprint: Fingerprint::V4([0; 20]),
                ..key
            },
            SignerBinding {
                fingerprint: Fingerprint::V6([0; 32]),
                ..key
            },
            SignerBinding {
                email: "a@b\n",
                ..key
            },
            SignerBinding {
                email: "a..b@example.invalid",
                ..key
            },
        ] {
            p.signer = binding;
            assert_eq!(check(&p), Err(GpgError::InvalidBinding));
        }
    }

    #[test]
    fn trust_floor_cannot_be_lowered_and_can_be_raised() {
        let mut p = policy();
        for trust in [Trust::Unknown, Trust::Never, Trust::Marginal] {
            p.signer.trust = trust;
            assert_eq!(check(&p), Err(GpgError::InsufficientTrust));
        }
        p.signer.trust = Trust::Full;
        p.minimum_trust = Trust::Marginal;
        assert_eq!(check(&p), Err(GpgError::InvalidPolicy));
        p.minimum_trust = Trust::Ultimate;
        assert_eq!(check(&p), Err(GpgError::InsufficientTrust));
        p.signer.trust = Trust::Ultimate;
        assert_eq!(check(&p), Ok(Change::Create));
    }

    #[test]
    fn signature_evidence_is_mandatory_current_and_key_specific() {
        let body = payload() + ARMOR;
        let p = policy();
        for result in [
            None,
            Some(VerifiedSignature {
                fingerprint: Fingerprint::V4([4; 20]),
                ..SIGNED
            }),
            Some(VerifiedSignature {
                signed_at: -1,
                ..SIGNED
            }),
            Some(VerifiedSignature {
                signed_at: p.signer.valid_from - 1,
                ..SIGNED
            }),
            Some(VerifiedSignature {
                signed_at: NOW - 1,
                ..SIGNED
            }),
            Some(VerifiedSignature {
                signed_at: NOW + 1,
                expires_at: None,
                ..SIGNED
            }),
            Some(VerifiedSignature {
                expires_at: Some(NOW),
                ..SIGNED
            }),
        ] {
            assert_eq!(
                submit(&p, body.as_bytes(), |_, _| result),
                Err(GpgError::InvalidSignature)
            );
        }
    }

    #[test]
    fn signing_at_the_start_of_the_binding_is_inclusive() {
        let p = policy();
        let body = payload().replace(&NOW.to_string(), &p.signer.valid_from.to_string()) + ARMOR;
        let signature = VerifiedSignature {
            signed_at: p.signer.valid_from,
            expires_at: None,
            ..SIGNED
        };
        assert_eq!(
            submit(&p, body.as_bytes(), |_, _| Some(signature)),
            Ok(Change::Create)
        );
        let earlier = p.signer.valid_from - 1;
        let body = payload().replace(&NOW.to_string(), &earlier.to_string()) + ARMOR;
        assert_eq!(
            submit(&p, body.as_bytes(), |_, _| Some(VerifiedSignature {
                signed_at: earlier,
                ..signature
            })),
            Err(GpgError::InvalidSignature)
        );
    }

    #[test]
    fn lightweight_unsigned_ambiguous_and_substituted_objects_fail_closed() {
        let p = policy();
        let target = TagTarget {
            annotations: &[],
            peeled: COMMIT,
            kind: ObjectKind::Commit,
        };
        let update = RefUpdate {
            name: NAME,
            old: None,
            new: Some(&COMMIT.to_string()),
        };
        let admit = |t: &TagTarget<'_>| {
            p.evaluate(4, p.tag.authority, &update, Some(t), NOW, |_, _| {
                Some(SIGNED)
            })
        };
        assert_eq!(admit(&target), Err(GpgError::AnnotationRequired));
        let body = payload() + ARMOR;
        let substituted = TagTarget {
            annotations: &[body.as_bytes()],
            ..target
        };
        assert_eq!(
            admit(&substituted),
            Err(GpgError::Tag(TagError::InvalidTarget))
        );
        for suffix in [
            "",
            BEGIN,
            &format!("-----BEGIN SSH SIGNATURE-----\n{ARMOR}"),
            &format!("{ARMOR}{ARMOR}"),
            &format!("{ARMOR}unsigned"),
        ] {
            assert_eq!(
                submit(&p, (payload() + suffix).as_bytes(), |_, _| Some(SIGNED)),
                Err(GpgError::InvalidSignature)
            );
        }
        let large = vec![b'x'; MAX_TAG_BYTES + 1];
        assert_eq!(
            submit(&p, &large, |_, _| None),
            Err(GpgError::Tag(TagError::TagTooLarge))
        );
    }

    #[test]
    fn header_and_message_rejections_never_echo_untrusted_text() {
        let body = payload() + ARMOR;
        for malformed in [
            body.replace("Build <", "Build\t<"),
            body.replace("Build <", "Build\u{202e} <"),
            body.replace("Notes", "Notes\u{2028}"),
            body.replace("Notes", "Notes\u{2029}"),
            body.replace("Notes", "Notes\0"),
            body.replace("+0000", "+2460"),
            body.replace(&NOW.to_string(), "-1"),
            body.replace(&NOW.to_string(), &(NOW + 1).to_string()),
        ] {
            let denial = submit(&policy(), malformed.as_bytes(), |_, _| Some(SIGNED)).unwrap_err();
            let text = format!("{denial:?}");
            for private in ["Build", "example.invalid", "release/v1", "Notes", "AQID"] {
                assert!(!text.contains(private));
            }
        }
    }
}
