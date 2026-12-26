//! In-memory SHA-256 tag checks for one authenticated Drive repository.
//! Use live access, refs, rules and verified objects from the same snapshot.
//! Recheck these facts at the authoritative compare-and-swap and commit audit
//! with the write. Signed-tag verification and the reflog's create-only rule
//! remain independent requirements.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::Access;
use crate::git_pack_index::ObjectKind;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_version_graph::Oid;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::Digest as ObjectDigest,
};
use sha2::{Digest, Sha256};

const PREFIX: &str = "refs/tags/";
const MAX_REF_BYTES: usize = 4096;
const MAX_SHORT_BYTES: usize = MAX_REF_BYTES - PREFIX.len();
pub const MAX_PATTERNS: usize = 128;
/// Per uncompressed tag body, including headers, message and signature.
pub const MAX_TAG_BYTES: usize = 64 * 1024;
/// Number of tag objects, excluding the terminal commit, tree or blob.
pub const MAX_TAG_DEPTH: usize = 8;
pub const MAX_REASON_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagError {
    Denied,
    InvalidRef,
    InvalidPattern,
    TooManyPatterns,
    AllocationFailed,
    PolicyMismatch,
    InvalidOid,
    StaleTip,
    NoChange,
    InvalidTarget,
    InvalidAnnotation,
    TagTooLarge,
    TagTooDeep,
    ProtectedDeletion,
    ProtectedRewrite,
    InvalidSignOff,
    AuditFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Create,
    Rewrite,
    Delete,
}

/// Trusted repository grant and exact live ref observation. Supply the entire
/// rule set, including an explicit empty slice for an unprotected repository.
pub struct TagPolicy<'a> {
    pub authority: AuthorityKey,
    pub access: Access,
    pub name: &'a str,
    pub current: Option<Oid>,
    /// Case-sensitive full refs. A single trailing `*` matches any suffix,
    /// including slashes. Any matching rule protects the ref.
    pub protected_patterns: &'a [&'a str],
}

/// Resolved tag bodies, outermost first, and the independently verified
/// non-tag object they peel to. Lightweight tags have no bodies. Bound the
/// resolver by the same limits before decompressing or buffering objects.
pub struct TagTarget<'a> {
    pub annotations: &'a [&'a [u8]],
    pub peeled: Oid,
    pub kind: ObjectKind,
}

/// Explicit approval for one exact transition. Bind the signer and time to
/// the verified admin action, never to identity fields in a push.
pub struct AdminSignOff<'a> {
    pub admin: AuthorityKey,
    pub name: &'a str,
    pub old: Oid,
    pub new: Option<Oid>,
    pub reason: &'a str,
    pub at_unix_secs: u64,
}

/// An absent new ID identifies deletion. Keep free text out of the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverrideAudit {
    pub admin: AuthorityKey,
    pub ref_digest: [u8; 32],
    pub old: Oid,
    pub new: Option<Oid>,
    pub reason_digest: [u8; 32],
    pub at_unix_secs: u64,
}

pub fn validate_tag_ref(name: &str) -> Result<(), TagError> {
    let short = name.strip_prefix(PREFIX).ok_or(TagError::InvalidRef)?;
    validate_short_name(short)
}

fn validate_short_name(short: &str) -> Result<(), TagError> {
    if short.len() > MAX_SHORT_BYTES
        || short == "HEAD"
        || short.starts_with("refs/")
        || short.chars().any(char::is_whitespace)
    {
        return Err(TagError::InvalidRef);
    }
    validate_ref_name(short).map_err(|_| TagError::InvalidRef)
}

// Check every rule even when an earlier one already matched.
fn protected(name: &str, patterns: &[&str]) -> Result<bool, TagError> {
    if patterns.len() > MAX_PATTERNS {
        return Err(TagError::TooManyPatterns);
    }
    let mut matched = false;
    let mut sample = String::new();
    for &pattern in patterns {
        if pattern.len() > MAX_REF_BYTES || !pattern.starts_with(PREFIX) {
            return Err(TagError::InvalidPattern);
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            // A literal in place of '*' lets the wire validator check even
            // partial components such as "v1." in "refs/tags/v1.*".
            sample.clear();
            sample
                .try_reserve(pattern.len())
                .map_err(|_| TagError::AllocationFailed)?;
            sample.push_str(prefix);
            sample.push('x');
            validate_tag_ref(&sample).map_err(|_| TagError::InvalidPattern)?;
            matched |= name.starts_with(prefix);
        } else {
            validate_tag_ref(pattern).map_err(|_| TagError::InvalidPattern)?;
            matched |= name == pattern;
        }
    }
    Ok(matched)
}

fn oid(text: &str) -> Result<Oid, TagError> {
    let id = ObjectDigest::from_hex(text).map_err(|_| TagError::InvalidOid)?;
    if id.0 == [0; 32] {
        return Err(TagError::InvalidOid);
    }
    Ok(Oid(id.0))
}

impl TagPolicy<'_> {
    /// A rewrite is any change of tag object, even when the peeled ID stays
    /// the same. The audit sink must acknowledge the override in the owning
    /// transaction. No other operation consumes a sign-off.
    pub fn evaluate(
        &self,
        update: &RefUpdate<'_>,
        target: Option<&TagTarget<'_>>,
        sign_off: Option<&AdminSignOff<'_>>,
        record_audit: impl FnOnce(OverrideAudit) -> bool,
    ) -> Result<Change, TagError> {
        if !matches!(self.authority.scope, ResourceScope::Drive(_))
            || self.authority.generation.0 == 0
            || !matches!(self.access, Access::Writer | Access::Admin)
        {
            return Err(TagError::Denied);
        }
        validate_tag_ref(update.name)?;
        if self.name != update.name {
            return Err(TagError::PolicyMismatch);
        }
        let protected = protected(update.name, self.protected_patterns)?;
        let old = update.old.map(oid).transpose()?;
        let new = update.new.map(oid).transpose()?;
        if old != self.current {
            return Err(TagError::StaleTip);
        }
        let change = match (old, new) {
            (None, Some(_)) => Change::Create,
            (Some(_), None) => Change::Delete,
            (Some(a), Some(b)) if a != b => Change::Rewrite,
            _ => return Err(TagError::NoChange),
        };
        match (new, target) {
            (Some(tip), Some(target)) => target.validate(update.name, tip)?,
            (None, None) => {}
            _ => return Err(TagError::InvalidTarget),
        }
        if let Some(previous) = old.filter(|_| protected) {
            let approval = sign_off.ok_or(if new.is_some() {
                TagError::ProtectedRewrite
            } else {
                TagError::ProtectedDeletion
            })?;
            if self.access != Access::Admin {
                return Err(TagError::Denied);
            }
            let event = approval.audit(self.authority, self.name, previous, new)?;
            if !record_audit(event) {
                return Err(TagError::AuditFailed);
            }
        } else if sign_off.is_some() {
            return Err(TagError::InvalidSignOff);
        }
        Ok(change)
    }
}

impl AdminSignOff<'_> {
    fn audit(
        &self,
        authority: AuthorityKey,
        name: &str,
        old: Oid,
        new: Option<Oid>,
    ) -> Result<OverrideAudit, TagError> {
        if self.admin != authority
            || self.name != name
            || self.old != old
            || self.new != new
            || self.at_unix_secs == 0
            || self.reason.len() > MAX_REASON_BYTES
            || self.reason.trim().is_empty()
            || self.reason.chars().any(char::is_control)
        {
            return Err(TagError::InvalidSignOff);
        }
        Ok(OverrideAudit {
            admin: authority,
            ref_digest: Sha256::digest(name).into(),
            old,
            new,
            reason_digest: Sha256::digest(self.reason).into(),
            at_unix_secs: self.at_unix_secs,
        })
    }
}

impl TagTarget<'_> {
    fn validate(&self, name: &str, tip: Oid) -> Result<(), TagError> {
        if self.annotations.len() > MAX_TAG_DEPTH {
            return Err(TagError::TagTooDeep);
        }
        if self.kind == ObjectKind::Tag || self.peeled == Oid([0; 32]) {
            return Err(TagError::InvalidTarget);
        }
        let mut expected = tip;
        let mut bodies = self.annotations.iter().peekable();
        let mut outer = Some(name.strip_prefix(PREFIX).ok_or(TagError::InvalidRef)?);
        while let Some(&body) = bodies.next() {
            if body.len() > MAX_TAG_BYTES {
                return Err(TagError::TagTooLarge);
            }
            let mut hash = Sha256::new();
            hash.update(format!("tag {}\0", body.len()));
            hash.update(body);
            if Oid(hash.finalize().into()) != expected {
                return Err(TagError::InvalidTarget);
            }
            let kind = if bodies.peek().is_some() {
                ObjectKind::Tag
            } else {
                self.kind
            };
            expected = annotation_target(body, outer.take(), kind)?;
        }
        if expected != self.peeled {
            return Err(TagError::InvalidTarget);
        }
        Ok(())
    }
}

// Only the headers are text. Leave messages and signature bytes opaque.
// The caller verifies tagger identity and signatures where required.
fn annotation_target(body: &[u8], outer: Option<&str>, kind: ObjectKind) -> Result<Oid, TagError> {
    let end = body
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or(TagError::InvalidAnnotation)?;
    let header = body.get(..end).ok_or(TagError::InvalidAnnotation)?;
    let text = std::str::from_utf8(header).map_err(|_| TagError::InvalidAnnotation)?;
    let mut lines = text.split('\n');
    let mut field = |key: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(key))
            .ok_or(TagError::InvalidAnnotation)
    };
    let target = oid(field("object ")?)?;
    let declared = match field("type ")? {
        "tag" => ObjectKind::Tag,
        "commit" => ObjectKind::Commit,
        "tree" => ObjectKind::Tree,
        "blob" => ObjectKind::Blob,
        _ => return Err(TagError::InvalidAnnotation),
    };
    let tag = field("tag ")?;
    validate_short_name(tag).map_err(|_| TagError::InvalidAnnotation)?;
    if declared != kind || outer.is_some_and(|name| tag != name) {
        return Err(TagError::InvalidTarget);
    }
    let tagger = field("tagger ")?;
    if tagger.trim().is_empty() || tagger.chars().any(char::is_control) || lines.next().is_some() {
        return Err(TagError::InvalidAnnotation);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_smart_http::{encode_pkt_line, parse_push, ObjectFormat, PktLine};
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use TagError::*;

    const NAME: &str = "refs/tags/release/v1";
    const OLD: Oid = Oid([0xaa; 32]);
    const COMMIT: Oid = Oid([0xbb; 32]);
    const LIGHTWEIGHT: TagTarget<'static> = TagTarget {
        annotations: &[],
        peeled: COMMIT,
        kind: ObjectKind::Commit,
    };

    fn policy() -> TagPolicy<'static> {
        TagPolicy {
            authority: AuthorityKey {
                actor: ActorId::new(7).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(4).unwrap()),
                generation: Generation(3),
            },
            access: Access::Admin,
            name: NAME,
            current: Some(OLD),
            protected_patterns: &["refs/tags/release/*"],
        }
    }

    fn approval(new: Option<Oid>) -> AdminSignOff<'static> {
        AdminSignOff {
            admin: policy().authority,
            name: NAME,
            old: OLD,
            new,
            reason: "release rollback",
            at_unix_secs: 123,
        }
    }

    fn no_audit(_: OverrideAudit) -> bool {
        panic!("unexpected override audit")
    }

    fn annotation(target: Oid, kind: &str, tag: &str) -> Vec<u8> {
        format!("object {target}\ntype {kind}\ntag {tag}\ntagger A <a@example.invalid> 1 +0000\n\nmessage\n").into_bytes()
    }

    fn tag_id(body: &[u8]) -> Oid {
        let mut object = format!("tag {}\0", body.len()).into_bytes();
        object.extend_from_slice(body);
        Oid(Sha256::digest(object).into())
    }

    #[test]
    fn only_canonical_full_tag_refs_are_admitted() {
        for name in [NAME, "refs/tags/v1.2-rc.3", "refs/tags/β"] {
            assert_eq!(validate_tag_ref(name), Ok(()));
        }
        let mut limit = format!("{PREFIX}{}", "a".repeat(MAX_REF_BYTES - PREFIX.len()));
        assert_eq!(validate_tag_ref(&limit), Ok(()));
        limit.push('a');
        for name in ["", "v1", "refs/heads/v1", "Refs/tags/v1", PREFIX, &limit] {
            assert_eq!(validate_tag_ref(name), Err(InvalidRef));
        }
        for suffix in [
            "/",
            "/a",
            "a/",
            "a//b",
            ".a",
            "a/.b",
            "a.",
            "a..b",
            "a@{b",
            "a.lock",
            "a.lock/b",
            "@",
            "HEAD",
            "refs/heads/a",
            "a/-b",
            "a b",
            "a\tb",
            "a\nb",
            "a\0b",
            "a\u{7f}b",
            "a\u{80}b",
            "a\u{a0}b",
            "a\u{2003}b",
            "a~b",
            "a^b",
            "a:b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
        ] {
            assert_eq!(
                validate_tag_ref(&format!("{PREFIX}{suffix}")),
                Err(InvalidRef),
                "{suffix:?}"
            );
        }
    }

    #[test]
    fn patterns_are_bounded_literal_or_terminal_wildcard_and_all_must_parse() {
        for rule in [
            NAME,
            "refs/tags/*",
            "refs/tags/release/v*",
            "refs/tags/release/v1*",
        ] {
            assert_eq!(protected(NAME, &[rule]), Ok(true));
        }
        assert_eq!(protected("refs/tags/v1.0", &["refs/tags/v1.*"]), Ok(true));
        assert_eq!(
            protected(NAME, &["refs/tags/release", "refs/tags/Release/*"]),
            Ok(false)
        );
        assert_eq!(protected(NAME, &[NAME; MAX_PATTERNS]), Ok(true));
        assert_eq!(
            protected(NAME, &[NAME; MAX_PATTERNS + 1]),
            Err(TooManyPatterns)
        );
        let old = OLD.to_string();
        let delete = RefUpdate {
            name: NAME,
            old: Some(&old),
            new: None,
        };
        for bad in [
            "",
            "*",
            "refs/heads/*",
            "refs/tags/**",
            "refs/tags/*/v1",
            "refs/tags/a..*",
            "refs/tags//x",
            "refs/tags/x.lock/*",
            "refs/tags/x?*",
            &"x".repeat(MAX_REF_BYTES + 1),
        ] {
            let rules = [NAME, bad];
            let p = TagPolicy {
                protected_patterns: &rules,
                ..policy()
            };
            assert_eq!(
                p.evaluate(&delete, None, Some(&approval(None)), no_audit),
                Err(InvalidPattern)
            );
        }
    }

    #[test]
    fn wire_updates_cannot_disguise_protected_changes_as_creations() {
        let zero = "0".repeat(64);
        let old = OLD.to_string();
        let new = COMMIT.to_string();
        for (before, after, current, target, result) in [
            (&zero, &new, None, Some(&LIGHTWEIGHT), Ok(Change::Create)),
            (&zero, &new, Some(OLD), Some(&LIGHTWEIGHT), Err(StaleTip)),
            (
                &old,
                &new,
                Some(OLD),
                Some(&LIGHTWEIGHT),
                Err(ProtectedRewrite),
            ),
            (&old, &zero, Some(OLD), None, Err(ProtectedDeletion)),
        ] {
            let line = format!("{before} {after} {NAME}\0object-format=sha256\n");
            let mut body = Vec::new();
            encode_pkt_line(&mut body, PktLine::Data(line.as_bytes())).unwrap();
            encode_pkt_line(&mut body, PktLine::Flush).unwrap();
            let push = parse_push(&body, ObjectFormat::Sha256).unwrap();
            for access in [Access::Writer, Access::Admin] {
                let p = TagPolicy {
                    current,
                    access,
                    ..policy()
                };
                assert_eq!(p.evaluate(&push.updates[0], target, None, no_audit), result);
            }
        }
    }

    #[test]
    fn direct_updates_require_live_scope_exact_name_canonical_ids_and_real_change() {
        let old = OLD.to_string();
        let delete = RefUpdate {
            name: NAME,
            old: Some(&old),
            new: None,
        };
        for bad in [
            "0".repeat(64),
            "a".repeat(40),
            "A".repeat(64),
            "g".repeat(64),
            "+1".repeat(32),
        ] {
            for update in [
                RefUpdate {
                    old: Some(&bad),
                    ..delete
                },
                RefUpdate {
                    new: Some(&bad),
                    ..delete
                },
            ] {
                assert_eq!(
                    policy().evaluate(&update, None, None, no_audit),
                    Err(InvalidOid)
                );
            }
        }
        for (update, error) in [
            (
                RefUpdate {
                    name: "refs/heads/v1",
                    ..delete
                },
                InvalidRef,
            ),
            (
                RefUpdate {
                    name: "refs/tags/v1",
                    ..delete
                },
                PolicyMismatch,
            ),
            (
                RefUpdate {
                    new: Some(&old),
                    ..delete
                },
                NoChange,
            ),
            (
                RefUpdate {
                    old: Some(&COMMIT.to_string()),
                    ..delete
                },
                StaleTip,
            ),
        ] {
            assert_eq!(policy().evaluate(&update, None, None, no_audit), Err(error));
        }
        let mut p = policy();
        p.access = Access::Revoked;
        assert_eq!(
            p.evaluate(&delete, None, Some(&approval(None)), no_audit),
            Err(Denied)
        );
        p.access = Access::Admin;
        p.authority.scope = ResourceScope::User(p.authority.actor);
        assert_eq!(
            p.evaluate(&delete, None, Some(&approval(None)), no_audit),
            Err(Denied)
        );
    }

    #[test]
    fn zero_generation_is_denied_even_with_matching_admin_approval() {
        let mut p = policy();
        p.authority.generation = Generation(0);
        let mut sign_off = approval(None);
        sign_off.admin = p.authority;
        let old = OLD.to_string();
        let delete = RefUpdate {
            name: NAME,
            old: Some(&old),
            new: None,
        };
        assert_eq!(
            p.evaluate(&delete, None, Some(&sign_off), no_audit),
            Err(Denied)
        );
    }

    #[test]
    fn unprotected_mutations_need_consistent_target_evidence_and_no_override() {
        let p = TagPolicy {
            access: Access::Writer,
            protected_patterns: &[],
            ..policy()
        };
        let old = OLD.to_string();
        let new = COMMIT.to_string();
        let delete = RefUpdate {
            name: NAME,
            old: Some(&old),
            new: None,
        };
        let rewrite = RefUpdate {
            new: Some(&new),
            ..delete
        };
        assert_eq!(
            p.evaluate(&delete, None, None, no_audit),
            Ok(Change::Delete)
        );
        assert_eq!(
            p.evaluate(&rewrite, Some(&LIGHTWEIGHT), None, no_audit),
            Ok(Change::Rewrite)
        );
        assert_eq!(
            p.evaluate(&delete, Some(&LIGHTWEIGHT), None, no_audit),
            Err(InvalidTarget)
        );
        assert_eq!(
            p.evaluate(&rewrite, None, None, no_audit),
            Err(InvalidTarget)
        );
        assert_eq!(
            p.evaluate(&delete, None, Some(&approval(None)), no_audit),
            Err(InvalidSignOff)
        );
        for target in [
            TagTarget {
                peeled: OLD,
                ..LIGHTWEIGHT
            },
            TagTarget {
                kind: ObjectKind::Tag,
                ..LIGHTWEIGHT
            },
        ] {
            assert_eq!(
                p.evaluate(&rewrite, Some(&target), None, no_audit),
                Err(InvalidTarget)
            );
        }
    }

    #[test]
    fn admin_sign_off_binds_the_live_grant_ref_and_both_tips() {
        let old = OLD.to_string();
        let delete = RefUpdate {
            name: NAME,
            old: Some(&old),
            new: None,
        };
        let writer = TagPolicy {
            access: Access::Writer,
            ..policy()
        };
        assert_eq!(
            writer.evaluate(&delete, None, Some(&approval(None)), no_audit),
            Err(Denied)
        );
        let valid = approval(None);
        let stale = AuthorityKey {
            generation: Generation(2),
            ..valid.admin
        };
        let other = AuthorityKey {
            actor: ActorId::new(8).unwrap(),
            ..valid.admin
        };
        let long = "a".repeat(MAX_REASON_BYTES + 1);
        for bad in [
            AdminSignOff {
                admin: stale,
                ..valid
            },
            AdminSignOff {
                admin: other,
                ..valid
            },
            AdminSignOff {
                name: "refs/tags/v2",
                ..valid
            },
            AdminSignOff {
                old: COMMIT,
                ..valid
            },
            AdminSignOff {
                new: Some(COMMIT),
                ..valid
            },
            AdminSignOff {
                reason: "  ",
                ..valid
            },
            AdminSignOff {
                reason: "a\nb",
                ..valid
            },
            AdminSignOff {
                reason: &long,
                ..valid
            },
            AdminSignOff {
                at_unix_secs: 0,
                ..valid
            },
        ] {
            assert_eq!(
                policy().evaluate(&delete, None, Some(&bad), no_audit),
                Err(InvalidSignOff)
            );
        }
    }

    #[test]
    fn protected_changes_require_acknowledged_redacted_audit() {
        let old = OLD.to_string();
        let new = COMMIT.to_string();
        for (text, target, id, change) in [
            (None, None, None, Change::Delete),
            (
                Some(new.as_str()),
                Some(&LIGHTWEIGHT),
                Some(COMMIT),
                Change::Rewrite,
            ),
        ] {
            let update = RefUpdate {
                name: NAME,
                old: Some(&old),
                new: text,
            };
            let signed = approval(id);
            for acknowledged in [false, true] {
                let mut recorded = None;
                let result = policy().evaluate(&update, target, Some(&signed), |event| {
                    recorded = Some(event);
                    acknowledged
                });
                assert_eq!(
                    result,
                    if acknowledged {
                        Ok(change)
                    } else {
                        Err(AuditFailed)
                    }
                );
                assert_eq!(
                    recorded,
                    Some(OverrideAudit {
                        admin: policy().authority,
                        ref_digest: Sha256::digest(NAME).into(),
                        old: OLD,
                        new: id,
                        reason_digest: Sha256::digest(signed.reason).into(),
                        at_unix_secs: 123,
                    })
                );
            }
        }
    }

    #[test]
    fn annotation_only_replacement_is_still_a_rewrite() {
        let body = annotation(COMMIT, "commit", "release/v1");
        let mut amended = body.clone();
        amended.push(b'!');
        let old = tag_id(&body);
        let previous = old.to_string();
        let new = tag_id(&amended).to_string();
        let target = TagTarget {
            annotations: &[&amended],
            ..LIGHTWEIGHT
        };
        let update = RefUpdate {
            name: NAME,
            old: Some(&previous),
            new: Some(&new),
        };
        let p = TagPolicy {
            current: Some(old),
            ..policy()
        };
        assert_eq!(
            p.evaluate(&update, Some(&target), None, no_audit),
            Err(ProtectedRewrite)
        );
    }

    #[test]
    fn chain_must_match_the_ref_headers_every_object_id_and_terminal_kind() {
        let inner = annotation(COMMIT, "commit", "inner");
        let outer = annotation(tag_id(&inner), "tag", "release/v1");
        let chain = TagTarget {
            annotations: &[&outer, &inner],
            ..LIGHTWEIGHT
        };
        let tip = tag_id(&outer);
        assert_eq!(chain.validate(NAME, tip), Ok(()));
        assert_eq!(chain.validate(NAME, OLD), Err(InvalidTarget));
        assert_eq!(chain.validate("refs/tags/v2", tip), Err(InvalidTarget));
        for bad in [
            TagTarget {
                annotations: &[&outer],
                ..chain
            },
            TagTarget {
                annotations: &[&outer, &outer],
                ..chain
            },
            TagTarget {
                kind: ObjectKind::Blob,
                ..chain
            },
            TagTarget {
                peeled: OLD,
                ..chain
            },
        ] {
            assert_eq!(bad.validate(NAME, tip), Err(InvalidTarget));
        }
        for bad in [
            Vec::new(),
            b"object bad\n\n".to_vec(),
            annotation(COMMIT, "other", "release/v1"),
            annotation(COMMIT, "commit", "bad..name"),
            annotation(Oid([0; 32]), "commit", "release/v1"),
            annotation(COMMIT, "commit", "release/v1\nextra header"),
        ] {
            let target = TagTarget {
                annotations: &[&bad],
                ..LIGHTWEIGHT
            };
            assert!(target.validate(NAME, tag_id(&bad)).is_err());
        }
    }

    #[test]
    fn size_and_depth_limits_include_inner_objects_and_precede_override_audit() {
        let mut inner = annotation(COMMIT, "commit", "inner");
        inner.resize(MAX_TAG_BYTES, 0xff);
        let mut bodies = vec![inner];
        for _ in 1..MAX_TAG_DEPTH {
            bodies.push(annotation(
                tag_id(bodies.last().unwrap()),
                "tag",
                "release/v1",
            ));
        }
        bodies.reverse();
        let refs: Vec<_> = bodies.iter().map(Vec::as_slice).collect();
        let target = TagTarget {
            annotations: &refs,
            ..LIGHTWEIGHT
        };
        let tip = tag_id(&bodies[0]);
        let new = tip.to_string();
        let create = RefUpdate {
            name: NAME,
            old: None,
            new: Some(&new),
        };
        let p = TagPolicy {
            current: None,
            ..policy()
        };
        assert_eq!(
            p.evaluate(&create, Some(&target), None, no_audit),
            Ok(Change::Create)
        );
        let old = OLD.to_string();
        let update = RefUpdate {
            old: Some(&old),
            ..create
        };
        let check = |items: &[&[u8]]| {
            let target = TagTarget {
                annotations: items,
                ..LIGHTWEIGHT
            };
            policy().evaluate(&update, Some(&target), Some(&approval(Some(tip))), no_audit)
        };
        let mut too_deep = refs.clone();
        too_deep.push(&[]);
        assert_eq!(check(&too_deep), Err(TagTooDeep));
        let large = vec![0; MAX_TAG_BYTES + 1];
        let mut too_large = refs;
        *too_large.last_mut().unwrap() = &large;
        assert_eq!(check(&too_large), Err(TagTooLarge));
    }
}
