//! Admission of fresh Drive Git commits. Check each new commit against the
//! destination branch, including commits brought in by a merge. Older history
//! outside the clock window needs a separate import policy.
//!
//! The caller verifies objects and signatures, resolves authorized identities
//! and supplies live branch policy from the same repository snapshot. Recheck
//! access, policy and key status at the authoritative ref write.
#![forbid(unsafe_code)]

use crate::git_reflog_audit::{Protection, RefPolicy};
use crate::git_smart_http::validate_ref_name;
use crate::git_version_graph::Oid;

pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_EMAIL_BYTES: usize = 254;
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    pub name: &'a str,
    pub email: &'a str,
}

/// Extract both headers and the complete message from the object whose
/// recomputed SHA-256 ID is supplied here. Reject duplicate or malformed
/// headers before projecting these fields. Preserve whitespace verbatim.
pub struct CommitMetadata<'a> {
    pub oid: Oid,
    pub author: Identity<'a>,
    pub authored_at_unix_secs: u64,
    pub committer: Identity<'a>,
    pub committed_at_unix_secs: u64,
    pub message: &'a str,
}

/// Trusted verifier result. Only an absent signature is Unsigned. Verified
/// requires a valid signature and a currently trusted key whose owner was
/// resolved independently of the commit's identity headers.
#[derive(Clone, Copy)]
pub enum SignatureState<'a> {
    Unsigned,
    Verified { commit: Oid, signer_email: &'a str },
    Invalid,
    ExpiredKey,
    RevokedKey,
    UnknownKey,
    Unavailable,
}

/// Resolve these identities from trusted records for this commit. A
/// committer may preserve a different, independently authorized author.
pub struct CommitPolicy<'a> {
    pub branch: &'a RefPolicy<'a>,
    pub expected_author: Identity<'a>,
    pub expected_committer: Identity<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitError {
    InvalidBranch,
    PolicyMismatch,
    InvalidOid,
    InvalidAuthor,
    InvalidCommitter,
    AuthorMismatch,
    CommitterMismatch,
    MessageTooLarge,
    InvalidMessage,
    InvalidClock,
    AuthorClockSkew,
    CommitterClockSkew,
    SignatureRequired,
    UntrustedSignature,
    WrongCommit,
    SignerMismatch,
}

impl CommitPolicy<'_> {
    /// Both timestamps must fall within the inclusive window around trusted
    /// server time. Only an explicitly unprotected branch permits unsigned
    /// commits. A failed verification always blocks admission.
    pub fn evaluate(
        &self,
        destination: &str,
        commit: &CommitMetadata<'_>,
        signature: SignatureState<'_>,
        now_unix_secs: u64,
    ) -> Result<(), CommitError> {
        let required = self.requires_signature(destination)?;
        self.check_metadata(commit, now_unix_secs)?;
        match signature {
            SignatureState::Unsigned if !required => Ok(()),
            SignatureState::Unsigned => Err(CommitError::SignatureRequired),
            SignatureState::Verified {
                commit: signed,
                signer_email,
            } => {
                if signed != commit.oid {
                    return Err(CommitError::WrongCommit);
                }
                if signer_email != commit.committer.email {
                    return Err(CommitError::SignerMismatch);
                }
                Ok(())
            }
            _ => Err(CommitError::UntrustedSignature),
        }
    }

    fn requires_signature(&self, destination: &str) -> Result<bool, CommitError> {
        validate_ref_name(destination).map_err(|_| CommitError::InvalidBranch)?;
        let short = destination
            .strip_prefix("refs/heads/")
            .ok_or(CommitError::InvalidBranch)?;
        if matches!(short, "HEAD" | "@")
            || short.starts_with("refs/")
            || short.chars().any(char::is_whitespace)
        {
            return Err(CommitError::InvalidBranch);
        }
        if destination != self.branch.name {
            return Err(CommitError::PolicyMismatch);
        }
        match self.branch.protection {
            Protection::ProtectedBranch => Ok(true),
            Protection::UnprotectedBranch => Ok(false),
            Protection::SignedTag { .. } => Err(CommitError::PolicyMismatch),
        }
    }

    fn check_metadata(
        &self,
        commit: &CommitMetadata<'_>,
        now_unix_secs: u64,
    ) -> Result<(), CommitError> {
        if commit.oid == Oid([0; 32]) {
            return Err(CommitError::InvalidOid);
        }
        if !commit.author.valid() {
            return Err(CommitError::InvalidAuthor);
        }
        if !commit.committer.valid() {
            return Err(CommitError::InvalidCommitter);
        }
        if commit.author != self.expected_author {
            return Err(CommitError::AuthorMismatch);
        }
        if commit.committer != self.expected_committer {
            return Err(CommitError::CommitterMismatch);
        }
        if commit.message.len() > MAX_MESSAGE_BYTES {
            return Err(CommitError::MessageTooLarge);
        }
        if commit.message.contains('\0') {
            return Err(CommitError::InvalidMessage);
        }
        if now_unix_secs == 0 {
            return Err(CommitError::InvalidClock);
        }
        if !in_window(commit.authored_at_unix_secs, now_unix_secs) {
            return Err(CommitError::AuthorClockSkew);
        }
        if !in_window(commit.committed_at_unix_secs, now_unix_secs) {
            return Err(CommitError::CommitterClockSkew);
        }
        Ok(())
    }
}

fn in_window(timestamp: u64, now: u64) -> bool {
    timestamp != 0 && timestamp.abs_diff(now) <= MAX_CLOCK_SKEW_SECS
}

impl Identity<'_> {
    fn valid(self) -> bool {
        if self.name.len() > MAX_NAME_BYTES
            || self.email.len() > MAX_EMAIL_BYTES
            || self.name.is_empty()
            || self.name.trim() != self.name
            || self
                .name
                .chars()
                .chain(self.email.chars())
                .any(unsafe_header_char)
            || self.email.chars().any(char::is_whitespace)
        {
            return false;
        }
        matches!(self.email.split_once('@'), Some((local, domain))
            if !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
    }
}

// Reject Git delimiters, line separators and invisible or bidi controls
// in addition to the C0/C1 controls (including CR, LF and NUL).
fn unsafe_header_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '<' | '>' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use CommitError::*;
    use Protection::{ProtectedBranch, UnprotectedBranch};
    use SignatureState::*;

    const NOW: u64 = 1_700_000_000;
    const MAIN: RefPolicy<'static> = RefPolicy {
        name: "refs/heads/main",
        protection: ProtectedBranch,
        compliance_pinned: false,
    };
    const TOPIC: RefPolicy<'static> = RefPolicy {
        name: "refs/heads/topic",
        protection: UnprotectedBranch,
        compliance_pinned: false,
    };
    const AUTHOR: Identity<'static> = Identity {
        name: "李 明",
        email: "author@example.invalid",
    };
    const COMMITTER: Identity<'static> = Identity {
        name: "Renée",
        email: "committer@example.invalid",
    };
    const COMMIT: CommitMetadata<'static> = CommitMetadata {
        oid: Oid([1; 32]),
        author: AUTHOR,
        authored_at_unix_secs: NOW,
        committer: COMMITTER,
        committed_at_unix_secs: NOW,
        message: "Subject\n\nBody\n",
    };
    const VALID: SignatureState<'static> = Verified {
        commit: COMMIT.oid,
        signer_email: COMMITTER.email,
    };

    fn policy<'a>(branch: &'a RefPolicy<'a>) -> CommitPolicy<'a> {
        CommitPolicy {
            branch,
            expected_author: AUTHOR,
            expected_committer: COMMITTER,
        }
    }

    fn check(commit: &CommitMetadata<'_>) -> Result<(), CommitError> {
        policy(&MAIN).evaluate(MAIN.name, commit, VALID, NOW)
    }

    #[test]
    fn only_explicit_absence_can_pass_without_verification_on_topic() {
        for branch in [&MAIN, &TOPIC] {
            let evaluate = |state| policy(branch).evaluate(branch.name, &COMMIT, state, NOW);
            assert_eq!(evaluate(VALID), Ok(()));
            for state in [Invalid, ExpiredKey, RevokedKey, UnknownKey, Unavailable] {
                assert_eq!(evaluate(state), Err(UntrustedSignature));
            }
        }
        assert_eq!(
            policy(&MAIN).evaluate(MAIN.name, &COMMIT, Unsigned, NOW),
            Err(SignatureRequired)
        );
        assert_eq!(
            policy(&TOPIC).evaluate(TOPIC.name, &COMMIT, Unsigned, NOW),
            Ok(())
        );
    }

    #[test]
    fn branch_policy_must_match_an_exact_valid_destination() {
        assert_eq!(
            policy(&TOPIC).evaluate(MAIN.name, &COMMIT, Unsigned, NOW),
            Err(PolicyMismatch)
        );
        for name in [
            "main",
            "refs/tags/v1",
            "refs/heads/HEAD",
            "refs/heads/@",
            "refs/heads/refs/other",
            "refs/heads/a..b",
            "refs/heads/a\n",
            "refs/heads/a\u{2028}b",
        ] {
            let branch = RefPolicy { name, ..TOPIC };
            assert_eq!(
                policy(&branch).evaluate(name, &COMMIT, Unsigned, NOW),
                Err(InvalidBranch)
            );
        }
        let tag = RefPolicy {
            protection: Protection::SignedTag {
                current: None,
                verified: None,
            },
            ..MAIN
        };
        assert_eq!(
            policy(&tag).evaluate(MAIN.name, &COMMIT, VALID, NOW),
            Err(PolicyMismatch)
        );
    }

    #[test]
    fn signature_must_cover_this_object_and_belong_to_the_committer() {
        let mut commit = COMMIT;
        commit.oid = Oid([0; 32]);
        assert_eq!(check(&commit), Err(InvalidOid));
        commit.oid = Oid([2; 32]);
        assert_eq!(check(&commit), Err(WrongCommit));
        let wrong_signer = Verified {
            commit: COMMIT.oid,
            signer_email: AUTHOR.email,
        };
        assert_eq!(
            policy(&MAIN).evaluate(MAIN.name, &COMMIT, wrong_signer, NOW),
            Err(SignerMismatch)
        );
    }

    #[test]
    fn both_claimed_identities_must_match_trusted_records_even_when_unsigned() {
        for (branch, state) in [(&MAIN, VALID), (&TOPIC, Unsigned)] {
            let evaluate = |c| policy(branch).evaluate(branch.name, c, state, NOW);
            let mut author = COMMIT;
            author.author.name = COMMITTER.name;
            assert_eq!(evaluate(&author), Err(AuthorMismatch));
            let mut committer = COMMIT;
            committer.committer.email = AUTHOR.email;
            assert_eq!(evaluate(&committer), Err(CommitterMismatch));
        }
    }

    #[test]
    fn reject_header_injection_in_every_identity_field() {
        for ch in [
            '\r', '\n', '\0', '\t', '\u{1b}', '\u{7f}', '\u{85}', '\u{2028}', '\u{202e}',
            '\u{200b}', '\u{2066}', '\u{feff}', '<', '>',
        ]
        .into_iter()
        .chain('\u{2060}'..='\u{2065}')
        {
            let name = format!("A{ch}B");
            let email = format!("a{ch}b@example.invalid");
            for bad in [
                Identity {
                    name: &name,
                    ..AUTHOR
                },
                Identity {
                    email: &email,
                    ..AUTHOR
                },
            ] {
                assert_eq!(
                    check(&CommitMetadata {
                        author: bad,
                        ..COMMIT
                    }),
                    Err(InvalidAuthor)
                );
                assert_eq!(
                    check(&CommitMetadata {
                        committer: bad,
                        ..COMMIT
                    }),
                    Err(InvalidCommitter)
                );
            }
        }
        let mut commit = COMMIT;
        commit.author.name = "A\r\ncommitter B";
        assert_eq!(
            policy(&TOPIC).evaluate(TOPIC.name, &commit, Unsigned, NOW),
            Err(InvalidAuthor)
        );
    }

    #[test]
    fn bounded_nonempty_identity_fields_use_byte_lengths() {
        let name = "é".repeat(MAX_NAME_BYTES / 2);
        let email = format!("a@{}", "x".repeat(MAX_EMAIL_BYTES - 2));
        let at_limit = Identity {
            name: &name,
            email: &email,
        };
        assert!(at_limit.valid());
        for name in ["", " ", " A", "A ", &format!("{name}x")] {
            assert!(!Identity { name, ..AUTHOR }.valid());
        }
        for email in ["", "a", "@b", "a@", "a@@b", "a b@c", &format!("{email}x")] {
            assert!(!Identity { email, ..AUTHOR }.valid());
        }
    }

    #[test]
    fn message_limit_counts_bytes_including_trailing_newlines() {
        let mut message = "é".repeat(MAX_MESSAGE_BYTES / 2);
        assert_eq!(
            check(&CommitMetadata {
                message: &message,
                ..COMMIT
            }),
            Ok(())
        );
        message.push('\n');
        assert_eq!(
            check(&CommitMetadata {
                message: &message,
                ..COMMIT
            }),
            Err(MessageTooLarge)
        );
        assert_eq!(
            check(&CommitMetadata {
                message: "body\0suffix",
                ..COMMIT
            }),
            Err(InvalidMessage)
        );
    }

    #[test]
    fn skew_is_inclusive_in_both_directions_for_each_header() {
        let earliest = NOW - MAX_CLOCK_SKEW_SECS;
        let latest = NOW + MAX_CLOCK_SKEW_SECS;
        for time in [earliest, latest] {
            assert_eq!(
                check(&CommitMetadata {
                    authored_at_unix_secs: time,
                    committed_at_unix_secs: time,
                    ..COMMIT
                }),
                Ok(())
            );
        }
        for time in [0, earliest - 1, latest + 1, u64::MAX] {
            assert_eq!(
                check(&CommitMetadata {
                    authored_at_unix_secs: time,
                    ..COMMIT
                }),
                Err(AuthorClockSkew)
            );
            assert_eq!(
                check(&CommitMetadata {
                    committed_at_unix_secs: time,
                    ..COMMIT
                }),
                Err(CommitterClockSkew)
            );
        }
        assert_eq!(
            policy(&MAIN).evaluate(MAIN.name, &COMMIT, VALID, 0),
            Err(InvalidClock)
        );
        assert!(!in_window(0, 1));
        assert!(!in_window(1, u64::MAX));
    }
}
