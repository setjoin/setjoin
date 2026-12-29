//! U14 Stage A (#1022). Check one protected send or one decrypted view.
//! The adapter supplies independent live grants and authenticated provider
//! results, never claims from headers or request fields. No CMS, RMS or I/O.
//! On any denial stop sending or keep the received ciphertext opaque.
#![forbid(unsafe_code)]

use crate::exchange_smime_facade::{
    self as facade, Action, Encryption, OmeRights, Policy, Submission,
};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use std::num::NonZeroU32;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub mailbox: MailboxId,
    pub generation: Generation,
    pub message: MessageId,
    /// Digest of the immutable draft including attachments and resolved envelope,
    /// or of the exact received ciphertext.
    pub input_sha256: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Preview,
    Body,
    Attachment(NonZeroU32),
    /// Unprotected copy of the entire message.
    Export,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Encrypt(Action),
    Decrypt(View),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub method: Encryption,
    pub operation: Operation,
}

/// Bind provider evidence to the same authorization and key or licence revision.
/// Rotate the revision on replacement or invalidation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub plan: Plan,
    pub credential_revision: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    Unsupported,
    Missing,
    Revoked,
    /// Intersection of grant, key or licence, and status freshness in Unix seconds.
    Current {
        valid_from: i64,
        expires_at: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub status: Status,
}

/// Supply only for verified encryption of the complete envelope or successful
/// authenticated decryption of the requested view. Record the actual method
/// and provider-confirmed rights independently of the requested plan.
#[derive(Clone, Copy)]
pub struct VerifiedOutput {
    pub binding: Binding,
    pub output_sha256: Digest,
}

pub enum Intent<'a> {
    Send {
        selected: Option<Encryption>,
        policy: Policy,
        submission: &'a Submission<'a>,
    },
    Read {
        /// Trusted classification. Unknown ciphertext has no method.
        detected: Option<Encryption>,
        view: View,
    },
}

pub struct Request<'a> {
    scope: Scope,
    intent: Intent<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Unauthorized,
    Unsupported,
    Plaintext,
    MethodMismatch,
    MissingCredential,
    Revoked,
    InvalidTime,
    NotYetValid,
    Expired,
    Submission(facade::Denial),
    UnverifiedOutput,
}

impl Scope {
    fn validate(&self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.generation == Generation(0)
            || self.input_sha256 == Digest([0; 32])
        {
            return Err(Denial::InvalidScope);
        }
        Ok(())
    }
}

fn check_authority(authority: &MailboxAuthority, intent: &Intent<'_>) -> Result<(), Denial> {
    let allowed = match intent {
        Intent::Send { .. } => authority.can_submit(),
        Intent::Read { .. } => authority.can_read(),
    };
    if !allowed {
        return Err(Denial::Unauthorized);
    }
    Ok(())
}

impl<'a> Request<'a> {
    /// Resolve the message and its immutable input in the authenticated mailbox.
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        message: MessageId,
        input_sha256: Digest,
        intent: Intent<'a>,
    ) -> Result<Self, Denial> {
        if user.user() != mailbox.actor()
            || user.generation() != mailbox.generation()
            || user.is_guest()
            || user.impersonator().is_some()
            || mailbox.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.agent_grant_id().is_some()
        {
            return Err(Denial::Unauthorized);
        }
        let scope = Scope {
            tenant_id: user.domain_id().ok_or(Denial::InvalidScope)?,
            actor: user.user(),
            mailbox: mailbox.mailbox(),
            generation: user.generation(),
            message,
            input_sha256,
        };
        Self::from_scope(scope, mailbox.authority(), intent)
    }

    fn from_scope(
        scope: Scope,
        authority: &MailboxAuthority,
        intent: Intent<'a>,
    ) -> Result<Self, Denial> {
        check_authority(authority, &intent)?;
        scope.validate()?;
        Ok(Self { scope, intent })
    }

    /// Availability only. This cannot authorize delivery or content release.
    pub fn plan(&self, grant: Option<&Grant>, now: i64) -> Result<Plan, Denial> {
        self.check(grant, now).map(|binding| binding.plan)
    }

    fn check(&self, grant: Option<&Grant>, now: i64) -> Result<Binding, Denial> {
        let grant = grant.ok_or(Denial::Unauthorized)?;
        self.scope.validate()?;
        if grant.binding.credential_revision == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if grant.binding.scope != self.scope {
            return Err(Denial::Unauthorized);
        }

        let (method, operation) = match &self.intent {
            Intent::Send {
                selected,
                submission,
                ..
            } => (*selected, Operation::Encrypt(submission.action)),
            Intent::Read { detected, view } => (*detected, Operation::Decrypt(*view)),
        };
        let method = method.ok_or(Denial::Unsupported)?;
        if method == Encryption::Plaintext {
            return Err(Denial::Plaintext);
        }
        if method != grant.binding.plan.method {
            return Err(Denial::MethodMismatch);
        }
        if operation != grant.binding.plan.operation
            || (method == Encryption::Ome(OmeRights::DoNotForward)
                && operation == Operation::Decrypt(View::Export))
        {
            return Err(Denial::Unauthorized);
        }
        grant.status.check(now)?;
        if let Intent::Send {
            policy, submission, ..
        } = &self.intent
        {
            if submission.encryption != method {
                return Err(Denial::MethodMismatch);
            }
            facade::evaluate(*policy, submission, now)
                .decision
                .map_err(Denial::Submission)?;
        }
        Ok(grant.binding)
    }

    /// Re-run preflight with fresh authority immediately before releasing the
    /// exact candidate. Missing or failed provider operations supply no proof.
    pub fn verify(
        &self,
        grant: Option<&Grant>,
        now: i64,
        proof: Option<&VerifiedOutput>,
        candidate_sha256: Digest,
    ) -> Result<(), Denial> {
        let binding = self.check(grant, now)?;
        let proof = proof.ok_or(Denial::UnverifiedOutput)?;
        if proof.binding != binding
            || candidate_sha256 == Digest([0; 32])
            || candidate_sha256 == self.scope.input_sha256
            || candidate_sha256 != proof.output_sha256
        {
            return Err(Denial::UnverifiedOutput);
        }
        Ok(())
    }
}

impl Status {
    fn check(self, now: i64) -> Result<(), Denial> {
        let (start, end) = match self {
            Self::Unsupported => return Err(Denial::Unsupported),
            Self::Missing => return Err(Denial::MissingCredential),
            Self::Revoked => return Err(Denial::Revoked),
            Self::Current {
                valid_from,
                expires_at,
            } => (valid_from, expires_at),
        };
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || start < 0
            || end > MAX_UNIX_SECONDS
            || start >= end
        {
            return Err(Denial::InvalidTime);
        }
        if now < start {
            return Err(Denial::NotYetValid);
        }
        if now >= end {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use facade::{
        tests::{leaf, resolved},
        CertificateError, EncryptionPolicy, Mailbox,
    };
    use setjoin_authz::principals::DelegatePermission as Permission;
    use setjoin_contracts::ids::InvalidId;

    const NOW: i64 = 1_900_000_000;
    const END: i64 = 1_900_000_010;
    const OUTPUT: Digest = Digest([9; 32]);
    const METHODS: [Encryption; 3] = [
        Encryption::Smime,
        Encryption::Ome(OmeRights::EncryptOnly),
        Encryption::Ome(OmeRights::DoNotForward),
    ];
    const NO_CERT: Mailbox<'static> = Mailbox {
        address: "second@example.test",
        certificate: None,
    };

    fn scope() -> Result<Scope, InvalidId> {
        Ok(Scope {
            tenant_id: 1,
            actor: ActorId::new(2)?,
            mailbox: MailboxId::new(3)?,
            generation: Generation(4),
            message: MessageId::new(5)?,
            input_sha256: Digest([6; 32]),
        })
    }

    fn grant(scope: Scope, method: Encryption, operation: Operation) -> Grant {
        Grant {
            binding: Binding {
                scope,
                plan: Plan { method, operation },
                credential_revision: Generation(7),
            },
            status: Status::Current {
                valid_from: NOW,
                expires_at: END,
            },
        }
    }

    fn proof(grant: Grant) -> VerifiedOutput {
        VerifiedOutput {
            binding: grant.binding,
            output_sha256: OUTPUT,
        }
    }

    fn send<'a>(scope: Scope, selected: Encryption, submission: &'a Submission<'a>) -> Request<'a> {
        Request {
            scope,
            intent: Intent::Send {
                selected: Some(selected),
                policy: Policy {
                    encryption: EncryptionPolicy::Optional,
                    require_signature: false,
                },
                submission,
            },
        }
    }

    pub(crate) fn read(scope: Scope, detected: Option<Encryption>, view: View) -> Request<'static> {
        Request {
            scope,
            intent: Intent::Read { detected, view },
        }
    }

    fn check_lifecycle(request: &Request<'_>, grant: Grant) {
        let verified = proof(grant);
        let release = |live: &Grant, now| request.verify(Some(live), now, Some(&verified), OUTPUT);
        assert_eq!(request.plan(Some(&grant), NOW), Ok(grant.binding.plan));
        assert_eq!(release(&grant, NOW), Ok(()));
        assert_eq!(release(&grant, NOW - 1), Err(Denial::NotYetValid));
        assert_eq!(release(&grant, END), Err(Denial::Expired));
        assert_eq!(
            request.verify(None, NOW, Some(&verified), OUTPUT),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            request.verify(Some(&grant), NOW, None, OUTPUT),
            Err(Denial::UnverifiedOutput)
        );
        for (status, reason) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Missing, Denial::MissingCredential),
            (Status::Unsupported, Denial::Unsupported),
        ] {
            assert_eq!(release(&Grant { status, ..grant }, NOW), Err(reason));
        }
        let mut rotated = grant;
        rotated.binding.credential_revision = Generation(8);
        assert_eq!(release(&rotated, NOW), Err(Denial::UnverifiedOutput));
    }

    #[test]
    fn construction_requires_mailbox_authority_for_each_intent() -> Result<(), InvalidId> {
        let scope = scope()?;
        let method = Encryption::Ome(OmeRights::EncryptOnly);
        let submission = Submission {
            action: Action::Send,
            encryption: method,
            confirmed_rights: Some(OmeRights::EncryptOnly),
            signer: None,
            recipients: &[NO_CERT],
        };
        let delegated = |permission| MailboxAuthority::Delegated([permission].into());
        let read_and_send_as =
            MailboxAuthority::Delegated([Permission::Read, Permission::SendAs].into());
        let full_access_and_send_on_behalf =
            MailboxAuthority::Delegated([Permission::FullAccess, Permission::SendOnBehalf].into());
        let empty = MailboxAuthority::Delegated(Default::default());
        let denied = Err(Denial::Unauthorized);
        for (authority, expected_send, expected_read) in [
            (MailboxAuthority::Owner, Ok(()), Ok(())),
            (empty, denied, denied),
            (delegated(Permission::Read), denied, Ok(())),
            (delegated(Permission::ManageCalendar), denied, denied),
            // authz/DOX.md (V025, #419) separates submission from content access.
            // Delegates need Read or FullAccess to open a protected body.
            (delegated(Permission::SendAs), Ok(()), denied),
            (delegated(Permission::SendOnBehalf), Ok(()), denied),
            (delegated(Permission::FullAccess), denied, Ok(())),
            (read_and_send_as, Ok(()), Ok(())),
            (full_access_and_send_on_behalf, Ok(()), Ok(())),
        ] {
            let admit = |intent| Request::from_scope(scope, &authority, intent).map(|_| ());
            assert_eq!(
                admit(send(scope, method, &submission).intent),
                expected_send,
                "send with {authority:?}"
            );
            assert_eq!(
                admit(read(scope, Some(method), View::Body).intent),
                expected_read,
                "read with {authority:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn each_method_requires_live_send_authority_and_verified_ciphertext() -> Result<(), InvalidId> {
        let scope = scope()?;
        let der = leaf();
        for method in METHODS {
            let (recipient, confirmed_rights) = match method {
                Encryption::Ome(rights) => (NO_CERT, Some(rights)),
                _ => (resolved(&der), None),
            };
            let submission = Submission {
                action: Action::Send,
                encryption: method,
                confirmed_rights,
                signer: None,
                recipients: &[recipient],
            };
            let grant = grant(scope, method, Operation::Encrypt(Action::Send));
            let request = send(scope, method, &submission);
            check_lifecycle(&request, grant);
            let mut wrong = proof(grant);
            for actual in [
                Encryption::Plaintext,
                Encryption::Smime,
                Encryption::Ome(OmeRights::EncryptOnly),
            ] {
                if actual != method {
                    wrong.binding.plan.method = actual;
                    assert_eq!(
                        request.verify(Some(&grant), NOW, Some(&wrong), OUTPUT),
                        Err(Denial::UnverifiedOutput)
                    );
                }
            }
            let fallback = Submission {
                encryption: Encryption::Plaintext,
                ..submission
            };
            assert_eq!(
                send(scope, method, &fallback).plan(Some(&grant), NOW),
                Err(Denial::MethodMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn one_unresolved_recipient_or_unconfirmed_rights_blocks_sending() -> Result<(), InvalidId> {
        let scope = scope()?;
        let der = leaf();
        let mut submission = Submission {
            action: Action::Send,
            encryption: Encryption::Smime,
            confirmed_rights: None,
            signer: None,
            recipients: &[resolved(&der), NO_CERT],
        };
        let plan = |submission: &Submission<'_>| {
            let method = submission.encryption;
            let grant = grant(scope, method, Operation::Encrypt(Action::Send));
            send(scope, method, submission).plan(Some(&grant), NOW)
        };
        assert_eq!(
            plan(&submission),
            Err(Denial::Submission(facade::Denial::Recipient(
                CertificateError::Missing
            )))
        );
        submission.encryption = Encryption::Ome(OmeRights::EncryptOnly);
        assert_eq!(
            plan(&submission),
            Err(Denial::Submission(facade::Denial::RightsUnconfirmed))
        );
        submission.encryption = Encryption::Plaintext;
        assert_eq!(plan(&submission), Err(Denial::Plaintext));
        Ok(())
    }

    #[test]
    fn each_method_rechecks_decryption_and_each_view_is_independent() -> Result<(), InvalidId> {
        let scope = scope()?;
        let views = [
            View::Preview,
            View::Body,
            View::Attachment(NonZeroU32::MIN),
            View::Attachment(NonZeroU32::MAX),
            View::Export,
        ];
        for method in METHODS {
            for allowed in views {
                let grant = grant(scope, method, Operation::Decrypt(allowed));
                for requested in views {
                    let request = read(scope, Some(method), requested);
                    if requested == allowed
                        && !(requested == View::Export
                            && method == Encryption::Ome(OmeRights::DoNotForward))
                    {
                        check_lifecycle(&request, grant);
                    } else {
                        assert_eq!(request.plan(Some(&grant), NOW), Err(Denial::Unauthorized));
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn unknown_plaintext_and_substituted_methods_never_open() -> Result<(), InvalidId> {
        let scope = scope()?;
        let operation = Operation::Decrypt(View::Preview);
        for method in METHODS {
            let grant = grant(scope, method, operation);
            let plan = |detected| read(scope, detected, View::Preview).plan(Some(&grant), NOW);
            assert_eq!(plan(None), Err(Denial::Unsupported));
            assert_eq!(plan(Some(Encryption::Plaintext)), Err(Denial::Plaintext));
            for other in METHODS {
                if other != method {
                    assert_eq!(plan(Some(other)), Err(Denial::MethodMismatch));
                    let mut wrong = proof(grant);
                    wrong.binding.plan.method = other;
                    let request = read(scope, Some(method), View::Preview);
                    assert_eq!(
                        request.verify(Some(&grant), NOW, Some(&wrong), OUTPUT),
                        Err(Denial::UnverifiedOutput)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn grants_and_results_cannot_cross_scope_or_operation() -> Result<(), InvalidId> {
        let scope = scope()?;
        let method = Encryption::Smime;
        let request = read(scope, Some(method), View::Body);
        let live = grant(scope, method, Operation::Decrypt(View::Body));
        for other in [
            Scope {
                tenant_id: 8,
                ..scope
            },
            Scope {
                actor: ActorId::new(8)?,
                ..scope
            },
            Scope {
                mailbox: MailboxId::new(8)?,
                ..scope
            },
            Scope {
                generation: Generation(8),
                ..scope
            },
            Scope {
                message: MessageId::new(8)?,
                ..scope
            },
            Scope {
                input_sha256: Digest([8; 32]),
                ..scope
            },
        ] {
            let foreign = grant(other, method, Operation::Decrypt(View::Body));
            assert_eq!(request.plan(Some(&foreign), NOW), Err(Denial::Unauthorized));
            assert_eq!(
                request.verify(Some(&live), NOW, Some(&proof(foreign)), OUTPUT),
                Err(Denial::UnverifiedOutput)
            );
        }
        for operation in [
            Operation::Encrypt(Action::Send),
            Operation::Decrypt(View::Preview),
        ] {
            let wrong = grant(scope, method, operation);
            assert_eq!(request.plan(Some(&wrong), NOW), Err(Denial::Unauthorized));
            assert_eq!(
                request.verify(Some(&live), NOW, Some(&proof(wrong)), OUTPUT),
                Err(Denial::UnverifiedOutput)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_scope_clock_and_output_fail_closed() -> Result<(), InvalidId> {
        let scope = scope()?;
        let method = Encryption::Smime;
        let operation = Operation::Decrypt(View::Body);
        for invalid in [
            Scope {
                tenant_id: -1,
                ..scope
            },
            Scope {
                tenant_id: 0,
                ..scope
            },
            Scope {
                generation: Generation(0),
                ..scope
            },
            Scope {
                input_sha256: Digest([0; 32]),
                ..scope
            },
        ] {
            let request = read(invalid, Some(method), View::Body);
            assert_eq!(
                request.plan(Some(&grant(invalid, method, operation)), NOW),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                Request::from_scope(invalid, &MailboxAuthority::Owner, request.intent).err(),
                Some(Denial::InvalidScope)
            );
        }
        let request = read(scope, Some(method), View::Body);
        let live = grant(scope, method, operation);
        let mut invalid = live;
        invalid.binding.credential_revision = Generation(0);
        assert_eq!(request.plan(Some(&invalid), NOW), Err(Denial::InvalidScope));
        for now in [-1, i64::MAX] {
            assert_eq!(request.plan(Some(&live), now), Err(Denial::InvalidTime));
        }
        for (valid_from, expires_at) in [(-1, END), (END, END), (END, NOW), (NOW, i64::MAX)] {
            let invalid = Grant {
                status: Status::Current {
                    valid_from,
                    expires_at,
                },
                ..live
            };
            assert_eq!(request.plan(Some(&invalid), NOW), Err(Denial::InvalidTime));
        }
        for (candidate, reported) in [
            (Digest([0; 32]), Digest([0; 32])),
            (scope.input_sha256, scope.input_sha256),
            (Digest([10; 32]), OUTPUT),
        ] {
            let verified = VerifiedOutput {
                output_sha256: reported,
                ..proof(live)
            };
            assert_eq!(
                request.verify(Some(&live), NOW, Some(&verified), candidate),
                Err(Denial::UnverifiedOutput)
            );
        }
        Ok(())
    }
}
