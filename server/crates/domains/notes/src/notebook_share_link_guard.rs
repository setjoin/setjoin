//! In-memory guard for one notebook link. Serialize all uses and revocation
//! through the same instance, under the live notebook ACL lock. Supply fresh
//! server projections after Notes admission and a monotonic clock in seconds.
//! Recheck at delivery. A decision grants no access to private originals,
//! mail references or attachments. On state loss invalidate outstanding links.
#![forbid(unsafe_code)]

pub use crate::notebook_export_cap::Scope;
use crate::recovery::{Policy, Protection, Role};
use crate::section_password_lock::{PasswordVerifier, MAX_PASSWORD_BYTES};
use crate::shared_copy_acl_guard::MAX_SHARE_LINK_TTL_SECS;
use sha2::{digest::CtOutput, Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience {
    Internal,
    /// Public link. Even an editor receives only a view.
    External,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    DirectUser,
    Guest,
    Impersonation,
    Agent,
}

/// Live ACL for this verified actor and requested scope. The tenant is the
/// authenticated resource tenant. Only set link_admin for an explicit grant
/// to manage links on this notebook. Ordinary edit rights do not qualify.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub tenant_id: i64,
    pub user_id: i64,
    pub origin: Origin,
    pub link_admin: bool,
    pub membership: Option<Role>,
}

/// Independent trusted snapshot. Aggregate protection across the notebook.
/// Rotate acl_version on changes to grants, ownership or link credentials.
#[derive(Clone, Copy)]
pub struct Notebook {
    pub scope: Scope,
    pub owner: i64,
    pub acl_version: i64,
    pub protection: Protection,
    pub sensitive: bool,
    pub policy: Policy,
    pub max_ttl_secs: i64,
    pub password_required: bool,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub audience: Audience,
    pub role: Role,
    pub ttl_secs: i64,
}

/// Uniform failure for invalid input, inaccessible resources and bad secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl Access {
    fn require_direct_user(self, book: &Notebook) -> Result<(), Denied> {
        if self.origin != Origin::DirectUser
            || self.user_id <= 0
            || self.tenant_id <= 0
            || self.tenant_id != self.scope.tenant_id
            || self.scope.notebook_id == [0; 16]
            || self.scope != book.scope
            || book.owner <= 0
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn require_manager(self, book: &Notebook) -> Result<(), Denied> {
        self.require_direct_user(book)?;
        if self.user_id != book.owner && !self.link_admin {
            return Err(Denied);
        }
        Ok(())
    }
}

impl Notebook {
    fn check_policy(&self, has_password: bool) -> Result<(), Denied> {
        if self.acl_version < 0
            || self.protection != Protection::Open
            || self.sensitive
            || self.policy != Policy::Clear
            || !(1..=MAX_SHARE_LINK_TTL_SECS).contains(&self.max_ttl_secs)
            || (self.password_required && !has_password)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

struct Credentials<'a> {
    token_hash: CtOutput<Sha256>,
    password: Option<&'a (dyn PasswordVerifier + Sync)>,
}

pub struct NotebookShareLinkGuard<'a> {
    scope: Scope,
    owner: i64,
    acl_version: i64,
    audience: Audience,
    role: Role,
    issued_at: i64,
    last_seen: i64,
    expires_at: i64,
    credentials: Option<Credentials<'a>>,
}

impl<'a> NotebookShareLinkGuard<'a> {
    /// Supply a fresh, unique 32-byte server-generated random token. Bind the
    /// verifier to this link's policy-approved credential, if configured.
    /// Neither secret may be selected by an untrusted link recipient.
    pub fn issue(
        access: Access,
        book: &Notebook,
        request: Request,
        now: i64,
        token: &[u8; 32],
        password: Option<&'a (dyn PasswordVerifier + Sync)>,
    ) -> Result<Self, Denied> {
        access.require_manager(book)?;
        if now < 0 || !(1..=book.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denied);
        }
        let expires_at = now.checked_add(request.ttl_secs).ok_or(Denied)?;
        book.check_policy(password.is_some())?;
        if CtOutput::<Sha256>::new((*token).into()) == CtOutput::new([0; 32].into()) {
            return Err(Denied);
        }
        Ok(Self {
            scope: book.scope,
            owner: book.owner,
            acl_version: book.acl_version,
            audience: request.audience,
            role: match request.audience {
                Audience::External => Role::Reader,
                Audience::Internal => request.role,
            },
            issued_at: now,
            last_seen: now,
            expires_at,
            credentials: Some(Credentials {
                token_hash: CtOutput::new(Sha256::digest(token)),
                password,
            }),
        })
    }

    /// The deadline is exclusive. A tighter live ceiling counts from issuance
    /// and cannot be undone by a later policy relaxation or clock rollback.
    pub fn authorize(
        &mut self,
        access: Access,
        book: &Notebook,
        now: i64,
        token: &[u8; 32],
        password: Option<&[u8]>,
    ) -> Result<Role, Denied> {
        access.require_direct_user(book)?;
        if book.scope != self.scope
            || book.owner != self.owner
            || book.acl_version != self.acl_version
        {
            return Err(Denied);
        }
        let credentials = self.credentials.as_ref().ok_or(Denied)?;
        let ttl = self.expires_at.checked_sub(self.issued_at).ok_or(Denied)?;
        // A nonpositive ceiling closes the link at issuance. Record both
        // bounds even if another live restriction also denies this use.
        let deadline = self
            .issued_at
            .checked_add(ttl.min(book.max_ttl_secs.max(0)))
            .ok_or(Denied)?;
        self.expires_at = deadline;
        if now < self.last_seen {
            return Err(Denied);
        }
        self.last_seen = now;
        let role = match self.audience {
            Audience::Internal if access.user_id != self.owner => {
                if self.acl_version == 0 {
                    return Err(Denied);
                }
                self.role.min(access.membership.ok_or(Denied)?)
            }
            _ => self.role,
        };
        book.check_policy(credentials.password.is_some())?;
        if now >= deadline || credentials.token_hash != CtOutput::new(Sha256::digest(token)) {
            return Err(Denied);
        }
        if let Some(verifier) = credentials.password {
            let candidate = password.ok_or(Denied)?;
            if !(1..=MAX_PASSWORD_BYTES).contains(&candidate.len())
                || !verifier.verify_constant_time(candidate)
            {
                return Err(Denied);
            }
        }
        Ok(role)
    }

    /// Terminal, including for same-second retries. A new owner or current
    /// link admin can revoke even if protection now prohibits issuing links.
    pub fn revoke(&mut self, access: Access, book: &Notebook, now: i64) -> Result<(), Denied> {
        access.require_manager(book)?;
        if now < self.last_seen || book.scope != self.scope {
            return Err(Denied);
        }
        self.credentials = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        notebook_id: [1; 16],
    };
    const BOOK: Notebook = Notebook {
        scope: SCOPE,
        owner: 7,
        acl_version: 1,
        protection: Protection::Open,
        sensitive: false,
        policy: Policy::Clear,
        max_ttl_secs: 60,
        password_required: false,
    };
    const OWNER: Access = Access {
        scope: SCOPE,
        tenant_id: SCOPE.tenant_id,
        user_id: BOOK.owner,
        origin: Origin::DirectUser,
        link_admin: false,
        membership: None,
    };
    const ADMIN: Access = Access {
        user_id: 8,
        link_admin: true,
        ..OWNER
    };
    const EDITOR: Access = Access {
        user_id: 9,
        membership: Some(Role::Editor),
        ..OWNER
    };
    const PUBLIC: Request = Request {
        audience: Audience::External,
        role: Role::Editor,
        ttl_secs: 60,
    };
    const TOKEN: [u8; 32] = [0x42; 32];

    fn issue(
        access: Access,
        book: &Notebook,
        request: Request,
        now: i64,
    ) -> Result<NotebookShareLinkGuard<'static>, Denied> {
        NotebookShareLinkGuard::issue(access, book, request, now, &TOKEN, None)
    }

    #[test]
    fn only_direct_scoped_managers_can_issue_and_revoke() {
        let mut link = issue(ADMIN, &BOOK, PUBLIC, 0).unwrap();
        assert!(issue(EDITOR, &BOOK, PUBLIC, 0).is_err());
        assert_eq!(link.revoke(EDITOR, &BOOK, 60), Err(Denied));
        for actor in [
            Access {
                user_id: 0,
                ..ADMIN
            },
            Access {
                tenant_id: 2,
                ..ADMIN
            },
            Access {
                origin: Origin::Guest,
                ..OWNER
            },
            Access {
                origin: Origin::Guest,
                ..ADMIN
            },
            Access {
                origin: Origin::Impersonation,
                ..OWNER
            },
            Access {
                origin: Origin::Agent,
                ..ADMIN
            },
        ] {
            assert_eq!(issue(actor, &BOOK, PUBLIC, 0).err(), Some(Denied));
            assert_eq!(link.revoke(actor, &BOOK, 60), Err(Denied));
            assert_eq!(link.authorize(actor, &BOOK, 60, &TOKEN, None), Err(Denied));
        }
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(link.revoke(OWNER, &BOOK, 0), Ok(()));
    }

    #[test]
    fn scope_and_live_acl_are_independent_of_the_token() {
        let mut link = issue(OWNER, &BOOK, PUBLIC, 0).unwrap();
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                notebook_id: [2; 16],
                ..SCOPE
            },
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                notebook_id: [0; 16],
                ..SCOPE
            },
        ] {
            let other = Notebook { scope, ..BOOK };
            let actor = Access {
                scope,
                tenant_id: scope.tenant_id,
                ..ADMIN
            };
            assert!(issue(actor, &BOOK, PUBLIC, 0).is_err());
            assert!(issue(OWNER, &other, PUBLIC, 0).is_err());
            if scope.tenant_id == 0 || scope.notebook_id == [0; 16] {
                assert!(issue(actor, &other, PUBLIC, 0).is_err());
            }
            assert_eq!(link.authorize(actor, &other, 60, &TOKEN, None), Err(Denied));
            assert_eq!(link.revoke(actor, &other, 60), Err(Denied));
        }
        for changed in [
            Notebook { owner: 10, ..BOOK },
            Notebook {
                acl_version: 2,
                ..BOOK
            },
        ] {
            assert_eq!(
                link.authorize(OWNER, &changed, 0, &TOKEN, None),
                Err(Denied)
            );
        }
        assert_eq!(
            link.authorize(OWNER, &BOOK, 0, &TOKEN, None),
            Ok(Role::Reader)
        );
    }

    #[test]
    fn protected_notebooks_deny_publication_and_use_but_allow_revocation() {
        for book in [
            Notebook {
                protection: Protection::Locked,
                ..BOOK
            },
            Notebook {
                protection: Protection::UnlockedFor(BOOK.owner),
                ..BOOK
            },
            Notebook {
                sensitive: true,
                ..BOOK
            },
            Notebook {
                policy: Policy::LegalHold,
                ..BOOK
            },
            Notebook {
                policy: Policy::Retention,
                ..BOOK
            },
        ] {
            for actor in [OWNER, ADMIN] {
                assert!(issue(actor, &book, PUBLIC, 0).is_err());
                let mut link = issue(actor, &BOOK, PUBLIC, 0).unwrap();
                assert_eq!(link.authorize(actor, &book, 1, &TOKEN, None), Err(Denied));
                assert_eq!(link.revoke(actor, &book, 1), Ok(()));
                assert_eq!(link.authorize(actor, &BOOK, 1, &TOKEN, None), Err(Denied));
            }
        }
    }

    #[test]
    fn initial_acl_cannot_authorize_an_internal_link_member() {
        let book = Notebook {
            acl_version: 0,
            ..BOOK
        };
        let internal = Request {
            audience: Audience::Internal,
            ..PUBLIC
        };
        let mut link = issue(OWNER, &book, internal, 0).unwrap();
        assert_eq!(link.authorize(EDITOR, &book, 0, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(OWNER, &book, 0, &TOKEN, None),
            Ok(Role::Editor)
        );
    }

    #[test]
    fn external_is_view_only_and_internal_never_amplifies_membership() {
        let mut public = issue(OWNER, &BOOK, PUBLIC, 0).unwrap();
        let internal = Request {
            audience: Audience::Internal,
            ..PUBLIC
        };
        let mut link = issue(OWNER, &BOOK, internal, 0).unwrap();
        let reader = Access {
            membership: Some(Role::Reader),
            ..EDITOR
        };
        for actor in [OWNER, ADMIN, EDITOR, reader] {
            assert_eq!(
                public.authorize(actor, &BOOK, 0, &TOKEN, None),
                Ok(Role::Reader)
            );
        }
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &TOKEN, None),
            Ok(Role::Editor)
        );
        assert_eq!(
            link.authorize(reader, &BOOK, 0, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(link.authorize(ADMIN, &BOOK, 0, &TOKEN, None), Err(Denied));
        let read_only = Request {
            role: Role::Reader,
            ..internal
        };
        let mut link = issue(OWNER, &BOOK, read_only, 0).unwrap();
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &TOKEN, None),
            Ok(Role::Reader)
        );
    }

    #[test]
    fn ttl_and_clock_are_bounded_including_at_epoch_and_integer_limit() {
        for ttl_secs in [i64::MIN, -1, 0, 61, i64::MAX] {
            assert!(issue(OWNER, &BOOK, Request { ttl_secs, ..PUBLIC }, 0).is_err());
        }
        for max_ttl_secs in [-1, 0, MAX_SHARE_LINK_TTL_SECS + 1] {
            let book = Notebook {
                max_ttl_secs,
                ..BOOK
            };
            assert!(issue(OWNER, &book, PUBLIC, 0).is_err());
        }
        let max = Notebook {
            max_ttl_secs: MAX_SHARE_LINK_TTL_SECS,
            ..BOOK
        };
        let request = Request {
            ttl_secs: MAX_SHARE_LINK_TTL_SECS,
            ..PUBLIC
        };
        assert!(issue(OWNER, &max, request, 0).is_ok());
        for now in [i64::MIN, -1, i64::MAX] {
            assert!(issue(OWNER, &BOOK, PUBLIC, now).is_err());
        }
        let now = i64::MAX - 1;
        let mut link = issue(
            OWNER,
            &BOOK,
            Request {
                ttl_secs: 1,
                ..PUBLIC
            },
            now,
        )
        .unwrap();
        assert_eq!(
            link.authorize(OWNER, &BOOK, now, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(
            link.authorize(OWNER, &BOOK, i64::MAX, &TOKEN, None),
            Err(Denied)
        );
    }

    #[test]
    fn deadline_never_slides_or_reopens() {
        let mut link = issue(OWNER, &BOOK, PUBLIC, 10).unwrap();
        let tighter = Notebook {
            max_ttl_secs: 5,
            ..BOOK
        };
        assert_eq!(link.authorize(OWNER, &BOOK, -1, &TOKEN, None), Err(Denied));
        assert_eq!(link.authorize(OWNER, &BOOK, 9, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(OWNER, &tighter, 13, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(link.authorize(OWNER, &BOOK, 12, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(OWNER, &BOOK, 14, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(link.authorize(OWNER, &BOOK, 15, &TOKEN, None), Err(Denied));
        assert_eq!(link.authorize(OWNER, &BOOK, 14, &TOKEN, None), Err(Denied));
    }

    #[test]
    fn clock_rollback_still_records_a_tighter_deadline() -> Result<(), Denied> {
        let mut link = issue(OWNER, &BOOK, PUBLIC, 10)?;
        let tighter = Notebook {
            max_ttl_secs: 5,
            ..BOOK
        };
        assert_eq!(
            link.authorize(OWNER, &BOOK, 13, &TOKEN, None)?,
            Role::Reader
        );
        assert_eq!(
            link.authorize(OWNER, &tighter, 12, &TOKEN, None),
            Err(Denied)
        );
        assert_eq!(link.authorize(OWNER, &BOOK, 12, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(OWNER, &BOOK, 14, &TOKEN, None)?,
            Role::Reader
        );
        assert_eq!(link.authorize(OWNER, &BOOK, 15, &TOKEN, None), Err(Denied));
        Ok(())
    }

    #[test]
    fn a_policy_denial_still_observes_time_and_a_lower_ceiling() {
        let mut link = issue(OWNER, &BOOK, PUBLIC, 0).unwrap();
        let locked = Notebook {
            protection: Protection::Locked,
            max_ttl_secs: 5,
            ..BOOK
        };
        assert_eq!(link.authorize(OWNER, &locked, 3, &TOKEN, None), Err(Denied));
        assert_eq!(link.authorize(OWNER, &BOOK, 2, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(OWNER, &BOOK, 4, &TOKEN, None),
            Ok(Role::Reader)
        );
        assert_eq!(link.authorize(OWNER, &BOOK, 5, &TOKEN, None), Err(Denied));
    }

    #[test]
    fn missing_membership_still_records_the_internal_link_deadline() {
        let internal = Request {
            audience: Audience::Internal,
            ..PUBLIC
        };
        let mut link = issue(OWNER, &BOOK, internal, 10).unwrap();
        let tighter = Notebook {
            max_ttl_secs: 5,
            ..BOOK
        };
        assert_eq!(
            link.authorize(ADMIN, &tighter, 13, &TOKEN, None),
            Err(Denied)
        );
        assert_eq!(link.authorize(EDITOR, &BOOK, 12, &TOKEN, None), Err(Denied));
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 14, &TOKEN, None),
            Ok(Role::Editor)
        );
        assert_eq!(link.authorize(EDITOR, &BOOK, 15, &TOKEN, None), Err(Denied));
    }

    struct Verifier(AtomicUsize);

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, candidate: &[u8]) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            CtOutput::<Sha256>::new(Sha256::digest(candidate))
                == CtOutput::new(Sha256::digest(b"fixture"))
        }
    }

    #[test]
    fn credential_policy_is_live_and_never_bypasses_an_enrolled_password() {
        let required = Notebook {
            password_required: true,
            ..BOOK
        };
        assert!(issue(OWNER, &required, PUBLIC, 0).is_err());
        let mut plain = issue(OWNER, &BOOK, PUBLIC, 0).unwrap();
        assert_eq!(
            plain.authorize(OWNER, &required, 0, &TOKEN, Some(b"fixture")),
            Err(Denied)
        );

        let verifier = Verifier(AtomicUsize::new(0));
        let mut link =
            NotebookShareLinkGuard::issue(OWNER, &required, PUBLIC, 0, &TOKEN, Some(&verifier))
                .unwrap();
        for candidate in [None, Some(&b""[..]), Some(&[1; MAX_PASSWORD_BYTES + 1][..])] {
            assert_eq!(
                link.authorize(EDITOR, &BOOK, 0, &TOKEN, candidate),
                Err(Denied)
            );
        }
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &[1; 32], Some(b"fixture")),
            Err(Denied)
        );
        assert_eq!(verifier.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &TOKEN, Some(b"wrong")),
            Err(Denied)
        );
        assert_eq!(
            link.authorize(EDITOR, &required, 0, &TOKEN, Some(b"fixture")),
            Ok(Role::Reader)
        );
        assert_eq!(verifier.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn revocation_is_immediate_idempotent_and_errors_are_opaque() {
        assert!(NotebookShareLinkGuard::issue(OWNER, &BOOK, PUBLIC, 0, &[0; 32], None).is_err());
        let mut link = issue(OWNER, &BOOK, PUBLIC, 0).unwrap();
        assert_eq!(link.revoke(ADMIN, &BOOK, -1), Err(Denied));
        for index in [0, 31] {
            let mut wrong = TOKEN;
            wrong[index] ^= 1;
            let err = link.authorize(EDITOR, &BOOK, 0, &wrong, None).unwrap_err();
            assert_eq!(format!("{err:?}"), "Denied");
        }
        assert_eq!(
            link.authorize(EDITOR, &BOOK, 0, &TOKEN, None),
            Ok(Role::Reader)
        );
        for actor in [ADMIN, OWNER] {
            assert_eq!(link.revoke(actor, &BOOK, 0), Ok(()));
            assert_eq!(link.authorize(EDITOR, &BOOK, 0, &TOKEN, None), Err(Denied));
        }
        assert_eq!(link.authorize(OWNER, &BOOK, 1, &TOKEN, None), Err(Denied));
    }
}
