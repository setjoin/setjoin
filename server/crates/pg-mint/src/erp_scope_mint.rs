//! In-process ERP scope tokens for authz. All timestamps are UTC Unix seconds.
//! Authz supplies live, verified grants. The transaction must still enforce
//! CompanyTx or the audited read-only consolidation reducer and live revocation.

use crate::MintAuthority;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subject {
    pub tenant_id: i64,
    pub user_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompanyAccess {
    ReadOnly,
    ReadWrite,
}

/// Effective permissions for one active company. Consolidation alone confers
/// no ordinary company access. Authz resolves the operation-specific roles.
#[derive(Clone, Copy, Debug)]
pub struct CompanyGrant {
    pub subject: Subject,
    pub company_id: i64,
    pub access: Option<CompanyAccess>,
    pub group_consolidation_readonly: bool,
}

/// Trusted session state. For consolidation, include every active company
/// in the enabled tenant, even when the actor has no grant there (V030).
pub struct Authorization<'a> {
    pub subject: Subject,
    pub expires_at_utc: i64,
    pub active_companies: &'a [CompanyGrant],
}

/// Requested claims are untrusted. Identity fields must match the session.
pub struct ScopeClaims<'a> {
    pub subject: Subject,
    pub company_ids: &'a [i64],
    pub write: bool,
    pub consolidated: bool,
    pub ttl_seconds: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ScopeError {
    InvalidSubject,
    SubjectMismatch,
    InvalidLifetime,
    EmptyScope,
    InvalidCompany,
    DuplicateCompany,
    MultipleCompanies,
    ConsolidatedWrite,
    AccessDenied,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSubject => "tenant and user IDs must be positive",
            Self::SubjectMismatch => "ERP scope subject differs from the session",
            Self::InvalidLifetime => "invalid ERP scope lifetime",
            Self::EmptyScope => "ERP scope requires at least one company",
            Self::InvalidCompany => "company IDs must be positive",
            Self::DuplicateCompany => "duplicate company in ERP scope",
            Self::MultipleCompanies => "company access requires exactly one company",
            Self::ConsolidatedWrite => "consolidation is read-only",
            Self::AccessDenied => "ERP scope denied",
        })
    }
}

impl std::error::Error for ScopeError {}

/// A consolidated scope stays distinct even for a single active company.
#[derive(Debug, Eq, PartialEq)]
pub enum Scope {
    Company {
        company_id: i64,
        access: CompanyAccess,
    },
    ConsolidatedReadOnly {
        /// Strictly increasing, with no duplicates.
        company_ids: Vec<i64>,
    },
}

/// Only [`mint`] can issue a token. Require the token at the point of use.
#[derive(Debug, Eq, PartialEq)]
pub struct ScopeToken {
    subject: Subject,
    scope: Scope,
    issued_at_utc: i64,
    expires_at_utc: i64,
}

impl ScopeToken {
    pub fn subject(&self) -> Subject {
        self.subject
    }

    pub fn issued_at_utc(&self) -> i64 {
        self.issued_at_utc
    }

    pub fn expires_at_utc(&self) -> i64 {
        self.expires_at_utc
    }

    /// The issue instant is inclusive and expiry is exclusive.
    pub fn scope_at(&self, now_utc: i64) -> Option<&Scope> {
        (self.issued_at_utc..self.expires_at_utc)
            .contains(&now_utc)
            .then_some(&self.scope)
    }
}

/// Validate every claim against the authenticated snapshot before issuance.
/// Never narrow a denied request to a smaller set or a shorter lifetime.
pub fn mint(
    _authority: MintAuthority,
    auth: &Authorization<'_>,
    claims: &ScopeClaims<'_>,
    now_utc: i64,
) -> Result<ScopeToken, ScopeError> {
    if auth.subject.tenant_id <= 0 || auth.subject.user_id <= 0 {
        return Err(ScopeError::InvalidSubject);
    }
    if claims.subject != auth.subject {
        return Err(ScopeError::SubjectMismatch);
    }
    let expires_at_utc = now_utc
        .checked_add(claims.ttl_seconds)
        .filter(|&end| now_utc >= 0 && end > now_utc && end <= auth.expires_at_utc)
        .ok_or(ScopeError::InvalidLifetime)?;
    let scope = validate_scope(auth, claims)?;
    Ok(ScopeToken {
        subject: auth.subject,
        scope,
        issued_at_utc: now_utc,
        expires_at_utc,
    })
}

fn validate_scope(auth: &Authorization<'_>, claims: &ScopeClaims<'_>) -> Result<Scope, ScopeError> {
    if claims.consolidated && claims.write {
        return Err(ScopeError::ConsolidatedWrite);
    }
    if claims.company_ids.is_empty() || auth.active_companies.is_empty() {
        return Err(ScopeError::EmptyScope);
    }
    let mut grants = BTreeMap::new();
    for grant in auth.active_companies {
        if grant.subject != auth.subject {
            return Err(ScopeError::SubjectMismatch);
        }
        if grant.company_id <= 0 {
            return Err(ScopeError::InvalidCompany);
        }
        if grants.insert(grant.company_id, grant).is_some() {
            return Err(ScopeError::DuplicateCompany);
        }
    }

    if claims.consolidated {
        // Bound the allocation by the trusted snapshot before copying claims.
        if claims.company_ids.len() != grants.len() {
            return Err(ScopeError::AccessDenied);
        }
        if claims.company_ids.iter().any(|&id| id <= 0) {
            return Err(ScopeError::InvalidCompany);
        }
        let mut company_ids = claims.company_ids.to_vec();
        company_ids.sort_unstable();
        if company_ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ScopeError::DuplicateCompany);
        }
        if !grants.keys().eq(company_ids.iter())
            || !grants
                .values()
                .all(|grant| grant.group_consolidation_readonly)
        {
            return Err(ScopeError::AccessDenied);
        }
        return Ok(Scope::ConsolidatedReadOnly { company_ids });
    }

    let &[company_id] = claims.company_ids else {
        return Err(ScopeError::MultipleCompanies);
    };
    if company_id <= 0 {
        return Err(ScopeError::InvalidCompany);
    }
    let granted = grants
        .get(&company_id)
        .and_then(|grant| grant.access)
        .ok_or(ScopeError::AccessDenied)?;
    let access = match (claims.write, granted) {
        (false, _) => CompanyAccess::ReadOnly,
        (true, CompanyAccess::ReadWrite) => CompanyAccess::ReadWrite,
        (true, CompanyAccess::ReadOnly) => return Err(ScopeError::AccessDenied),
    };
    Ok(Scope::Company { company_id, access })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AUTHORITY;

    const NOW: i64 = 1_800_000_000;
    const ACTOR: Subject = Subject {
        tenant_id: 7,
        user_id: 42,
    };
    const A: CompanyGrant = CompanyGrant {
        subject: ACTOR,
        company_id: 1,
        access: Some(CompanyAccess::ReadWrite),
        group_consolidation_readonly: true,
    };
    const B: CompanyGrant = CompanyGrant {
        company_id: 2,
        access: Some(CompanyAccess::ReadOnly),
        ..A
    };
    const AUTH: Authorization<'static> = Authorization {
        subject: ACTOR,
        expires_at_utc: NOW + 60,
        active_companies: &[A, B],
    };
    const READ: ScopeClaims<'static> = ScopeClaims {
        subject: ACTOR,
        company_ids: &[1],
        write: false,
        consolidated: false,
        ttl_seconds: 60,
    };
    const GROUP: ScopeClaims<'static> = ScopeClaims {
        company_ids: &[2, 1],
        consolidated: true,
        ..READ
    };

    #[track_caller]
    fn assert_rejected(auth: &Authorization<'_>, claims: &ScopeClaims<'_>, error: ScopeError) {
        assert_eq!(mint(AUTHORITY, auth, claims, NOW), Err(error));
    }

    #[test]
    fn company_tokens_grant_only_the_requested_access() -> Result<(), ScopeError> {
        for (company_id, write, access) in [
            (1, false, CompanyAccess::ReadOnly),
            (1, true, CompanyAccess::ReadWrite),
            (2, false, CompanyAccess::ReadOnly),
        ] {
            let claims = ScopeClaims {
                company_ids: &[company_id],
                write,
                ..READ
            };
            let token = mint(AUTHORITY, &AUTH, &claims, NOW)?;
            assert_eq!(token.subject(), ACTOR);
            assert_eq!(
                token.scope_at(NOW),
                Some(&Scope::Company { company_id, access })
            );
        }
        Ok(())
    }

    #[test]
    fn one_company_cannot_lend_its_access_to_another() {
        for (company_id, write) in [(2, true), (3, false), (3, true)] {
            let claims = ScopeClaims {
                company_ids: &[company_id],
                write,
                ..READ
            };
            assert_rejected(&AUTH, &claims, ScopeError::AccessDenied);
        }
        for write in [false, true] {
            let claims = ScopeClaims {
                write,
                consolidated: false,
                ..GROUP
            };
            assert_rejected(&AUTH, &claims, ScopeError::MultipleCompanies);
        }
    }

    #[test]
    fn consolidation_is_canonical_across_claim_and_grant_order() -> Result<(), ScopeError> {
        let token = mint(AUTHORITY, &AUTH, &GROUP, NOW)?;
        assert_eq!(
            token.scope_at(NOW),
            Some(&Scope::ConsolidatedReadOnly {
                company_ids: vec![1, 2]
            })
        );
        let reversed = Authorization {
            active_companies: &[B, A],
            ..AUTH
        };
        let sorted = ScopeClaims {
            company_ids: &[1, 2],
            ..GROUP
        };
        assert_eq!(token, mint(AUTHORITY, &reversed, &GROUP, NOW)?);
        assert_eq!(token, mint(AUTHORITY, &AUTH, &sorted, NOW)?);
        assert_eq!(token, mint(AUTHORITY, &AUTH, &GROUP, NOW)?);
        Ok(())
    }

    #[test]
    fn consolidation_alone_never_implies_company_access() -> Result<(), ScopeError> {
        let auth = Authorization {
            active_companies: &[CompanyGrant { access: None, ..A }],
            ..AUTH
        };
        let group = ScopeClaims {
            consolidated: true,
            ..READ
        };
        assert_eq!(
            mint(AUTHORITY, &auth, &group, NOW)?.scope_at(NOW),
            Some(&Scope::ConsolidatedReadOnly {
                company_ids: vec![1]
            })
        );
        for write in [false, true] {
            let claims = ScopeClaims { write, ..READ };
            assert_rejected(&auth, &claims, ScopeError::AccessDenied);
        }
        Ok(())
    }

    #[test]
    fn mixed_write_and_consolidation_is_always_denied() {
        for company_ids in [&[1][..], &[1, 2][..]] {
            let claims = ScopeClaims {
                write: true,
                company_ids,
                ..GROUP
            };
            assert_rejected(&AUTH, &claims, ScopeError::ConsolidatedWrite);
        }
    }

    #[test]
    fn consolidation_requires_exact_coverage_and_explicit_grants() {
        for company_ids in [&[1][..], &[1, 3][..], &[1, 2, 3][..]] {
            let claims = ScopeClaims {
                company_ids,
                ..GROUP
            };
            assert_rejected(&AUTH, &claims, ScopeError::AccessDenied);
        }
        let auth = Authorization {
            active_companies: &[
                CompanyGrant {
                    group_consolidation_readonly: false,
                    ..A
                },
                B,
            ],
            ..AUTH
        };
        assert_rejected(&auth, &GROUP, ScopeError::AccessDenied);
    }

    #[test]
    fn rejects_foreign_tenants_and_users_in_claims_or_grants() {
        for subject in [
            Subject {
                tenant_id: 8,
                ..ACTOR
            },
            Subject {
                user_id: 43,
                ..ACTOR
            },
        ] {
            let auth = Authorization {
                active_companies: &[A, CompanyGrant { subject, ..B }],
                ..AUTH
            };
            for request in [READ, GROUP] {
                let claims = ScopeClaims { subject, ..request };
                assert_rejected(&AUTH, &claims, ScopeError::SubjectMismatch);
                assert_rejected(&auth, &request, ScopeError::SubjectMismatch);
            }
        }
    }

    #[test]
    fn rejects_nonpositive_ids_even_when_they_match() {
        for id in [i64::MIN, -1, 0] {
            for subject in [
                Subject {
                    tenant_id: id,
                    ..ACTOR
                },
                Subject {
                    user_id: id,
                    ..ACTOR
                },
            ] {
                let auth = Authorization { subject, ..AUTH };
                let claims = ScopeClaims { subject, ..READ };
                assert_rejected(&auth, &claims, ScopeError::InvalidSubject);
            }
            let auth = Authorization {
                active_companies: &[CompanyGrant {
                    company_id: id,
                    ..A
                }],
                ..AUTH
            };
            let claims = ScopeClaims {
                company_ids: &[id],
                ..READ
            };
            assert_rejected(&auth, &claims, ScopeError::InvalidCompany);
            assert_rejected(&AUTH, &claims, ScopeError::InvalidCompany);
            let group = ScopeClaims {
                company_ids: &[1, id],
                ..GROUP
            };
            assert_rejected(&AUTH, &group, ScopeError::InvalidCompany);
        }
    }

    #[test]
    fn empty_or_ambiguous_sets_never_mint() {
        let empty = Authorization {
            active_companies: &[],
            ..AUTH
        };
        let duplicate = Authorization {
            active_companies: &[A, CompanyGrant { company_id: 1, ..B }],
            ..AUTH
        };
        for request in [READ, GROUP] {
            let claims = ScopeClaims {
                company_ids: &[],
                ..request
            };
            assert_rejected(&AUTH, &claims, ScopeError::EmptyScope);
            assert_rejected(&empty, &request, ScopeError::EmptyScope);
            assert_rejected(&duplicate, &request, ScopeError::DuplicateCompany);
        }
        let repeated = ScopeClaims {
            company_ids: &[1, 1],
            ..GROUP
        };
        assert_rejected(&AUTH, &repeated, ScopeError::DuplicateCompany);
    }

    #[test]
    fn expiry_is_exclusive_and_can_equal_session_expiry() -> Result<(), ScopeError> {
        let token = mint(AUTHORITY, &AUTH, &READ, NOW)?;
        assert_eq!(token.issued_at_utc(), NOW);
        assert_eq!(token.expires_at_utc(), AUTH.expires_at_utc);
        assert!(token.scope_at(NOW - 1).is_none());
        assert!(token.scope_at(NOW).is_some());
        assert!(token.scope_at(NOW + 59).is_some());
        assert!(token.scope_at(NOW + 60).is_none());
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_overflowing_lifetimes_without_clamping() {
        for (now, ttl_seconds) in [
            (-1, 1),
            (NOW, i64::MIN),
            (NOW, -1),
            (NOW, 0),
            (NOW, 61),
            (NOW + 60, 1),
            (NOW, i64::MAX),
            (i64::MAX, 1),
        ] {
            let claims = ScopeClaims {
                ttl_seconds,
                ..GROUP
            };
            assert_eq!(
                mint(AUTHORITY, &AUTH, &claims, now),
                Err(ScopeError::InvalidLifetime)
            );
        }
    }

    #[test]
    fn accepts_full_width_ids_and_last_representable_second() -> Result<(), ScopeError> {
        let subject = Subject {
            tenant_id: i64::MAX,
            user_id: i64::MAX,
        };
        let auth = Authorization {
            subject,
            expires_at_utc: i64::MAX,
            active_companies: &[CompanyGrant {
                subject,
                company_id: i64::MAX,
                ..A
            }],
        };
        let claims = ScopeClaims {
            subject,
            company_ids: &[i64::MAX],
            ttl_seconds: 1,
            ..READ
        };
        let token = mint(AUTHORITY, &auth, &claims, i64::MAX - 1)?;
        assert_eq!(token.subject(), subject);
        assert_eq!(token.expires_at_utc(), i64::MAX);
        assert_eq!(
            token.scope_at(i64::MAX - 1),
            Some(&Scope::Company {
                company_id: i64::MAX,
                access: CompanyAccess::ReadOnly
            })
        );
        assert!(token.scope_at(i64::MAX).is_none());
        Ok(())
    }
}
