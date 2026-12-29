//! Offline acceptance of sanitized Windows Classic Outlook LTSC 2024 observations.
//! The collector verifies the client edition, TLS, authentication and wire results.
//! Only correlate observations from the same trial. Never use these as authority.
//!
//! Exchange SE unauthenticated controls at the pinned X-OWA-Version:
//! Autodiscover XML (GET/POST), EWS (POST) and ActiveSync (OPTIONS/POST)
//! challenge with Basic (401). EMSMDB/NSPI (POST) and OAB XML (GET) challenge
//! with NTLM (401). Empty Autodiscover.svc POST returns 400 text/html there,
//! while Setjoin can challenge before parsing. All six health checks return 200.
//! None of these controls establishes a successful handshake or OST reuse.
#![forbid(unsafe_code)]

pub mod rehearsal;

pub const OUTLOOK_BUILD: &str = "16.0.17932";
pub const EXCHANGE_SE_CU: &str = "15.2.1748.39";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Auth {
    Basic,
    Ntlm,
    Negotiate,
    OAuth,
}

/// Actual negotiated methods, which can differ across endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthEvidence {
    pub autodiscover: Auth,
    pub emsmdb: Auth,
    pub nspi: Auth,
}

/// Use stable, opaque identifiers from the authenticated account and store.
/// Zero GUIDs and missing evidence cannot establish a match.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub outlook_build: &'a str,
    pub exchange_cu: &'a str,
    pub auth: Option<AuthEvidence>,
    pub account: [u8; 16],
    pub store: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedBuild,
    UnsupportedCu,
    MissingEvidence,
    IdentityMismatch,
    StoreMismatch,
    AuthMismatch,
}

impl Scope<'_> {
    fn validate(self) -> Result<(), Error> {
        if self.outlook_build != OUTLOOK_BUILD {
            return Err(Error::UnsupportedBuild);
        }
        if self.exchange_cu != EXCHANGE_SE_CU {
            return Err(Error::UnsupportedCu);
        }
        if self.account == [0; 16] || self.store == [0; 16] || self.auth.is_none() {
            return Err(Error::MissingEvidence);
        }
        Ok(())
    }

    fn check(self, observed: Self) -> Result<(), Error> {
        observed.validate()?;
        if self.account != observed.account {
            return Err(Error::IdentityMismatch);
        }
        if self.store != observed.store {
            return Err(Error::StoreMismatch);
        }
        if self.auth != observed.auth {
            return Err(Error::AuthMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    MapiHttp,
    ImapFallback,
    NoSession,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Passed,
    Failed,
    NotRun,
}

/// Bind each successful operation to its independently observed scope.
#[derive(Clone, Copy)]
pub enum Observation<'a> {
    Success(Scope<'a>),
    Failed,
    NotRun,
}

impl Observation<'_> {
    fn verify(self, expected: Scope<'_>) -> Result<Status, Error> {
        match self {
            Self::Success(scope) => {
                expected.check(scope)?;
                Ok(Status::Passed)
            }
            Self::Failed => Ok(Status::Failed),
            Self::NotRun => Ok(Status::NotRun),
        }
    }
}

#[derive(Clone, Copy)]
pub struct DirectTrial<'a> {
    pub fresh_isolated_profile: bool,
    pub transport: Transport,
    /// Validated POX MAPI/HTTP settings with both EMSMDB and NSPI URLs.
    pub autodiscover: Observation<'a>,
    /// EMSMDB Connect followed by successful private store logon.
    pub mailbox: Observation<'a>,
    /// NSPI Bind followed by a successful directory lookup.
    pub directory: Observation<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectMatrix {
    pub fresh_isolated_profile: bool,
    pub transport: Transport,
    pub autodiscover: Status,
    pub mailbox: Status,
    pub directory: Status,
}

impl DirectMatrix {
    /// Protocol preflight only. [rehearsal::compare] also checks the path,
    /// isolated submission and uncached read on each copy.
    pub fn passed(&self) -> bool {
        self.fresh_isolated_profile
            && self.transport == Transport::MapiHttp
            && self.autodiscover == Status::Passed
            && self.mailbox == Status::Passed
            && self.directory == Status::Passed
    }
}

/// A09 (#980). Preserve independent failures, but abort on mixed evidence.
pub fn verify_direct(expected: Scope<'_>, trial: DirectTrial<'_>) -> Result<DirectMatrix, Error> {
    expected.validate()?;
    Ok(DirectMatrix {
        fresh_isolated_profile: trial.fresh_isolated_profile,
        transport: trial.transport,
        autodiscover: trial.autodiscover.verify(expected)?,
        mailbox: trial.mailbox.verify(expected)?,
        directory: trial.directory.verify(expected)?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileContinuity {
    Preserved,
    Rebuilt,
    AdminAdjusted,
    NotRun,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheContinuity {
    Incremental,
    FullRedownload,
    Unsupported,
    NotRun,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Continuity {
    pub profile_continuity: ProfileContinuity,
    pub cache_continuity: CacheContinuity,
}

/// Observations after reopening an existing profile. A full transfer takes
/// precedence even when Outlook retained the OST file or first applied deltas.
#[derive(Clone, Copy, Default)]
pub struct Reopen {
    pub same_profile: Option<bool>,
    pub admin_adjusted: bool,
    pub cache_unsupported: bool,
    pub same_ost: bool,
    pub delta_sync_completed: bool,
    pub full_redownload: bool,
}

/// T04 (#11) and A12 (#1058) are separate from fresh profile qualification.
/// Compare the original scope with the authenticated post-cutover store.
pub fn verify_continuity(
    before: Scope<'_>,
    after: Scope<'_>,
    trial: Reopen,
) -> Result<Continuity, Error> {
    before.validate()?;
    before.check(after)?;
    let profile_continuity = match trial.same_profile {
        Some(false) => ProfileContinuity::Rebuilt,
        Some(true) if trial.admin_adjusted => ProfileContinuity::AdminAdjusted,
        Some(true) => ProfileContinuity::Preserved,
        None => ProfileContinuity::NotRun,
    };
    let cache_continuity = if trial.full_redownload {
        CacheContinuity::FullRedownload
    } else if trial.cache_unsupported {
        CacheContinuity::Unsupported
    } else if trial.same_ost && trial.delta_sync_completed {
        CacheContinuity::Incremental
    } else {
        CacheContinuity::NotRun
    };
    Ok(Continuity {
        profile_continuity,
        cache_continuity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: AuthEvidence = AuthEvidence {
        autodiscover: Auth::Basic,
        emsmdb: Auth::Ntlm,
        nspi: Auth::Ntlm,
    };
    const SCOPE: Scope<'static> = Scope {
        outlook_build: "16.0.17932",
        exchange_cu: "15.2.1748.39",
        auth: Some(AUTH),
        account: [1; 16],
        store: [2; 16],
    };
    const DIRECT: DirectTrial<'static> = DirectTrial {
        fresh_isolated_profile: true,
        transport: Transport::MapiHttp,
        autodiscover: Observation::Success(SCOPE),
        mailbox: Observation::Success(SCOPE),
        directory: Observation::Success(SCOPE),
    };

    fn resumed() -> Reopen {
        Reopen {
            same_profile: Some(true),
            same_ost: true,
            delta_sync_completed: true,
            ..Reopen::default()
        }
    }

    #[test]
    fn fresh_direct_connection_requires_each_operation() -> Result<(), Error> {
        assert!(verify_direct(SCOPE, DIRECT)?.passed());
        for index in 0..3 {
            let mut trial = DIRECT;
            let mut expected = [Status::Passed; 3];
            for (observation, status) in [
                (Observation::Failed, Status::Failed),
                (Observation::NotRun, Status::NotRun),
            ] {
                *[
                    &mut trial.autodiscover,
                    &mut trial.mailbox,
                    &mut trial.directory,
                ][index] = observation;
                expected[index] = status;
                let matrix = verify_direct(SCOPE, trial)?;
                assert_eq!(
                    [matrix.autodiscover, matrix.mailbox, matrix.directory],
                    expected
                );
                assert!(!matrix.passed());
            }
        }
        Ok(())
    }

    #[test]
    fn imap_fallback_or_reused_profile_never_qualifies() -> Result<(), Error> {
        for transport in [Transport::ImapFallback, Transport::NoSession] {
            let trial = DirectTrial {
                transport,
                ..DIRECT
            };
            assert!(!verify_direct(SCOPE, trial)?.passed());
        }
        let reused = DirectTrial {
            fresh_isolated_profile: false,
            ..DIRECT
        };
        assert!(!verify_direct(SCOPE, reused)?.passed());
        Ok(())
    }

    #[test]
    fn identity_mismatch_aborts_even_after_an_independent_failure() {
        let other = Scope {
            account: [3; 16],
            ..SCOPE
        };
        let trial = DirectTrial {
            mailbox: Observation::Failed,
            directory: Observation::Success(other),
            ..DIRECT
        };
        assert_eq!(verify_direct(SCOPE, trial), Err(Error::IdentityMismatch));
        assert_eq!(
            verify_continuity(SCOPE, other, resumed()),
            Err(Error::IdentityMismatch)
        );
    }

    #[test]
    fn incomplete_or_incompatible_evidence_cannot_qualify() {
        for (scope, error) in [
            (
                Scope {
                    outlook_build: "16.0.179320",
                    ..SCOPE
                },
                Error::UnsupportedBuild,
            ),
            (
                Scope {
                    exchange_cu: "15.2.1748.40",
                    ..SCOPE
                },
                Error::UnsupportedCu,
            ),
            (
                Scope {
                    auth: None,
                    ..SCOPE
                },
                Error::MissingEvidence,
            ),
            (
                Scope {
                    store: [0; 16],
                    ..SCOPE
                },
                Error::MissingEvidence,
            ),
            (
                Scope {
                    account: [0; 16],
                    ..SCOPE
                },
                Error::MissingEvidence,
            ),
            (
                Scope {
                    store: [3; 16],
                    ..SCOPE
                },
                Error::StoreMismatch,
            ),
            (
                Scope {
                    auth: Some(AuthEvidence {
                        nspi: Auth::Negotiate,
                        ..AUTH
                    }),
                    ..SCOPE
                },
                Error::AuthMismatch,
            ),
        ] {
            let trial = DirectTrial {
                mailbox: Observation::Success(scope),
                ..DIRECT
            };
            assert_eq!(verify_direct(SCOPE, trial), Err(error));
            assert_eq!(verify_continuity(SCOPE, scope, resumed()), Err(error));
            assert_eq!(verify_continuity(scope, SCOPE, resumed()), Err(error));
        }
    }

    #[test]
    fn matching_but_missing_evidence_is_insufficient() {
        let missing = Scope {
            auth: None,
            ..SCOPE
        };
        assert_eq!(
            verify_continuity(missing, missing, resumed()),
            Err(Error::MissingEvidence)
        );
        assert_eq!(verify_direct(missing, DIRECT), Err(Error::MissingEvidence));
    }

    #[test]
    fn profile_preservation_does_not_imply_incremental_sync() -> Result<(), Error> {
        for (trial, expected) in [
            (resumed(), CacheContinuity::Incremental),
            (
                Reopen {
                    full_redownload: true,
                    ..resumed()
                },
                CacheContinuity::FullRedownload,
            ),
            (
                Reopen {
                    delta_sync_completed: false,
                    ..resumed()
                },
                CacheContinuity::NotRun,
            ),
            (
                Reopen {
                    same_ost: false,
                    ..resumed()
                },
                CacheContinuity::NotRun,
            ),
            (
                Reopen {
                    cache_unsupported: true,
                    ..resumed()
                },
                CacheContinuity::Unsupported,
            ),
        ] {
            let result = verify_continuity(SCOPE, SCOPE, trial)?;
            assert_eq!(result.profile_continuity, ProfileContinuity::Preserved);
            assert_eq!(result.cache_continuity, expected);
        }
        Ok(())
    }

    #[test]
    fn profile_actions_do_not_infer_cache_results() -> Result<(), Error> {
        for (same_profile, expected) in [
            (None, ProfileContinuity::NotRun),
            (Some(false), ProfileContinuity::Rebuilt),
            (Some(true), ProfileContinuity::AdminAdjusted),
        ] {
            let trial = Reopen {
                same_profile,
                admin_adjusted: true,
                ..Reopen::default()
            };
            let result = verify_continuity(SCOPE, SCOPE, trial)?;
            assert_eq!(result.profile_continuity, expected);
            assert_eq!(result.cache_continuity, CacheContinuity::NotRun);
        }
        Ok(())
    }
}
