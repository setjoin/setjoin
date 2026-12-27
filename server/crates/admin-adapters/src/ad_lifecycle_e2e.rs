//! T06/T07 verification for a single directory scope. The trusted harness supplies
//! actual user-bind results, token probes and complete before/after inventories.
//! A service bind or sync health check cannot establish a user login. This module
//! does no I/O and cannot establish the provenance of those observations.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

pub type ObjectGuid = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdBind {
    UserAuthenticated(ObjectGuid),
    Rejected,
    Unreachable,
    NotAttempted,
}

/// Times use one clock and unit throughout a run. IDs are opaque references,
/// never bearer credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuedSession {
    pub object_guid: ObjectGuid,
    pub session_id: NonZeroU64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginAttempt {
    pub target: ObjectGuid,
    pub bind: AdBind,
    pub local_auth_attempted: bool,
    pub issued: Option<IssuedSession>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionAccess {
    pub active: bool,
    pub renewal_allowed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub session_id: NonZeroU64,
    pub at: u64,
    pub access: SessionAccess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationCause {
    Disable,
    ForceLogout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub cause: RevocationCause,
    pub detected_at: u64,
    pub propagated_at: u64,
    pub enforced_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    WrongIdentity,
    LocalAuthAttempted,
    MissingUserBind,
    MissingSession,
    InvalidLifetime,
    ExpectedOutage,
    LoginDuringOutage,
    WrongSession,
    OutsideLifetime,
    OutOfOrder,
    AlreadyRevoked,
    UnexpectedAccess,
    UnexpectedRenewal,
}

/// A verified login with at most one immutable revocation timeline.
#[derive(Debug, PartialEq, Eq)]
pub struct AdSession {
    issued: IssuedSession,
    revocation: Option<Revocation>,
}

impl AdSession {
    pub fn login(attempt: LoginAttempt) -> Result<Self, AuthError> {
        if attempt.local_auth_attempted {
            return Err(AuthError::LocalAuthAttempted);
        }
        if attempt.target == [0; 16] {
            return Err(AuthError::WrongIdentity);
        }
        if attempt.bind != AdBind::UserAuthenticated(attempt.target) {
            return Err(AuthError::MissingUserBind);
        }
        let issued = attempt.issued.ok_or(AuthError::MissingSession)?;
        if issued.object_guid != attempt.target {
            return Err(AuthError::WrongIdentity);
        }
        if issued.issued_at >= issued.expires_at {
            return Err(AuthError::InvalidLifetime);
        }
        Ok(Self {
            issued,
            revocation: None,
        })
    }

    pub fn issued(&self) -> IssuedSession {
        self.issued
    }

    pub fn revocation(&self) -> Option<Revocation> {
        self.revocation
    }

    /// Replay the session at a point in time. Detection stops renewal. Cached
    /// access lasts until enforcement or exclusive expiry, whichever comes first.
    pub fn access_at(&self, at: u64, ad_reachable: bool) -> SessionAccess {
        let active = (self.issued.issued_at..self.issued.expires_at).contains(&at)
            && self.revocation.is_none_or(|r| at < r.enforced_at);
        SessionAccess {
            active,
            renewal_allowed: active
                && ad_reachable
                && self.revocation.is_none_or(|r| at < r.detected_at),
        }
    }

    pub fn verify_outage(&self, attempt: LoginAttempt, existing: Probe) -> Result<(), AuthError> {
        if attempt.target != self.issued.object_guid {
            return Err(AuthError::WrongIdentity);
        }
        if attempt.local_auth_attempted {
            return Err(AuthError::LocalAuthAttempted);
        }
        if attempt.bind != AdBind::Unreachable {
            return Err(AuthError::ExpectedOutage);
        }
        if attempt.issued.is_some() {
            return Err(AuthError::LoginDuringOutage);
        }
        self.check_probe(existing, false)
    }

    /// Commit the timeline only after verifying every boundary against this token.
    pub fn record_revocation(
        &mut self,
        cause: RevocationCause,
        detected: Probe,
        propagated: Probe,
        enforced: Probe,
    ) -> Result<(), AuthError> {
        if self.revocation.is_some() {
            return Err(AuthError::AlreadyRevoked);
        }
        if detected.at > propagated.at || propagated.at > enforced.at {
            return Err(AuthError::OutOfOrder);
        }
        let candidate = Self {
            issued: self.issued,
            revocation: Some(Revocation {
                cause,
                detected_at: detected.at,
                propagated_at: propagated.at,
                enforced_at: enforced.at,
            }),
        };
        for probe in [detected, propagated, enforced] {
            candidate.check_probe(probe, true)?;
        }
        *self = candidate;
        Ok(())
    }

    fn check_probe(&self, probe: Probe, ad_reachable: bool) -> Result<(), AuthError> {
        if probe.session_id != self.issued.session_id {
            return Err(AuthError::WrongSession);
        }
        // Natural expiry cannot prove that enforcement took effect.
        if !(self.issued.issued_at..self.issued.expires_at).contains(&probe.at) {
            return Err(AuthError::OutsideLifetime);
        }
        let expected = self.access_at(probe.at, ad_reachable);
        if probe.access.active != expected.active {
            return Err(AuthError::UnexpectedAccess);
        }
        if probe.access.renewal_allowed != expected.renewal_allowed {
            return Err(AuthError::UnexpectedRenewal);
        }
        Ok(())
    }
}

/// Observe the outage before starting the revocation exercise. Probe renewal
/// against a reachable directory at each revocation boundary to isolate its cause.
pub struct AuthEvidence {
    pub login: LoginAttempt,
    pub outage_login: LoginAttempt,
    pub outage_session: Probe,
    pub cause: RevocationCause,
    pub detected: Probe,
    pub propagated: Probe,
    pub enforced: Probe,
}

impl AuthEvidence {
    pub fn verify(&self) -> Result<AdSession, AuthError> {
        let mut session = AdSession::login(self.login)?;
        if self.outage_session.at >= self.detected.at {
            return Err(AuthError::OutOfOrder);
        }
        session.verify_outage(self.outage_login, self.outage_session)?;
        session.record_revocation(self.cause, self.detected, self.propagated, self.enforced)?;
        Ok(session)
    }
}

/// Complete per-scope inventory keyed by stable account ID. A missing mailbox
/// is visible independently of AD presence and the effective sign-in gate.
pub type Inventory = BTreeMap<NonZeroU64, Account>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub object_guid: Option<ObjectGuid>,
    pub mailbox_id: Option<NonZeroU64>,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnboardingState {
    Pending,
    AdCreationFailed,
    AdCreated,
    AdCreatedMailboxFailed,
    MailboxReadyDisabled,
    Ready,
}

/// Resource creation has two steps. Activation is released only after the
/// harness observes both resources together with the account still disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    CreateDisabledAd {
        account_id: NonZeroU64,
    },
    EnsureMailbox {
        object_guid: ObjectGuid,
    },
    Enable {
        object_guid: ObjectGuid,
        mailbox_id: NonZeroU64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnboardingError {
    AlreadyExists,
    UnexpectedAction,
    ExistingAccountChanged,
    UnexpectedAccount,
    IdentityConflict,
    AdMissingOrReplaced,
    UnexpectedMailbox,
    MailboxMissingOrReplaced,
    PrematureActivation,
}

/// One serialized operation. Persist the original baseline and accepted state
/// across retries. Reconcile uncertain writes before issuing another action.
/// A failed observation is a verification error, never authorization to retry.
pub struct Onboarding<'a> {
    before: &'a Inventory,
    target: NonZeroU64,
    account: Account,
    state: OnboardingState,
    needs_reconciliation: bool,
}

impl<'a> Onboarding<'a> {
    pub fn start(target: NonZeroU64, before: &'a Inventory) -> Result<Self, OnboardingError> {
        if before.contains_key(&target) {
            return Err(OnboardingError::AlreadyExists);
        }
        Ok(Self {
            before,
            target,
            account: Account::default(),
            state: OnboardingState::Pending,
            needs_reconciliation: false,
        })
    }

    pub fn state(&self) -> OnboardingState {
        self.state
    }

    pub fn account(&self) -> Account {
        self.account
    }

    /// No action is safe after contradictory evidence. Re-observe the same
    /// action with a reconciled inventory. Only `Ready` denotes completion.
    pub fn next_action(&self) -> Option<Action> {
        if self.needs_reconciliation {
            return None;
        }
        self.expected_action()
    }

    fn expected_action(&self) -> Option<Action> {
        match self.account {
            Account {
                object_guid: None, ..
            } => Some(Action::CreateDisabledAd {
                account_id: self.target,
            }),
            Account {
                object_guid: Some(object_guid),
                mailbox_id: None,
                ..
            } => Some(Action::EnsureMailbox { object_guid }),
            Account {
                object_guid: Some(object_guid),
                mailbox_id: Some(mailbox_id),
                enabled: false,
            } => Some(Action::Enable {
                object_guid,
                mailbox_id,
            }),
            _ => None,
        }
    }

    /// Record a confirmed post-action inventory, including after a failed
    /// operation. Only the outstanding action may advance the workflow.
    pub fn observe(
        &mut self,
        action: Action,
        after: &Inventory,
    ) -> Result<OnboardingState, OnboardingError> {
        use OnboardingError::*;
        use OnboardingState::*;

        if Some(action) != self.expected_action() {
            return Err(UnexpectedAction);
        }
        // An effect may already exist even if the inventory fails validation.
        self.needs_reconciliation = true;
        if self
            .before
            .iter()
            .any(|(id, account)| after.get(id) != Some(account))
        {
            return Err(ExistingAccountChanged);
        }
        if after
            .keys()
            .any(|id| *id != self.target && !self.before.contains_key(id))
        {
            return Err(UnexpectedAccount);
        }
        let account = after.get(&self.target).copied().unwrap_or_default();
        if account.object_guid == Some([0; 16])
            || self.before.values().any(|existing| {
                (account.object_guid.is_some() && account.object_guid == existing.object_guid)
                    || (account.mailbox_id.is_some() && account.mailbox_id == existing.mailbox_id)
            })
        {
            return Err(IdentityConflict);
        }
        if self.account.object_guid.is_some() && account.object_guid != self.account.object_guid {
            return Err(AdMissingOrReplaced);
        }
        if self.account.mailbox_id.is_some() && account.mailbox_id != self.account.mailbox_id {
            return Err(MailboxMissingOrReplaced);
        }
        if account.enabled && !matches!(action, Action::Enable { .. }) {
            return Err(PrematureActivation);
        }
        let state = match action {
            Action::CreateDisabledAd { .. } if account.mailbox_id.is_some() => {
                return Err(UnexpectedMailbox)
            }
            Action::CreateDisabledAd { .. } if account.object_guid.is_none() => AdCreationFailed,
            Action::CreateDisabledAd { .. } => AdCreated,
            Action::EnsureMailbox { .. } if account.mailbox_id.is_none() => AdCreatedMailboxFailed,
            Action::EnsureMailbox { .. } => MailboxReadyDisabled,
            Action::Enable { .. } if !account.enabled => MailboxReadyDisabled,
            Action::Enable { .. } => Ready,
        };
        self.account = account;
        self.state = state;
        self.needs_reconciliation = false;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuthError::*;
    use OnboardingError::*;
    use OnboardingState::*;

    const GUID: ObjectGuid = [1; 16];
    const OTHER: ObjectGuid = [2; 16];
    const ID: NonZeroU64 = NonZeroU64::MIN;
    const OTHER_ID: NonZeroU64 = NonZeroU64::MAX;
    const TOKEN: IssuedSession = IssuedSession {
        object_guid: GUID,
        session_id: ID,
        issued_at: 10,
        expires_at: 60,
    };

    fn probe(at: u64, active: bool) -> Probe {
        Probe {
            session_id: ID,
            at,
            access: SessionAccess {
                active,
                renewal_allowed: false,
            },
        }
    }

    fn evidence() -> AuthEvidence {
        AuthEvidence {
            login: LoginAttempt {
                target: GUID,
                bind: AdBind::UserAuthenticated(GUID),
                local_auth_attempted: false,
                issued: Some(TOKEN),
            },
            outage_login: LoginAttempt {
                target: GUID,
                bind: AdBind::Unreachable,
                local_auth_attempted: false,
                issued: None,
            },
            outage_session: probe(20, true),
            cause: RevocationCause::Disable,
            detected: probe(30, true),
            propagated: probe(40, true),
            enforced: probe(50, false),
        }
    }

    #[test]
    fn user_bind_and_issued_session_must_match_the_same_account() {
        let mut run = evidence();
        for bind in [
            AdBind::NotAttempted,
            AdBind::Rejected,
            AdBind::Unreachable,
            AdBind::UserAuthenticated(OTHER),
        ] {
            run.login.bind = bind;
            assert_eq!(run.verify(), Err(MissingUserBind));
        }
        let mut run = evidence();
        run.login.issued = None;
        assert_eq!(run.verify(), Err(MissingSession));
        run.login.issued = Some(IssuedSession {
            object_guid: OTHER,
            ..TOKEN
        });
        assert_eq!(run.verify(), Err(WrongIdentity));
        run.login.target = [0; 16];
        run.outage_login.target = [0; 16];
        assert_eq!(run.verify(), Err(WrongIdentity));
    }

    #[test]
    fn local_auth_is_forbidden_even_if_it_does_not_issue_a_session() {
        let mut run = evidence();
        run.login.local_auth_attempted = true;
        assert_eq!(run.verify(), Err(LocalAuthAttempted));
        let mut run = evidence();
        run.outage_login.local_auth_attempted = true;
        assert_eq!(run.verify(), Err(LocalAuthAttempted));
        run.outage_login.issued = Some(TOKEN);
        assert_eq!(run.verify(), Err(LocalAuthAttempted));
    }

    #[test]
    fn outage_requires_a_failed_new_login_against_the_original_target() {
        let mut run = evidence();
        run.outage_login.target = OTHER;
        assert_eq!(run.verify(), Err(WrongIdentity));
        let mut run = evidence();
        for bind in [
            AdBind::NotAttempted,
            AdBind::Rejected,
            AdBind::UserAuthenticated(GUID),
        ] {
            run.outage_login.bind = bind;
            assert_eq!(run.verify(), Err(ExpectedOutage));
        }
        run.outage_login.bind = AdBind::Unreachable;
        run.outage_login.issued = Some(TOKEN);
        assert_eq!(run.verify(), Err(LoginDuringOutage));
    }

    #[test]
    fn disable_and_force_logout_stop_renewal_before_enforcing_access() {
        for cause in [RevocationCause::Disable, RevocationCause::ForceLogout] {
            let session = AuthEvidence {
                cause,
                ..evidence()
            }
            .verify()
            .unwrap();
            assert_eq!(session.issued(), TOKEN);
            assert_eq!(
                session.revocation().unwrap(),
                Revocation {
                    cause,
                    detected_at: 30,
                    propagated_at: 40,
                    enforced_at: 50,
                }
            );
            for at in 0..=65 {
                for reachable in [false, true] {
                    assert_eq!(
                        session.access_at(at, reachable),
                        SessionAccess {
                            active: (10..50).contains(&at),
                            renewal_allowed: reachable && (10..30).contains(&at),
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn an_outage_does_not_shorten_or_extend_the_original_ttl() {
        let run = evidence();
        let session = AdSession::login(run.login).unwrap();
        assert_eq!(session.revocation(), None);
        for at in [TOKEN.issued_at, TOKEN.expires_at - 1] {
            session
                .verify_outage(run.outage_login, probe(at, true))
                .unwrap();
            assert!(session.access_at(at, true).renewal_allowed);
        }
        for reachable in [false, true] {
            assert_eq!(
                session.access_at(TOKEN.expires_at, reachable),
                probe(60, false).access
            );
        }
        assert_eq!(session.issued(), TOKEN);
    }

    #[test]
    fn invalid_probes_do_not_commit_and_outages_never_revive_revoked_sessions() {
        let run = evidence();
        let mut session = AdSession::login(run.login).unwrap();
        assert_eq!(
            session.record_revocation(run.cause, run.detected, run.propagated, probe(50, true)),
            Err(UnexpectedAccess)
        );
        assert_eq!(session.revocation(), None);
        session
            .record_revocation(run.cause, run.detected, run.propagated, run.enforced)
            .unwrap();
        let original = session.revocation();
        assert_eq!(
            session.record_revocation(
                RevocationCause::ForceLogout,
                run.detected,
                run.propagated,
                probe(59, false)
            ),
            Err(AlreadyRevoked)
        );
        assert_eq!(session.revocation(), original);
        assert_eq!(
            session.verify_outage(run.outage_login, probe(51, true)),
            Err(UnexpectedAccess)
        );
        session
            .verify_outage(run.outage_login, probe(51, false))
            .unwrap();
    }

    #[test]
    fn every_probe_checks_identity_access_and_renewal_independently() {
        fn at(run: &mut AuthEvidence, index: usize) -> &mut Probe {
            [
                &mut run.outage_session,
                &mut run.detected,
                &mut run.propagated,
                &mut run.enforced,
            ]
            .into_iter()
            .nth(index)
            .unwrap()
        }
        for index in 0..4 {
            let mut run = evidence();
            let original = *at(&mut run, index);
            at(&mut run, index).session_id = OTHER_ID;
            assert_eq!(run.verify(), Err(WrongSession));
            *at(&mut run, index) = probe(original.at, !original.access.active);
            assert_eq!(run.verify(), Err(UnexpectedAccess));
            *at(&mut run, index) = original;
            at(&mut run, index).access.renewal_allowed = true;
            assert_eq!(run.verify(), Err(UnexpectedRenewal));
        }
    }

    #[test]
    fn expired_or_unissued_tokens_cannot_establish_continuity_or_revocation() {
        let mut run = evidence();
        for expires_at in [9, 10] {
            run.login.issued = Some(IssuedSession {
                expires_at,
                ..TOKEN
            });
            assert_eq!(run.verify(), Err(InvalidLifetime));
        }
        let mut run = evidence();
        run.outage_session.at = 9;
        assert_eq!(run.verify(), Err(OutsideLifetime));
        run.outage_session.at = 10;
        run.enforced.at = 59;
        assert!(run.verify().is_ok());
        run.enforced.at = 60;
        assert_eq!(run.verify(), Err(OutsideLifetime));
    }

    #[test]
    fn boundaries_are_ordered_and_allow_immediate_enforcement() {
        for (outage, detected, propagated, enforced) in
            [(31, 30, 40, 50), (20, 41, 40, 50), (20, 30, 51, 50)]
        {
            let run = AuthEvidence {
                outage_session: probe(outage, true),
                detected: probe(detected, true),
                propagated: probe(propagated, true),
                enforced: probe(enforced, false),
                ..evidence()
            };
            assert_eq!(run.verify(), Err(OutOfOrder));
        }
        let mut run = evidence();
        run.detected = run.enforced;
        run.propagated = run.enforced;
        assert!(run.verify().is_ok());
    }

    const AD_ONLY: Account = Account {
        object_guid: Some(GUID),
        mailbox_id: None,
        enabled: false,
    };
    const BOTH: Account = Account {
        mailbox_id: Some(ID),
        ..AD_ONLY
    };
    const ENABLED: Account = Account {
        enabled: true,
        ..BOTH
    };
    const EXISTING: Account = Account {
        object_guid: Some(OTHER),
        mailbox_id: Some(OTHER_ID),
        enabled: true,
    };
    const CREATE: Action = Action::CreateDisabledAd { account_id: ID };
    const MAILBOX: Action = Action::EnsureMailbox { object_guid: GUID };
    const ENABLE: Action = Action::Enable {
        object_guid: GUID,
        mailbox_id: ID,
    };

    fn baseline() -> Inventory {
        Inventory::from([(OTHER_ID, EXISTING)])
    }

    fn inventory(new_account: Account) -> Inventory {
        Inventory::from([(OTHER_ID, EXISTING), (ID, new_account)])
    }

    #[test]
    fn activation_requires_both_resources_and_completion_is_terminal() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        assert_eq!(job.state(), Pending);
        assert_eq!(job.next_action(), Some(CREATE));
        assert_eq!(job.observe(CREATE, &inventory(AD_ONLY)), Ok(AdCreated));
        assert_eq!(job.next_action(), Some(MAILBOX));
        assert_eq!(
            job.observe(MAILBOX, &inventory(BOTH)),
            Ok(MailboxReadyDisabled)
        );
        assert_eq!(job.next_action(), Some(ENABLE));
        assert_eq!(job.observe(ENABLE, &inventory(ENABLED)), Ok(Ready));
        assert_eq!(job.account(), ENABLED);
        assert_eq!(job.next_action(), None);
        for stale in [CREATE, MAILBOX, ENABLE] {
            assert_eq!(
                job.observe(stale, &inventory(ENABLED)),
                Err(UnexpectedAction)
            );
        }
        assert_eq!(job.state(), Ready);
        assert_eq!(job.next_action(), None);
    }

    #[test]
    fn retry_only_the_failed_step_and_keep_both_sides_visible() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        assert_eq!(job.observe(CREATE, &before), Ok(AdCreationFailed));
        assert_eq!(job.account(), Account::default());
        assert_eq!(job.next_action(), Some(CREATE));
        assert_eq!(job.observe(CREATE, &inventory(AD_ONLY)), Ok(AdCreated));
        for _ in 0..3 {
            assert_eq!(
                job.observe(MAILBOX, &inventory(AD_ONLY)),
                Ok(AdCreatedMailboxFailed)
            );
            assert_eq!(job.account(), AD_ONLY);
            assert_eq!(job.next_action(), Some(MAILBOX));
            assert_eq!(
                job.observe(CREATE, &inventory(AD_ONLY)),
                Err(UnexpectedAction)
            );
        }
        assert_eq!(
            job.observe(MAILBOX, &inventory(BOTH)),
            Ok(MailboxReadyDisabled)
        );
        assert_eq!(
            job.observe(ENABLE, &inventory(BOTH)),
            Ok(MailboxReadyDisabled)
        );
        assert_eq!(job.account(), BOTH);
        assert_eq!(job.next_action(), Some(ENABLE));
        assert_eq!(job.observe(ENABLE, &inventory(ENABLED)), Ok(Ready));
        assert_eq!(job.account(), ENABLED);
        assert_eq!(before, baseline());
    }

    #[test]
    fn failed_mailbox_cannot_delete_replace_or_duplicate_ad() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        job.observe(CREATE, &inventory(AD_ONLY)).unwrap();
        job.observe(MAILBOX, &inventory(AD_ONLY)).unwrap();
        assert_eq!(job.observe(MAILBOX, &before), Err(AdMissingOrReplaced));
        let replaced = Account {
            object_guid: Some([3; 16]),
            ..BOTH
        };
        assert_eq!(
            job.observe(MAILBOX, &inventory(replaced)),
            Err(AdMissingOrReplaced)
        );
        let mut duplicate = inventory(BOTH);
        duplicate.insert(NonZeroU64::new(3).unwrap(), replaced);
        assert_eq!(job.observe(MAILBOX, &duplicate), Err(UnexpectedAccount));
        assert_eq!(job.state(), AdCreatedMailboxFailed);
        assert_eq!(job.account(), AD_ONLY);
        assert_eq!(job.next_action(), None);
        assert_eq!(
            job.observe(MAILBOX, &inventory(AD_ONLY)),
            Ok(AdCreatedMailboxFailed)
        );
        assert_eq!(job.next_action(), Some(MAILBOX));
    }

    #[test]
    fn conflicting_inventory_after_creation_requires_reconciliation_before_retry() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        let incomplete = Inventory::from([(ID, AD_ONLY)]);
        assert_eq!(
            job.observe(CREATE, &incomplete),
            Err(ExistingAccountChanged)
        );
        assert_eq!(job.next_action(), None);
        assert_eq!(job.observe(CREATE, &inventory(AD_ONLY)), Ok(AdCreated));
        assert_eq!(job.next_action(), Some(MAILBOX));
    }

    #[test]
    fn early_enablement_or_out_of_order_results_never_advance_the_workflow() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        let early = Account {
            enabled: true,
            ..AD_ONLY
        };
        assert_eq!(
            job.observe(MAILBOX, &inventory(BOTH)),
            Err(UnexpectedAction)
        );
        assert_eq!(
            job.observe(CREATE, &inventory(BOTH)),
            Err(UnexpectedMailbox)
        );
        assert_eq!(
            job.observe(CREATE, &inventory(early)),
            Err(PrematureActivation)
        );
        assert_eq!(job.state(), Pending);
        job.observe(CREATE, &inventory(AD_ONLY)).unwrap();
        assert_eq!(
            job.observe(ENABLE, &inventory(ENABLED)),
            Err(UnexpectedAction)
        );
        for account in [early, ENABLED] {
            assert_eq!(
                job.observe(MAILBOX, &inventory(account)),
                Err(PrematureActivation)
            );
        }
        assert_eq!(job.state(), AdCreated);
        assert_eq!(job.account(), AD_ONLY);
    }

    #[test]
    fn existing_accounts_are_neither_targets_nor_sources_of_reusable_ids() {
        let before = baseline();
        assert!(matches!(
            Onboarding::start(OTHER_ID, &before),
            Err(AlreadyExists)
        ));
        let mut job = Onboarding::start(ID, &before).unwrap();
        for guid in [OTHER, [0; 16]] {
            let conflict = Account {
                object_guid: Some(guid),
                ..AD_ONLY
            };
            assert_eq!(
                job.observe(CREATE, &inventory(conflict)),
                Err(IdentityConflict)
            );
        }
        job.observe(CREATE, &inventory(AD_ONLY)).unwrap();
        let conflict = Account {
            mailbox_id: Some(OTHER_ID),
            ..BOTH
        };
        assert_eq!(
            job.observe(MAILBOX, &inventory(conflict)),
            Err(IdentityConflict)
        );
        let mut changed = inventory(BOTH);
        changed.insert(
            OTHER_ID,
            Account {
                enabled: false,
                ..EXISTING
            },
        );
        assert_eq!(job.observe(MAILBOX, &changed), Err(ExistingAccountChanged));
        changed.remove(&OTHER_ID);
        assert_eq!(job.observe(MAILBOX, &changed), Err(ExistingAccountChanged));
        assert_eq!(job.state(), AdCreated);
    }

    #[test]
    fn activation_rechecks_both_pinned_identities() {
        let before = baseline();
        let mut job = Onboarding::start(ID, &before).unwrap();
        job.observe(CREATE, &inventory(AD_ONLY)).unwrap();
        job.observe(MAILBOX, &inventory(BOTH)).unwrap();
        let wrong = Action::Enable {
            object_guid: OTHER,
            mailbox_id: ID,
        };
        assert_eq!(
            job.observe(wrong, &inventory(ENABLED)),
            Err(UnexpectedAction)
        );
        for mailbox_id in [None, NonZeroU64::new(3)] {
            let changed = Account {
                mailbox_id,
                ..ENABLED
            };
            assert_eq!(
                job.observe(ENABLE, &inventory(changed)),
                Err(MailboxMissingOrReplaced)
            );
        }
        assert_eq!(job.observe(ENABLE, &before), Err(AdMissingOrReplaced));
        assert_eq!(job.state(), MailboxReadyDisabled);
        assert_eq!(job.account(), BOTH);
    }
}
