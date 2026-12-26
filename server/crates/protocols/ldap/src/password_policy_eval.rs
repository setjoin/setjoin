//! Read-only AD resultant password policy for a trusted directory snapshot.
//! Use the authenticated tenant and complete transitive global security group
//! membership. GAL visibility can hide security groups and cannot establish it.
//! No bind, password verification, counter update or account unlock occurs here.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const MAX_PSOS: usize = 4_096;
pub const MAX_GROUPS: usize = 1_000;
pub const MAX_TARGETS: usize = 16_384;
pub const MAX_PASSWORD_UNITS: u16 = 256;
const PASSFILT_MIN_UNITS: u16 = 6;

/// Absolute times are signed FILETIME ticks (100 ns since 1601 UTC).
/// Zero means change required for pwdLastSet and no event for other times.
#[derive(Clone, Copy)]
pub struct Account<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub security_group_ids: &'a [i64],
    pub pwd_last_set: i64,
    pub lockout_time: i64,
    pub bad_pwd_count: u16,
    pub bad_password_time: i64,
}

/// AD relative intervals are nonpositive 100 ns ticks. Zero and i64::MIN
/// mean no expiration for maximum age and manual unlock for lockout duration.
/// A zero threshold disables new lockouts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasswordPolicy {
    pub min_length: u16,
    pub complexity_enabled: bool,
    pub min_pwd_age: i64,
    pub max_pwd_age: i64,
    pub lockout_threshold: u16,
    pub lockout_duration: i64,
    pub lockout_observation_window: i64,
}

#[derive(Clone, Copy)]
pub enum Target {
    User(i64),
    GlobalSecurityGroup(i64),
}

#[derive(Clone, Copy)]
pub struct PasswordSettingsObject<'a> {
    pub tenant_id: i64,
    /// Canonical GUID byte order, after decoding AD's mixed-endian wire fields.
    pub object_guid: [u8; 16],
    pub precedence: i32,
    pub applies_to: &'a [Target],
    pub policy: PasswordPolicy,
}

#[derive(Clone, Copy)]
pub struct PolicySnapshot<'a> {
    pub tenant_id: i64,
    /// True only after all PSO, assignment and membership pages were read.
    pub complete: bool,
    pub domain_default: Option<PasswordPolicy>,
    pub psos: &'a [PasswordSettingsObject<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicySource {
    Domain,
    User([u8; 16]),
    Group([u8; 16]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordAge {
    MustChange,
    TooYoungUntil(i64),
    Current,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lockout {
    Disabled,
    Unlocked { failures_until_lockout: u16 },
    LockedUntil(i64),
    UntilAdminUnlock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evaluation {
    pub source: PolicySource,
    pub policy: PasswordPolicy,
    pub age: PasswordAge,
    pub lockout: Lockout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidTenant,
    IncompleteSnapshot,
    InvalidId,
    DuplicateGuid,
    InvalidPrecedence,
    TooManyGroups,
    TooManyPsos,
    TooManyTargets,
    MissingPolicy,
    InvalidPolicy,
    InvalidAccountTime,
    TimeOverflow,
    InvalidFacts,
    TooShort,
    InsufficientComplexity,
}

/// Derived locally by the trusted password-change boundary for this account.
/// Count each character in at most one AD class. Check the account name and
/// display-name tokens of at least three characters case-insensitively there.
pub struct PasswordFacts {
    pub utf16_units: u16,
    pub uppercase: bool,
    pub lowercase: bool,
    pub decimal_digit: bool,
    pub non_alphanumeric: bool,
    pub uncased_letter: bool,
    pub contains_name: bool,
}

impl PasswordPolicy {
    /// Check a proposed password independently of account age and lockout.
    pub fn check_complexity(&self, facts: PasswordFacts) -> Result<(), PolicyError> {
        use PolicyError::*;
        self.validate()?;
        let classes = [
            facts.uppercase,
            facts.lowercase,
            facts.decimal_digit,
            facts.non_alphanumeric,
            facts.uncased_letter,
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        if !(1..=MAX_PASSWORD_UNITS).contains(&facts.utf16_units)
            || classes > usize::from(facts.utf16_units)
        {
            return Err(InvalidFacts);
        }
        if facts.utf16_units < self.min_length
            || (self.complexity_enabled && facts.utf16_units < PASSFILT_MIN_UNITS)
        {
            return Err(TooShort);
        }
        if self.complexity_enabled && (classes < 3 || facts.contains_name) {
            return Err(InsufficientComplexity);
        }
        Ok(())
    }

    fn expires(&self) -> bool {
        !matches!(self.max_pwd_age, 0 | i64::MIN)
    }

    fn auto_unlocks(&self) -> bool {
        !matches!(self.lockout_duration, 0 | i64::MIN)
    }

    fn validate(&self) -> Result<(), PolicyError> {
        // Compare signed intervals directly. A longer duration is more negative.
        if self.min_length > MAX_PASSWORD_UNITS
            || self.min_pwd_age > 0
            || self.min_pwd_age == i64::MIN
            || self.max_pwd_age > 0
            || (self.expires() && self.min_pwd_age <= self.max_pwd_age)
            || self.lockout_duration > 0
            || self.lockout_observation_window > 0
            || self.lockout_observation_window == i64::MIN
            || (self.lockout_threshold > 0 && self.lockout_observation_window == 0)
            || (self.auto_unlocks() && self.lockout_duration > self.lockout_observation_window)
        {
            return Err(PolicyError::InvalidPolicy);
        }
        Ok(())
    }

    fn age(&self, last_set: i64, now: i64) -> Result<PasswordAge, PolicyError> {
        if last_set == 0 {
            return Ok(PasswordAge::MustChange);
        }
        let change_at = deadline(last_set, self.min_pwd_age)?;
        if self.expires() && now >= deadline(last_set, self.max_pwd_age)? {
            return Ok(PasswordAge::Expired);
        }
        if now < change_at {
            return Ok(PasswordAge::TooYoungUntil(change_at));
        }
        Ok(PasswordAge::Current)
    }

    fn lockout(&self, account: &Account<'_>, now: i64) -> Result<Lockout, PolicyError> {
        use Lockout::*;
        // A recorded lockout survives a counter reset. A nonzero lockoutTime
        // can also persist on a DC after the automatic unlock deadline.
        if account.lockout_time != 0 {
            if !self.auto_unlocks() {
                return Ok(UntilAdminUnlock);
            }
            let end = deadline(account.lockout_time, self.lockout_duration)?;
            if now < end {
                return Ok(LockedUntil(end));
            }
        }
        if self.lockout_threshold == 0 {
            return Ok(Disabled);
        }
        // A missing lockout record cannot be repaired by aging out failures.
        // The observation window can end before the lockout would have ended.
        if account.bad_pwd_count >= self.lockout_threshold
            && account.bad_password_time > account.lockout_time
        {
            return Err(PolicyError::IncompleteSnapshot);
        }
        let mut failures_until_lockout = self.lockout_threshold;
        if account.bad_pwd_count != 0
            && now < deadline(account.bad_password_time, self.lockout_observation_window)?
        {
            failures_until_lockout = self
                .lockout_threshold
                .checked_sub(account.bad_pwd_count)
                .ok_or(PolicyError::IncompleteSnapshot)?;
        }
        Ok(Unlocked {
            failures_until_lockout,
        })
    }
}

fn deadline(start: i64, interval: i64) -> Result<i64, PolicyError> {
    start.checked_sub(interval).ok_or(PolicyError::TimeOverflow)
}

/// Direct user assignments outrank every group assignment. Within a tier,
/// choose the lowest (precedence, objectGUID) and use the entire winning PSO.
/// Reject ambiguous or malformed local rows even after finding a match.
pub fn resolve_password_policy(
    tenant_id: i64,
    account: &Account<'_>,
    snapshot: PolicySnapshot<'_>,
) -> Result<(PolicySource, PasswordPolicy), PolicyError> {
    use PolicyError::*;
    if tenant_id <= 0 || tenant_id != account.tenant_id || tenant_id != snapshot.tenant_id {
        return Err(InvalidTenant);
    }
    if !snapshot.complete {
        return Err(IncompleteSnapshot);
    }
    if account.user_id <= 0 {
        return Err(InvalidId);
    }
    if account.security_group_ids.len() > MAX_GROUPS {
        return Err(TooManyGroups);
    }
    if snapshot.psos.len() > MAX_PSOS {
        return Err(TooManyPsos);
    }
    let mut groups = BTreeSet::new();
    for &id in account.security_group_ids {
        if id <= 0 || id == account.user_id {
            return Err(InvalidId);
        }
        groups.insert(id);
    }
    let mut seen = BTreeSet::new();
    let mut remaining = MAX_TARGETS;
    let mut winner = None;
    for pso in snapshot.psos {
        if pso.tenant_id <= 0 {
            return Err(InvalidTenant);
        }
        if pso.tenant_id != tenant_id {
            continue;
        }
        if pso.object_guid == [0; 16] {
            return Err(InvalidId);
        }
        if !seen.insert(pso.object_guid) {
            return Err(DuplicateGuid);
        }
        if pso.precedence <= 0 {
            return Err(InvalidPrecedence);
        }
        pso.policy.validate()?;
        remaining = remaining
            .checked_sub(pso.applies_to.len())
            .ok_or(TooManyTargets)?;
        let mut direct = false;
        let mut group = false;
        for &target in pso.applies_to {
            match target {
                Target::User(id) | Target::GlobalSecurityGroup(id) if id <= 0 => {
                    return Err(InvalidId)
                }
                Target::User(id) => direct |= id == account.user_id,
                Target::GlobalSecurityGroup(id) => group |= groups.contains(&id),
            }
        }
        if direct || group {
            let key = (!direct, pso.precedence, pso.object_guid);
            if winner.as_ref().is_none_or(|(best, _)| key < *best) {
                winner = Some((key, pso.policy));
            }
        }
    }
    match winner {
        Some(((false, _, guid), policy)) => Ok((PolicySource::User(guid), policy)),
        Some(((true, _, guid), policy)) => Ok((PolicySource::Group(guid), policy)),
        None => {
            let policy = snapshot.domain_default.ok_or(MissingPolicy)?;
            policy.validate()?;
            Ok((PolicySource::Domain, policy))
        }
    }
}

/// Evaluate both windows at the same positive FILETIME instant. Errors deny
/// evaluation. A current password alone does not establish admission.
pub fn evaluate_password_policy(
    tenant_id: i64,
    account: &Account<'_>,
    snapshot: PolicySnapshot<'_>,
    now: i64,
) -> Result<Evaluation, PolicyError> {
    let (source, policy) = resolve_password_policy(tenant_id, account, snapshot)?;
    if now <= 0
        || [
            account.pwd_last_set,
            account.lockout_time,
            account.bad_password_time,
        ]
        .into_iter()
        .any(|at| at < 0 || at > now)
        || (account.bad_pwd_count != 0 && account.bad_password_time == 0)
    {
        return Err(PolicyError::InvalidAccountTime);
    }
    Ok(Evaluation {
        source,
        policy,
        age: policy.age(account.pwd_last_set, now)?,
        lockout: policy.lockout(account, now)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Lockout::*;
    use PasswordAge::*;
    use PolicyError::*;
    use Target::*;

    const POLICY: PasswordPolicy = PasswordPolicy {
        min_length: 8,
        complexity_enabled: true,
        min_pwd_age: -10,
        max_pwd_age: -100,
        lockout_threshold: 3,
        lockout_duration: -50,
        lockout_observation_window: -20,
    };
    const ACCOUNT: Account<'static> = Account {
        tenant_id: 7,
        user_id: 1,
        security_group_ids: &[2, 3],
        pwd_last_set: 100,
        lockout_time: 0,
        bad_pwd_count: 0,
        bad_password_time: 0,
    };

    fn pso(id: u8, precedence: i32, applies_to: &[Target]) -> PasswordSettingsObject<'_> {
        PasswordSettingsObject {
            tenant_id: 7,
            object_guid: [id; 16],
            precedence,
            applies_to,
            policy: PasswordPolicy {
                min_length: 12,
                ..POLICY
            },
        }
    }

    fn snapshot<'a>(psos: &'a [PasswordSettingsObject<'a>]) -> PolicySnapshot<'a> {
        PolicySnapshot {
            tenant_id: 7,
            complete: true,
            domain_default: Some(POLICY),
            psos,
        }
    }

    fn resolve(rows: &[PasswordSettingsObject<'_>]) -> Result<PolicySource, PolicyError> {
        resolve_password_policy(7, &ACCOUNT, snapshot(rows)).map(|(source, _)| source)
    }

    #[test]
    fn direct_user_tier_then_precedence_then_guid_in_either_order() {
        let mut rows = [
            pso(1, 1, &[GlobalSecurityGroup(2)]),
            pso(2, 5, &[User(1)]),
            pso(4, 4, &[User(1)]),
            pso(3, 4, &[GlobalSecurityGroup(3), User(1)]),
        ];
        rows[3].policy.max_pwd_age = -15;
        for _ in 0..2 {
            let result = evaluate_password_policy(7, &ACCOUNT, snapshot(&rows), 115).unwrap();
            assert_eq!(result.source, PolicySource::User([3; 16]));
            assert_eq!(result.policy.min_length, 12);
            assert_eq!(result.age, Expired);
            rows.reverse();
        }
    }

    #[test]
    fn only_matching_groups_compete_and_unmatched_rows_allow_domain_fallback() {
        let mut rows = [
            pso(1, 1, &[GlobalSecurityGroup(4), User(3)]),
            pso(2, 3, &[GlobalSecurityGroup(2)]),
            pso(4, 2, &[GlobalSecurityGroup(3)]),
            pso(3, 2, &[GlobalSecurityGroup(2), GlobalSecurityGroup(2)]),
        ];
        assert_eq!(resolve(&rows[..1]), Ok(PolicySource::Domain));
        rows.reverse();
        assert_eq!(resolve(&rows), Ok(PolicySource::Group([3; 16])));
        rows.reverse();
        assert_eq!(resolve(&rows), Ok(PolicySource::Group([3; 16])));
        let mut input = snapshot(&[]);
        input.domain_default = None;
        assert_eq!(
            resolve_password_policy(7, &ACCOUNT, input),
            Err(MissingPolicy)
        );
        input = snapshot(&rows);
        input.complete = false;
        assert_eq!(
            resolve_password_policy(7, &ACCOUNT, input),
            Err(IncompleteSnapshot)
        );
    }

    #[test]
    fn tenant_local_guids_and_assignments_never_cross_scope() {
        let local = pso(1, 2, &[GlobalSecurityGroup(2)]);
        let foreign = PasswordSettingsObject {
            tenant_id: 8,
            ..pso(1, 1, &[User(1)])
        };
        assert_eq!(resolve(&[foreign]), Ok(PolicySource::Domain));
        assert_eq!(resolve(&[foreign, local]), Ok(PolicySource::Group([1; 16])));
        for (viewer, user, directory) in [(0, 0, 0), (-1, -1, -1), (7, 8, 7), (7, 7, 8), (8, 7, 7)]
        {
            let account = Account {
                tenant_id: user,
                ..ACCOUNT
            };
            let input = PolicySnapshot {
                tenant_id: directory,
                ..snapshot(&[])
            };
            assert_eq!(
                resolve_password_policy(viewer, &account, input),
                Err(InvalidTenant)
            );
        }
    }

    #[test]
    fn ambiguous_or_invalid_local_rows_deny_the_entire_resolution() {
        let matched = pso(1, 1, &[User(1)]);
        let unscoped = PasswordSettingsObject {
            tenant_id: 0,
            ..matched
        };
        assert_eq!(resolve(&[unscoped]), Err(InvalidTenant));
        assert_eq!(resolve(&[matched, pso(1, 3, &[])]), Err(DuplicateGuid));
        assert_eq!(resolve(&[matched, pso(0, 2, &[])]), Err(InvalidId));
        for precedence in [0, -1] {
            assert_eq!(
                resolve(&[matched, pso(2, precedence, &[])]),
                Err(InvalidPrecedence)
            );
        }
        for target in [User(-1), GlobalSecurityGroup(0)] {
            assert_eq!(resolve(&[pso(2, 1, &[User(1), target])]), Err(InvalidId));
        }
        for id in [0, -1, ACCOUNT.user_id] {
            let account = Account {
                security_group_ids: &[id],
                ..ACCOUNT
            };
            assert_eq!(
                resolve_password_policy(7, &account, snapshot(&[])),
                Err(InvalidId)
            );
        }
        let mut malformed = pso(2, 4, &[]);
        malformed.policy.max_pwd_age = 1;
        assert_eq!(resolve(&[matched, malformed]), Err(InvalidPolicy));
    }

    #[test]
    fn work_limits_precede_deduplication_and_include_unmatched_targets() {
        let foreign = PasswordSettingsObject {
            tenant_id: 8,
            ..pso(1, 1, &[])
        };
        assert_eq!(resolve(&vec![foreign; MAX_PSOS + 1]), Err(TooManyPsos));
        let account = Account {
            security_group_ids: &[2; MAX_GROUPS + 1],
            ..ACCOUNT
        };
        assert_eq!(
            resolve_password_policy(7, &account, snapshot(&[])),
            Err(TooManyGroups)
        );
        let targets = vec![User(5); MAX_TARGETS];
        let full = pso(1, 1, &targets);
        assert_eq!(resolve(&[full]), Ok(PolicySource::Domain));
        assert_eq!(resolve(&[full, pso(2, 2, &[User(1)])]), Err(TooManyTargets));
    }

    fn facts() -> PasswordFacts {
        PasswordFacts {
            utf16_units: 8,
            uppercase: true,
            lowercase: true,
            decimal_digit: true,
            non_alphanumeric: false,
            uncased_letter: false,
            contains_name: false,
        }
    }

    #[test]
    fn passfilt_floor_only_applies_with_complexity_and_preserves_stricter_minimums() {
        let mut policy = PasswordPolicy {
            min_length: 4,
            ..POLICY
        };
        let candidate = |utf16_units| PasswordFacts {
            utf16_units,
            ..facts()
        };
        assert_eq!(policy.check_complexity(candidate(5)), Err(TooShort));
        assert_eq!(policy.check_complexity(candidate(6)), Ok(()));
        assert_eq!(POLICY.check_complexity(candidate(7)), Err(TooShort));
        policy.complexity_enabled = false;
        assert_eq!(policy.check_complexity(candidate(4)), Ok(()));
    }

    #[test]
    fn complexity_requires_three_distinct_classes_and_excludes_names() {
        assert_eq!(POLICY.check_complexity(facts()), Ok(()));
        let mut candidate = facts();
        candidate.decimal_digit = false;
        assert_eq!(
            POLICY.check_complexity(candidate),
            Err(InsufficientComplexity)
        );
        let alternate = PasswordFacts {
            uppercase: false,
            decimal_digit: false,
            uncased_letter: true,
            non_alphanumeric: true,
            ..facts()
        };
        assert_eq!(POLICY.check_complexity(alternate), Ok(()));
        let named = || PasswordFacts {
            contains_name: true,
            ..facts()
        };
        assert_eq!(
            POLICY.check_complexity(named()),
            Err(InsufficientComplexity)
        );
        let relaxed = PasswordPolicy {
            complexity_enabled: false,
            ..POLICY
        };
        assert_eq!(relaxed.check_complexity(named()), Ok(()));
        for (units, error) in [
            (0, InvalidFacts),
            (2, InvalidFacts),
            (7, TooShort),
            (257, InvalidFacts),
        ] {
            let candidate = PasswordFacts {
                utf16_units: units,
                ..facts()
            };
            assert_eq!(relaxed.check_complexity(candidate), Err(error));
        }
    }

    fn evaluate(
        account: Account<'_>,
        policy: PasswordPolicy,
        now: i64,
    ) -> Result<Evaluation, PolicyError> {
        let input = PolicySnapshot {
            domain_default: Some(policy),
            ..snapshot(&[])
        };
        evaluate_password_policy(7, &account, input, now)
    }

    #[test]
    fn password_age_boundaries_are_exact_to_one_tick() {
        for (now, expected) in [
            (109, TooYoungUntil(110)),
            (110, Current),
            (199, Current),
            (200, Expired),
        ] {
            assert_eq!(evaluate(ACCOUNT, POLICY, now).unwrap().age, expected);
        }
        for max_pwd_age in [0, i64::MIN] {
            let policy = PasswordPolicy {
                max_pwd_age,
                min_pwd_age: 0,
                ..POLICY
            };
            assert_eq!(evaluate(ACCOUNT, policy, 100).unwrap().age, Current);
            assert_eq!(evaluate(ACCOUNT, policy, i64::MAX).unwrap().age, Current);
            let unset = Account {
                pwd_last_set: 0,
                ..ACCOUNT
            };
            assert_eq!(evaluate(unset, policy, 100).unwrap().age, MustChange);
        }
    }

    #[test]
    fn counter_reset_and_unlock_are_separate_windows() {
        let mut account = Account {
            bad_pwd_count: 2,
            bad_password_time: 100,
            ..ACCOUNT
        };
        let lockout = |a, now| evaluate(a, POLICY, now).unwrap().lockout;
        assert_eq!(
            lockout(account, 119),
            Unlocked {
                failures_until_lockout: 1
            }
        );
        assert_eq!(
            lockout(account, 120),
            Unlocked {
                failures_until_lockout: 3
            }
        );
        account.bad_pwd_count = 3;
        assert_eq!(evaluate(account, POLICY, 101), Err(IncompleteSnapshot));
        assert_eq!(evaluate(account, POLICY, 120), Err(IncompleteSnapshot));
        account.lockout_time = 100;
        assert_eq!(lockout(account, 149), LockedUntil(150));
        assert_eq!(
            lockout(account, 150),
            Unlocked {
                failures_until_lockout: 3
            }
        );
        account.bad_pwd_count = 0;
        for lockout_duration in [0, i64::MIN] {
            let manual = PasswordPolicy {
                lockout_duration,
                ..POLICY
            };
            assert_eq!(
                evaluate(account, manual, i64::MAX).unwrap().lockout,
                UntilAdminUnlock
            );
            assert_eq!(
                evaluate(ACCOUNT, manual, 100).unwrap().lockout,
                lockout(ACCOUNT, 100)
            );
        }
        let disabled = PasswordPolicy {
            lockout_threshold: 0,
            ..POLICY
        };
        assert_eq!(evaluate(ACCOUNT, disabled, 100).unwrap().lockout, Disabled);
        assert_eq!(
            evaluate(account, disabled, 110).unwrap().lockout,
            LockedUntil(150)
        );
    }

    #[test]
    fn invalid_intervals_and_clock_data_fail_closed() {
        for policy in [
            PasswordPolicy {
                min_pwd_age: 1,
                ..POLICY
            },
            PasswordPolicy {
                min_pwd_age: i64::MIN,
                ..POLICY
            },
            PasswordPolicy {
                min_pwd_age: -100,
                ..POLICY
            },
            PasswordPolicy {
                max_pwd_age: 1,
                ..POLICY
            },
            PasswordPolicy {
                lockout_duration: 1,
                ..POLICY
            },
            PasswordPolicy {
                lockout_observation_window: -51,
                ..POLICY
            },
            PasswordPolicy {
                lockout_observation_window: 0,
                ..POLICY
            },
            PasswordPolicy {
                lockout_observation_window: i64::MIN,
                ..POLICY
            },
            PasswordPolicy {
                min_length: 257,
                ..POLICY
            },
        ] {
            assert_eq!(evaluate(ACCOUNT, policy, 101), Err(InvalidPolicy));
        }
        assert_eq!(evaluate(ACCOUNT, POLICY, 0), Err(InvalidAccountTime));
        for account in [
            Account {
                pwd_last_set: -1,
                ..ACCOUNT
            },
            Account {
                pwd_last_set: 101,
                ..ACCOUNT
            },
            Account {
                lockout_time: 101,
                ..ACCOUNT
            },
            Account {
                bad_password_time: -1,
                ..ACCOUNT
            },
            Account {
                bad_pwd_count: 1,
                ..ACCOUNT
            },
        ] {
            assert_eq!(evaluate(account, POLICY, 100), Err(InvalidAccountTime));
        }
    }

    #[test]
    fn unrepresentable_deadlines_never_wrap_or_become_unbounded() {
        for account in [
            Account {
                pwd_last_set: i64::MAX,
                ..ACCOUNT
            },
            Account {
                pwd_last_set: i64::MAX - 10,
                ..ACCOUNT
            },
            Account {
                lockout_time: i64::MAX,
                ..ACCOUNT
            },
            Account {
                bad_password_time: i64::MAX,
                bad_pwd_count: 1,
                ..ACCOUNT
            },
        ] {
            assert_eq!(evaluate(account, POLICY, i64::MAX), Err(TimeOverflow));
        }
    }
}
