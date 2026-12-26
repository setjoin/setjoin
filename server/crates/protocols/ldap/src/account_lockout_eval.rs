//! AD account-state admission for Bind and active-user sync. Supply a fresh,
//! complete snapshot from the authorized directory and a trusted UTC clock.
//! Pass None for an unknown user or any missing, ambiguous or malformed input.
//! Bind must still spend the usual real or dummy credential verification and
//! return an empty diagnostic on refusal. This pure check cannot equalize I/O
//! or password verification time and does not authenticate a principal.
#![forbid(unsafe_code)]

use super::dirsync_cookie_plan::MAX_BATCH_SIZE;
use ldap3_proto::proto::LdapResultCode::{self, InvalidCredentials};

// Last 100 ns tick of 9999-12-31 UTC, measured from 1601-01-01 UTC.
const LAST_FILETIME: i64 = 2_650_467_743_999_999_999;
const NORMAL_ACCOUNT: u32 = 0x0200;
const DONT_EXPIRE_PASSWORD: u32 = 0x0001_0000;
const SCRIPT: u32 = 0x0001;
const HOMEDIR_REQUIRED: u32 = 0x0008;
const PASSWD_CANT_CHANGE: u32 = 0x0040;
const NOT_DELEGATED: u32 = 0x0010_0000;

// Conservative simple-bind profile. ACCOUNTDISABLE, LOCKOUT, PASSWORD_EXPIRED,
// trust accounts, smart-card-only accounts and unsupported bits all fail closed.
const ALLOWED_UAC: u32 = NORMAL_ACCOUNT
    | DONT_EXPIRE_PASSWORD
    | SCRIPT
    | HOMEDIR_REQUIRED
    | PASSWD_CANT_CHANGE
    | NOT_DELEGATED;

/// Decoded single-valued attributes and the user's effective policy from the
/// same DC. Absolute times are signed AD FILETIMEs. Keep policy intervals in
/// signed 100 ns ticks to avoid rounding away a partial second.
#[derive(Clone, Copy)]
pub struct AccountSnapshot {
    pub user_account_control: u32,
    /// msDS-User-Account-Control-Computed, including current lockout and
    /// password expiry. Only a clear computed state is supported.
    pub computed_user_account_control: u32,
    /// lockoutTime, zero when clear. A past lockout can survive auto-unlock.
    pub lockout_time: i64,
    /// lockoutDuration, zero or i64::MIN for manual unlock, otherwise negative.
    pub lockout_duration: i64,
    /// pwdLastSet, zero requires a password change even with an age exemption.
    pub pwd_last_set: i64,
    /// Effective maximum password age, negative or i64::MIN for unlimited.
    pub max_pwd_age: i64,
    /// accountExpires, zero or i64::MAX means never.
    pub account_expires: i64,
}

fn valid_time(ticks: i64) -> bool {
    (ticks > 0) & (ticks <= LAST_FILETIME)
}

fn eligible(account: Option<AccountSnapshot>, now: i64) -> bool {
    // Evaluate the same fixed-width predicates for misses and hits. Boolean
    // & and | deliberately avoid short-circuiting on the first refusal.
    let row = account.unwrap_or(AccountSnapshot {
        user_account_control: 0,
        computed_user_account_control: 0,
        lockout_time: 0,
        lockout_duration: 0,
        pwd_last_set: 0,
        max_pwd_age: 0,
        account_expires: 0,
    });
    let uac = row.user_account_control;
    let enabled = (uac & NORMAL_ACCOUNT != 0)
        & (uac & !ALLOWED_UAC == 0)
        & (row.computed_user_account_control == 0);
    let active = (row.account_expires == 0)
        | (row.account_expires == i64::MAX)
        | (valid_time(row.account_expires) & (now < row.account_expires));

    // Subtract negative intervals directly. Overflow maps to an invalid
    // deadline, never to an elapsed lock or a distant password expiry.
    let unlock_at = row
        .lockout_time
        .checked_sub(row.lockout_duration)
        .unwrap_or(0);
    let auto_unlocked = valid_time(row.lockout_time)
        & (row.lockout_duration < 0)
        & valid_time(unlock_at)
        & (now >= unlock_at);
    let valid_duration = (row.lockout_duration == i64::MIN)
        | ((row.lockout_duration <= 0) & (row.lockout_duration >= -LAST_FILETIME));
    let unlocked = valid_duration & ((row.lockout_time == 0) | auto_unlocked);

    let expires_at = row.pwd_last_set.checked_sub(row.max_pwd_age).unwrap_or(0);
    let within_age = (row.max_pwd_age < 0)
        & valid_time(expires_at)
        & ((uac & DONT_EXPIRE_PASSWORD != 0) | (now < expires_at));
    let password_current = valid_time(row.pwd_last_set)
        & (row.pwd_last_set <= now)
        & ((row.max_pwd_age == i64::MIN) | within_age);

    valid_time(now) & enabled & active & unlocked & password_current
}

/// One account-state decision for Bind or sync. All failures yield LDAP 49.
pub fn evaluate_account(
    account: Option<AccountSnapshot>,
    now_filetime: i64,
) -> Result<(), LdapResultCode> {
    eligible(account, now_filetime)
        .then_some(())
        .ok_or(InvalidCredentials)
}

/// Admit a complete batch of active-user upserts or refuse it as a unit.
/// Evaluate every row within the size limit at one instant without exposing
/// a failing index. An empty window is valid with a valid clock.
/// Apply changes and advance the DirSync cookie together only on success.
/// Process revocations and tombstones independently of active-user admission.
pub fn evaluate_sync_batch(
    accounts: &[Option<AccountSnapshot>],
    now_filetime: i64,
) -> Result<(), LdapResultCode> {
    if accounts.len() > MAX_BATCH_SIZE {
        return Err(InvalidCredentials);
    }
    let mut admitted = valid_time(now_filetime);
    for &account in accounts {
        admitted &= eligible(account, now_filetime);
    }
    admitted.then_some(()).ok_or(InvalidCredentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 133_500_000_000_000_000;
    const SECOND: i64 = 10_000_000;
    const AGE: i64 = 90 * 86_400 * SECOND;
    const LOCK: i64 = 30 * 60 * SECOND;
    const USER: AccountSnapshot = AccountSnapshot {
        user_account_control: 512,
        computed_user_account_control: 0,
        lockout_time: 0,
        lockout_duration: -LOCK,
        pwd_last_set: NOW - SECOND,
        max_pwd_age: -AGE,
        account_expires: 0,
    };

    fn refused(account: Option<AccountSnapshot>) {
        assert_eq!(evaluate_account(account, NOW), Err(InvalidCredentials));
        assert_eq!(
            evaluate_sync_batch(&[Some(USER), account], NOW),
            Err(InvalidCredentials)
        );
    }

    #[test]
    fn missing_disabled_locked_and_expired_have_one_refusal() {
        assert_eq!(InvalidCredentials as i64, 49);
        refused(None);
        for flag in [0x0002, 0x0010, 0x0080_0000, 0x0080_0012] {
            refused(Some(AccountSnapshot {
                user_account_control: 512 | flag | 0x0001_0000,
                ..USER
            }));
            refused(Some(AccountSnapshot {
                computed_user_account_control: flag,
                ..USER
            }));
        }
    }

    #[test]
    fn only_supported_normal_users_are_admitted() {
        for user_account_control in [512, 0x0201, 0x0240, 0x0010_0208, 66048] {
            let account = AccountSnapshot {
                user_account_control,
                ..USER
            };
            assert_eq!(evaluate_account(Some(account), NOW), Ok(()));
        }
        for user_account_control in [0, 0x1000, 0x1200, 0x0004_0200, 0x8000_0200, u32::MAX] {
            refused(Some(AccountSnapshot {
                user_account_control,
                ..USER
            }));
        }
    }

    #[test]
    fn stale_lockout_time_clears_only_at_the_auto_unlock_tick() {
        let locked = AccountSnapshot {
            lockout_time: NOW - LOCK,
            ..USER
        };
        assert_eq!(
            evaluate_account(Some(locked), NOW - 1),
            Err(InvalidCredentials)
        );
        assert_eq!(evaluate_account(Some(locked), NOW), Ok(()));
        assert_eq!(evaluate_account(Some(locked), NOW + 1), Ok(()));
        refused(Some(AccountSnapshot {
            computed_user_account_control: 0x10,
            ..locked
        }));
    }

    #[test]
    fn manual_unlock_sentinels_require_a_clear_lockout_time() {
        for lockout_duration in [0, i64::MIN] {
            let clear = AccountSnapshot {
                lockout_duration,
                max_pwd_age: i64::MIN,
                ..USER
            };
            let locked = AccountSnapshot {
                lockout_time: NOW,
                ..clear
            };
            for now in [NOW, LAST_FILETIME] {
                assert_eq!(evaluate_account(Some(clear), now), Ok(()));
                assert_eq!(evaluate_sync_batch(&[Some(clear)], now), Ok(()));
                assert_eq!(evaluate_account(Some(locked), now), Err(InvalidCredentials));
                assert_eq!(
                    evaluate_sync_batch(&[Some(locked)], now),
                    Err(InvalidCredentials)
                );
            }
        }
    }

    #[test]
    fn password_age_is_exclusive_and_exemptions_do_not_override_a_reset() {
        let old = AccountSnapshot {
            pwd_last_set: NOW - AGE,
            ..USER
        };
        assert_eq!(evaluate_account(Some(old), NOW - 1), Ok(()));
        refused(Some(old));
        assert_eq!(
            evaluate_account(Some(old), NOW + 1),
            Err(InvalidCredentials)
        );
        for exempt in [
            AccountSnapshot {
                user_account_control: 66048,
                ..old
            },
            AccountSnapshot {
                max_pwd_age: i64::MIN,
                ..old
            },
        ] {
            assert_eq!(evaluate_account(Some(exempt), NOW), Ok(()));
            for pwd_last_set in [i64::MIN, -1, 0, NOW + 1, i64::MAX] {
                refused(Some(AccountSnapshot {
                    pwd_last_set,
                    ..exempt
                }));
            }
            refused(Some(AccountSnapshot {
                account_expires: NOW,
                ..exempt
            }));
            refused(Some(AccountSnapshot {
                lockout_time: NOW,
                ..exempt
            }));
            refused(Some(AccountSnapshot {
                computed_user_account_control: 0x0080_0000,
                ..exempt
            }));
        }
    }

    #[test]
    fn account_expiry_accepts_both_never_sentinels_and_excludes_the_deadline() {
        for account_expires in [0, i64::MAX, NOW + 1, LAST_FILETIME] {
            let account = AccountSnapshot {
                account_expires,
                ..USER
            };
            assert_eq!(evaluate_account(Some(account), NOW), Ok(()));
        }
        for account_expires in [i64::MIN, -1, NOW - 1, NOW, LAST_FILETIME + 1] {
            refused(Some(AccountSnapshot {
                account_expires,
                ..USER
            }));
        }
    }

    #[test]
    fn invalid_times_intervals_and_deadline_overflow_fail_closed() {
        for now in [i64::MIN, -1, 0, LAST_FILETIME + 1, i64::MAX] {
            assert_eq!(evaluate_account(Some(USER), now), Err(InvalidCredentials));
            assert_eq!(evaluate_sync_batch(&[], now), Err(InvalidCredentials));
        }
        for lockout_time in [i64::MIN, -1, NOW, NOW + 1, i64::MAX] {
            refused(Some(AccountSnapshot {
                lockout_time,
                ..USER
            }));
        }
        for lockout_duration in [i64::MIN + 1, -LAST_FILETIME - 1, 1, i64::MAX] {
            refused(Some(AccountSnapshot {
                lockout_duration,
                ..USER
            }));
        }
        for max_pwd_age in [i64::MIN + 1, -LAST_FILETIME, 0, 1, i64::MAX] {
            refused(Some(AccountSnapshot {
                max_pwd_age,
                ..USER
            }));
        }
        let limit = AccountSnapshot {
            pwd_last_set: LAST_FILETIME,
            max_pwd_age: i64::MIN,
            ..USER
        };
        assert_eq!(evaluate_account(Some(limit), LAST_FILETIME), Ok(()));
        let overflow = AccountSnapshot {
            max_pwd_age: -1,
            ..limit
        };
        assert_eq!(
            evaluate_account(Some(overflow), LAST_FILETIME),
            Err(InvalidCredentials)
        );
    }

    #[test]
    fn sync_is_bounded_and_all_or_nothing_regardless_of_position() {
        let ok = Some(USER);
        let disabled = Some(AccountSnapshot {
            user_account_control: 514,
            ..USER
        });
        assert_eq!(evaluate_sync_batch(&[], NOW), Ok(()));
        assert_eq!(evaluate_sync_batch(&[ok; MAX_BATCH_SIZE], NOW), Ok(()));
        assert_eq!(
            evaluate_sync_batch(&[ok; MAX_BATCH_SIZE + 1], NOW),
            Err(InvalidCredentials)
        );
        for rows in [
            [disabled, ok, ok],
            [ok, disabled, ok],
            [ok, ok, disabled],
            [ok, None, disabled],
        ] {
            assert_eq!(evaluate_sync_batch(&rows, NOW), Err(InvalidCredentials));
        }
    }
}
