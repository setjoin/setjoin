//! RFC 2971 ID admission. Keep one guard per connection across STARTTLS and
//! login. Serialize observations and dispatch with the host's session gate.
//! The host bounds framing and continuations before assembling the complete
//! UTF-8 argument (without the command or final CRLF). Never log that argument.
#![forbid(unsafe_code)]

use crate::connection_budget::ConnectionId;
use crate::id_command_guard as id;
pub use id::{Policy, MAX_ARGUMENT_BYTES, MAX_FIELDS, MAX_KEY_BYTES, MAX_VALUE_BYTES};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

/// At most one attempt per minute before login, including malformed commands.
pub const PRE_AUTH_INTERVAL_SECONDS: i64 = 60;

/// Use the same listener-wide connection budget throughout this generation.
/// Its opaque connection IDs are issued starting at one.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: ConnectionId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub policy: Policy<'a>,
}

/// Only the host can assert pre-authentication or supply the admitted user.
/// A failed authorization check must never fall back to pre-authentication.
pub enum Access<'a> {
    Denied,
    PreAuth,
    Authenticated(&'a UserPrincipal),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    RateLimited,
    Parameters(id::Error),
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

/// Run only after the shared parser has checked the argument bound, rejected
/// controls in both strings, and proved any remaining CRLF is literal framing.
/// IMAP quoting can escape only ASCII backslash and double quote.
fn invisible(c: char) -> bool {
    (!c.is_ascii() && c.is_whitespace())
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
    next_pre_auth: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Error::AccessDenied);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            next_pre_auth: 0,
        })
    }

    /// Report closure even when authorization, policy or time is unavailable.
    /// A foreign observation cannot install or discover the first reason.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply nondecreasing whole seconds. Return only the static untagged
    /// response body. Pre-auth always gets ID NIL, even with disclosure enabled.
    pub fn check(
        &mut self,
        live: Live<'_>,
        access: Access<'_>,
        args: &str,
        now: i64,
    ) -> Result<&'static str, Error> {
        self.observe(live)?;
        let session = match access {
            Access::Denied => return Err(Error::AccessDenied),
            Access::PreAuth => id::Session::Unauthenticated,
            Access::Authenticated(user) => {
                require_direct_user(user, self.binding)?;
                id::Session::Authenticated
            }
        };
        self.check_parameters(session, live.policy, args, now)
    }

    fn check_parameters(
        &mut self,
        session: id::Session,
        policy: Policy<'_>,
        args: &str,
        now: i64,
    ) -> Result<&'static str, Error> {
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Error::InvalidTime);
        }
        let pre_auth = session == id::Session::Unauthenticated;
        let next = if pre_auth {
            if now < self.next_pre_auth {
                return Err(Error::RateLimited);
            }
            now.checked_add(PRE_AUTH_INTERVAL_SECONDS)
                .ok_or(Error::InvalidTime)?
        } else {
            self.next_pre_auth
        };

        // The shared parser validates the allowlist and pair ceiling before
        // reading input. Only client attempts spend the connection's slot.
        let parsed = id::guard(session, policy, args);
        if parsed == Err(id::Error::InvalidPolicy) {
            return Err(Error::InvalidPolicy);
        }
        self.last_now = now;
        self.next_pre_auth = next;
        let audit = parsed.map_err(Error::Parameters)?;
        if args.chars().any(invisible) {
            return Err(Error::Parameters(id::Error::ForbiddenCharacter));
        }
        Ok(audit.response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_budget::{self, ConnectionBudget};
    use std::{net::Ipv4Addr, time::Duration};

    fn connections() -> (Live<'static>, ConnectionId) {
        let mut budget = ConnectionBudget::new(connection_budget::Policy {
            max_connections: 2,
            max_per_ip: 2,
            max_per_user: 1,
            command_burst: 1,
            commands_per_second: 1,
            max_literal_bytes: 1024,
            max_session_literal_bytes: 2048,
            unauthenticated_timeout: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(300),
        })
        .unwrap();
        let mut open = || {
            budget
                .open(Ipv4Addr::LOCALHOST.into(), Duration::ZERO)
                .unwrap()
        };
        let live = Live {
            binding: Binding {
                tenant_id: 7,
                conn_id: open(),
                generation: Generation(3),
            },
            revoked: false,
            aborted: false,
            policy: Policy::default(),
        };
        (live, open())
    }

    #[test]
    fn binding_precedes_both_recording_and_disclosing_terminal_evidence() -> Result<(), Error> {
        let (live, other) = connections();
        let binding = live.binding;
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                tenant_id: -1,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(Error::AccessDenied)));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                conn_id: other,
                ..binding
            },
            Binding {
                generation: Generation(4),
                ..binding
            },
        ] {
            let mut guard = Guard::new(binding)?;
            let wrong = Live {
                binding: foreign,
                revoked: true,
                ..live
            };
            assert_eq!(guard.observe(wrong), Err(Error::AccessDenied));
            assert_eq!(guard.check(live, Access::PreAuth, "NIL", 0)?, "ID NIL");
            assert_eq!(
                guard.observe(Live {
                    aborted: true,
                    ..live
                }),
                Err(Error::Aborted)
            );
            assert_eq!(guard.observe(wrong), Err(Error::AccessDenied));
            assert_eq!(guard.observe(live), Err(Error::Aborted));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_bad_clock_policy_and_lost_authority() -> Result<(), Error> {
        let (live, _) = connections();
        for (revoked, aborted, reason) in [
            (true, false, Error::Revoked),
            (false, true, Error::Aborted),
            (true, true, Error::Revoked),
        ] {
            let mut guard = Guard::new(live.binding)?;
            let closed = Live {
                revoked,
                aborted,
                policy: Policy {
                    max_fields: 0,
                    ..live.policy
                },
                ..live
            };
            assert_eq!(guard.check(closed, Access::Denied, "", -1), Err(reason));
            assert_eq!(
                guard.check(live, Access::PreAuth, "NIL", i64::MAX),
                Err(reason)
            );
            assert_eq!(guard.observe(live), Err(reason));
            assert_eq!(guard.check(live, Access::PreAuth, "NIL", 0), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn bad_host_inputs_do_not_spend_credit_or_advance_time() -> Result<(), Error> {
        let (live, _) = connections();
        let mut guard = Guard::new(live.binding)?;
        for now in [-1, i64::MAX, i64::MAX - PRE_AUTH_INTERVAL_SECONDS + 1] {
            assert_eq!(
                guard.check(live, Access::PreAuth, "NIL", now),
                Err(Error::InvalidTime)
            );
        }
        assert_eq!(
            guard.check(live, Access::Denied, "NIL", 500),
            Err(Error::AccessDenied)
        );
        for policy in [
            Policy {
                max_fields: 0,
                ..live.policy
            },
            Policy {
                max_fields: MAX_FIELDS + 1,
                ..live.policy
            },
            Policy {
                allowed_keys: &["name", "NAME"],
                ..live.policy
            },
        ] {
            assert_eq!(
                guard.check(Live { policy, ..live }, Access::PreAuth, "NIL", 500),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(guard.check(live, Access::PreAuth, "()", 1)?, "ID NIL");
        assert_eq!(
            guard.check(live, Access::PreAuth, "NIL", 0),
            Err(Error::InvalidTime)
        );
        Ok(())
    }

    #[test]
    fn pre_auth_charges_bad_input_and_nil_without_extending_denials() -> Result<(), Error> {
        let (live, other) = connections();
        let mut guard = Guard::new(live.binding)?;
        let interval = PRE_AUTH_INTERVAL_SECONDS;
        assert_eq!(
            guard.check(live, Access::PreAuth, r#"("name" NIL "NaMe" "")"#, 0),
            Err(Error::Parameters(id::Error::DuplicateKey))
        );
        assert_eq!(
            guard.check(live, Access::PreAuth, "NIL", interval - 1),
            Err(Error::RateLimited)
        );
        let peer = Live {
            binding: Binding {
                conn_id: other,
                ..live.binding
            },
            ..live
        };
        assert_eq!(
            Guard::new(peer.binding)?.check(peer, Access::PreAuth, "NIL", 0)?,
            "ID NIL"
        );
        assert_eq!(
            guard.check(live, Access::PreAuth, "nil", interval)?,
            "ID NIL"
        );
        assert_eq!(
            guard.check(live, Access::PreAuth, "()", interval),
            Err(Error::RateLimited)
        );
        Ok(())
    }

    #[test]
    fn only_static_server_metadata_can_leave_the_guard() -> Result<(), Error> {
        let (mut live, _) = connections();
        live.policy.disclose_name_after_auth = true;
        let mut guard = Guard::new(live.binding)?;
        let args = r#"("name" "private client" "version" "private build" "os" "private host")"#;
        let result = guard.check(live, Access::PreAuth, args, 0);
        assert_eq!(format!("{result:?}"), r#"Ok("ID NIL")"#);
        let auth = id::Session::Authenticated;
        assert_eq!(
            guard.check_parameters(auth, live.policy, args, i64::MAX),
            Err(Error::InvalidTime)
        );
        assert_eq!(
            guard.check_parameters(auth, live.policy, args, 1)?,
            r#"ID ("name" "Setjoin")"#
        );
        assert_eq!(
            guard.check_parameters(auth, Policy::default(), args, 1)?,
            "ID NIL"
        );
        let denied = guard.check_parameters(auth, live.policy, r#"("private" "client")"#, 1);
        assert_eq!(format!("{denied:?}"), "Err(Parameters(KeyNotAllowed))");
        Ok(())
    }

    #[test]
    fn pair_count_and_decoded_octets_include_exact_rfc_boundaries() -> Result<(), Error> {
        let (live, _) = connections();
        let keys: Vec<_> = (0..30).map(|i| format!("k{i:029}")).collect();
        let allowed_keys: Vec<_> = keys.iter().map(String::as_str).collect();
        let live = Live {
            policy: Policy {
                allowed_keys: &allowed_keys,
                ..live.policy
            },
            ..live
        };
        let check = |args: &str| Guard::new(live.binding)?.check(live, Access::PreAuth, args, 0);
        let pairs = keys
            .iter()
            .map(|k| format!(r#""{k}" NIL"#))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(check(&format!("({pairs})"))?, "ID NIL");
        assert_eq!(
            check(&format!(r#"({pairs} "extra" NIL)"#)),
            Err(Error::Parameters(id::Error::TooManyFields))
        );
        let key = &keys[0];
        assert_eq!(
            check(&format!(r#"("{key}x" NIL)"#)),
            Err(Error::Parameters(id::Error::KeyTooLong))
        );
        let value = "é".repeat(512);
        assert_eq!(
            check(&format!("({{30}}\r\n{key} {{1024}}\r\n{value})"))?,
            "ID NIL"
        );
        assert_eq!(
            check(&format!(r#"("{key}" "{value}x")"#)),
            Err(Error::Parameters(id::Error::ValueTooLong))
        );
        assert_eq!(
            check(&format!("(\"{key}\" {{1025}}\r\n")),
            Err(Error::Parameters(id::Error::ValueTooLong))
        );
        assert_eq!(
            check(&"x".repeat(MAX_ARGUMENT_BYTES + 1)),
            Err(Error::Parameters(id::Error::ArgumentTooLong))
        );
        Ok(())
    }

    #[test]
    fn unsafe_text_is_denied_in_keys_quoted_values_and_literal_payloads() {
        let (live, _) = connections();
        let chars = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain("\u{a0}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{180e}\u{2800}\u{3000}\u{3164}\u{feff}\u{ffa0}".chars());
        for c in chars {
            for args in [
                format!(r#"("na{c}me" NIL)"#),
                format!(r#"("name" "x{c}y")"#),
                format!("(\"os\" {{{}}}\r\n{c})", c.len_utf8()),
            ] {
                let mut guard = Guard::new(live.binding).unwrap();
                assert!(matches!(
                    guard.check(live, Access::PreAuth, &args, 0),
                    Err(Error::Parameters(_))
                ));
            }
        }
    }
}
