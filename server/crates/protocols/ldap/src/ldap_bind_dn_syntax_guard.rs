//! Pre-authentication checks for Simple Bind using textual GAL DNs. Clear the
//! previous principal first. Keep one guard per server connection generation
//! and serialize observations with admission. TLS, threat checks, credential
//! verification and principal authorization remain separate.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{validate_dn, DnError};
pub use crate::dn_depth_guard::{MAX_AVAS_PER_RDN, MAX_DN_BYTES, MAX_RDNS};
use std::str::Chars;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Revoked,
    Aborted,
}

/// Trusted tenant configuration. Limits are inclusive and apply to the
/// whole wire name, including the nonempty configured base.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub base_dn: &'a str,
    pub allow_anonymous: bool,
    pub max_dn_bytes: usize,
    pub max_rdn_depth: usize,
    pub max_avas_per_rdn: usize,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
}

/// Original, untrimmed DN and password octet count from the same Simple Bind.
pub struct SimpleBind<'a> {
    pub dn: &'a str,
    pub password_len: usize,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Leave the connection without a principal or directory rights.
    Anonymous,
    /// Resolve and authenticate the original DN under this tenant.
    Named,
}

/// Internal categories only. Never return a matched DN or echo input fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    BindingMismatch,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    AnonymousDenied,
    MissingPassword,
    InvalidDn(DnError),
    DuplicateAttribute,
    OutOfScope,
}

pub struct LdapBindDnSyntaxGuard {
    binding: Binding,
    state: State,
    last_now: i64,
}

impl LdapBindDnSyntaxGuard {
    pub fn new(binding: Binding) -> Result<Self, Denied> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(Denied::BindingMismatch);
        }
        Ok(Self {
            binding,
            state: State::Active,
            last_now: 0,
        })
    }

    /// Also use between requests when the policy or clock is unavailable.
    /// Only this exact binding can set or see its first terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denied> {
        if binding != self.binding {
            return Err(Denied::BindingMismatch);
        }
        if self.state == State::Active && state != State::Active {
            self.state = state;
        }
        match self.state {
            State::Active => Ok(()),
            State::Revoked => Err(Denied::Revoked),
            State::Aborted => Err(Denied::Aborted),
        }
    }

    /// Supply current server evidence and monotonic time. A valid clock
    /// sample under valid policy advances the floor even on client errors.
    pub fn admit(
        &mut self,
        live: Live<'_>,
        request: SimpleBind<'_>,
        now: i64,
    ) -> Result<Admission, Denied> {
        self.observe(live.binding, live.state)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denied::InvalidTime);
        }
        live.policy.validate()?;
        self.last_now = now;

        // RFC 4513 anonymous Simple Bind requires both fields to be empty.
        if request.dn.is_empty() {
            return if live.policy.allow_anonymous && request.password_len == 0 {
                Ok(Admission::Anonymous)
            } else {
                Err(Denied::AnonymousDenied)
            };
        }
        if request.password_len == 0 {
            return Err(Denied::MissingPassword);
        }
        live.policy.check_dn(request.dn)?;
        Ok(Admission::Named)
    }
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denied> {
        if !(1..=MAX_DN_BYTES).contains(&self.max_dn_bytes)
            || !(1..=MAX_RDNS).contains(&self.max_rdn_depth)
            || !(1..=MAX_AVAS_PER_RDN).contains(&self.max_avas_per_rdn)
        {
            return Err(Denied::InvalidPolicy);
        }
        self.check_dn(self.base_dn).map_err(|err| match err {
            Denied::InvalidDn(DnError::AllocationFailed) => err,
            _ => Denied::InvalidPolicy,
        })
    }

    fn check_dn(self, dn: &str) -> Result<(), Denied> {
        use Denied::InvalidDn;
        if dn.len() > self.max_dn_bytes {
            return Err(InvalidDn(DnError::TooLong));
        }
        // The shared GAL validator owns the RFC 4514 grammar, attribute
        // allowlist, escape budget and per-AVA UTF-8 checks.
        validate_dn(dn).map_err(InvalidDn)?;
        let mut decoded = Vec::new();
        decoded
            .try_reserve_exact(dn.len())
            .map_err(|_| InvalidDn(DnError::AllocationFailed))?;
        let mut input = dn.chars();
        let mut in_scope = false;
        for _ in 0..self.max_rdn_depth {
            // Like the GAL search guard, compare the validated wire spelling
            // with ASCII folding only. Never split or reparse decoded text.
            in_scope |= input.as_str().eq_ignore_ascii_case(self.base_dn);
            let mut seen = 0;
            let mut remaining = self.max_avas_per_rdn;
            loop {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(InvalidDn(DnError::TooManyAvas))?;
                let (name, rest) = input
                    .as_str()
                    .split_once('=')
                    .ok_or(InvalidDn(DnError::InvalidSyntax))?;
                let bit = attribute_bit(name).ok_or(InvalidDn(DnError::UnsupportedAttribute))?;
                if seen & bit != 0 {
                    return Err(Denied::DuplicateAttribute);
                }
                seen |= bit;
                input = rest.chars();
                match check_value(&mut input, &mut decoded).map_err(InvalidDn)? {
                    Some('+') => continue,
                    Some(',') => break,
                    None => return in_scope.then_some(()).ok_or(Denied::OutOfScope),
                    _ => return Err(InvalidDn(DnError::InvalidSyntax)),
                }
            }
        }
        Err(InvalidDn(DnError::TooDeep))
    }
}

// Give each GAL naming attribute and its exact RFC 4519 alias the same bit.
fn attribute_bit(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("cn") || name == "2.5.4.3" {
        Some(1)
    } else if name.eq_ignore_ascii_case("ou") || name == "2.5.4.11" {
        Some(2)
    } else if name.eq_ignore_ascii_case("uid") || name == "0.9.2342.19200300.100.1.1" {
        Some(4)
    } else if name.eq_ignore_ascii_case("dc") || name == "0.9.2342.19200300.100.1.25" {
        Some(8)
    } else {
        None
    }
}

// Consume one already validated assertion. Escapes only shrink the wire
// bytes, so the single DN-sized buffer suffices for every value.
fn check_value(input: &mut Chars<'_>, decoded: &mut Vec<u8>) -> Result<Option<char>, DnError> {
    decoded.clear();
    let boundary = loop {
        match input.next() {
            boundary @ (None | Some('+' | ',')) => break boundary,
            Some('\\') => {
                let first = input.next().ok_or(DnError::InvalidEscape)?;
                let octet = if let Some(high) = first.to_digit(16) {
                    let low = input
                        .next()
                        .and_then(|c| c.to_digit(16))
                        .ok_or(DnError::InvalidEscape)?;
                    (high << 4) | low
                } else {
                    u32::from(first)
                };
                decoded.push(u8::try_from(octet).map_err(|_| DnError::InvalidEscape)?);
            }
            Some(c) => decoded.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    };
    let text = std::str::from_utf8(decoded).map_err(|_| DnError::InvalidText)?;
    if text.chars().any(forbidden) {
        return Err(DnError::InvalidText);
    }
    Ok(boundary)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{Admission::*, Denied::*, *};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 19,
        generation: 3,
    };
    const POLICY: Policy<'static> = Policy {
        base_dn: "dc=example,dc=test",
        allow_anonymous: false,
        max_dn_bytes: MAX_DN_BYTES,
        max_rdn_depth: MAX_RDNS,
        max_avas_per_rdn: MAX_AVAS_PER_RDN,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };
    const NAME: &str = "cn=a,dc=example,dc=test";

    fn named(dn: &str) -> SimpleBind<'_> {
        SimpleBind {
            dn,
            password_len: 1,
        }
    }

    fn check(dn: &str) -> Result<Admission, Denied> {
        LdapBindDnSyntaxGuard::new(BINDING)?.admit(LIVE, named(dn), 0)
    }

    #[test]
    fn only_explicit_anonymous_policy_and_two_empty_fields_admit_anonymous() -> Result<(), Denied> {
        let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
        let empty = || SimpleBind {
            dn: "",
            password_len: 0,
        };
        assert_eq!(guard.admit(LIVE, empty(), 0), Err(AnonymousDenied));
        let mut live = LIVE;
        live.policy.allow_anonymous = true;
        assert_eq!(guard.admit(live, empty(), 0), Ok(Anonymous));
        assert_eq!(guard.admit(live, named(""), 0), Err(AnonymousDenied));
        assert_eq!(
            guard.admit(
                live,
                SimpleBind {
                    dn: NAME,
                    ..empty()
                },
                0
            ),
            Err(MissingPassword)
        );
        for dn in [
            " ",
            "\t",
            "\0",
            "\u{3164}",
            "cn=",
            "cn= ,dc=example,dc=test",
        ] {
            assert!(guard.admit(live, named(dn), 0).is_err());
        }
        live.policy.base_dn = "";
        assert_eq!(guard.admit(live, empty(), 1), Err(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn escaped_separators_are_data_and_never_decoded_again() {
        for dn in [
            POLICY.base_dn,
            r"CN=a\,b\+c+uid=x\2Cy\2bz,OU=研发,DC=EXAMPLE,Dc=Test",
            r"cn=J\C3\b6rg,dc=example,dc=test",
            r"cn=\ a\ +uid=\23b\20,dc=example,dc=test",
            r#"cn=\#a\;b\<c\>d\"e\\f\=g,dc=example,dc=test"#,
            r"2.5.4.3=abc\\00,dc=example,dc=test",
            r"cn=abc\5c00,dc=example,dc=test",
            r"cn=a\\,dc=example,dc=test",
        ] {
            assert_eq!(check(dn), Ok(Named));
        }
    }

    #[test]
    fn base_must_start_at_an_actual_rdn_and_cover_the_entire_tail() {
        for dn in [
            "cn=a,dc=other,dc=test",
            "cn=a,dc=example,dc=test,dc=other",
            "cn=a,dc=example,dc=testing",
            "cn=a+dc=example,dc=test",
            "cn=adc=example,dc=test",
            r"cn=a\,dc=example,dc=test",
            r"cn=a\\\,dc=example,dc=test",
            r"cn=a\2cdc=example,dc=test",
            r"cn=a,dc=example\,dc=test",
        ] {
            assert_eq!(check(dn), Err(OutOfScope));
        }
    }

    #[test]
    fn refuses_malformed_attributes_values_escapes_and_utf8() {
        for prefix in [
            "cn",
            "=a",
            " cn=a",
            "cn =a",
            "cn=",
            "cn= a",
            "cn=a ",
            "cn=a +uid=b",
            "cn=#040161",
            "cn=a;b",
            "cn=\"a\"",
            "cn=a<b",
            "cn=a>",
            "cn=a,b",
            "cn=a+b",
            "cn=a+",
            "cn=a,",
            "cn=a++uid=b",
            "cn;binary=a",
            "2.5.4.03=a",
            r"cn=\ ",
            r"cn=\g",
            r"cn=\0",
            r"cn=\0z",
            r"cn=\é",
            r"cn=\ff",
            r"cn=\c0\80",
            r"cn=\c3+uid=\a9",
            r"cn=\ed\a0\80",
            r"cn=\e2\80",
        ] {
            assert!(matches!(
                check(&format!("{prefix},{}", POLICY.base_dn)),
                Err(InvalidDn(_))
            ));
        }
        assert_eq!(check(r"cn=a\"), Err(InvalidDn(DnError::InvalidEscape)));
    }

    #[test]
    fn rejects_raw_and_hex_escaped_controls_whitespace_and_invisibles() {
        let forbidden = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{1680}',
                '\u{180e}',
                '\u{2007}',
                '\u{202f}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e007f}',
            ])
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}');
        for c in forbidden {
            let hex: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02x}"))
                .collect();
            for value in [c.to_string(), hex] {
                let dn = format!("cn=a+uid=b{value}c,{}", POLICY.base_dn);
                assert_eq!(check(&dn), Err(InvalidDn(DnError::InvalidText)));
            }
        }
    }

    #[test]
    fn duplicates_include_case_variants_and_numeric_aliases_only_within_one_rdn() {
        for rdn in [
            "cn=a+uid=b+CN=c",
            "CN=a+2.5.4.3=b",
            "2.5.4.11=a+Ou=b",
            "Uid=a+0.9.2342.19200300.100.1.1=b",
            "dc=a+0.9.2342.19200300.100.1.25=b",
            r"cn=a\+b+cn=c",
            "cn=a,ou=b+ou=c",
        ] {
            assert_eq!(
                check(&format!("{rdn},{}", POLICY.base_dn)),
                Err(DuplicateAttribute)
            );
        }
        assert_eq!(check("cn=a+uid=b,cn=c+uid=d,dc=example,dc=test"), Ok(Named));
    }

    #[test]
    fn tenant_limits_count_wire_bytes_and_real_boundaries() -> Result<(), Denied> {
        let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
        let mut live = LIVE;
        let dn = r"cn=é\,b\+c+uid=\2c,dc=example,dc=test";
        live.policy.max_dn_bytes = dn.len();
        live.policy.max_rdn_depth = 3;
        live.policy.max_avas_per_rdn = 2;
        assert_eq!(guard.admit(live, named(dn), 0), Ok(Named));
        live.policy.max_dn_bytes -= 1;
        assert_eq!(
            guard.admit(live, named(dn), 0),
            Err(InvalidDn(DnError::TooLong))
        );
        live.policy.max_dn_bytes = MAX_DN_BYTES;
        live.policy.max_avas_per_rdn = 1;
        assert_eq!(
            guard.admit(live, named(dn), 0),
            Err(InvalidDn(DnError::TooManyAvas))
        );
        live.policy.max_rdn_depth = 2;
        assert_eq!(
            guard.admit(live, named(NAME), 0),
            Err(InvalidDn(DnError::TooDeep))
        );
        assert_eq!(guard.admit(live, named(POLICY.base_dn), 0), Ok(Named));
        Ok(())
    }

    #[test]
    fn hard_ceilings_are_inclusive() {
        let full = format!(
            "cn=a{},{}",
            "x".repeat(MAX_DN_BYTES - NAME.len()),
            POLICY.base_dn
        );
        assert_eq!(check(&full), Ok(Named));
        assert_eq!(check(&format!("{full}x")), Err(InvalidDn(DnError::TooLong)));
        let deep = format!("{}{}", "ou=a,".repeat(MAX_RDNS - 2), POLICY.base_dn);
        assert_eq!(check(&deep), Ok(Named));
        assert_eq!(
            check(&format!("cn=a,{deep}")),
            Err(InvalidDn(DnError::TooDeep))
        );
        let wide = "cn=a+uid=b+ou=c+dc=d";
        assert_eq!(check(&format!("{wide},{}", POLICY.base_dn)), Ok(Named));
        assert_eq!(
            check(&format!("{wide}+cn=e,{}", POLICY.base_dn)),
            Err(InvalidDn(DnError::TooManyAvas))
        );
    }

    #[test]
    fn invalid_policy_never_advances_the_clock_or_falls_back() -> Result<(), Denied> {
        let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
        for policy in [
            Policy {
                max_dn_bytes: 0,
                ..POLICY
            },
            Policy {
                max_dn_bytes: MAX_DN_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_rdn_depth: 0,
                ..POLICY
            },
            Policy {
                max_rdn_depth: MAX_RDNS + 1,
                ..POLICY
            },
            Policy {
                max_avas_per_rdn: 0,
                ..POLICY
            },
            Policy {
                max_avas_per_rdn: usize::MAX,
                ..POLICY
            },
            Policy {
                max_dn_bytes: POLICY.base_dn.len() - 1,
                ..POLICY
            },
            Policy {
                max_rdn_depth: 1,
                ..POLICY
            },
            Policy {
                base_dn: "cn=a+uid=b",
                max_avas_per_rdn: 1,
                ..POLICY
            },
            Policy {
                base_dn: "dc=a+DC=b",
                ..POLICY
            },
            Policy {
                base_dn: r"dc=a\00",
                ..POLICY
            },
            Policy {
                base_dn: "ou=a\u{fe0f}",
                ..POLICY
            },
            Policy {
                base_dn: "dc=a,",
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, named(NAME), 99),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.admit(LIVE, named(NAME), 1), Ok(Named));
        }
        Ok(())
    }

    #[test]
    fn time_must_be_nonnegative_monotonic_and_below_max() -> Result<(), Denied> {
        let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
        assert_eq!(guard.admit(LIVE, named(NAME), -1), Err(InvalidTime));
        assert_eq!(guard.admit(LIVE, named(NAME), 0), Ok(Named));
        assert_eq!(guard.admit(LIVE, named(""), 4), Err(AnonymousDenied));
        assert_eq!(guard.admit(LIVE, named(NAME), 3), Err(InvalidTime));
        assert_eq!(guard.admit(LIVE, named(NAME), i64::MAX), Err(InvalidTime));
        assert_eq!(guard.admit(LIVE, named(NAME), 4), Ok(Named));
        Ok(())
    }

    #[test]
    fn only_the_exact_valid_binding_can_set_or_read_a_latch() -> Result<(), Denied> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(
                LdapBindDnSyntaxGuard::new(binding),
                Err(BindingMismatch)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 20,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
        ] {
            let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
            assert_eq!(guard.observe(binding, State::Revoked), Err(BindingMismatch));
            assert_eq!(guard.admit(LIVE, named(NAME), 1), Ok(Named));
            assert_eq!(guard.observe(BINDING, State::Aborted), Err(Aborted));
            assert_eq!(
                guard.admit(Live { binding, ..LIVE }, named(NAME), -1),
                Err(BindingMismatch)
            );
            assert_eq!(guard.observe(BINDING, State::Active), Err(Aborted));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_request() -> Result<(), Denied> {
        for (state, reason, later) in [
            (State::Revoked, Revoked, State::Aborted),
            (State::Aborted, Aborted, State::Revoked),
        ] {
            let mut guard = LdapBindDnSyntaxGuard::new(BINDING)?;
            let mut live = Live { state, ..LIVE };
            live.policy.max_dn_bytes = 0;
            assert_eq!(guard.admit(live, named(""), -1), Err(reason));
            assert_eq!(guard.observe(BINDING, later), Err(reason));
            assert_eq!(guard.admit(LIVE, named(NAME), i64::MAX), Err(reason));
            assert_eq!(guard.admit(LIVE, named(NAME), 1), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn diagnostics_only_expose_categories() {
        let outcome = check(r"cn=private\00hidden,dc=example,dc=test");
        assert_eq!(format!("{outcome:?}"), "Err(InvalidDn(InvalidText))");
        assert_eq!(format!("{:?}", check(NAME)), "Ok(Named)");
    }
}
