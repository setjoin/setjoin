//! Structural admission for one grant session, before decoding MCP arguments
//! into a map. Serialize observations and dispatch through the same instance.
//! Supply trusted grant snapshots and a fresh PolicyGate principal. Preserve
//! terminal state across reconnects or invalidate the grant on state loss.
//! Tool permissions, field schemas and human confirmation remain separate.
#![forbid(unsafe_code)]

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use setjoin_authz::principals::AgentPrincipal;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::{collections::HashSet, fmt};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub grant_id: &'a str,
    pub generation: Generation,
}

/// The root object has depth one. Keys and array elements are counted
/// across the entire document. Each decoded key and string value has a
/// UTF-8 byte limit. The wire limit includes escapes and whitespace.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: usize,
    pub max_keys: usize,
    pub max_array_elements: usize,
    pub max_string_bytes: usize,
    pub max_payload_bytes: usize,
}

/// Maximum configurable limits. A session may lower any dimension independently.
pub const HARD_LIMITS: Policy = Policy {
    max_depth: 32,
    max_keys: 4096,
    max_array_elements: 4096,
    max_string_bytes: 256 * 1024,
    max_payload_bytes: 1024 * 1024,
};

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_keys).contains(&self.max_keys)
            || !(1..=ceiling.max_array_elements).contains(&self.max_array_elements)
            || !(1..=ceiling.max_string_bytes).contains(&self.max_string_bytes)
            || !(2..=ceiling.max_payload_bytes).contains(&self.max_payload_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct LiveGrant<'a> {
    pub binding: Binding<'a>,
    pub revoked: bool,
    pub kill_switch: bool,
    pub eligible: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    Killed,
    Revoked,
}

/// Internal codes only. Never retain input, parser diagnostics or identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Fenced(Fence),
    Unauthorized,
    InvalidTime,
    InvalidPolicy,
    InvalidArguments,
}

pub struct ToolArgSchemaGuard<'a> {
    binding: Binding<'a>,
    ceiling: Policy,
    fence: Option<Fence>,
    last_now: i64,
}

impl<'a> ToolArgSchemaGuard<'a> {
    pub fn new(binding: Binding<'a>, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.grant_id.len() != 36
            || parse_nonzero_uuid(binding.grant_id).as_deref() != Some(binding.grant_id)
        {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate(HARD_LIMITS)?;
        Ok(Self {
            binding,
            ceiling,
            fence: None,
            last_now: 0,
        })
    }

    /// Record authoritative events even when a principal can no longer be
    /// minted. Only the first matching terminal reason is retained.
    pub fn observe(&mut self, live: LiveGrant<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if live.kill_switch {
            self.fence.get_or_insert(Fence::Killed);
        } else if live.revoked {
            self.fence.get_or_insert(Fence::Revoked);
        }
        if let Some(reason) = self.fence {
            return Err(Denial::Fenced(reason));
        }
        Ok(())
    }

    /// Check the original bytes immediately before dispatch. A parsed JSON
    /// value would already have lost duplicate names and the wire length.
    /// Supply nondecreasing server time, starting at zero or later.
    pub fn validate(
        &mut self,
        agent: &AgentPrincipal,
        live: LiveGrant<'_>,
        payload: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, payload, now, || {
            agent.domain_id().map(|tenant_id| Binding {
                tenant_id,
                user_id: agent.user(),
                grant_id: agent.grant_id(),
                generation: agent.generation(),
            })
        })
    }

    fn check<'b>(
        &mut self,
        live: LiveGrant<'_>,
        payload: &[u8],
        now: i64,
        principal: impl FnOnce() -> Option<Binding<'b>>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if principal() != Some(self.binding) || !live.eligible {
            return Err(Denial::Unauthorized);
        }
        if now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.ceiling)?;
        validate_object(payload, live.policy)?;
        self.last_now = now;
        Ok(())
    }
}

// Like setjoin_contracts::json::Document, visit every decoded name and
// value. Enforce budgets during that pass, before building any value tree.
fn validate_object(payload: &[u8], policy: Policy) -> Result<(), Denial> {
    if payload.len() > policy.max_payload_bytes {
        return Err(Denial::InvalidArguments);
    }
    let mut decoder = serde_json::Deserializer::from_slice(payload);
    let mut budget = Budget {
        keys_left: policy.max_keys,
        elements_left: policy.max_array_elements,
        string_limit: policy.max_string_bytes,
    };
    decoder
        .deserialize_map(Node {
            budget: &mut budget,
            depth_left: policy.max_depth,
            array_element: false,
        })
        .and_then(|()| decoder.end())
        .map_err(|_| Denial::InvalidArguments)
}

struct Budget {
    keys_left: usize,
    elements_left: usize,
    string_limit: usize,
}

fn consume<E: Error>(remaining: usize) -> Result<usize, E> {
    remaining.checked_sub(1).ok_or_else(|| E::custom("limit"))
}

struct Node<'a> {
    budget: &'a mut Budget,
    depth_left: usize,
    array_element: bool,
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        if self.array_element {
            self.budget.elements_left = consume(self.budget.elements_left)?;
        }
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON arguments")
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<(), E> {
        if !value.is_finite() || (value == 0.0 && value.is_sign_negative()) {
            return Err(E::custom("invalid number"));
        }
        Ok(())
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<(), E> {
        check_text(text, self.budget.string_limit)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let depth_left = consume(self.depth_left)?;
        while seq
            .next_element_seed(Node {
                budget: self.budget,
                depth_left,
                array_element: true,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let depth_left = consume(self.depth_left)?;
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key_seed(Key(self.budget))? {
            keys.try_reserve(1).map_err(|_| A::Error::custom("limit"))?;
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate key"));
            }
            map.next_value_seed(Node {
                budget: self.budget,
                depth_left,
                array_element: false,
            })?;
        }
        Ok(())
    }
}

struct Key<'a>(&'a mut Budget);

impl<'de> DeserializeSeed<'de> for Key<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<String, D::Error> {
        self.0.keys_left = consume(self.0.keys_left)?;
        decoder.deserialize_str(self)
    }
}

impl Visitor<'_> for Key<'_> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an argument name")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<String, E> {
        check_text(text, self.0.string_limit)?;
        if matches!(text, "__proto__" | "constructor" | "prototype") {
            return Err(E::custom("forbidden key"));
        }
        let mut key = String::new();
        key.try_reserve_exact(text.len())
            .map_err(|_| E::custom("limit"))?;
        key.push_str(text);
        Ok(key)
    }
}

fn check_text<E: Error>(text: &str, limit: usize) -> Result<(), E> {
    if text.len() > limit || text.chars().any(forbidden) {
        return Err(E::custom("invalid text"));
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_depth: 4,
        max_keys: 8,
        max_array_elements: 6,
        max_string_bytes: 32,
        max_payload_bytes: 256,
    };

    fn binding() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(23).unwrap(),
            grant_id: "00000000-0000-4000-8000-00000000000a",
            generation: Generation(2),
        }
    }

    fn live() -> LiveGrant<'static> {
        LiveGrant {
            binding: binding(),
            eligible: true,
            revoked: false,
            kill_switch: false,
            policy: POLICY,
        }
    }

    fn guard() -> ToolArgSchemaGuard<'static> {
        ToolArgSchemaGuard::new(binding(), POLICY).unwrap()
    }

    #[test]
    fn rejects_invalid_session_identities() {
        for key in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                grant_id: "",
                ..binding()
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..binding()
            },
            Binding {
                grant_id: "00000000-0000-4000-8000-00000000000A",
                ..binding()
            },
        ] {
            assert!(matches!(
                ToolArgSchemaGuard::new(key, POLICY),
                Err(WrongBinding)
            ));
        }
    }

    #[test]
    fn foreign_evidence_cannot_read_or_set_a_fence_and_principals_must_match() {
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(24).unwrap(),
                ..binding()
            },
            Binding {
                grant_id: "00000000-0000-4000-8000-00000000000b",
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(3),
                ..binding()
            },
        ] {
            let mut session = guard();
            let foreign = LiveGrant {
                binding: other,
                revoked: true,
                ..live()
            };
            assert_eq!(session.observe(foreign), Err(WrongBinding));
            assert_eq!(
                session.check(live(), b"{}", 1, || Some(other)),
                Err(Unauthorized)
            );
            assert_eq!(session.check(live(), b"{}", 1, || None), Err(Unauthorized));
            assert_eq!(session.check(live(), b"{}", 1, || Some(binding())), Ok(()));
            assert_eq!(
                session.observe(LiveGrant {
                    kill_switch: true,
                    ..live()
                }),
                Err(Fenced(Fence::Killed))
            );
            assert_eq!(session.observe(foreign), Err(WrongBinding));
        }
    }

    #[test]
    fn first_matching_fence_wins_before_authority_clock_policy_or_bytes() {
        for (revoked, kill_switch, reason) in [
            (true, false, Fence::Revoked),
            (false, true, Fence::Killed),
            (true, true, Fence::Killed),
        ] {
            let mut session = guard();
            let invalid = LiveGrant {
                eligible: false,
                policy: Policy {
                    max_depth: 0,
                    ..POLICY
                },
                ..live()
            };
            let terminal = LiveGrant {
                revoked,
                kill_switch,
                ..invalid
            };
            let denied = Err(Fenced(reason));
            assert_eq!(
                session.check(terminal, b"", i64::MIN, || unreachable!()),
                denied
            );
            assert_eq!(session.check(invalid, b"", -1, || unreachable!()), denied);
            assert_eq!(
                session.observe(LiveGrant {
                    revoked: !revoked,
                    kill_switch: !kill_switch,
                    ..live()
                }),
                denied
            );
            assert_eq!(session.check(live(), b"{}", 1, || Some(binding())), denied);
            assert_eq!(session.last_now, 0);
        }
    }

    #[test]
    fn observation_without_a_principal_is_independently_terminal() {
        let mut session = guard();
        assert_eq!(
            session.observe(LiveGrant {
                revoked: true,
                ..live()
            }),
            Err(Fenced(Fence::Revoked))
        );
        assert_eq!(session.observe(live()), Err(Fenced(Fence::Revoked)));
    }

    #[test]
    fn invalid_policies_cannot_advance_time_or_relax_a_ceiling() {
        let mut session = guard();
        for (limits, hard_limit) in [(HARD_LIMITS, true), (POLICY, false)] {
            for policy in [
                Policy {
                    max_depth: 0,
                    ..limits
                },
                Policy {
                    max_keys: 0,
                    ..limits
                },
                Policy {
                    max_array_elements: 0,
                    ..limits
                },
                Policy {
                    max_string_bytes: 0,
                    ..limits
                },
                Policy {
                    max_payload_bytes: 1,
                    ..limits
                },
                Policy {
                    max_depth: limits.max_depth + 1,
                    ..limits
                },
                Policy {
                    max_keys: limits.max_keys + 1,
                    ..limits
                },
                Policy {
                    max_array_elements: limits.max_array_elements + 1,
                    ..limits
                },
                Policy {
                    max_string_bytes: limits.max_string_bytes + 1,
                    ..limits
                },
                Policy {
                    max_payload_bytes: limits.max_payload_bytes + 1,
                    ..limits
                },
                Policy {
                    max_payload_bytes: usize::MAX,
                    ..limits
                },
            ] {
                if hard_limit {
                    assert!(matches!(
                        ToolArgSchemaGuard::new(binding(), policy),
                        Err(InvalidPolicy)
                    ));
                }
                let snapshot = LiveGrant { policy, ..live() };
                assert_eq!(
                    session.check(snapshot, b"{}", i64::MAX, || Some(binding())),
                    Err(InvalidPolicy)
                );
            }
        }
        assert_eq!(session.check(live(), b"{}", 0, || Some(binding())), Ok(()));
    }

    #[test]
    fn only_accepted_calls_advance_time_and_live_restrictions_apply() {
        let mut session = guard();
        let actor = || Some(binding());
        assert_eq!(session.check(live(), b"{}", -1, actor), Err(InvalidTime));
        let disabled = LiveGrant {
            eligible: false,
            ..live()
        };
        assert_eq!(
            session.check(disabled, b"{}", 100, actor),
            Err(Unauthorized)
        );
        let strict = LiveGrant {
            policy: Policy {
                max_keys: 1,
                ..POLICY
            },
            ..live()
        };
        let args = br#"{"a":0,"b":1}"#;
        assert_eq!(
            session.check(strict, args, 99, actor),
            Err(InvalidArguments)
        );
        assert_eq!(session.check(live(), args, 8, actor), Ok(()));
        assert_eq!(session.check(live(), args, 7, actor), Err(InvalidTime));
        assert_eq!(session.check(live(), args, 8, actor), Ok(()));
    }

    #[test]
    fn requires_one_complete_utf8_object() {
        assert_eq!(validate_object(b" \t{}\r\n", POLICY), Ok(()));
        for bytes in [
            b"".as_slice(),
            b"null",
            b"[]",
            b"1",
            b"true",
            br#""str""#,
            b"{}{}",
            b"{}junk",
            b"{",
            br#"{"a":1,}"#,
            b"{\"x\":\"\xff\"}",
            br#"{"x":"\uD800"}"#,
            br#"{"\udfff":null}"#,
            br#"{"x":[1,]}"#,
        ] {
            assert_eq!(validate_object(bytes, POLICY), Err(InvalidArguments));
        }
    }

    #[test]
    fn checks_decoded_names_per_object_before_any_map_can_collapse_duplicates() {
        for text in [
            r#"{"a":0,"a":1}"#,
            r#"{"x":[{"a":true,"\u0061":false}]}"#,
            r#"{"😀":1,"\ud83d\ude00":2}"#,
            r#"{"__proto__":null}"#,
            r#"{"x":[{"\u005f_proto__":{}}]}"#,
            r#"{"x":{"constr\u0075ctor":1}}"#,
            r#"{"x":[{"prototype":2}]}"#,
        ] {
            assert_eq!(
                validate_object(text.as_bytes(), POLICY),
                Err(InvalidArguments)
            );
        }
        let siblings = br#"{"a":[{"a":"constructor"},{"a":"__proto__"}]}"#;
        assert_eq!(validate_object(siblings, POLICY), Ok(()));
    }

    #[test]
    fn nesting_and_document_wide_counts_are_inclusive() {
        let args = br#"{"a":[{"b":[0,1]}],"c":[2,3]}"#;
        let exact = Policy {
            max_depth: 4,
            max_keys: 3,
            max_array_elements: 5,
            ..POLICY
        };
        assert_eq!(validate_object(args, exact), Ok(()));
        for policy in [
            Policy {
                max_depth: 3,
                ..exact
            },
            Policy {
                max_keys: 2,
                ..exact
            },
            Policy {
                max_array_elements: 4,
                ..exact
            },
        ] {
            assert_eq!(validate_object(args, policy), Err(InvalidArguments));
        }
        let flat = Policy {
            max_depth: 1,
            ..POLICY
        };
        assert_eq!(validate_object(br#"{"a":1}"#, flat), Ok(()));
        assert_eq!(validate_object(br#"{"a":[]}"#, flat), Err(InvalidArguments));
        assert_eq!(validate_object(br#"{"a":{}}"#, flat), Err(InvalidArguments));
    }

    #[test]
    fn rejects_deep_inputs_at_the_hard_ceiling() {
        for (levels, expected) in [
            (31, Ok(())),
            (32, Err(InvalidArguments)),
            (10000, Err(InvalidArguments)),
        ] {
            let text = format!(r#"{{"a":{}0{}}}"#, "[".repeat(levels), "]".repeat(levels));
            assert_eq!(validate_object(text.as_bytes(), HARD_LIMITS), expected);
        }
    }

    #[test]
    fn hard_limits_accept_exact_fits_and_reject_one_more() {
        let keys = (0..HARD_LIMITS.max_keys)
            .map(|i| format!(r#""{i}":0"#))
            .collect::<Vec<_>>()
            .join(",");
        let elements = "0,".repeat(HARD_LIMITS.max_array_elements - 1);
        let string = "a".repeat(HARD_LIMITS.max_string_bytes);
        let padding = " ".repeat(HARD_LIMITS.max_payload_bytes - 2);
        for (exact, over) in [
            (format!("{{{keys}}}"), format!(r#"{{{keys},"extra":0}}"#)),
            (
                format!(r#"{{"a":[{elements}0]}}"#),
                format!(r#"{{"a":[{elements}0,1]}}"#),
            ),
            (
                format!(r#"{{"a":"{string}"}}"#),
                format!(r#"{{"a":"{string}b"}}"#),
            ),
            (format!("{{}}{padding}"), format!("{{}}{padding} ")),
        ] {
            assert_eq!(validate_object(exact.as_bytes(), HARD_LIMITS), Ok(()));
            assert_eq!(
                validate_object(over.as_bytes(), HARD_LIMITS),
                Err(InvalidArguments)
            );
        }
    }

    #[test]
    fn wire_bytes_and_decoded_utf8_bytes_have_independent_caps() {
        let args = br#" {"\u4e2d":"\u4e2d"} "#;
        let exact = Policy {
            max_string_bytes: 3,
            max_payload_bytes: args.len(),
            ..POLICY
        };
        assert_eq!(validate_object(args, exact), Ok(()));
        let smaller = Policy {
            max_payload_bytes: args.len() - 1,
            ..exact
        };
        assert_eq!(validate_object(args, smaller), Err(InvalidArguments));
        for text in [r#"{"中a":0}"#, r#"{"a":"中a"}"#, r#"{"a":"\ud83d\ude00"}"#] {
            assert_eq!(
                validate_object(text.as_bytes(), exact),
                Err(InvalidArguments)
            );
        }
    }

    #[test]
    fn rejects_invisible_text_in_names_and_values_after_unescaping() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let quoted = serde_json::to_string(&format!("a{c}b")).unwrap();
            for text in [format!("{{{quoted}:0}}"), format!(r#"{{"a":[{quoted}]}}"#)] {
                assert_eq!(
                    validate_object(text.as_bytes(), POLICY),
                    Err(InvalidArguments)
                );
            }
        }
        for text in [r#"{"\u202e":0}"#, r#"{"x":"\udb40\udd00"}"#] {
            assert_eq!(
                validate_object(text.as_bytes(), POLICY),
                Err(InvalidArguments)
            );
        }
    }

    #[test]
    fn rejects_nonfinite_numbers_and_every_negative_zero_representation() {
        for number in [
            "NaN",
            "Infinity",
            "-Infinity",
            "1e400",
            "-0",
            "-0.0",
            "-0e2",
            "-1e-9999",
        ] {
            let args = format!(r#"{{"a":[{number}]}}"#);
            assert_eq!(
                validate_object(args.as_bytes(), POLICY),
                Err(InvalidArguments)
            );
        }
        assert_eq!(
            validate_object(br#"{"a":[0,0.0,-1,-0.01,1e3,true],"b":null}"#, POLICY),
            Ok(())
        );
    }

    #[test]
    fn denial_contains_no_parser_details_or_caller_data() {
        let mut session = guard();
        let args = br#"{"private_key":"private_prompt@example.invalid","private_key":null}"#;
        let error = session
            .check(live(), args, 1, || Some(binding()))
            .unwrap_err();
        assert_eq!(format!("{error:?}"), "InvalidArguments");
    }
}
