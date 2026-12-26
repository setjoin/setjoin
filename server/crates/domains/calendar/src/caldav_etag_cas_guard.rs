//! CalDAV PUT and DELETE preflight for one complete resource (RFC 4791).
//! Call [authorize] before the event lookup, then [Preconditions::check] with
//! the scoped master snapshot. Recheck live authority and the returned CAS
//! predicate atomically with the write, including for a create.
#![forbid(unsafe_code)]

use crate::delegate_booking_audit::Actor;
use crate::ical_uid_dedup::MAX_UID_BYTES;
use hyper::header::{GetAll, HeaderMap, HeaderValue, IF_MATCH, IF_NONE_MATCH};
use sha2::digest::{consts::U256, typenum::Unsigned, CtOutput, Output, OutputSizeUser};

/// Combined limits across both conditional fields, including repeated lines.
pub const MAX_HEADER_COUNT: usize = 8;
pub const MAX_HEADER_BYTES: usize = 4_096;
pub const MAX_TAGS: usize = 16;
/// Opaque bytes, excluding the surrounding quotes.
pub const MAX_ETAG_BYTES: usize = U256::USIZE;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub calendar_id: i64,
    /// Decoded, case-sensitive UID shared by the master and its overrides.
    pub event_uid: &'a str,
}

impl Scope<'_> {
    fn valid(self) -> bool {
        let uid = self.event_uid;
        self.tenant_id > 0
            && self.calendar_id > 0
            && !uid.is_empty()
            && uid.len() <= MAX_UID_BYTES
            && uid.trim() == uid
            && !uid.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                    )
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Put,
    Delete,
}

/// Trusted effective ACL for this principal, resource and operation.
#[derive(Clone, Copy)]
pub struct WriteGrant<'a> {
    pub actor: Actor,
    pub scope: Scope<'a>,
    pub method: Method,
    pub can_write: bool,
    /// First unusable Unix second.
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// Existing resources require an explicit matching strong validator.
    RequireIfMatch,
    AllowUnconditional,
}

/// Only a successful, complete lookup can establish absence. Supply the raw
/// stored opaque tag (without HTTP quotes) for an existing resource.
#[derive(Clone, Copy)]
pub enum Version<'a> {
    Unknown,
    Absent,
    Present(&'a str),
}

/// Independently resolved resource key and read outcome, including misses.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope<'a>,
    pub version: Version<'a>,
}

/// The reducer must compare the exact observed version even when the client
/// used a wildcard. Create requires the key to remain absent.
#[must_use = "enforce this predicate atomically with the authorized write"]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Cas<'a> {
    Create {
        scope: Scope<'a>,
    },
    Replace {
        scope: Scope<'a>,
        expected_etag: &'a str,
    },
    Delete {
        scope: Scope<'a>,
        expected_etag: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidCondition,
    HeaderLimit,
    Unavailable,
    NotFound,
    PreconditionFailed,
    PreconditionRequired,
}

impl Denial {
    pub fn status(self) -> u16 {
        match self {
            Self::Forbidden => 403,
            Self::InvalidCondition => 400,
            Self::HeaderLimit => 431,
            Self::Unavailable => 503,
            Self::NotFound => 404,
            Self::PreconditionFailed => 412,
            Self::PreconditionRequired => 428,
        }
    }
}

#[must_use = "check the scoped resource snapshot before writing"]
pub struct Preconditions<'a> {
    scope: Scope<'a>,
    method: Method,
    policy: Policy,
    if_match: Option<Condition>,
    if_none_match: Option<Condition>,
}

/// Pass only the authenticated, eligible member (None for guests or disabled
/// principals), a fresh grant, trusted Unix time and the complete header map.
pub fn authorize<'a>(
    actor: Option<Actor>,
    scope: Scope<'a>,
    method: Method,
    grant: Option<WriteGrant<'_>>,
    now: i64,
    policy: Policy,
    headers: &HeaderMap,
) -> Result<Preconditions<'a>, Denial> {
    let actor = actor.ok_or(Denial::Forbidden)?;
    let grant = grant.ok_or(Denial::Forbidden)?;
    if now < 0
        || actor.actor_id <= 0
        || actor.tenant_id != scope.tenant_id
        || !scope.valid()
        || !grant.can_write
        || grant.actor != actor
        || grant.scope != scope
        || grant.method != method
        || grant.revoked_at.is_some_and(|cutoff| now >= cutoff)
    {
        return Err(Denial::Forbidden);
    }

    let mut budget = Budget {
        fields: MAX_HEADER_COUNT,
        bytes: MAX_HEADER_BYTES,
        tags: MAX_TAGS,
    };
    Ok(Preconditions {
        scope,
        method,
        policy,
        if_match: budget.parse(headers.get_all(IF_MATCH))?,
        if_none_match: budget.parse(headers.get_all(IF_NONE_MATCH))?,
    })
}

impl<'a> Preconditions<'a> {
    pub fn check(self, snapshot: Snapshot<'a>) -> Result<Cas<'a>, Denial> {
        let Snapshot { scope, version } = snapshot;
        if self.scope != scope {
            return Err(Denial::Forbidden);
        }
        let current = match version {
            Version::Unknown => return Err(Denial::Unavailable),
            Version::Absent => None,
            Version::Present(raw) => Some(strong_tag(raw).ok_or(Denial::Unavailable)?),
        };
        // RFC 9110 section 13.2.2. Both conditions must hold when both occur.
        let matched = self
            .if_match
            .as_ref()
            .is_none_or(|c| c.matches(current.as_ref()));
        let excluded = self
            .if_none_match
            .as_ref()
            .is_some_and(|c| c.matches(current.as_ref()));
        if !matched || excluded {
            return Err(Denial::PreconditionFailed);
        }
        let Version::Present(expected_etag) = version else {
            return match self.method {
                Method::Put => Ok(Cas::Create { scope }),
                Method::Delete => Err(Denial::NotFound),
            };
        };
        if self.policy == Policy::RequireIfMatch
            && !matches!(self.if_match, Some(Condition::Tags(_)))
        {
            return Err(Denial::PreconditionRequired);
        }
        Ok(match self.method {
            Method::Put => Cas::Replace {
                scope,
                expected_etag,
            },
            Method::Delete => Cas::Delete {
                scope,
                expected_etag,
            },
        })
    }
}

// NUL is outside the accepted etagc alphabet. Zero padding therefore preserves
// exact, case-sensitive equality while CtOutput compares every byte.
struct Tag;

impl OutputSizeUser for Tag {
    type OutputSize = U256;
}

fn strong_tag(raw: &str) -> Option<CtOutput<Tag>> {
    // Empty legacy database tags are unusable. Accept visible ASCII etagc only.
    if raw.is_empty()
        || raw.len() > MAX_ETAG_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
    {
        return None;
    }
    let mut padded = Output::<Tag>::default();
    for (slot, byte) in padded.iter_mut().zip(raw.bytes()) {
        *slot = byte;
    }
    Some(CtOutput::new(padded))
}

enum Condition {
    Any,
    Tags(Vec<CtOutput<Tag>>),
}

impl Condition {
    // Compare all alternatives in constant time for a given list size, even
    // if the first validator matches.
    fn matches(&self, current: Option<&CtOutput<Tag>>) -> bool {
        let Some(current) = current else {
            return false;
        };
        let Self::Tags(tags) = self else {
            return true;
        };
        let mut matched = false;
        for tag in tags {
            matched |= tag == current;
        }
        matched
    }
}

struct Budget {
    fields: usize,
    bytes: usize,
    tags: usize,
}

impl Budget {
    fn parse(&mut self, values: GetAll<'_, HeaderValue>) -> Result<Option<Condition>, Denial> {
        use Denial::{HeaderLimit, InvalidCondition};
        let mut tags = Vec::new();
        let mut wildcard = false;
        for value in values {
            self.fields = self.fields.checked_sub(1).ok_or(HeaderLimit)?;
            self.bytes = self
                .bytes
                .checked_sub(value.as_bytes().len())
                .ok_or(HeaderLimit)?;
            let mut rest = value
                .to_str()
                .map_err(|_| InvalidCondition)?
                .trim_matches(' ');
            if wildcard {
                return Err(InvalidCondition);
            }
            if rest == "*" && tags.is_empty() {
                wildcard = true;
                continue;
            }
            loop {
                // Require the opening quote on every member, rejecting weak
                // tags even after a match. A comma inside a tag is opaque data.
                let (raw, tail) = rest
                    .strip_prefix('"')
                    .and_then(|s| s.split_once('"'))
                    .ok_or(InvalidCondition)?;
                self.tags = self.tags.checked_sub(1).ok_or(HeaderLimit)?;
                let tag = strong_tag(raw).ok_or(InvalidCondition)?;
                tags.try_reserve(1).map_err(|_| Denial::Unavailable)?;
                tags.push(tag);
                let tail = tail.trim_start_matches(' ');
                if tail.is_empty() {
                    break;
                }
                rest = tail
                    .strip_prefix(',')
                    .ok_or(InvalidCondition)?
                    .trim_start_matches(' ');
            }
        }
        Ok(if wildcard {
            Some(Condition::Any)
        } else if tags.is_empty() {
            None
        } else {
            Some(Condition::Tags(tags))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Method::{Delete, Put};
    use Policy::{AllowUnconditional, RequireIfMatch};
    use Version::{Absent, Present, Unknown};

    const ACTOR: Actor = Actor {
        tenant_id: 1,
        actor_id: 2,
    };
    const TARGET: Scope<'_> = Scope {
        tenant_id: 1,
        calendar_id: 3,
        event_uid: "Item",
    };
    const GRANT: WriteGrant<'_> = WriteGrant {
        actor: ACTOR,
        scope: TARGET,
        method: Put,
        can_write: true,
        revoked_at: Some(100),
    };

    fn headers(matches: &[&str], excludes: &[&str]) -> HeaderMap {
        let mut fields = HeaderMap::new();
        for (name, values) in [(IF_MATCH, matches), (IF_NONE_MATCH, excludes)] {
            for value in values {
                fields.append(
                    name.clone(),
                    HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                );
            }
        }
        fields
    }

    fn prepare(
        method: Method,
        policy: Policy,
        fields: &HeaderMap,
    ) -> Result<Preconditions<'static>, Denial> {
        authorize(
            Some(ACTOR),
            TARGET,
            method,
            Some(WriteGrant { method, ..GRANT }),
            99,
            policy,
            fields,
        )
    }

    fn check<'a>(
        method: Method,
        policy: Policy,
        fields: &HeaderMap,
        version: Version<'a>,
    ) -> Result<Cas<'a>, Denial> {
        prepare(method, policy, fields)?.check(Snapshot {
            scope: TARGET,
            version,
        })
    }

    #[test]
    fn acl_precedes_parsing_and_version_checks() {
        let other = Actor {
            actor_id: 4,
            ..ACTOR
        };
        let zero = Actor {
            actor_id: 0,
            ..ACTOR
        };
        for (actor, grant, now) in [
            (None, Some(GRANT), 99),
            (Some(ACTOR), None, 99),
            (Some(other), Some(GRANT), 99),
            (
                Some(zero),
                Some(WriteGrant {
                    actor: zero,
                    ..GRANT
                }),
                99,
            ),
            (
                Some(ACTOR),
                Some(WriteGrant {
                    method: Delete,
                    ..GRANT
                }),
                99,
            ),
            (
                Some(ACTOR),
                Some(WriteGrant {
                    can_write: false,
                    ..GRANT
                }),
                99,
            ),
            (Some(ACTOR), Some(GRANT), -1),
            (Some(ACTOR), Some(GRANT), 100),
        ] {
            for fields in [
                headers(&["\"stale\""], &[]),
                headers(&[], &["*"]),
                headers(&["bad"], &[]),
            ] {
                assert_eq!(
                    authorize(actor, TARGET, Put, grant, now, RequireIfMatch, &fields).err(),
                    Some(Forbidden)
                );
            }
        }
    }

    #[test]
    fn every_scope_dimension_is_bound_before_disclosing_state() {
        for scope in [
            Scope {
                tenant_id: 2,
                ..TARGET
            },
            Scope {
                calendar_id: 2,
                ..TARGET
            },
            Scope {
                event_uid: "item",
                ..TARGET
            },
        ] {
            let foreign = WriteGrant { scope, ..GRANT };
            let fields = headers(&["\"stale\""], &[]);
            assert_eq!(
                authorize(
                    Some(ACTOR),
                    TARGET,
                    Put,
                    Some(foreign),
                    99,
                    RequireIfMatch,
                    &fields
                )
                .err(),
                Some(Forbidden)
            );
            for version in [Absent, Present("live"), Present("stale"), Unknown] {
                let pre = prepare(Put, RequireIfMatch, &fields).unwrap();
                assert_eq!(
                    pre.check(Snapshot { scope, version }).err(),
                    Some(Forbidden)
                );
            }
        }
        assert_eq!(Forbidden.status(), 403);
    }

    #[test]
    fn rejects_invalid_keys_even_if_granted_verbatim() {
        fn admit(scope: Scope<'_>) -> Option<Denial> {
            let grant = WriteGrant { scope, ..GRANT };
            authorize(
                Some(ACTOR),
                scope,
                Put,
                Some(grant),
                99,
                RequireIfMatch,
                &HeaderMap::new(),
            )
            .err()
        }
        assert_eq!(
            admit(Scope {
                tenant_id: 7,
                ..TARGET
            }),
            Some(Forbidden)
        );
        assert_eq!(
            admit(Scope {
                calendar_id: 0,
                ..TARGET
            }),
            Some(Forbidden)
        );
        let limit = "é".repeat(MAX_UID_BYTES / 2);
        assert_eq!(
            admit(Scope {
                event_uid: &limit,
                ..TARGET
            }),
            None
        );
        for event_uid in ["", " ", " x", "x ", &format!("{limit}x")] {
            assert_eq!(
                admit(Scope {
                    event_uid,
                    ..TARGET
                }),
                Some(Forbidden)
            );
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            let uid = format!("a{c}b");
            assert_eq!(
                admit(Scope {
                    event_uid: &uid,
                    ..TARGET
                }),
                Some(Forbidden)
            );
        }
    }

    #[test]
    fn exact_match_pins_the_observed_version_for_both_writes() {
        let fields = headers(&["\"old\"", " \"a,b\" , \"next\" "], &["\"other\""]);
        let expected_etag = "a,b";
        let version = Present(expected_etag);
        assert!(
            check(Put, RequireIfMatch, &fields, version)
                == Ok(Cas::Replace {
                    scope: TARGET,
                    expected_etag
                })
        );
        assert!(
            check(Delete, RequireIfMatch, &fields, version)
                == Ok(Cas::Delete {
                    scope: TARGET,
                    expected_etag
                })
        );
        for version in [
            Absent,
            Present("A,b"),
            Present("a,"),
            Present("a,b!"),
            Present("a,c"),
        ] {
            assert_eq!(
                check(Put, RequireIfMatch, &fields, version).err(),
                Some(PreconditionFailed)
            );
        }
        let excluded = headers(&["\"a,b\""], &["\"x\"", "\"y\", \"a,b\""]);
        assert_eq!(
            check(Delete, AllowUnconditional, &excluded, version).err(),
            Some(PreconditionFailed)
        );
        assert_eq!(PreconditionFailed.status(), 412);
    }

    #[test]
    fn wildcard_and_missing_resource_semantics() {
        let create_only = headers(&[], &[" * "]);
        let exists = headers(&["*"], &[]);
        assert!(
            check(Put, RequireIfMatch, &create_only, Absent) == Ok(Cas::Create { scope: TARGET })
        );
        assert_eq!(
            check(Delete, RequireIfMatch, &create_only, Absent).err(),
            Some(NotFound)
        );
        for method in [Put, Delete] {
            assert_eq!(
                check(method, RequireIfMatch, &create_only, Present("v")).err(),
                Some(PreconditionFailed)
            );
            assert_eq!(
                check(method, AllowUnconditional, &exists, Absent).err(),
                Some(PreconditionFailed)
            );
            assert!(check(method, AllowUnconditional, &exists, Present("v")).is_ok());
        }
    }

    #[test]
    fn a_new_snapshot_must_satisfy_the_conditions_again() {
        let update = headers(&["\"v1\""], &[]);
        let create = headers(&[], &["\"v2\""]);
        assert!(check(Put, RequireIfMatch, &update, Present("v1")).is_ok());
        assert!(check(Put, RequireIfMatch, &create, Absent) == Ok(Cas::Create { scope: TARGET }));
        for fields in [update, create] {
            let denied = check(Put, RequireIfMatch, &fields, Present("v2")).err();
            assert_eq!(denied, Some(PreconditionFailed));
        }
    }

    #[test]
    fn only_explicit_if_match_satisfies_strict_overwrite_policy() {
        for fields in [
            HeaderMap::new(),
            headers(&["*"], &[]),
            headers(&[], &["\"old\""]),
        ] {
            for method in [Put, Delete] {
                assert_eq!(
                    check(method, RequireIfMatch, &fields, Present("v")).err(),
                    Some(PreconditionRequired)
                );
                assert!(check(method, AllowUnconditional, &fields, Present("v")).is_ok());
            }
        }
        assert_eq!(PreconditionRequired.status(), 428);
    }

    #[test]
    fn weak_malformed_and_ambiguous_inputs_never_downgrade_to_unconditional() {
        for invalid in [
            "",
            " ",
            "bare",
            "\"\"",
            "W/\"v\"",
            "w/\"v\"",
            "\"v\", W/\"x\"",
            "\"v\",",
            ",\"v\"",
            "\"v\" \"x\"",
            "\"v\"junk",
            "\"a b\"",
            "\"a\tb\"",
            "\"é\"",
            "\"unclosed",
            "*,\"v\"",
            "\"v\",*",
        ] {
            for fields in [headers(&[invalid], &[]), headers(&[], &[invalid])] {
                assert_eq!(
                    prepare(Put, AllowUnconditional, &fields).err(),
                    Some(InvalidCondition)
                );
            }
        }
        for values in [
            ["*", "*"],
            ["*", "\"v\""],
            ["\"v\"", "*"],
            ["\"v\"", "W/\"x\""],
        ] {
            assert_eq!(
                prepare(Delete, RequireIfMatch, &headers(&values, &[])).err(),
                Some(InvalidCondition)
            );
        }
    }

    #[test]
    fn unknown_or_invalid_stored_version_cannot_authorize_a_create() {
        let fields = headers(&[], &["*"]);
        for version in [
            Unknown,
            Present(""),
            Present("\"v\""),
            Present("W/\"v\""),
            Present("a\nb"),
            Present(&"a".repeat(MAX_ETAG_BYTES + 1)),
        ] {
            assert_eq!(
                check(Put, AllowUnconditional, &fields, version).err(),
                Some(Unavailable)
            );
        }
    }

    #[test]
    fn count_bytes_and_tag_budgets_are_shared_across_fields() {
        let repeated = ["\"x\""; MAX_HEADER_COUNT];
        let list = vec!["\"x\""; MAX_TAGS].join(",");
        let padded = format!("\"x\"{}", " ".repeat(MAX_HEADER_BYTES - 3));
        for fields in [
            headers(&repeated, &[]),
            headers(&[&list], &[]),
            headers(&[&padded], &[]),
        ] {
            assert!(prepare(Put, RequireIfMatch, &fields).is_ok());
            let mut over = fields;
            over.append(IF_NONE_MATCH, HeaderValue::from_static("\"y\""));
            assert_eq!(prepare(Put, RequireIfMatch, &over).err(), Some(HeaderLimit));
        }
        let tag = "z".repeat(MAX_ETAG_BYTES);
        let exact = headers(&[&format!("\"{tag}\"")], &[]);
        assert!(check(Put, RequireIfMatch, &exact, Present(&tag)).is_ok());
        let over = headers(&[&format!("\"{tag}z\"")], &[]);
        assert_eq!(
            prepare(Put, RequireIfMatch, &over).err(),
            Some(InvalidCondition)
        );
    }
}
