//! Stage B cross-crate envelopes. The executor owns the live authority read and
//! the atomic idempotency lookup. Validation neither grants access nor writes state.
#![forbid(unsafe_code)]

use crate::{
    authority::{AuthorityKey, ResourceScope},
    error::ContractError,
    ids::{ActorId, OperationId},
};
use std::fmt;

pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_CORRELATION_ID_BYTES: usize = 128;
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Owner-only. The tenant and authority must come from the same live grant.
#[derive(Clone, Copy)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub authority: AuthorityKey,
}

impl Scope {
    fn check_current(self, current: Self) -> Result<(), ContractError> {
        if self.tenant_id <= 0 || self.authority.generation.0 == 0 {
            return Err(ContractError::InvalidEnvelope);
        }
        if self.tenant_id != current.tenant_id || self.owner != current.owner {
            return Err(ContractError::ScopeMismatch);
        }
        if self.owner != self.authority.actor
            || matches!(self.authority.scope, ResourceScope::User(user) if user != self.owner)
        {
            return Err(ContractError::ActorMismatch);
        }
        self.authority.check_current(current.authority)
    }
}

/// Set by the producing executor. Only a confirmed transient rollback permits retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Permanent,
    Conflict,
    TransientRollback,
    UnknownOutcome,
}

#[derive(Clone, Copy)]
pub enum Kind<'a> {
    Error(Failure),
    Receipt { operation: OperationId },
    Idempotency { key: &'a str },
}

#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub schema_version: u16,
    pub correlation_id: &'a str,
    pub scope: Scope,
    pub kind: Kind<'a>,
    /// For idempotency, include the operation name and all arguments in canonical bytes.
    pub payload: &'a [u8],
}

impl fmt::Debug for Envelope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("schema_version", &self.schema_version)
            .finish_non_exhaustive()
    }
}

/// Independent caller evidence. Never infer vacancy from an unavailable store.
#[derive(Clone, Copy)]
pub enum Expected<'a> {
    Error {
        correlation_id: &'a str,
    },
    Receipt {
        correlation_id: &'a str,
        operation: OperationId,
    },
    Vacant {
        key: &'a str,
    },
    Recorded(&'a Envelope<'a>),
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Receipt,
    FirstUse,
    /// Read the existing result under current authority without re-executing.
    Replay,
    Conflict,
    Retry,
    Reject,
    LookupRequired,
}

fn valid_token(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

impl Envelope<'_> {
    fn check_shape(&self, current: Scope) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ContractError::UnsupportedVersion);
        }
        self.scope.check_current(current)?;
        if !valid_token(self.correlation_id, MAX_CORRELATION_ID_BYTES)
            || self.payload.len() > MAX_PAYLOAD_BYTES
        {
            return Err(ContractError::InvalidEnvelope);
        }
        let valid = match self.kind {
            Kind::Error(_) => true,
            Kind::Receipt { operation } => operation.0 != [0; 16] && !self.payload.is_empty(),
            Kind::Idempotency { key } => {
                valid_token(key, MAX_IDEMPOTENCY_KEY_BYTES) && !self.payload.is_empty()
            }
        };
        valid.then_some(()).ok_or(ContractError::InvalidEnvelope)
    }

    /// Reject malformed, misrouted and stale evidence before classifying any outcome.
    /// A retry can have a fresh correlation ID. The key and request bytes are stable.
    pub fn validate(
        &self,
        current: Scope,
        expected: Expected<'_>,
    ) -> Result<Classification, ContractError> {
        self.check_shape(current)?;
        match (self.kind, expected) {
            (Kind::Error(failure), Expected::Error { correlation_id })
                if self.correlation_id == correlation_id =>
            {
                Ok(match failure {
                    Failure::Permanent => Classification::Reject,
                    Failure::Conflict => Classification::Conflict,
                    Failure::TransientRollback => Classification::Retry,
                    Failure::UnknownOutcome => Classification::LookupRequired,
                })
            }
            (
                Kind::Receipt { operation },
                Expected::Receipt {
                    correlation_id,
                    operation: requested,
                },
            ) if self.correlation_id == correlation_id && operation == requested => {
                Ok(Classification::Receipt)
            }
            (Kind::Idempotency { key }, Expected::Vacant { key: vacant }) if key == vacant => {
                Ok(Classification::FirstUse)
            }
            (Kind::Idempotency { key }, Expected::Recorded(record)) => {
                record.check_shape(current)?;
                if !matches!(record.kind, Kind::Idempotency { key: stored } if stored == key) {
                    return Err(ContractError::InvalidState);
                }
                if record.payload == self.payload {
                    Ok(Classification::Replay)
                } else {
                    Ok(Classification::Conflict)
                }
            }
            _ => Err(ContractError::InvalidState),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{Generation, MailboxId};

    const OPERATION: OperationId = OperationId([1; 16]);
    const RECEIPT: Expected<'static> = Expected::Receipt {
        correlation_id: "attempt-1",
        operation: OPERATION,
    };
    const ERROR: Expected<'static> = Expected::Error {
        correlation_id: "attempt-1",
    };
    const VACANT: Expected<'static> = Expected::Vacant { key: "key-1" };

    fn scope() -> Scope {
        let owner = ActorId::new(7).unwrap();
        Scope {
            tenant_id: 1,
            owner,
            authority: AuthorityKey {
                actor: owner,
                scope: ResourceScope::Mailbox(MailboxId::new(9).unwrap()),
                generation: Generation(3),
            },
        }
    }

    fn request() -> Envelope<'static> {
        Envelope {
            schema_version: 1,
            correlation_id: "attempt-1",
            scope: scope(),
            kind: Kind::Idempotency { key: "key-1" },
            payload: b"set-seen:42:true",
        }
    }

    fn receipt() -> Envelope<'static> {
        Envelope {
            kind: Kind::Receipt {
                operation: OPERATION,
            },
            payload: b"committed",
            ..request()
        }
    }

    fn error(failure: Failure) -> Envelope<'static> {
        Envelope {
            kind: Kind::Error(failure),
            payload: b"",
            ..request()
        }
    }

    #[test]
    fn version_is_pinned_for_all_kinds_and_stored_requests() {
        for schema_version in [0, 2, u16::MAX] {
            for (mut envelope, expected) in [
                (error(Failure::TransientRollback), ERROR),
                (receipt(), RECEIPT),
                (request(), VACANT),
            ] {
                envelope.schema_version = schema_version;
                assert_eq!(
                    envelope.validate(scope(), expected),
                    Err(ContractError::UnsupportedVersion)
                );
            }
            let record = Envelope {
                schema_version,
                ..request()
            };
            assert_eq!(
                request().validate(scope(), Expected::Recorded(&record)),
                Err(ContractError::UnsupportedVersion)
            );
        }
    }

    #[test]
    fn correlation_and_key_require_bounded_visible_ascii_without_normalization() {
        let too_long = "a".repeat(129);
        for token in [
            "", " ", " a", "a ", "a b", "a\n", "\0", "\x7f", "\u{a0}", "é", &too_long,
        ] {
            let envelope = Envelope {
                correlation_id: token,
                ..request()
            };
            assert_eq!(
                envelope.validate(scope(), VACANT),
                Err(ContractError::InvalidEnvelope)
            );
            let envelope = Envelope {
                kind: Kind::Idempotency { key: token },
                ..request()
            };
            assert_eq!(
                envelope.validate(scope(), Expected::Vacant { key: token }),
                Err(ContractError::InvalidEnvelope)
            );
        }
        for token in ["!", &"~".repeat(128)] {
            let envelope = Envelope {
                correlation_id: token,
                kind: Kind::Idempotency { key: token },
                ..request()
            };
            assert_eq!(
                envelope.validate(scope(), Expected::Vacant { key: token }),
                Ok(Classification::FirstUse)
            );
        }
    }

    #[test]
    fn payload_bounds_apply_to_actual_bytes_including_stored_bytes() {
        let bytes = vec![0xff; 65_537];
        for (base, expected, classification) in [
            (request(), VACANT, Classification::FirstUse),
            (receipt(), RECEIPT, Classification::Receipt),
            (error(Failure::Conflict), ERROR, Classification::Conflict),
        ] {
            for len in [1, 65_536] {
                let envelope = Envelope {
                    payload: &bytes[..len],
                    ..base
                };
                assert_eq!(envelope.validate(scope(), expected), Ok(classification));
            }
            let oversized = Envelope {
                payload: &bytes,
                ..base
            };
            assert_eq!(
                oversized.validate(scope(), expected),
                Err(ContractError::InvalidEnvelope)
            );
        }
        let oversized = Envelope {
            payload: &bytes,
            ..request()
        };
        assert_eq!(
            request().validate(scope(), Expected::Recorded(&oversized)),
            Err(ContractError::InvalidEnvelope)
        );
        for (base, expected) in [(request(), VACANT), (receipt(), RECEIPT)] {
            let empty = Envelope {
                payload: b"",
                ..base
            };
            assert_eq!(
                empty.validate(scope(), expected),
                Err(ContractError::InvalidEnvelope)
            );
        }
    }

    #[test]
    fn matching_invalid_scopes_never_authorize() {
        let other = ActorId::new(8).unwrap();
        for tenant_id in [i64::MIN, -1, 0] {
            let invalid = Scope {
                tenant_id,
                ..scope()
            };
            let envelope = Envelope {
                scope: invalid,
                ..request()
            };
            assert_eq!(
                envelope.validate(invalid, VACANT),
                Err(ContractError::InvalidEnvelope)
            );
        }
        let mut envelope = request();
        envelope.scope.authority.generation = Generation(0);
        assert_eq!(
            envelope.validate(envelope.scope, VACANT),
            Err(ContractError::InvalidEnvelope)
        );
        let mut envelope = receipt();
        envelope.scope.authority.actor = other;
        assert_eq!(
            envelope.validate(envelope.scope, RECEIPT),
            Err(ContractError::ActorMismatch)
        );
        let mut envelope = error(Failure::TransientRollback);
        envelope.scope.authority.scope = ResourceScope::User(other);
        assert_eq!(
            envelope.validate(envelope.scope, ERROR),
            Err(ContractError::ActorMismatch)
        );
    }

    #[test]
    fn positive_scope_boundaries_are_lossless_for_user_requests() {
        for (id, generation) in [(1, 1), (i64::MAX, u64::MAX)] {
            let owner = ActorId::new(id).unwrap();
            let current = Scope {
                tenant_id: id,
                owner,
                authority: AuthorityKey {
                    actor: owner,
                    scope: ResourceScope::User(owner),
                    generation: Generation(generation),
                },
            };
            let envelope = Envelope {
                scope: current,
                ..request()
            };
            assert_eq!(
                envelope.validate(current, VACANT),
                Ok(Classification::FirstUse)
            );
        }
    }

    #[test]
    fn live_scope_must_match_on_both_sides_before_replay_or_conflict() {
        let mut tenant = scope();
        tenant.tenant_id = 2;
        let mut owner = scope();
        owner.owner = ActorId::new(8).unwrap();
        let mut actor = scope();
        actor.authority.actor = owner.owner;
        let mut resource = scope();
        resource.authority.scope = ResourceScope::Mailbox(MailboxId::new(10).unwrap());
        let mut stale = scope();
        stale.authority.generation = Generation(2);
        for (wrong, denial) in [
            (tenant, ContractError::ScopeMismatch),
            (owner, ContractError::ScopeMismatch),
            (actor, ContractError::ActorMismatch),
            (resource, ContractError::ScopeMismatch),
            (stale, ContractError::StaleAuthority),
        ] {
            assert_eq!(request().validate(wrong, VACANT), Err(denial));
            assert_eq!(receipt().validate(wrong, RECEIPT), Err(denial));
            assert_eq!(
                error(Failure::TransientRollback).validate(wrong, ERROR),
                Err(denial)
            );
            let mut record = Envelope {
                scope: wrong,
                ..request()
            };
            assert_eq!(record.validate(scope(), VACANT), Err(denial));
            for payload in [request().payload, b"changed"] {
                record.payload = payload;
                assert_eq!(
                    request().validate(scope(), Expected::Recorded(&record)),
                    Err(denial)
                );
            }
        }
    }

    #[test]
    fn failure_classification_ignores_diagnostic_text() {
        for (failure, classification) in [
            (Failure::Permanent, Classification::Reject),
            (Failure::TransientRollback, Classification::Retry),
            (Failure::Conflict, Classification::Conflict),
            (Failure::UnknownOutcome, Classification::LookupRequired),
        ] {
            let mut envelope = error(failure);
            assert_eq!(envelope.validate(scope(), ERROR), Ok(classification));
            envelope.payload = b"retry conflict committed";
            assert_eq!(envelope.validate(scope(), ERROR), Ok(classification));
        }
    }

    #[test]
    fn responses_are_bound_to_kind_attempt_and_non_nil_receipt_operation() {
        let mut response = receipt();
        response.kind = Kind::Receipt {
            operation: OperationId([0; 16]),
        };
        assert_eq!(
            response.validate(scope(), RECEIPT),
            Err(ContractError::InvalidEnvelope)
        );
        response.kind = Kind::Receipt {
            operation: OperationId([2; 16]),
        };
        assert_eq!(
            response.validate(scope(), RECEIPT),
            Err(ContractError::InvalidState)
        );
        for (mut envelope, expected) in [(receipt(), RECEIPT), (error(Failure::Conflict), ERROR)] {
            envelope.correlation_id = "attempt-2";
            assert_eq!(
                envelope.validate(scope(), expected),
                Err(ContractError::InvalidState)
            );
        }
        for (envelope, wrong) in [
            (request(), RECEIPT),
            (receipt(), VACANT),
            (receipt(), ERROR),
            (error(Failure::TransientRollback), RECEIPT),
        ] {
            assert_eq!(
                envelope.validate(scope(), wrong),
                Err(ContractError::InvalidState)
            );
        }
    }

    #[test]
    fn same_key_replays_only_identical_bytes_even_across_attempts() {
        let record = request();
        let recorded = Expected::Recorded(&record);
        let mut incoming = request();
        assert_eq!(
            incoming.validate(scope(), VACANT),
            Ok(Classification::FirstUse)
        );
        assert_eq!(
            incoming.validate(scope(), recorded),
            Ok(Classification::Replay)
        );
        incoming.correlation_id = "attempt-2";
        assert_eq!(
            incoming.validate(scope(), recorded),
            Ok(Classification::Replay)
        );
        incoming.payload = b"set-seen:43:true";
        assert_eq!(
            incoming.validate(scope(), recorded),
            Ok(Classification::Conflict)
        );
        incoming.kind = Kind::Idempotency { key: "KEY-1" };
        assert_eq!(
            incoming.validate(scope(), recorded),
            Err(ContractError::InvalidState)
        );
        assert_eq!(
            incoming.validate(scope(), VACANT),
            Err(ContractError::InvalidState)
        );
        assert_eq!(
            incoming.validate(scope(), Expected::Recorded(&receipt())),
            Err(ContractError::InvalidState)
        );
    }

    #[test]
    fn debug_exposes_only_the_version() {
        for envelope in [request(), receipt(), error(Failure::Permanent)] {
            assert_eq!(
                format!("{envelope:?}"),
                "Envelope { schema_version: 1, .. }"
            );
        }
    }
}
