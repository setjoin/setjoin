//! Bind X-Tenant-Id and X-Company-Id to the authenticated active company.
//! The headers only confirm the scope. The host still checks live permissions
//! and enters CompanyTx in the transaction that performs the operation.
#![forbid(unsafe_code)]

use hyper::{header, HeaderMap, Response, StatusCode};
use setjoin_contracts::{erp_contracts::CompanyTxScope, ids::Generation};
use setjoin_edge_contract::erp_sidecar_gate::ErpSession;

use crate::problem::Problem;

const TENANT: &str = "x-tenant-id";
const COMPANY: &str = "x-company-id";

pub(crate) fn problem_headers<B>(reply: &mut Response<B>) {
    if reply.status() == StatusCode::UNAUTHORIZED {
        reply.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if reply.status() == StatusCode::METHOD_NOT_ALLOWED {
        reply
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    }
}

#[derive(Default)]
pub struct ErpCompanyContextAdapter {
    pub erp_enabled: bool,
}

/// Verified session and its generation at issuance.
#[derive(Clone, Copy)]
pub struct AuthenticatedSession {
    pub session: ErpSession,
    pub generation: Generation,
}

/// Fresh evidence for that same session, resolved independently of headers.
/// Supply None on lookup failure or when revocation state is unknown.
#[derive(Clone, Copy)]
pub struct LiveSession {
    pub scope: CompanyTxScope,
    pub generation: Generation,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Disabled,
    InvalidSession,
    InvalidHeaders,
    Forbidden,
}

impl Denial {
    pub fn status(self) -> StatusCode {
        match self {
            Self::Disabled => StatusCode::NOT_FOUND,
            Self::InvalidSession => StatusCode::UNAUTHORIZED,
            Self::InvalidHeaders => StatusCode::BAD_REQUEST,
            Self::Forbidden => StatusCode::FORBIDDEN,
        }
    }

    /// Keep the Edge ProblemDetails independent of supplied and stored IDs.
    pub fn problem(self) -> Problem {
        let detail = match self {
            Self::Disabled => "not found",
            Self::InvalidSession => "unauthorized",
            Self::InvalidHeaders => "invalid context headers",
            Self::Forbidden => "forbidden",
        };
        Problem::new(self.status().as_u16(), detail)
    }
}

impl ErpCompanyContextAdapter {
    /// Check the session at the request instant in UTC Unix milliseconds.
    pub fn admit(
        &self,
        headers: &HeaderMap,
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
    ) -> Result<CompanyTxScope, Denial> {
        if !self.erp_enabled {
            return Err(Denial::Disabled);
        }
        let AuthenticatedSession {
            session,
            generation,
        } = authenticated.ok_or(Denial::InvalidSession)?;
        let live = live.ok_or(Denial::InvalidSession)?;
        if live.revoked
            || generation == Generation(0)
            || generation != live.generation
            || session.scope.subject_id != live.scope.actor.get()
            || session.guest
            || session.issued_at_utc_ms < 0
            || !(session.issued_at_utc_ms..session.expires_at_utc_ms).contains(&now_utc_ms)
        {
            return Err(Denial::InvalidSession);
        }
        let scope = live.scope;
        if session.scope.tenant_id != scope.tenant_id.get()
            || session.scope.company_id != scope.company_id.get()
        {
            return Err(Denial::Forbidden);
        }

        let tenant = header_id(headers, TENANT).ok_or(Denial::InvalidHeaders)?;
        let company = header_id(headers, COMPANY).ok_or(Denial::InvalidHeaders)?;
        if tenant != scope.tenant_id.get() || company != scope.company_id.get() {
            return Err(Denial::Forbidden);
        }
        Ok(scope)
    }
}

fn header_id(headers: &HeaderMap, name: &str) -> Option<i64> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    // A positive PostgreSQL bigint has at most 19 digits. Parsing alone
    // would also accept a leading plus sign or redundant zeros.
    if values.next().is_some() || value.len() > 19 || !matches!(value.as_bytes(), [b'1'..=b'9', ..])
    {
        return None;
    }
    value.to_str().ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};
    use serde_json::{json, Value};
    use setjoin_edge_contract::erp_sidecar_gate::CompanyScope;

    const ON: ErpCompanyContextAdapter = ErpCompanyContextAdapter { erp_enabled: true };
    const NOW: i64 = 100_000;
    const AUTH: AuthenticatedSession = AuthenticatedSession {
        session: ErpSession {
            scope: CompanyScope {
                tenant_id: 11,
                company_id: 22,
                subject_id: 33,
            },
            guest: false,
            issued_at_utc_ms: NOW,
            expires_at_utc_ms: NOW + 1000,
        },
        generation: Generation(7),
    };

    fn live() -> LiveSession {
        LiveSession {
            scope: CompanyTxScope::new(11, 22, 33).unwrap(),
            generation: Generation(7),
            revoked: false,
        }
    }

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(TENANT, HeaderValue::from_static("11"));
        headers.insert(COMPANY, HeaderValue::from_static("22"));
        headers
    }

    fn admit(headers: &HeaderMap) -> Result<CompanyTxScope, Denial> {
        ON.admit(headers, Some(AUTH), Some(live()), NOW)
    }

    #[test]
    fn disabled_precedes_authentication_and_header_validation() {
        let off = ErpCompanyContextAdapter::default();
        assert!(!off.erp_enabled);
        for headers in [HeaderMap::new(), headers()] {
            assert_eq!(off.admit(&headers, None, None, NOW), Err(Denial::Disabled));
            assert_eq!(
                off.admit(&headers, Some(AUTH), Some(live()), NOW),
                Err(Denial::Disabled)
            );
        }
    }

    #[test]
    fn requires_live_actor_and_nonzero_matching_generation_before_headers() {
        let missing = HeaderMap::new();
        let check = |auth, live| {
            for input in [&missing, &headers()] {
                assert_eq!(
                    ON.admit(input, auth, live, NOW),
                    Err(Denial::InvalidSession)
                );
            }
        };
        check(None, Some(live()));
        check(Some(AUTH), None);
        for current in [
            LiveSession {
                revoked: true,
                ..live()
            },
            LiveSession {
                scope: CompanyTxScope::new(11, 22, 34).unwrap(),
                ..live()
            },
            LiveSession {
                generation: Generation(6),
                ..live()
            },
            LiveSession {
                generation: Generation(8),
                ..live()
            },
        ] {
            check(Some(AUTH), Some(current));
        }
        check(
            Some(AuthenticatedSession {
                generation: Generation(0),
                ..AUTH
            }),
            Some(LiveSession {
                generation: Generation(0),
                ..live()
            }),
        );
    }

    #[test]
    fn only_non_guest_sessions_within_the_issuance_interval_qualify() {
        let check = |session, now| {
            ON.admit(
                &headers(),
                Some(AuthenticatedSession { session, ..AUTH }),
                Some(live()),
                now,
            )
        };
        assert_eq!(check(AUTH.session, NOW), Ok(live().scope));
        assert_eq!(check(AUTH.session, NOW + 999), Ok(live().scope));
        for now in [i64::MIN, NOW - 1, NOW + 1000, i64::MAX] {
            assert_eq!(check(AUTH.session, now), Err(Denial::InvalidSession));
        }
        for session in [
            ErpSession {
                guest: true,
                ..AUTH.session
            },
            ErpSession {
                issued_at_utc_ms: -1,
                ..AUTH.session
            },
            ErpSession {
                expires_at_utc_ms: NOW,
                ..AUTH.session
            },
        ] {
            assert_eq!(check(session, NOW), Err(Denial::InvalidSession));
        }
    }

    #[test]
    fn accepts_bigint_boundaries_and_ignores_identity_overrides() {
        let mut input = HeaderMap::new();
        input.insert(
            HeaderName::from_bytes(b"X-Tenant-Id").unwrap(),
            HeaderValue::from_static("1"),
        );
        input.insert(
            HeaderName::from_bytes(b"X-Company-Id").unwrap(),
            HeaderValue::from_static("9223372036854775807"),
        );
        input.insert("x-actor-id", HeaderValue::from_static("99"));
        input.insert("x-generation", HeaderValue::from_static("9"));
        let mut auth = AUTH;
        auth.session.scope.tenant_id = 1;
        auth.session.scope.company_id = i64::MAX;
        let scope = CompanyTxScope::new(1, i64::MAX, 33).unwrap();
        let current = LiveSession { scope, ..live() };
        assert_eq!(ON.admit(&input, Some(auth), Some(current), NOW), Ok(scope));
    }

    #[test]
    fn each_header_must_be_present_exactly_once_even_across_casing() {
        for (name, mixed) in [(TENANT, "X-Tenant-Id"), (COMPANY, "X-Company-Id")] {
            let mut input = headers();
            let original = input.remove(name).unwrap();
            assert_eq!(admit(&input), Err(Denial::InvalidHeaders));
            for duplicate in [original, HeaderValue::from_static("99")] {
                let mut input = headers();
                input.append(HeaderName::from_bytes(mixed.as_bytes()).unwrap(), duplicate);
                assert_eq!(admit(&input), Err(Denial::InvalidHeaders));
            }
        }
    }

    #[test]
    fn rejects_noncanonical_or_out_of_range_bigints_in_either_header() {
        let invalid: &[&[u8]] = &[
            b"",
            b" ",
            b" 11",
            b"11 ",
            b"1 1",
            b"\t11",
            b"11\t",
            b"1\t1",
            b"0",
            b"00",
            b"011",
            b"+11",
            b"-11",
            b"11,11",
            b"11, 22",
            b"1.1",
            b"1e1",
            b"\xef\xbc\x91",
            b"1\xff",
            b"9223372036854775808",
            b"18446744073709551616",
        ];
        for name in [TENANT, COMPANY] {
            for raw in invalid {
                let mut input = headers();
                input.insert(name, HeaderValue::from_bytes(raw).unwrap());
                assert_eq!(admit(&input), Err(Denial::InvalidHeaders), "{name} {raw:?}");
            }
        }
    }

    #[test]
    fn tenant_and_company_mismatches_have_one_denial() {
        for (name, value) in [(TENANT, "12"), (COMPANY, "23"), (COMPANY, "999999")] {
            let mut input = headers();
            input.insert(name, HeaderValue::from_static(value));
            assert_eq!(admit(&input), Err(Denial::Forbidden));
        }
        for scope in [
            CompanyTxScope::new(12, 22, 33).unwrap(),
            CompanyTxScope::new(11, 23, 33).unwrap(),
        ] {
            let current = LiveSession { scope, ..live() };
            let mut input = headers();
            input.insert(TENANT, HeaderValue::from(scope.tenant_id.get()));
            input.insert(COMPANY, HeaderValue::from(scope.company_id.get()));
            assert_eq!(
                ON.admit(&input, Some(AUTH), Some(current), NOW),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn public_problems_have_only_static_fields_and_matching_status() -> serde_json::Result<()> {
        for (denial, status, title, detail) in [
            (Denial::Disabled, 404u16, "Not Found", "not found"),
            (Denial::InvalidSession, 401, "Unauthorized", "unauthorized"),
            (
                Denial::InvalidHeaders,
                400,
                "Bad Request",
                "invalid context headers",
            ),
            (Denial::Forbidden, 403, "Forbidden", "forbidden"),
        ] {
            let problem = denial.problem();
            assert_eq!(denial.status().as_u16(), status);
            assert_eq!(problem.status(), denial.status());
            assert_eq!(
                serde_json::from_str::<Value>(&problem.body())?,
                json!({"type": "about:blank", "title": title, "status": status,
                       "detail": detail, "instance": ""})
            );
        }
        Ok(())
    }
}
