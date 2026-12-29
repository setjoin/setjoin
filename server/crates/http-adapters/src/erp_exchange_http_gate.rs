//! Request admission for the ERP shell (#1967) and Exchange (#1551, #1560).
//! The host supplies effective rollout flags, a complete size-limited request
//! and fresh, independently verified evidence for that request. No listeners
//! are mounted here. Times are UTC Unix milliseconds unless noted otherwise.
#![forbid(unsafe_code)]

use bytes::Bytes;
use hyper::{header, Method, Request, StatusCode};
use setjoin_contracts::erp_contracts::CompanyTxScope;
use setjoin_edge_contract::erp_sidecar_gate::{Denial, ErpSession, ErpShellGate, ShellBinding};
use setjoin_http_wire::{
    eas_session_engine::Phase,
    eas_sync::PolicyKey,
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    ews_dispatch,
    exchange_gateway_dispatch_codec::{self as wire, EasCommand},
    wbxml,
};
use setjoin_identity::exchange_auth_profile::{
    AuthProfile, ExchangeProtocol, LivePrincipal, Request as AuthRequest, Transport,
    VerifiedSession,
};

use crate::eas_handler;

pub const ERP_SHELL_PATH: &str = "/erp/shell";

#[derive(Default)]
pub struct HttpGate {
    pub erp: bool,
    pub ews: bool,
    pub eas: bool,
}

/// Read-side projection of V030 erp_company_tx. Supply the observed scope,
/// reducer binding, transaction mode and complete live role set from the
/// same transaction. Omit the projection on any missing or malformed setting.
/// The host maps live permissions to presentation roles in that snapshot.
#[derive(Clone, Copy)]
pub struct CompanyTx<'a> {
    pub scope: CompanyTxScope,
    pub erp_company_tx: &'a str,
    pub transaction_read_only: bool,
    pub selected_role: &'a str,
    pub live_roles: &'a [&'a str],
    pub bindings: &'a [ShellBinding<'a>],
}

const CONSOLIDATION: &str = "group_consolidation_readonly";
// V030 membership key and optional preview label, aligned with /erp/shell.
const ROLES: &[(&str, Option<&str>)] = &[
    ("viewer", None),
    ("accountant", Some("accountant")),
    ("sales", Some("sales")),
    ("purchasing", Some("buyer")),
    ("inventory", Some("warehouse")),
    ("hr", Some("hr")),
    ("approver", None),
    ("company_admin", None),
    (CONSOLIDATION, Some("group-consolidation")),
];

impl CompanyTx<'_> {
    fn matches(&self, session: ErpSession) -> bool {
        let scope = session.scope;
        if CompanyTxScope::new(scope.tenant_id, scope.company_id, scope.subject_id)
            != Ok(self.scope)
            || self.live_roles.len() > ROLES.len()
            || !self.live_roles.contains(&self.selected_role)
            || (self.selected_role == CONSOLIDATION && !self.transaction_read_only)
        {
            return false;
        }
        for (index, role) in self.live_roles.iter().enumerate() {
            let known = ROLES.iter().any(|(key, _)| key == role);
            if !known || self.live_roles[..index].contains(role) {
                return false;
            }
        }
        for binding in self.bindings {
            if binding.scope == scope
                && binding.active
                && !ROLES.iter().any(|(key, label)| {
                    *label == Some(binding.role) && self.live_roles.contains(key)
                })
            {
                return false;
            }
        }
        // Three positive bigints and two separators, at most 59 bytes.
        self.erp_company_tx
            == format!(
                "{}/{}/{}",
                scope.subject_id, scope.tenant_id, scope.company_id
            )
    }
}

/// Evidence for the granted device. Only supply a key for an active,
/// policy-compliant partnership. Renewal and wipe delivery use Provision.
#[derive(Clone, Copy)]
pub struct EasPolicy {
    pub minimum_version: ProtocolVersion,
    pub phase: Phase,
    pub active_key: Option<PolicyKey>,
}

impl EasPolicy {
    fn check_headers(self, request: &Request<Bytes>) -> Result<(), StatusCode> {
        match (self.phase, self.active_key) {
            (Phase::Initial | Phase::AwaitingPolicyAck | Phase::WipePending, None) => {}
            (Phase::FolderSyncRequired | Phase::Ready, Some(PolicyKey(1..))) => {}
            _ => return Err(StatusCode::FORBIDDEN),
        }
        if !matches!(*request.method(), Method::POST | Method::OPTIONS) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        check_entity(request, wbxml::MAX_BODY_BYTES)?;
        if request.method() == Method::OPTIONS {
            return Ok(());
        }
        if !eas_handler::header(request, "content-type")
            .is_some_and(|v| v.eq_ignore_ascii_case(eas_handler::MEDIA_TYPE))
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let version =
            eas_handler::header(request, "ms-asprotocolversion").ok_or(StatusCode::BAD_REQUEST)?;
        request_version(&[version], self.minimum_version).map_err(|_| StatusCode::BAD_REQUEST)?;
        Ok(())
    }

    fn permits(self, command: EasCommand, key: Option<PolicyKey>) -> bool {
        if self.phase == Phase::WipePending {
            return command == EasCommand::Provision;
        }
        match command {
            EasCommand::Options => true,
            EasCommand::Provision => {
                self.active_key.is_none() || key.is_none() || self.active_key == key
            }
            EasCommand::Sync | EasCommand::ItemOperations | EasCommand::Search
                if self.phase != Phase::Ready =>
            {
                false
            }
            _ => key.is_some() && self.active_key == key,
        }
    }
}

/// The host verifies the single credential and transport. Resolve the live
/// principal, service grant and device policy independently of URI or body
/// selectors. Omit access on lookup failure. Identity timestamps use seconds.
#[derive(Clone, Copy)]
pub struct ExchangeAccess<'a> {
    pub profile: &'a AuthProfile<'a>,
    pub transport: Transport,
    pub session: VerifiedSession<'a>,
    pub principal: LivePrincipal<'a>,
    pub authenticated: wire::Binding,
    pub grant: wire::Grant<'a>,
    pub eas_policy: Option<EasPolicy>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeDispatch {
    Ews(ews_dispatch::Operation),
    Eas(EasCommand),
}

impl HttpGate {
    /// Navigation only. No module ID authorizes a data read or mutation.
    pub fn erp_shell(
        &self,
        request: &Request<Bytes>,
        session: Option<ErpSession>,
        tx: Option<&CompanyTx<'_>>,
        now_utc_ms: i64,
    ) -> Result<Vec<&'static str>, StatusCode> {
        if !self.erp || request.uri().path() != ERP_SHELL_PATH {
            return Err(StatusCode::NOT_FOUND);
        }
        let session = session.ok_or(StatusCode::UNAUTHORIZED)?;
        let gate = ErpShellGate {
            enabled: self.erp,
            session: Some(session),
        };
        let modules = gate
            .visible_modules(tx.map_or(&[], |tx| tx.bindings), now_utc_ms)
            .map_err(|error| match error {
                Denial::Disabled => StatusCode::NOT_FOUND,
                Denial::InvalidSession => StatusCode::UNAUTHORIZED,
                _ => StatusCode::FORBIDDEN,
            })?;
        let tx = tx
            .filter(|tx| tx.matches(session))
            .ok_or(StatusCode::FORBIDDEN)?;
        if modules.contains(&"consolidation")
            && (!tx.transaction_read_only || !tx.live_roles.contains(&CONSOLIDATION))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if request.method() != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if request.uri().query().is_some() || !request.body().is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        check_entity(request, 0)?;
        Ok(modules)
    }

    /// Dispatch classification only. Pass the same request to the selected
    /// adapter for field decoding, target authorization and live rechecks.
    /// The host still owns session eviction, policy and wipe persistence.
    pub fn exchange(
        &self,
        request: &Request<Bytes>,
        access: Option<&ExchangeAccess<'_>>,
        now_utc_ms: i64,
    ) -> Result<ExchangeDispatch, StatusCode> {
        let path = request.uri().path();
        let protocol = match wire::classify(path) {
            Ok(wire::Endpoint::Ews) if self.ews => ExchangeProtocol::Ews,
            Ok(wire::Endpoint::Eas) if self.eas => ExchangeProtocol::Eas,
            _ => return Err(StatusCode::NOT_FOUND),
        };
        let access = access.ok_or(StatusCode::UNAUTHORIZED)?;
        access.authorize(protocol, now_utc_ms)?;
        match (protocol, access.grant.service) {
            (ExchangeProtocol::Ews, wire::Service::Ews) => {
                check_ews_headers(request)?;
            }
            (ExchangeProtocol::Eas, wire::Service::Eas { .. }) => {
                access
                    .eas_policy
                    .ok_or(StatusCode::FORBIDDEN)?
                    .check_headers(request)?;
            }
            _ => return Err(StatusCode::FORBIDDEN),
        }

        let input = wire::Request {
            method: request.method().as_str(),
            path,
            query: request.uri().query(),
            body: request.body(),
        };
        match wire::dispatch(input, access.authenticated, Some(access.grant)) {
            Ok(wire::Operation::Ews(op)) => Ok(ExchangeDispatch::Ews(op)),
            Ok(wire::Operation::Eas(cmd)) => {
                let key = eas_handler::policy_header(request)?;
                if !access
                    .eas_policy
                    .is_some_and(|policy| policy.permits(cmd, key))
                {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(ExchangeDispatch::Eas(cmd))
            }
            Err(wire::Error::InvalidRequest) => Err(StatusCode::BAD_REQUEST),
            Err(wire::Error::UnsupportedOperation) => Err(StatusCode::NOT_IMPLEMENTED),
            Err(wire::Error::UnknownEndpoint) => Err(StatusCode::NOT_FOUND),
            _ => Err(StatusCode::FORBIDDEN),
        }
    }
}

impl ExchangeAccess<'_> {
    fn authorize(&self, protocol: ExchangeProtocol, now_utc_ms: i64) -> Result<(), StatusCode> {
        let now = u64::try_from(now_utc_ms).map_err(|_| StatusCode::UNAUTHORIZED)? / 1000;
        self.profile.authorize(
            AuthRequest {
                protocol,
                mechanism: self.session.mechanism,
                transport: self.transport,
            },
            Some(&self.session),
            Some(&self.principal),
            now,
        )?;
        // Bind the independently authenticated credential to the wire grant
        // before disclosing allowed methods or processing the entity.
        if self.authenticated.tenant_id != self.principal.tenant_id
            || self.authenticated.actor_id != self.principal.user_id.get()
            || self.authenticated.company_id <= 0
            || self.authenticated.mailbox_id <= 0
            || self.authenticated.generation == 0
            || self.grant.revoked
            || self.grant.binding != self.authenticated
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}

fn check_entity(request: &Request<Bytes>, limit: usize) -> Result<(), StatusCode> {
    eas_handler::bounds(request)?;
    let headers = request.headers();
    if headers.contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.body().len() > limit {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if headers.contains_key(header::CONTENT_LENGTH) {
        let length =
            eas_handler::header(request, "content-length").ok_or(StatusCode::BAD_REQUEST)?;
        if headers.contains_key(header::TRANSFER_ENCODING)
            || !length.bytes().all(|b| b.is_ascii_digit())
            || length.parse::<usize>().ok() != Some(request.body().len())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(())
}

fn check_ews_headers(request: &Request<Bytes>) -> Result<(), StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    check_entity(request, ews_dispatch::MAX_BODY_BYTES)?;
    let unsupported = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    let media = eas_handler::header(request, "content-type").ok_or(unsupported)?;
    let mut parts = media.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("text/xml"))
        || parts.next().is_some_and(|v| {
            !v.eq_ignore_ascii_case("charset=utf-8") && !v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        || parts.next().is_some()
    {
        return Err(unsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::{header::HeaderValue, Uri};
    use setjoin_contracts::ids::{ActorId, InvalidId};
    use setjoin_edge_contract::erp_sidecar_gate::CompanyScope;
    use setjoin_identity::exchange_auth_profile::{AuthMechanism, ClientEvidence};

    const ON: HttpGate = HttpGate {
        erp: true,
        ews: true,
        eas: true,
    };
    const NOW: i64 = 100_000;
    const SESSION: ErpSession = ErpSession {
        scope: CompanyScope {
            tenant_id: 11,
            company_id: 22,
            subject_id: 33,
        },
        guest: false,
        issued_at_utc_ms: NOW,
        expires_at_utc_ms: 101_000,
    };
    const SALES: ShellBinding<'static> = ShellBinding {
        scope: SESSION.scope,
        role: "sales",
        active: true,
    };

    fn company() -> Result<CompanyTx<'static>, InvalidId> {
        Ok(CompanyTx {
            scope: CompanyTxScope::new(11, 22, 33)?,
            erp_company_tx: "33/11/22",
            transaction_read_only: false,
            selected_role: "sales",
            live_roles: &["sales"],
            bindings: &[SALES],
        })
    }

    fn get(uri: &'static str) -> Request<Bytes> {
        let mut request = Request::new(Bytes::new());
        *request.uri_mut() = Uri::from_static(uri);
        request
    }

    #[test]
    fn disabled_and_unrecognized_routes_are_hidden_before_auth() -> Result<(), InvalidId> {
        let off = HttpGate::default();
        let tx = company()?;
        let shell = get(ERP_SHELL_PATH);
        assert_eq!(
            off.erp_shell(&shell, Some(SESSION), Some(&tx), NOW),
            Err(StatusCode::NOT_FOUND)
        );
        for path in ["/erp", "/erp/shell/", "/erp/%73hell", "/ERP/shell", EWS] {
            assert_eq!(
                ON.erp_shell(&get(path), None, None, NOW),
                Err(StatusCode::NOT_FOUND)
            );
        }
        for path in [EWS, EAS] {
            assert_eq!(
                off.exchange(&get(path), None, NOW),
                Err(StatusCode::NOT_FOUND)
            );
        }
        for path in [
            ERP_SHELL_PATH,
            "/EWS/Exchange.asmx/",
            "/EWS/%45xchange.asmx",
            "/Microsoft-Server-ActiveSync/",
            "/OAB/oab.xml",
            "/mapi/emsmdb",
        ] {
            assert_eq!(
                ON.exchange(&get(path), None, NOW),
                Err(StatusCode::NOT_FOUND)
            );
        }
        let ews_only = HttpGate {
            ews: true,
            ..HttpGate::default()
        };
        assert_eq!(
            ews_only.exchange(&get(EWS), None, NOW),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            ews_only.exchange(&get(EAS), None, NOW),
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            ews_only.erp_shell(&shell, None, None, NOW),
            Err(StatusCode::NOT_FOUND)
        );
        Ok(())
    }

    #[test]
    fn shell_is_read_only_and_has_no_request_scope_selectors() -> Result<(), InvalidId> {
        let tx = company()?;
        let check = |req: &Request<Bytes>| ON.erp_shell(req, Some(SESSION), Some(&tx), NOW);
        for method in [Method::HEAD, Method::POST, Method::DELETE] {
            let mut req = get(ERP_SHELL_PATH);
            *req.method_mut() = method;
            assert_eq!(check(&req), Err(StatusCode::METHOD_NOT_ALLOWED));
        }
        assert_eq!(
            check(&get("/erp/shell?company_id=22")),
            Err(StatusCode::BAD_REQUEST)
        );
        let mut req = get(ERP_SHELL_PATH);
        req.headers_mut()
            .insert("x-role", HeaderValue::from_static("cfo"));
        assert_eq!(check(&req), Ok(vec!["crm", "sales"]));
        *req.body_mut() = Bytes::from_static(b"{}");
        assert_eq!(check(&req), Err(StatusCode::BAD_REQUEST));
        Ok(())
    }

    #[test]
    fn shell_checks_the_session_interval_and_live_navigation() -> Result<(), InvalidId> {
        let req = get(ERP_SHELL_PATH);
        let tx = company()?;
        let check = |session, now| ON.erp_shell(&req, session, Some(&tx), now);
        for now in [i64::MIN, NOW - 1, 101_000, i64::MAX] {
            assert_eq!(check(Some(SESSION), now), Err(StatusCode::UNAUTHORIZED));
        }
        for session in [
            None,
            Some(ErpSession {
                guest: true,
                ..SESSION
            }),
        ] {
            assert_eq!(check(session, NOW), Err(StatusCode::UNAUTHORIZED));
        }
        assert_eq!(check(Some(SESSION), 100_999), Ok(vec!["crm", "sales"]));
        assert_eq!(
            ON.erp_shell(&req, Some(SESSION), None, NOW),
            Err(StatusCode::FORBIDDEN)
        );
        let foreign = ShellBinding {
            scope: CompanyScope {
                company_id: 23,
                ..SESSION.scope
            },
            role: "hr",
            ..SALES
        };
        let revoked = ShellBinding {
            active: false,
            ..SALES
        };
        let unknown = ShellBinding {
            role: "Sales",
            ..SALES
        };
        let check_bindings = |bindings: &[ShellBinding<'_>]| {
            ON.erp_shell(
                &req,
                Some(SESSION),
                Some(&CompanyTx { bindings, ..tx }),
                NOW,
            )
        };
        assert_eq!(
            check_bindings(&[SALES, foreign, SALES]),
            Ok(vec!["crm", "sales"])
        );
        for bindings in [
            [foreign, revoked],
            [revoked, SALES],
            [SALES, revoked],
            [SALES, unknown],
        ] {
            assert_eq!(check_bindings(&bindings), Err(StatusCode::FORBIDDEN));
        }
        Ok(())
    }

    #[test]
    fn company_tx_requires_each_observed_id_binding_and_role() -> Result<(), InvalidId> {
        let tx = company()?;
        let req = get(ERP_SHELL_PATH);
        let check = |bad: CompanyTx<'_>| {
            assert_eq!(
                ON.erp_shell(&req, Some(SESSION), Some(&bad), NOW),
                Err(StatusCode::FORBIDDEN)
            );
        };
        for scope in [
            CompanyTxScope::new(12, 22, 33)?,
            CompanyTxScope::new(11, 23, 33)?,
            CompanyTxScope::new(11, 22, 34)?,
        ] {
            check(CompanyTx { scope, ..tx });
        }
        for erp_company_tx in ["", "33/11/022", "11/22/33", "33/11/23", "33/11/22/"] {
            check(CompanyTx {
                erp_company_tx,
                ..tx
            });
        }
        let invalid: [&[&str]; 5] = [
            &[],
            &["viewer"],
            &["sales", "sales"],
            &["sales", "admin"],
            &["sales"; 10],
        ];
        for live_roles in invalid {
            check(CompanyTx { live_roles, ..tx });
        }
        check(CompanyTx {
            selected_role: "Sales",
            ..tx
        });
        Ok(())
    }

    #[test]
    fn shell_requires_the_matching_v030_role_in_this_company() -> Result<(), InvalidId> {
        let req = get(ERP_SHELL_PATH);
        let check = |tx: &CompanyTx<'_>| ON.erp_shell(&req, Some(SESSION), Some(tx), NOW);
        for (key, role, modules) in [
            ("accountant", "accountant", vec!["accounting", "reports"]),
            ("sales", "sales", vec!["crm", "sales"]),
            ("purchasing", "buyer", vec!["purchasing"]),
            ("inventory", "warehouse", vec!["inventory"]),
            ("hr", "hr", vec!["hr", "expenses"]),
            (CONSOLIDATION, "group-consolidation", vec!["consolidation"]),
        ] {
            let binding = ShellBinding { role, ..SALES };
            let tx = CompanyTx {
                selected_role: key,
                live_roles: &[key],
                transaction_read_only: true,
                bindings: &[binding],
                ..company()?
            };
            assert_eq!(check(&tx), Ok(modules));
            let foreign = ShellBinding {
                scope: CompanyScope {
                    company_id: 23,
                    ..SESSION.scope
                },
                ..binding
            };
            assert_eq!(
                check(&CompanyTx {
                    bindings: &[foreign],
                    ..tx
                }),
                Err(StatusCode::FORBIDDEN)
            );
            assert_eq!(
                check(&CompanyTx {
                    selected_role: "company_admin",
                    live_roles: &["viewer", "approver", "company_admin"],
                    ..tx
                }),
                Err(StatusCode::FORBIDDEN)
            );
        }
        Ok(())
    }

    #[test]
    fn consolidation_requires_a_live_read_only_role() -> Result<(), InvalidId> {
        let tx = CompanyTx {
            bindings: &[ShellBinding {
                role: "group-consolidation",
                ..SALES
            }],
            ..company()?
        };
        let req = get(ERP_SHELL_PATH);
        let check = |tx: &CompanyTx<'_>| ON.erp_shell(&req, Some(SESSION), Some(tx), NOW);
        assert_eq!(
            check(&CompanyTx {
                transaction_read_only: true,
                ..tx
            }),
            Err(StatusCode::FORBIDDEN)
        );
        let mut tx = CompanyTx {
            live_roles: &["sales", CONSOLIDATION],
            ..tx
        };
        assert_eq!(check(&tx), Err(StatusCode::FORBIDDEN));
        tx.selected_role = CONSOLIDATION;
        assert_eq!(check(&tx), Err(StatusCode::FORBIDDEN));
        tx.transaction_read_only = true;
        assert_eq!(check(&tx), Ok(vec!["consolidation"]));
        Ok(())
    }

    const EWS: &str = "/EWS/Exchange.asmx";
    const EAS: &str = "/Microsoft-Server-ActiveSync";
    const SYNC: &str = "/Microsoft-Server-ActiveSync?Cmd=Sync&DeviceId=Mobile1";
    const SYNC_BODY: &[u8] =
        b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03inbox\0\x01\x01\x01\x01";
    const BINDING: wire::Binding = wire::Binding {
        tenant_id: 11,
        company_id: 22,
        actor_id: 33,
        mailbox_id: 44,
        generation: 5,
    };
    const POLICY: EasPolicy = EasPolicy {
        minimum_version: ProtocolVersion::V16_0,
        phase: Phase::Ready,
        active_key: Some(PolicyKey(17)),
    };

    fn profile(protocol: ExchangeProtocol) -> AuthProfile<'static> {
        AuthProfile {
            tenant_enabled: true,
            protocol_enabled: true,
            oauth2_bearer: Some(ClientEvidence::default()),
            ..AuthProfile::disabled(11, protocol)
        }
    }

    fn access<'a>(profile: &'a AuthProfile<'_>) -> Result<ExchangeAccess<'a>, InvalidId> {
        let user_id = ActorId::new(33)?;
        let eas = profile.protocol == ExchangeProtocol::Eas;
        Ok(ExchangeAccess {
            profile,
            transport: Transport::VerifiedTls12OrLater,
            session: VerifiedSession {
                tenant_id: 11,
                user_id,
                session_id: "fixture",
                mechanism: AuthMechanism::OAuth2Bearer,
                token_issued_at: 100,
                expires_at: 101,
            },
            principal: LivePrincipal {
                tenant_id: 11,
                user_id,
                session_id: "fixture",
                protocol: profile.protocol,
                account_enabled: true,
                protocol_enabled: true,
                conditional_access_blocked: false,
                session_revoked_at: None,
                password_changed_at: None,
                revocation_watermark: 0,
            },
            authenticated: BINDING,
            grant: wire::Grant {
                binding: BINDING,
                revoked: false,
                service: if eas {
                    wire::Service::Eas {
                        device_id: "Mobile1",
                    }
                } else {
                    wire::Service::Ews
                },
            },
            eas_policy: eas.then_some(POLICY),
        })
    }

    fn soap(operation: &str) -> Request<Bytes> {
        let mut req = get(EWS);
        *req.method_mut() = Method::POST;
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        *req.body_mut() = Bytes::from(format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
             <s:Body>{operation}</s:Body></s:Envelope>"
        ));
        req
    }

    fn eas(uri: &'static str, body: &'static [u8]) -> Request<Bytes> {
        let mut req = get(uri);
        *req.method_mut() = Method::POST;
        *req.body_mut() = Bytes::from_static(body);
        let headers = req.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(eas_handler::MEDIA_TYPE),
        );
        headers.insert("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        headers.insert("x-ms-policykey", HeaderValue::from_static("17"));
        req
    }

    #[test]
    fn exchange_requires_live_tls_session_and_exact_service() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Ews);
        let auth = access(&profile)?;
        let req = soap("<m:GetItem/>");
        for now in [i64::MIN, -1, NOW - 1, 101_000, i64::MAX] {
            assert_eq!(
                ON.exchange(&req, Some(&auth), now),
                Err(StatusCode::UNAUTHORIZED)
            );
        }
        assert_eq!(
            ON.exchange(&req, Some(&auth), 100_999),
            Ok(ExchangeDispatch::Ews(ews_dispatch::Operation::GetItem))
        );
        let mut invalid = auth;
        invalid.principal.session_revoked_at = Some(100);
        assert_eq!(
            ON.exchange(&req, Some(&invalid), NOW),
            Err(StatusCode::UNAUTHORIZED)
        );
        invalid = auth;
        invalid.transport = Transport::VerifiedBelowTls12;
        assert_eq!(
            ON.exchange(&get(EWS), Some(&invalid), NOW),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            ON.exchange(&get(EAS), Some(&auth), NOW),
            Err(StatusCode::FORBIDDEN)
        );
        invalid = auth;
        invalid.grant.service = wire::Service::Eas {
            device_id: "Mobile1",
        };
        assert_eq!(
            ON.exchange(&req, Some(&invalid), NOW),
            Err(StatusCode::FORBIDDEN)
        );
        Ok(())
    }

    #[test]
    fn grant_denials_precede_method_and_entity_errors() -> Result<(), InvalidId> {
        for (protocol, path) in [(ExchangeProtocol::Ews, EWS), (ExchangeProtocol::Eas, EAS)] {
            let profile = profile(protocol);
            let auth = access(&profile)?;
            let req = get(path);
            let check = |access: &ExchangeAccess<'_>| ON.exchange(&req, Some(access), NOW);
            assert_eq!(check(&auth), Err(StatusCode::METHOD_NOT_ALLOWED));
            let mut revoked = auth;
            revoked.grant.revoked = true;
            assert_eq!(check(&revoked), Err(StatusCode::UNAUTHORIZED));
            for binding in [
                wire::Binding {
                    tenant_id: 12,
                    ..BINDING
                },
                wire::Binding {
                    company_id: 23,
                    ..BINDING
                },
                wire::Binding {
                    actor_id: 34,
                    ..BINDING
                },
                wire::Binding {
                    mailbox_id: 45,
                    ..BINDING
                },
                wire::Binding {
                    generation: 6,
                    ..BINDING
                },
            ] {
                let mut bad = auth;
                bad.grant.binding = binding;
                assert_eq!(check(&bad), Err(StatusCode::UNAUTHORIZED));
            }
            for binding in [
                wire::Binding {
                    tenant_id: 12,
                    ..BINDING
                },
                wire::Binding {
                    actor_id: 34,
                    ..BINDING
                },
                wire::Binding {
                    company_id: 0,
                    ..BINDING
                },
                wire::Binding {
                    mailbox_id: -1,
                    ..BINDING
                },
                wire::Binding {
                    generation: 0,
                    ..BINDING
                },
            ] {
                let mut bad = auth;
                bad.grant.binding = binding;
                bad.authenticated = binding;
                assert_eq!(check(&bad), Err(StatusCode::UNAUTHORIZED));
            }
        }
        Ok(())
    }

    #[test]
    fn ews_uses_the_complete_soap_body_only() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Ews);
        let auth = access(&profile)?;
        let check = |req: &Request<Bytes>| ON.exchange(req, Some(&auth), NOW);
        let mut req = soap("<m:GetUserAvailabilityRequest/>");
        *req.uri_mut() = Uri::from_static("/ews/EXCHANGE.asmx");
        assert_eq!(
            check(&req),
            Ok(ExchangeDispatch::Ews(
                ews_dispatch::Operation::GetUserAvailability
            ))
        );
        *req.uri_mut() = Uri::from_static("/EWS/Exchange.asmx?op=GetItem");
        assert_eq!(check(&req), Err(StatusCode::BAD_REQUEST));
        for (body, status) in [
            ("<m:Unknown/>", StatusCode::NOT_IMPLEMENTED),
            ("<m:GetItem/><m:SendItem/>", StatusCode::BAD_REQUEST),
            ("<m:GetItem>", StatusCode::BAD_REQUEST),
            (
                "<m:GetItem><m:MailboxId/></m:GetItem>",
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(check(&soap(body)), Err(status));
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_framing_and_oversized_input() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Ews);
        let auth = access(&profile)?;
        let check = |req: &Request<Bytes>| ON.exchange(req, Some(&auth), NOW);
        for (name, value, status) in [
            ("content-length", "0", StatusCode::BAD_REQUEST),
            (
                "content-encoding",
                "gzip",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "content-type",
                "text/xml",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ] {
            let mut req = soap("<m:GetItem/>");
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            assert_eq!(check(&req), Err(status));
        }
        let mut req = soap("<m:GetItem/>");
        let length = HeaderValue::from(req.body().len() as u64);
        req.headers_mut().insert(header::CONTENT_LENGTH, length);
        assert!(check(&req).is_ok());
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(check(&req), Err(StatusCode::BAD_REQUEST));
        let mut req = soap("<m:GetItem/>");
        *req.body_mut() = Bytes::from(vec![0; ews_dispatch::MAX_BODY_BYTES + 1]);
        assert_eq!(check(&req), Err(StatusCode::PAYLOAD_TOO_LARGE));
        Ok(())
    }

    #[test]
    fn eas_binds_device_and_command_to_the_wbxml_root() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Eas);
        let auth = access(&profile)?;
        let check = |req: &Request<Bytes>| ON.exchange(req, Some(&auth), NOW);
        assert_eq!(
            check(&eas(SYNC, SYNC_BODY)),
            Ok(ExchangeDispatch::Eas(EasCommand::Sync))
        );
        let folder = eas(
            "/Microsoft-Server-ActiveSync?DeviceId=Mobile1&Cmd=FolderSync",
            b"\x03\x01\x6a\0\0\x07\x56\x52\x037\0\x01\x01",
        );
        assert_eq!(
            check(&folder),
            Ok(ExchangeDispatch::Eas(EasCommand::FolderSync))
        );
        let mut initial = auth;
        initial.eas_policy = Some(EasPolicy {
            phase: Phase::FolderSyncRequired,
            ..POLICY
        });
        assert_eq!(
            ON.exchange(&folder, Some(&initial), NOW),
            Ok(ExchangeDispatch::Eas(EasCommand::FolderSync))
        );
        assert_eq!(
            ON.exchange(&eas(SYNC, SYNC_BODY), Some(&initial), NOW),
            Err(StatusCode::FORBIDDEN)
        );
        for (uri, status) in [
            (
                "/Microsoft-Server-ActiveSync?Cmd=Sync",
                StatusCode::FORBIDDEN,
            ),
            (
                "/Microsoft-Server-ActiveSync?Cmd=Sync&DeviceId=mobile1",
                StatusCode::FORBIDDEN,
            ),
            (
                "/Microsoft-Server-ActiveSync?Cmd=Sync&Cmd=Sync&DeviceId=Mobile1",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/Microsoft-Server-ActiveSync?Cmd=FolderSync&DeviceId=Mobile1",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/Microsoft-Server-ActiveSync?Cmd=Unknown&DeviceId=Mobile1",
                StatusCode::NOT_IMPLEMENTED,
            ),
        ] {
            assert_eq!(check(&eas(uri, SYNC_BODY)), Err(status));
        }
        assert_eq!(check(&eas(SYNC, b"")), Err(StatusCode::BAD_REQUEST));
        Ok(())
    }

    #[test]
    fn eas_post_requires_singleton_headers_and_live_policy() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Eas);
        let auth = access(&profile)?;
        let req = eas(SYNC, SYNC_BODY);
        for eas_policy in [
            None,
            Some(EasPolicy {
                active_key: Some(PolicyKey(0)),
                ..POLICY
            }),
            Some(EasPolicy {
                active_key: None,
                ..POLICY
            }),
        ] {
            let bad = ExchangeAccess { eas_policy, ..auth };
            assert_eq!(
                ON.exchange(&req, Some(&bad), NOW),
                Err(StatusCode::FORBIDDEN)
            );
        }
        for (name, value, status) in [
            (
                "content-type",
                "text/xml",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            ("ms-asprotocolversion", "14.1", StatusCode::BAD_REQUEST),
            ("x-ms-policykey", "18", StatusCode::FORBIDDEN),
            ("x-ms-policykey", "0", StatusCode::FORBIDDEN),
        ] {
            let mut req = eas(SYNC, SYNC_BODY);
            req.headers_mut().remove(name);
            assert_eq!(ON.exchange(&req, Some(&auth), NOW), Err(status));
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            assert_eq!(ON.exchange(&req, Some(&auth), NOW), Err(status));
            let mut req = eas(SYNC, SYNC_BODY);
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            assert_eq!(ON.exchange(&req, Some(&auth), NOW), Err(status));
        }
        Ok(())
    }

    #[test]
    fn eas_negotiation_and_wipe_gate_delivery_without_granting_sync() -> Result<(), InvalidId> {
        let profile = profile(ExchangeProtocol::Eas);
        let mut auth = access(&profile)?;
        auth.eas_policy = Some(EasPolicy {
            phase: Phase::Initial,
            active_key: None,
            ..POLICY
        });
        let check = |req: &Request<Bytes>| ON.exchange(req, Some(&auth), NOW);
        let mut options = get(EAS);
        *options.method_mut() = Method::OPTIONS;
        assert_eq!(
            check(&options),
            Ok(ExchangeDispatch::Eas(EasCommand::Options))
        );
        *options.uri_mut() = Uri::from_static(SYNC);
        assert_eq!(check(&options), Err(StatusCode::BAD_REQUEST));
        let mut provision = eas(
            "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Mobile1",
            &[3, 1, 106, 0, 0, 14, 5],
        );
        provision.headers_mut().remove("x-ms-policykey");
        assert_eq!(
            check(&provision),
            Ok(ExchangeDispatch::Eas(EasCommand::Provision))
        );
        assert_eq!(check(&eas(SYNC, SYNC_BODY)), Err(StatusCode::FORBIDDEN));
        *options.uri_mut() = Uri::from_static(EAS);
        for phase in [
            Phase::WipePending,
            Phase::Denied,
            Phase::WipeAcked,
            Phase::Wiped,
        ] {
            auth.eas_policy = Some(EasPolicy {
                phase,
                active_key: None,
                ..POLICY
            });
            assert_eq!(
                ON.exchange(&options, Some(&auth), NOW),
                Err(StatusCode::FORBIDDEN)
            );
            assert_eq!(
                ON.exchange(&eas(SYNC, SYNC_BODY), Some(&auth), NOW),
                Err(StatusCode::FORBIDDEN)
            );
            let expected = if phase == Phase::WipePending {
                Ok(ExchangeDispatch::Eas(EasCommand::Provision))
            } else {
                Err(StatusCode::FORBIDDEN)
            };
            assert_eq!(ON.exchange(&provision, Some(&auth), NOW), expected);
        }
        Ok(())
    }
}
