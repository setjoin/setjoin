//! C11 Stage A. Pure preflight for one manual external refresh. No DNS, network,
//! workbook mutation or credential access. Check every source before fetching
//! any, and retain the spreadsheet inventory and Power Query privacy checks.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf;
use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_spreadsheet::{external_link_gate as links, power_query};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::time::Duration;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Connector {
    Workbook,
    PowerQuery(power_query::SourceKind),
}

/// Tenant approvals are exact pairs. No host wildcards or path prefixes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Endpoint<'a> {
    pub connector: Connector,
    pub url: &'a str,
}

impl<'a> Endpoint<'a> {
    fn source(self) -> links::Source<'a> {
        match self.connector {
            Connector::Workbook => links::Source::Workbook(self.url),
            Connector::PowerQuery(_) => links::Source::PowerQuery(self.url),
        }
    }
}

/// Canonical Drive identity from the authenticated host, never workbook text.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct WorkbookOrigin {
    pub tenant_id: NonZeroU64,
    pub space: SpaceId,
    pub file: NodeId,
    pub version: VersionId,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RefreshScope<'a> {
    pub actor: ActorId,
    pub origin: WorkbookOrigin,
    pub endpoint: Endpoint<'a>,
}

/// Supply only on an explicit user decision for this operation.
pub struct UserConsent<'a>(pub RefreshScope<'a>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub rows: usize,
    pub bytes: usize,
    pub timeout: Duration,
}

pub const HARD_LIMITS: Limits = Limits {
    rows: power_query::MAX_ROWS,
    bytes: power_query::MAX_BYTES,
    timeout: Duration::from_secs(30),
};

impl Limits {
    fn within(self, cap: Self) -> bool {
        (1..=cap.rows).contains(&self.rows)
            && (1..=cap.bytes).contains(&self.bytes)
            && !self.timeout.is_zero()
            && self.timeout <= cap.timeout
    }
}

#[derive(Default)]
pub enum TenantPolicy<'a> {
    #[default]
    Off,
    Enabled {
        tenant_id: NonZeroU64,
        allowlist: &'a [Endpoint<'a>],
        limits: Limits,
    },
}

/// Refusals never include URLs or user identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Disabled,
    WrongTenant,
    NotAllowed,
    ConsentRequired,
    InvalidLimits,
    Link(links::RefusalReceipt),
    BlockedHost,
    InvalidResolution,
    BlockedAddress,
}

/// Only the host may be resolved at this point. No connection is approved.
pub struct PendingResolution<'a> {
    host: &'a str,
    scope: RefreshScope<'a>,
    limits: Limits,
}

impl TenantPolicy<'_> {
    /// Check before DNS. Supply effective flags including inherited settings.
    pub fn preflight<'a>(
        &self,
        scope: RefreshScope<'a>,
        flags: links::RefreshFlags,
        requested: Limits,
        consent: Option<UserConsent<'_>>,
    ) -> Result<PendingResolution<'a>, Refusal> {
        let Self::Enabled {
            tenant_id,
            allowlist,
            limits,
        } = self
        else {
            return Err(Refusal::Disabled);
        };
        if *tenant_id != scope.origin.tenant_id {
            return Err(Refusal::WrongTenant);
        }
        if !limits.within(HARD_LIMITS) || !requested.within(*limits) {
            return Err(Refusal::InvalidLimits);
        }
        let rule = allowlist
            .iter()
            .find(|rule| **rule == scope.endpoint)
            .ok_or(Refusal::NotAllowed)?;
        let UserConsent(grant) = consent.ok_or(Refusal::ConsentRequired)?;
        if grant != scope {
            return Err(Refusal::ConsentRequired);
        }

        // Reuse the engine's closed HTTPS grammar and manual-only policy.
        // Check connector subtypes above before projecting to PowerQuery.
        let entry = links::Entry {
            source: scope.endpoint.source(),
            refresh: flags,
        };
        links::Policy::RequireConsent {
            trusted: &[rule.source()],
        }
        .check(
            links::Inventory {
                complete: true,
                entries: &[entry],
            },
            &[grant.endpoint.source()],
        )
        .map_err(Refusal::Link)?;

        let host = scope
            .endpoint
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
            .ok_or(Refusal::BlockedHost)?;
        if host
            .split('.')
            .any(|label| matches!(label, "localhost" | "metadata" | "metadata-server"))
            || [".internal", ".local", ".localdomain", ".lan", ".home.arpa"]
                .iter()
                .any(|&suffix| host.ends_with(suffix))
        {
            return Err(Refusal::BlockedHost);
        }
        Ok(PendingResolution {
            host,
            scope,
            limits: requested,
        })
    }
}

fn blocked(ip: IpAddr) -> bool {
    if ssrf::blocked(ip) {
        return true;
    }
    match ip {
        // Azure platform virtual address, outside the usual private ranges.
        IpAddr::V4(v4) => v4.octets() == [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Native global unicast only. Exclude transition mechanisms
            // (including mapped IPv4, NAT64, Teredo and 6to4) and documentation.
            let [first, second, ..] = v6.segments();
            !(0x2000..=0x3fff).contains(&first)
                || (first == 0x2001 && second < 0x0200)
                || first == 0x2002
                || (first == 0x3fff && second < 0x1000)
        }
    }
}

/// Dial only this socket with the original HTTPS hostname for TLS and Host.
/// Disable proxies, redirects and re-resolution. Enforce the limits throughout
/// the operation, counting rows before filtering and bytes after expansion.
pub struct RefreshPlan<'a> {
    scope: RefreshScope<'a>,
    peer: SocketAddr,
    limits: Limits,
}

impl<'a> RefreshPlan<'a> {
    pub fn scope(&self) -> RefreshScope<'a> {
        self.scope
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }
}

impl<'a> PendingResolution<'a> {
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// Supply fresh, complete answers from the trusted host resolver. Reject
    /// mixed answers as a unit, then pin one address to prevent DNS rebinding.
    pub fn pin(self, host: &str, answers: &[IpAddr]) -> Result<RefreshPlan<'a>, Refusal> {
        let Some(&first) = answers.first() else {
            return Err(Refusal::InvalidResolution);
        };
        if host != self.host {
            return Err(Refusal::InvalidResolution);
        }
        if answers.iter().copied().any(blocked) {
            return Err(Refusal::BlockedAddress);
        }
        Ok(RefreshPlan {
            scope: self.scope,
            peer: SocketAddr::new(first, 443),
            limits: self.limits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use links::RefreshFlags;
    use power_query::SourceKind;
    use std::net::Ipv4Addr;

    const WEB: Endpoint<'static> = Endpoint {
        connector: Connector::PowerQuery(SourceKind::Web),
        url: "https://data.example/reports",
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    fn scope(endpoint: Endpoint<'_>) -> RefreshScope<'_> {
        RefreshScope {
            actor: ActorId::new(1).unwrap(),
            origin: WorkbookOrigin {
                tenant_id: NonZeroU64::MIN,
                space: SpaceId::new(2).unwrap(),
                file: NodeId::new(3).unwrap(),
                version: VersionId::new(4).unwrap(),
            },
            endpoint,
        }
    }

    fn enabled<'a>(allowlist: &'a [Endpoint<'a>], limits: Limits) -> TenantPolicy<'a> {
        TenantPolicy::Enabled {
            tenant_id: NonZeroU64::MIN,
            allowlist,
            limits,
        }
    }

    fn approved(endpoint: Endpoint<'_>) -> Result<PendingResolution<'_>, Refusal> {
        let request = scope(endpoint);
        enabled(&[endpoint], HARD_LIMITS).preflight(
            request,
            RefreshFlags::default(),
            HARD_LIMITS,
            Some(UserConsent(request)),
        )
    }

    #[test]
    fn default_off_and_exact_tenant_connector_url_pairs() {
        let check = |policy: TenantPolicy<'_>, request: RefreshScope<'_>| {
            policy
                .preflight(
                    request,
                    RefreshFlags::default(),
                    HARD_LIMITS,
                    Some(UserConsent(request)),
                )
                .err()
        };
        assert_eq!(
            check(TenantPolicy::default(), scope(WEB)),
            Some(Refusal::Disabled)
        );
        assert_eq!(
            check(enabled(&[], HARD_LIMITS), scope(WEB)),
            Some(Refusal::NotAllowed)
        );
        let mut other = scope(WEB);
        other.origin.tenant_id = NonZeroU64::new(2).unwrap();
        assert_eq!(
            check(enabled(&[WEB], HARD_LIMITS), other),
            Some(Refusal::WrongTenant)
        );

        let csv = Endpoint {
            connector: Connector::PowerQuery(SourceKind::Csv),
            url: "https://data.example/reports/other.csv",
        };
        for endpoint in [
            Endpoint {
                url: csv.url,
                ..WEB
            },
            Endpoint {
                url: WEB.url,
                ..csv
            },
            Endpoint {
                url: "https://data.example.evil/reports",
                ..WEB
            },
        ] {
            assert_eq!(
                check(enabled(&[WEB, csv], HARD_LIMITS), scope(endpoint)),
                Some(Refusal::NotAllowed)
            );
        }
    }

    #[test]
    fn consent_is_explicit_and_scoped_to_actor_origin_revision_and_endpoint() {
        let request = scope(WEB);
        let check = |consent| {
            enabled(&[WEB], HARD_LIMITS)
                .preflight(request, RefreshFlags::default(), HARD_LIMITS, consent)
                .err()
        };
        assert_eq!(check(None), Some(Refusal::ConsentRequired));
        let origin = request.origin;
        for other in [
            WorkbookOrigin {
                tenant_id: NonZeroU64::new(2).unwrap(),
                ..origin
            },
            WorkbookOrigin {
                space: SpaceId::new(5).unwrap(),
                ..origin
            },
            WorkbookOrigin {
                file: NodeId::new(6).unwrap(),
                ..origin
            },
            WorkbookOrigin {
                version: VersionId::new(7).unwrap(),
                ..origin
            },
        ] {
            let grant = RefreshScope {
                origin: other,
                ..request
            };
            assert_eq!(
                check(Some(UserConsent(grant))),
                Some(Refusal::ConsentRequired)
            );
        }
        for grant in [
            RefreshScope {
                actor: ActorId::new(8).unwrap(),
                ..request
            },
            scope(Endpoint {
                url: "https://data.example/other",
                ..WEB
            }),
            scope(Endpoint {
                connector: Connector::PowerQuery(SourceKind::OData),
                ..WEB
            }),
        ] {
            assert_eq!(
                check(Some(UserConsent(grant))),
                Some(Refusal::ConsentRequired)
            );
        }
    }

    #[test]
    fn even_approved_sources_must_be_manual_and_static_https() {
        let request = scope(WEB);
        let flags = RefreshFlags {
            refresh_on_load: true,
            ..RefreshFlags::default()
        };
        assert_eq!(
            enabled(&[WEB], HARD_LIMITS)
                .preflight(request, flags, HARD_LIMITS, Some(UserConsent(request)))
                .err(),
            Some(Refusal::Link(links::RefusalReceipt::AutomaticRefresh {
                index: 0
            }))
        );
        for url in [
            "http://data.example",
            "file:///tmp/data",
            "https://localhost",
            "https://a.localhost",
            "https://metadata.google.internal",
            "https://metadata.azure.com",
            "https://db.local",
            "https://db.lan",
            "https://127.0.0.1",
            "https://127.1",
            "https://2130706433",
            "https://0x7f000001",
            "https://[::1]",
            "https://[::ffff:127.0.0.1]",
            "https://10.1.2.3",
            "https://169.254.169.254/latest/meta-data",
            "https://data.example@private.example",
            "https://data.example:8080",
            "https://data.example./x",
            "https://data.example/../x",
            "https://data.example/%2e%2e/x",
            "https://data.example?query",
            "https://data.example#fragment",
            "https://data.example\\evil.example",
        ] {
            assert!(approved(Endpoint { url, ..WEB }).is_err(), "{url}");
        }
    }

    #[test]
    fn fresh_matching_resolution_must_be_entirely_public() {
        let pin = |host: &str, answers: &[IpAddr]| approved(WEB).unwrap().pin(host, answers).err();
        assert_eq!(
            pin("other.example", &[PUBLIC]),
            Some(Refusal::InvalidResolution)
        );
        assert_eq!(pin("data.example", &[]), Some(Refusal::InvalidResolution));
        for ip in [
            "0.0.0.0",
            "127.12.34.56",
            "10.0.0.1",
            "172.31.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "ff02::1",
        ] {
            let blocked = ip.parse().unwrap();
            assert_eq!(
                pin("data.example", &[PUBLIC, blocked]),
                Some(Refusal::BlockedAddress),
                "{ip}"
            );
        }
    }

    #[test]
    fn positive_tenant_and_request_limits_cannot_exceed_their_caps() {
        let check = |limits, requested| {
            enabled(&[WEB], limits)
                .preflight(
                    scope(WEB),
                    RefreshFlags::default(),
                    requested,
                    Some(UserConsent(scope(WEB))),
                )
                .err()
        };
        for invalid in [
            Limits {
                rows: 0,
                ..HARD_LIMITS
            },
            Limits {
                bytes: 0,
                ..HARD_LIMITS
            },
            Limits {
                timeout: Duration::ZERO,
                ..HARD_LIMITS
            },
            Limits {
                rows: HARD_LIMITS.rows + 1,
                ..HARD_LIMITS
            },
            Limits {
                bytes: HARD_LIMITS.bytes + 1,
                ..HARD_LIMITS
            },
            Limits {
                timeout: HARD_LIMITS.timeout + Duration::from_nanos(1),
                ..HARD_LIMITS
            },
        ] {
            assert_eq!(check(invalid, HARD_LIMITS), Some(Refusal::InvalidLimits));
            assert_eq!(check(HARD_LIMITS, invalid), Some(Refusal::InvalidLimits));
        }
        for tighter in [
            Limits {
                rows: 1,
                ..HARD_LIMITS
            },
            Limits {
                bytes: 1,
                ..HARD_LIMITS
            },
            Limits {
                timeout: Duration::from_secs(1),
                ..HARD_LIMITS
            },
        ] {
            assert_eq!(check(tighter, HARD_LIMITS), Some(Refusal::InvalidLimits));
            assert_eq!(check(tighter, tighter), None);
        }
    }

    #[test]
    fn manual_workbook_and_power_query_pin_exact_peer_and_budget() {
        let workbook = Endpoint {
            connector: Connector::Workbook,
            url: "https://data.example/Q1.xlsx",
        };
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        for (endpoint, address) in [(WEB, PUBLIC), (workbook, ipv6)] {
            let pending = approved(endpoint).unwrap();
            assert_eq!(pending.host(), "data.example");
            let plan = pending.pin("data.example", &[address, PUBLIC]).unwrap();
            assert_eq!(plan.peer(), SocketAddr::new(address, 443));
            assert_eq!(plan.limits(), HARD_LIMITS);
            assert!(plan.scope() == scope(endpoint));
        }
    }
}
