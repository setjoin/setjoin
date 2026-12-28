//! U06 (#1019). Review one selected postal address on a member gesture.
//! Supply trusted membership, location scope and organization settings. No
//! provider lookup, clipboard access or navigation occurs here.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write;

pub const MAX_ADDRESS_BYTES: usize = 1024;
pub const MAX_TEMPLATE_BYTES: usize = 2048;
pub const MAX_HOSTS: usize = 16;
pub const MAX_QUERY_PAIRS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub member_id: i64,
    /// Local identifier for this selection. Change it on edits or reselection.
    pub selection_id: i64,
}

#[derive(Clone, Copy)]
pub struct Coordinates {
    pub latitude: f64,
    pub longitude: f64,
}

/// Project only the selected location from a contact readable by this member.
#[derive(Clone, Copy)]
pub struct Location<'a> {
    pub scope: Scope,
    pub address: &'a str,
    pub coordinates: Option<Coordinates>,
}

#[derive(Clone, Copy)]
pub struct Config<'a> {
    pub tenant_id: i64,
    pub enabled: bool,
    pub allowed_hosts: &'a [&'a str],
    pub template: &'a str,
}

#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// None if active organization membership or contact access is unverified.
    pub scope: Option<Scope>,
    /// Effective organization policy supplied by a trusted administrator.
    pub config: Option<Config<'a>>,
    pub online: bool,
    pub service_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shares {
    Address,
    Coordinates,
}

/// Only these two fields belong in the confirmation dialog.
#[derive(Debug, Eq, PartialEq)]
pub struct Notice {
    pub destination_host: String,
    pub shares: Shares,
}

pub struct Review<'a> {
    pub copy_text: &'a str,
    pub confirmation: Option<Confirmation<'a>>,
}

/// Consumed on either decision. Keep location data out of debug output.
pub struct Confirmation<'a> {
    scope: Scope,
    template: &'a str,
    notice: Notice,
    payload: Payload<'a>,
}

enum Payload<'a> {
    Address(&'a str),
    Coordinates(Coordinates),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Open,
    Cancel,
}

pub struct MapLink {
    pub href: String,
    pub rel: &'static str,
}

/// Invalid scope or postal text withholds even the local copy. A valid
/// address remains copyable independently of provider readiness.
pub fn review<'a>(location: Location<'a>, context: Context<'a>) -> Option<Review<'a>> {
    let scope = context.scope?;
    if scope.tenant_id <= 0
        || scope.member_id <= 0
        || scope.selection_id <= 0
        || scope != location.scope
        || location.address.len() > MAX_ADDRESS_BYTES
        || location
            .address
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return None;
    }
    let copy_text = location.address.trim();
    if copy_text.is_empty() {
        return None;
    }
    let confirmation = approved_provider(context).and_then(|(template, notice)| {
        if let Some(point) = location.coordinates {
            // Inclusive ranges reject NaN and infinities as well.
            if !(-90.0..=90.0).contains(&point.latitude)
                || !(-180.0..=180.0).contains(&point.longitude)
            {
                return None;
            }
        }
        let payload = match notice.shares {
            Shares::Address => Payload::Address(copy_text),
            Shares::Coordinates => Payload::Coordinates(location.coordinates?),
        };
        Some(Confirmation {
            scope,
            template,
            notice,
            payload,
        })
    });
    Some(Review {
        copy_text,
        confirmation,
    })
}

impl Confirmation<'_> {
    pub fn notice(&self) -> &Notice {
        &self.notice
    }

    /// Recheck trusted state at the gesture, before constructing any URL
    /// containing location data. A changed template requires a fresh review.
    pub fn decide(self, decision: Decision, current: Context<'_>) -> Option<MapLink> {
        if decision != Decision::Open || current.scope != Some(self.scope) {
            return None;
        }
        let (template, _) = approved_provider(current)?;
        if template != self.template {
            return None;
        }
        let href = match self.payload {
            Payload::Address(address) => template.replace("{address}", &encode_address(address)?),
            Payload::Coordinates(point) => template
                .replace("{lat}", &decimal(point.latitude))
                .replace("{lon}", &decimal(point.longitude)),
        };
        Some(MapLink {
            href,
            rel: "noopener noreferrer",
        })
    }
}

fn valid_host(host: &str) -> bool {
    // The shared domain validator bounds the name to 253 bytes and labels to 63.
    setjoin_http_wire::input::domain(host).is_ok()
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(name)) if name.eq_ignore_ascii_case(host))
}

fn approved_provider(context: Context<'_>) -> Option<(&str, Notice)> {
    let config = context.config?;
    let template = config.template;
    if !context.online
        || !context.service_available
        || !config.enabled
        || config.tenant_id != context.scope?.tenant_id
        || template.len() > MAX_TEMPLATE_BYTES
        || config.allowed_hosts.len() > MAX_HOSTS
        || !config.allowed_hosts.iter().all(|host| valid_host(host))
    {
        return None;
    }

    // Check the raw authority and path too. URL parsing alone can silently
    // discard credentials, default ports, controls or parent segments.
    let (scheme, rest) = template.split_once("://")?;
    let (target, query) = rest.split_once('?')?;
    let (host, path) = target.split_once('/').unwrap_or((target, ""));
    if !scheme.eq_ignore_ascii_case("https")
        || !config
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
        || !path.bytes().all(|b| unreserved(b) || b == b'/')
    {
        return None;
    }
    let url = url::Url::parse(template).ok()?;
    if !url.host_str()?.eq_ignore_ascii_case(host) || url.path().strip_prefix('/')? != path {
        return None;
    }
    let notice = Notice {
        destination_host: host.to_ascii_lowercase(),
        shares: shared_fields(query)?,
    };
    Some((template, notice))
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

/// Only whole query values may vary. Each slot can occur at most once.
fn shared_fields(query: &str) -> Option<Shares> {
    let mut keys = BTreeSet::new();
    let (mut address, mut lat, mut lon) = (false, false, false);
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if keys.len() >= MAX_QUERY_PAIRS
            || key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !keys.insert(key)
        {
            return None;
        }
        match value {
            "{address}" if !address => address = true,
            "{lat}" if !lat => lat = true,
            "{lon}" if !lon => lon = true,
            "{lat},{lon}" if !lat && !lon => (lat, lon) = (true, true),
            text if !text.is_empty() && text.bytes().all(unreserved) => (),
            _ => return None,
        }
    }
    match (address, lat, lon) {
        (true, false, false) => Some(Shares::Address),
        (false, true, true) => Some(Shares::Coordinates),
        _ => None,
    }
}

// Each input byte contributes at most three output bytes, including spaces.
fn encode_address(address: &str) -> Option<String> {
    let mut encoded = String::new();
    for word in address.split_whitespace() {
        if !encoded.is_empty() {
            encoded.push_str("%20");
        }
        for byte in word.bytes() {
            if unreserved(byte) {
                encoded.push(char::from(byte));
            } else {
                write!(encoded, "%{byte:02X}").ok()?;
            }
        }
    }
    Some(encoded)
}

fn decimal(value: f64) -> String {
    if value == 0.0 {
        "0".to_owned()
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        member_id: 7,
        selection_id: 12,
    };
    const LOCATION: Location<'_> = Location {
        scope: SCOPE,
        address: "示例路 7号\n01234 München",
        coordinates: Some(Coordinates {
            latitude: 12.34,
            longitude: -56.78,
        }),
    };
    const CONFIG: Config<'_> = Config {
        tenant_id: 1,
        enabled: true,
        allowed_hosts: &["maps.example.test", "other.example.test"],
        template: "https://maps.example.test/search?api=1&q={address}",
    };
    const READY: Context<'_> = Context {
        scope: Some(SCOPE),
        config: Some(CONFIG),
        online: true,
        service_available: true,
    };

    fn configured(config: Config<'_>) -> Context<'_> {
        Context {
            config: Some(config),
            ..READY
        }
    }

    fn confirm<'a>(location: Location<'a>, context: Context<'a>) -> Confirmation<'a> {
        review(location, context).unwrap().confirmation.unwrap()
    }

    fn assert_copy_only(location: Location<'_>, context: Context<'_>) {
        let result = review(location, context).unwrap();
        assert_eq!(result.copy_text, location.address.trim());
        assert!(result.confirmation.is_none());
    }

    #[test]
    fn redacted_notice_and_cancel_leave_the_local_copy() {
        let result = review(LOCATION, READY).unwrap();
        let prompt = result.confirmation.unwrap();
        assert_eq!(
            prompt.notice(),
            &Notice {
                destination_host: "maps.example.test".into(),
                shares: Shares::Address,
            }
        );
        assert!(prompt.decide(Decision::Cancel, READY).is_none());
        assert_eq!(result.copy_text, LOCATION.address);
    }

    #[test]
    fn open_encodes_only_the_selected_postal_text_once() {
        for (address, expected) in [
            (
                LOCATION.address,
                "%E7%A4%BA%E4%BE%8B%E8%B7%AF%207%E5%8F%B7%2001234%20M%C3%BCnchen",
            ),
            (
                "  A\t &q=2#?/+%20!'()*$  ",
                "A%20%26q%3D2%23%3F%2F%2B%2520%21%27%28%29%2A%24",
            ),
        ] {
            let prompt = confirm(
                Location {
                    address,
                    ..LOCATION
                },
                READY,
            );
            let link = prompt.decide(Decision::Open, READY).unwrap();
            assert_eq!(
                link.href,
                format!("https://maps.example.test/search?api=1&q={expected}")
            );
            assert_eq!(link.rel, "noopener noreferrer");
        }
    }

    #[test]
    fn blocked_at_either_step_never_produces_a_link() {
        for blocked in [
            Context {
                config: None,
                ..READY
            },
            Context {
                online: false,
                ..READY
            },
            Context {
                service_available: false,
                ..READY
            },
            configured(Config {
                enabled: false,
                ..CONFIG
            }),
            configured(Config {
                tenant_id: 2,
                ..CONFIG
            }),
            configured(Config {
                allowed_hosts: &[],
                ..CONFIG
            }),
            configured(Config {
                allowed_hosts: &["other.example.test"],
                ..CONFIG
            }),
        ] {
            assert_copy_only(LOCATION, blocked);
            assert!(confirm(LOCATION, READY)
                .decide(Decision::Open, blocked)
                .is_none());
        }
    }

    #[test]
    fn scope_change_or_revocation_withholds_copy_and_invalidates_pending_open() {
        for scope in [
            None,
            Some(Scope {
                tenant_id: 2,
                ..SCOPE
            }),
            Some(Scope {
                member_id: 8,
                ..SCOPE
            }),
            Some(Scope {
                selection_id: 13,
                ..SCOPE
            }),
        ] {
            let changed = Context { scope, ..READY };
            assert!(review(LOCATION, changed).is_none());
            assert!(confirm(LOCATION, READY)
                .decide(Decision::Open, changed)
                .is_none());
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                member_id: -1,
                ..SCOPE
            },
            Scope {
                selection_id: 0,
                ..SCOPE
            },
        ] {
            let context = Context {
                scope: Some(scope),
                ..READY
            };
            assert!(review(Location { scope, ..LOCATION }, context).is_none());
        }
    }

    #[test]
    fn even_approved_template_changes_require_new_consent() {
        for template in [
            "https://maps.example.test/other?q={address}",
            "https://other.example.test/search?api=1&q={address}",
            "https://maps.example.test/search?api=1&q={lat},{lon}",
        ] {
            let changed = configured(Config { template, ..CONFIG });
            assert!(confirm(LOCATION, READY)
                .decide(Decision::Open, changed)
                .is_none());
            assert!(confirm(LOCATION, changed)
                .decide(Decision::Open, changed)
                .is_some());
        }
    }

    #[test]
    fn unsafe_destinations_and_ambiguous_disclosures_are_copy_only() {
        for template in [
            "http://maps.example.test/?q={address}",
            "https://maps.example.test.evil.test/?q={address}",
            "https://sub.maps.example.test/?q={address}",
            "https://user@maps.example.test/?q={address}",
            "https://maps.example.test:443/?q={address}",
            "https://maps.example.test\\@other.example.test/?q={address}",
            "https://maps.\nexample.test/?q={address}",
            "https://maps.example.test/../path?q={address}",
            "https://maps.example.test/{address}?q={address}",
            "https://maps.example.test/?q={address}#fragment",
            "https://maps.example.test/?q=%7Baddress%7D",
            "https://maps.example.test/?q=prefix{address}",
            "https://maps.example.test/?q={address}&name={displayName}",
            "https://maps.example.test/?q={address}&q=override",
            "https://maps.example.test/?q={address}&x={address}",
            "https://maps.example.test/?q={address}&p={lat},{lon}",
            "https://maps.example.test/?p={lat},{lon}&x={lon}",
            "https://maps.example.test/?x={lat}",
            "https://maps.example.test/?q=static",
        ] {
            assert_copy_only(LOCATION, configured(Config { template, ..CONFIG }));
        }
    }

    #[test]
    fn coordinates_never_include_postal_text() {
        let context = configured(Config {
            template: "https://MAPS.example.test/view?point={lat},{lon}",
            ..CONFIG
        });
        for (latitude, longitude, expected) in [
            (90.0, -180.0, "90,-180"),
            (-90.0, 180.0, "-90,180"),
            (-0.0, 0.0, "0,0"),
            (1.25e-7, -1e-8, "0.000000125,-0.00000001"),
        ] {
            let location = Location {
                coordinates: Some(Coordinates {
                    latitude,
                    longitude,
                }),
                ..LOCATION
            };
            let prompt = confirm(location, context);
            assert_eq!(prompt.notice().destination_host, "maps.example.test");
            assert_eq!(prompt.notice().shares, Shares::Coordinates);
            let link = prompt.decide(Decision::Open, context).unwrap();
            assert_eq!(
                link.href,
                format!("https://MAPS.example.test/view?point={expected}")
            );
        }
        let separate = configured(Config {
            template: "https://maps.example.test/?x={lon}&y={lat}",
            ..CONFIG
        });
        let link = confirm(LOCATION, separate)
            .decide(Decision::Open, separate)
            .unwrap();
        assert_eq!(link.href, "https://maps.example.test/?x=-56.78&y=12.34");
    }

    #[test]
    fn missing_or_invalid_point_does_not_fall_back_to_postal_lookup() {
        let context = configured(Config {
            template: "https://maps.example.test/?point={lat},{lon}",
            ..CONFIG
        });
        assert_copy_only(
            Location {
                coordinates: None,
                ..LOCATION
            },
            context,
        );
        for (latitude, longitude) in [
            (90.01, 0.0),
            (0.0, -180.01),
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
            (f64::NEG_INFINITY, 0.0),
        ] {
            let location = Location {
                coordinates: Some(Coordinates {
                    latitude,
                    longitude,
                }),
                ..LOCATION
            };
            assert_copy_only(location, context);
            assert_copy_only(location, READY);
        }
    }

    #[test]
    fn bounds_apply_before_trimming_or_selecting_an_allowed_host() {
        let mut address = "a".repeat(MAX_ADDRESS_BYTES);
        confirm(
            Location {
                address: &address,
                ..LOCATION
            },
            READY,
        );
        address.push(' ');
        for address in ["", " \n ", "a\0b", address.as_str()] {
            assert!(review(
                Location {
                    address,
                    ..LOCATION
                },
                READY
            )
            .is_none());
        }

        let mut hosts = vec!["maps.example.test"; MAX_HOSTS];
        confirm(
            LOCATION,
            configured(Config {
                allowed_hosts: &hosts,
                ..CONFIG
            }),
        );
        hosts.push("other.example.test");
        assert_copy_only(
            LOCATION,
            configured(Config {
                allowed_hosts: &hosts,
                ..CONFIG
            }),
        );
        for bad_host in ["*.example.test", "127.0.0.1", "a..test", &"a".repeat(254)] {
            let allowed_hosts = &["maps.example.test", bad_host];
            assert_copy_only(
                LOCATION,
                configured(Config {
                    allowed_hosts,
                    ..CONFIG
                }),
            );
        }
    }

    #[test]
    fn query_and_template_limits_are_inclusive() {
        let mut template = CONFIG.template.to_owned();
        for n in 2..MAX_QUERY_PAIRS {
            write!(template, "&k{n}=ok").unwrap();
        }
        let check = |template: &str| {
            review(LOCATION, configured(Config { template, ..CONFIG }))
                .unwrap()
                .confirmation
                .is_some()
        };
        assert!(check(&template));
        assert!(!check(&format!("{template}&extra=1")));
        template.push_str(&"x".repeat(MAX_TEMPLATE_BYTES - template.len()));
        assert!(check(&template));
        template.push('x');
        assert!(!check(&template));
    }
}
