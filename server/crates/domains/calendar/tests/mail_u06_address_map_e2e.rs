//! U06 (#1019) exercises organization map limits from selection through consent.

use std::fmt::Write;

use setjoin_calendar::org_address_map::{
    review, Config, Confirmation, Context, Coordinates, Decision, Location, Notice, Scope, Shares,
    MAX_ADDRESS_BYTES, MAX_HOSTS, MAX_QUERY_PAIRS, MAX_TEMPLATE_BYTES,
};

const SCOPE: Scope = Scope {
    tenant_id: 42,
    member_id: 7,
    selection_id: 3,
};
const PLACE: Location<'static> = Location {
    scope: SCOPE,
    address: "  5 Oak\nA & B  ",
    coordinates: None,
};
const PROVIDER: Config<'static> = Config {
    tenant_id: SCOPE.tenant_id,
    enabled: true,
    allowed_hosts: &["maps.example.test"],
    template: "https://maps.example.test/find?q={address}",
};

fn ready(config: Config<'_>) -> Context<'_> {
    Context {
        scope: Some(SCOPE),
        config: Some(config),
        online: true,
        service_available: true,
    }
}

fn prompt<'a>(place: Location<'a>, context: Context<'a>, shares: Shares) -> Confirmation<'a> {
    let result = review(place, context).expect("valid postal selection");
    assert_eq!(result.copy_text, place.address.trim());
    let confirmation = result.confirmation.expect("approved provider");
    assert_eq!(
        confirmation.notice(),
        &Notice {
            destination_host: "maps.example.test".into(),
            shares,
        }
    );
    confirmation
}

fn assert_copy_only(place: Location<'_>, context: Context<'_>) {
    let result = review(place, context).expect("local copy remains available");
    assert_eq!(result.copy_text, "5 Oak\nA & B");
    assert!(result.confirmation.is_none());
}

#[test]
fn postal_limit_counts_raw_utf8_bytes_before_trimming_and_encoding() {
    let mut address = "é".repeat(512);
    assert_eq!(address.len(), MAX_ADDRESS_BYTES);
    let context = ready(PROVIDER);
    let place = Location {
        address: &address,
        ..PLACE
    };
    let link = prompt(place, context, Shares::Address)
        .decide(Decision::Open, context)
        .expect("the encoded URL may exceed the input byte limit");
    assert_eq!(
        link.href,
        format!("https://maps.example.test/find?q={}", "%C3%A9".repeat(512))
    );
    assert_eq!(link.rel, "noopener noreferrer");

    address.push(' ');
    for address in [address.as_str(), " \t\r\n", "5 Oak\u{007f}"] {
        let place = Location { address, ..PLACE };
        assert!(review(place, context).is_none());
    }
}

#[test]
fn template_and_query_limits_include_the_final_location_slot() {
    let mut prefix = String::from("https://maps.example.test/");
    let mut query = String::from("?");
    for n in 1..16 {
        write!(query, "k{n}=v&").expect("write query pair");
    }
    query.push_str("q=");
    assert_eq!(query.split('&').count(), MAX_QUERY_PAIRS);
    let short = format!("{prefix}{query}{{address}}");
    prefix.push_str(&"x".repeat(2048 - short.len()));
    let full = format!("{prefix}{query}{{address}}");
    assert_eq!(full.len(), MAX_TEMPLATE_BYTES);
    let context = ready(Config {
        template: &full,
        ..PROVIDER
    });
    let link = prompt(PLACE, context, Shares::Address)
        .decide(Decision::Open, context)
        .expect("both limits are inclusive");
    assert_eq!(link.href, format!("{prefix}{query}5%20Oak%20A%20%26%20B"));

    // Exceed only one limit at a time while keeping the template well formed.
    for template in [
        format!("{prefix}x{query}{{address}}"),
        format!("{short}&extra=1"),
    ] {
        assert_copy_only(
            PLACE,
            ready(Config {
                template: &template,
                ..PROVIDER
            }),
        );
    }
}

#[test]
fn every_host_must_still_be_valid_when_open_is_confirmed() {
    let names: Vec<_> = (1..16).map(|n| format!("map{n}.example.test")).collect();
    let mut hosts: Vec<_> = names.iter().map(String::as_str).collect();
    hosts.push("MAPS.example.test");
    assert_eq!(hosts.len(), MAX_HOSTS);
    let context = ready(Config {
        allowed_hosts: &hosts,
        ..PROVIDER
    });
    let link = prompt(PLACE, context, Shares::Address)
        .decide(Decision::Open, context)
        .expect("last allowlisted host matches without regard to case");
    assert_eq!(
        link.href,
        "https://maps.example.test/find?q=5%20Oak%20A%20%26%20B"
    );

    let mut overflow = hosts.clone();
    overflow.push("extra.example.test");
    let long_label = format!("{}.example.test", "x".repeat(64));
    let malformed = ["maps.example.test", long_label.as_str()];
    for allowed_hosts in [overflow.as_slice(), malformed.as_slice(), &hosts[..15]] {
        let changed = ready(Config {
            allowed_hosts,
            ..PROVIDER
        });
        assert_copy_only(PLACE, changed);
        assert!(prompt(PLACE, context, Shares::Address)
            .decide(Decision::Open, changed)
            .is_none());
    }
}

#[test]
fn selection_and_provider_changes_have_different_copy_boundaries() {
    let context = ready(PROVIDER);
    let reselected = Context {
        scope: Some(Scope {
            selection_id: SCOPE.selection_id + 1,
            ..SCOPE
        }),
        ..context
    };
    let other_org = ready(Config {
        tenant_id: SCOPE.tenant_id + 1,
        ..PROVIDER
    });
    assert!(review(PLACE, reselected).is_none());
    assert_copy_only(PLACE, other_org);
    for current in [reselected, other_org] {
        assert!(prompt(PLACE, context, Shares::Address)
            .decide(Decision::Open, current)
            .is_none());
    }
    assert!(prompt(PLACE, context, Shares::Address)
        .decide(Decision::Cancel, context)
        .is_none());
}

#[test]
fn coordinate_limits_are_inclusive_and_require_separate_consent() {
    let context = ready(Config {
        template: "https://maps.example.test/find?x={lon}&y={lat}",
        ..PROVIDER
    });
    let point = |latitude, longitude| Location {
        coordinates: Some(Coordinates {
            latitude,
            longitude,
        }),
        ..PLACE
    };
    for (place, expected) in [
        (point(90.0, -180.0), "x=-180&y=90"),
        (point(-90.0, 180.0), "x=180&y=-90"),
    ] {
        assert!(prompt(place, ready(PROVIDER), Shares::Address)
            .decide(Decision::Open, context)
            .is_none());
        let link = prompt(place, context, Shares::Coordinates)
            .decide(Decision::Open, context)
            .expect("boundary coordinates");
        assert_eq!(
            link.href,
            format!("https://maps.example.test/find?{expected}")
        );
    }

    assert_copy_only(PLACE, context);
    for place in [
        point(90.0_f64.next_up(), 0.0),
        point((-90.0_f64).next_down(), 0.0),
        point(0.0, 180.0_f64.next_up()),
        point(0.0, (-180.0_f64).next_down()),
        point(f64::NAN, 0.0),
        point(0.0, f64::INFINITY),
    ] {
        assert_copy_only(place, context);
        assert_copy_only(place, ready(PROVIDER));
    }
}
