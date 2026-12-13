//! Check the actual F04 HTTP fixture registrations against the compiled edge catalog.
use setjoin_edge_contract::routes::{edge_routes, Mount, Scope, Target};
use std::collections::{BTreeMap, BTreeSet};

/// Fixture action, public method and path below the API mount.
pub(super) type Registration = (&'static str, &'static str, &'static str);

pub(super) fn endpoint(routes: &[Registration], action: &str) -> (&'static str, &'static str) {
    routes
        .iter()
        .find_map(|&(name, method, path)| (name == action).then_some((method, path)))
        .unwrap_or_else(|| panic!("unknown compliance action {action}"))
}

#[test]
fn every_f04_route_has_exactly_one_owner() {
    let mut expected = BTreeMap::new();
    for (slice, count, routes) in [
        ("ediscovery", 12, crate::ediscovery::ROUTES),
        ("retention-audit", 14, crate::retention_audit::ROUTES),
        ("chat-compliance", 13, crate::chat_compliance::ROUTES),
    ] {
        assert_eq!(routes.len(), count, "{slice}");
        let mut actions = BTreeSet::new();
        for &(action, method, path) in routes {
            assert!(actions.insert(action), "duplicate {slice} action {action}");
            let owner = if path.starts_with("/admin/ediscovery") {
                "ediscovery"
            } else if path.starts_with("/admin/chat-") {
                "chat-compliance"
            } else {
                "retention-audit"
            };
            assert_eq!(slice, owner, "misplaced {method} {path}");
            assert!(
                expected.insert((method, path), slice).is_none(),
                "overlapping HTTP fixtures for {method} {path}"
            );
        }
    }
    for route in edge_routes().filter(|r| r.family == 4) {
        assert_eq!(route.scope, Scope::Outer, "{route:?}");
        assert_eq!(route.mount, Mount::Api, "{route:?}");
        assert_eq!(route.target, Target::LocalRust, "{route:?}");
        assert!(
            expected.remove(&(route.method, route.path)).is_some(),
            "uncovered or duplicate F04 registration {route:?}"
        );
    }
    assert!(
        expected.is_empty(),
        "missing F04 registrations {expected:?}"
    );
}
