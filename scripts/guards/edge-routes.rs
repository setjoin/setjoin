//! Enumerate actual EdgeContract registrations for the two offline guards.
//! Compiled alongside route_catalog.rs in a private temporary directory.
#![allow(dead_code)]

mod route_catalog;

fn main() {
    for (group, method, path) in route_catalog::registrations() {
        #[cfg(listener_groups)]
        let (listener, outer, scope) = (group.listener, group.outer, "-".to_owned());
        #[cfg(not(listener_groups))]
        let (listener, outer, scope) = (
            if group.scope.gateway() {
                "gateway"
            } else {
                "auth"
            },
            group.scope.outer(),
            format!("{:?}", group.scope),
        );

        println!(
            "{method}\t{path}\t{listener}\t{outer}\t{scope}\t{}\t{:?}\t{:?}\t{:?}",
            group.family, group.target, group.mount, group.middleware,
        );
    }
}
