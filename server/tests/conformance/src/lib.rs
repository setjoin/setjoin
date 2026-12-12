//! Database-backed parity oracles for commands moving to Rust authority
//! (ARCH-026). Not runtime code: nothing here is linked into a gateway.
pub mod check;
pub mod db_gate;
pub mod dns_fake;
pub mod email_list;
pub mod fixture;
pub mod golden;
pub mod harness;
pub mod identity;
pub mod ldap_fake;
pub mod mark_read;
pub mod ports;
pub mod reducer;
pub mod reducer_list;

pub mod shared_vectors;

/// Check actual host telemetry and the absence of obsolete forwarding counters.
/// Route fixtures independently assert response bodies and fake transport hits.
pub fn active_metrics(text: &str) -> bool {
    let metric = |name: &str, kind: &str| {
        let expected = format!("# TYPE {name} {kind}");
        if text.lines().filter(|line| *line == expected).count() != 1 {
            return None;
        }
        let mut values = text
            .lines()
            .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
        let value = values.next()?.parse::<u64>().ok()?;
        values.next().is_none().then_some(value)
    };
    !text.contains("proxied_to_go")
        && matches!(
            metric("setjoin_gateway_jmap_continuity_signer_missing", "gauge"),
            Some(0 | 1)
        )
        && metric("setjoin_worm_arm_dead_letters", "gauge").is_some()
        && metric("setjoin_blob_gc_shadow_runs_total", "counter").is_some()
}
