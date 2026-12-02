//! Unified host configuration re-exported from `setjoin-boot` (#414, #681).
//! EnvironmentFile processing belongs to systemd, as it does for Go.
mod runtime;
pub use runtime::Runtime;
pub use setjoin_boot::host_config::{
    canonical_worm_retention_value, detect_network_mode, HostConfig as Settings,
};
