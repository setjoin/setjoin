//! Gateway publication, reload and network detection for the shared host settings.
mod runtime;
pub use runtime::{ProxyRules, Runtime};
pub use setjoin_boot::HostConfig as Settings;

/// Go's three-second startup detection: Baidu-only means China, GitHub
/// reachable means global, neither means airgap. Reload does not re-probe.
pub async fn detect_network_mode() -> String {
    async fn reachable(address: &str) -> bool {
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(address),
        )
        .await
        .is_ok_and(|r| r.is_ok())
    }
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        if reachable("baidu.com:443").await && !reachable("github.com:443").await {
            "china"
        } else if reachable("github.com:443").await {
            "global"
        } else {
            "airgap"
        }
    })
    .await
    .unwrap_or("airgap")
    .into()
}
