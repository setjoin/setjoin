//! Operational metrics exported by the HTTP listener.

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;

use crate::Body;

pub const PATH: &str = "/_gateway/metrics";

/// 1 when the continuity signing key did not load.
pub static CONTINUITY_SIGNER_MISSING: AtomicU64 = AtomicU64::new(0);
pub use setjoin_worker_adapters::supervisor::worm::WORM_ARM_DEAD_LETTERS;

pub fn response(head: bool) -> Response<Body> {
    let mut body = format!(
            "# HELP setjoin_gateway_jmap_continuity_signer_missing 1 when the continuity signing key did not load.\n# TYPE setjoin_gateway_jmap_continuity_signer_missing gauge\nsetjoin_gateway_jmap_continuity_signer_missing {}\n",
            CONTINUITY_SIGNER_MISSING.load(Ordering::Relaxed)
        );
    body.push_str(&format!(
            "# HELP setjoin_worm_arm_dead_letters Un-replayed dead-lettered S3 WORM retention arming jobs.\n# TYPE setjoin_worm_arm_dead_letters gauge\nsetjoin_worm_arm_dead_letters {}\n",
            WORM_ARM_DEAD_LETTERS.load(Ordering::Relaxed)
        ));
    body.push_str(&crate::blob_gc::METRICS.render_prometheus());
    Response::builder()
        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
        .body(
            Full::new(if head {
                Bytes::new()
            } else {
                Bytes::from(body)
            })
            .map_err(|never| match never {})
            .boxed(),
        )
        .expect("static metrics headers")
}
