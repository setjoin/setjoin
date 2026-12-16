//! Operational metrics exported by the HTTP listener.

use std::sync::atomic::Ordering;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;

use crate::Body;

pub const PATH: &str = "/_gateway/metrics";

pub use setjoin_worker_adapters::supervisor::worm::WORM_ARM_DEAD_LETTERS;

pub fn response(head: bool) -> Response<Body> {
    let mut body = format!(
            "# HELP setjoin_worm_arm_dead_letters Un-replayed dead-lettered S3 WORM retention arming jobs.\n# TYPE setjoin_worm_arm_dead_letters gauge\nsetjoin_worm_arm_dead_letters {}\n",
            WORM_ARM_DEAD_LETTERS.load(Ordering::Relaxed)
        );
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
