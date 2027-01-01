#![allow(dead_code)]
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};

pub mod backend;
pub mod fake_funasr;
pub mod fake_sfu;
pub mod hold_ws;
pub mod raw_http;
pub mod refusing_livekit;

struct CaptureUpgrade<F>(F);

impl<F: FnOnce(String, Vec<(String, String)>)> Callback for CaptureUpgrade<F> {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        let headers = request
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect();
        let target = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default();
        (self.0)(target, headers);
        Ok(response)
    }
}
