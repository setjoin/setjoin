//! CAPE's HTTP adapter. A pipeline deadline includes submission and every poll.
use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};

#[derive(Deserialize)]
struct Submitted {
    task_id: i64,
}
#[derive(Deserialize)]
struct Report {
    task: Object<Task>,
    info: Option<Object<Info>>,
}
#[derive(Deserialize)]
struct Task {
    id: Option<i64>,
    status: String,
}
#[derive(Deserialize)]
struct Info {
    score: f64,
    #[serde(default)]
    signatures: Vec<String>,
}
use std::time::Duration;

#[derive(Clone)]
pub struct Config {
    pub url: String,
    pub api_key: String,
    pub timeout: Duration,
    pub fail_closed: bool,
}
pub(crate) struct Cape {
    config: Config,
    client: Result<reqwest::Client, reqwest::Error>,
}
impl Cape {
    pub fn new(mut config: Config) -> Self {
        setjoin_tls::install_default_provider();
        config.url = config.url.trim_end_matches('/').to_owned();
        let client = reqwest::Client::builder().timeout(config.timeout).build();
        Self { config, client }
    }
    fn request(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder, ()> {
        Ok(self
            .client
            .as_ref()
            .map_err(|_| ())?
            .request(method, format!("{}{path}", self.config.url))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Token {}", self.config.api_key),
            ))
    }
    pub async fn health(&self) {
        if let Ok(request) = self.request(reqwest::Method::GET, "/apiv2/tasks/status/health/") {
            // A startup health check never disables subsequent analysis.
            let _ = request.send().await;
        }
    }
    /// None is clean, false is suspicious, true is malicious (including fail-closed).
    pub async fn analyze(&self, data: &[u8]) -> Option<(bool, String)> {
        match tokio::time::timeout(self.config.timeout, self.run(data)).await {
            Ok(Ok(verdict)) => verdict,
            _ if self.config.fail_closed => Some((true, String::new())),
            _ => None,
        }
    }
    async fn run(&self, data: &[u8]) -> Result<Option<(bool, String)>, ()> {
        let file = reqwest::multipart::Part::bytes(data.to_vec())
            .file_name("attachment.bin")
            .mime_str("application/octet-stream")
            .map_err(|_| ())?;
        let response = self
            .request(reqwest::Method::POST, "/apiv2/tasks/create/file/")?
            .multipart(reqwest::multipart::Form::new().part("file", file))
            .send()
            .await
            .map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        let result = response.bytes().await.map_err(|_| ())?;
        let id = parse_json::<Object<Submitted>>(&result)
            .map_err(|_| ())?
            .0
            .task_id;
        if id == 0 {
            return Err(());
        }
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(3),
            Duration::from_secs(3),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let response = self
                .request(reqwest::Method::GET, &format!("/apiv2/tasks/view/{id}"))?
                .send()
                .await
                .map_err(|_| ())?;
            // #325: reject non-2xx HTTP responses on task view instead of
            // letting a valid JSON error body masquerade as a clean verdict.
            if !response.status().is_success() {
                return Err(());
            }
            let result = response.bytes().await.map_err(|_| ())?;
            let report = parse_json::<Object<Report>>(&result).map_err(|_| ())?.0;
            if report.task.0.id.is_some_and(|value| value != id) {
                return Err(());
            }
            match report.task.0.status.as_str() {
                "reported" | "completed" => {
                    let Info {
                        score,
                        mut signatures,
                    } = report.info.ok_or(())?.0;
                    return Ok(if score <= 3.0 {
                        None
                    } else {
                        Some((score >= 7.0, signatures.pop().unwrap_or_default()))
                    });
                }
                "failed_analysis" | "failed_processing" | "failed_reporting" => return Err(()),
                _ => {}
            }
        }
    }
}
pub(crate) fn risky(data: &[u8]) -> bool {
    const TYPES: &[&str] = &[
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument",
        "application/vnd.ms-",
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-mach-binary",
        "application/x-elf",
        "application/x-executable",
        "application/zip",
        "application/x-rar-compressed",
        "application/x-7z-compressed",
        "application/x-tar",
        "application/gzip",
        "application/x-bzip2",
        "application/x-iso9660-image",
        "application/x-ole-storage",
        "application/x-java-archive",
    ];
    // MIME media types are ASCII. Keep opaque payload bytes out of text decoding.
    let marker = b"content-type:";
    data.split(|&b| b == b'\n' || b == b'\r').any(|line| {
        let Some(pos) = line
            .windows(marker.len())
            .position(|v| v.eq_ignore_ascii_case(marker))
        else {
            return false;
        };
        let value = line[pos + marker.len()..].trim_ascii_start();
        TYPES.iter().any(|kind| {
            value
                .get(..kind.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(kind.as_bytes()))
        })
    })
}
