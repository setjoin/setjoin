//! CAPE's HTTP adapter. A pipeline deadline includes submission and every poll.
use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};
use setjoin_mime as mime;
use setjoin_mime::{attachment_filename_guard as filename, mime_filename_spoof_ext_guard as ext};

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
    // Separate the header block before unfolding so binary bodies stay opaque.
    let mut end = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            return risky_part(&data[..end], Some(&data[end + line.len()..]));
        }
        end += line.len();
        if end > mime::header_folding_abuse_guard::MAX_HEADER_BYTES {
            return true;
        }
    }
    risky_part(data, None)
}

fn risky_part(headers: &[u8], body: Option<&[u8]>) -> bool {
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
        // The multipart walker treats encapsulated messages as opaque leaves.
        "message/rfc822",
        "message/global",
        "multipart/digest",
    ];
    let fields = mime::unfold_headers(headers);
    let Ok(fields) = std::str::from_utf8(&fields) else {
        return true;
    };
    let mut content = None;
    let mut disposition = None;
    for line in fields.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let field = if name.eq_ignore_ascii_case("Content-Type") {
            &mut content
        } else if name.eq_ignore_ascii_case("Content-Disposition") {
            &mut disposition
        } else {
            continue;
        };
        if field.replace(value.trim_ascii().as_bytes()).is_some() {
            return true;
        }
    }
    let Some(content) = content else {
        return false;
    };
    let Ok((media, _)) = mime::parse_media_type(content) else {
        return true;
    };
    if TYPES.iter().any(|kind| media.starts_with(kind.as_bytes())) {
        return true;
    }
    if media.starts_with(b"multipart/") {
        let Some(body) = body else {
            return true;
        };
        // The bounded walker handles nested multiparts and visits only leaves.
        let mut found = false;
        let walk = mime::walk_parts(content, body, &mut |headers, _| {
            if !found {
                found = risky_part(headers, None);
            }
        });
        return walk.is_err() || found;
    }
    if media != b"application/octet-stream" {
        return false;
    }
    let name = match filename::attachment_filename(disposition, Some(content)) {
        Ok(name) => name,
        Err(filename::FilenameError::MissingFilename) => return false,
        Err(_) => return true,
    };
    const EXTENSIONS: &[&str] = &[
        "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "pdf", "doc", "docx", "docm", "xls",
        "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "rtf", "odt", "ods", "odp",
    ];
    ext::inspect(&name, ext::Policy::MAX).is_err()
        || name.rsplit_once('.').is_some_and(|(_, suffix)| {
            EXTENSIONS
                .iter()
                .any(|risk| suffix.eq_ignore_ascii_case(risk))
        })
}

#[cfg(test)]
mod tests {
    use super::risky;

    #[test]
    fn sandbox_unfolds_root_and_multipart_content_types() {
        assert!(risky(b"Content-Type:\r\n Application/PDF\r\n\r\n\xff"));
        assert!(risky(
            b"Content-Type: multipart/mixed;\r\n boundary=part\r\n\r\n\
              --part\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
              --part\r\ncOnTeNt-TyPe:\r\n\tapplication/zip\r\n\r\n\xff\r\n--part--\r\n"
        ));
        assert!(!risky(
            b"Subject: Content-Type: application/pdf\r\nContent-Type: multipart/mixed;\r\n\
              \tboundary=part\r\n\r\n--part\r\nContent-Type: text/plain\r\n\r\n\
              Content-Type: application/zip\r\n--part--\r\n"
        ));
        assert!(risky(
            b"Content-Type: multipart/mixed; boundary=part\r\n\r\n--part\r\n"
        ));
    }

    #[test]
    fn sandbox_screens_octet_stream_filenames() {
        assert!(risky(
            b"Content-Type: application/octet-stream;\r\n\tname=\"setup.ExE\"\r\n\r\n"
        ));
        assert!(risky(
            b"Content-Disposition: attachment;\r\n filename*=UTF-8''items%2E7z\r\n\
              Content-Type: application/octet-stream\r\n\r\n"
        ));
        assert!(risky(
            b"Content-Type: application/octet-stream\r\n\
              Content-Disposition: attachment; filename=report.DocM\r\n\r\n"
        ));
        assert!(!risky(
            b"Content-Type: application/octet-stream;\r\n name=notes.txt\r\n\r\n\xff"
        ));
    }
}
