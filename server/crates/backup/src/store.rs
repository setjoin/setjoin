//! Streaming S3 requests; authenticated independently by the process oracle.
use crate::{digest, hex, hmac};
use reqwest::{header, Client, Method, Response, StatusCode};
use std::path::Path;

const MAX_ERROR_BODY_BYTES: usize = 4096;

// Copy bytes only. Filesystem copies also propagate the source permissions
// onto private staging files and restore targets.
async fn copy_file_bytes(source: &Path, destination: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncWriteExt;
    let mut input = tokio::fs::File::open(source)
        .await
        .map_err(|e| e.to_string())?;
    let src = input.metadata().await.map_err(|e| e.to_string())?;
    if src.is_dir() {
        return Err("posix: copy source is a directory".into());
    }
    let mut output = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .truncate(false)
        .open(destination)
        .await
        .map_err(|e| e.to_string())?;
    let dst = output.metadata().await.map_err(|e| e.to_string())?;
    if (src.dev(), src.ino()) == (dst.dev(), dst.ino()) {
        return Err("posix: copy destination aliases source".into());
    }
    output.set_len(0).await.map_err(|e| e.to_string())?;
    tokio::io::copy(&mut input, &mut output)
        .await
        .map_err(|e| e.to_string())?;
    output.flush().await.map_err(|e| e.to_string())
}

async fn file_digest(path: &Path) -> Result<(String, u64), String> {
    let owned = path.to_owned();
    tokio::task::spawn_blocking(move || crate::file_digest(&owned))
        .await
        .map_err(|e| e.to_string())?
}

async fn open_upload(path: &Path) -> Result<(tokio::fs::File, String, u64), String> {
    use std::io::Seek;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        // POSIX publication can replace the path while this file is being hashed.
        let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let (hash, size) = crate::digest_open_file(&mut file)?;
        file.rewind().map_err(|e| e.to_string())?;
        Ok((tokio::fs::File::from_std(file), hash, size))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn check_copy_source(key: &str, size: u64, hash: &str, copied: u64) -> Result<(), String> {
    if copied != size {
        return Err("copy source size mismatch".into());
    }
    let expected = key.strip_prefix("blobs/").unwrap_or(key);
    if crate::restore::valid_hash(expected) && hash != expected {
        return Err("copy source sha-256 mismatch".into());
    }
    Ok(())
}

fn check_full_read(status: StatusCode, headers: &header::HeaderMap) -> Result<(), String> {
    if status != StatusCode::OK || headers.contains_key(header::CONTENT_RANGE) {
        return Err("expected a complete object response".into());
    }
    Ok(())
}

fn check_completion(status: StatusCode) -> Result<(), String> {
    match status {
        StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => Ok(()),
        _ => Err(format!(
            "object store did not confirm completion: HTTP {status}"
        )),
    }
}

#[derive(Clone)]
pub struct Store {
    client: Client,
    local: Option<crate::local::Local>,
    oss: bool,
    minio: bool,
    aws_operation_query: bool,
    endpoint: url::Url,
    bucket: String,
    region: String,
    access: String,
    secret: String,
}
impl Store {
    pub fn new(
        endpoint: &str,
        region: &str,
        bucket: &str,
        access: &str,
        secret: &str,
    ) -> Result<Self, String> {
        let endpoint = if endpoint.is_empty() {
            if region.is_empty() {
                "https://s3.amazonaws.com".into()
            } else {
                format!("https://s3.{region}.amazonaws.com")
            }
        } else if endpoint.contains("://") {
            endpoint.into()
        } else {
            format!("https://{endpoint}")
        };
        let endpoint = url::Url::parse(&endpoint).map_err(|e| format!("parse endpoint: {e}"))?;
        let local = endpoint.host_str().is_some_and(|s| {
            s.eq_ignore_ascii_case("localhost")
                || s.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && local) {
            return Err(
                "storage: insecure endpoint requires explicit https:// (http:// is loopback-only)"
                    .into(),
            );
        }
        if endpoint.path() != "/" || endpoint.query().is_some() {
            return Err("storage: endpoint must not include a path prefix or query".into());
        }
        setjoin_tls::install_default_provider();
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(1800))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            local: None,
            oss: false,
            minio: true,
            aws_operation_query: false,
            endpoint,
            bucket: bucket.into(),
            region: if region.is_empty() {
                "us-east-1".into()
            } else {
                region.into()
            },
            access: access.into(),
            secret: secret.into(),
        })
    }
    /// Worker factories honor Go's provider and transport policy. The standalone
    /// CLI deliberately uses S3 regardless of its informational provider flag.
    pub fn driver(
        provider: &str,
        endpoint: &str,
        region: &str,
        bucket: &str,
        access: &str,
        secret: &str,
    ) -> Result<Self, String> {
        if !matches!(provider, "" | "s3" | "backup_s3" | "oss" | "posix") {
            return Err(format!("storage: unknown provider {provider:?}"));
        }
        if provider == "posix" {
            let mut store = Self::new("https://localhost", region, bucket, access, secret)?;
            store.local = Some(crate::local::Local::new(bucket)?);
            return Ok(store);
        }
        let endpoint = endpoint.trim();
        let normalized = if endpoint.is_empty() {
            if matches!(provider, "s3" | "") {
                return Err("storage: s3 endpoint is required".into());
            }
            if provider == "oss" {
                format!("https://oss-{region}.aliyuncs.com")
            } else {
                String::new()
            }
        } else if endpoint.contains("://") {
            endpoint.to_owned()
        } else {
            format!("http://{endpoint}")
        };
        let mut store = Self::new(&normalized, region, bucket, access, secret)?;
        store.oss = provider == "oss";
        store.minio = matches!(provider, "s3" | "");
        Ok(store)
    }
    /// Preserve the Go AWS SDK's optional operation query tags for a caller
    /// whose recorded transport contract includes them.
    pub fn with_aws_operation_query(mut self) -> Self {
        self.aws_operation_query = true;
        self
    }
    /// An explicit profile may require an empty signing region (Go OSS).
    pub fn with_signing_region(mut self, region: String) -> Self {
        self.region = region;
        self
    }
    pub(crate) fn needs_source_metadata(&self) -> bool {
        self.local.is_none()
    }
    fn request(
        &self,
        method: Method,
        key: &str,
        payload: &str,
    ) -> Result<reqwest::RequestBuilder, String> {
        if matches!(self.bucket.as_str(), "" | "." | "..") || key.is_empty() {
            return Err("invalid object bucket or key".into());
        }
        let mut url = self.endpoint.clone();
        if url.cannot_be_a_base() {
            return Err("invalid object store endpoint".into());
        }
        // SigV4 requires escaping even reserved bytes that URL path segments allow.
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut path = String::new();
        for part in std::iter::once(self.bucket.as_str()).chain(key.split('/')) {
            if matches!(part, "." | "..") {
                return Err("invalid object key segment".into());
            }
            path.push('/');
            for byte in part.bytes() {
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    path.push(char::from(byte));
                } else {
                    path.push('%');
                    path.push(char::from(HEX[usize::from(byte >> 4)]));
                    path.push(char::from(HEX[usize::from(byte & 15)]));
                }
            }
        }
        url.set_path(&path);
        if self.aws_operation_query {
            let operation = match method {
                Method::GET => "GetObject",
                Method::HEAD => "HeadObject",
                Method::PUT => "PutObject",
                Method::DELETE => "DeleteObject",
                _ => return Err("unsupported S3 migration operation".into()),
            };
            url.query_pairs_mut().append_pair("x-id", operation);
        }
        if self.oss {
            return self.oss_request(method, url);
        }
        let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
        let date = now.strftime("%Y%m%d").to_string();
        let time = now.strftime("%Y%m%dT%H%M%SZ").to_string();
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let host = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap()),
            None => url.host_str().unwrap().into(),
        };
        let signed = "host;x-amz-content-sha256;x-amz-date";
        let headers = format!("host:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{time}\n");
        let query = if self.aws_operation_query {
            url.query().unwrap_or("")
        } else {
            ""
        };
        let canonical = format!(
            "{}\n{}\n{query}\n{headers}\n{signed}\n{payload}",
            method.as_str(),
            url.path()
        );
        let key = hmac(
            &hmac(
                &hmac(
                    &hmac(format!("AWS4{}", self.secret).as_bytes(), date.as_bytes()),
                    self.region.as_bytes(),
                ),
                b"s3",
            ),
            b"aws4_request",
        );
        let signature = hex(&hmac(
            &key,
            format!(
                "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
                digest(canonical.as_bytes())
            )
            .as_bytes(),
        ));
        Ok(self.client.request(method,url).header("x-amz-date",time).header("x-amz-content-sha256",payload).header("Authorization",format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",self.access)))
    }
    fn oss_request(
        &self,
        method: Method,
        url: url::Url,
    ) -> Result<reqwest::RequestBuilder, String> {
        let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
        let date = now.strftime("%Y%m%d").to_string();
        let time = now.strftime("%Y%m%dT%H%M%SZ").to_string();
        let payload = "UNSIGNED-PAYLOAD";
        let scope = format!("{date}/{}/oss/aliyun_v4_request", self.region);
        let content = if method == Method::PUT {
            "content-type:application/octet-stream\n"
        } else {
            ""
        };
        let headers = format!("{content}x-oss-content-sha256:{payload}\nx-oss-date:{time}\n");
        let canonical = format!(
            "{}\n{}\n\n{headers}\n\n{payload}",
            method.as_str(),
            url.path()
        );
        let key = hmac(
            &hmac(
                &hmac(
                    &hmac(
                        format!("aliyun_v4{}", self.secret).as_bytes(),
                        date.as_bytes(),
                    ),
                    self.region.as_bytes(),
                ),
                b"oss",
            ),
            b"aliyun_v4_request",
        );
        let signature = hex(&hmac(
            &key,
            format!(
                "OSS4-HMAC-SHA256\n{time}\n{scope}\n{}",
                digest(canonical.as_bytes())
            )
            .as_bytes(),
        ));
        Ok(self
            .client
            .request(method, url)
            .header("x-oss-date", time)
            .header("x-oss-content-sha256", payload)
            .header(
                "Authorization",
                format!(
                    "OSS4-HMAC-SHA256 Credential={}/{scope},Signature={signature}",
                    self.access
                ),
            ))
    }
    async fn checked(
        &self,
        response: Result<Response, reqwest::Error>,
        key: &str,
    ) -> Result<Response, String> {
        let mut response = response.map_err(|e| format!("object store request: {e}"))?;
        if response.status().is_success() {
            check_completion(response.status())?;
            Ok(response)
        } else {
            let status = response.status();
            // Provider errors reach JSONB job logs, which cannot store NUL.
            let mut body = Vec::new();
            while body.len() < MAX_ERROR_BODY_BYTES {
                let Ok(Some(chunk)) = response.chunk().await else {
                    break;
                };
                let take = chunk.len().min(MAX_ERROR_BODY_BYTES - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            let message = String::from_utf8_lossy(&body).replace('\0', "\u{fffd}");
            Err(format!(
                "s3://{}/{key}: HTTP {}: {}",
                self.bucket,
                status.as_u16(),
                message.trim()
            ))
        }
    }
    async fn read_response(&self, method: Method, key: &str) -> Result<Response, String> {
        let request = self.request(method, key, &digest(b""))?;
        let response = self.checked(request.send().await, key).await?;
        check_full_read(response.status(), response.headers())?;
        Ok(response)
    }
    pub async fn put_file(&self, key: &str, path: &Path) -> Result<(), String> {
        if let Some(local) = &self.local {
            let stage = local.stage(key)?;
            copy_file_bytes(path, &stage.temp).await?;
            return stage.commit().await;
        }
        self.upload_file(key, path, None).await
    }
    async fn upload_file(
        &self,
        key: &str,
        path: &Path,
        expected_size: Option<u64>,
    ) -> Result<(), String> {
        let (file, hash, size) = open_upload(path).await?;
        if let Some(expected) = expected_size {
            check_copy_source(key, expected, &hash, size)?;
        }
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(file));
        self.checked(
            self.request(Method::PUT, key, &hash)?
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", size)
                .body(body)
                .send()
                .await,
            key,
        )
        .await?;
        Ok(())
    }
    pub async fn put(&self, key: &str, data: Vec<u8>) -> Result<(), String> {
        if let Some(local) = &self.local {
            use tokio::io::AsyncWriteExt;
            let mut stage = local.stage(key)?;
            stage
                .file
                .write_all(&data)
                .await
                .map_err(|e| e.to_string())?;
            return stage.commit().await;
        }
        self.checked(
            self.request(Method::PUT, key, &digest(&data))?
                .header("Content-Type", "application/octet-stream")
                .body(data)
                .send()
                .await,
            key,
        )
        .await?;
        Ok(())
    }
    pub async fn get_file(&self, key: &str, path: &Path) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        if let Some(local) = &self.local {
            copy_file_bytes(&local.path(key, true)?, path).await?;
            return tokio::fs::File::open(path)
                .await
                .map_err(|e| e.to_string())?
                .sync_all()
                .await
                .map_err(|e| e.to_string());
        }
        let mut response = self.read_response(Method::GET, key).await?;
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .await
            .map_err(|e| e.to_string())?;
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            out.write_all(&chunk).await.map_err(|e| e.to_string())?;
        }
        out.flush().await.map_err(|e| e.to_string())?;
        out.sync_all().await.map_err(|e| e.to_string())
    }
    pub async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, String> {
        if let Some(local) = &self.local {
            use tokio::io::AsyncReadExt;
            let file = tokio::fs::File::open(local.path(key, true)?)
                .await
                .map_err(|e| e.to_string())?;
            let mut data = vec![];
            file.take((limit as u64).saturating_add(1))
                .read_to_end(&mut data)
                .await
                .map_err(|e| e.to_string())?;
            if data.len() > limit {
                return Err("recovery component exceeds size limit".into());
            }
            return Ok(data);
        }
        let mut response = self.read_response(Method::GET, key).await?;
        let mut data = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if chunk.len() > limit.saturating_sub(data.len()) {
                return Err("recovery component exceeds size limit".into());
            }
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    }
    pub async fn head(&self, key: &str) -> Result<u64, String> {
        if let Some(local) = &self.local {
            return tokio::fs::metadata(local.path(key, true)?)
                .await
                .map(|m| m.len())
                .map_err(|e| e.to_string());
        }
        let r = self.read_response(Method::HEAD, key).await?;
        r.headers()
            .get("Content-Length")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok())
            .ok_or("object size unavailable".into())
    }
    /// Stream a primary object directly to its destination. Integrity is checked
    /// by re-reading the committed content-addressed object before publication.
    pub async fn copy_from(&self, source: &Self, key: &str, size: u64) -> Result<(), String> {
        self.copy_from_key(source, key, key, size).await
    }
    /// Stream a primary object from `source_key` to `dest_key` in this store (#551).
    pub async fn copy_from_key(
        &self,
        source: &Self,
        source_key: &str,
        dest_key: &str,
        size: u64,
    ) -> Result<(), String> {
        if let Some(local) = &self.local {
            let stage = local.stage(dest_key)?;
            source.get_file(source_key, &stage.temp).await?;
            // The source can change between verification and this transfer.
            let (hash, copied) = file_digest(&stage.temp).await?;
            check_copy_source(dest_key, size, &hash, copied)?;
            return stage.commit().await;
        }
        if let Some(local) = &source.local {
            return self
                .upload_file(dest_key, &local.path(source_key, true)?, Some(size))
                .await;
        }
        // Frozen aws-sdk-go-v2 hashes a seekable source before rewinding it
        // for upload. Keep that streamed pre-read, without a spool or buffer.
        let payload = if !self.minio && !self.oss {
            let (hash, n) = source.body_digest(source_key).await?;
            check_copy_source(dest_key, size, &hash, n)?;
            hash
        } else {
            "UNSIGNED-PAYLOAD".into()
        };
        let response = source.read_response(Method::GET, source_key).await?;
        if response.content_length().is_some_and(|n| n != size) {
            return Err("copy source size mismatch".into());
        }
        let body = reqwest::Body::wrap_stream(response.bytes_stream());
        self.checked(
            self.request(Method::PUT, dest_key, &payload)?
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", size)
                .body(body)
                .send()
                .await,
            dest_key,
        )
        .await?;
        Ok(())
    }
    pub async fn body_digest(&self, key: &str) -> Result<(String, u64), String> {
        use sha2::{Digest, Sha256};
        if let Some(local) = &self.local {
            return file_digest(&local.path(key, true)?).await;
        }
        let mut response = self.read_response(Method::GET, key).await?;
        let mut hash = Sha256::new();
        let mut size = 0;
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            size += chunk.len() as u64;
            hash.update(&chunk);
        }
        Ok((hex(&hash.finalize()), size))
    }
    pub async fn delete(&self, key: &str) -> Result<(), String> {
        if let Some(local) = &self.local {
            return match tokio::fs::remove_file(local.path(key, true)?).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            };
        }
        self.checked(
            self.request(Method::DELETE, key, &digest(b""))?
                .send()
                .await,
            key,
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_jsonb_error_log() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let mut store = Store::new(&endpoint, "", "bucket", "", "")?;
        store.client = Client::builder().no_proxy().build()?;
        let prefix = "failed\0here";
        let padding = "x".repeat(MAX_ERROR_BODY_BYTES - prefix.len());
        let serve = async {
            let (mut socket, _) = listener.accept().await?;
            let (read, mut write) = socket.split();
            let mut request = BufReader::new(read).lines();
            while let Some(line) = request.next_line().await? {
                if line.is_empty() {
                    break;
                }
            }
            let body = format!("{prefix}{padding}tail");
            let response = format!(
                "HTTP/1.1 500 Error\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            write.write_all(response.as_bytes()).await
        };
        let (sent, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(serve, store.get("config.json", 1))
        })
        .await?;
        sent?;
        assert_eq!(
            result.unwrap_err(),
            format!("s3://bucket/config.json: HTTP 500: failed\u{fffd}here{padding}")
        );
        Ok(())
    }

    #[tokio::test]
    async fn upload_stream_keeps_hashed_file_across_posix_replacement() -> Result<(), String> {
        use tokio::io::AsyncReadExt;
        let (_cleanup, source, _) = crate::recovery::tests::verified_fixture().await;
        let blob = format!("blobs/{}", digest(b"abc"));
        let local = source.local.as_ref().ok_or("missing POSIX store")?;
        let path = local.path(&blob, true)?;
        let (mut file, hash, size) = open_upload(&path).await?;
        source.put(&blob, b"abd".to_vec()).await?;
        assert_eq!(source.get(&blob, 3).await?, b"abd");
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(bytes, b"abc");
        assert_eq!((hash, size), (digest(&bytes), 3));
        Ok(())
    }

    #[tokio::test]
    async fn remote_copy_rejects_changed_local_bytes_before_put() -> Result<(), String> {
        let (_cleanup, source, _) = crate::recovery::tests::verified_fixture().await;
        let mut target = Store::new("https://storage.invalid", "", "bucket", "", "")?;
        // Prevent any request even if the pre-upload check regresses.
        target.endpoint = url::Url::parse("data:,").map_err(|e| e.to_string())?;
        let hash = digest(b"abc");
        let blob = format!("blobs/{hash}");
        assert_eq!(source.body_digest(&blob).await?, (hash.clone(), 3));
        source.put(&blob, b"abd".to_vec()).await?;
        for key in [&hash, &blob] {
            assert_eq!(
                target.copy_from_key(&source, &blob, key, 3).await,
                Err("copy source sha-256 mismatch".into())
            );
        }
        Ok(())
    }

    #[test]
    fn publication_and_pruning_require_completed_operations() {
        for status in [StatusCode::OK, StatusCode::CREATED, StatusCode::NO_CONTENT] {
            assert_eq!(check_completion(status), Ok(()));
        }
        for status in [
            StatusCode::ACCEPTED,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::MULTI_STATUS,
        ] {
            assert!(check_completion(status).is_err(), "{status}");
        }
    }

    #[test]
    fn full_reads_reject_partial_or_absent_bodies() {
        let mut headers = header::HeaderMap::new();
        assert_eq!(check_full_read(StatusCode::OK, &headers), Ok(()));
        for status in [StatusCode::PARTIAL_CONTENT, StatusCode::NO_CONTENT] {
            assert!(check_full_read(status, &headers).is_err());
        }
        headers.insert(
            header::CONTENT_RANGE,
            header::HeaderValue::from_static("bytes 0-1/3"),
        );
        assert!(check_full_read(StatusCode::OK, &headers).is_err());
    }

    #[test]
    fn signed_object_path_encodes_reserved_bytes_once() -> Result<(), String> {
        let store = Store::new("https://storage.invalid", "", "bucket", "", "")?;
        let request = store
            .with_aws_operation_query()
            .request(Method::GET, "dir//a+b: c/%2F/é-._~", &digest(b""))?
            .build()
            .map_err(|e| e.to_string())?;
        assert_eq!(
            request.url().path(),
            "/bucket/dir//a%2Bb%3A%20c/%252F/%C3%A9-._~"
        );
        assert_eq!(request.url().query(), Some("x-id=GetObject"));
        Ok(())
    }

    #[test]
    fn endpoint_cannot_override_object_path_or_query() -> Result<(), String> {
        let new = |endpoint| Store::new(endpoint, "", "bucket", "", "");
        assert!(new("https://storage.invalid/team/").is_err());
        assert!(new("https://storage.invalid/?versionId=other").is_err());
        let request = new("https://storage.invalid/")?
            .with_aws_operation_query()
            .request(Method::DELETE, "dir/dump", &digest(b""))?
            .build()
            .map_err(|e| e.to_string())?;
        assert_eq!(request.url().path(), "/bucket/dir/dump");
        assert_eq!(request.url().query(), Some("x-id=DeleteObject"));
        Ok(())
    }

    #[test]
    fn direct_store_enforces_transport_and_exact_object_paths() -> Result<(), String> {
        let new = |endpoint| Store::new(endpoint, "", "bucket", "", "");
        assert!(new("http://storage.invalid").is_err());
        assert!(new("file:///bucket").is_err());
        new("http://localhost")?;
        let store = new("https://storage.invalid")?;
        for key in ["", "dir/../dump", "dir/./dump", "../dump"] {
            assert!(store.request(Method::GET, key, &digest(b"")).is_err());
        }
        for bucket in ["", ".", ".."] {
            let mut invalid = store.clone();
            invalid.bucket = bucket.into();
            assert!(invalid
                .request(Method::DELETE, "dir/dump", &digest(b""))
                .is_err());
        }
        let _ = store.request(Method::GET, "dir/dump", &digest(b""))?;
        Ok(())
    }
}
