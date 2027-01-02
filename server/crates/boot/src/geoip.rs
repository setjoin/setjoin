//! The two Go path topologies retain their different integrity authority.
use crate::log;
use setjoin_authz::geoip::CountryDb;
use std::path::Path;

pub async fn ensure(
    path: &Path,
    cache: bool,
    pin: &str,
    block_countries: &str,
) -> Option<CountryDb> {
    if pin.is_empty() {
        log(
            "WARN",
            if cache {
                "geoip: no trusted digest authority configured (GEOIP_DB_SHA256 unset) — the download-cache path refuses to arm, and a file already at the default cache path is remote-channel input that does NOT arm without a pinned digest either; to supply a database under operator authority, configure GEOIP_DB_PATH explicitly"
            } else {
                "geoip: operator-provided database accepted without a digest pin (GEOIP_DB_SHA256 unset) — structural validation only, on the operator's own authority (residual risk recorded)"
            },
        );
    }
    let ensured = if cache && pin.is_empty() {
        Err("download-cache path requires GEOIP_DB_SHA256".into())
    } else if !cache || path.metadata().is_ok() {
        open(path, cache, pin).map(|_| ())
    } else {
        download(path, pin).await
    };
    match ensured {
        Ok(()) => log(
            "INFO",
            if cache {
                "geoip: cached database file present and matching the pinned digest"
            } else {
                "geoip: operator database file present"
            },
        ),
        Err(error) => {
            log("ERROR", "geoip: database unavailable — country resolution cannot arm (geo-block and country conditional-access conditions will not fire)");
            eprintln!("geoip input: {error}");
        }
    }
    // Re-read and validate exactly the bytes retained by the armed reader.
    match open(path, cache, pin) {
        Ok(reader) => {
            log("INFO", "geoip: country resolution armed");
            Some(reader)
        }
        Err(error) => {
            log("ERROR", "geoip: country resolution NOT armed — GEO_BLOCK_COUNTRIES and country conditional-access conditions cannot fire");
            eprintln!("geoip input: {error}");
            if block_countries.split(',').any(|s| !s.trim().is_empty()) {
                log("ERROR", "geoip: GEO_BLOCK_COUNTRIES is configured but non-enforcing without a valid database — supply a validated database at the path above or unset GEO_BLOCK_COUNTRIES to acknowledge the gap");
            }
            None
        }
    }
}

fn open(path: &Path, cache: bool, pin: &str) -> Result<CountryDb, String> {
    // Reject unpinned cache topology BEFORE reading it, including a planted file.
    if cache && pin.trim().is_empty() {
        return Err("download-cache path requires GEOIP_DB_SHA256".into());
    }
    CountryDb::from_bytes(std::fs::read(path).map_err(|e| e.to_string())?, cache, pin)
}

fn same_download_origin(first: &reqwest::Url, next: &reqwest::Url) -> bool {
    first.origin() == next.origin()
}

async fn download(path: &Path, pin: &str) -> Result<(), String> {
    use futures_util::StreamExt;
    use jiff::{civil::Date, tz::TimeZone, Span, Timestamp};
    use std::os::unix::fs::DirBuilderExt;
    let parent = path.parent().ok_or("GeoIP path has no parent")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(parent)
        .map_err(|e| e.to_string())?;
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 3 {
                return attempt.error("geoip: stopped after 3 redirects");
            }
            if let Some(first) = attempt.previous().first() {
                if !same_download_origin(first, attempt.url()) {
                    return attempt.error("geoip: refusing cross-origin redirect");
                }
            }
            attempt.follow()
        }))
        .build()
        .map_err(|e| e.to_string())?;
    let now = Timestamp::now().to_zoned(TimeZone::UTC).date();
    // Go AddDate normalizes a day absent in the preceding month.
    let (year, month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    let previous = Date::new(year, month, 1)
        .unwrap()
        .checked_add(Span::new().days(i64::from(now.day() - 1)))
        .unwrap();
    let mut last = "no download attempted".to_string();
    for date in [now, previous] {
        let attempt = async {
            let response = client
                .get(format!(
                    "https://download.db-ip.com/free/dbip-country-lite-{}-{:02}.mmdb",
                    date.year(),
                    date.month()
                ))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if response.status() != 200 {
                return Err(format!("unexpected status {}", response.status()));
            }
            let mut stream = response.bytes_stream();
            let mut bytes = Vec::new();
            const LIMIT: usize = 100 << 20;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| e.to_string())?;
                bytes.extend_from_slice(&chunk[..chunk.len().min(LIMIT - bytes.len())]);
                if bytes.len() == LIMIT {
                    break;
                }
            }
            CountryDb::from_bytes(bytes.clone(), true, pin)?;
            match publish_cache(path, &bytes) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    open(path, true, pin).map(|_| ())
                }
                result => result.map_err(|e| e.to_string()),
            }
        }
        .await;
        match attempt {
            Ok(()) => return Ok(()),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn publish_cache(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use ring::rand::SecureRandom;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut nonce = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| std::io::Error::other("GeoIP cache name generation failed"))?;
    let staging = path.with_file_name(format!(".geoip-{:032x}", u128::from_ne_bytes(nonce)));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    // Publish complete bytes without replacing a concurrent boot's cache.
    let result = file
        .write_all(bytes)
        .and_then(|()| std::fs::hard_link(&staging, path));
    result.and(std::fs::remove_file(staging))
}

#[cfg(test)]
mod tests {
    use super::publish_cache;
    use std::fs;

    #[test]
    fn geoip_redirects_preserve_https_origin() {
        let first = reqwest::Url::parse("https://geo.example.org/db").unwrap();
        for (target, allowed) in [
            ("https://geo.example.org:443/latest", true),
            ("http://geo.example.org/latest", false),
            ("https://geo.example.org:8443/latest", false),
            ("https://other.example.org/latest", false),
        ] {
            let next = reqwest::Url::parse(target).unwrap();
            assert_eq!(super::same_download_origin(&first, &next), allowed);
        }
    }

    #[test]
    fn late_geoip_download_preserves_the_first_complete_cache() {
        let dir = std::env::temp_dir().join(format!("boot-geoip-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("cache.mmdb");
        publish_cache(&path, b"first complete cache").unwrap();
        let late = publish_cache(&path, b"late").unwrap_err();
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        assert_eq!(late.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(bytes, b"first complete cache");
    }
}
