//! Go `net/http` byte-range and conditional precondition helpers (#684).

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{Request, Response, StatusCode};

fn empty_body<E>() -> BoxBody<Bytes, E>
where
    E: Send + Sync + 'static,
{
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

/// Same signed-64-bit grammar as Go `net/http`; the error distinguishes a valid
/// but disjoint set (`Content-Range: bytes */size`, `Err(true)`) from a malformed
/// range (`Err(false)`).
pub fn parse_ranges(header: &str, size: u64) -> Result<Vec<(u64, u64)>, bool> {
    if header.is_empty() {
        return Ok(vec![]);
    }
    let raw = header.strip_prefix("bytes=").ok_or(false)?;
    let mut ranges = vec![];
    let mut no_overlap = false;
    for raw in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (start, end) = raw.split_once('-').ok_or(false)?;
        let start = start.trim();
        let end = end.trim();
        let integer = |v: &str| {
            v.parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .map(|n| n as u64)
                .ok_or(false)
        };
        if start.is_empty() {
            let len = integer(end)?.min(size);
            ranges.push((size - len, len));
            continue;
        }
        let start = integer(start)?;
        if start >= size {
            no_overlap = true;
            continue;
        }
        let end = if end.is_empty() {
            size - 1
        } else {
            let end = integer(end)?;
            if end < start {
                return Err(false);
            }
            end.min(size - 1)
        };
        ranges.push((start, end - start + 1));
    }
    if no_overlap && ranges.is_empty() {
        Err(true)
    } else {
        Ok(ranges)
    }
}

/// Validator order is observable: `If-Match` precedes `If-None-Match`; both precede
/// `Range`, and an `If-Range` mismatch selects the entire representation.
pub fn preconditions<E>(
    req: &Request<BoxBody<Bytes, E>>,
    response: &mut Response<BoxBody<Bytes, E>>,
) -> Option<String>
where
    E: Send + Sync + 'static,
{
    let get = |name: &str| {
        req.headers()
            .get(name)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .unwrap_or_default()
    };
    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let modified = response
        .headers()
        .get("last-modified")
        .and_then(|v| v.to_str().ok())
        .and_then(http_timestamp);
    let im = get("if-match");
    let failed = if !im.is_empty() {
        !etag_matches(&im, &etag, false)
    } else {
        modified
            .zip(http_timestamp(&get("if-unmodified-since")))
            .is_some_and(|(modified, since)| modified > since)
    };
    if failed {
        *response.status_mut() = StatusCode::PRECONDITION_FAILED;
        response.headers_mut().remove("content-length");
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        *response.body_mut() = empty_body();
        return None;
    }
    let inm = get("if-none-match");
    let not_modified = if !inm.is_empty() {
        etag_matches(&inm, &etag, true)
    } else {
        modified
            .zip(http_timestamp(&get("if-modified-since")))
            .is_some_and(|(modified, since)| modified <= since)
    };
    if not_modified {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        for name in ["content-type", "content-length", "content-encoding"] {
            response.headers_mut().remove(name);
        }
        if !etag.is_empty() {
            response.headers_mut().remove("last-modified");
        }
        *response.body_mut() = empty_body();
        return None;
    }
    let range = get("range");
    let ir = get("if-range");
    let range_matches = if let Some((tag, _)) = scan_etag(&ir) {
        !tag.starts_with("W/") && tag == etag
    } else {
        modified
            .zip(http_timestamp(&ir))
            .is_some_and(|(modified, since)| modified == since)
    };
    if !range.is_empty() && !ir.is_empty() && !range_matches {
        return Some(String::new());
    }
    Some(range)
}

fn scan_etag(raw: &str) -> Option<(&str, &str)> {
    let value = raw.strip_prefix("W/").unwrap_or(raw);
    if !value.starts_with('"') {
        return None;
    }
    let end = value[1..].find('"')? + 1;
    if value.as_bytes()[1..end]
        .iter()
        .any(|b| *b < 0x21 || *b == 0x7f)
    {
        return None;
    }
    let end = raw.len() - value.len() + end + 1;
    Some((&raw[..end], &raw[end..]))
}

fn etag_matches(mut raw: &str, expected: &str, weak: bool) -> bool {
    loop {
        raw = raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
        if let Some(rest) = raw.strip_prefix(',') {
            raw = rest;
            continue;
        }
        if raw.starts_with('*') {
            return true;
        }
        let Some((tag, rest)) = scan_etag(raw) else {
            return false;
        };
        if if weak {
            tag.strip_prefix("W/").unwrap_or(tag) == expected.strip_prefix("W/").unwrap_or(expected)
        } else {
            !tag.starts_with("W/") && tag == expected
        } {
            return true;
        }
        raw = rest;
    }
}

fn http_timestamp(value: &str) -> Option<i64> {
    let (text, format, obsolete) = if let Some((weekday, text)) = value.split_once(", ") {
        if ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            .iter()
            .any(|v| v.eq_ignore_ascii_case(weekday))
        {
            (text, "%d %b %Y %H:%M:%S GMT", false)
        } else if [
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        ]
        .iter()
        .any(|v| v.eq_ignore_ascii_case(weekday))
        {
            (text, "%d-%b-%y %H:%M:%S GMT", true)
        } else {
            return None;
        }
    } else {
        let (weekday, text) = value.split_once(' ')?;
        if !["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            .iter()
            .any(|v| v.eq_ignore_ascii_case(weekday))
        {
            return None;
        }
        (text, "%b %e %H:%M:%S %Y", false)
    };
    let mut date = jiff::civil::DateTime::strptime(format, text).ok()?;
    if obsolete && date.year() == 2069 {
        date = date.with().year(1969).build().ok()?;
    }
    Some(jiff::tz::Offset::UTC.to_timestamp(date).ok()?.as_second())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ranges_distinguishes_overlap_and_syntax() {
        assert_eq!(parse_ranges("bytes=0-3,8-", 10), Ok(vec![(0, 4), (8, 2)]));
        assert_eq!(parse_ranges("bytes=15-20", 10), Err(true));
        assert_eq!(parse_ranges("items=0-1", 10), Err(false));
    }
}
