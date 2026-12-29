//! Go `net/http` byte-range and conditional precondition helpers.

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::{Method, Request, Response, StatusCode};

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
        if end.starts_with('-') {
            return Err(false);
        }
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
        let end = if end.is_empty() {
            u64::MAX
        } else {
            integer(end)?
        };
        if end < start {
            return Err(false);
        }
        if start >= size {
            no_overlap = true;
            continue;
        }
        let end = end.min(size - 1);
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
    let retrieval = matches!(*req.method(), Method::GET | Method::HEAD);
    let get = |name: &str| {
        let mut values = req.headers().get_all(name).iter();
        values
            .next()
            .filter(|_| values.next().is_none())
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .unwrap_or_default()
    };
    let get_tags = |name: &str| {
        let mut values = req.headers().get_all(name).iter();
        let mut tags = String::from_utf8_lossy(values.next()?.as_bytes()).into_owned();
        for value in values {
            tags.push_str(", ");
            tags.push_str(&String::from_utf8_lossy(value.as_bytes()));
        }
        Some(tags)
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
    let failed = if let Some(im) = get_tags("if-match") {
        !etag_matches(&im, &etag, false)
    } else {
        modified
            .zip(http_timestamp(&get("if-unmodified-since")))
            .is_some_and(|(modified, since)| modified > since)
    };
    let not_modified = if failed {
        false
    } else if let Some(inm) = get_tags("if-none-match") {
        etag_matches(&inm, &etag, true)
    } else {
        retrieval
            && modified
                .zip(http_timestamp(&get("if-modified-since")))
                .is_some_and(|(modified, since)| modified <= since)
    };
    if failed || (not_modified && !retrieval) {
        *response.status_mut() = StatusCode::PRECONDITION_FAILED;
        response.headers_mut().insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        crate::problem::set_body(response, String::new());
        return None;
    }
    if not_modified {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        for name in ["content-type", "content-encoding"] {
            response.headers_mut().remove(name);
        }
        if !etag.is_empty() {
            response.headers_mut().remove("last-modified");
        }
        crate::problem::set_body(response, String::new());
        return None;
    }
    if !retrieval {
        return Some(String::new());
    }
    let range = get("range");
    let mut validators = req.headers().get_all("if-range").iter();
    let Some(value) = validators.next() else {
        return Some(range);
    };
    let ir = value.to_str().unwrap_or("").trim_matches([' ', '\t']);
    let range_matches = if let Some((tag, rest)) = scan_etag(ir) {
        rest.is_empty() && !tag.starts_with("W/") && tag == etag
    } else {
        modified
            .zip(http_timestamp(ir))
            .is_some_and(|(modified, since)| modified == since)
    };
    if validators.next().is_some() || !range_matches {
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
    if raw.trim_matches([' ', '\t']) == "*" {
        return true;
    }
    let mut matched = false;
    loop {
        raw = raw.trim_start_matches([' ', '\t', ',']);
        if raw.is_empty() {
            return matched;
        }
        let Some((tag, rest)) = scan_etag(raw) else {
            return false;
        };
        matched |= if weak {
            tag.strip_prefix("W/").unwrap_or(tag) == expected.strip_prefix("W/").unwrap_or(expected)
        } else {
            !tag.starts_with("W/") && tag == expected
        };
        raw = rest.trim_start_matches([' ', '\t']);
        if !raw.is_empty() && !raw.starts_with(',') {
            return false;
        }
    }
}

// Go accepts HTTP's three date layouts and ignores weekday/date consistency.
// jiff owns calendar validation; RFC850's 69 pivot follows Go time.Parse.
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
