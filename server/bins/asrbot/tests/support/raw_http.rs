//! A byte-exact HTTP/1.1 client for the control API: no URL normalisation, no
//! header insertion beyond what a case names (so `//start` and `%zz` reach the server as written).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Lower-cased names, sorted, `date` removed.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

pub async fn send(port: u16, request: &Request<'_>) -> Result<Response, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        request.method, request.path, port
    )
    .into_bytes();
    for (name, value) in request.headers {
        raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !request.body.is_empty() || request.method == "POST" {
        raw.extend_from_slice(format!("Content-Length: {}\r\n", request.body.len()).as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(request.body);
    // A server may answer and close before a large body is consumed: ignore a late write error.
    let _ = stream.write_all(&raw).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        stream.read_to_end(&mut out),
    )
    .await;
    parse(&out, request.method == "HEAD")
}

fn parse(raw: &[u8], head: bool) -> Result<Response, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("no response head in {} bytes", raw.len()))?;
    let head_text = std::str::from_utf8(&raw[..split]).map_err(|e| e.to_string())?;
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line {status_line:?}"))?;
    let mut headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .filter(|(k, _)| k != "date")
        .collect();
    headers.sort();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
    let body_bytes = &raw[split + 4..];
    let body = if head {
        if !body_bytes.is_empty() {
            return Err("HEAD leaked response bytes".into());
        }
        String::new()
    } else if chunked {
        String::from_utf8(dechunk(body_bytes)?).map_err(|e| e.to_string())?
    } else {
        std::str::from_utf8(body_bytes)
            .map_err(|e| e.to_string())?
            .to_owned()
    };
    if chunked {
        headers.retain(|(k, _)| k != "transfer-encoding");
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![];
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("missing chunk header")?;
        let length = std::str::from_utf8(&rest[..eol]).map_err(|e| e.to_string())?;
        let size = usize::from_str_radix(length, 16).map_err(|e| e.to_string())?;
        rest = &rest[eol + 2..];
        out.extend_from_slice(rest.get(..size).ok_or("incomplete chunk")?);
        rest = rest[size..]
            .strip_prefix(b"\r\n")
            .ok_or("missing chunk delimiter")?;
        if size == 0 {
            if !rest.is_empty() {
                return Err("data after final chunk".into());
            }
            return Ok(out);
        }
    }
}
