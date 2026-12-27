//! X28 Stage A. Verify one decoded call with already-materialized arguments.
//! No URL resolution, network, native loading, file access or provider calls.
//! The caller must still check every nested call and discard imported caches.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf;
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook, MAX_TEXT_UNITS};
use std::net::IpAddr;

const MAX_XPATH_BYTES: usize = 1024;
const MAX_URL_BYTES: usize = 2048;
const MAX_ENDPOINTS: usize = 64;
const MAX_ADDRESSES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebFunction {
    EncodeUrl,
    FilterXml,
    WebService,
    StockHistory,
    Rtd,
    ExternalAddIn,
}

impl WebFunction {
    /// For calls routed to the web/add-in sandbox only. Unknown names, including
    /// qualified add-ins, can never select a local operation by suffix.
    pub fn classify(name: &str) -> Self {
        let name = match name.split_at_checked("_xlfn.".len()) {
            Some((prefix, rest)) if prefix.eq_ignore_ascii_case("_xlfn.") => rest,
            _ => name,
        };
        if name.eq_ignore_ascii_case("ENCODEURL") {
            Self::EncodeUrl
        } else if name.eq_ignore_ascii_case("FILTERXML") {
            Self::FilterXml
        } else if name.eq_ignore_ascii_case("WEBSERVICE") {
            Self::WebService
        } else if name.eq_ignore_ascii_case("STOCKHISTORY") {
            Self::StockHistory
        } else if name.eq_ignore_ascii_case("RTD") {
            Self::Rtd
        } else {
            Self::ExternalAddIn
        }
    }
}

/// Exact URL and complete, current address set supplied together by trusted
/// host configuration. Neither field may be populated from the workbook.
#[derive(Clone, Copy)]
pub struct HttpsEndpoint<'a> {
    pub url: &'a str,
    pub addresses: &'a [IpAddr],
}

#[derive(Clone, Copy, Default)]
pub struct WebFunctionPolicy<'a> {
    pub webservice_allowlist: &'a [HttpsEndpoint<'a>],
    /// The symbol never selects an endpoint or grants a WEBSERVICE exception.
    pub stock_history_provider: Option<HttpsEndpoint<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verified {
    /// One cell or a vertical FILTERXML spill in document order.
    Local(Vec<String>),
    /// Policy check only. No calculated value or authority to perform I/O.
    HttpsPreflight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormulaError {
    Blocked,
    Value,
}

impl FormulaError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "#BLOCKED!",
            Self::Value => "#VALUE!",
        }
    }
}

impl WebFunctionPolicy<'_> {
    /// Supply scalar text, never formula source. This checks availability,
    /// leaving stock dates, intervals and property semantics to the evaluator.
    pub fn verify(&self, name: &str, args: &[&str]) -> Result<Verified, FormulaError> {
        use FormulaError::{Blocked, Value};
        use WebFunction::*;

        match (WebFunction::classify(name), args) {
            (EncodeUrl, [text]) => local(text, None),
            (FilterXml, [xml, path]) => local(xml, Some(path)),
            (WebService, [url]) => {
                if url.len() > MAX_URL_BYTES || self.webservice_allowlist.len() > MAX_ENDPOINTS {
                    return Err(Blocked);
                }
                let mut matches = self.webservice_allowlist.iter().filter(|e| e.url == *url);
                let endpoint = matches.next().ok_or(Blocked)?;
                // Duplicate entries could disagree about the complete address set.
                if matches.next().is_some() {
                    return Err(Blocked);
                }
                endpoint.verify()
            }
            (StockHistory, [symbol, start, ..]) if args.len() <= 11 => {
                let endpoint = self.stock_history_provider.ok_or(Blocked)?;
                if args.iter().any(|s| s.len() > MAX_TEXT_UNITS)
                    || symbol.trim().is_empty()
                    || start.trim().is_empty()
                {
                    return Err(Value);
                }
                endpoint.verify()
            }
            (Rtd | ExternalAddIn, _) => Err(Blocked),
            _ => Err(Value),
        }
    }
}

// Reuse the engine's DTD-free parser, depth/node/step limits and result budgets.
// Only fixed expressions enter the parser. Even formula-looking input is text.
fn local(input: &str, path: Option<&str>) -> Result<Verified, FormulaError> {
    use FormulaError::Value;

    if input.len() > MAX_TEXT_UNITS || path.is_some_and(|p| p.len() > MAX_XPATH_BYTES) {
        return Err(Value);
    }
    let mut book = Workbook::new();
    book.set_random_seed(0);
    let a1 = CellAddr::new(1, 1).map_err(|_| Value)?;
    let output = CellAddr::new(1, 3).map_err(|_| Value)?;
    book.set_cell_value(0, a1, CellValue::Text(input.to_owned()))
        .map_err(|_| Value)?;
    let formula = if let Some(path) = path {
        let b1 = CellAddr::new(1, 2).map_err(|_| Value)?;
        book.set_cell_value(0, b1, CellValue::Text(path.to_owned()))
            .map_err(|_| Value)?;
        "FILTERXML(A1,B1)"
    } else {
        "ENCODEURL(A1)"
    };
    book.set_formula(0, output, formula).map_err(|_| Value)?;
    book.recalculate().map_err(|_| Value)?;

    let rows = book.spill_range(0, output).map_or(1, |spill| spill.rows);
    (1..=rows)
        .map(|row| {
            let cell = CellAddr::new(row, output.column()).map_err(|_| Value)?;
            match book.effective_value(0, cell) {
                Some(CellValue::Text(text)) => Ok(text.clone()),
                _ => Err(Value),
            }
        })
        .collect::<Result<_, _>>()
        .map(Verified::Local)
}

impl HttpsEndpoint<'_> {
    // A future transport must pin these addresses, verify TLS for this name
    // and disable redirects, proxies and further lookups.
    fn verify(&self) -> Result<Verified, FormulaError> {
        if !(1..=MAX_ADDRESSES).contains(&self.addresses.len())
            || !self.addresses.iter().copied().all(public_address)
            || !strict_https(self.url)
        {
            return Err(FormulaError::Blocked);
        }
        Ok(Verified::HttpsPreflight)
    }
}

// A deliberately small wire format. No credentials, explicit ports, literals,
// escapes, fragments, backslashes, dot segments or authority normalization.
fn strict_https(url: &str) -> bool {
    if url.len() > MAX_URL_BYTES {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (resource, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (host, path) = resource.split_once('/').unwrap_or((resource, ""));
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
    host.len() <= 253
        && suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_lowercase())
        && !matches!(
            suffix,
            "localhost" | "local" | "localdomain" | "internal" | "lan" | "arpa" | "onion"
        )
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && (path.is_empty()
            || path
                .split('/')
                .all(|s| !matches!(s, "" | "." | "..") && s.bytes().all(unreserved)))
        && query
            .bytes()
            .all(|b| unreserved(b) || matches!(b, b'=' | b'&' | b'+'))
        && ssrf::valid_url(url)
}

fn public_address(ip: IpAddr) -> bool {
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Also exclude the Azure platform virtual IP.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Native global unicast only. Exclude special allocations, transition
            // mechanisms (including 6to4), AS112 and documentation addresses.
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FormulaError::{Blocked, Value};
    use super::Verified::{HttpsPreflight, Local};
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const URL: &str = "https://data.example.com/v1/rates?base=USD";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    const ENDPOINT: HttpsEndpoint<'static> = HttpsEndpoint {
        url: URL,
        addresses: &[PUBLIC, PUBLIC_V6],
    };

    #[test]
    fn names_are_case_insensitive_but_only_the_ooxml_prefix_is_special() {
        use WebFunction::*;
        for (name, expected) in [
            ("_xlfn.EncodeUrl", EncodeUrl),
            ("filterXML", FilterXml),
            ("_XLFN.webservice", WebService),
            ("StockHistory", StockHistory),
            ("rtd", Rtd),
            ("CALL", ExternalAddIn),
            ("REGISTER.ID", ExternalAddIn),
            ("_xll.ENCODEURL", ExternalAddIn),
            ("vendor.FILTERXML", ExternalAddIn),
            ("_xlfn._xlfn.WEBSERVICE", ExternalAddIn),
        ] {
            assert_eq!(WebFunction::classify(name), expected);
        }
    }

    #[test]
    fn default_denies_egress_and_https_exceptions_never_enable_add_ins() {
        assert_eq!(Blocked.as_str(), "#BLOCKED!");
        assert_eq!(Value.as_str(), "#VALUE!");
        let offline = WebFunctionPolicy::default();
        assert_eq!(offline.verify("WEBSERVICE", &[URL]), Err(Blocked));
        assert_eq!(
            offline.verify("_xlfn.STOCKHISTORY", &["ABC", "43000"]),
            Err(Blocked)
        );
        let configured = WebFunctionPolicy {
            webservice_allowlist: &[ENDPOINT],
            stock_history_provider: Some(ENDPOINT),
        };
        for name in [
            "RTD",
            "_xlfn.RtD",
            "CALL",
            "REGISTER.ID",
            "DDE",
            "_xll.Foo",
            "unknown",
        ] {
            for policy in [offline, configured] {
                assert_eq!(policy.verify(name, &[URL, "", "topic"]), Err(Blocked));
            }
        }
    }

    #[test]
    fn local_transforms_use_literal_cells_and_preserve_spills() {
        let policy = WebFunctionPolicy::default();
        assert_eq!(
            policy.verify("_xlfn.EncodeUrl", &["=A1&é ~"]),
            Ok(Local(vec!["%3DA1%26%C3%A9%20~".into()]))
        );
        assert_eq!(
            policy.verify("FILTERXML", &["<r><v>A&amp;B</v><v>=A1</v></r>", "//v"]),
            Ok(Local(vec!["A&B".into(), "=A1".into()]))
        );
        assert_eq!(policy.verify("ENCODEURL", &[]), Err(Value));
        assert_eq!(policy.verify("FILTERXML", &["<r/>"]), Err(Value));
        assert_eq!(
            policy.verify("ENCODEURL", &[&" ".repeat(10_923)]),
            Err(Value)
        );
    }

    #[test]
    fn filterxml_rejects_external_sources_entities_and_excess_work() {
        let policy = WebFunctionPolicy::default();
        let filter = |xml: &str, path: &str| policy.verify("FILTERXML", &[xml, path]);
        for xml in [
            URL,
            "<r>",
            "<r>&unknown;</r>",
            "<!DOCTYPE r SYSTEM 'https://data.example.com/dtd'><r/>",
            "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><r>&x;</r>",
            "<!DOCTYPE r [<!ENTITY x 'local'>]><r>&x;</r>",
            &format!("<r>{}</r>", "x".repeat(MAX_TEXT_UNITS)),
            &format!("<r>{}</r>", "<v/>".repeat(4096)),
            &format!("{}{}", "<r>".repeat(65), "</r>".repeat(65)),
        ] {
            assert_eq!(filter(xml, "/r"), Err(Value));
        }
        assert_eq!(
            filter("<r/>", "document('https://data.example.com')"),
            Err(Value)
        );
        assert_eq!(
            filter("<r/>", &format!("/r{}", " ".repeat(MAX_XPATH_BYTES))),
            Err(Value)
        );
        let nested = format!("{}ok{}", "<r>".repeat(33), "</r>".repeat(33));
        assert_eq!(
            filter(&nested, &"/r".repeat(32)),
            Ok(Local(vec!["ok".into()]))
        );
        assert_eq!(filter(&nested, &"/r".repeat(33)), Err(Value));
    }

    #[test]
    fn exceptions_are_exact_and_scoped_to_the_function() {
        let web = WebFunctionPolicy {
            webservice_allowlist: &[ENDPOINT],
            ..Default::default()
        };
        let stocks = WebFunctionPolicy {
            stock_history_provider: Some(ENDPOINT),
            ..Default::default()
        };
        assert_eq!(web.verify("WEBSERVICE", &[URL]), Ok(HttpsPreflight));
        assert_eq!(
            web.verify(
                "WEBSERVICE",
                &["https://data.example.com/v1/rates?base=EUR"]
            ),
            Err(Blocked)
        );
        assert_eq!(
            web.verify("WEBSERVICE", &["https://data.example.com.evil.org/"]),
            Err(Blocked)
        );
        assert_eq!(web.verify("STOCKHISTORY", &["ABC", "43000"]), Err(Blocked));
        assert_eq!(
            stocks.verify("STOCKHISTORY", &["ABC", "43000"]),
            Ok(HttpsPreflight)
        );
        assert_eq!(stocks.verify("STOCKHISTORY", &["ABC"]), Err(Value));
        assert_eq!(stocks.verify("WEBSERVICE", &[URL]), Err(Blocked));

        let private_provider = WebFunctionPolicy {
            stock_history_provider: Some(HttpsEndpoint {
                url: URL,
                addresses: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            }),
            ..web
        };
        assert_eq!(
            private_provider.verify("STOCKHISTORY", &["ABC", "43000"]),
            Err(Blocked)
        );
    }

    fn preflight(url: &str, addresses: &[IpAddr]) -> Result<Verified, FormulaError> {
        WebFunctionPolicy {
            webservice_allowlist: &[HttpsEndpoint { url, addresses }],
            ..Default::default()
        }
        .verify("WEBSERVICE", &[url])
    }

    #[test]
    fn even_explicit_entries_must_be_unambiguous_https() {
        for url in [
            "http://data.example.com",
            "file:///etc/passwd",
            "https://*.example.com",
            "https://user@data.example.com",
            "https://data.example.com:8443/",
            "https://data.example.com./",
            "https://data.example.com\\@other.example.com/",
            "https://data.example.com/#fragment",
            "https://data.example.com/\r\nheader",
            "https://data.example.com/%0a",
            "https://data.example.com/../private",
            "https://localhost/",
            "https://app.localhost/",
            "https://metadata.google.internal/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://%31%32%37.0.0.1/",
        ] {
            assert_eq!(preflight(url, &[PUBLIC]), Err(Blocked), "{url:?}");
        }
    }

    #[test]
    fn all_addresses_are_required_and_must_be_public() -> Result<(), std::net::AddrParseError> {
        assert_eq!(preflight(URL, &[]), Err(Blocked));
        assert_eq!(preflight(URL, &[PUBLIC; MAX_ADDRESSES + 1]), Err(Blocked));
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.1",
            "224.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "64:ff9b::a00:1",
            "2001:db8::1",
            "2002:7f00:1::",
        ] {
            let addr = ip.parse::<IpAddr>()?;
            assert_eq!(preflight(URL, &[PUBLIC, addr]), Err(Blocked), "{ip}");
        }
        let ambiguous = WebFunctionPolicy {
            webservice_allowlist: &[
                ENDPOINT,
                HttpsEndpoint {
                    url: URL,
                    addresses: &[],
                },
            ],
            ..Default::default()
        };
        assert_eq!(ambiguous.verify("WEBSERVICE", &[URL]), Err(Blocked));
        Ok(())
    }
}
