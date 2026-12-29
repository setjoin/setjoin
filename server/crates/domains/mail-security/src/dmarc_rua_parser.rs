//! Offline RFC 7489 Appendix C aggregate report validation. The caller owns
//! transport authentication and bounded decompression. No identifiers, source
//! addresses, free text or XML fragments leave this module, even on failure.
//!
//! Strict UTF-8 profile with a fixed element order and an optional XML 1.0
//! declaration. No attributes on elements, namespaces, extensions, processing
//! instructions, DTDs, references (even predefined ones), comments or CDATA.
//! Requires a simple ASCII contact mailbox, DNS names for identifiers, and
//! at least one SPF result per record. Scalar fields must be nonblank and
//! single-line. Dates are nonnegative Unix seconds through year 9999 UTC.
#![forbid(unsafe_code)]

use std::net::IpAddr;

pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
pub const MAX_RECORDS: usize = 1024;
/// Deepest path is feedback/record/row/policy_evaluated/reason/type.
pub const MAX_DEPTH: usize = 6;
const MAX_TEXT_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: u64 = 253_402_300_799; // Last second of year 9999 UTC.
/// Local reporting window limit, allowing up to a week of aggregated data.
pub const MAX_RANGE_SECONDS: u64 = 7 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    TooLarge,
    InvalidReport,
    InvalidDateRange,
    InvalidCount,
    CountOverflow,
}

/// All counts except record_count are weighted by the row's message count.
/// DKIM and SPF alignment can overlap. Either is sufficient for DMARC pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReportSummary {
    pub record_count: usize,
    pub message_count: u64,
    pub disposition_none: u64,
    pub disposition_quarantine: u64,
    pub disposition_reject: u64,
    pub dkim_aligned: u64,
    pub spf_aligned: u64,
    pub dmarc_pass: u64,
    pub dmarc_fail: u64,
}

type Parsed<T> = Result<T, ParseError>;

/// Parse exactly one uncompressed document. No partial totals on error.
pub fn parse_report(input: &[u8]) -> Result<ReportSummary, ParseError> {
    if input.len() > MAX_REPORT_BYTES {
        return Err(ParseError::TooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| ParseError::InvalidReport)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut xml = Xml {
        rest: after_declaration(text)?,
        depth: 0,
    };
    xml.open("feedback")?;
    if let Some(version) = xml.optional("version")? {
        require(matches!(version, "1" | "1.0"))?;
    }
    metadata(&mut xml)?;
    published_policy(&mut xml)?;

    let mut summary = ReportSummary::default();
    while xml.next_is("record") {
        summary.record_count = summary
            .record_count
            .checked_add(1)
            .filter(|&n| n <= MAX_RECORDS)
            .ok_or(ParseError::TooLarge)?;
        record(&mut xml, &mut summary)?;
    }
    xml.close("feedback")?;
    require(summary.record_count > 0 && xml.depth == 0 && xml.rest.trim_matches(SPACE).is_empty())?;
    Ok(summary)
}

fn require(valid: bool) -> Parsed<()> {
    valid.then_some(()).ok_or(ParseError::InvalidReport)
}

const SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

// The XML declaration is legal only at the very beginning. Consume its
// pseudo-attributes in order so a PI with an xml prefix cannot slip through.
fn after_declaration(text: &str) -> Parsed<&str> {
    let Some(mut rest) = text.strip_prefix("<?xml") else {
        return Ok(text);
    };
    require(declaration_field(&mut rest, "version")? == "1.0")?;
    if rest.trim_start_matches(SPACE).starts_with("encoding") {
        require(declaration_field(&mut rest, "encoding")?.eq_ignore_ascii_case("utf-8"))?;
    }
    if rest.trim_start_matches(SPACE).starts_with("standalone") {
        require(matches!(
            declaration_field(&mut rest, "standalone")?,
            "yes" | "no"
        ))?;
    }
    rest.trim_start_matches(SPACE)
        .strip_prefix("?>")
        .ok_or(ParseError::InvalidReport)
}

fn declaration_field<'a>(rest: &mut &'a str, key: &str) -> Parsed<&'a str> {
    require(rest.starts_with(SPACE))?;
    let value = rest
        .trim_start_matches(SPACE)
        .strip_prefix(key)
        .and_then(|s| s.trim_start_matches(SPACE).strip_prefix('='))
        .ok_or(ParseError::InvalidReport)?
        .trim_start_matches(SPACE);
    let quote = value.chars().next().ok_or(ParseError::InvalidReport)?;
    require(matches!(quote, '"' | '\''))?;
    let (field, tail) = value
        .strip_prefix(quote)
        .and_then(|s| s.split_once(quote))
        .ok_or(ParseError::InvalidReport)?;
    *rest = tail;
    Ok(field)
}

// Forward-only cursor. The nonrecursive grammar names every opening and
// closing tag. There is no generic subtree skip, entity decoder or resolver.
struct Xml<'a> {
    rest: &'a str,
    depth: usize,
}

impl<'a> Xml<'a> {
    fn next_is(&self, name: &str) -> bool {
        self.rest
            .trim_start_matches(SPACE)
            .strip_prefix('<')
            .and_then(|s| s.strip_prefix(name))
            .is_some_and(|s| s.starts_with('>') || s.starts_with(SPACE))
    }

    fn tag(&mut self, prefix: &str, name: &str) -> Parsed<()> {
        self.rest = self
            .rest
            .trim_start_matches(SPACE)
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix(name))
            .and_then(|s| s.trim_start_matches(SPACE).strip_prefix('>'))
            .ok_or(ParseError::InvalidReport)?;
        Ok(())
    }

    fn open(&mut self, name: &str) -> Parsed<()> {
        self.tag("<", name)?;
        self.depth = self
            .depth
            .checked_add(1)
            .filter(|&depth| depth <= MAX_DEPTH)
            .ok_or(ParseError::TooLarge)?;
        Ok(())
    }

    fn close(&mut self, name: &str) -> Parsed<()> {
        self.tag("</", name)?;
        self.depth = self.depth.checked_sub(1).ok_or(ParseError::InvalidReport)?;
        Ok(())
    }

    fn text(&mut self, name: &str) -> Parsed<&'a str> {
        self.open(name)?;
        let len = self.rest.find('<').ok_or(ParseError::InvalidReport)?;
        if len > MAX_TEXT_BYTES {
            return Err(ParseError::TooLarge);
        }
        let (value, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(ParseError::InvalidReport)?;
        require(!value.trim().is_empty() && !value.contains("]]>"))?;
        require(!value.chars().any(forbidden_character))?;
        self.rest = tail;
        self.close(name)?;
        Ok(value)
    }

    fn optional(&mut self, name: &str) -> Parsed<Option<&'a str>> {
        self.next_is(name).then(|| self.text(name)).transpose()
    }
}

fn forbidden_character(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '&' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}' | '\u{fffe}' | '\u{ffff}'
        )
}

pub(crate) fn domain(value: &str) -> bool {
    value.len() <= 253
        && value
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.bytes().any(|b| b.is_ascii_alphabetic()))
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(value), Ok(url::Host::Domain(_)))
}

pub(crate) fn mailbox(value: &str) -> bool {
    let Some((local, host)) = value.split_once('@') else {
        return false;
    };
    value.len() <= 254
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
        && domain(host)
}

// FromStr alone would also accept a leading plus sign.
fn decimal(value: &str) -> Option<u64> {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn metadata(xml: &mut Xml<'_>) -> Parsed<()> {
    xml.open("report_metadata")?;
    xml.text("org_name")?;
    require(mailbox(xml.text("email")?))?;
    xml.optional("extra_contact_info")?;
    xml.text("report_id")?;
    xml.open("date_range")?;
    let begin = decimal(xml.text("begin")?).ok_or(ParseError::InvalidDateRange)?;
    let end = decimal(xml.text("end")?).ok_or(ParseError::InvalidDateRange)?;
    if end > MAX_UNIX_SECONDS || !matches!(end.checked_sub(begin), Some(1..=MAX_RANGE_SECONDS)) {
        return Err(ParseError::InvalidDateRange);
    }
    xml.close("date_range")?;
    while xml.next_is("error") {
        xml.text("error")?;
    }
    xml.close("report_metadata")
}

#[derive(Clone, Copy)]
enum Disposition {
    None,
    Quarantine,
    Reject,
}

fn disposition(value: &str) -> Parsed<Disposition> {
    match value {
        "none" => Ok(Disposition::None),
        "quarantine" => Ok(Disposition::Quarantine),
        "reject" => Ok(Disposition::Reject),
        _ => Err(ParseError::InvalidReport),
    }
}

fn published_policy(xml: &mut Xml<'_>) -> Parsed<()> {
    xml.open("policy_published")?;
    require(domain(xml.text("domain")?))?;
    for name in ["adkim", "aspf"] {
        require(matches!(xml.optional(name)?, None | Some("r" | "s")))?;
    }
    disposition(xml.text("p")?)?;
    if let Some(sp) = xml.optional("sp")? {
        disposition(sp)?;
    }
    if let Some(pct) = xml.optional("pct")? {
        require(pct.len() <= 3 && matches!(decimal(pct), Some(0..=100)))?;
    }
    if let Some(fo) = xml.optional("fo")? {
        let mut seen = 0;
        for option in fo.split(':') {
            let flag = match option {
                "0" => 1,
                "1" => 2,
                "d" => 4,
                "s" => 8,
                _ => return Err(ParseError::InvalidReport),
            };
            require(seen & flag == 0)?;
            seen |= flag;
        }
    }
    xml.close("policy_published")
}

fn aligned(value: &str) -> Parsed<bool> {
    match value {
        "pass" => Ok(true),
        "fail" => Ok(false),
        _ => Err(ParseError::InvalidReport),
    }
}

fn record(xml: &mut Xml<'_>, summary: &mut ReportSummary) -> Parsed<()> {
    xml.open("record")?;
    xml.open("row")?;
    require(xml.text("source_ip")?.parse::<IpAddr>().is_ok())?;
    let count = decimal(xml.text("count")?)
        .filter(|&n| n > 0)
        .ok_or(ParseError::InvalidCount)?;
    xml.open("policy_evaluated")?;
    let action = disposition(xml.text("disposition")?)?;
    let dkim = aligned(xml.text("dkim")?)?;
    let spf = aligned(xml.text("spf")?)?;
    while xml.next_is("reason") {
        xml.open("reason")?;
        require(matches!(
            xml.text("type")?,
            "forwarded"
                | "sampled_out"
                | "trusted_forwarder"
                | "mailing_list"
                | "local_policy"
                | "other"
        ))?;
        xml.optional("comment")?;
        xml.close("reason")?;
    }
    xml.close("policy_evaluated")?;
    xml.close("row")?;

    xml.open("identifiers")?;
    for name in ["envelope_to", "envelope_from"] {
        if let Some(value) = xml.optional(name)? {
            require(domain(value))?;
        }
    }
    require(domain(xml.text("header_from")?))?;
    xml.close("identifiers")?;
    auth_results(xml)?;
    xml.close("record")?;

    add(&mut summary.message_count, count)?;
    let bucket = match action {
        Disposition::None => &mut summary.disposition_none,
        Disposition::Quarantine => &mut summary.disposition_quarantine,
        Disposition::Reject => &mut summary.disposition_reject,
    };
    add(bucket, count)?;
    if dkim {
        add(&mut summary.dkim_aligned, count)?;
    }
    if spf {
        add(&mut summary.spf_aligned, count)?;
    }
    if dkim || spf {
        add(&mut summary.dmarc_pass, count)
    } else {
        add(&mut summary.dmarc_fail, count)
    }
}

fn add(total: &mut u64, count: u64) -> Parsed<()> {
    *total = total.checked_add(count).ok_or(ParseError::CountOverflow)?;
    Ok(())
}

// These describe raw authentication, which can pass for an unaligned domain.
// Validate the distinct vocabularies without contributing to the counters.
fn auth_results(xml: &mut Xml<'_>) -> Parsed<()> {
    xml.open("auth_results")?;
    while xml.next_is("dkim") {
        xml.open("dkim")?;
        require(domain(xml.text("domain")?))?;
        xml.optional("selector")?;
        require(matches!(
            xml.text("result")?,
            "none" | "pass" | "fail" | "policy" | "neutral" | "temperror" | "permerror"
        ))?;
        xml.optional("human_result")?;
        xml.close("dkim")?;
    }
    require(xml.next_is("spf"))?;
    while xml.next_is("spf") {
        xml.open("spf")?;
        require(domain(xml.text("domain")?))?;
        require(matches!(
            xml.optional("scope")?,
            None | Some("helo" | "mfrom")
        ))?;
        require(matches!(
            xml.text("result")?,
            "none" | "neutral" | "pass" | "fail" | "softfail" | "temperror" | "permerror"
        ))?;
        xml.close("spf")?;
    }
    xml.close("auth_results")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = "<record>
        <row><source_ip>192.0.2.1</source_ip><count>3</count>
          <policy_evaluated><disposition>none</disposition>
            <dkim>pass</dkim><spf>fail</spf>
          </policy_evaluated>
        </row>
        <identifiers><header_from>example.org</header_from></identifiers>
        <auth_results>
          <dkim><domain>example.org</domain><selector>key1</selector><result>pass</result></dkim>
          <spf><domain>other.example</domain><scope>mfrom</scope><result>pass</result></spf>
        </auth_results>
      </record>";

    fn report(records: &str) -> String {
        format!(
            "<feedback>
          <report_metadata>
            <org_name>Receiver</org_name><email>reports@receiver.example</email>
            <report_id>private-id</report_id>
            <date_range><begin>100</begin><end>86500</end></date_range>
          </report_metadata>
          <policy_published>
            <domain>example.org</domain><adkim>s</adkim><aspf>r</aspf>
            <p>reject</p><sp>none</sp><pct>100</pct><fo>1:d:s</fo>
          </policy_published>
          {records}
        </feedback>"
        )
    }

    #[test]
    fn weighted_counts_use_alignment_once_per_row() {
        let both = RECORD
            .replace("192.0.2.1", "2001:db8::1")
            .replace("<count>3", "<count>5")
            .replace("<spf>fail", "<spf>pass");
        let spf_only = RECORD
            .replace("<count>3", "<count>2")
            .replace("<dkim>pass", "<dkim>fail")
            .replace("<spf>fail", "<spf>pass");
        let failed = RECORD
            .replace("<dkim>pass", "<dkim>fail")
            .replace("none", "quarantine")
            .replace("</policy_evaluated>",
                "<reason><type>other</type><comment>private-text</comment></reason></policy_evaluated>");
        let rejected = failed
            .replace("quarantine", "reject")
            .replace("<count>3", "<count>7");
        let xml = report(&format!("{RECORD}{both}{spf_only}{failed}{rejected}"));
        assert_eq!(
            parse_report(xml.as_bytes()),
            Ok(ReportSummary {
                record_count: 5,
                message_count: 20,
                disposition_none: 10,
                disposition_quarantine: 3,
                disposition_reject: 7,
                dkim_aligned: 8,
                spf_aligned: 7,
                dmarc_pass: 10,
                dmarc_fail: 10,
            })
        );
    }

    #[test]
    fn repeated_auth_results_and_optional_fields_do_not_multiply_counts() {
        let record = "<record>
            <row><source_ip>2001:db8::2</source_ip><count>9</count>
              <policy_evaluated><disposition>reject</disposition>
                <dkim>fail</dkim><spf>fail</spf>
              </policy_evaluated>
            </row>
            <identifiers>
              <envelope_to>receiver.example</envelope_to>
              <envelope_from>other.example</envelope_from>
              <header_from>example.org</header_from>
            </identifiers>
            <auth_results>
              <spf><domain>other.example</domain><scope>helo</scope><result>softfail</result></spf>
              <spf><domain>other.example</domain><result>pass</result></spf>
            </auth_results>
          </record>";
        let xml = report(record)
            .replace("<adkim>s</adkim><aspf>r</aspf>", "")
            .replace("<sp>none</sp><pct>100</pct><fo>1:d:s</fo>", "")
            .replace(
                "<report_id>",
                "<extra_contact_info>desk</extra_contact_info><report_id>",
            );
        assert_eq!(
            parse_report(xml.as_bytes()),
            Ok(ReportSummary {
                record_count: 1,
                message_count: 9,
                disposition_reject: 9,
                dmarc_fail: 9,
                ..ReportSummary::default()
            })
        );
    }

    #[test]
    fn accepts_only_a_leading_xml_declaration() {
        let xml = report(RECORD).replace("<feedback>", "<feedback>\n<version>1.0</version>");
        for prefix in [
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "\u{feff}<?xml version='1.0' encoding = 'utf-8' standalone='yes'?>",
        ] {
            assert!(parse_report(format!("{prefix}{xml}").as_bytes()).is_ok());
        }
        for prefix in [
            "<?xml-stylesheet href='other'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0'version='1.0'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?target data?>",
            "<!DOCTYPE feedback>",
            "<!DOCTYPE feedback [<!ENTITY x SYSTEM 'https://example.org/x'>]>",
            "<!ENTITY x 'private'>",
        ] {
            assert!(parse_report(format!("{prefix}{xml}").as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_references_markup_and_invalid_characters_in_free_text() {
        let xml = report(RECORD);
        for text in [
            "a&amp;b",
            "a&#64;b",
            "a&#x40;b",
            "&x;",
            "a&b",
            "a]]>b",
            "<![CDATA[body]]>",
            "id<!--hidden-->",
            "a<?target data?>",
            "x\0y",
            "a\u{ffff}",
            "x\u{202e}y",
            "a\r\nSubject: private",
            "a<body>private</body>",
            " ",
        ] {
            assert_eq!(
                parse_report(xml.replace("private-id", text).as_bytes()),
                Err(ParseError::InvalidReport)
            );
        }
        assert!(parse_report(&[0xff, 0x00]).is_err());
    }

    #[test]
    fn rejects_numeric_hosts_in_contact_and_report_domains() {
        let xml = report(RECORD);
        for host in [
            "192.0.2.1",
            "0x7f.0x1",
            "0X7F.0X01",
            "0177.1",
            "example.1-2",
        ] {
            for original in ["receiver.example", "example.org", "other.example"] {
                assert_eq!(
                    parse_report(xml.replace(original, host).as_bytes()),
                    Err(ParseError::InvalidReport)
                );
            }
        }
        assert!(parse_report(xml.replace("example.org", "0x7f.example").as_bytes()).is_ok());
    }

    #[test]
    fn exact_structure_and_field_vocabularies() {
        let xml = report(RECORD);
        for (from, to) in [
            ("<feedback>", "<feedback xmlns='urn:other'>"),
            ("<feedback>", "<feedback><version>2</version>"),
            ("</feedback>", "</feedback>tail"),
            (
                "<report_metadata>",
                "<report_metadata><subject>private</subject>",
            ),
            ("reports@receiver.example", "a@@example.org"),
            ("<begin>100</begin>", ""),
            ("</date_range>", "<end>86501</end></date_range>"),
            ("<adkim>s", "<adkim>strict"),
            ("<aspf>r", "<aspf>R"),
            ("<p>reject", "<p>deny"),
            ("<sp>none", "<sp>drop"),
            ("<pct>100", "<pct>101"),
            ("1:d:s", "1:d:d"),
            ("<row>", "<row extra='1'>"),
            ("</row>", "</record>"),
            ("192.0.2.1", "192.0.2.256"),
            ("192.0.2.1", "192.0.2.1/24"),
            ("192.0.2.1", "2001:db8::1%zone"),
            ("<count>3</count>", ""),
            ("</count>", "</count><count>1</count>"),
            ("<count>3", "<count><nested>3</nested>"),
            ("<disposition>none", "<disposition>None"),
            ("<dkim>pass", "<dkim>none"),
            ("<spf>fail", "<spf>softfail"),
            (
                "</policy_evaluated>",
                "<reason><type>unknown</type></reason></policy_evaluated>",
            ),
            (
                "<identifiers><header_from>example.org</header_from></identifiers>",
                "",
            ),
            ("<header_from>example.org", "<header_from>user@example.org"),
            ("<scope>mfrom", "<scope>mailfrom"),
            ("<spf><domain>other.example</domain><scope>mfrom</scope><result>pass</result></spf>", ""),
            ("<result>pass", "<result>invalid"),
            ("</auth_results>", "<count>1</count></auth_results>"),
            ("</record>", "<body>private</body></record>"),
        ] {
            let changed = xml.replace(from, to);
            assert_ne!(xml, changed);
            assert!(parse_report(changed.as_bytes()).is_err(), "{from}");
        }
        assert!(parse_report(report("").as_bytes()).is_err());
        assert!(parse_report(xml.repeat(2).as_bytes()).is_err());
        for end in 0..xml.len() {
            assert!(parse_report(&xml.as_bytes()[..end]).is_err());
        }
    }

    #[test]
    fn validates_epoch_seconds_and_duration() {
        let ranged = |begin: &str, end: &str| {
            let xml = report(RECORD)
                .replace("<begin>100", &format!("<begin>{begin}"))
                .replace("<end>86500", &format!("<end>{end}"));
            parse_report(xml.as_bytes())
        };
        assert!(ranged("0", &MAX_RANGE_SECONDS.to_string()).is_ok());
        for (begin, end) in [
            ("1", "1"),
            ("2", "1"),
            ("-1", "1"),
            ("+1", "2"),
            (" 1", "2"),
            ("1", "2.5"),
            ("0", "604801"),
            ("253402300799", "253402300800"),
            ("1", "18446744073709551616"),
        ] {
            assert_eq!(ranged(begin, end), Err(ParseError::InvalidDateRange));
        }
    }

    #[test]
    fn rejects_invalid_counts_and_cross_row_overflow() {
        let counted = |n: &str| RECORD.replace("<count>3", &format!("<count>{n}"));
        for n in [
            "0",
            "-1",
            "+1",
            "1.0",
            "1e3",
            " 1",
            "１",
            "18446744073709551616",
        ] {
            assert_eq!(
                parse_report(report(&counted(n)).as_bytes()),
                Err(ParseError::InvalidCount)
            );
        }
        let max = counted(&u64::MAX.to_string());
        assert_eq!(
            parse_report(report(&max).as_bytes()).map(|s| s.message_count),
            Ok(u64::MAX)
        );
        let next = counted("1")
            .replace("none", "reject")
            .replace("<dkim>pass", "<dkim>fail");
        assert_eq!(
            parse_report(report(&(max + &next)).as_bytes()),
            Err(ParseError::CountOverflow)
        );
    }

    #[test]
    fn exact_resource_limits_and_excessive_nesting() {
        let mut bytes = report(RECORD).into_bytes();
        bytes.resize(MAX_REPORT_BYTES, b' ');
        assert!(parse_report(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(parse_report(&bytes), Err(ParseError::TooLarge));

        let records = report(&RECORD.repeat(MAX_RECORDS));
        assert_eq!(
            parse_report(records.as_bytes()).map(|s| s.record_count),
            Ok(MAX_RECORDS)
        );
        let excess = report(&RECORD.repeat(MAX_RECORDS + 1));
        assert!(excess.len() <= MAX_REPORT_BYTES);
        assert_eq!(parse_report(excess.as_bytes()), Err(ParseError::TooLarge));

        let xml = report(RECORD);
        let long = "x".repeat(MAX_TEXT_BYTES);
        assert!(parse_report(xml.replace("Receiver", &long).as_bytes()).is_ok());
        assert_eq!(
            parse_report(xml.replace("Receiver", &(long + "x")).as_bytes()),
            Err(ParseError::TooLarge)
        );
        let deep = format!("{}x{}", "<row>".repeat(10_000), "</row>".repeat(10_000));
        assert!(parse_report(xml.replace("Receiver", &deep).as_bytes()).is_err());
    }

    #[test]
    fn private_values_never_reach_summary_or_diagnostics() {
        let xml = report(RECORD).replace(
            "</report_metadata>",
            "<error>private-message</error></report_metadata>",
        );
        let other = xml
            .replace("private", "different")
            .replace("192.0.2.1", "2001:db8::5")
            .replace("receiver.example", "another.example")
            .replace("example.org", "other.example");
        let parsed = parse_report(xml.as_bytes());
        assert!(parsed.is_ok());
        assert_eq!(parsed, parse_report(other.as_bytes()));
        let bad = parse_report(
            xml.replace("</feedback>", "<header>private</header></feedback>")
                .as_bytes(),
        );
        assert_eq!(bad, Err(ParseError::InvalidReport));
        let debug = format!("{parsed:?} {bad:?}");
        for marker in [
            "private",
            "192.0.2.1",
            "receiver.example",
            "example.org",
            "key1",
        ] {
            assert!(!debug.contains(marker));
        }
    }
}
