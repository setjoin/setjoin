//! Public Received trace contract. Each case supplies header bytes and an
//! independently worked delivery history. The input checksums cover only
//! length-prefixed messages, never a parser result.
use serde_json::{json, Value};
use setjoin_mail_security::received::{parse_trace, Identity};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

struct Examples {
    identity: Identity,
    inputs: HashSet<Vec<u8>>,
    digest: Sha256,
}

impl Examples {
    fn new() -> Self {
        Self {
            identity: Identity::from_config("mail.test", "internal.example"),
            inputs: HashSet::new(),
            digest: Sha256::new(),
        }
    }

    fn check(&mut self, message: impl AsRef<[u8]>, expected: impl Into<Option<Value>>) {
        let raw = message.as_ref();
        let number = self.inputs.len();
        assert!(self.inputs.insert(raw.to_vec()), "duplicate input {number}");
        self.digest.update((raw.len() as u32).to_be_bytes());
        self.digest.update(raw);
        let actual = parse_trace(raw, &self.identity).map(|json| {
            setjoin_http_wire::input::parse_json::<Value>(json.as_bytes())
                .expect("valid trace JSON")
        });
        assert_eq!(actual, expected.into(), "input {number}");
    }

    fn finish(self, count: usize, sha256: &str) {
        assert_eq!(self.inputs.len(), count);
        assert_eq!(format!("{:x}", self.digest.finalize()), sha256);
    }
}

fn trace(hops: &[Value], total: Option<i64>, slowest: Option<usize>) -> Value {
    json!({"direction":"inbound","hopCount":hops.len(),"totalTransitMs":total,
           "slowestHopIndex":slowest,"hops":hops})
}

fn single(hop: Value) -> Value {
    trace(&[hop], None, None)
}

fn unparsed(line: &str) -> Value {
    let mut hop = json!({"index":0,"timestamp":null,"delayMs":null,
        "tlsActive":false,"isOurInfra":false,"parseOk":false});
    if !line.is_empty() {
        hop["rawLine"] = json!(line);
    }
    hop
}

fn hop(index: usize, line: &str, from: &str, by: &str) -> Value {
    let mut value = unparsed(line);
    value["index"] = json!(index);
    value["parseOk"] = json!(true);
    if !from.is_empty() {
        value["fromHost"] = json!(from);
    }
    if !by.is_empty() {
        value["byHost"] = json!(by);
    }
    value
}

const BASE: &str = "Mon, 02 Jan 2006 15:04:05 +0000";
const UTC: &str = "2006-01-02T15:04:05Z";
const RELAY: &str = "from relay.example (mx.example [203.0.113.5]) by mailserver with ESMTPS id 1;";

#[derive(Clone, Copy)]
enum Date {
    // UTC instant and whole milliseconds relative to BASE.
    At(&'static str, i64),
    Missing,
    Outside,
}

fn relay(index: usize, date: &str, stamp: Option<&str>, delay: Option<i64>) -> Value {
    let raw = format!("{RELAY} {date}").replace("\r\n extra", " extra");
    json!({"index":index,"fromHost":"relay.example","byHost":"mailserver","withProtocol":"ESMTPS",
        "ip":"203.0.113.5","rdns":"mx.example","timestamp":stamp,"delayMs":delay,
        "tlsActive":true,"isOurInfra":true,"parseOk":true,"rawLine":raw.trim_end_matches([' ', '\t'])})
}

/// Each SMTP relay prepends its field (RFC 5321 §4.4). Exercise the same date
/// on either side of a known instant. Negative delays reveal clock skew, so
/// retain them on the hop but only sum positive delays in totalTransitMs.
#[test]
fn dates_in_both_hop_orders() {
    use Date::{At, Missing, Outside};
    const SAME: Date = At(UTC, 0);
    let dates = [
        // Calendar forms, short years and numeric zones.
        ("Mon, 02 Jan 2006 15:04:05 +0000", SAME),
        (
            "Mon, 2 Jan 2006 15:04:05 -0700",
            At("2006-01-02T22:04:05Z", 25_200_000),
        ),
        (
            "2 Jan 2006 15:04:05 +0100",
            At("2006-01-02T14:04:05Z", -3_600_000),
        ),
        ("02 Jan 06 15:04 +0000", At("2006-01-02T15:04:00Z", -5_000)),
        (
            "02 Jan 69 15:04 +0000",
            At("1969-01-02T15:04:00Z", -1_167_609_605_000),
        ),
        (
            "02 Jan 68 15:04 -0000",
            At("2068-01-02T15:04:00Z", 1_956_527_995_000),
        ),
        (
            "Tue, 3 Jan 06 15:04:05 +0000",
            At("2006-01-03T15:04:05Z", 86_400_000),
        ),
        (
            "Mon, 02 Jan 2006 15:04 +0000",
            At("2006-01-02T15:04:00Z", -5_000),
        ),
        // Zone names leave wall time at UTC. Numeric offsets take precedence.
        ("Mon, 02 Jan 2006 15:04:05 GMT", SAME),
        ("Mon, 02 Jan 2006 15:04:05 UT", SAME),
        ("Mon, 02 Jan 2006 15:04:05 UTC", SAME),
        ("Mon, 02 Jan 2006 15:04:05 EST", SAME),
        ("Mon, 02 Jan 2006 15:04:05 PST", SAME),
        (
            "Thu, 20 Nov 1997 09:55:06 MDT (This comment)",
            At("1997-11-20T09:55:06Z", -256_194_539_000),
        ),
        (
            "Thu, 20 Nov 1997 09:55:06 MDT (MDT)",
            At("1997-11-20T09:55:06Z", -256_194_539_000),
        ),
        (
            "Thu, 20 Nov 1997 09:55:06 MDT",
            At("1997-11-20T09:55:06Z", -256_194_539_000),
        ),
        (
            "Thu, 20 Nov 1997 09:55:06 -0600 (CST)",
            At("1997-11-20T15:55:06Z", -256_172_939_000),
        ),
        ("Thu, 20 Nov 1997 09:55:06 -0600 (CST", Missing),
        (
            "Thu, 20 Nov 1997 09:55:06 -0600 (a (b) c)",
            At("1997-11-20T15:55:06Z", -256_172_939_000),
        ),
        ("Mon, 02 Jan 2006 15:04:05 +0000 (UTC) trailing", SAME),
        // Fractional seconds and the edge of the supported offset range.
        (
            "Mon, 02 Jan 2006 15:04:05.123 +0000",
            At("2006-01-02T15:04:05.123Z", 123),
        ),
        (
            "Mon, 02 Jan 2006 15:04:05,5 +0000",
            At("2006-01-02T15:04:05.5Z", 500),
        ),
        (
            "Mon, 02 Jan 2006 15:04:05.123456789123 +0000",
            At("2006-01-02T15:04:05.123456789Z", 123),
        ),
        (
            "Mon, 02 Jan 2006 15:04:05 +2400",
            At("2006-01-01T15:04:05Z", -86_400_000),
        ),
        ("Mon, 02 Jan 2006 15:04:05 +2500", Missing),
        (
            "Mon, 02 Jan 2006 15:04:05 +0060",
            At("2006-01-02T14:04:05Z", -3_600_000),
        ),
        ("Mon, 02 Jan 2006 15:04:05 +0061", Missing),
        ("Mon, 02 Jan 2006 15:04:05 +01:00", Missing),
        // Invalid wall clocks, dates, month and weekday spellings.
        ("Mon, 02 Jan 2006 24:04:05 +0000", Missing),
        (
            "Mon, 02 Jan 2006 23:59:59 +0000",
            At("2006-01-02T23:59:59Z", 32_154_000),
        ),
        ("Mon, 02 Jan 2006 15:60:05 +0000", Missing),
        ("Mon, 02 Jan 2006 15:04:60 +0000", Missing),
        ("Mon, 30 Feb 2006 15:04:05 +0000", Missing),
        (
            "Mon, 29 Feb 2008 15:04:05 +0000",
            At("2008-02-29T15:04:05Z", 68_083_200_000),
        ),
        ("Mon, 29 Feb 2100 15:04:05 +0000", Missing),
        ("Mon, 31 Apr 2006 15:04:05 +0000", Missing),
        ("Mon, 00 Jan 2006 15:04:05 +0000", Missing),
        ("Mon, 32 Jan 2006 15:04:05 +0000", Missing),
        ("monday, 02 Jan 2006 15:04:05 +0000", Missing),
        ("MON, 02 JAN 2006 15:04:05 +0000", SAME),
        ("mon, 02 jan 2006 15:04:05 +0000", SAME),
        ("Xyz, 02 Jan 2006 15:04:05 +0000", Missing),
        ("Mon 02 Jan 2006 15:04:05 +0000", Missing),
        ("Mon,02 Jan 2006 15:04:05 +0000", Missing),
        ("Mon,  02   Jan   2006   15:04:05   +0000", SAME),
        ("Mon, 02 January 2006 15:04:05 +0000", Missing),
        ("Mon, 02 Foo 2006 15:04:05 +0000", Missing),
        ("Mon, 02 Jan 20066 15:04:05 +0000", Missing),
        ("Mon, 02 Jan 206 15:04:05 +0000", Missing),
        (
            "Mon, 02 Jan 2006 5:04:05 +0000",
            At("2006-01-02T05:04:05Z", -36_000_000),
        ),
        ("Mon, 02 Jan 2006 15:4:05 +0000", Missing),
        ("Mon, 02 Jan 2006 15:04:5 +0000", Missing),
        // The delay saturates at the whole-millisecond limit of signed 64-bit nanoseconds.
        (
            "Mon, 02 Jan 0001 00:00:00 +0000",
            At("0001-01-02T00:00:00Z", -9_223_372_036_854),
        ),
        (
            "Mon, 02 Jan 0000 00:00:00 +0000",
            At("0000-01-02T00:00:00Z", -9_223_372_036_854),
        ),
        (
            "Mon, 02 Jan 0000 00:00:00 +0100",
            At("0000-01-01T23:00:00Z", -9_223_372_036_854),
        ),
        ("Mon, 31 Dec 9999 23:59:59 -0100", Outside),
        (
            "Mon, 31 Dec 9999 23:59:59 +0000",
            At("9999-12-31T23:59:59Z", 9_223_372_036_854),
        ),
        (
            "Mon, 02 Jan 9999 23:59:59 +2400",
            At("9999-01-01T23:59:59Z", 9_223_372_036_854),
        ),
        ("Mon, 01 Jan 0000 00:00:00 +2400", Outside),
        // Empty and malformed timestamps leave the relay itself visible.
        ("", Missing),
        (" ", Missing),
        ("not a date", Missing),
        (";", Missing),
        ("Mon, 02 Jan 2006 15:04:05 +0000;extra", SAME),
        ("\tMon, 02 Jan 2006 15:04:05 +0000\t", SAME),
        // Abbreviations and missing zones.
        ("Mon, 02 Jan 2006 15:04:05 GMT+2", SAME),
        ("Mon, 02 Jan 2006 15:04:05 GMT-5", SAME),
        ("Mon, 02 Jan 2006 15:04:05 GMT+24", Missing),
        ("Mon, 02 Jan 2006 15:04:05 GMT+x", Missing),
        ("Mon, 02 Jan 2006 15:04:05 ChST", SAME),
        ("Mon, 02 Jan 2006 15:04:05 MeST", SAME),
        ("Mon, 02 Jan 2006 15:04:05 WITA", SAME),
        ("Mon, 02 Jan 2006 15:04:05 ABCDT", SAME),
        ("Mon, 02 Jan 2006 15:04:05 ABCD", Missing),
        ("Mon, 02 Jan 2006 15:04:05 AB", Missing),
        ("Mon, 02 Jan 2006 15:04:05 abc", Missing),
        ("Mon, 02 Jan 2006 15:04:05 UTCX", Missing),
        ("Mon, 02 Jan 2006 15:04:05 Z", Missing),
        ("Mon, 02 Jan 2006 15:04:05", Missing),
        ("Mon, 02 Jan 2006 15:04", Missing),
        // Padding, comments and folded fields.
        ("Mon, 02 Jan 2006 15:04:05 +0000 +0100", SAME),
        ("Mon, 02 Jan 2006 15:04:05 -0000", SAME),
        // The short zero-offset zone denotes UTC as well.
        ("Mon, 02 Jan 2006 15:04:05 +00", SAME),
        ("Mon, 02 Jan 2006 15:04:05 \u{a0}+0000", Missing),
        ("\u{a0}Mon, 02 Jan 2006 15:04:05 +0000", SAME),
        ("Mon, 02 Jan 2006 15:04:05 +0000\u{2003}", SAME),
        ("Mon, +1 Jan 2006 15:04:05 +0000", Missing),
        ("Mon, 02 Jan +6 15:04:05 +0000", Missing),
        ("Mon, 02 Jan -1 15:04:05 +0000", Missing),
        ("Mon, 02 Jan +1 15:04:05 +0000", Missing),
        ("Mon, 02 Jan 2006 15:04:05 +0000 (", Missing),
        ("Mon, 02 Jan 2006 15:04:05 +0000 \\(", SAME),
        ("Mon, 02 Jan 2006 15:04:05 T", Missing),
        ("Tue, 02 Jan 2006 15:04:05 EDT", SAME),
        ("Tue, 02 Jan 2006 15:04:05 CEST", SAME),
        ("Tue, 02 Jan 2006 15:04:05 CET (comment)", SAME),
        ("Tue, 02 Jan 2006 15:04:05 +0000(x)", SAME),
        (
            "Mon, 02 Jan 2006 15:04:05.1 +0100",
            At("2006-01-02T14:04:05.1Z", -3_599_900),
        ),
        (
            "Mon, 02 Jan 2006 15:04:05.999999999 -0100",
            At("2006-01-02T16:04:05.999999999Z", 3_600_999),
        ),
        ("Mon, 02 Jan 2006 15:04:05. +0000", Missing),
        ("Mon, 02 Jan 2006 15:04:05 +0000 T", SAME),
        ("T", Missing),
        ("TT", Missing),
        ("Mon, 02 Jan 2006 15:04:05 AEST", SAME),
        ("Mon, 02 Jan 2006 15:04:05 +0000\r\n extra", SAME),
        ("Mon, 02 Jan 2006 15:04:05 +0000 (c\\)", Missing),
    ];
    let mut cases = Examples::new();
    for (date, expected) in dates {
        let newest = format!(
            "Received: {RELAY} {date}\r\nReceived: {RELAY} {BASE}\r\nSubject: x\r\n\r\nbody"
        );
        let oldest = format!("Received: {RELAY} {BASE}\r\nReceived: {RELAY} {date}\r\n\r\nbody");
        let (stamp, delta) = match expected {
            At(stamp, delta) => (Some(stamp), Some(delta)),
            Missing => (None, None),
            Outside => {
                cases.check(newest, None);
                cases.check(oldest, None);
                continue;
            }
        };
        let slowest = delta.map(|_| 1);
        cases.check(
            newest,
            trace(
                &[
                    relay(0, BASE, Some(UTC), None),
                    relay(1, date, stamp, delta),
                ],
                delta.filter(|d| *d > 0),
                slowest,
            ),
        );
        let reverse = delta.map(|d| -d);
        cases.check(
            oldest,
            trace(
                &[
                    relay(0, date, stamp, None),
                    relay(1, BASE, Some(UTC), reverse),
                ],
                reverse.filter(|d| *d > 0),
                slowest,
            ),
        );
    }
    cases.finish(
        212,
        "7d1b4d8b215fd02458a549738c55f289809b846b8ddd3feee0602c620de4ff20",
    );
}

#[test]
fn malformed_numeric_zones_do_not_create_transit_times() {
    let mut cases = Examples::new();
    for zone in ["+01", "-23", "+001", "+01300", "-01000 (local)"] {
        let date = format!("Mon, 02 Jan 2006 15:04:05 {zone}");
        cases.check(
            format!("Received: {RELAY} {date}\r\nReceived: {RELAY} {BASE}\r\n\r\n"),
            trace(
                &[relay(0, BASE, Some(UTC), None), relay(1, &date, None, None)],
                None,
                None,
            ),
        );
    }
}

#[test]
fn received_zone_ends_before_trailing_comments() {
    let mut cases = Examples::new();
    for (zone, stamp) in [
        ("UTC (unfinished", None),
        ("UTC (local) (unfinished", None),
        ("UTC (clock +0100)", Some(UTC)),
        ("GMT (UTC-0500)", Some(UTC)),
        ("+00 (UTC)", Some(UTC)),
    ] {
        let date = format!("Mon, 02 Jan 2006 15:04:05 {zone}");
        cases.check(
            format!("Received: {RELAY} {date}\r\n\r\n"),
            single(relay(0, &date, stamp, None)),
        );
    }
}

#[test]
fn field_boundaries_unfolding_and_invalid_octets() {
    let mut cases = Examples::new();
    let empty = || trace(&[], None, None);
    let ab = || single(hop(0, "from a by b", "a", "b"));
    cases.check("", empty());
    cases.check("\r\n", empty());
    cases.check("\n", empty());
    cases.check("Received: from a by b\n", ab());
    cases.check("Received: from a by b", ab());
    cases.check("Received:\r\n\r\n", single(unparsed("")));
    cases.check("Received:\r\n x\r\n\r\n", single(unparsed("x")));
    cases.check(" Received: from a by b\r\n\r\n", empty());
    cases.check("\tReceived: from a by b\r\n\r\n", empty());
    cases.check("garbage line\r\nReceived: from a by b\r\n\r\n", empty());
    cases.check(
        "Subject: x\r\ngarbage line\r\nReceived: from a by b\r\n\r\n",
        empty(),
    );
    // A broken field ends the header. Hops before it remain usable.
    let line = format!("from a.example by b.example; {BASE}");
    let mut first = hop(0, &line, "a.example", "b.example");
    first["timestamp"] = json!(UTC);
    cases.check(
        format!("Subject: x\r\nReceived: {line}\r\ngarbage\r\nReceived: from c by d\r\n\r\n"),
        single(first),
    );
    let mut folded = hop(0, "from a by b continued with more", "a", "b");
    folded["withProtocol"] = json!("more");
    cases.check(
        "Received: from a by b\r\n  continued with\r\n\tmore\r\n\r\n",
        single(folded),
    );
    cases.check(
        "Received: from a by b\r\n   \r\n  tail\r\n\r\n",
        single(hop(0, "from a by b  tail", "a", "b")),
    );
    cases.check(
        "Received: from a by b\r\n \r\nSubject: s\r\n\r\n",
        single(hop(0, "from a by b ", "a", "b")),
    );
    cases.check(
        "received: from a by b\r\nRECEIVED: from c by d\r\nRecEiVeD: from e by f\r\n\r\n",
        trace(
            &[
                hop(0, "from e by f", "e", "f"),
                hop(1, "from c by d", "c", "d"),
                hop(2, "from a by b", "a", "b"),
            ],
            None,
            None,
        ),
    );
    cases.check(
        "Received : from a by b\r\nReceived: from c by d\r\n\r\n",
        single(hop(0, "from c by d", "c", "d")),
    );
    cases.check(
        b"Received: from a by b\x01\r\nReceived: from c by d\r\n\r\n",
        empty(),
    );
    cases.check(b"Subject: x\r\nReceived: from a by b\x7f\r\n\r\n", empty());
    cases.check(b"Received: from a by b \xff\xfe\r\n\r\n", None);
    cases.check(
        "Received: from é.example by b\r\n\r\n",
        single(hop(0, "from é.example by b", "", "b")),
    );
    cases.check("Received: from a by b\rX\r\n\r\n", empty());
    cases.check("Received: from a by b\r\r\n\r\n", empty());
    cases.check("Received: from a by b\n\nbody: not header\n", ab());
    cases.check(":x\r\nReceived: from a by b\r\n\r\n", empty());
    cases.check("Re ceived: from a by b\r\n\r\n", empty());
    cases.check(
        "Received: from a by b\r\n:y\r\nReceived: from c by d\r\n\r\n",
        ab(),
    );
    cases.finish(
        27,
        "76c94608c9943a4e6b8e9c1dc78292590769cd833d964e12126591ac3f414cc8",
    );
}

#[test]
fn bounded_lines_and_the_newest_hundred_hops() {
    let mut cases = Examples::new();
    let long = "a".repeat(5000);
    cases.check(
        format!("Received: {long}\r\n\r\n"),
        single(unparsed(&"a".repeat(4096))),
    );
    cases.check(
        format!("Received: from {long} by b\r\n\r\n"),
        single(hop(
            0,
            &format!("from {}", "a".repeat(4091)),
            &"a".repeat(253),
            "",
        )),
    );
    cases.check(
        format!("Received: from a by b; {long}\r\n\r\n"),
        single(hop(
            0,
            &format!("from a by b; {}", "a".repeat(4083)),
            "a",
            "b",
        )),
    );

    let mut message = String::new();
    let mut hops = Vec::new();
    for n in 0..105 {
        let letter = char::from(b'a' + n % 26);
        let host = format!("h{letter}.example");
        let seconds = n % 60;
        let line = format!("from {host} by mailserver; Mon, 02 Jan 2006 15:04:{seconds:02} +0000");
        message.push_str(&format!("Received: {line}\r\n"));
        if n < 100 {
            let index = 99 - n;
            // Reverse times have one positive jump, from :00 back to :59.
            let delay = match index {
                0 => None,
                40 => Some(59_000),
                _ => Some(-1_000),
            };
            hops.push(json!({"index":index,"fromHost":host,"byHost":"mailserver",
                "timestamp":format!("2006-01-02T15:04:{seconds:02}Z"),"delayMs":delay,
                "tlsActive":false,"isOurInfra":true,"parseOk":true,"rawLine":line}));
        }
    }
    hops.reverse();
    let mut expected = trace(&hops, Some(59_000), Some(40));
    expected["truncated"] = json!(true);
    cases.check(message, expected);
    cases.finish(
        4,
        "21040a342f7043d1a34e86163475e8dd6249786b420338da3941604d328e412d",
    );
}

#[test]
fn relay_identity_protocol_hints_and_raw_lines() {
    let mut cases = Examples::new();
    let latest = format!("from a (rdns.example [10.0.0.1]) by mailserver with ESMTPS; {BASE}");
    let first =
        "from b (c.example [2001:db8::1]) by Mail.Test with SMTP; Mon, 02 Jan 2006 15:04:06 +0000";
    cases.check(
        format!("Received: {latest}\r\nReceived: {first}\r\n\r\n"),
        trace(
            &[
                json!({"index":0,"fromHost":"b","byHost":"mail.test","withProtocol":"SMTP",
            "ip":"2001:db8::1","rdns":"c.example","timestamp":"2006-01-02T15:04:06Z","delayMs":null,
            "tlsActive":false,"isOurInfra":true,"parseOk":true,"rawLine":first}),
                json!({"index":1,"fromHost":"a","byHost":"mailserver","withProtocol":"ESMTPS",
            "ip":"10.0.0.1","rdns":"rdns.example","timestamp":UTC,"delayMs":-1000,
            "tlsActive":true,"isOurInfra":true,"parseOk":true,"rawLine":latest}),
            ],
            None,
            Some(1),
        ),
    );

    // A foreign relay breaks the contiguous run of local receivers, even if
    // earlier hops claim to have been handled by local servers.
    let mut local = hop(3, "from a by mailserver", "a", "mailserver");
    local["isOurInfra"] = json!(true);
    cases.check("Received: from a by mailserver\r\nReceived: from b by evil.example\r\nReceived: from c by mailserver\r\nReceived: from d by MAIL.TEST\r\n\r\n",
        trace(&[
            hop(0, "from d by MAIL.TEST", "d", "mail.test"),
            hop(1, "from c by mailserver", "c", "mailserver"),
            hop(2, "from b by evil.example", "b", "evil.example"),
            local
        ],None,None));

    for (line, from, by, protocol, tls) in [
        (
            "FROM A.EXAMPLE BY B.EXAMPLE WITH ESMTP",
            "a.example",
            "b.example",
            "ESMTP",
            false,
        ),
        (
            "from a.example with tls1.3 by b",
            "a.example",
            "b",
            "tls1",
            true,
        ),
        ("from a by b with esmtps", "a", "b", "esmtps", true),
        ("from a by b with SMTP/TLS", "a", "b", "SMTP/TLS", true),
        ("from a by b with ESMTP(S)", "a", "b", "ESMTP(S)", false),
    ] {
        let mut value = hop(0, line, from, by);
        value["withProtocol"] = json!(protocol);
        value["tlsActive"] = json!(tls);
        cases.check(format!("Received: {line}\r\n\r\n"), single(value));
    }

    let line = format!("by b.example with local; {BASE}");
    let mut value = hop(0, &line, "", "b.example");
    value["withProtocol"] = json!("local");
    value["timestamp"] = json!(UTC);
    cases.check(format!("Received: {line}\r\n\r\n"), single(value));
    for (line, rdns) in [
        ("from x (y z) by b", "y"),
        ("from x (y.example z) by b", "y.example"),
        ("from x (y.example\tz) by b", "y.example"),
    ] {
        let mut value = hop(0, line, "x", "b");
        value["rdns"] = json!(rdns);
        cases.check(format!("Received: {line}\r\n\r\n"), single(value));
    }
    for (line, from, ip) in [
        ("[1.2.3.4] [::1] [zz] [abc.def] by b", "", "1.2.3.4"),
        ("from a by b [2001:db8::1]", "a", "2001:db8::1"),
    ] {
        let mut value = hop(0, line, from, "b");
        value["ip"] = json!(ip);
        cases.check(format!("Received: {line}\r\n\r\n"), single(value));
    }

    // Unicode lookalikes are raw text, not ASCII host or protocol names.
    let line = "from ſ.example by K.example with EſMTP";
    cases.check(format!("Received: {line}\r\n\r\n"), single(unparsed(line)));
    cases.check(
        "Received: afrom a by b\r\n\r\n",
        single(hop(0, "afrom a by b", "", "b")),
    );
    cases.check("Received: _from a\r\n\r\n", single(unparsed("_from a")));
    cases.check(
        "Received: from a.b-c_d by e\r\n\r\n",
        single(hop(0, "from a.b-c_d by e", "a.b-c_d", "e")),
    );
    cases.check(
        "Received: from a<b>&c by d\r\n\r\n",
        single(hop(0, "from a<b>&c by d", "a", "d")),
    );
    cases.check(
        b"Received: from a by b; \"q\" \\ \x08 \t\r\n\r\n",
        trace(&[], None, None),
    );
    let line = "from a by b; \u{2028} \u{2029} <x> &";
    cases.check(
        format!("Received: {line}\r\n\r\n"),
        single(hop(0, line, "a", "b")),
    );
    cases.check(b"Subject: \xff\r\n\r\n", trace(&[], None, None));
    cases.check(
        "Received: from a by b\r\nX-Other: \u{2028}\r\n\r\n",
        single(hop(0, "from a by b", "a", "b")),
    );
    cases.finish(
        22,
        "4a3fbe4cb1ac5d5cd9630db8028abc5d3f699a38efe3085a70de53bd74c01d6f",
    );
}

#[test]
fn relay_keywords_must_be_outside_comments_and_quoted_values() {
    let mut cases = Examples::new();
    let line = format!(
        "from a (mx.example [203.0.113.5] (by mailserver with ESMTPS)) by b with SMTP; {BASE}"
    );
    let mut expected = hop(0, &line, "a", "b");
    expected["rdns"] = json!("mx.example");
    expected["ip"] = json!("203.0.113.5");
    expected["withProtocol"] = json!("SMTP");
    expected["timestamp"] = json!(UTC);
    cases.check(format!("Received: {line}\r\n\r\n"), single(expected));

    for line in [
        r#"by b for <"from a with ESMTPS"@example.test>"#,
        "by b (from a with ESMTPS)",
        "by b (unfinished from a with ESMTPS",
    ] {
        cases.check(
            format!("Received: {line}\r\n\r\n"),
            single(hop(0, line, "", "b")),
        );
    }

    let line = "from a by b with SMTP(TLS)";
    let mut expected = hop(0, line, "a", "b");
    expected["withProtocol"] = json!("SMTP(TLS)");
    cases.check(format!("Received: {line}\r\n\r\n"), single(expected));
}

#[test]
fn relay_ip_ignores_quoted_text_recipient_literals_and_invalid_addresses() {
    let mut cases = Examples::new();
    for line in [
        r#"by b id "[192.0.2.1]""#,
        r#"by b for <"team\"[192.0.2.1]"@example.test>"#,
        "by b for <ops@[192.0.2.1]>",
        "by b for ops@[192.0.2.1]",
        "by b [abc.def] [300.0.0.1] [IPv6:192.0.2.1]",
    ] {
        cases.check(
            format!("Received: {line}\r\n\r\n"),
            single(hop(0, line, "", "b")),
        );
    }

    for (line, ip) in [
        (r#"by b id "a\"[192.0.2.1]" ([203.0.113.5])"#, "203.0.113.5"),
        ("by b [abc.def] (relay ([iPv6:2001:db8::1]))", "2001:db8::1"),
    ] {
        let mut expected = hop(0, line, "", "b");
        expected["ip"] = json!(ip);
        cases.check(format!("Received: {line}\r\n\r\n"), single(expected));
    }
}

#[test]
fn received_date_separator_ignores_embedded_semicolons() {
    let mut cases = Examples::new();
    for body in [
        r"from a (relay(nested) \); details) by b",
        r#"from a by b for <"team\";ops"@example.test>"#,
        "from a by b for <ops@[tag:part;two]>",
    ] {
        let line = format!("{body}; {BASE} (UTC; local clock)");
        let mut expected = hop(0, &line, "a", "b");
        expected["timestamp"] = json!(UTC);
        cases.check(format!("Received: {line}\r\n\r\n"), single(expected));
    }
    let line = format!("from a by b (unfinished; {BASE}");
    cases.check(
        format!("Received: {line}\r\n\r\n"),
        single(hop(0, &line, "a", "b")),
    );
}

#[test]
fn line_limit_keeps_whole_utf8_scalars() {
    let prefix = "x".repeat(4095);
    let message = format!("Received: {prefix}é\r\n\r\n");
    let parsed = parse_trace(message.as_bytes(), &Identity::default()).expect("valid UTF-8");
    assert_eq!(
        serde_json::from_str::<Value>(&parsed).unwrap(),
        single(unparsed(&prefix))
    );
}

#[test]
fn malformed_text_in_one_hop_invalidates_the_complete_trace() {
    let identity = Identity::from_config("mail.test", "internal.example");
    for raw in [
        &b"Received: from a by b\r\nReceived: from c by d \xe2\x82\r\n\r\n"[..],
        b"Received: from c by d\r\n \xff\r\nReceived: from a by b\r\n\r\n",
    ] {
        assert_eq!(parse_trace(raw, &identity), None);
    }
}
