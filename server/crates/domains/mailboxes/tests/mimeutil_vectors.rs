//! Input-only MIME examples at the public mailbox import boundary.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_mailboxes::mimeutil::{self, Address};

fn corpus() -> Value {
    serde_json::from_str(include_str!("vectors/corpus.json")).unwrap()
}
fn raw(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}
fn mailbox(name: &str, email: &str) -> Address {
    Address {
        name: name.as_bytes().to_vec(),
        address: email.as_bytes().to_vec(),
    }
}
fn json_addresses(expected: &[Address]) -> Value {
    let text = |field: &[u8]| std::str::from_utf8(field).unwrap().to_owned();
    Value::Array(
        expected
            .iter()
            .map(|a| {
                let mut entry = json!({"email":text(&a.address)});
                if !a.name.is_empty() {
                    entry["name"] = json!(text(&a.name));
                }
                entry
            })
            .collect(),
    )
}

fn destinations(input: &str) -> Result<Vec<Address>, ()> {
    let bare = |email: &str| mailbox("", email);
    let named = |name: &str| mailbox(name, "a@b.co");
    Ok(match input {
        // Simple mailboxes, domain literals, quoted locals, SMTPUTF8.
        "a@b.co" | "a@b" | "a.b@c.d" | "a@[1.2.3.4]" | "a@[::1]" | "'a'@b.co" | "a+tag@b.co"
        | "a%b@c.d" | "a@b.c-d" | "a@-b.co" | "ÿ@b.co" | "a@ÿb.co" => vec![bare(input)],
        "\"a..b\"@c.d" => vec![bare("a..b@c.d")],
        " a@b.co " | "<a@b.co>" | "(lead) a@b.co" | "a@b.co," | ",a@b.co" | "<a@b.co>(c)"
        | "a@b.co\t" | "a@b.co   " | "\"\" <a@b.co>" | "<a@b.co>, " => vec![named("")],
        "Name <a@b.co>" | "a@b.co (=?UTF-8?Q?Name?=)" => vec![named("Name")],
        "\"Quoted Name\" <a@b.co>" => vec![named("Quoted Name")],
        "a@b.co (comment)" => vec![named("comment")],
        "a@b.co (nested (comment))" => vec![named("nested (comment)")],
        "a b <c@d.co>" | "a\tb <c@d.co>" => vec![mailbox("a b", "c@d.co")],
        "=?UTF-8?Q?A?= <a@b.co>" => vec![named("A")],
        "=?UTF-8?Q?A?= =?UTF-8?Q?B?= <a@b.co>" => vec![named("AB")],
        "=?UTF-8?Q?A?= B <a@b.co>" | "A =?UTF-8?Q?B?= <a@b.co>" => vec![named("A B")],
        "\"a\\\"b\" <a@b.co>" => vec![named("a\"b")],
        "\"a\\\\b\" <a@b.co>" => vec![named("a\\b")],
        "Zoë <zoe@exämple.com>" => vec![mailbox("Zoë", "zoe@exämple.com")],
        "名前 <a@b.co>" => vec![named("名前")],
        "Hello World <a@b.co>" | "Hello  World  <a@b.co>" => vec![named("Hello World")],
        "x@y.z (a) (b)" => vec![mailbox("a", "x@y.z")],
        "x@y.z ()" => vec![bare("x@y.z")],
        "=?UTF-8?B?4pyT?= <a@b.co>" => vec![named("✓")],
        "=?ISO-8859-1?Q?=E9?= <a@b.co>" => vec![named("é")],
        "\"ÿ\" <a@b.co>" => vec![named("ÿ")],
        "Nÿe <a@b.co>" => vec![named("Nÿe")],
        // Lists and groups preserve order, and quoted commas stay inside names.
        "group:;" => vec![],
        "a@b.co, c@d.co" | "a@b.co,c@d.co" | "group: a@b.co, c@d.co;" | "a@b.co , , c@d.co" => {
            vec![named(""), bare("c@d.co")]
        }
        "A <a@b.co>, B <c@d.co>" => vec![named("A"), mailbox("B", "c@d.co")],
        "john@example.com, \"Smith, Anna\" <anna@example.org>, bob@x.y (Bob)" => vec![
            bare("john@example.com"),
            mailbox("Smith, Anna", "anna@example.org"),
            mailbox("Bob", "bob@x.y"),
        ],
        "a@b.co, group: c@d.co;, e@f.co" => vec![named(""), bare("c@d.co"), bare("e@f.co")],
        "Mary Smith <mary@x.test>, jdoe@example.org, Who? <one@y.test>" => vec![
            mailbox("Mary Smith", "mary@x.test"),
            bare("jdoe@example.org"),
            mailbox("Who?", "one@y.test"),
        ],
        // Malformed specs, incomplete groups, routes and unsupported encoded words.
        ""
        | "group: a@b.co"
        | "@b.co"
        | "a@"
        | "a"
        | "a b"
        | ".a@b.co"
        | "a.@b.co"
        | "a..b@c.d"
        | "a@b..co"
        | "a@[1.2.3]"
        | "a@[1.2.3.4"
        | "=?bogus?Q?A?= <a@b.co>"
        | "=?bogus?Q?A?= B <a@b.co>"
        | "a@b.co (=?bogus?Q?Name?=)"
        | "a@b.co (unclosed"
        | "Name <a@b.co"
        | "Name a@b.co>"
        | "<>"
        | "<a@b.co> trailing"
        | "a@b.co a@b.co"
        | "a@b.co;"
        | "\"unclosed <a@b.co>"
        | ",,"
        | " , "
        | "Hello, World <a@b.co>"
        | "a@b.co(c)d"
        | "\\a@b.co"
        | "<@route:a@b.co>"
        | "<@a,@b:c@d.co>"
        | "a;b@c.d"
        | "g1: a@b.co; g2: c@d.co;"
        | "=?UTF-8?Q?=?= <a@b.co>"
        | "=?us-ascii?Q?=E9?= <a@b.co>"
        | "\"\" a@b.co"
        | "\"\"@b.co"
        | "A <a@b.co>,\r\n B <c@d.co>" => return Err(()),
        _ => panic!("unclassified address {input:?}"),
    })
}

#[test]
fn mailbox_address_lists_and_single_authors() {
    let inputs = corpus();
    let inputs = inputs["addresses"].as_array().unwrap();
    assert_eq!(inputs.len(), 92);
    for encoded in inputs {
        let input = String::from_utf8(raw(encoded)).unwrap();
        let expected = destinations(&input);
        let bytes = input.as_bytes();
        assert_eq!(
            mimeutil::parse_address_list_raw(bytes),
            expected,
            "list {input:?}"
        );
        let single = match expected.as_deref() {
            Ok([a]) if !matches!(input.as_str(), "a@b.co," | ",a@b.co" | "<a@b.co>, ") => {
                Ok(a.clone())
            }
            _ => Err(()),
        };
        assert_eq!(mimeutil::parse_address(bytes), single, "single {input:?}");
        let from = single.map(|a| (a.name, a.address)).unwrap_or_default();
        assert_eq!(mimeutil::parse_from(bytes), from, "author {input:?}");
        let actual: Value = serde_json::from_str(&mimeutil::parse_address_list(bytes)).unwrap();
        assert_eq!(
            actual,
            json_addresses(expected.as_deref().unwrap_or_default()),
            "recipients {input:?}"
        );
        // Envelope extraction isolates the first bracketed path even in
        // syntax the RFC 5322 mailbox parser would refuse.
        let path = match input.as_str() {
            "Name a@b.co>" => "Name a@b.co",
            "<>" => "",
            "<@route:a@b.co>" => "@route:a@b.co",
            "<@a,@b:c@d.co>" => "@a,@b:c@d.co",
            s => s
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
                .map_or(s.trim(), |(addr, _)| addr),
        };
        assert_eq!(
            mimeutil::extract_addr(bytes),
            path.as_bytes(),
            "envelope {input:?}"
        );
    }
}

#[test]
fn invalid_metadata_never_fabricates_a_recipient_or_a_replacement_character() {
    for input in [
        b"a@b.co, ???, c@d.co".as_slice(),
        b"\xff <a@b.co>",
        b"a@b.co (\xf0\x80)",
        b"\"a\0b\" <a@b.co>",
        b"=?utf-8?B?/w==?= <a@b.co>",
        b"=?utf-8?Q?=00?= <a@b.co>",
    ] {
        assert!(mimeutil::parse_address(input).is_err(), "{input:?}");
        assert!(
            mimeutil::parse_address_list_raw(input).is_err(),
            "{input:?}"
        );
        assert_eq!(mimeutil::parse_address_list(input), "[]", "{input:?}");
        assert_eq!(mimeutil::parse_from(input), (vec![], vec![]), "{input:?}");
    }
    let raw = br#""A <b> & c" <a@b.co>"#;
    assert!(mimeutil::parse_address_list(raw).contains("A <b> & c"));
}

#[test]
fn field_names_are_ascii_only_and_opaque_octets_are_not_case_folded() {
    let message = "ſubject: wrong\r\nKey: wrong\r\nSUBJECT: real\r\nKey: right\r\n\r\ncontent";
    assert_eq!(
        mimeutil::extract_header(message.as_bytes(), "subject"),
        b"real"
    );
    assert_eq!(
        mimeutil::extract_header(message.as_bytes(), "Key"),
        b"right"
    );
    assert_eq!(mimeutil::to_lower("AKİ".as_bytes()), "aKİ".as_bytes());
    assert_eq!(mimeutil::to_lower(b"A\xff"), b"a\xff");
}

#[test]
fn import_dates_require_a_consistent_utc_http_date() {
    // Seconds for 1994-11-06T08:49:37Z and the last second of leap day 2024.
    let mut seen = 0;
    for input in corpus()["messages"].as_array().unwrap() {
        let name = input["name"].as_str().unwrap();
        if !name.starts_with("date-") {
            continue;
        }
        let expected = match name {
            "date-rfc850" | "date-ansic" => Some((784_111_777, 0)),
            "date-leap" => Some((1_709_251_199, 0)),
            "date-rfc850-est"
            | "date-rfc850-gmt-offset"
            | "date-ansic-frac"
            | "date-http-frac"
            | "date-rfc2822"
            | "date-bad-day"
            | "date-one-digit-hour"
            | "date-wrong-weekday"
            | "date-lower"
            | "date-one-digit-day"
            | "date-extra"
            | "date-year-0000"
            | "date-hour-24" => None,
            _ => panic!("unclassified date {name}"),
        };
        let bytes = raw(&input["raw"]);
        let stamp = bytes
            .strip_prefix(b"Date: ")
            .unwrap()
            .strip_suffix(b"\r\n\r\nx")
            .unwrap();
        assert_eq!(mimeutil::parse_http_time(stamp), expected, "{name}");
        assert_eq!(
            mimeutil::ImportFields::parse(&bytes).date,
            expected,
            "{name}"
        );
        seen += 1;
    }
    assert_eq!(seen, 16);
}

#[test]
fn media_types_require_an_unambiguous_ascii_type_and_parameters() {
    let inputs = corpus();
    let inputs = inputs["media_types"].as_array().unwrap();
    assert_eq!(inputs.len(), 43);
    for encoded in inputs {
        let input = String::from_utf8(raw(encoded)).unwrap();
        let bytes = input.as_bytes();
        let media = if input.to_ascii_lowercase().starts_with("multipart") {
            "multipart/mixed"
        } else {
            "text/plain"
        };
        let parameter = match input.as_str() {
            "text/plain" | " text/plain " => None,
            "text/plain; charset=utf-8"
            | "text/plain;charset=utf-8;"
            | "text/plain;\tcharset=utf-8" => Some(("charset", "utf-8")),
            "TEXT/PLAIN; CHARSET=UTF-8" => Some(("charset", "UTF-8")),
            "text/plain; charset=\"\"" => Some(("charset", "")),
            "text/plain; charset=\"a\\\"b\"" => Some(("charset", "a\"b")),
            "text/plain; charset=\"a\\b\"" => Some(("charset", "ab")),
            "multipart/mixed; boundary=\"a;b\"" => Some(("boundary", "a;b")),
            "multipart/mixed; boundary=\"\"" => Some(("boundary", "")),
            "multipart/mixed;boundary=x;" => Some(("boundary", "x")),
            "text/plain ; a=b" | "text/plain; a = b" => Some(("a", "b")),
            "text/plain; a*=utf-8''%C3%A9" | "text/plain; a*0*=utf-8''%C3; a*1*=%A9" => {
                Some(("a", "é"))
            }
            "text/plain; a*0=x; a*1=y" => Some(("a", "xy")),
            "text/plain; ;"
            | "text/plain; charset"
            | "text/plain; charset="
            | "text/plain; charset=a; charset=b"
            | "text/plain; charset=a; charset=a"
            | "multipart/mixed; boundary=a:b"
            | "multipart/mixed; boundary=a/b"
            | "text"
            | "text/"
            | "/plain"
            | "text/plain/x"
            | "text/pla in"
            | "text/plain; a*=iso-8859-1''%E9"
            | "text/plain; a*0=x; a*2=z"
            | "text/plain; a*=utf-8''%C3%"
            | "text/plain; a=é"
            | "text/plainK; a=b"
            | "Kext/plain"
            | ""
            | ";"
            | "text/plain; ; charset=utf-8"
            | "text/plain;\u{a0}charset=utf-8"
            | "text/plain; charset=\"utf-8"
            | "text/plain; a=\"b\r\nc\""
            | "multipart/mixed; boundary="
            | "multipart/ mixed; boundary=x" => {
                assert!(
                    mimeutil::parse_media_type(bytes).is_err(),
                    "must refuse {input:?}"
                );
                None
            }
            _ => panic!("unclassified parameter {input:?}"),
        };
        if let Some((key, value)) = parameter {
            let (kind, params) =
                mimeutil::parse_media_type(bytes).unwrap_or_else(|_| panic!("{input:?}"));
            assert_eq!(kind, media.as_bytes(), "{input:?}");
            assert_eq!(params.len(), 1, "{input:?}");
            assert_eq!(params[key.as_bytes()], value.as_bytes(), "{input:?}");
        } else if input.trim() == "text/plain" {
            assert_eq!(
                mimeutil::parse_media_type(bytes),
                Ok((b"text/plain".to_vec(), Default::default()))
            );
        }
        // The corpus contains no declaration for a non-UTF-8 body charset.
        // Preserve bytes for the importer's own text validation.
        let probe = b"h\xe9llo \xc3\xa9";
        assert_eq!(mimeutil::decode_charset(probe, bytes), probe, "{input:?}");
    }
}

#[derive(Default)]
struct Imported {
    id: &'static str,
    sender: (&'static str, &'static str),
    subject: Vec<u8>,
    to: Vec<Address>,
    cc: Vec<Address>,
    bcc: Vec<Address>,
    reply: &'static str,
    references: &'static str,
    plain: &'static [u8],
    html: &'static [u8],
    date: Option<mimeutil::Instant>,
}
impl Imported {
    fn check(self, name: &str, raw: &[u8]) {
        use setjoin_mailboxes::import_export::Strings;
        let fields = mimeutil::ImportFields::parse(raw);
        assert_eq!(fields.message_id, self.id.as_bytes(), "{name} Message-ID");
        assert_eq!(fields.subject, self.subject, "{name} Subject");
        assert_eq!(
            fields.from_name,
            self.sender.0.as_bytes(),
            "{name} From name"
        );
        assert_eq!(
            fields.from_addr,
            self.sender.1.as_bytes(),
            "{name} From address"
        );
        assert_eq!(
            fields.in_reply_to,
            self.reply.as_bytes(),
            "{name} In-Reply-To"
        );
        assert_eq!(
            fields.references,
            self.references.as_bytes(),
            "{name} References"
        );
        assert_eq!(fields.date, self.date, "{name} Date");
        assert_eq!(fields.body_text, self.plain, "{name} plain text");
        assert_eq!(fields.body_html, self.html, "{name} HTML");
        for (field, raw, list) in [
            ("To", &fields.to_json, self.to),
            ("Cc", &fields.cc_json, self.cc),
            ("Bcc", &fields.bcc_json, self.bcc),
        ] {
            assert_eq!(
                serde_json::from_str::<Value>(raw).unwrap(),
                json_addresses(&list),
                "{name} {field}"
            );
        }
        let admissible = [self.plain, self.html, &self.subject]
            .iter()
            .all(|value| !value.contains(&0) && std::str::from_utf8(value).is_ok());
        assert_eq!(
            Strings::of(&fields, &fields.message_id).is_some(),
            admissible,
            "{name} database text"
        );
    }
}
fn messages(selection: impl Fn(&str) -> bool, expected_count: usize, check: impl Fn(&str, &[u8])) {
    let inputs = corpus();
    let messages = inputs["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 139);
    let mut names = std::collections::HashSet::new();
    for input in messages {
        let name = input["name"].as_str().unwrap();
        if selection(name) {
            assert!(names.insert(name));
            check(name, &raw(&input["raw"]));
        }
    }
    assert_eq!(names.len(), expected_count);
}
fn header_example(name: &str) -> bool {
    !name.starts_with("ct-") && !name.starts_with("mp-")
}
#[test]
fn header_selection_authors_recipients_and_body_boundaries() {
    messages(header_example, 70, |name, raw| {
        let mut expected = Imported {
            plain: b"x",
            ..Default::default()
        };
        match name {
            "plain-crlf"
            | "plain-lf"
            | "no-body"
            | "headers-only-blank"
            | "lf-headers-crlf-body" => {
                expected.id = "<m1@example.com>";
                expected.subject = b"Hi".to_vec();
                expected.sender = ("Alice", "alice@example.com");
                expected.to = vec![mailbox("", "bob@example.com")];
                expected.date = Some((1_136_214_245, 0));
                expected.plain = match name {
                    "plain-crlf" => b"Hello body\r\n\r\nsecond para",
                    "plain-lf" => b"Hello body\n\nsecond para",
                    "lf-headers-crlf-body" => b"x\r\n\r\ny",
                    _ => b"",
                };
            }
            "folded" | "folded-first" => {
                expected.sender = ("", "a@b.co");
                if name == "folded" {
                    expected.subject = b"part one part two part three".to_vec();
                }
                expected.plain = b"body";
            }
            "subject-encoded-b" => {
                expected.subject = b"Hello World".to_vec();
                expected.sender = ("", "a@b.co");
            }
            "subject-encoded-q" => expected.subject = "café au lait".as_bytes().to_vec(),
            "subject-latin1" => expected.subject = "café".as_bytes().to_vec(),
            "subject-ascii-word" | "subject-sjis" | "subject-mixed" | "subject-two-words"
            | "subject-bad-b64" | "subject-short-q" | "subject-nonutf8" | "subject-empty-word" => {
                // Unsupported, mixed or malformed words remain verbatim in imports.
                expected.subject = raw
                    .strip_prefix(b"Subject: ")
                    .unwrap()
                    .strip_suffix(b"\r\n\r\nx")
                    .unwrap()
                    .to_vec();
            }
            "subject-upper-header" => expected.subject = b"shouting".to_vec(),
            "subject-kelvin-fold" => {}
            "colon-leading" => expected.subject = b"real".to_vec(),
            "from-name-quoted" => expected.sender = ("Doe, John", "john@example.com"),
            "from-name-comment" => expected.sender = ("John Doe", "john@example.com"),
            "from-group" => expected.sender = ("", "a@b.co"),
            "from-group-two" | "from-garbage" | "from-garbage-angle" | "from-bad-literal"
            | "from-obs" | "from-nul-name" | "from-encoded-1252" => {}
            "from-encoded-name" | "from-encoded-latin" => {
                expected.sender = ("Jürgen", "j@example.de")
            }
            // RFC 2047 §5 forbids encoded words supplying mailbox syntax.
            "from-whole-encoded" => expected.sender = ("", ""),
            "from-bare" | "from-angle-only" => expected.sender = ("", "alice@example.com"),
            "from-quoted-local" => expected.sender = ("", "a b@example.com"),
            "from-ip-literal" => expected.sender = ("", "a@[192.168.0.1]"),
            "from-unicode" => expected.sender = ("Zoë", "zoë@exämple.com"),
            "from-html-chars" => expected.sender = ("A <b> & c", "a@example.com"),
            "to-list" => {
                expected.to = vec![
                    mailbox("", "a@b.co"),
                    mailbox("C, D", "c@d.co"),
                    mailbox("Eve", "e@f.co"),
                ]
            }
            "to-list-bad" | "to-empty-group" => {}
            "to-trailing-comma" => expected.to = vec![mailbox("", "a@b.co")],
            "cc-bcc" => {
                expected.cc = vec![mailbox("", "c@d.co")];
                expected.bcc = vec![mailbox("Hidden", "h@d.co")];
            }
            "refs" => {
                expected.reply = "<a@b>";
                expected.references = "<a@b> <c@d>";
            }
            "date-ansic" | "date-rfc850" => expected.date = Some((784_111_777, 0)),
            "date-leap" => expected.date = Some((1_709_251_199, 0)),
            n if n.starts_with("date-") => {}
            "body-trim" => expected.plain = b"padded body",
            "big-header-values" => {
                expected.subject = vec![b'x'; 5000];
                expected.plain = b"body";
            }
            "nul-in-body" => {
                expected.subject = b"nul".to_vec();
                expected.plain = b"ab\0cd";
            }
            "nul-in-subject" => {
                expected.subject = b"ab\0cd".to_vec();
                expected.plain = b"body";
            }
            "invalid-utf8-body" => expected.plain = b"bad \xff\xfe bytes",
            "invalid-utf8-html" => {
                expected.plain = b"<p>bad \xc3</p>";
                expected.html = expected.plain;
            }
            "empty" | "just-newlines" => expected.plain = b"",
            _ => panic!("unclassified message {name}"),
        }
        expected.check(name, raw);
    })
}

#[test]
fn encoded_words_require_canonical_octets_and_valid_text() {
    use mimeutil::{decode_word, WordError};
    assert_eq!(decode_word(b"=?utf-8?B?YQ==?="), Ok(vec![b'a']));
    for word in [
        b"=?utf-8?B?YR==?=".as_slice(),
        b"=?utf-8?B?/w==?=",
        b"=?us-ascii?Q?=E9?=",
        b"=?UTF-8?Q??=",
        b"=?UTF-8?Q?hello world?=",
        b"=?utf-8?B?YQ==\r\n?=",
    ] {
        assert_eq!(decode_word(word), Err(WordError::Invalid), "{word:?}");
    }
    assert_eq!(decode_word(b"=?bogus?Q?foo?="), Err(WordError::Charset));
}

#[test]
fn body_charsets_decode_without_substitution() {
    messages(
        |name| name.starts_with("ct-"),
        35,
        |name, raw| {
            let plain: &[u8] = match name {
                "ct-plain-utf8"
                | "ct-plain-latin1"
                | "ct-plain-quoted-charset"
                | "ct-plain-latin1-bad"
                | "ct-plain-rfc2231" => "héllo".as_bytes(),
                "ct-plain-1252-euro" => "price € 5".as_bytes(),
                "ct-plain-latin2" => "ąćę".as_bytes(),
                "ct-plain-sjis" | "ct-plain-eucjp" => "日本".as_bytes(),
                "ct-plain-gbk" | "ct-plain-gb2312" | "ct-plain-big5" => "你好".as_bytes(),
                "ct-plain-euckr" => "안녕".as_bytes(),
                "ct-plain-koi8r" | "ct-plain-cp1251" => "Привет".as_bytes(),
                "ct-plain-utf16le" => b"hi",
                "ct-plain-utf16le-odd" => b"",
                "ct-plain-utf16be-bom" | "ct-plain-utf16-bom" => "\u{feff}hi".as_bytes(),
                "ct-plain-utf8-label" => b"ok \xe9 \xf0\x9f\x98",
                "ct-plain-utf8-bom" => "\u{feff}hello".as_bytes(),
                "ct-plain-bogus" | "ct-plain-invalid-mt" | "ct-plain-ws-charset" => b"h\xe9llo",
                "ct-plain-replacement" | "ct-plain-hz" => b"hello",
                "ct-plain-xuser" => "h\u{f7e9}llo".as_bytes(),
                "ct-plain-iso2022jp" => "こんにちは".as_bytes(),
                "ct-plain-gb18030" => "\u{80}你".as_bytes(),
                "ct-plain-macintosh" => "éè".as_bytes(),
                "ct-html" => b"<p>Hi</p>\r\n\r\n<p>2</p>",
                "ct-html-latin1" => "<p>hé</p>".as_bytes(),
                "ct-html-upper" => b"<b>x</b>",
                "ct-other" => b"%PDF-",
                "ct-whole-encoded" => b"body",
                _ => panic!("unclassified body {name}"),
            };
            let html = if name.starts_with("ct-html") {
                plain
            } else {
                b""
            };
            Imported {
                plain,
                html,
                ..Default::default()
            }
            .check(name, raw);
        },
    )
}

#[test]
fn multipart_indexing_respects_framing_and_selects_only_complete_leaves() {
    messages(
        |name| name.starts_with("mp-"),
        34,
        |name, raw| {
            let (plain, html) = match name {
                "mp-alt" | "mp-alt-lf" => ("plain text", "<p>html</p>"),
                "mp-mixed-attach" => ("see attached", ""),
                "mp-nested" => ("inner plain", "<i>inner html</i>"),
                "mp-first-empty-plain" => ("second plain", ""),
                "mp-latin1-part" => ("héllo", "<p>€</p>"),
                "mp-sjis-part" => ("日本", ""),
                "mp-bogus-charset-part" => ("kept as is", ""),
                "mp-preamble-epilogue" => ("p", ""),
                "mp-quoted-boundary" => ("quoted", ""),
                "mp-boundary-prefix-lookalike" => ("line\r\n--XYZZ not a delimiter\r\nmore", ""),
                "mp-decoy-preamble" => ("after", ""),
                "mp-transport-padding" => ("padded", ""),
                "mp-close-at-eof" => ("atend", ""),
                "mp-lf-boundary-in-crlf-body" => ("safe\n--XYZ--\r\nstill part", ""),
                "mp-mixed-case-ct" => ("upper", ""),
                "mp-part-ct-spacing" => ("nospace", ""),
                "mp-part-ct-folded" => ("fold", ""),
                "mp-text-first-decl-html" => ("p", "<p>h</p>"),
                "mp-depth-19" | "mp-depth-20" => ("deepest", ""),
                "mp-crlf-part-lf-body" => ("body\r\n\r\ninner", ""),
                "mp-nested-bad"
                | "mp-nested-unparseable"
                | "mp-no-close"
                | "mp-no-delims"
                | "mp-no-boundary-param"
                | "mp-mixed-eol-switch"
                | "mp-decoy-close"
                | "mp-part-no-blank"
                | "mp-second-part-bad-after-first"
                | "mp-depth-21"
                | "mp-missing-ct-part"
                | "mp-ct-kelvin" => ("", ""),
                _ => panic!("unclassified multipart {name}"),
            };
            Imported {
                plain: plain.as_bytes(),
                html: html.as_bytes(),
                ..Default::default()
            }
            .check(name, raw);
        },
    )
}
