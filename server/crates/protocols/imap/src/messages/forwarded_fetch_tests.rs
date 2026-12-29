use super::{
    decode_addresses, parse_fetch_args, render_fetch_item, FetchItem, FetchReply, FetchRow, Msg,
};

#[test]
fn nested_mime_forwarded_display_names_and_utf8_partials_share_one_reply_budget() {
    // RFC 9051 FETCH ranges count octets after header selection. RFC 2047
    // discards folding whitespace between adjacent encoded display words.
    let inner = concat!(
        "From: =?UTF-8?Q?Zo=C3=AB?=\r\n",
        "\t=?UTF-8?Q?_Lee?= <zoe@inside.test>\r\n",
        "To: \"Long, Li\" <li@inside.test>\r\n",
        "Subject: Café\r\n",
        "Message-ID: <note@inside.test>\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: 8bit\r\n\r\n",
        "A猫B"
    );
    let raw = format!(
        "Subject: Forward\r\nMessage-ID: <fwd@outside.test>\r\n\
         Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{inner}"
    );
    let request = parse_fetch_args(
        "41 (UID ENVELOPE RFC822.SIZE BODYSTRUCTURE BODY.PEEK[1.HEADER.FIELDS (Subject)]<12.4> \
         BODY.PEEK[1.1]<0.2> BODY.PEEK[1.1]<2.50> BODY.PEEK[1.TEXT]<99.1> BODY.PEEK[1.2]<0.1>)",
        true,
    )
    .unwrap();

    let date = "Tue, 13 Oct 2026 12:00:00 +0000";
    let outer = format!(r#"("{date}" "Forward" NIL NIL NIL NIL NIL NIL NIL "<fwd@outside.test>")"#);
    let from = r#"(("Zoë Lee" NIL "zoe" "inside.test"))"#;
    let to = r#"(("Long, Li" NIL "li" "inside.test"))"#;
    let envelope =
        format!(r#"(NIL "Café" {from} {from} {from} {to} NIL NIL NIL "<note@inside.test>")"#);
    let leaf = r#"("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "8BIT" 5 1 NIL NIL)"#;
    // Seven physical header lines, a blank separator and one unterminated text line.
    let structure = format!(
        r#"("MESSAGE" "RFC822" NIL NIL NIL "8BIT" {} {envelope} {leaf} 9 NIL NIL)"#,
        inner.len()
    );
    let mut expected = format!(
        "* 3 FETCH (UID 41 ENVELOPE {outer} RFC822.SIZE {} BODYSTRUCTURE {structure} \
         BODY[1.HEADER.FIELDS (Subject)]<12> {{4}}\r\né\r\n BODY[1.1]<0> {{2}}\r\n",
        raw.len()
    )
    .into_bytes();
    // Adjacent reads split 猫 (E7 8C AB). Neither literal is UTF-8 on its own.
    expected.extend_from_slice(
        b"A\xe7 BODY[1.1]<2> {3}\r\n\x8c\xabB BODY[1.TEXT]<99> {0}\r\n \
          BODY[1.2]<0> NIL)\r\nf OK FETCH completed\r\n",
    );

    for (cache, source, attachments) in [
        ("stale", raw.as_str(), 1),
        (raw.as_str(), "append-1-9-41", 0),
    ] {
        let mut row = FetchRow {
            msg: Msg {
                seq: 3,
                uid: 41,
                ..Msg::default()
            },
            date: date.into(),
            subject: "Forward".into(),
            message_id: "<fwd@outside.test>".into(),
            ..FetchRow::default()
        };
        row.prepare_wire(Some(cache), None, source, false, attachments, raw.len())
            .unwrap();
        assert!(!request.items.iter().any(|item| item.sets_seen(&row.mime)));

        let render = |limit| {
            let mut reply = FetchReply::new(limit);
            reply.row(&row, &request.items, false, false).unwrap();
            reply.append(b"f OK FETCH completed\r\n");
            reply.finish(&Default::default())
        };
        assert!(render(expected.len() - 1).is_none());
        assert_eq!(render(expected.len()).unwrap(), expected);
        assert_eq!(row.wire, raw.as_bytes());
    }
}

fn envelope_bytes(row: &FetchRow, budget: usize) -> Option<Vec<u8>> {
    let mut reply = FetchReply::new(budget);
    render_fetch_item(&mut reply, &row.msg, row, &FetchItem::Envelope);
    reply.finish(&Default::default())
}

#[test]
fn envelope_recipient_names_keep_order_escaping_and_original_message_offsets() {
    // RFC 9051 address puts the personal name before the route, mailbox and
    // host. Mix SMTP recipient objects with legacy strings in the same row.
    let mut row = FetchRow {
        to: decode_addresses(
            r#"[{"name":"Zoë \"Z\" \\ Desk","email":"zoe@to.test"},"legacy@to.test"]"#,
        ),
        cc: decode_addresses(
            r#"[{"email":"copy@cc.test"},{"email":"li@cc.test","name":"Li, 明"}]"#,
        ),
        ..FetchRow::default()
    };
    let expected = concat!(
        r#"ENVELOPE (NIL NIL NIL NIL NIL "#,
        r#"(("Zoë \"Z\" \\ Desk" NIL "zoe" "to.test") (NIL NIL "legacy" "to.test")) "#,
        r#"((NIL NIL "copy" "cc.test") ("Li, 明" NIL "li" "cc.test")) NIL NIL NIL)"#
    );
    // ENVELOPE alone loads the projected headers without loading any body.
    assert!(envelope_bytes(&row, expected.len() - 1).is_none());
    assert_eq!(
        envelope_bytes(&row, expected.len()).unwrap(),
        expected.as_bytes()
    );

    let cached = concat!(
        "To: zoe@to.test, legacy@to.test\r\n",
        "Cc: copy@cc.test, li@cc.test\r\n",
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello"
    );
    row.prepare_wire(Some("hello"), None, "", false, 0, cached.len())
        .unwrap();
    assert_eq!(row.wire, cached.as_bytes());
    let original = concat!(
        "To: \"Zoë \\\"Z\\\" \\\\ Desk\" <zoe@to.test>, legacy@to.test\r\n",
        "Cc: copy@cc.test, \"Li, 明\" <li@cc.test>\r\n\r\nhello"
    );
    row.prepare_wire(None, None, original, false, 0, original.len())
        .unwrap();
    assert_eq!(row.wire, original.as_bytes());
    assert_eq!(
        envelope_bytes(&row, expected.len()).unwrap(),
        expected.as_bytes()
    );
}

#[test]
fn envelope_malformed_names_leave_their_addresses_and_neighbors_intact() {
    let row = FetchRow {
        to: decode_addresses(
            r#"[
                {"email":"one@a.test","name":"Two\r\nlines"},
                {"email":"two@a.test","name":42},
                {"name":"No address"},
                {"email":"three@a.test","name":"Bell\u0007"},
                {"email":"four@a.test","name":""},
                {"email":"five@a.test","name":"Last"}
            ]"#,
        ),
        cc: decode_addresses("not an array"),
        ..FetchRow::default()
    };
    let expected = concat!(
        r#"ENVELOPE (NIL NIL NIL NIL NIL ((NIL NIL "one" "a.test") "#,
        r#"(NIL NIL "two" "a.test") (NIL NIL "three" "a.test") "#,
        r#"(NIL NIL "four" "a.test") ("Last" NIL "five" "a.test")) NIL NIL NIL NIL)"#
    );
    assert_eq!(
        envelope_bytes(&row, expected.len()).unwrap(),
        expected.as_bytes()
    );
}
