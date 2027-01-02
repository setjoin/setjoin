use super::*;

const NO_USER: Reply = Code(550, "No such user here");
const NEED_EHLO: Reply = Code(503, "Send EHLO/HELO first");
const SYNTAX: Reply = Code(501, "Syntax error");
const NO_TLS: Reply = Code(503, "STARTTLS not available");
const NESTED: Reply = Code(503, "TLS already active");
const NO_DATA: Reply = Code(554, "5.5.1 No valid recipients");
const LIMIT: Reply = Code(421, "Too many connections, try again later");
const GREY: Reply = Code(450, "Greylisted — please retry in a few minutes");

async fn group(input: &str, plans: Vec<(&str, Vec<Vec<Reply>>)>) {
    let names = plans.iter().map(|(k, _)| *k).collect::<Vec<_>>();
    for (case, (name, plan)) in cases(input, &names).iter().zip(plans) {
        eprintln!("SMTP {name}");
        conversation(case, plan).await;
    }
}

#[tokio::test]
async fn greeting_and_reset() {
    group(
        include_str!("../../../oracle/session-requests.json"),
        vec![(
            "greeting-commands",
            one(&[HELLO, Capabilities, OK, Code(250, "mailserver"), BYE]),
        )],
    )
    .await;
}

#[tokio::test]
async fn helo_disables_esmtp_envelope_parameters_and_chunking() {
    let case = json!({
        "name": "helo-after-ehlo",
        "steps": [
            {"send": ""},
            {"send": "EHLO peer.test\r\n"},
            {"send": "MAIL FROM:<> SIZE=20\r\n"},
            {"send": "HELO peer.test\r\n"},
            {"send": "RSET\r\n"},
            {"send": "MAIL FROM:<> SIZE=20\r\n"},
            {"send": "MAIL FROM:<>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test> NOTIFY=NEVER\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "BDAT 6 LAST\r\nNOOP\r\n"},
            {"send": ""}
        ]
    });
    let helo = Code(250, "mailserver");
    conversation(
        &case,
        one(&[
            HELLO,
            Capabilities,
            OK,
            helo,
            OK,
            SYNTAX,
            OK,
            SYNTAX,
            OK,
            WRONG_PHASE,
            End,
        ]),
    )
    .await;
}

#[tokio::test]
async fn sequencing_and_bounds() {
    group(
        include_str!("../../../oracle/commands-requests.json"),
        vec![
            (
                "sequence",
                one(&[
                    HELLO,
                    NEED_EHLO,
                    NO_RCPT,
                    WRONG_PHASE,
                    SYNTAX,
                    OK,
                    NEED_EHLO,
                    Capabilities,
                    SYNTAX,
                    OK,
                    NEED_EHLO,
                    OK,
                    OK,
                    NO_USER,
                    BYE,
                ]),
            ),
            (
                "command-token",
                one(&[
                    HELLO, SYNTAX, OK, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, BYE,
                ]),
            ),
            (
                "bound",
                one(&[HELLO, UNKNOWN, Code(500, "5.5.2 Line too long"), OK, BYE]),
            ),
            ("starttls-unavailable", one(&[HELLO, Capabilities, NO_TLS])),
        ],
    )
    .await;
}

#[tokio::test]
async fn malformed_commands_preserve_the_chunked_transaction() {
    let case = json!({
        "name": "malformed-commands-during-bdat",
        "steps": [
            {"send": ""},
            {"send": "HELO\r\n"},
            {"send": "MAIL FROM:<>\r\n"},
            {"send": "ehlo remote.test\r\n"},
            {"send": "MAIL FROM:<>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "BDAT 1\r\nx"},
            {"send": concat!(
                "EHLO a b\r\nHELO a\tb\r\nRSET extra\r\n",
                "DATA \r\nSTARTTLS extra\r\nQUIT extra\r\n"
            )},
            {"send": format!("BDAT 998 LAST\r\n{}", "x".repeat(998))},
            {"send": "QUIT\r\n"}
        ]
    });
    let mut replies = one(&[HELLO, SYNTAX, NEED_EHLO, Capabilities, OK, OK, OK]);
    replies.push(vec![SYNTAX; 6]);
    replies.push(vec![Code(
        550,
        "Line too long: line 1 exceeds 998 characters (999)",
    )]);
    replies.push(vec![BYE]);
    conversation(&case, replies).await;
}

#[tokio::test]
async fn local_alias_catch_all_and_recipient_limit() {
    let mut limit = one(&[HELLO, Capabilities, OK]);
    limit.extend(vec![vec![OK]; 1000]);
    limit.extend(one(&[Code(452, "Too many recipients"), BYE]));
    group(
        include_str!("../../../oracle/recipients-requests.json"),
        vec![
            (
                "recipients",
                one(&[
                    HELLO,
                    Capabilities,
                    OK,
                    OK,
                    OK,
                    OK,
                    NO_USER,
                    NO_USER,
                    OK,
                    OK,
                    OK,
                    SYNTAX,
                    BYE,
                ]),
            ),
            ("rcpt-cap", limit),
        ],
    )
    .await;
}

#[tokio::test]
async fn tls_handshake_enforcement_and_nested_starttls() {
    // After a rejected nested upgrade the client reconnects over implicit
    // TLS to exercise the rest of its exchange on a fresh session.
    group(
        include_str!("../../../oracle/tls-requests.json"),
        vec![
            (
                "implicit-and-nested-starttls",
                one(&[
                    HELLO,
                    Capabilities,
                    OK,
                    OK,
                    NESTED,
                    End,
                    HELLO,
                    Capabilities,
                    OK,
                    NESTED,
                    End,
                ]),
            ),
            (
                "tls-enforce-accepts-implicit-tls",
                one(&[
                    HELLO,
                    NEED_EHLO,
                    Capabilities,
                    OK,
                    NESTED,
                    End,
                    HELLO,
                    NEED_EHLO,
                    BYE,
                    End,
                ]),
            ),
            (
                "tls-required-without-certificate",
                one(&[
                    HELLO,
                    Capabilities,
                    Code(530, "5.7.0 Must issue STARTTLS first"),
                    NO_TLS,
                    End,
                ]),
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn concurrent_admission_and_expiry() {
    let hello = |count| vec![HELLO, Monitor(count, Some("greeting"))];
    group(
        include_str!("../../../oracle/admission-requests.json"),
        vec![
            (
                "global-limit",
                vec![
                    hello(1),
                    vec![LIMIT, Monitor(2, Some("greeting"))],
                    vec![BYE],
                    vec![End],
                    hello(3),
                    vec![BYE],
                    vec![End],
                ],
            ),
            ("zero-limit", vec![vec![LIMIT, Monitor(1, None)], vec![End]]),
            (
                "ip-budget-20",
                vec![
                    vec![
                        Code(421, "Too many connections from your IP"),
                        Monitor(20, None),
                    ],
                    vec![End],
                ],
            ),
            (
                "expired-counter-resets",
                vec![
                    hello(1),
                    vec![BYE],
                    vec![End],
                    hello(2),
                    vec![BYE],
                    vec![End],
                ],
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn registered_session_tracks_commands() {
    group(
        include_str!("../../../oracle/monitor-requests.json"),
        vec![(
            "monitor-live-session",
            vec![
                vec![HELLO, Monitor(1, Some("greeting"))],
                vec![Capabilities, Monitor(1, Some("ehlo"))],
                vec![OK, Monitor(1, Some("mail_from"))],
                vec![BYE],
                vec![End],
            ],
        )],
    )
    .await;
}

#[tokio::test]
async fn greylist_triplet_lifetime() {
    let result = |reply| one(&[HELLO, Capabilities, OK, reply, reply, NO_USER, BYE, End]);
    group(
        include_str!("../../../oracle/greylist-requests.json"),
        vec![
            ("fresh-triplet-repeats-defer", result(GREY)),
            ("mature-triplet-repeats-increment", result(OK)),
            ("whitelisted-domain-does-not-create-triplet", result(OK)),
        ],
    )
    .await;
}

// RFC 5321: no valid recipients means DATA cannot begin. The following
// bytes sent by these scripts are still in command mode. Every complete
// line receives its own response. Incomplete commands are discarded at EOF.
fn refused_data(unexpected: Vec<Reply>, tail: &[Reply]) -> Vec<Vec<Reply>> {
    let mut plan = one(&[HELLO, Capabilities, OK, NO_USER, NO_DATA]);
    plan.push(unexpected);
    plan.extend(one(tail));
    plan
}

#[tokio::test]
async fn all_recipients_refused_never_starts_data() {
    group(
        include_str!("../../../oracle/data-requests.json"),
        vec![
            (
                "data-with-no-accepted-recipient",
                refused_data(vec![UNKNOWN; 4], &[NEED_EHLO, BYE, End]),
            ),
            (
                "data-long-line",
                refused_data(vec![UNKNOWN; 2], &[NEED_EHLO, OK, OK, BYE, End]),
            ),
            (
                "bare-lf-terminator",
                refused_data(vec![UNKNOWN, UNKNOWN, INVALID, INVALID, BYE], &[End]),
            ),
            (
                "data-half-close",
                refused_data(vec![UNKNOWN, UNKNOWN], &[End]),
            ),
            (
                "bare-lf-empty-body-is-not-a-terminator",
                refused_data(vec![INVALID, INVALID, INVALID, BYE], &[End]),
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn refused_recipient_never_stores_oversize_data() {
    group(
        include_str!("../../../oracle/size-requests.json"),
        vec![
            ("spilled-truncation", refused_data(vec![], &[End])),
            ("maximum-plus-one", refused_data(vec![], &[End])),
        ],
    )
    .await;
}

#[tokio::test]
async fn accepted_recipient_enforces_frame_size_and_completion() {
    let refuse = |reply| one(&[HELLO, Capabilities, OK, OK, READ, reply, End]);
    let bare = Code(500, "5.5.2 Bare LF not allowed");
    let cut = Code(451, "Error reading message");
    group(
        include_str!("../../../oracle/accepted-data-requests.json"),
        vec![
            (
                "data-long-line-with-recipient",
                one(&[
                    HELLO,
                    Capabilities,
                    OK,
                    OK,
                    READ,
                    Code(550, "Line too long: line 1 exceeds 998 characters (999)"),
                    // SMTP DOX allows MAIL immediately after this 550. The
                    // new envelope needs a fresh recipient before DATA.
                    OK,
                    NO_RCPT,
                    NEED_EHLO, // Nested MAIL before RSET.
                    OK,
                    OK,
                    BYE,
                    End,
                ]),
            ),
            ("bare-lf-terminator-with-recipient", refuse(bare)),
            ("data-half-close-with-recipient", refuse(cut)),
            (
                "bare-lf-empty-body-is-not-a-terminator-with-recipient",
                refuse(bare),
            ),
            ("spilled-truncation-with-recipient", refuse(cut)),
            (
                "maximum-plus-one-with-recipient",
                refuse(Code(552, "Message size exceeds fixed maximum message size")),
            ),
        ],
    )
    .await;
}
