//! Read SMTP as the receiving MTA would. Check wire transparency before
//! comparing the received message with the original queue or store input.
use super::*;
use regex::bytes::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Session {
    pub host: String,
    pub commands: Vec<String>,
    pub data: Vec<Vec<u8>>,
}

impl Session {
    pub fn open(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            commands: vec![],
            data: vec![],
        }
    }
    pub fn ehlo(&mut self) {
        self.commands.push("EHLO fixture.local".into());
    }
    pub fn data(&mut self, message: &[u8]) {
        let mut wire = Vec::new();
        for line in message.split_inclusive(|b| *b == b'\n') {
            let text = line.strip_suffix(b"\n").unwrap_or(line);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            assert!(!text.contains(&b'\r'), "test message contains isolated CR");
            if text.starts_with(b".") {
                wire.push(b'.');
            }
            wire.extend_from_slice(text);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b".\r\n");
        self.data.push(wire);
    }
}

pub(super) fn compare(name: &str, mut actual: Vec<Session>, mut expected: Vec<Session>) {
    // Sessions may finish in any order. Command and payload order within each
    // session is significant, including an unsuccessful pooled attempt.
    actual.sort();
    expected.sort();
    let summaries = |sessions: &[Session]| {
        sessions
            .iter()
            .map(|session| {
                (
                    session.host.clone(),
                    session.commands.clone(),
                    session.data.len(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        summaries(&actual),
        summaries(&expected),
        "{name}: receiving SMTP peer"
    );
    for (session, expected) in actual.iter().zip(expected) {
        for (wire, expected) in session.data.iter().zip(expected.data) {
            if wire != &expected {
                let offset = wire
                    .iter()
                    .zip(&expected)
                    .position(|(a, b)| a != b)
                    .unwrap_or(wire.len().min(expected.len()));
                panic!(
                    "{name}: remote payload differs at byte {offset} (received {}, expected {})",
                    wire.len(),
                    expected.len()
                );
            }
        }
    }
}

// These destinations are the independently prepared links in the sender's
// message. No dependency on the server's token verifier or MIME traversal.
const URL: &str = "https://origin.test/a?x=1&y=2";
const IMAGE: &str = "https://origin.test/image.png";
static LINKS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"https://mail\.smtp3\.test/link-protect\?token=[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+")
        .unwrap()
});

fn rewritten(input: &[u8], destinations: &[&str]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut from = 0;
    let mut links = LINKS.find_iter(input);
    for replacement in destinations {
        let link = links.next().expect("missing protected link in input");
        output.extend_from_slice(&input[from..link.start()]);
        output.extend_from_slice(replacement.as_bytes());
        from = link.end();
    }
    output.extend_from_slice(&input[from..]);
    output
}

fn document(head: &str, body: &str) -> String {
    format!("<html><head>{head}</head><body>{body}</body></html>")
}

pub(super) fn forwarded(name: &str, input: &[u8]) -> Vec<u8> {
    match name {
        // Unknown context needs an inert destination. An unrelated malformed
        // byte must survive a successful rewrite in a plain-text part.
        "unwrap-edge-unknown-inert" => return rewritten(input, &["https://origin.test/plain"]),
        "unwrap-edge-binary-plain"
        | "unwrap-plain"
        | "unwrap-no-8bitmime"
        | "unwrap-bdat"
        | "unwrap-no-chunking"
        | "unwrap-no-binarymime" => return rewritten(input, &[URL]),
        "unwrap-retiring-key" => return rewritten(input, &["https://origin.test/old"]),
        "unwrap-broken-multipart"
        | "unwrap-invalid-base64"
        | "unwrap-base64"
        | "unwrap-calendar-unchanged"
        | "unwrap-token-refusals"
        | "unwrap-not-forward"
        | "unwrap-edge-unknown-markup"
        | "unwrap-edge-binary-unknown"
        | "unwrap-no-smtputf8"
        | "unwrap-edge-qp-malformed" => return input.to_vec(),
        _ => {}
    }
    let input = std::str::from_utf8(input).unwrap();
    let (headers, body) = input.split_once("\r\n\r\n").unwrap();
    let text = URL.replace('&', "&amp;");
    let expected = match name {
        "unwrap-base64-wrapped" => STANDARD.encode(format!("{URL} no newline")),
        "unwrap-quoted-printable" => format!("{} no newline", URL.replace('=', "=3D")),
        "unwrap-html-quoted" => {
            let target = "https://origin.test/?q=&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";
            document(
                "",
                &format!(r#"<a class="x" href="{target}">{text}</a><br>"#),
            )
        }
        "unwrap-html-literal-contexts" => {
            let (script, rest) = body.split_once("</script>").unwrap();
            let (iframe, _) = rest.split_once("</iframe>").unwrap();
            document(
                &format!("{script}</script>"),
                &format!("{iframe}</iframe><p>{text}</p>"),
            )
        }
        "unwrap-html-css-srcset" => {
            let style =
                format!(r#"<style>body{{background:url("{IMAGE}")}} @import "{IMAGE}";</style>"#);
            let img = format!(
                r#"<img src="{IMAGE}" srcset="https://origin.test/a,b.png 1x, {IMAGE} 2x" style="background:url(&quot;{IMAGE}&quot;)">"#
            );
            document(&style, &img)
        }
        "unwrap-edge-css-refused" => {
            let (style, _) = body.split_once("</style>").unwrap();
            document(&format!("{style}</style>"), &format!("<p>{text}</p>"))
        }
        "unwrap-multipart" => {
            // Only two text leaves change. The preamble, binary and
            // calendar leaves, MIME boundaries and epilogue are opaque.
            let (plain, rest) = body.split_once("<a href=").unwrap();
            let (_, tail) = rest.split_once("</a>").unwrap();
            let plain = String::from_utf8(rewritten(plain.as_bytes(), &[URL])).unwrap();
            let html = document("", &format!(r#"<a href="{text}">link</a>"#));
            format!("{plain}{html}{tail}")
        }
        _ => panic!("missing forward contract for {name}"),
    };
    format!("{headers}\r\n\r\n{expected}").into_bytes()
}
