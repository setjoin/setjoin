//! Supervised background workers and config listeners owned by `setjoin-mail-security` (#684).

pub mod dmarc_report;
pub mod smime_trust;
pub mod spam_trainer;
pub mod tls_rpt;

/// Queue payload committed together with retirement of the reported observations.
pub struct ReportMail<'a> {
    pub message_id: &'a str,
    pub from: &'a str,
    pub rcpts: &'a [String],
    pub raw: &'a str,
}

/// RFC 2045 wraps each full 57-byte input chunk into a 76-character MIME line.
fn folded_base64(data: &[u8]) -> String {
    use base64::Engine as _;
    let mut body = String::new();
    for block in data.chunks(57) {
        if !body.is_empty() {
            body.push_str("\r\n");
        }
        base64::engine::general_purpose::STANDARD.encode_string(block, &mut body);
    }
    body
}
