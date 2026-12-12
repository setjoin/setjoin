//! Text metadata for indexing. SMTP DATA and blob storage remain byte-oriented.
use setjoin_mime as mime;

pub(crate) struct Headers {
    pub message_id: String,
    pub from: String,
    pub from_name: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub in_reply_to: String,
    pub references: String,
    pub content_type: String,
    pub list_id: String,
    pub vote: String,
}

fn text(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok().filter(|s| !s.contains('\0'))
}

impl Headers {
    pub fn parse(message: &[u8]) -> Option<Self> {
        // Validate the header block separately from any binary payload.
        for line in message.split(|b| *b == b'\n') {
            if line.is_empty() || line == b"\r" {
                break;
            }
            if line.contains(&0) || std::str::from_utf8(line).is_err() {
                return None;
            }
        }
        // Encoded words may decode to invalid text even in an ASCII header.
        let field = |name| text(mime::checked_header(message, name).ok()?);
        let addresses = |name| Some(mime::parse_address_list(field(name)?.as_bytes()));
        let (name, address) = mime::parse_from(field("From")?.as_bytes());
        Some(Self {
            message_id: field("Message-Id")?,
            from: text(address)?,
            from_name: text(name)?,
            to: addresses("To")?,
            cc: addresses("Cc")?,
            bcc: addresses("Bcc")?,
            subject: field("Subject")?,
            in_reply_to: field("In-Reply-To")?,
            references: field("References")?,
            content_type: field("Content-Type")?,
            list_id: field("List-Id")?,
            vote: field("X-Mailserver-Vote-Response")?,
        })
    }
}

/// Opaque MIME parts can contain arbitrary octets. Never invent text for
/// them or alter the original message used for signatures and storage.
pub(crate) fn body(message: &[u8]) -> (String, String) {
    (
        text(mime::extract_body_text(message)).unwrap_or_default(),
        text(mime::extract_body_html(message)).unwrap_or_default(),
    )
}
