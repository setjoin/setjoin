//! Admission after private staging and before each Chat attachment download.
//! Cap reads at the effective limit before buffering. Supply current server
//! policy, verified identity, effective membership and AV evidence together.
//! On download resolve the attachment through a visible, live message in the
//! requested channel. A blob digest alone never establishes visibility.
//! Recheck at publication or delivery and use only the exact verified bytes.
//! Only PNG and JPEG can be previewed. PDF, plain text and opaque binary
//! downloads always require attachment disposition. Reject other declarations.
#![forbid(unsafe_code)]

pub use crate::channel_federation_policy::MAX_ATTACHMENT_BYTES;
pub use crate::reaction_pin_policy::{Actor, Channel, Membership};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

pub struct UploadScanGate {
    pub channel: Channel,
    pub actor: Actor,
    /// None for missing, revoked or unentitled membership, including when
    /// attachments are disabled. Read-only members cannot publish uploads.
    pub membership: Option<Membership>,
    /// Inclusive remaining budget, bounded by the Chat message ceiling.
    pub max_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub channel: Channel,
    pub sha256: &'a str,
    pub size_bytes: u64,
    pub mime_type: &'a str,
    /// Complete immutable content, including for HEAD or range decisions.
    pub body: &'a [u8],
}

/// Current server AV decision. Map absent, stale or failed scans to Unknown.
/// Never deserialize this evidence from an upload or message payload.
#[derive(Clone, Copy)]
pub enum ScanVerdict {
    Clean { channel: Channel, sha256: [u8; 32] },
    Pending,
    Quarantined,
    Infected,
    Unknown,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DownloadPlan {
    pub content_type: &'static str,
    pub content_disposition: &'static str,
    pub x_content_type_options: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidPolicy,
    InvalidSize,
    ScanRequired,
    InvalidDigest,
    UnsafeType,
}

impl UploadScanGate {
    pub fn admit_upload(&self, file: Attachment<'_>, scan: ScanVerdict) -> Result<(), Denial> {
        self.verify(file, scan, true).map(|_| ())
    }

    /// An explicit preview request can only opt in to a verified raster type.
    /// Emit all three headers together and never reflect client metadata.
    pub fn admit_download(
        &self,
        file: Attachment<'_>,
        scan: ScanVerdict,
        request_inline: bool,
    ) -> Result<DownloadPlan, Denial> {
        let content_type = self.verify(file, scan, false)?;
        let inline = request_inline && matches!(content_type, "image/png" | "image/jpeg");
        Ok(DownloadPlan {
            content_type,
            content_disposition: if inline { "inline" } else { "attachment" },
            x_content_type_options: "nosniff",
        })
    }

    fn verify(
        &self,
        file: Attachment<'_>,
        scan: ScanVerdict,
        upload: bool,
    ) -> Result<&'static str, Denial> {
        let member = self.membership.ok_or(Denial::AccessDenied)?;
        if self.channel.tenant_id <= 0
            || self.channel.channel_id <= 0
            || self.actor.tenant_id != self.channel.tenant_id
            || self.actor.user_id <= 0
            || self.actor.guest
            || member.user_id != self.actor.user_id
            || member.channel != self.channel
            || file.channel != self.channel
            || (upload && !member.can_post)
        {
            return Err(Denial::AccessDenied);
        }
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&self.max_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_bytes).contains(&file.size_bytes)
            || usize::try_from(file.size_bytes) != Ok(file.body.len())
        {
            return Err(Denial::InvalidSize);
        }
        let ScanVerdict::Clean { channel, sha256 } = scan else {
            return Err(Denial::ScanRequired);
        };
        if channel != self.channel {
            return Err(Denial::AccessDenied);
        }
        let Digest(expected) = Digest::from_hex(file.sha256).map_err(|_| Denial::InvalidDigest)?;
        if expected == [0; 32] || expected != sha256 {
            return Err(Denial::InvalidDigest);
        }
        let content_type = checked_type(file.mime_type, file.body)?;
        let actual: [u8; 32] = Sha256::digest(file.body).into();
        if actual != expected {
            return Err(Denial::InvalidDigest);
        }
        Ok(content_type)
    }
}

pub(super) fn jpeg_framing(body: &[u8]) -> bool {
    let [0xff, 0xd8, 0xff, 0xc0..=0xcf | 0xdb..=0xfe, segment @ .., 0xff, 0xd9] = body else {
        return false;
    };
    // The first segment length includes its own two bytes. The next marker
    // must still fit before the end-of-image marker.
    let Some(length) = segment.first_chunk() else {
        return false;
    };
    let size = usize::from(u16::from_be_bytes(*length));
    size >= 2 && matches!(segment.get(size..), Some([0xff, 0xc0..=0xfe, ..]))
}

/// Check file signatures and boundaries, without attempting to decode images
/// or parse documents. A generic binary declaration can never gain a preview.
fn checked_type(mime: &str, body: &[u8]) -> Result<&'static str, Denial> {
    if mime.is_empty() || mime.len() > 127 {
        return Err(Denial::UnsafeType);
    }
    if mime.eq_ignore_ascii_case("application/octet-stream") {
        return Ok("application/octet-stream");
    }
    let detected = if body.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && body.len() >= 45
        && body.ends_with(b"\0\0\0\0IEND\xaeB\x60\x82")
    {
        "image/png"
    } else if jpeg_framing(body) {
        "image/jpeg"
    } else if body.starts_with(b"%PDF-") && body.trim_ascii_end().ends_with(b"%%EOF") {
        "application/pdf"
    } else if mime.eq_ignore_ascii_case("text/plain") && plain_text(body) {
        "text/plain"
    } else {
        return Err(Denial::UnsafeType);
    };
    if !mime.eq_ignore_ascii_case(detected) {
        return Err(Denial::UnsafeType);
    }
    Ok(detected)
}

fn plain_text(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let start = text.trim_start();
    !start.is_empty()
        && !["<", "#!", "%PDF-", "MZ", "GIF87a", "GIF89a"]
            .iter()
            .any(|prefix| start.starts_with(prefix))
        && !text.chars().any(|c| {
            (!matches!(c, '\t' | '\n' | '\r') && c.is_control())
                || matches!(
                    c,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reaction_pin_policy::Role;

    const CHANNEL: Channel = Channel {
        tenant_id: 7,
        channel_id: 11,
    };
    const ACTOR: Actor = Actor {
        tenant_id: 7,
        user_id: 13,
        guest: false,
    };
    const MEMBER: Membership = Membership {
        channel: CHANNEL,
        user_id: 13,
        role: Role::Member,
        can_post: true,
    };
    const GATE: UploadScanGate = UploadScanGate {
        channel: CHANNEL,
        actor: ACTOR,
        membership: Some(MEMBER),
        max_bytes: MAX_ATTACHMENT_BYTES,
    };
    const FILE: Attachment<'static> = Attachment {
        channel: CHANNEL,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        size_bytes: 3,
        mime_type: "text/plain",
        body: b"abc",
    };
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x04\0\0\0\
        \xb5\x1c\x0c\x02\0\0\0\x0bIDATx\xdac\x64\xf8\x0f\0\x01\x05\x01\x01\x27\x18\xe3\x66\
        \0\0\0\0IEND\xaeB\x60\x82";

    fn clean(body: &[u8]) -> ScanVerdict {
        ScanVerdict::Clean {
            channel: CHANNEL,
            sha256: Sha256::digest(body).into(),
        }
    }

    fn denied(gate: &UploadScanGate, file: Attachment<'_>, scan: ScanVerdict, reason: Denial) {
        assert_eq!(gate.admit_upload(file, scan), Err(reason));
        for inline in [false, true] {
            assert_eq!(gate.admit_download(file, scan, inline), Err(reason));
        }
    }

    #[test]
    fn only_current_clean_scans_admit_even_an_inline_candidate() {
        let hex = format!("{:x}", Sha256::digest(PNG));
        let image = Attachment {
            body: PNG,
            size_bytes: PNG.len() as u64,
            mime_type: "image/png",
            sha256: &hex,
            ..FILE
        };
        for scan in [
            ScanVerdict::Pending,
            ScanVerdict::Quarantined,
            ScanVerdict::Infected,
            ScanVerdict::Unknown,
        ] {
            denied(&GATE, image, scan, Denial::ScanRequired);
        }
        denied(&GATE, image, clean(FILE.body), Denial::InvalidDigest);
    }

    #[test]
    fn channel_must_match_on_policy_membership_attachment_and_scan() {
        for channel in [
            Channel {
                tenant_id: 8,
                ..CHANNEL
            },
            Channel {
                channel_id: 12,
                ..CHANNEL
            },
        ] {
            let scan = clean(FILE.body);
            let wrong_member = Membership { channel, ..MEMBER };
            denied(
                &UploadScanGate { channel, ..GATE },
                FILE,
                scan,
                Denial::AccessDenied,
            );
            denied(
                &UploadScanGate {
                    membership: Some(wrong_member),
                    ..GATE
                },
                FILE,
                scan,
                Denial::AccessDenied,
            );
            denied(
                &GATE,
                Attachment { channel, ..FILE },
                scan,
                Denial::AccessDenied,
            );
            denied(
                &GATE,
                FILE,
                ScanVerdict::Clean {
                    channel,
                    sha256: Sha256::digest(FILE.body).into(),
                },
                Denial::AccessDenied,
            );
        }
    }

    #[test]
    fn matching_invalid_ids_are_not_authority() {
        for (tenant_id, channel_id) in [(0, 11), (7, -1)] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let gate = UploadScanGate {
                channel,
                actor: Actor { tenant_id, ..ACTOR },
                membership: Some(Membership { channel, ..MEMBER }),
                ..GATE
            };
            let scan = ScanVerdict::Clean {
                channel,
                sha256: Sha256::digest(FILE.body).into(),
            };
            denied(
                &gate,
                Attachment { channel, ..FILE },
                scan,
                Denial::AccessDenied,
            );
        }
    }

    #[test]
    fn denied_access_precedes_scan_and_metadata_errors() {
        for gate in [
            UploadScanGate {
                membership: None,
                ..GATE
            },
            UploadScanGate {
                actor: Actor {
                    guest: true,
                    ..ACTOR
                },
                ..GATE
            },
            UploadScanGate {
                actor: Actor {
                    tenant_id: 8,
                    ..ACTOR
                },
                ..GATE
            },
            UploadScanGate {
                actor: Actor {
                    user_id: 14,
                    ..ACTOR
                },
                ..GATE
            },
            UploadScanGate {
                actor: Actor {
                    user_id: 0,
                    ..ACTOR
                },
                membership: Some(Membership {
                    user_id: 0,
                    ..MEMBER
                }),
                ..GATE
            },
        ] {
            denied(&gate, FILE, clean(FILE.body), Denial::AccessDenied);
            denied(
                &gate,
                Attachment {
                    size_bytes: 0,
                    ..FILE
                },
                ScanVerdict::Pending,
                Denial::AccessDenied,
            );
        }
    }

    #[test]
    fn read_only_members_cannot_publish() {
        let gate = UploadScanGate {
            membership: Some(Membership {
                can_post: false,
                ..MEMBER
            }),
            ..GATE
        };
        let scan = clean(FILE.body);
        assert_eq!(gate.admit_upload(FILE, scan), Err(Denial::AccessDenied));
        assert!(gate.admit_download(FILE, scan, false).is_ok());
    }

    #[test]
    fn limits_apply_to_the_complete_exact_object() {
        let scan = clean(FILE.body);
        for max_bytes in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            denied(
                &UploadScanGate { max_bytes, ..GATE },
                FILE,
                scan,
                Denial::InvalidPolicy,
            );
        }
        let exact = UploadScanGate {
            max_bytes: 3,
            ..GATE
        };
        assert_eq!(exact.admit_upload(FILE, scan), Ok(()));
        assert!(exact.admit_download(FILE, scan, false).is_ok());
        denied(
            &UploadScanGate {
                max_bytes: 2,
                ..GATE
            },
            FILE,
            scan,
            Denial::InvalidSize,
        );
        for size_bytes in [0, 2, 4, u64::MAX] {
            denied(
                &GATE,
                Attachment { size_bytes, ..FILE },
                scan,
                Denial::InvalidSize,
            );
        }
        denied(
            &GATE,
            Attachment {
                body: b"",
                size_bytes: 0,
                ..FILE
            },
            scan,
            Denial::InvalidSize,
        );
    }

    #[test]
    fn digest_is_canonical_and_bound_to_both_scan_and_body() {
        let scan = clean(FILE.body);
        for sha256 in [
            "",
            &FILE.sha256.to_ascii_uppercase(),
            &"g".repeat(64),
            &"a".repeat(63),
            &"a".repeat(65),
            &format!("{}\u{202e}", "a".repeat(61)),
        ] {
            denied(
                &GATE,
                Attachment { sha256, ..FILE },
                scan,
                Denial::InvalidDigest,
            );
        }
        denied(
            &GATE,
            Attachment {
                body: b"abd",
                ..FILE
            },
            scan,
            Denial::InvalidDigest,
        );
        denied(&GATE, FILE, clean(b"abd"), Denial::InvalidDigest);
    }

    #[test]
    fn only_matching_raster_previews_can_be_inline() -> Result<(), Denial> {
        for (mime_type, body, canonical, disposition) in [
            ("ImAgE/PNG", PNG, "image/png", "inline"),
            (
                "image/jpeg",
                b"\xff\xd8\xff\xe0\0\x07JFIF\0\xff\xdb\0\x03\0\xff\xd9",
                "image/jpeg",
                "inline",
            ),
            (
                "application/pdf",
                b"%PDF-1.7\n%%EOF\n",
                "application/pdf",
                "attachment",
            ),
            ("text/plain", b"abc", "text/plain", "attachment"),
            ("text/plain", b"hello\n", "text/plain", "attachment"),
            ("text/plain", b"a\r\nb", "text/plain", "attachment"),
            ("text/plain", b"a\tb", "text/plain", "attachment"),
            (
                "application/octet-stream",
                PNG,
                "application/octet-stream",
                "attachment",
            ),
        ] {
            let hex = format!("{:x}", Sha256::digest(body));
            let file = Attachment {
                channel: CHANNEL,
                mime_type,
                body,
                size_bytes: body.len() as u64,
                sha256: &hex,
            };
            let scan = clean(body);
            GATE.admit_upload(file, scan)?;
            for inline in [false, true] {
                let plan = GATE.admit_download(file, scan, inline)?;
                assert_eq!(plan.content_type, canonical);
                assert_eq!(
                    plan.content_disposition,
                    if inline { disposition } else { "attachment" }
                );
                assert_eq!(plan.x_content_type_options, "nosniff");
            }
            let revoked = UploadScanGate {
                membership: None,
                ..GATE
            };
            denied(&revoked, file, scan, Denial::AccessDenied);
        }
        Ok(())
    }

    #[test]
    fn clean_scan_cannot_override_bad_mime_or_magic() {
        for (mime, body) in [
            ("image/jpeg", PNG),
            ("image/png", b"\x89PNG\r\n\x1a\n"),
            ("image/jpeg", b"\xff\xd8\xff\xe0truncated"),
            ("image/jpeg", b"\xff\xd8\xff\xe0\xff\xd9"),
            ("image/jpeg", b"\xff\xd8\xff\xe0\0\x01\xff\xda\xff\xd9"),
            ("image/jpeg", b"\xff\xd8\xff\xe0JFIF\0\xff\xd9"),
            ("image/jpeg", b"\xff\xd8\xff\xe0\0\x02\xff\xd9"),
            ("image/jpeg", b"\xff\xd8\xff\xe0\0\x02ab\xff\xd9"),
            ("image/jpeg", b"\xff\xd8\xff<script>\xff\xd9"),
            (
                "image/jpeg",
                b"\xff\xd8\xff\xe0\0\x02\xff\xda\xff\xd9<html>",
            ),
            ("application/pdf", b"%PDF-1.7"),
            ("text/plain", b"%PDF-1.7%%EOF"),
            ("text/plain", b" <script>"),
            ("text/plain", b"MZbinary"),
            ("text/plain", b"\xff"),
            ("text/plain", b"a\x00b"),
            ("text/plain", b"a\x0bb"),
            ("text/plain", "a\u{2028}b".as_bytes()),
            ("text/plain", "a\u{2029}b".as_bytes()),
            ("text/plain", "a\u{202e}b".as_bytes()),
            ("text/plain", "a\u{2066}b".as_bytes()),
            ("image/svg+xml", b"<svg/>"),
            ("text/html", b"<html>"),
            ("image/png; charset=utf-8", PNG),
            ("image/png\r\nX: injected", PNG),
            ("image/png\u{2028}", PNG),
            ("image/png\u{2029}", PNG),
            ("image/png\u{202e}", PNG),
            ("", PNG),
        ] {
            let hex = format!("{:x}", Sha256::digest(body));
            let file = Attachment {
                channel: CHANNEL,
                mime_type: mime,
                body,
                size_bytes: body.len() as u64,
                sha256: &hex,
            };
            denied(&GATE, file, clean(body), Denial::UnsafeType);
        }
    }
}
