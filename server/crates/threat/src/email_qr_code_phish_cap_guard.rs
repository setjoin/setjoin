//! Offline screening of all QR images in one email, across MIME parts. Bound
//! extraction with the same limits and withhold on incomplete decoding. Supply
//! original symbol bytes, including duplicates, before any URI normalization.
//!
//! Accept ASCII HTTP(S) URIs on default ports without userinfo or fragments.
//! Paths and queries may carry percent-encoded UTF-8. Hosts must be public
//! DNS names without IDN labels, canonical IPv4, or native global IPv6.
//!
//! A pass permits neither delivery nor a fetch. DNS answers and redirects still
//! need independent screening and address pinning at connection time.
#![forbid(unsafe_code)]

use crate::qr_phish_redirect_guard as qr;
pub use qr::{Denial, MAX_DECODED_BYTES, MAX_PAYLOAD_BYTES, MAX_QR_CODES};
use std::net::IpAddr;

pub const MAX_QR_IMAGES: usize = MAX_QR_CODES;

/// Trusted, positive, inclusive limits for one message.
#[derive(Clone, Copy)]
pub struct DecodePolicy {
    /// A multi-symbol image consumes one image slot.
    pub max_qr_images: usize,
    /// Raw bytes in any single decoded symbol.
    pub max_payload_bytes: usize,
    /// Sum of raw symbol lengths across all images, including duplicates.
    pub max_decoded_bytes: usize,
}

/// All symbols in one QR-bearing image. An empty group fails closed.
#[derive(Clone, Copy)]
pub struct QrImage<'a> {
    pub payloads: &'a [&'a [u8]],
}

/// Reject the whole message on any failure. TooManyCodes covers both the
/// configured image ceiling and the independent hard limit on total symbols.
pub fn inspect_message(policy: DecodePolicy, images: &[QrImage<'_>]) -> Result<(), Denial> {
    if !(1..=MAX_QR_IMAGES).contains(&policy.max_qr_images)
        || !(1..=MAX_PAYLOAD_BYTES).contains(&policy.max_payload_bytes)
        || !(1..=MAX_DECODED_BYTES).contains(&policy.max_decoded_bytes)
        || policy.max_payload_bytes > policy.max_decoded_bytes
    {
        return Err(Denial::InvalidPolicy);
    }
    if images.len() > policy.max_qr_images {
        return Err(Denial::TooManyCodes);
    }

    // Bound the entire inventory before walking even the first symbol list.
    let mut count = 0usize;
    for image in images {
        if image.payloads.is_empty() {
            return Err(Denial::InvalidUrl);
        }
        count = count
            .checked_add(image.payloads.len())
            .filter(|&n| n <= MAX_QR_CODES)
            .ok_or(Denial::TooManyCodes)?;
    }
    let mut payloads = Vec::new();
    payloads
        .try_reserve(count)
        .map_err(|_| Denial::AtCapacity)?;
    for image in images {
        payloads.extend_from_slice(image.payloads);
    }

    // One shared preflight charges every raw byte before parsing. It checks
    // HTTP(S) syntax, escaped UTF-8, canonical IPv4 and public destinations
    // using the url::Host::parse special-host parser through reqwest::Url.
    qr::inspect_message(
        qr::DecodePolicy {
            max_qr_codes: MAX_QR_CODES,
            max_payload_bytes: policy.max_payload_bytes,
            max_decoded_bytes: policy.max_decoded_bytes,
        },
        &payloads,
    )?;
    for payload in payloads {
        check_email_authority(payload)?;
    }
    Ok(())
}

// The shared guard already required an ASCII authority without escapes,
// userinfo or backslashes. Check only that authority, never the path/query.
fn check_email_authority(payload: &[u8]) -> Result<(), Denial> {
    let raw = std::str::from_utf8(payload).map_err(|_| Denial::InvalidUrl)?;
    let (_, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUrl)?;
    if let Some(bracketed) = authority.strip_prefix('[') {
        // Even a public IPv4 destination must use its native spelling.
        let (literal, _) = bracketed.split_once(']').ok_or(Denial::InvalidUrl)?;
        let ip = literal.parse::<IpAddr>().map_err(|_| Denial::InvalidUrl)?;
        if ip.to_canonical().is_ipv4() {
            return Err(Denial::UnsafeDestination);
        }
    } else if authority.split('.').any(|label| {
        label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
    }) {
        return Err(Denial::UnsafeDestination);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: DecodePolicy = DecodePolicy {
        max_qr_images: MAX_QR_IMAGES,
        max_payload_bytes: MAX_PAYLOAD_BYTES,
        max_decoded_bytes: MAX_DECODED_BYTES,
    };
    const LINK: &[u8] = b"https://links.example.com/a%20b";
    const IMAGE: QrImage<'static> = QrImage { payloads: &[LINK] };

    fn screen(payload: &[u8]) -> Result<(), Denial> {
        inspect_message(
            POLICY,
            &[QrImage {
                payloads: &[payload],
            }],
        )
    }

    #[test]
    fn accepts_public_http_targets_and_distinguishes_path_from_authority() {
        assert_eq!(inspect_message(POLICY, &[]), Ok(()));
        for link in [
            "HtTp://Example.com:80/xn--bcher-kva?next=@localhost",
            "HTTPS://example.com:443/%E6%96%87?q=a%20b",
            "https://1.1.1.1/",
            "https://[2606:4700:4700::1111]:443/",
        ] {
            assert_eq!(screen(link.as_bytes()), Ok(()));
        }
    }

    #[test]
    fn rejects_invalid_limits_even_without_images() {
        for n in [0, usize::MAX] {
            for policy in [
                DecodePolicy {
                    max_qr_images: n,
                    ..POLICY
                },
                DecodePolicy {
                    max_payload_bytes: n,
                    ..POLICY
                },
                DecodePolicy {
                    max_decoded_bytes: n,
                    ..POLICY
                },
            ] {
                assert_eq!(inspect_message(policy, &[]), Err(Denial::InvalidPolicy));
            }
        }
        let inconsistent = DecodePolicy {
            max_decoded_bytes: MAX_PAYLOAD_BYTES - 1,
            ..POLICY
        };
        assert_eq!(
            inspect_message(inconsistent, &[]),
            Err(Denial::InvalidPolicy)
        );
    }

    #[test]
    fn bounds_images_and_symbols_independently_including_duplicates() {
        let one = DecodePolicy {
            max_qr_images: 1,
            ..POLICY
        };
        let full = QrImage {
            payloads: &[LINK; MAX_QR_CODES],
        };
        assert_eq!(inspect_message(one, &[full]), Ok(()));
        assert_eq!(inspect_message(one, &[IMAGE; 2]), Err(Denial::TooManyCodes));
        assert_eq!(inspect_message(POLICY, &[IMAGE; MAX_QR_IMAGES]), Ok(()));
        assert_eq!(
            inspect_message(POLICY, &[IMAGE; MAX_QR_IMAGES + 1]),
            Err(Denial::TooManyCodes)
        );
        assert_eq!(
            inspect_message(POLICY, &[full, IMAGE]),
            Err(Denial::TooManyCodes)
        );
        assert_eq!(
            inspect_message(POLICY, &[IMAGE, QrImage { payloads: &[] }]),
            Err(Denial::InvalidUrl)
        );
    }

    #[test]
    fn raw_byte_limits_apply_across_images_before_parsing() {
        let pair = QrImage {
            payloads: &[LINK, LINK],
        };
        let exact = DecodePolicy {
            max_qr_images: 2,
            max_payload_bytes: LINK.len(),
            max_decoded_bytes: LINK.len() * 3,
        };
        assert_eq!(inspect_message(exact, &[IMAGE, pair]), Ok(()));
        let smaller = DecodePolicy {
            max_decoded_bytes: exact.max_decoded_bytes - 1,
            ..exact
        };
        assert_eq!(
            inspect_message(smaller, &[IMAGE, pair]),
            Err(Denial::DecodeBudgetExceeded)
        );
        let shorter = DecodePolicy {
            max_payload_bytes: LINK.len() - 1,
            ..exact
        };
        let bad = QrImage {
            payloads: &[b"bad"],
        };
        assert_eq!(
            inspect_message(shorter, &[bad, IMAGE]),
            Err(Denial::PayloadTooLarge)
        );
        let mut payload = LINK.to_vec();
        payload.resize(MAX_PAYLOAD_BYTES, b'x');
        let full = QrImage {
            payloads: &[payload.as_slice(); MAX_DECODED_BYTES / MAX_PAYLOAD_BYTES],
        };
        assert_eq!(inspect_message(POLICY, &[full]), Ok(()));
        assert_eq!(
            inspect_message(POLICY, &[full, IMAGE]),
            Err(Denial::DecodeBudgetExceeded)
        );
        payload.push(b'x');
        assert_eq!(screen(&payload), Err(Denial::PayloadTooLarge));
    }

    #[test]
    fn one_bad_symbol_rejects_every_image() {
        for raw in [
            "",
            "JaVaScRiPt:alert(1)",
            "data:text/html,hello",
            "blob:https://example.com/id",
            "file:///document",
            "smb://example.com/share",
            "ftp://example.com/",
            "mailto:user@example.com",
            "//example.com/",
            "https:///example.com/",
            "https://example.com@other.example.com/",
            "https://@example.com/",
            "https://example.com\\@other.example.com/",
            "https://example.com:22/",
            "https://example.com/%zz",
            "https://example.com/%ff",
        ] {
            let last = QrImage {
                payloads: &[LINK, raw.as_bytes()],
            };
            assert_eq!(
                inspect_message(POLICY, &[IMAGE, last]),
                Err(Denial::InvalidUrl)
            );
        }
        assert_eq!(screen(b"https://example.com/\xff"), Err(Denial::InvalidUrl));
    }

    #[test]
    fn refuses_special_names_private_ranges_and_mapped_even_if_public() {
        for host in [
            "localhost",
            "a.LocalHost",
            "metadata.google.internal",
            "instance-data.example.com",
            "metadata.example.com",
            "host.local",
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.64.0.0",
            "100.127.255.255",
            "192.0.2.1",
            "224.0.0.1",
            "[::1]",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[2001:db8::1]",
            "[::ffff:169.254.169.254]",
            "[::ffff:1.1.1.1]",
            "[0:0:0:0:0:FFFF:101:101]:443",
        ] {
            assert_eq!(
                screen(format!("https://{host}/").as_bytes()),
                Err(Denial::UnsafeDestination)
            );
        }
    }

    #[test]
    fn rejects_noncanonical_ipv4_and_idna_spellings_in_any_label() {
        for host in [
            "127.1",
            "0x01010101",
            "16843009",
            "01.01.01.01",
            "1.1.1.1.",
            "%31.1.1.1",
            "p\u{430}ypal.com",
            "pay\u{3bf}ut.com",
            "xn--bcher-kva.example.com",
            "shop.XN--BCHER-KVA.com:443",
            "shop.%78n--bcher-kva.com",
        ] {
            assert!(screen(format!("https://{host}/").as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_literal_and_percent_encoded_invisibles() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let escaped: String = c.to_string().bytes().map(|b| format!("%{b:02X}")).collect();
            for value in [c.to_string(), escaped] {
                assert_eq!(
                    screen(format!("https://example.com/?q={value}").as_bytes()),
                    Err(Denial::InvalidUrl)
                );
            }
        }
    }

    #[test]
    fn diagnostics_are_fixed_codes_only() {
        let result = screen(b"https://user@example.com/?body=private");
        assert_eq!(format!("{result:?}"), "Err(InvalidUrl)");
        let result = screen(b"https://xn--bcher-kva.example.com/private?user=a@example.com");
        assert_eq!(format!("{result:?}"), "Err(UnsafeDestination)");
    }
}
