//! PdfSet v1 outer encryption. The payload is opaque, including signature bytes.
//! No PDF parsing, signature verification, storage or key lookup happens here.
//! The key ID, byte count and SHA-256 are visible in the envelope.

use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, digest};
use std::fmt;
use zeroize::Zeroizing;

/// Maximum plaintext length in bytes (64 MiB).
pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

const MAGIC: &[u8; 8] = b"SJPDFENV";
const VERSION: u8 = 1;
const ALGORITHM: &str = "AES-256-GCM";
const MAX_ID_BYTES: usize = u8::MAX as usize;
const TAG_LEN: usize = 16;
const WRAPPED_LEN: usize = 32 + TAG_LEN;
const PREFIX_LEN: usize = MAGIC.len() + 1 + 2;
const FIXED_HEADER_LEN: usize = 32 + 8 + 12 + 12 + WRAPPED_LEN;

/// Supply both IDs from trusted context. Each must be nonblank and at most
/// 255 UTF-8 bytes. Both are authenticated verbatim and omitted from the frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeBinding {
    pub tenant_id: String,
    pub document_id: String,
}

/// Public metadata. Version 1 fixes the algorithm and both GCM tag lengths.
pub struct EnvelopeHeader {
    pub version: u8,
    pub algorithm: &'static str,
    pub key_id: String,
    pub payload_sha256: [u8; 32],
    pub payload_len: u64,
    pub wrap_nonce: [u8; 12],
    pub content_nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
}

/// A structurally valid but unauthenticated frame. Only [`open_pdf_envelope`]
/// authenticates the metadata and releases plaintext.
pub struct PdfEnvelope<'a> {
    pub header: EnvelopeHeader,
    pub ciphertext_and_tag: &'a [u8],
}

/// Failures carry no input, key material or decrypted bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    EmptyPayload,
    PayloadTooLarge,
    InvalidBinding,
    InvalidKeyId,
    InvalidFormat,
    UnsupportedVersion,
    Truncated,
    WrongKeyId,
    AuthenticationFailed,
    DigestMismatch,
    RngFailure,
    TrailingBytes,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF envelope error: {self:?}")
    }
}

impl std::error::Error for EnvelopeError {}

fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES && !id.trim().is_empty()
}

fn validate_ids(binding: &EnvelopeBinding, key_id: &str) -> Result<(), EnvelopeError> {
    if !valid_id(&binding.tenant_id) || !valid_id(&binding.document_id) {
        return Err(EnvelopeError::InvalidBinding);
    }
    if !valid_id(key_id) {
        return Err(EnvelopeError::InvalidKeyId);
    }
    Ok(())
}

fn payload_size(len: u64) -> Result<usize, EnvelopeError> {
    if len == 0 {
        return Err(EnvelopeError::EmptyPayload);
    }
    if len > MAX_ENVELOPE_PAYLOAD_BYTES as u64 {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    Ok(len as usize)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], EnvelopeError> {
    let (bytes, rest) = input.split_first_chunk().ok_or(EnvelopeError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}

impl<'a> PdfEnvelope<'a> {
    /// Parse one complete frame without allocating a payload buffer.
    pub fn parse(mut input: &'a [u8]) -> Result<Self, EnvelopeError> {
        if take::<8>(&mut input)? != *MAGIC {
            return Err(EnvelopeError::InvalidFormat);
        }
        let [version] = take::<1>(&mut input)?;
        if version != VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        let header_len = usize::from(u16::from_be_bytes(take(&mut input)?));
        if !(FIXED_HEADER_LEN + 1..=FIXED_HEADER_LEN + MAX_ID_BYTES).contains(&header_len) {
            return Err(EnvelopeError::InvalidFormat);
        }
        let (mut fields, ciphertext_and_tag) = input
            .split_at_checked(header_len)
            .ok_or(EnvelopeError::Truncated)?;
        let payload_sha256 = take(&mut fields)?;
        let payload_len = u64::from_be_bytes(take(&mut fields)?);
        let expected = payload_size(payload_len)? + TAG_LEN;
        match ciphertext_and_tag.len().cmp(&expected) {
            std::cmp::Ordering::Less => return Err(EnvelopeError::Truncated),
            std::cmp::Ordering::Greater => return Err(EnvelopeError::TrailingBytes),
            std::cmp::Ordering::Equal => {}
        }
        let wrap_nonce = take(&mut fields)?;
        let content_nonce = take(&mut fields)?;
        let wrapped_dek = take::<WRAPPED_LEN>(&mut fields)?;
        // The key ID consumes the entire remainder of the bounded header.
        let key_id = std::str::from_utf8(fields).map_err(|_| EnvelopeError::InvalidKeyId)?;
        if !valid_id(key_id) {
            return Err(EnvelopeError::InvalidKeyId);
        }
        Ok(Self {
            header: EnvelopeHeader {
                version,
                algorithm: ALGORITHM,
                key_id: key_id.to_owned(),
                payload_sha256,
                payload_len,
                wrap_nonce,
                content_nonce,
                wrapped_dek: wrapped_dek.to_vec(),
            },
            ciphertext_and_tag,
        })
    }
}

/// Unauthenticated lookup hint for a caller-controlled active/retired keyring.
pub fn peek_envelope_key_id(envelope: &[u8]) -> Result<String, EnvelopeError> {
    Ok(PdfEnvelope::parse(envelope)?.header.key_id)
}

enum Purpose {
    Wrap,
    Body,
}

impl EnvelopeHeader {
    fn aad(&self, binding: &EnvelopeBinding, purpose: Purpose) -> aead::Aad<Vec<u8>> {
        let domain = match purpose {
            Purpose::Wrap => b"sjpdfenv-v1-wrap\0",
            Purpose::Body => b"sjpdfenv-v1-body\0",
        };
        let mut bytes = domain.to_vec();
        // All three IDs have already passed valid_id, so byte counts fit u8.
        for id in [&binding.tenant_id, &binding.document_id, &self.key_id] {
            bytes.push(id.len() as u8);
            bytes.extend_from_slice(id.as_bytes());
        }
        bytes.extend_from_slice(&self.payload_sha256);
        bytes.extend_from_slice(&self.payload_len.to_be_bytes());
        if matches!(purpose, Purpose::Body) {
            bytes.extend_from_slice(&self.wrap_nonce);
        }
        aead::Aad::from(bytes)
    }

    fn write_header(&self, out: &mut Vec<u8>) {
        let header_len = FIXED_HEADER_LEN + self.key_id.len();
        out.extend_from_slice(MAGIC);
        out.push(self.version);
        out.extend_from_slice(&(header_len as u16).to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.wrap_nonce);
        out.extend_from_slice(&self.content_nonce);
        out.extend_from_slice(&self.wrapped_dek);
        out.extend_from_slice(self.key_id.as_bytes());
    }

    fn content_key(
        &self,
        kek: &[u8; 32],
        binding: &EnvelopeBinding,
    ) -> Result<aead::LessSafeKey, EnvelopeError> {
        let mut scratch = Zeroizing::new(self.wrapped_dek.clone());
        let dek = aes_key(kek)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(self.wrap_nonce),
                self.aad(binding, Purpose::Wrap),
                &mut scratch,
            )
            .map_err(|_| EnvelopeError::AuthenticationFailed)?;
        aes_key(dek)
    }
}

fn aes_key(bytes: &[u8]) -> Result<aead::LessSafeKey, EnvelopeError> {
    aead::UnboundKey::new(&aead::AES_256_GCM, bytes)
        .map(aead::LessSafeKey::new)
        .map_err(|_| EnvelopeError::AuthenticationFailed)
}

/// Seal the exact input bytes under a fresh DEK. Use a dedicated KEK and
/// rotate it before 2^32 wraps across all writers (random 96-bit GCM nonces).
pub fn seal_pdf_envelope(
    plaintext: &[u8],
    kek: &[u8; 32],
    key_id: &str,
    binding: &EnvelopeBinding,
) -> Result<Vec<u8>, EnvelopeError> {
    let payload_len = plaintext.len() as u64;
    payload_size(payload_len)?;
    validate_ids(binding, key_id)?;
    let mut header = EnvelopeHeader {
        version: VERSION,
        algorithm: ALGORITHM,
        key_id: key_id.to_owned(),
        payload_sha256: digest::digest(&digest::SHA256, plaintext)
            .as_ref()
            .try_into()
            .map_err(|_| EnvelopeError::DigestMismatch)?,
        payload_len,
        wrap_nonce: [0; 12],
        content_nonce: [0; 12],
        wrapped_dek: Vec::with_capacity(WRAPPED_LEN),
    };
    let rng = SystemRandom::new();
    let mut dek = Zeroizing::new([0u8; 32]);
    rng.fill(dek.as_mut())
        .map_err(|_| EnvelopeError::RngFailure)?;
    rng.fill(&mut header.wrap_nonce)
        .map_err(|_| EnvelopeError::RngFailure)?;
    rng.fill(&mut header.content_nonce)
        .map_err(|_| EnvelopeError::RngFailure)?;

    // Initialize the body cipher before overwriting the DEK with its ciphertext.
    let body_key = aes_key(dek.as_ref())?;
    let wrap_tag = aes_key(kek)?
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(header.wrap_nonce),
            header.aad(binding, Purpose::Wrap),
            dek.as_mut(),
        )
        .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    header.wrapped_dek.extend_from_slice(dek.as_ref());
    header.wrapped_dek.extend_from_slice(wrap_tag.as_ref());

    // Reserve the complete frame before copying plaintext. Only transfer
    // ownership of the buffer once the entire body has been encrypted.
    let capacity = PREFIX_LEN + FIXED_HEADER_LEN + key_id.len() + plaintext.len() + TAG_LEN;
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    header.write_header(&mut out);
    let start = out.len();
    out.extend_from_slice(plaintext);
    let tag = body_key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(header.content_nonce),
            header.aad(binding, Purpose::Body),
            &mut out[start..],
        )
        .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    out.extend_from_slice(tag.as_ref());
    Ok(std::mem::take(&mut *out))
}

/// Authenticate both layers, then verify the original byte count and digest.
/// The returned buffer is zeroized on drop, as are failed decryptions.
pub fn open_pdf_envelope(
    envelope: &[u8],
    kek: &[u8; 32],
    expected_key_id: &str,
    binding: &EnvelopeBinding,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    validate_ids(binding, expected_key_id)?;
    let PdfEnvelope {
        header,
        ciphertext_and_tag,
    } = PdfEnvelope::parse(envelope)?;
    if header.key_id != expected_key_id {
        return Err(EnvelopeError::WrongKeyId);
    }
    let body_key = header.content_key(kek, binding)?;
    let mut scratch = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plaintext = body_key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(header.content_nonce),
            header.aad(binding, Purpose::Body),
            &mut scratch,
        )
        .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    if plaintext.len() as u64 != header.payload_len {
        return Err(EnvelopeError::InvalidFormat);
    }
    if digest::digest(&digest::SHA256, plaintext).as_ref() != header.payload_sha256 {
        return Err(EnvelopeError::DigestMismatch);
    }
    scratch.truncate(header.payload_len as usize);
    Ok(scratch)
}

#[cfg(test)]
mod tests {
    use super::EnvelopeError::*;
    use super::*;

    const KEK: &[u8; 32] = &[0x11; 32];
    const KEY_ID: &str = "k1";
    const SIGNED_PDF: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
        1 0 obj\n<< /Type /Catalog /AcroForm << /Fields [2 0 R] >> >>\nendobj\n\
        2 0 obj\n<< /FT /Sig /T (Approval) /V 3 0 R >>\nendobj\n\
        3 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n\
        /ByteRange [0 256 290 64] /Contents <3082012306092A864886F70D01070200> >>\nendobj\n\
        trailer\n<< /Root 1 0 R /Size 4 >>\nstartxref\n308\n%%EOF\r\n";

    fn binding() -> EnvelopeBinding {
        EnvelopeBinding {
            tenant_id: "ab".into(),
            document_id: "c".into(),
        }
    }

    fn sealed() -> Vec<u8> {
        seal_pdf_envelope(SIGNED_PDF, KEK, KEY_ID, &binding()).unwrap()
    }

    fn reject_frame(frame: &[u8], error: EnvelopeError) {
        assert_eq!(peek_envelope_key_id(frame), Err(error));
        assert_eq!(
            open_pdf_envelope(frame, KEK, KEY_ID, &binding()).err(),
            Some(error)
        );
    }

    #[test]
    fn signed_bytes_and_sha256_survive_exactly() {
        let frame = sealed();
        assert_ne!(frame, SIGNED_PDF);
        for marker in [
            b"%PDF-1.7".as_slice(),
            b"/Type /Sig",
            b"3082012306092A864886F70D01070200",
        ] {
            assert!(!frame.windows(marker.len()).any(|window| window == marker));
        }
        let parsed = PdfEnvelope::parse(&frame).unwrap();
        let hash = digest::digest(&digest::SHA256, SIGNED_PDF);
        assert_eq!(parsed.header.version, 1);
        assert_eq!(parsed.header.algorithm, "AES-256-GCM");
        assert_eq!(parsed.header.payload_sha256.as_slice(), hash.as_ref());
        assert_eq!(parsed.header.payload_len, SIGNED_PDF.len() as u64);
        assert_eq!(parsed.ciphertext_and_tag.len(), SIGNED_PDF.len() + 16);
        let opened = open_pdf_envelope(&frame, KEK, KEY_ID, &binding()).unwrap();
        assert_eq!(opened.as_slice(), SIGNED_PDF);
        let opened_hash = digest::digest(&digest::SHA256, &opened);
        assert_eq!(opened_hash.as_ref(), hash.as_ref());
    }

    #[test]
    fn key_lookup_is_only_a_hint_and_wrong_id_precedes_unwrap() {
        let mut frame = sealed();
        assert_eq!(peek_envelope_key_id(&frame).unwrap(), KEY_ID);
        let wrong = &[0x22; 32];
        assert_eq!(
            open_pdf_envelope(&frame, wrong, KEY_ID, &binding()).err(),
            Some(AuthenticationFailed)
        );
        assert_eq!(
            open_pdf_envelope(&frame, KEK, "k2", &binding()).err(),
            Some(WrongKeyId)
        );
        assert_eq!(
            open_pdf_envelope(&frame, wrong, "k2", &binding()).err(),
            Some(WrongKeyId)
        );
        frame[124] = b'2';
        assert_eq!(peek_envelope_key_id(&frame).unwrap(), "k2");
        assert_eq!(
            open_pdf_envelope(&frame, KEK, "k2", &binding()).err(),
            Some(AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_tenant_document_and_ambiguous_concatenation_transplants() {
        let frame = sealed();
        for (tenant, document) in [("xy", "c"), ("ab", "d"), ("a", "bc"), ("ab ", "c")] {
            let other = EnvelopeBinding {
                tenant_id: tenant.into(),
                document_id: document.into(),
            };
            assert_eq!(
                open_pdf_envelope(&frame, KEK, KEY_ID, &other).err(),
                Some(AuthenticationFailed)
            );
        }
    }

    #[test]
    fn bit_flip_at_every_byte_fails_closed() {
        let mut frame = sealed();
        for at in 0..frame.len() {
            frame[at] ^= 1;
            let error = open_pdf_envelope(&frame, KEK, KEY_ID, &binding()).err();
            // Digest, both nonces, wrapped DEK with tag, body and body tag.
            if matches!(at, 11..=42 | 51..=122 | 125..) {
                assert_eq!(error, Some(AuthenticationFailed), "offset {at}");
            } else {
                assert!(error.is_some(), "offset {at}");
            }
            frame[at] ^= 1;
        }
    }

    #[test]
    fn rejects_every_truncation_trailing_bytes_bad_magic_and_unknown_version() {
        let mut frame = sealed();
        for cut in 0..frame.len() {
            reject_frame(&frame[..cut], Truncated);
        }
        frame.push(0);
        reject_frame(&frame, TrailingBytes);
        assert_eq!(frame.pop(), Some(0));
        frame[8] = 2;
        reject_frame(&frame, UnsupportedVersion);
        frame[8] = 1;
        frame[0] ^= 1;
        reject_frame(&frame, InvalidFormat);
    }

    #[test]
    fn rejects_malformed_header_and_unbounded_lengths_before_decryption() {
        let mut frame = sealed();
        for len in [0u16, 112, 368, u16::MAX] {
            frame[9..11].copy_from_slice(&len.to_be_bytes());
            reject_frame(&frame, InvalidFormat);
        }
        frame[9..11].copy_from_slice(&114u16.to_be_bytes());
        for (len, error) in [
            (0, EmptyPayload),
            (64 * 1024 * 1024, Truncated),
            (64 * 1024 * 1024 + 1, PayloadTooLarge),
            (u64::MAX, PayloadTooLarge),
        ] {
            frame[43..51].copy_from_slice(&len.to_be_bytes());
            reject_frame(&frame, error);
        }
        let mut frame = sealed();
        frame[123..125].copy_from_slice(b" \t");
        reject_frame(&frame, InvalidKeyId);
        frame[123] = 0xff;
        reject_frame(&frame, InvalidKeyId);
    }

    #[test]
    fn enforces_payload_and_identifier_bounds_on_input() {
        assert_eq!(
            seal_pdf_envelope(&[], KEK, KEY_ID, &binding()),
            Err(EmptyPayload)
        );
        let too_large = vec![0; MAX_ENVELOPE_PAYLOAD_BYTES + 1];
        assert_eq!(
            seal_pdf_envelope(&too_large, KEK, KEY_ID, &binding()),
            Err(PayloadTooLarge)
        );
        let frame = sealed();
        let oversized = "é".repeat(128);
        for bad in ["", " \n\t", "\u{2003}", oversized.as_str()] {
            assert_eq!(
                seal_pdf_envelope(b"x", KEK, bad, &binding()),
                Err(InvalidKeyId)
            );
            assert_eq!(
                open_pdf_envelope(&frame, KEK, bad, &binding()).err(),
                Some(InvalidKeyId)
            );
            for (tenant, document) in [(bad, "c"), ("ab", bad)] {
                let ctx = EnvelopeBinding {
                    tenant_id: tenant.into(),
                    document_id: document.into(),
                };
                assert_eq!(
                    seal_pdf_envelope(b"x", KEK, KEY_ID, &ctx),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    open_pdf_envelope(&frame, KEK, KEY_ID, &ctx).err(),
                    Some(InvalidBinding)
                );
            }
        }
        let id = "x".repeat(255);
        let ctx = EnvelopeBinding {
            tenant_id: id.clone(),
            document_id: id.clone(),
        };
        let frame = seal_pdf_envelope(&[0xff], KEK, &id, &ctx).unwrap();
        let opened = open_pdf_envelope(&frame, KEK, &id, &ctx).unwrap();
        assert_eq!(opened.as_slice(), &[0xff]);
    }

    #[test]
    fn identical_inputs_get_fresh_deks_and_nonces() {
        fn unwrap_for_comparison(header: &EnvelopeHeader) -> Zeroizing<Vec<u8>> {
            let mut bytes = Zeroizing::new(header.wrapped_dek.clone());
            aes_key(KEK)
                .unwrap()
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(header.wrap_nonce),
                    header.aad(&binding(), Purpose::Wrap),
                    &mut bytes,
                )
                .unwrap();
            bytes.truncate(32);
            bytes
        }

        let first = sealed();
        let second = sealed();
        assert_ne!(first, second);
        let a = PdfEnvelope::parse(&first).unwrap().header;
        let b = PdfEnvelope::parse(&second).unwrap().header;
        assert_ne!(a.wrap_nonce, b.wrap_nonce);
        assert_ne!(a.content_nonce, b.content_nonce);
        assert!(unwrap_for_comparison(&a).as_slice() != unwrap_for_comparison(&b).as_slice());
    }

    #[test]
    fn independent_v1_frame_with_authenticated_wrong_digest_releases_nothing() {
        // Pin the wire layout and both AADs independently of the writer.
        let mut frame = b"SJPDFENV\x01\x00\x72".to_vec();
        let mut metadata = vec![0; 32];
        metadata.extend_from_slice(&1u64.to_be_bytes());
        frame.extend_from_slice(&metadata);
        let wrap_nonce = [1; 12];
        let body_nonce = [2; 12];
        frame.extend_from_slice(&wrap_nonce);
        frame.extend_from_slice(&body_nonce);
        let mut wrap_aad = b"sjpdfenv-v1-wrap\0\x02ab\x01c\x02k1".to_vec();
        wrap_aad.extend_from_slice(&metadata);
        let mut body_aad = b"sjpdfenv-v1-body\0\x02ab\x01c\x02k1".to_vec();
        body_aad.extend_from_slice(&metadata);
        body_aad.extend_from_slice(&wrap_nonce);

        let kek = Zeroizing::new([0x33; 32]);
        let mut dek = Zeroizing::new(vec![0x44; 32]);
        let body_key = aes_key(&dek).unwrap();
        aes_key(kek.as_ref())
            .unwrap()
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(wrap_nonce),
                aead::Aad::from(wrap_aad),
                &mut *dek,
            )
            .unwrap();
        frame.extend_from_slice(&dek);
        frame.extend_from_slice(b"k1");
        let mut body = Zeroizing::new(vec![0xff]);
        body_key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(body_nonce),
                aead::Aad::from(body_aad),
                &mut *body,
            )
            .unwrap();
        frame.extend_from_slice(&body);
        assert_eq!(
            open_pdf_envelope(&frame, &kek, KEY_ID, &binding()).err(),
            Some(DigestMismatch)
        );
    }
}
