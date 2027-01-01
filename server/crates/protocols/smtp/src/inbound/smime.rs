//! Pristine detached-CMS verification, then recipient-owned best-effort harvest.
//! OpenSSL performs signature/digest and chain verification; no custom crypto.
use super::Pipeline;
use openssl::{
    pkcs7::{Pkcs7, Pkcs7Flags},
    stack::{Stack, StackRef},
    x509::{
        store::{X509Store, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
        X509PurposeId, X509StoreContext, X509,
    },
};
use setjoin_certificates::{certificate, fingerprint};
use setjoin_pg::{Type, WorkerPool};
use std::sync::OnceLock;
use x509_parser::extensions::{GeneralName, ParsedExtension};

#[derive(Default)]
pub(crate) struct Verdict {
    pub status: &'static str,
    pub email: String,
    pub emails: Vec<String>,
    pub cn: String,
    pub issuer: String,
    pub leaf: Vec<u8>,
    pub anchor: Vec<u8>,
}
impl Verdict {
    fn apply_revocation(&mut self, revoked: Option<bool>) {
        // Only an explicit negative blocklist result can preserve trust.
        if revoked != Some(false) {
            self.status = "untrusted";
            self.leaf.clear();
            self.anchor.clear();
        }
    }
}
impl Pipeline {
    pub async fn smime(
        &self,
        pool_db: &WorkerPool,
        to: &str,
        from: &str,
        msg: &[u8],
        harvest: bool,
    ) -> Option<Verdict> {
        self.smime_checked(pool_db, to, from, msg, harvest)
            .await
            .map(|(v, _)| v)
    }
    pub(super) async fn smime_checked(
        &self,
        pool_db: &WorkerPool,
        to: &str,
        from: &str,
        msg: &[u8],
        harvest: bool,
    ) -> Option<(Verdict, Vec<u8>)> {
        let (content, signature) = extract(msg)?;
        let domain = match to.rsplit_once('@') {
            Some((_, domain)) => crate::worker_query(
                pool_db,
                "SELECT id FROM domains WHERE lower(name)=lower($1)",
                &[(&domain, Type::TEXT)],
            )
            .await
            .ok()
            .and_then(|r| r.first().and_then(|r| r.try_get(0).ok()))
            .unwrap_or(0),
            None => 0,
        };
        let pool = self
            .config
            .trust_cache
            .pool_with(domain, async {
                crate::worker_query(
                    pool_db,
                    "SELECT cert_pem, fingerprint FROM smime_trust_anchors WHERE domain_id IS NULL OR domain_id=$1::bigint",
                    &[(&domain, Type::INT8)],
                )
                .await
                .unwrap_or_default()
                .iter()
                .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
                .collect()
            })
            .await;
        let roots: Vec<String> = pool.certificates().map(str::to_owned).collect();
        let from = from.to_owned();
        let claimed = from.clone();
        let (mut verdict, content) = tokio::task::spawn_blocking(move || {
            (verify(&content, &signature, &from, &roots), content)
        })
        .await
        .ok()?;
        if verdict.status == "valid" {
            let fp = fingerprint(&verdict.leaf);
            let revoked = crate::worker_query(
                pool_db,
                "SELECT EXISTS(SELECT 1 FROM smime_revocation_blocklist WHERE fingerprint=$1)",
                &[(&fp, Type::TEXT)],
            )
            .await
            .ok()
            .and_then(|rows| rows.first()?.try_get::<_, bool>(0).ok());
            verdict.apply_revocation(revoked);
            if harvest && verdict.status == "valid" {
                // #325: resolve recipient via alias -> direct mailbox -> catch-all.
                let owner = crate::delivery::resolve_recipient_mailbox(pool_db, to)
                    .await
                    .and_then(|(_, user_id)| user_id);
                if let Some(owner) = owner.filter(|id| *id != 0) {
                    let pem = X509::from_der(&verdict.leaf)
                        .and_then(|c| c.to_pem())
                        .ok()
                        .and_then(|p| String::from_utf8(p).ok());
                    if let (Ok(cert), Some(pem)) = (certificate::parse(&verdict.leaf), pem) {
                        let email = claimed.trim().to_lowercase();
                        let before = cert.validity().not_before.timestamp();
                        let after = cert.validity().not_after.timestamp();
                        let _=crate::worker_query(pool_db, "SELECT smime_harvest_recipient_cert($1,$2,$3,$4,to_timestamp($5::bigint::double precision),to_timestamp($6::bigint::double precision))", &[(&owner,Type::INT8),(&email,Type::TEXT),(&pem,Type::TEXT),(&fp,Type::TEXT),(&before,Type::INT8),(&after,Type::INT8)]).await;
                    }
                }
            }
        }
        Some((verdict, content))
    }
}
fn verify(content: &[u8], signature: &[u8], from: &str, roots: &[String]) -> Verdict {
    verify_inner(content, signature, from, roots).unwrap_or_else(|_| Verdict {
        status: "invalid",
        ..Default::default()
    })
}
fn verify_inner(
    content: &[u8],
    signature: &[u8],
    from: &str,
    roots: &[String],
) -> Result<Verdict, ()> {
    // #325: OpenSSL's d2i_PKCS7 accepts trailing octets after the outer CMS
    // ContentInfo TLV; reject any trailing bytes while still permitting valid
    // definite-length DER and indefinite-length BER encodings.
    if !is_single_asn1_element(signature) {
        return Err(());
    }
    let signed = Pkcs7::from_der(signature).map_err(|_| ())?;
    let embedded = signed.signed().and_then(|s| s.certificates()).ok_or(())?;
    let mut clock = None;
    for cert in embedded {
        let bytes = cert.to_der().map_err(|_| ())?;
        let parsed = certificate::parse(&bytes).map_err(|_| ())?;
        let ca = parsed
            .basic_constraints()
            .map_err(|_| ())?
            .is_some_and(|c| c.value.ca);
        if clock.is_none() || !ca {
            clock = Some(parsed.validity().not_before.timestamp());
            if !ca {
                break;
            }
        }
    }
    // Require each embedded certificate to parse, including unused ones.
    for cert in embedded {
        certificate::parse(&cert.to_der().map_err(|_| ())?).map_err(|_| ())?;
    }
    let empty = Stack::new().map_err(|_| ())?;
    let integrity_roots = store(embedded.iter().map(|c| c.to_owned()).collect(), clock)?;
    signed
        .verify(
            &empty,
            &integrity_roots,
            Some(content),
            None,
            Pkcs7Flags::BINARY | Pkcs7Flags::NOVERIFY,
        )
        .map_err(|_| ())?;
    let signers = signed
        .signers(&empty, Pkcs7Flags::empty())
        .map_err(|_| ())?;
    if signers.is_empty() {
        return Err(());
    }
    for leaf in &signers {
        chain(leaf, embedded, &integrity_roots).ok_or(())?;
    }
    let leaf = signers[0].to_der().map_err(|_| ())?;
    let parsed = certificate::parse(&leaf).map_err(|_| ())?;
    let emails = emails(&parsed);
    let mut verdict = Verdict {
        status: "untrusted",
        email: emails.first().cloned().unwrap_or_default(),
        emails: emails.clone(),
        cn: certificate::common_name(parsed.subject()),
        issuer: certificate::common_name(parsed.issuer()),
        ..Default::default()
    };
    let mut trusted = bundled().clone();
    trusted.extend(
        roots
            .iter()
            .filter_map(|p| X509::from_pem(p.as_bytes()).ok()),
    );
    let Ok(trusted) = store(trusted, None) else {
        return Ok(verdict);
    };
    let mut anchor = Vec::new();
    for signer in &signers {
        let Some(path) = chain(signer, embedded, &trusted) else {
            return Ok(verdict);
        };
        for (index, cert) in path.iter().enumerate() {
            let bytes = cert.to_der().map_err(|_| ())?;
            let parsed = certificate::parse(&bytes).map_err(|_| ())?;
            // Apply EmailProtection EKU across the entire chain. Do
            // not enforce OpenSSL's additional S/MIME keyUsage/Netscape policy.
            if parsed
                .extended_key_usage()
                .map_err(|_| ())?
                .is_some_and(|e| !e.value.any && !e.value.email_protection)
            {
                return Ok(verdict);
            }
            if index + 1 < path.len() {
                // Reject MD2/MD5/SHA1 chain signatures (a trust anchor's own
                // self-signature is not verified). OpenSSL auth_level=0 permits
                // small public keys, so enforce signature policy separately.
                let oid = parsed.signature_algorithm.algorithm.to_id_string();
                if matches!(
                    oid.as_str(),
                    "1.2.840.113549.1.1.2"
                        | "1.2.840.113549.1.1.3"
                        | "1.2.840.113549.1.1.4"
                        | "1.2.840.113549.1.1.5"
                        | "1.2.840.10040.4.3"
                        | "1.2.840.10045.4.1"
                ) {
                    return Ok(verdict);
                }
            }
        }
        if anchor.is_empty() {
            anchor = path.last().ok_or(())?.to_der().map_err(|_| ())?;
        }
    }
    if from.trim().is_empty()
        || !emails
            .iter()
            .any(|e| setjoin_authz::address::equal_fold(e.trim(), from.trim()))
    {
        return Ok(verdict);
    }
    verdict.status = "valid";
    verdict.leaf = leaf;
    verdict.anchor = anchor;
    Ok(verdict)
}
fn bundled() -> &'static Vec<X509> {
    static ROOTS: OnceLock<Vec<X509>> = OnceLock::new();
    ROOTS.get_or_init(|| X509::stack_from_pem(include_bytes!("cacert.pem")).unwrap_or_default())
}
fn store(certs: Vec<X509>, time: Option<i64>) -> Result<X509Store, ()> {
    let mut builder = X509StoreBuilder::new().map_err(|_| ())?;
    let mut params = X509VerifyParam::new().map_err(|_| ())?;
    params.set_auth_level(0);
    params.set_purpose(X509PurposeId::ANY).map_err(|_| ())?;
    params
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN | X509VerifyFlags::TRUSTED_FIRST)
        .map_err(|_| ())?;
    if let Some(time) = time {
        params.set_time(time);
    }
    builder.set_param(&params).map_err(|_| ())?;
    for cert in certs {
        builder.add_cert(cert).map_err(|_| ())?;
    }
    Ok(builder.build())
}
fn chain(
    leaf: &openssl::x509::X509Ref,
    embedded: &StackRef<X509>,
    store: &X509Store,
) -> Option<Vec<X509>> {
    let mut context = X509StoreContext::new().ok()?;
    context
        .init(store, leaf, embedded, |c| {
            if !c.verify_cert()? {
                return Ok(None);
            }
            Ok(c.chain().map(|c| c.iter().map(|c| c.to_owned()).collect()))
        })
        .ok()?
}
fn emails(cert: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
    let mut values = Vec::new();
    for extension in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::RFC822Name(email) = name {
                    values.push((*email).to_owned());
                }
            }
        }
    }
    for attr in cert.subject().iter_attributes() {
        if attr.attr_type().to_id_string() == "1.2.840.113549.1.9.1" {
            if let Ok(email) = attr.as_str() {
                values.push(email.to_owned());
            }
        }
    }
    values
}
fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}
fn separator(data: &[u8]) -> Option<(usize, usize)> {
    let crlf = find(data, b"\r\n\r\n");
    find(&data[..crlf.unwrap_or(data.len())], b"\n\n")
        .map(|p| (p, 2))
        .or_else(|| crlf.map(|p| (p, 4)))
}

fn content_types(unfolded: &[u8]) -> impl Iterator<Item = &[u8]> {
    unfolded.split(|b| *b == b'\n').filter_map(|line| {
        let i = line.iter().position(|b| *b == b':')?;
        setjoin_mime::trim_space(&line[..i])
            .eq_ignore_ascii_case(b"content-type")
            .then(|| line[i + 1..].trim_ascii())
    })
}

fn signature_type(media: &[u8]) -> bool {
    media.eq_ignore_ascii_case(b"application/pkcs7-signature")
        || media.eq_ignore_ascii_case(b"application/x-pkcs7-signature")
}

// RFC 2046 §5.1.1: a delimiter occupies a line and may have transport padding.
// Keep the entity bytes intact until canonicalization.
fn take_until_boundary<'a>(
    body: &mut &'a [u8],
    delimiter: &[u8],
    closing: bool,
) -> Option<&'a [u8]> {
    let input = *body;
    let mut offset = 0;
    for line in input.split_inclusive(|&b| b == b'\n') {
        if let Some(tail) = line.strip_prefix(delimiter) {
            let tail = tail
                .strip_suffix(b"\r\n")
                .or_else(|| tail.strip_suffix(b"\n"))
                .unwrap_or(tail);
            let close = tail.strip_prefix(b"--");
            if closing != close.is_some()
                || !close
                    .unwrap_or(tail)
                    .iter()
                    .all(|&b| matches!(b, b' ' | b'\t'))
            {
                return None;
            }
            *body = &input[offset + line.len()..];
            return Some(&input[..offset]);
        }
        offset += line.len();
    }
    None
}

/// Extract only the detached signed entity and its signature.
fn extract(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (header_end, header_sep) = separator(data)?;
    let headers = &data[..header_end];
    // #544: use the body walkers' Content-Type and refuse ambiguous framing.
    if content_types(&setjoin_mime::unfold_headers(headers)).count() != 1 {
        return None;
    }
    let ct = setjoin_mime::extract_header(headers, "Content-Type");
    let (media, params) = setjoin_mime::parse_media_type(&ct).ok()?;
    if !media.eq_ignore_ascii_case(b"multipart/signed")
        || !signature_type(params.get(b"protocol".as_slice())?)
    {
        return None;
    }
    let boundary = params
        .get(b"boundary".as_slice())
        .filter(|b| !b.is_empty())?;
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);

    // RFC 1847 §2.1: exactly two parts in order, with a closing delimiter.
    let mut body = &data[header_end + header_sep..];
    let preamble = take_until_boundary(&mut body, &delimiter, false)?;
    let part = take_until_boundary(&mut body, &delimiter, false)?;
    let signature_part = take_until_boundary(&mut body, &delimiter, true)?;
    if !preamble.trim_ascii().is_empty() || !body.trim_ascii().is_empty() {
        return None;
    }
    let (end, _) = separator(part)?;
    let ct = setjoin_mime::extract_header(&part[..end], "Content-Type");
    if setjoin_mime::parse_media_type(&ct).is_ok_and(|(mt, _)| signature_type(&mt)) {
        return None;
    }
    let (sep, len) = separator(signature_part)?;
    let headers = setjoin_mime::unfold_headers(&signature_part[..sep]);
    let mut types = content_types(&headers);
    let (media, _) = setjoin_mime::parse_media_type(types.next()?).ok()?;
    if !signature_type(&media) || types.next().is_some() {
        return None;
    }
    let signature = setjoin_mime::TransferEncoding::Base64
        .decode(&signature_part[sep + len..])
        .ok()?;
    if signature.is_empty() {
        return None;
    }
    let part = part
        .strip_suffix(b"\r\n")
        .or_else(|| part.strip_suffix(b"\n"))?;
    let mut canonical = Vec::with_capacity(part.len());
    let mut i = 0;
    while i < part.len() {
        if part[i..].starts_with(b"\r\n") {
            i += 1;
        }
        if part[i] == b'\n' {
            canonical.extend_from_slice(b"\r\n");
        } else {
            canonical.push(part[i]);
        }
        i += 1;
    }
    Some((canonical, signature))
}

/// Returns true iff `data` consists of exactly one complete BER/DER ASN.1
/// element (definite or constructed indefinite length) with zero trailing bytes.
fn is_single_asn1_element(data: &[u8]) -> bool {
    fn consume_tlv(data: &[u8], depth: usize) -> Option<usize> {
        if depth > 64 || data.len() < 2 {
            return None;
        }
        let first = data[0];
        let constructed = (first & 0x20) != 0;
        let mut pos = 1usize;
        if (first & 0x1f) == 0x1f {
            let mut tag_bytes = 0usize;
            loop {
                let b = *data.get(pos)?;
                pos += 1;
                tag_bytes += 1;
                if tag_bytes > 8 {
                    return None;
                }
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
        let len_byte = *data.get(pos)?;
        pos += 1;
        if len_byte < 0x80 {
            let end = pos.checked_add(len_byte as usize)?;
            return (end <= data.len()).then_some(end);
        }
        if len_byte == 0x80 {
            if !constructed {
                return None;
            }
            loop {
                if data.get(pos..pos + 2) == Some(&[0x00, 0x00]) {
                    return Some(pos + 2);
                }
                let child_len = consume_tlv(data.get(pos..)?, depth + 1)?;
                pos = pos.checked_add(child_len)?;
            }
        }
        let octets = (len_byte & 0x7f) as usize;
        if octets == 0
            || octets > std::mem::size_of::<usize>()
            || data.len().saturating_sub(pos) < octets
        {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[pos..pos + octets] {
            len = len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        pos += octets;
        let end = pos.checked_add(len)?;
        (end <= data.len()).then_some(end)
    }
    consume_tlv(data, 0) == Some(data.len())
}

pub(super) fn is_signed(data: &[u8]) -> bool {
    let end = separator(data).map_or(0, |(p, _)| p);
    // Even an incomplete multipart/signed declaration requires verification for iMIP.
    content_types(&setjoin_mime::unfold_headers(&data[..end])).any(|value| {
        value
            .split(|&b| b == b';')
            .next()
            .is_some_and(|mt| mt.trim_ascii().eq_ignore_ascii_case(b"multipart/signed"))
            || setjoin_mime::parse_media_type(value).is_ok_and(|(_, params)| {
                params
                    .get(b"protocol".as_slice())
                    .is_some_and(|protocol| signature_type(protocol))
            })
    })
}
pub(super) fn bundled_anchor(anchor: &[u8]) -> bool {
    bundled()
        .iter()
        .any(|c| c.to_der().is_ok_and(|der| der == anchor))
}
#[cfg(test)]
mod tests {
    use super::{bundled, extract, is_signed, Verdict};
    use openssl::asn1::Asn1Time;
    use std::cmp::Ordering;
    #[test]
    fn revocation_requires_an_explicit_clear_result() {
        for revoked in [None, Some(true), Some(false)] {
            let mut verdict = Verdict {
                status: "valid",
                leaf: vec![1],
                anchor: vec![2],
                ..Default::default()
            };
            verdict.apply_revocation(revoked);
            if revoked == Some(false) {
                assert_eq!(verdict.status, "valid");
                assert_eq!(verdict.leaf, [1]);
                assert_eq!(verdict.anchor, [2]);
            } else {
                assert_eq!(verdict.status, "untrusted");
                assert!(verdict.leaf.is_empty());
                assert!(verdict.anchor.is_empty());
            }
        }
    }
    const BUNDLE: &str = include_str!("cacert.pem");
    const AS_OF: &str = "## Certificate data from Mozilla as of: ";
    const REFRESH: &str = "refresh cacert.pem: curl -fsS https://curl.se/ca/cacert.pem -o server/crates/protocols/smtp/src/inbound/cacert.pem";
    #[test]
    fn bundled_roots_parse() {
        let blocks = BUNDLE.matches("-----BEGIN CERTIFICATE-----").count();
        let roots = bundled().len();
        assert_eq!(
            roots, blocks,
            "bundled() parsed {roots} of {blocks} PEM blocks; the bundle is truncated or corrupt"
        );
        assert!(roots > 100, "bundled() parsed only {roots} roots");
    }
    #[test]
    fn bundled_roots_not_expiring_within_30_days() {
        let limit = Asn1Time::days_from_now(30).expect("30-day notAfter limit");
        let expiring: Vec<String> = bundled()
            .iter()
            .filter(|cert| {
                cert.not_after().compare(&limit).expect("compare notAfter") == Ordering::Less
            })
            .map(|cert| {
                let subject = cert
                    .subject_name()
                    .entries()
                    .filter_map(|entry| entry.data().to_string().ok())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("subject={subject} notAfter={}", cert.not_after())
            })
            .collect();
        assert!(
            expiring.is_empty(),
            "{} root(s) expire within 30 days:\n  {}\n{REFRESH}",
            expiring.len(),
            expiring.join("\n  ")
        );
    }
    #[test]
    fn bundled_roots_not_stale() {
        let line = BUNDLE
            .lines()
            .find_map(|line| line.strip_prefix(AS_OF))
            .unwrap_or_else(|| panic!("bundle has no `{AS_OF}` header line; {REFRESH}"));
        let as_of = jiff::civil::DateTime::strptime("%a %b %d %H:%M:%S %Y GMT", line.trim())
            .and_then(|dt| jiff::tz::Offset::UTC.to_timestamp(dt))
            .unwrap_or_else(|err| panic!("cannot parse bundle date {line:?}: {err}"));
        let age = jiff::Timestamp::now().duration_since(as_of);
        assert!(
            (jiff::SignedDuration::ZERO..=jiff::SignedDuration::from_hours(183 * 24))
                .contains(&age),
            "CA bundle as of {line} is {} days old (allowed 0..=183; a future date is invalid); {REFRESH}",
            age.as_secs() / 86_400
        );
    }
    const HEAD: &str = "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"b\"\r\n\r\n";
    const SIGNED: &str = "--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n";
    const SIGNATURE: &str = "--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n";
    const UNSIGNED: &str = "Content-Type: text/plain\r\n\r\nclick https://evil.example\r\n";
    fn message(parts: &[&str], tail: &str) -> Vec<u8> {
        format!("{HEAD}{}--b--\r\n{tail}", parts.concat()).into_bytes()
    }
    #[test]
    fn exactly_the_signed_part_and_the_signature_extract() {
        for tail in ["", "\r\n", "  \r\n\r\n"] {
            let (content, signature) = extract(&message(&[SIGNED, SIGNATURE], tail)).expect(tail);
            assert_eq!(content, b"Content-Type: text/plain\r\n\r\nhello");
            assert_eq!(signature, b"ABC");
        }
    }
    #[test]
    fn signed_pair_requires_order_and_a_complete_closing_line() {
        for tail in ["", "--b", "--b-", "--b--junk\r\n", "--b\r\n--b--\r\n"] {
            let data = format!("{HEAD}{SIGNED}{SIGNATURE}{tail}");
            assert!(extract(data.as_bytes()).is_none(), "{tail:?}");
        }
        assert!(extract(&message(&[SIGNATURE, SIGNED], "")).is_none());
        assert!(extract(&message(&[SIGNED, "--b\r\nextra\r\n", SIGNATURE], "")).is_none());
        let inline = SIGNATURE.trim_end();
        assert!(extract(&message(&[SIGNED, inline], "")).is_none());
    }
    #[test]
    fn signed_mime_uses_the_first_separator_and_only_boundary_lines() {
        let head = HEAD
            .replace("\r\n", "\n")
            .replace("protocol=", "Protocol=")
            .replace("application/pkcs7", "Application/X-PKCS7");
        let data = format!("{head}{SIGNED}a--b\r\n{SIGNATURE}--b-- \t\r\n");
        assert!(is_signed(data.as_bytes()));
        let (content, signature) = extract(data.as_bytes()).unwrap();
        assert_eq!(content, b"Content-Type: text/plain\r\n\r\nhello\r\na--b");
        assert_eq!(signature, b"ABC");
    }
    #[test]
    fn signature_declarations_belong_to_their_content_types() {
        let wrong = HEAD.replace("multipart/signed", "multipart/mixed");
        let data = format!("{wrong}{SIGNED}{SIGNATURE}--b--\r\n");
        assert!(is_signed(data.as_bytes()));
        assert!(extract(data.as_bytes()).is_none());
        let incomplete = HEAD.replace("protocol=", "other=");
        let data = format!("{incomplete}{SIGNED}{SIGNATURE}--b--\r\n");
        assert!(is_signed(data.as_bytes()));
        assert!(extract(data.as_bytes()).is_none());
        let wrong = SIGNATURE.replace("Content-Type:", "X-Note:");
        assert!(extract(&message(&[SIGNED, &wrong], "")).is_none());
    }
    #[test]
    fn nothing_unsigned_may_ride_on_a_valid_signature() {
        // #544: parts after the closing boundary, extra parts and a second signature are
        // outside the signed pair, so the message is not fully signed (never extracted).
        let after_text = message(&[SIGNED, SIGNATURE], UNSIGNED);
        let after_part = message(&[SIGNED, SIGNATURE], &format!("--b\r\n{UNSIGNED}--b--\r\n"));
        let between = message(&[SIGNED, &format!("--b\r\n{UNSIGNED}"), SIGNATURE], "");
        let before = message(&[&format!("--b\r\n{UNSIGNED}"), SIGNED, SIGNATURE], "");
        let twice = message(&[SIGNED, SIGNATURE, SIGNATURE], "");
        for (name, data) in [
            ("text after the closing boundary", after_text),
            ("a part after the closing boundary", after_part),
            ("an unsigned part between content and signature", between),
            ("an unsigned part before the signed content", before),
            ("a second signature", twice),
        ] {
            assert!(extract(&data).is_none(), "{name}");
        }
    }
    #[test]
    fn an_unsigned_part_cannot_hide_behind_a_second_content_type_or_the_preamble() {
        // #544: the body walkers frame the message by the first Content-Type (any case,
        // unfolded). The attack names multipart/mixed first and puts its part in the
        // preamble of the signed message; none of these may extract.
        let signed = "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"b\"\r\n";
        let attack = format!("--B\r\n{UNSIGNED}--B--\r\n");
        let body = format!("{SIGNED}{SIGNATURE}--b--\r\n");
        let lower =
            format!("content-type: multipart/mixed; boundary=B\r\n{signed}\r\n{attack}{body}");
        let folded =
            format!("Content-Type: multipart/mixed;\r\n boundary=B\r\n{signed}\r\n{attack}{body}");
        let after =
            format!("{signed}Content-Type: multipart/mixed; boundary=B\r\n\r\n{attack}{body}");
        let preamble = format!("{signed}\r\n{attack}{body}");
        for (name, data) in [
            ("lowercase", lower),
            ("folded", folded),
            ("second header after", after),
            ("preamble only", preamble),
        ] {
            assert!(extract(data.as_bytes()).is_none(), "{name}");
        }
        // One header in any case, folded or not, with a blank preamble still verifies.
        for header in [
            "content-type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"b\"\r\n",
            "Content-Type: multipart/signed;\r\n protocol=\"application/pkcs7-signature\"; boundary=b\r\n",
        ] {
            let data = format!("{header}\r\n\r\n{body}");
            assert!(extract(data.as_bytes()).is_some(), "{header}");
        }
    }
}
