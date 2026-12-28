//! Opt-in HTTPS selection for one trusted tenant route and one certificate
//! snapshot. Rebuild on rotation or authorization changes. Abort on refusal,
//! without falling back to another certificate or an unnegotiated protocol.
#![forbid(unsafe_code)]

use rustls::{
    client::verify_server_name, pki_types::DnsName, server::ParsedCertificate, sign::CertifiedKey,
};
use std::sync::Arc;

const MAX_NAME_BYTES: usize = 253;
// Same inventory limit as certificate issuance, including duplicates.
const MAX_SANS: usize = 256;
const MAX_LEAF_BYTES: usize = 1 << 20;

/// Fixed diagnostics only. Never forward certificate parser errors to callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidHostname,
    InvalidCertificate,
    Unauthorized,
    MissingSni,
    InvalidAlpn,
    Capacity,
}

/// Keep the same guard for request authority checks on this connection.
pub struct Guard {
    tenant_id: i64,
    hostname: String,
    require_sni: bool,
    key: Arc<CertifiedKey>,
}

#[must_use]
pub struct Selection {
    pub key: Arc<CertifiedKey>,
    pub alpn: &'static [u8],
}

pub(crate) fn dns_name(name: &str) -> Result<DnsName<'_>, Error> {
    if name.len() > MAX_NAME_BYTES || !name.is_ascii() {
        return Err(Error::InvalidHostname);
    }
    // rustls checks label lengths, hyphen placement and numeric final labels.
    // It also permits underscores and a final dot, which are not route names.
    let dns = DnsName::try_from(name).map_err(|_| Error::InvalidHostname)?;
    if name.ends_with('.') || name.contains('_') {
        return Err(Error::InvalidHostname);
    }
    // This crate has no url/IDNA dependency. Refuse unverified A-labels and
    // the remaining WHATWG IPv4 forms (hexadecimal, including bare 0x).
    if name.split('.').any(|label| {
        label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
    }) {
        return Err(Error::InvalidHostname);
    }
    let (_, last) = name.rsplit_once('.').ok_or(Error::InvalidHostname)?;
    if last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Error::InvalidHostname);
    }
    Ok(dns)
}

fn san_matches(san: &str, hostname: &str) -> Result<bool, Error> {
    if san.len() > MAX_NAME_BYTES {
        return Err(Error::InvalidCertificate);
    }
    let wildcard = san.strip_prefix("*.");
    let base = wildcard.unwrap_or(san);
    dns_name(base).map_err(|_| Error::InvalidCertificate)?;
    if wildcard.is_none() {
        return Ok(hostname.eq_ignore_ascii_case(base));
    }
    if !base.contains('.') {
        return Err(Error::InvalidCertificate);
    }
    Ok(hostname
        .split_once('.')
        .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(base)))
}

impl Guard {
    /// Bind a trusted certificate owner, exact route and complete authorized
    /// DNS SAN inventory. Never derive these from the ClientHello. The key must
    /// already be provisioned and validated for serving. WebPKI additionally
    /// checks the route against the actual leaf, independent of the inventory.
    /// Optional SNI is only for a listener pinned to this exact default route.
    pub fn new(
        tenant_id: i64,
        hostname: &str,
        require_sni: bool,
        authorized_sans: &[&str],
        key: Arc<CertifiedKey>,
    ) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::Unauthorized);
        }
        if !(1..=MAX_SANS).contains(&authorized_sans.len()) {
            return Err(Error::InvalidCertificate);
        }
        let dns = dns_name(hostname)?;
        let mut authorized = false;
        for san in authorized_sans {
            // A matching entry cannot hide malformed policy later in the list.
            authorized |= san_matches(san, hostname)?;
        }
        if !authorized {
            return Err(Error::Unauthorized);
        }
        let leaf = key
            .cert
            .first()
            .filter(|der| der.len() <= MAX_LEAF_BYTES)
            .ok_or(Error::InvalidCertificate)?;
        let cert = ParsedCertificate::try_from(leaf).map_err(|_| Error::InvalidCertificate)?;
        verify_server_name(&cert, &dns.into()).map_err(|_| Error::Unauthorized)?;

        let mut canonical = String::new();
        canonical
            .try_reserve_exact(hostname.len())
            .map_err(|_| Error::Capacity)?;
        canonical.push_str(hostname);
        canonical.make_ascii_lowercase();
        Ok(Self {
            tenant_id,
            hostname: canonical,
            require_sni,
            key,
        })
    }

    /// Supply an independently resolved tenant, original SNI and the complete
    /// ALPN offer. Only an absent SNI extension may take the pinned default
    /// route. Require a nonempty offer of distinct `h2` and/or `http/1.1`
    /// tokens, preferring `h2` regardless of order.
    pub fn select<'a>(
        &self,
        tenant_id: i64,
        sni: Option<&str>,
        offered_alpn: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Selection, Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::Unauthorized);
        }
        match sni {
            None if self.require_sni => return Err(Error::MissingSni),
            Some(name) => self.check_hostname(name)?,
            None => {}
        }
        let alpn = select_alpn(offered_alpn)?;
        Ok(Selection {
            key: Arc::clone(&self.key),
            alpn,
        })
    }

    /// Check each HTTP Host or :authority after strict port separation, before
    /// dispatch, including every HTTP/2 stream. No other SAN can expand scope.
    pub fn check_authority(&self, tenant_id: i64, hostname: &str) -> Result<(), Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::Unauthorized);
        }
        self.check_hostname(hostname)
    }

    fn check_hostname(&self, name: &str) -> Result<(), Error> {
        dns_name(name)?;
        if !self.hostname.eq_ignore_ascii_case(name) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

// Frontend preference order. Only two distinct offers can pass, so even an
// unbounded iterator is rejected by its third item at the latest.
fn select_alpn<'a>(offers: impl IntoIterator<Item = &'a [u8]>) -> Result<&'static [u8], Error> {
    let mut h2 = false;
    let mut http1 = false;
    for offer in offers {
        match offer {
            b"h2" if !h2 => h2 = true,
            b"http/1.1" if !http1 => http1 = true,
            _ => return Err(Error::InvalidAlpn),
        }
    }
    if h2 {
        Ok(b"h2")
    } else if http1 {
        Ok(b"http/1.1")
    } else {
        Err(Error::InvalidAlpn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "mail.example.test";
    const OTHER: &str = "other.example.test";
    const H2: &[u8] = b"h2";
    const HTTP1: &[u8] = b"http/1.1";

    fn key(sans: &[&str]) -> Arc<CertifiedKey> {
        let names: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
        let pair = rcgen::generate_simple_self_signed(names).unwrap();
        crate::validate_pem_pair(
            pair.cert.pem().as_bytes(),
            pair.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn selection_pins_owner_name_and_key_even_with_another_valid_san() {
        let key = key(&[HOST, OTHER]);
        let guard = Guard::new(7, "Mail.Example.Test", true, &[OTHER, HOST], key.clone()).unwrap();
        assert_eq!(guard.hostname, HOST);
        let chosen = guard
            .select(7, Some("MAIL.EXAMPLE.TEST"), [HTTP1, H2])
            .unwrap();
        assert!(Arc::ptr_eq(&chosen.key, &key));
        assert_eq!(chosen.alpn, H2);
        assert_eq!(guard.check_authority(7, "MAIL.example.test"), Ok(()));
        for (tenant, name) in [(8, HOST), (0, HOST), (-1, HOST), (7, OTHER)] {
            assert_eq!(
                guard.select(tenant, Some(name), [H2]).err(),
                Some(Error::Unauthorized)
            );
            assert_eq!(
                guard.check_authority(tenant, name),
                Err(Error::Unauthorized)
            );
        }
        for tenant in [0, -1] {
            assert_eq!(
                Guard::new(tenant, HOST, true, &[HOST], key.clone()).err(),
                Some(Error::Unauthorized)
            );
        }
    }

    #[test]
    fn optional_sni_only_allows_absence_for_the_bound_tenant() {
        let key = key(&[HOST]);
        let required = Guard::new(7, HOST, true, &[HOST], key.clone()).unwrap();
        assert_eq!(
            required.select(7, None, [H2]).err(),
            Some(Error::MissingSni)
        );
        let optional = Guard::new(7, HOST, false, &[HOST], key).unwrap();
        assert_eq!(optional.select(7, None, [HTTP1]).unwrap().alpn, HTTP1);
        assert!(optional.select(8, None, [H2]).is_err());
        assert!(optional.select(7, Some(OTHER), [H2]).is_err());
        assert!(optional.select(7, Some(""), [H2]).is_err());
        assert!(optional.select(7, None, []).is_err());
    }

    #[test]
    fn refuses_invalid_names_on_all_inputs() {
        let key = key(&[HOST]);
        let guard = Guard::new(7, HOST, false, &[HOST], key.clone()).unwrap();
        for bad in [
            "",
            ".",
            ".test",
            "localhost",
            "host",
            "a..test",
            "mail.example.test.",
            " mail.test",
            "mail.test ",
            "a_b.test",
            "-a.test",
            "a-.test",
            "a.test:443",
            "a@test",
            "a.test/path",
            "a%2etest",
            "a.test\0",
            "a\r\n.test",
            "a\t.test",
            "a\u{7f}.test",
            "a\u{85}.test",
            "a\u{202e}.test",
            "a\u{200b}.test",
            "a\u{115f}.test",
            "a\u{1160}.test",
            "a\u{3164}.test",
            "a\u{ffa0}.test",
            "a\u{fe0f}.test",
            "a\u{e0100}.test",
            "a\u{e0fff}.test",
            "a\u{3002}test",
            "é.test",
            "xN--a.test",
            "192.0.2.1",
            "192.1",
            "0300.0.2.1",
            "3221225985",
            "0xC0000201",
            "0x",
            "192.0.2.0X1",
            "a.0xFFFFFFFFF",
            "a.123",
            "999.999.999.999",
            "[2001:db8::1]",
            "2001:db8::1",
            "::ffff:192.0.2.1",
            "*",
            "*.test",
            "*a.test",
            "a.*.test",
            "*.*.example.test",
            "*..example.test",
        ] {
            assert_eq!(
                guard.select(7, Some(bad), [H2]).err(),
                Some(Error::InvalidHostname)
            );
            assert_eq!(guard.check_authority(7, bad), Err(Error::InvalidHostname));
            assert_eq!(
                Guard::new(7, bad, true, &[HOST], key.clone()).err(),
                Some(Error::InvalidHostname)
            );
            assert_eq!(
                Guard::new(7, HOST, true, &[HOST, bad], key.clone()).err(),
                Some(Error::InvalidCertificate)
            );
        }
    }

    #[test]
    fn hostname_and_inventory_boundaries_are_inclusive() {
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(max.len(), 253);
        assert!(dns_name(&max).is_ok());
        assert!(dns_name(&format!("{max}b")).is_err());
        assert!(dns_name(&format!("{label}a.test")).is_err());
        assert!(san_matches(&format!("*.{max}"), HOST).is_err());
        let key = key(&[HOST]);
        assert!(Guard::new(7, HOST, true, &[HOST; MAX_SANS], key.clone()).is_ok());
        assert!(Guard::new(7, HOST, true, &[HOST; MAX_SANS + 1], key.clone()).is_err());
        assert!(Guard::new(7, HOST, true, &[], key).is_err());
    }

    #[test]
    fn wildcard_covers_exactly_one_label_and_never_expands_the_route() {
        let pattern = "*.EXAMPLE.test";
        let key = key(&["*.example.test"]);
        let guard = Guard::new(7, HOST, true, &[pattern], key).unwrap();
        assert!(guard.select(7, Some(HOST), [H2]).is_ok());
        assert!(guard.select(7, Some(pattern), [H2]).is_err());
        assert!(guard.select(7, Some(OTHER), [H2]).is_err());
        assert!(guard.check_authority(7, OTHER).is_err());
        for name in [
            "example.test",
            "a.b.example.test",
            "a.badexample.test",
            "a.example.test.evil",
        ] {
            assert_eq!(san_matches(pattern, name), Ok(false));
        }
    }

    #[test]
    fn authorization_and_actual_leaf_must_both_cover_the_route() {
        for (route, authorized, actual) in [
            (HOST, OTHER, HOST),
            (HOST, HOST, OTHER),
            ("mail.test", "mail.test", "*.test"),
        ] {
            let error = Guard::new(7, route, true, &[authorized], key(&[actual])).err();
            assert_eq!(error, Some(Error::Unauthorized));
            assert_eq!(format!("{error:?}"), "Some(Unauthorized)");
        }
        let mut empty = key(&[HOST]);
        Arc::make_mut(&mut empty).cert.clear();
        assert_eq!(
            Guard::new(7, HOST, true, &[HOST], empty).err(),
            Some(Error::InvalidCertificate)
        );
    }

    #[test]
    fn alpn_requires_a_complete_exact_offer_and_prefers_h2() {
        assert_eq!(select_alpn([H2]), Ok(H2));
        assert_eq!(select_alpn([HTTP1]), Ok(HTTP1));
        assert_eq!(select_alpn([H2, HTTP1]), Ok(H2));
        assert_eq!(select_alpn([HTTP1, H2]), Ok(H2));
        assert_eq!(select_alpn([]), Err(Error::InvalidAlpn));
        assert_eq!(select_alpn([H2, H2]), Err(Error::InvalidAlpn));
        assert_eq!(select_alpn([HTTP1, H2, HTTP1]), Err(Error::InvalidAlpn));
        for bad in [
            b"".as_slice(),
            b"H2",
            b"h2\0",
            b"h2 ",
            b"h2c",
            b"h3",
            b"http/1",
            b"HTTP/1.1",
            b"http/1.1\r",
            b"\xff",
            &[b'a'; 256],
        ] {
            assert_eq!(select_alpn([bad]), Err(Error::InvalidAlpn));
            assert_eq!(select_alpn([H2, bad]), Err(Error::InvalidAlpn));
        }
    }
}
