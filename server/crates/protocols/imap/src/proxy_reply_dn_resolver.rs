//! EX13-06 (#1554). Project already authorized directory and envelope data.
//! The host supplies fresh access evidence on each read and rotates generation
//! on selection, grant, directory or routing changes. No delivery authority.

use std::collections::{HashMap, HashSet};

pub const MAX_RECIPIENTS: usize = 50_000;
pub const MAX_PROXIES_PER_RECIPIENT: usize = 128;
pub const MAX_TOTAL_PROXIES: usize = 200_000;
pub const MAX_ENVELOPE_ADDRESSES: usize = 256;
const MAX_DN_BYTES: usize = 1024;
const MAX_SMTP_BYTES: usize = 254;
const MAX_PROXY_BYTES: usize = MAX_DN_BYTES + "X500:".len();
const IMCEAEX: &str = "IMCEAEX-";

/// The mailbox is the viewer's selection, independent of the recipient ID.
/// Mark revoked if access to the selection or the supplied evidence was revoked.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: i64,
    pub user_id: i64,
    pub generation: u64,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub binding: Binding,
    pub recipient_id: i64,
    pub legacy_exchange_dn: Option<&'a str>,
    pub proxy_addresses: &'a [&'a str],
}

/// Parsed address fields only. None means absent, never a parsing failure.
/// Bcc stays outside the visible projection, as in the listener.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub binding: Binding,
    pub from: &'a str,
    pub sender: Option<&'a str>,
    pub reply_to: Option<&'a [&'a str]>,
    pub to: &'a [&'a str],
    pub cc: &'a [&'a str],
}

#[derive(Debug, Eq, PartialEq)]
pub struct NormalizedEnvelope<'a> {
    pub from: &'a str,
    pub sender: &'a str,
    pub reply_to: Vec<&'a str>,
    pub to: Vec<&'a str>,
    pub cc: Vec<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    Denied,
    LimitExceeded,
    InvalidSnapshot,
    InvalidAddress,
    Unresolved,
}

use ResolveError::*;

#[derive(Eq, Hash, PartialEq)]
enum Key {
    Smtp(String),
    Dn(String),
}

pub struct ReplyResolver<'a> {
    binding: Binding,
    imceaex_domain: &'a str,
    primary_by_key: HashMap<Key, &'a str>,
}

impl<'a> ReplyResolver<'a> {
    /// Index the entire visible snapshot or fail. Never choose a winner by row order.
    pub fn build(
        binding: Binding,
        imceaex_domain: &'a str,
        rows: &[Recipient<'a>],
    ) -> Result<Self, ResolveError> {
        if binding.revoked
            || binding.tenant_id <= 0
            || binding.company_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == 0
        {
            return Err(Denied);
        }
        if rows.len() > MAX_RECIPIENTS {
            return Err(LimitExceeded);
        }
        if rows.iter().any(|row| row.binding != binding) {
            return Err(Denied);
        }
        if !valid_domain(imceaex_domain) {
            return Err(InvalidSnapshot);
        }
        let mut remaining = MAX_TOTAL_PROXIES;
        for row in rows {
            let count = row.proxy_addresses.len();
            if count > MAX_PROXIES_PER_RECIPIENT || count > remaining {
                return Err(LimitExceeded);
            }
            remaining -= count;
        }

        let mut resolver = Self {
            binding,
            imceaex_domain,
            primary_by_key: HashMap::new(),
        };
        let mut owners = HashSet::new();
        for row in rows {
            if row.recipient_id <= 0 || !owners.insert(row.recipient_id) {
                return Err(InvalidSnapshot);
            }
            resolver.index(row).ok_or(InvalidSnapshot)?;
        }
        Ok(resolver)
    }

    fn index(&mut self, row: &Recipient<'a>) -> Option<()> {
        let mut primary = None;
        let mut keys = Vec::new();
        for &raw in row.proxy_addresses {
            if raw.len() > MAX_PROXY_BYTES || !printable(raw) {
                return None;
            }
            let (scheme, value) = raw.split_once(':')?;
            if scheme.eq_ignore_ascii_case("smtp") {
                let key = self.smtp_key(value)?;
                // Only the exact uppercase prefix declares a primary.
                if scheme == "SMTP" {
                    if primary.is_some() || !matches!(key, Key::Smtp(_)) {
                        return None;
                    }
                    primary = Some(value);
                }
                keys.push(key);
            } else if scheme.eq_ignore_ascii_case("x500") {
                keys.push(dn_key(value)?);
            } else if scheme.eq_ignore_ascii_case("sip") {
                // Non-mail proxies consume budget but never supply reply keys.
                if !valid_mailbox(value) {
                    return None;
                }
            } else if scheme.is_empty()
                || !scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
                || value.trim().is_empty()
            {
                return None;
            }
        }
        let primary = primary?;
        if let Some(current) = row.legacy_exchange_dn {
            let key = dn_key(current)?;
            // Exchange can also list this owner's current DN in X500 history.
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        for key in keys {
            if self.primary_by_key.insert(key, primary).is_some() {
                return None;
            }
        }
        Some(())
    }

    /// Return the directory spelling of the primary. Unknown SMTP addresses
    /// and unresolved legacy names never pass through as reply targets.
    pub fn resolve(&self, live: Binding, target: &str) -> Result<&'a str, ResolveError> {
        if live != self.binding {
            return Err(Denied);
        }
        if target.len() > MAX_PROXY_BYTES {
            return Err(LimitExceeded);
        }
        if !printable(target) || target.trim() != target {
            return Err(InvalidAddress);
        }
        let key = if target.starts_with('/') {
            // Slash and equals are legal in SMTP local parts. Require a prefix
            // when a bare address could belong to either namespace.
            match (dn_key(target), valid_mailbox(target)) {
                (Some(key), false) => key,
                (None, true) => Key::Smtp(target.to_ascii_lowercase()),
                _ => return Err(InvalidAddress),
            }
        } else {
            match target.split_once(':') {
                Some((scheme, dn))
                    if scheme.eq_ignore_ascii_case("x500") || scheme.eq_ignore_ascii_case("ex") =>
                {
                    dn_key(dn)
                }
                Some((scheme, value)) if scheme.eq_ignore_ascii_case("smtp") => {
                    self.smtp_key(value)
                }
                Some(_) => None,
                None => self.smtp_key(target),
            }
            .ok_or(InvalidAddress)?
        };
        self.primary_by_key.get(&key).copied().ok_or(Unresolved)
    }

    /// Preserve order and multiplicity. Only absent Sender and Reply-To
    /// inherit From. Discard the whole projection on any failed lookup.
    pub fn normalize_envelope(
        &self,
        live: Binding,
        envelope: &Envelope<'_>,
    ) -> Result<NormalizedEnvelope<'a>, ResolveError> {
        if live != self.binding || envelope.binding != live {
            return Err(Denied);
        }
        let mut remaining = MAX_ENVELOPE_ADDRESSES - 1 - usize::from(envelope.sender.is_some());
        for list in [
            envelope.reply_to.unwrap_or_default(),
            envelope.to,
            envelope.cc,
        ] {
            remaining = remaining.checked_sub(list.len()).ok_or(LimitExceeded)?;
        }
        let resolve_list = |list: &[&str]| {
            list.iter()
                .map(|address| self.resolve(live, address))
                .collect::<Result<Vec<_>, _>>()
        };
        let from = self.resolve(live, envelope.from)?;
        Ok(NormalizedEnvelope {
            from,
            sender: match envelope.sender {
                Some(sender) => self.resolve(live, sender)?,
                None => from,
            },
            reply_to: match envelope.reply_to {
                Some([]) => return Err(InvalidAddress),
                Some(list) => resolve_list(list)?,
                None => vec![from],
            },
            to: resolve_list(envelope.to)?,
            cc: resolve_list(envelope.cc)?,
        })
    }

    fn smtp_key(&self, value: &str) -> Option<Key> {
        if value.len() > MAX_SMTP_BYTES {
            return None;
        }
        if value
            .get(..IMCEAEX.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(IMCEAEX))
        {
            let (payload, domain) = value.get(IMCEAEX.len()..)?.split_once('@')?;
            if !domain.eq_ignore_ascii_case(self.imceaex_domain) {
                return None;
            }
            return decode_imceaex(payload);
        }
        valid_mailbox(value).then(|| Key::Smtp(value.to_ascii_lowercase()))
    }
}

fn printable(value: &str) -> bool {
    value.bytes().all(|b| (b' '..=b'~').contains(&b))
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_mailbox(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    value.len() <= MAX_SMTP_BYTES
        && local.len() <= 64
        && !local.split('.').any(str::is_empty)
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
        && valid_domain(domain)
}

fn dn_key(raw: &str) -> Option<Key> {
    if raw.len() > MAX_DN_BYTES || !printable(raw) {
        return None;
    }
    let dn = raw.trim();
    for part in dn.strip_prefix('/')?.split('/') {
        let (name, value) = part.split_once('=')?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || value.trim().is_empty()
        {
            return None;
        }
    }
    Some(Key::Dn(dn.to_ascii_lowercase()))
}

// MS-OXCMAIL §2.1.3.1.2. Decode once. Reject alternate encodings of literals
// and separators so malformed IMCEAEX never becomes a plain SMTP alias.
fn decode_imceaex(payload: &str) -> Option<Key> {
    let literal = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'-');
    let mut bytes = payload.bytes();
    let mut dn = String::with_capacity(payload.len());
    while let Some(byte) = bytes.next() {
        let decoded = match byte {
            b'_' => b'/',
            b'+' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                let escaped = (digit()? * 16 + digit()?) as u8;
                if literal(escaped) || escaped == b'/' {
                    return None;
                }
                escaped
            }
            b if literal(b) => b,
            _ => return None,
        };
        dn.push(char::from(decoded));
    }
    if dn.trim() != dn {
        return None;
    }
    dn_key(&dn)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: Binding = Binding {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
        user_id: 4,
        generation: 5,
        revoked: false,
    };
    const DOMAIN: &str = "example.org";
    const PRIMARY: &str = "Ada@Example.ORG";
    const ALIAS: &str = "alias@example.org";
    const CURRENT: &str = "/O=Org/OU=Group/CN=Ada";
    const OLD: &str = "/o=Org/cn=A_B+20 (Old)";
    const WIRE: &str = "IMCEAEX-_o=Org_cn=A+5FB+2B20+20+28Old+29@example.org";
    const ADA: Recipient<'static> = Recipient {
        binding: LIVE,
        recipient_id: 11,
        legacy_exchange_dn: Some(CURRENT),
        proxy_addresses: &[
            "smtp:alias@example.org",
            "SMTP:Ada@Example.ORG",
            "X500:/o=Org/cn=A_B+20 (Old)",
            "SIP:voice@example.org",
            "Custom:value",
        ],
    };
    const BOB: Recipient<'static> = Recipient {
        binding: LIVE,
        recipient_id: 12,
        legacy_exchange_dn: None,
        proxy_addresses: &[
            "SMTP:bob@example.org",
            "smtp:IMCEAEX-_o=Org_cn=B@example.org",
        ],
    };
    const MESSAGE: Envelope<'static> = Envelope {
        binding: LIVE,
        from: ALIAS,
        sender: None,
        reply_to: None,
        to: &[],
        cc: &[],
    };

    fn resolver() -> Result<ReplyResolver<'static>, ResolveError> {
        ReplyResolver::build(LIVE, DOMAIN, &[ADA, BOB])
    }

    #[test]
    fn resolves_only_to_the_declared_primary() -> Result<(), ResolveError> {
        let index = resolver()?;
        for target in [
            PRIMARY,
            "ada@example.org",
            ALIAS,
            "SMTP:ALIAS@EXAMPLE.ORG",
            CURRENT,
            "ex:/o=org/ou=group/cn=ADA",
            OLD,
            "x500:/O=ORG/CN=A_B+20 (OLD)",
            WIRE,
            "smtp:imceaex-_O=ORG_CN=a+5fb+2b20+20+28old+29@EXAMPLE.ORG",
        ] {
            assert_eq!(index.resolve(LIVE, target), Ok(PRIMARY), "{target}");
        }
        assert_eq!(index.resolve(LIVE, "/o=org/cn=b"), Ok("bob@example.org"));
        for target in [
            "other@example.org",
            "voice@example.org",
            "/o=org/cn=missing",
            "/o=Org/cn=A_B+20  (Old)",
            "IMCEAEX-_cn=missing@example.org",
        ] {
            assert_eq!(index.resolve(LIVE, target), Err(Unresolved));
        }
        Ok(())
    }

    #[test]
    fn rejects_conflicting_owners_in_either_order() -> Result<(), ResolveError> {
        let row = Recipient {
            proxy_addresses: &["SMTP:Ada@Example.ORG", "x500:/o=ORG/ou=group/cn=ada"],
            ..ADA
        };
        let index = ReplyResolver::build(LIVE, DOMAIN, &[row])?;
        assert_eq!(index.resolve(LIVE, CURRENT), Ok(PRIMARY));
        for conflict in [
            Recipient {
                recipient_id: ADA.recipient_id,
                ..BOB
            },
            Recipient {
                legacy_exchange_dn: Some(OLD),
                ..BOB
            },
            Recipient {
                legacy_exchange_dn: Some(CURRENT),
                ..BOB
            },
            Recipient {
                proxy_addresses: &["SMTP:ALIAS@EXAMPLE.ORG"],
                ..BOB
            },
            Recipient {
                proxy_addresses: &["SMTP:b@example.org", "smtp:ada@example.org"],
                ..BOB
            },
            Recipient {
                proxy_addresses: &["SMTP:b@example.org", "x500:/o=org/ou=group/cn=ada"],
                ..BOB
            },
        ] {
            for rows in [[ADA, conflict], [conflict, ADA]] {
                assert_eq!(
                    ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
                    Some(InvalidSnapshot)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_or_invalid_authority_before_indexing() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..LIVE
            },
            Binding {
                company_id: -1,
                ..LIVE
            },
            Binding {
                mailbox_id: 0,
                ..LIVE
            },
            Binding {
                user_id: -1,
                ..LIVE
            },
            Binding {
                generation: 0,
                ..LIVE
            },
            Binding {
                revoked: true,
                ..LIVE
            },
        ] {
            assert_eq!(
                ReplyResolver::build(binding, DOMAIN, &[]).err(),
                Some(Denied)
            );
        }
        for domain in ["", "local", ".example.org", "bad-.org", "a..org", "x.org\r"] {
            assert_eq!(
                ReplyResolver::build(LIVE, domain, &[ADA]).err(),
                Some(InvalidSnapshot)
            );
        }
        for row in [
            Recipient {
                recipient_id: 0,
                ..ADA
            },
            Recipient {
                legacy_exchange_dn: Some("/cn="),
                ..ADA
            },
        ] {
            assert_eq!(
                ReplyResolver::build(LIVE, DOMAIN, &[row]).err(),
                Some(InvalidSnapshot)
            );
        }
    }

    #[test]
    fn checks_each_row_live_access_and_message_even_after_success() -> Result<(), ResolveError> {
        let index = resolver()?;
        assert_eq!(index.resolve(LIVE, CURRENT), Ok(PRIMARY));
        for binding in [
            Binding {
                tenant_id: 9,
                ..LIVE
            },
            Binding {
                company_id: 9,
                ..LIVE
            },
            Binding {
                mailbox_id: 9,
                ..LIVE
            },
            Binding { user_id: 9, ..LIVE },
            Binding {
                generation: 4,
                ..LIVE
            },
            Binding {
                generation: 6,
                ..LIVE
            },
            Binding {
                revoked: true,
                ..LIVE
            },
        ] {
            let rows = [ADA, Recipient { binding, ..BOB }];
            assert_eq!(
                ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
                Some(Denied)
            );
            assert_eq!(index.resolve(binding, WIRE), Err(Denied));
            assert_eq!(index.resolve(binding, ""), Err(Denied));
            assert_eq!(index.normalize_envelope(binding, &MESSAGE), Err(Denied));
            let foreign = Envelope { binding, ..MESSAGE };
            assert_eq!(index.normalize_envelope(LIVE, &foreign), Err(Denied));
            assert_eq!(index.normalize_envelope(binding, &foreign), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn refuses_missing_multiple_duplicate_or_invalid_proxies() {
        let cases: &[&[&str]] = &[
            &[],
            &["smtp:alias@example.org"],
            &["SmTp:a@example.org"],
            &["SMTP:IMCEAEX-_cn=alias@example.org"],
            &["SMTP:a@example.org", "SMTP:b@example.org"],
            &["SMTP:a@example.org", "smtp:A@EXAMPLE.ORG"],
            &[
                "SMTP:a@example.org",
                "X500:/cn=B",
                "smtp:IMCEAEX-_cn=b@example.org",
            ],
            &["SMTP:a@example.org", "smtp:IMCEAEX-_cn=b@other.org"],
            &["SMTP:a@example.org", "Other:x\n"],
            &["SMTP:a@example.org", "SIP:bad"],
            &["SMTP:a@example.org", "bad scheme:x"],
            &["SMTP:a@example.org", "missing-prefix@example.org"],
            &["SMTP:a..b@example.org"],
            &["SMTP:a@example.org "],
        ];
        for &proxy_addresses in cases {
            let row = Recipient {
                proxy_addresses,
                ..ADA
            };
            assert_eq!(
                ReplyResolver::build(LIVE, DOMAIN, &[row]).err(),
                Some(InvalidSnapshot)
            );
        }
    }

    #[test]
    fn requires_explicit_namespace_for_ambiguous_slash_address() -> Result<(), ResolveError> {
        let row = Recipient {
            legacy_exchange_dn: Some("/cn=A@example.org"),
            ..ADA
        };
        let other = Recipient {
            proxy_addresses: &["SMTP:bob@example.org", "smtp:/cn=A@example.org"],
            ..BOB
        };
        let index = ReplyResolver::build(LIVE, DOMAIN, &[row, other])?;
        assert_eq!(
            index.resolve(LIVE, "/cn=A@example.org"),
            Err(InvalidAddress)
        );
        assert_eq!(index.resolve(LIVE, "X500:/cn=A@example.org"), Ok(PRIMARY));
        assert_eq!(
            index.resolve(LIVE, "smtp:/cn=A@example.org"),
            Ok("bob@example.org")
        );
        Ok(())
    }

    #[test]
    fn refuses_malformed_addresses_and_header_injection() -> Result<(), ResolveError> {
        let index = resolver()?;
        for target in [
            "",
            " ",
            "smtp:",
            " <a@example.org>",
            "a@example.org ",
            "a@b@c.org",
            "a@host",
            "a@-host.org",
            "a@host..org",
            "a@host.org.",
            ".a@example.org",
            "a..b@example.org",
            "a b@example.org",
            "a@example.org\r\nBcc: x@example.org",
            "álìas@example.org",
            "SIP:alias@example.org",
            "X500:alias@example.org",
            "/cn=",
            "/o=foo/cn=  /cn=b",
            "/=foo",
            "/o=A//cn=B",
            "/o=A/",
            "/o=A\0",
            "/o=A\u{7f}",
            "EX:/o=Org\t/cn=Ada",
        ] {
            assert_eq!(
                index.resolve(LIVE, target),
                Err(InvalidAddress),
                "{target:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn imceaex_validates_domain_and_canonical_escapes_before_lookup() -> Result<(), ResolveError> {
        let index = resolver()?;
        for tail in [
            "+", "+0", "+gg", "+00", "+0D+0A", "+7F", "+80", "+2F", "+3D", "+41", "+2D", "+20",
            ".", "_", "/cn=C", " (x)",
        ] {
            let target = format!("IMCEAEX-_o=Org_cn=B{tail}@example.org");
            assert_eq!(index.resolve(LIVE, &target), Err(InvalidAddress), "{tail}");
        }
        let foreign = WIRE.replace(DOMAIN, "elsewhere.org");
        assert_eq!(index.resolve(LIVE, &foreign), Err(InvalidAddress));
        assert_eq!(
            index.resolve(LIVE, "IMCEAEX-invalid@example.org"),
            Err(InvalidAddress)
        );
        Ok(())
    }

    #[test]
    fn enforces_smtp_dn_and_encapsulation_limits() -> Result<(), ResolveError> {
        let dn = format!("/cn={}", "a".repeat(MAX_DN_BYTES - 4));
        let local = "a".repeat(64);
        let label = "b".repeat(63);
        let mailbox = format!("{local}@{label}.{label}.{}", "c".repeat(61));
        let room = MAX_SMTP_BYTES - "IMCEAEX-_cn=@example.org".len();
        let wire = format!("IMCEAEX-_cn={}@example.org", "d".repeat(room));
        let primary = format!("SMTP:{mailbox}");
        let history = format!("smtp:{wire}");
        let row = Recipient {
            proxy_addresses: &[primary.as_str(), history.as_str()],
            legacy_exchange_dn: Some(&dn),
            ..ADA
        };
        let index = ReplyResolver::build(LIVE, DOMAIN, &[row])?;
        assert_eq!(mailbox.len(), MAX_SMTP_BYTES);
        assert_eq!(wire.len(), MAX_SMTP_BYTES);
        for target in [&mailbox, &wire, &dn] {
            assert_eq!(index.resolve(LIVE, target), Ok(mailbox.as_str()));
        }
        for target in [
            format!("{local}a@example.org"),
            format!("a@{label}b.org"),
            format!("{mailbox}c"),
            format!("{wire}g"),
            format!("{dn}a"),
        ] {
            assert_eq!(index.resolve(LIVE, &target), Err(InvalidAddress));
        }
        assert_eq!(
            index.resolve(LIVE, &format!("X500:{dn}a")),
            Err(LimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn charges_every_proxy_and_bounds_snapshot_rows() {
        let proxies = ["Other:value"; MAX_PROXIES_PER_RECIPIENT + 1];
        let row = Recipient {
            proxy_addresses: &proxies,
            ..ADA
        };
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &[row]).err(),
            Some(LimitExceeded)
        );
        let full = Recipient {
            proxy_addresses: &proxies[..MAX_PROXIES_PER_RECIPIENT],
            ..ADA
        };
        let over_budget = vec![full; MAX_TOTAL_PROXIES / MAX_PROXIES_PER_RECIPIENT + 1];
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &over_budget).err(),
            Some(LimitExceeded)
        );
        let rows = vec![ADA; MAX_RECIPIENTS + 1];
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
            Some(LimitExceeded)
        );
    }

    #[test]
    fn preserves_envelope_order_and_absence_defaults() -> Result<(), ResolveError> {
        let index = resolver()?;
        let defaults = index.normalize_envelope(LIVE, &MESSAGE)?;
        assert_eq!(defaults.from, PRIMARY);
        assert_eq!(defaults.sender, PRIMARY);
        assert_eq!(defaults.reply_to, [PRIMARY]);
        assert!(defaults.to.is_empty() && defaults.cc.is_empty());

        let message = Envelope {
            sender: Some("/o=org/cn=b"),
            reply_to: Some(&["bob@example.org", WIRE]),
            to: &[OLD, "SMTP:bob@example.org", ALIAS],
            cc: &[CURRENT],
            ..MESSAGE
        };
        let result = index.normalize_envelope(LIVE, &message)?;
        assert_eq!(result.from, PRIMARY);
        assert_eq!(result.sender, "bob@example.org");
        assert_eq!(result.reply_to, ["bob@example.org", PRIMARY]);
        assert_eq!(result.to, [PRIMARY, "bob@example.org", PRIMARY]);
        assert_eq!(result.cc, [PRIMARY]);
        Ok(())
    }

    #[test]
    fn explicit_failures_reject_the_entire_envelope() -> Result<(), ResolveError> {
        let index = resolver()?;
        for message in [
            Envelope {
                from: "",
                ..MESSAGE
            },
            Envelope {
                sender: Some(""),
                ..MESSAGE
            },
            Envelope {
                reply_to: Some(&[]),
                ..MESSAGE
            },
            Envelope {
                reply_to: Some(&[PRIMARY, ""]),
                ..MESSAGE
            },
            Envelope {
                to: &["bad"],
                ..MESSAGE
            },
        ] {
            assert_eq!(
                index.normalize_envelope(LIVE, &message),
                Err(InvalidAddress)
            );
        }
        let message = Envelope {
            cc: &[CURRENT, "/cn=unknown"],
            ..MESSAGE
        };
        assert_eq!(index.normalize_envelope(LIVE, &message), Err(Unresolved));
        Ok(())
    }

    #[test]
    fn envelope_limit_is_shared_across_fields() -> Result<(), ResolveError> {
        let index = resolver()?;
        let mut message = Envelope {
            sender: Some(PRIMARY),
            reply_to: Some(&[PRIMARY]),
            to: &[ALIAS; MAX_ENVELOPE_ADDRESSES - 3],
            ..MESSAGE
        };
        assert!(index.normalize_envelope(LIVE, &message).is_ok());
        message.cc = &["bad"];
        assert_eq!(index.normalize_envelope(LIVE, &message), Err(LimitExceeded));
        Ok(())
    }
}
