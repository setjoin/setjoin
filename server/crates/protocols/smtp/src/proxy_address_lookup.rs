//! EX13-06. Bind one authorized directory snapshot to an SMTP lookup.
//! A match supplies the current primary, never permission to relay or deliver.
//! Use [`crate::proxy_rcpt::ProxyRcptRouter`] for inbound RCPT admission.
#![forbid(unsafe_code)]

use crate::inbound::loop_breaker::LoopBreaker;
use std::collections::HashMap;

const MAX_ROWS: usize = 50_000;
const MAX_PROXIES_PER_USER: usize = 128;
const MAX_TOTAL_PROXIES: usize = 200_000;
const MAX_SMTP_BYTES: usize = 254;
const MAX_DN_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupError {
    InvalidTenant,
    InvalidSnapshot,
    LimitExceeded,
    InvalidTarget,
    MissingPrimary,
    Ambiguous,
}

/// The host links both crates. Expand there so the index and the Stage A
/// resolver always use the same slice of directory-sync Recipient values.
#[macro_export]
macro_rules! smtp_proxy_lookup {
    ($tenant:expr, $rows:expr $(,)?) => {{
        let tenant = $tenant;
        let rows: &[::setjoin_directory_sync::proxy_addresses::Recipient<'_>] = $rows;
        $crate::proxy_address_lookup::ProxyAddressLookup::build(
            tenant,
            rows.iter().map(|row| {
                let proxies = &row.proxy_addresses;
                (
                    row.tenant_id,
                    row.recipient_id,
                    proxies.primary_smtp(),
                    proxies
                        .entries()
                        .iter()
                        .map(::setjoin_directory_sync::proxy_addresses::ProxyAddress::parts),
                )
            }),
            || {
                let resolver =
                    ::setjoin_directory_sync::proxy_addresses::LegacyExchangeDnResolver::build(rows)
                        .map_err(|error| $crate::smtp_proxy_lookup!(@build_error error))?;
                Ok(move |tenant, target: &str| {
                    match resolver.resolve(tenant, target) {
                        Ok(::setjoin_directory_sync::proxy_addresses::Resolution::Resolved(
                            owner,
                        )) => Ok(Some(owner)),
                        Ok(::setjoin_directory_sync::proxy_addresses::Resolution::NotFound) => {
                            Ok(None)
                        }
                        // Strict build rejects conflicts. Fail closed if that ever changes.
                        Ok(::setjoin_directory_sync::proxy_addresses::Resolution::Ambiguous) => {
                            Err($crate::proxy_address_lookup::LookupError::Ambiguous)
                        }
                        Err(_) => Err($crate::proxy_address_lookup::LookupError::InvalidTarget),
                    }
                })
            },
        )
    }};
    (@build_error $error:expr) => {
        match $error {
            ::setjoin_directory_sync::proxy_addresses::ProxyError::Conflict { .. } => {
                $crate::proxy_address_lookup::LookupError::Ambiguous
            }
            ::setjoin_directory_sync::proxy_addresses::ProxyError::LimitExceeded => {
                $crate::proxy_address_lookup::LookupError::LimitExceeded
            }
            _ => $crate::proxy_address_lookup::LookupError::InvalidSnapshot,
        }
    };
}

type Owner = Result<Option<i64>, LookupError>;
type ReplyResolver<'a> = dyn Fn(i64, &str) -> Owner + Send + Sync + 'a;

/// Construct with `smtp_proxy_lookup!(authenticated_tenant, &rows)`.
pub struct ProxyAddressLookup<'a> {
    pub(super) tenant_id: i64,
    smtp: HashMap<String, i64>,
    primaries: HashMap<i64, Option<&'a str>>,
    reply: Box<ReplyResolver<'a>>,
}

fn encapsulated(value: &str) -> bool {
    value
        .get(.."IMCEAEX-".len())
        .is_some_and(|s| s.eq_ignore_ascii_case("IMCEAEX-"))
}

// Use the envelope's dot-atom and DNS-label checks without accepting an
// angle-bracketed path, surrounding whitespace or a single-label domain.
fn mailbox_valid(value: &str) -> bool {
    value.len() <= MAX_SMTP_BYTES
        && !value.starts_with('<')
        && value.trim_ascii() == value
        && value
            .split_once('@')
            .is_some_and(|(_, host)| host.contains('.'))
        && LoopBreaker::default().check(&[], value).is_ok()
}

impl<'a> ProxyAddressLookup<'a> {
    // Public for macro expansion. Inputs are the canonical ProxyAddress::parts
    // pairs, including opaque schemes which still consume the snapshot budget.
    #[doc(hidden)]
    pub fn build<'p, I, F>(
        tenant_id: i64,
        rows: impl ExactSizeIterator<Item = (i64, i64, Option<&'a str>, I)>,
        resolver: impl FnOnce() -> Result<F, LookupError>,
    ) -> Result<Self, LookupError>
    where
        I: ExactSizeIterator<Item = (&'p str, &'p str)>,
        F: Fn(i64, &str) -> Owner + Send + Sync + 'a,
    {
        if tenant_id <= 0 {
            return Err(LookupError::InvalidTenant);
        }
        if rows.len() > MAX_ROWS {
            return Err(LookupError::LimitExceeded);
        }
        let mut smtp = HashMap::new();
        let mut primaries = HashMap::new();
        let mut remaining = MAX_TOTAL_PROXIES;
        for (row, (tenant, owner, primary, entries)) in rows.enumerate() {
            if row >= MAX_ROWS {
                return Err(LookupError::LimitExceeded);
            }
            if tenant != tenant_id {
                return Err(LookupError::InvalidTenant);
            }
            if owner <= 0 || primaries.insert(owner, primary).is_some() {
                return Err(LookupError::InvalidSnapshot);
            }
            if entries.len() > MAX_PROXIES_PER_USER {
                return Err(LookupError::LimitExceeded);
            }
            let mut declared = None;
            for (index, (scheme, mailbox)) in entries.enumerate() {
                if index >= MAX_PROXIES_PER_USER || remaining == 0 {
                    return Err(LookupError::LimitExceeded);
                }
                remaining -= 1;
                if !matches!(scheme, "SMTP" | "smtp") {
                    if scheme.eq_ignore_ascii_case("smtp") {
                        return Err(LookupError::InvalidSnapshot);
                    }
                    continue;
                }
                if !mailbox_valid(mailbox) || encapsulated(mailbox) {
                    return Err(LookupError::InvalidSnapshot);
                }
                if scheme == "SMTP" && declared.replace(mailbox).is_some() {
                    return Err(LookupError::Ambiguous);
                }
                if smtp.insert(mailbox.to_ascii_lowercase(), owner).is_some() {
                    return Err(LookupError::Ambiguous);
                }
            }
            if declared != primary {
                return Err(LookupError::InvalidSnapshot);
            }
        }
        Ok(Self {
            tenant_id,
            smtp,
            primaries,
            reply: Box::new(resolver()?),
        })
    }

    /// Use the tenant from the current session, even for a cached index.
    /// This lookup ignores the IMCEAEX `@domain`. Callers MUST verify the
    /// recipient domain against the tenant's accepted domains before this call.
    /// Reserve IMCEAEX for the DN resolver. A malformed encapsulation or a
    /// missing primary must never fall through to ordinary alias delivery.
    pub fn resolve(&self, tenant_id: i64, target: &str) -> Result<Option<&'a str>, LookupError> {
        Ok(self
            .resolve_owned(tenant_id, target)?
            .map(|(_, primary)| primary))
    }

    pub(super) fn resolve_owned(
        &self,
        tenant_id: i64,
        target: &str,
    ) -> Result<Option<(i64, &'a str)>, LookupError> {
        let Some(owner) = self.owner(tenant_id, target)? else {
            return Ok(None);
        };
        match self.primaries.get(&owner) {
            Some(Some(primary)) => Ok(Some((owner, *primary))),
            Some(None) => Err(LookupError::MissingPrimary),
            None => Err(LookupError::InvalidSnapshot),
        }
    }

    fn owner(&self, tenant_id: i64, target: &str) -> Owner {
        if tenant_id != self.tenant_id {
            return Err(LookupError::InvalidTenant);
        }
        if target.len() > MAX_DN_BYTES + "X500:".len() {
            return Err(LookupError::LimitExceeded);
        }
        if target.is_empty()
            || target.trim_ascii() != target
            || !target.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(LookupError::InvalidTarget);
        }
        // A colon in a DN component is data. Require a scheme if the same
        // spelling could name both a mailbox and a legacy DN.
        if target.starts_with('/') {
            if mailbox_valid(target) {
                if target
                    .split_once('@')
                    .is_some_and(|(local, _)| local.contains('='))
                {
                    return Err(LookupError::Ambiguous);
                }
                return Ok(self.smtp.get(&target.to_ascii_lowercase()).copied());
            }
            if target.len() > MAX_DN_BYTES {
                return Err(LookupError::LimitExceeded);
            }
            return (self.reply)(tenant_id, target);
        }
        let mailbox = match target.split_once(':') {
            Some((scheme, dn)) if scheme.eq_ignore_ascii_case("X500") => {
                if !dn.starts_with('/') {
                    return Err(LookupError::InvalidTarget);
                }
                return (self.reply)(tenant_id, target);
            }
            Some((scheme, value)) if scheme.eq_ignore_ascii_case("smtp") => value,
            Some(_) => return Err(LookupError::InvalidTarget),
            None => target,
        };
        if mailbox.len() > MAX_SMTP_BYTES {
            return Err(LookupError::LimitExceeded);
        }
        if encapsulated(mailbox) {
            rcpt_domain(mailbox)?;
            return (self.reply)(tenant_id, mailbox);
        }
        if !mailbox_valid(mailbox) {
            return Err(LookupError::InvalidTarget);
        }
        Ok(self.smtp.get(&mailbox.to_ascii_lowercase()).copied())
    }
}

/// Only a bare envelope mailbox can supply the routing domain. The directory
/// codec validates the DN and its canonical escapes, including long local parts.
pub(super) fn rcpt_domain(target: &str) -> Result<&str, LookupError> {
    if target.len() > MAX_SMTP_BYTES {
        return Err(LookupError::LimitExceeded);
    }
    let (local, domain) = target.split_once('@').ok_or(LookupError::InvalidTarget)?;
    if encapsulated(target) {
        // Directory keys trim outer spaces. Do not admit a padded wire alias.
        if !canonical_payload(local) || crate::accepted_domains::dns_name(domain) != Some(domain) {
            return Err(LookupError::InvalidTarget);
        }
    } else if !mailbox_valid(target) {
        return Err(LookupError::InvalidTarget);
    } else if local.starts_with('/') && local.contains('=') {
        return Err(LookupError::Ambiguous);
    }
    Ok(domain)
}

// Enforce wire spelling even before a permissive resolver. Only the Stage A
// codec turns the payload into a DN or determines its directory key.
fn canonical_payload(local: &str) -> bool {
    let Some(payload) = local
        .get("IMCEAEX-".len()..)
        .and_then(|s| s.strip_prefix('_'))
    else {
        return false;
    };
    if payload.ends_with("+20") {
        return false;
    }
    payload.split('_').all(|part| {
        let Some((name, value)) = part.split_once('=') else {
            return false;
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        let literal = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'-');
        let mut nonblank = false;
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if literal(byte) {
                nonblank = true;
                continue;
            }
            if byte != b'+' {
                return false;
            }
            let mut hex = || bytes.next().and_then(|b| char::from(b).to_digit(16));
            let (Some(high), Some(low)) = (hex(), hex()) else {
                return false;
            };
            let escaped = (high * 16 + low) as u8;
            if !(b' '..=b'~').contains(&escaped) || literal(escaped) || escaped == b'/' {
                return false;
            }
            nonblank |= escaped != b' ';
        }
        nonblank
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: &str = "Ada@Example.org";
    const CURRENT: &str = "/o=New/cn=Ada:1";
    const OLD: &str = "/o=Old/ou=Group/cn=Ada +_";
    const ENCAPSULATED: &str = "IMCEAEX-_o=Old_ou=Group_cn=Ada+20+2B+5F@example.org";

    // The host owns the codec. Check the exact tenant and bytes dispatched to
    // it, including the independent MS-OXCMAIL vector and a colon inside a DN.
    fn replies(tenant: i64, target: &str) -> Owner {
        assert_eq!(tenant, 7);
        assert_eq!(target, target.trim_ascii());
        match target {
            CURRENT | OLD | "X500:/o=Old/ou=Group/cn=Ada +_" | "x500:/o=Old/ou=Group/cn=Ada +_" => {
                Ok(Some(11))
            }
            _ if target.eq_ignore_ascii_case(ENCAPSULATED) => Ok(Some(11)),
            "/o=New/cn=Unknown" => Ok(None),
            _ => Err(LookupError::InvalidTarget),
        }
    }

    fn lookup() -> Result<ProxyAddressLookup<'static>, LookupError> {
        let entries = [
            ("SMTP", PRIMARY),
            ("smtp", "alias@example.org"),
            ("smtp", "/sales@example.org"),
            ("smtp", "/cn=Sales@example.org"),
            ("SIP", "voice@example.org"),
            ("X500", OLD),
        ];
        ProxyAddressLookup::build(
            7,
            [(7, 11, Some(PRIMARY), entries.into_iter())].into_iter(),
            || Ok(replies),
        )
    }

    #[test]
    fn aliases_and_legacy_replies_select_the_current_primary() -> Result<(), LookupError> {
        let lookup = lookup()?;
        for target in [
            "ada@example.org",
            "SMTP:ADA@EXAMPLE.ORG",
            "smtp:Alias@example.org",
            "alias@example.org",
            "/sales@example.org",
            "SMTP:/cn=Sales@example.org",
            CURRENT,
            OLD,
            "X500:/o=Old/ou=Group/cn=Ada +_",
            "x500:/o=Old/ou=Group/cn=Ada +_",
            ENCAPSULATED,
            &ENCAPSULATED.to_ascii_lowercase(),
            &format!("smtp:{ENCAPSULATED}"),
        ] {
            assert_eq!(lookup.resolve(7, target)?, Some(PRIMARY));
        }
        assert_eq!(lookup.resolve(7, "voice@example.org")?, None);
        assert_eq!(
            lookup.resolve(7, "/cn=Sales@example.org"),
            Err(LookupError::Ambiguous)
        );
        assert_eq!(lookup.resolve(7, "/o=New/cn=Unknown")?, None);
        Ok(())
    }

    #[test]
    fn collisions_and_foreign_sessions_fail_closed() -> Result<(), LookupError> {
        let lookup = lookup()?;
        for tenant in [0, -1] {
            let rows = [(tenant, 11, Some(PRIMARY), [("SMTP", PRIMARY)].into_iter())];
            assert_eq!(
                ProxyAddressLookup::build(tenant, rows.into_iter(), || Ok(replies)).err(),
                Some(LookupError::InvalidTenant)
            );
            assert_eq!(lookup.resolve(tenant, OLD), Err(LookupError::InvalidTenant));
        }
        for target in [PRIMARY, OLD, ENCAPSULATED] {
            assert_eq!(lookup.resolve(8, target), Err(LookupError::InvalidTenant));
        }
        for (tenant, error) in [(8, LookupError::InvalidTenant), (7, LookupError::Ambiguous)] {
            let rows = [
                (7, 11, Some(PRIMARY), [("SMTP", PRIMARY)].into_iter()),
                (tenant, 12, None, [("smtp", "ada@example.org")].into_iter()),
            ];
            assert_eq!(
                ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
                Some(error)
            );
        }
        let rows = [(7, 11, None, [("smtp", PRIMARY)].into_iter())];
        let alias_only = ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies))?;
        assert_eq!(
            alias_only.resolve(7, PRIMARY),
            Err(LookupError::MissingPrimary)
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_primary_and_alias_snapshots() {
        for (primary, alias) in [
            ("bad", "alias@example.org"),
            (PRIMARY, "alias..other@example.org"),
            (PRIMARY, "alias@example"),
        ] {
            let rows = [(
                7,
                11,
                Some(primary),
                [("SMTP", primary), ("smtp", alias)].into_iter(),
            )];
            assert_eq!(
                ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
                Some(LookupError::InvalidSnapshot)
            );
        }
    }

    #[test]
    fn owner_and_declared_primary_must_match_the_typed_row() -> Result<(), LookupError> {
        for owner in [0, -1, i64::MIN] {
            let rows = [(7, owner, Some(PRIMARY), [("SMTP", PRIMARY)].into_iter())];
            assert_eq!(
                ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
                Some(LookupError::InvalidSnapshot)
            );
        }
        let rows = [
            (7, 11, Some(PRIMARY), [("SMTP", PRIMARY)].into_iter()),
            (7, 11, None, [("smtp", "other@example.org")].into_iter()),
        ];
        assert_eq!(
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
            Some(LookupError::InvalidSnapshot)
        );
        for (declared, scheme, value) in [
            (None, "SMTP", PRIMARY),
            (Some(PRIMARY), "smtp", PRIMARY),
            (Some(PRIMARY), "SMTP", "other@example.org"),
            (None, "Smtp", PRIMARY),
            (None, "smtp", ENCAPSULATED),
            (Some(ENCAPSULATED), "SMTP", ENCAPSULATED),
        ] {
            let rows = [(7, 11, declared, [(scheme, value)].into_iter())];
            assert_eq!(
                ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
                Some(LookupError::InvalidSnapshot)
            );
        }
        let entries = [("SMTP", PRIMARY), ("SMTP", "other@example.org")];
        let rows = [(7, 11, Some(PRIMARY), entries.into_iter())];
        assert_eq!(
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
            Some(LookupError::Ambiguous)
        );
        for owner in [-1, 0, 12] {
            let rows = [(7, 11, Some(PRIMARY), [("SMTP", PRIMARY)].into_iter())];
            let index = ProxyAddressLookup::build(7, rows.into_iter(), || {
                Ok(move |_, _: &str| Ok(Some(owner)))
            })?;
            for target in [CURRENT, ENCAPSULATED] {
                assert_eq!(index.resolve(7, target), Err(LookupError::InvalidSnapshot));
            }
        }
        Ok(())
    }

    #[test]
    fn exact_mailbox_and_dn_byte_limits() -> Result<(), LookupError> {
        let label = "b".repeat(63);
        let mail = format!("{}@{label}.{label}.{}", "a".repeat(64), "c".repeat(61));
        let dn = format!("/cn={}", "a".repeat(1020));
        assert_eq!((mail.len(), dn.len()), (254, 1024));
        let rows = [(
            7,
            11,
            Some(PRIMARY),
            [("SMTP", PRIMARY), ("smtp", mail.as_str())].into_iter(),
        )];
        let lookup =
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(|_, _: &str| Ok(Some(11))))?;
        for target in [&mail, &format!("smtp:{mail}"), &dn, &format!("X500:{dn}")] {
            assert_eq!(lookup.resolve(7, target)?, Some(PRIMARY));
            assert_eq!(
                lookup.resolve(7, &format!("{target}x")),
                Err(LookupError::LimitExceeded)
            );
        }
        Ok(())
    }

    // An ExactSizeIterator implementation can report fewer items than it yields.
    struct Underreported<I>(I);

    impl<I: Iterator> Iterator for Underreported<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
    }

    impl<I: Iterator> ExactSizeIterator for Underreported<I> {
        fn len(&self) -> usize {
            0
        }
    }

    #[test]
    fn counts_actual_rows_and_all_proxies_including_opaque_entries() {
        let entry = ("custom", "ignored");
        let build = |rows: usize, per_row: usize, extra: usize| {
            let rows = (0..rows).map(|index| {
                let count = if index == 0 { per_row + extra } else { per_row };
                (
                    7,
                    index as i64 + 1,
                    None,
                    Underreported(std::iter::repeat_n(entry, count)),
                )
            });
            ProxyAddressLookup::build(7, Underreported(rows), || Ok(replies)).err()
        };
        let limit = Some(LookupError::LimitExceeded);
        assert_eq!(build(MAX_ROWS, 0, 0), None);
        assert_eq!(build(MAX_ROWS + 1, 0, 0), limit);
        assert_eq!(build(1, MAX_PROXIES_PER_USER, 0), None);
        assert_eq!(build(1, MAX_PROXIES_PER_USER, 1), limit);
        let per_row = MAX_TOTAL_PROXIES / MAX_ROWS;
        assert_eq!(per_row * MAX_ROWS, MAX_TOTAL_PROXIES);
        assert_eq!(build(MAX_ROWS, per_row, 0), None);
        assert_eq!(build(MAX_ROWS, per_row, 1), limit);
    }

    #[test]
    fn snapshot_limits_and_legacy_errors_are_not_misses() -> Result<(), LookupError> {
        let rows = (0..MAX_ROWS + 1).map(|_| (7, 11, None, std::iter::empty::<(&str, &str)>()));
        assert_eq!(
            ProxyAddressLookup::build(7, rows, || Ok(replies)).err(),
            Some(LookupError::LimitExceeded)
        );
        let rows = [(7, 11, None, [("X500", OLD)].into_iter())];
        let lookup = ProxyAddressLookup::build(7, rows.into_iter(), || {
            Ok(|_, _: &str| Err(LookupError::MissingPrimary))
        })?;
        for target in [OLD, ENCAPSULATED] {
            assert_eq!(lookup.resolve(7, target), Err(LookupError::MissingPrimary));
        }
        Ok(())
    }

    #[test]
    fn rejects_non_mail_schemes_controls_and_overflow() -> Result<(), LookupError> {
        let lookup = lookup()?;
        for target in [
            "",
            " ",
            "\t",
            " /cn=Sales@example.org",
            "/cn=Sales@example.org ",
            " alias@example.org",
            "alias@example.org ",
            "sip:Ada@example.org",
            "SIP:voice@example.org",
            "other:Ada@example.org",
            "alias@@example.org",
            "alias@example",
            "smtp:<alias@example.org>",
            "Ada@example.org\r\nRCPT TO:",
            "/o=New/cn=Ada\0",
            "X500:/o=New/cn=Ada\u{7f}",
            "X500: /o=New/cn=Ada",
            "IMCEAEX-_o=Old_cn=A+20@example.org",
            "IMCEAEX-_o=Old_cn=A+0D@example.org",
        ] {
            assert_eq!(lookup.resolve(7, target), Err(LookupError::InvalidTarget));
        }
        for target in ["a".repeat(255), format!("X500:/cn={}", "a".repeat(1021))] {
            assert_eq!(lookup.resolve(7, &target), Err(LookupError::LimitExceeded));
        }
        let excess = [("SIP", PRIMARY); MAX_PROXIES_PER_USER + 1];
        let rows = [(7, 11, None, excess.into_iter())];
        assert_eq!(
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(replies)).err(),
            Some(LookupError::LimitExceeded)
        );
        Ok(())
    }
}
