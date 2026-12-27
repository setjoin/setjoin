//! Preflight one manual operation on a complete, decoded workbook inventory.
//! Check before using any source. Rebuild trust and consent independently of
//! workbook data for the current actor, revision and operation on every call.
//! This does no I/O and grants no permission to run commands, follow redirects
//! or bypass XLSX admission, formula security or Power Query privacy checks.

#![forbid(unsafe_code)]

pub const MAX_LINKS: usize = 128;
pub const MAX_CONNECTIONS: usize = 32;
pub const MAX_TARGET_BYTES: usize = 2048;
const MAX_CATALOG_KEY_BYTES: usize = 64;
pub const MAX_APPROVALS: usize = MAX_LINKS + MAX_CONNECTIONS;

/// Exact keys, never prefixes or patterns. Keep target text out of diagnostics.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Source<'a> {
    /// Literal HTTPS URL with a simple path ending in .xlsx.
    Workbook(&'a str),
    /// One static HTTPS endpoint per source, never an M expression.
    PowerQuery(&'a str),
    /// Opaque key in a trusted snapshot catalog, never a connection string,
    /// driver name, file DSN or SQL statement.
    Odbc(&'a str),
    /// No service, topic or item text is needed to refuse DDE.
    Dde,
}

#[derive(Clone, Copy, Default)]
pub enum Policy<'a> {
    #[default]
    BlockAll,
    RequireConsent {
        trusted: &'a [Source<'a>],
    },
}

/// Effective flags, including inherited workbook and query table settings.
/// Any automatic behavior refuses the entire operation, even with consent.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct RefreshFlags {
    pub update_links_on_open: bool,
    pub refresh_on_load: bool,
    pub background_refresh: bool,
    pub refresh_with_all: bool,
    pub interval_minutes: u32,
}

#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub source: Source<'a>,
    pub refresh: RefreshFlags,
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    /// False for truncated input, unknown kinds or flags, unresolved targets,
    /// or definitions whose sources cannot all be statically enumerated.
    pub complete: bool,
    /// Include unused entries and duplicates, in source order.
    pub entries: &'a [Entry<'a>],
}

/// First refusal only. Indices are zero-based positions in the inventory.
/// No workbook identifiers, target strings or connection details are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReceipt {
    IncompleteInventory,
    TooManyLinks,
    TooManyConnections,
    TooManyApprovals,
    Dde { index: usize },
    AutomaticRefresh { index: usize },
    TargetTooLong { index: usize },
    InvalidTarget { index: usize },
    BlockedByPolicy { index: usize },
    UntrustedSource { index: usize },
    ConsentRequired { index: usize },
}

impl Policy<'_> {
    /// Check the whole inventory atomically. Supply fresh, explicit consent
    /// for exact typed sources. An empty slice grants nothing.
    pub fn check(
        self,
        inventory: Inventory<'_>,
        consent: &[Source<'_>],
    ) -> Result<(), RefusalReceipt> {
        use RefusalReceipt::*;

        if !inventory.complete {
            return Err(IncompleteInventory);
        }
        if consent.len() > MAX_APPROVALS
            || matches!(self, Self::RequireConsent { trusted } if trusted.len() > MAX_APPROVALS)
        {
            return Err(TooManyApprovals);
        }

        // Charge occurrences before any target or approval comparisons.
        let mut links = MAX_LINKS;
        let mut connections = MAX_CONNECTIONS;
        for entry in inventory.entries {
            match entry.source {
                Source::Workbook(_) | Source::Dde => {
                    links = links.checked_sub(1).ok_or(TooManyLinks)?;
                }
                Source::PowerQuery(_) | Source::Odbc(_) => {
                    connections = connections.checked_sub(1).ok_or(TooManyConnections)?;
                }
            }
        }

        for (index, entry) in inventory.entries.iter().enumerate() {
            let source = entry.source;
            let valid = match source {
                Source::Dde => return Err(Dde { index }),
                _ if entry.refresh != RefreshFlags::default() => {
                    return Err(AutomaticRefresh { index });
                }
                Source::Odbc(key) if key.len() > MAX_CATALOG_KEY_BYTES => {
                    return Err(TargetTooLong { index });
                }
                Source::Workbook(url) | Source::PowerQuery(url) if url.len() > MAX_TARGET_BYTES => {
                    return Err(TargetTooLong { index });
                }
                Source::Workbook(url) => https_path(url)
                    .and_then(|path| path.rsplit('/').next())
                    .and_then(|file| file.strip_suffix(".xlsx"))
                    .is_some_and(|stem| !stem.is_empty()),
                Source::PowerQuery(url) => https_path(url).is_some(),
                Source::Odbc(key) => catalog_key(key),
            };
            if !valid {
                return Err(InvalidTarget { index });
            }
            let Self::RequireConsent { trusted } = self else {
                return Err(BlockedByPolicy { index });
            };
            if !trusted.contains(&source) {
                return Err(UntrustedSource { index });
            }
            if !consent.contains(&source) {
                return Err(ConsentRequired { index });
            }
        }
        Ok(())
    }
}

fn catalog_key(key: &str) -> bool {
    key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// A closed subset of Power Query endpoints. No normalization, credentials,
// ports, IP literals, escapes, query/fragment, traversal or ambiguous slashes.
fn https_path(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    if rest.ends_with('/') {
        return None;
    }
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let valid_host = host.len() <= 253
        && host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_lowercase())
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    let valid_path = path.is_empty()
        || path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    (valid_host && valid_path).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::RefusalReceipt::*;
    use super::*;

    const BOOK: Source<'_> = Source::Workbook("https://files.example/Reports/Q1.xlsx");
    const QUERY: Source<'_> = Source::PowerQuery("https://data.example/rows");
    const ODBC: Source<'_> = Source::Odbc("Operations_1");

    fn manual(source: Source<'_>) -> Entry<'_> {
        Entry {
            source,
            refresh: RefreshFlags::default(),
        }
    }

    fn complete<'a>(entries: &'a [Entry<'a>]) -> Inventory<'a> {
        Inventory {
            complete: true,
            entries,
        }
    }

    fn approved(source: Source<'_>) -> Result<(), RefusalReceipt> {
        Policy::RequireConsent { trusted: &[source] }.check(complete(&[manual(source)]), &[source])
    }

    #[test]
    fn default_denies_all_external_sources_and_incomplete_evidence() {
        assert_eq!(Policy::default().check(complete(&[]), &[]), Ok(()));
        let incomplete = Inventory {
            complete: false,
            entries: &[],
        };
        assert_eq!(
            Policy::default().check(incomplete, &[]),
            Err(IncompleteInventory)
        );
        for source in [BOOK, QUERY, ODBC] {
            assert_eq!(
                Policy::default().check(complete(&[manual(source)]), &[source]),
                Err(BlockedByPolicy { index: 0 })
            );
        }
    }

    #[test]
    fn manual_batch_requires_current_trust_and_consent_for_every_exact_source() {
        let entries = [manual(BOOK), manual(QUERY), manual(ODBC)];
        let inventory = complete(&entries);
        let sources = [BOOK, QUERY, ODBC];
        let policy = Policy::RequireConsent { trusted: &sources };
        assert_eq!(policy.check(inventory, &sources), Ok(()));
        assert_eq!(
            policy.check(inventory, &[BOOK, QUERY]),
            Err(ConsentRequired { index: 2 })
        );
        assert_eq!(
            Policy::RequireConsent {
                trusted: &[BOOK, ODBC]
            }
            .check(inventory, &sources),
            Err(UntrustedSource { index: 1 })
        );
        for other in [
            Source::PowerQuery("https://files.example/Reports/Q1.xlsx"),
            Source::Workbook("https://files.example/Reports/q1.xlsx"),
            Source::Workbook("https://files.example/Reports/Q1.xlsx.xlsx"),
        ] {
            assert_eq!(
                policy.check(inventory, &[other, QUERY, ODBC]),
                Err(ConsentRequired { index: 0 })
            );
            assert_eq!(
                policy.check(complete(&[manual(other)]), &[other]),
                Err(UntrustedSource { index: 0 })
            );
        }
    }

    #[test]
    fn consent_never_enables_dde_or_automatic_refresh() {
        assert_eq!(approved(Source::Dde), Err(Dde { index: 0 }));
        let manual_flags = RefreshFlags::default();
        for refresh in [
            RefreshFlags {
                update_links_on_open: true,
                ..manual_flags
            },
            RefreshFlags {
                refresh_on_load: true,
                ..manual_flags
            },
            RefreshFlags {
                background_refresh: true,
                ..manual_flags
            },
            RefreshFlags {
                refresh_with_all: true,
                ..manual_flags
            },
            RefreshFlags {
                interval_minutes: 1,
                ..manual_flags
            },
        ] {
            let dde = Entry {
                source: Source::Dde,
                refresh,
            };
            assert_eq!(
                Policy::default().check(complete(&[dde]), &[]),
                Err(Dde { index: 0 })
            );
            for source in [BOOK, QUERY, ODBC] {
                let entries = [manual(BOOK), Entry { source, refresh }];
                let grants = [BOOK, source];
                assert_eq!(
                    Policy::RequireConsent { trusted: &grants }.check(complete(&entries), &grants),
                    Err(AutomaticRefresh { index: 1 })
                );
            }
        }
    }

    #[test]
    fn unsafe_or_ambiguous_targets_are_never_approvable() {
        for target in [
            "",
            r"\\files.example\share\a.xlsx",
            "//files.example/share/a.xlsx",
            r"\/files.example/share/a.xlsx",
            "FiLe:///a.xlsx",
            "SmB://files.example/a.xlsx",
            "http://files.example/a.xlsx",
            "https://files.example@other.example/a.xlsx",
            "https://files.example:443/a.xlsx",
            "https://files..example/a.xlsx",
            "https://files.e/a.xlsx",
            "https://files.example/",
            "https://files.example/rows/",
            "https://-files.example/a.xlsx",
            "https://files.example//a.xlsx",
            "https://files.example/../a.xlsx",
            "https://files.example/%2e%2e/a.xlsx",
            r"https://files.example\a.xlsx",
            "https://files.example/?q=a.xlsx",
            "https://files.example/#a.xlsx",
            " https://files.example/a.xlsx",
            "https://files.example/\0a.xlsx",
            "https://files.example/\u{202e}a.xlsx",
            "service|topic!item",
            "DSN=Operations_1",
            "Web.Contents(A1)",
        ] {
            for source in [
                Source::Workbook(target),
                Source::PowerQuery(target),
                Source::Odbc(target),
            ] {
                assert_eq!(approved(source), Err(InvalidTarget { index: 0 }));
            }
        }
        assert_eq!(approved(Source::PowerQuery("https://data.example")), Ok(()));
        for target in [
            "https://files.xlsx",
            "https://files.example/a.xlsm",
            "https://files.example/.xlsx",
            "https://files.example/reports/.xlsx",
        ] {
            assert_eq!(
                approved(Source::Workbook(target)),
                Err(InvalidTarget { index: 0 })
            );
        }
    }

    #[test]
    fn bounds_include_duplicate_links_and_combined_connection_kinds() {
        let sources = [BOOK, QUERY, ODBC];
        let policy = Policy::RequireConsent { trusted: &sources };
        let mut entries = vec![manual(BOOK); MAX_LINKS];
        entries.extend([manual(QUERY); MAX_CONNECTIONS]);
        assert_eq!(policy.check(complete(&entries), &sources), Ok(()));
        entries.push(manual(ODBC));
        assert_eq!(
            policy.check(complete(&entries), &sources),
            Err(TooManyConnections)
        );
        entries.pop();
        entries.push(manual(Source::Dde));
        assert_eq!(
            policy.check(complete(&entries), &sources),
            Err(TooManyLinks)
        );
    }

    #[test]
    fn bounds_apply_to_both_approval_lists_and_utf8_bytes() {
        let entries = [manual(BOOK)];
        let excess = [BOOK; MAX_APPROVALS + 1];
        assert_eq!(
            Policy::RequireConsent { trusted: &excess }.check(complete(&entries), &[BOOK]),
            Err(TooManyApprovals)
        );
        assert_eq!(
            Policy::RequireConsent { trusted: &[BOOK] }.check(complete(&entries), &excess),
            Err(TooManyApprovals)
        );
        let mut key = "a".repeat(MAX_CATALOG_KEY_BYTES);
        assert_eq!(approved(Source::Odbc(&key)), Ok(()));
        key.push('a');
        assert_eq!(
            approved(Source::Odbc(&key)),
            Err(TargetTooLong { index: 0 })
        );
        let mut url = "https://data.example/".to_owned();
        url.push_str(&"a".repeat(MAX_TARGET_BYTES - url.len()));
        assert_eq!(approved(Source::PowerQuery(&url)), Ok(()));
        url.pop();
        url.push('é');
        assert_eq!(
            approved(Source::PowerQuery(&url)),
            Err(TargetTooLong { index: 0 })
        );
    }

    #[test]
    fn receipt_contains_only_reason_and_position() {
        let entries = [manual(BOOK), manual(Source::Odbc("PrivateCatalog"))];
        let result = Policy::RequireConsent { trusted: &[BOOK] }.check(complete(&entries), &[BOOK]);
        assert_eq!(format!("{result:?}"), "Err(UntrustedSource { index: 1 })");
    }
}
