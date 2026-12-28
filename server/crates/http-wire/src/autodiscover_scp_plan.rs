//! Offline Exchange Autodiscover SCP planning over a bounded directory snapshot.
//! A Ptr keyword names another supplied directory. It never initiates LDAP, DNS
//! or HTTP traffic. The connecting transport must resolve and pin a public
//! address on every connection, verify TLS for the host and disable redirects.
#![forbid(unsafe_code)]

use crate::ews_subscription::validate_push_callback_url;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_RECORDS: usize = 256;
pub const MAX_KEYWORDS: usize = 32;
pub const MAX_POINTER_HOPS: usize = 5;
const MAX_NAME_BYTES: usize = 253;
const MAX_KEYWORD_BYTES: usize = "Domain=".len() + MAX_NAME_BYTES;
const MAX_URL_BYTES: usize = 512;

pub const URL_GUID: &str = "77378f46-2c66-4aa9-a6a6-3e7a48b19596";
pub const POINTER_GUID: &str = "67661d7f-8fc4-4fa7-bfac-e1d7794c1f68";

/// The host allowlist comes from trusted service configuration independently
/// of the SCPs and mailbox domain. Entries are distinct, exact bare DNS names.
/// Directory keys use ASCII letters, digits, hyphens, dots and underscores.
/// Site names also allow interior spaces.
#[derive(Clone, Copy)]
pub struct Lookup<'a> {
    pub root: &'a str,
    pub domain: &'a str,
    pub site: Option<&'a str>,
    pub allowed_hosts: &'a [&'a str],
}

/// One projected serviceConnectionPoint. Supply either a single HTTPS
/// serviceBindingInformation value or a Ptr=<directory> keyword with no URL.
/// The corresponding Exchange object GUID keyword may be retained.
#[derive(Clone, Copy)]
pub struct Scp<'a> {
    pub directory: &'a str,
    pub keywords: &'a [&'a str],
    pub endpoint: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    InvalidLookup,
    InvalidDirectory,
    InvalidKeyword,
    InvalidBinding,
    InvalidEndpoint,
    UntrustedHost,
    Duplicate,
    MissingDirectory,
    PointerCycle,
    PointerLimit,
    UnreachableDirectory,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Affinity {
    SameSite,
    Unscoped,
    OtherSite,
}

/// Only the consumer making the request needs the URL. Debug output omits it.
#[derive(Clone, Eq, PartialEq)]
pub struct Attempt {
    pub url: String,
    pub affinity: Affinity,
    pub domain_scoped: bool,
    pub pointer_hops: usize,
}

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attempt")
            .field("affinity", &self.affinity)
            .field("domain_scoped", &self.domain_scoped)
            .field("pointer_hops", &self.pointer_hops)
            .finish_non_exhaustive()
    }
}

/// Aggregate diagnostics contain no mailbox, directory, site or endpoint text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Trace {
    pub records: usize,
    pub excluded_by_domain: usize,
    pub pointers_followed: usize,
    pub same_site: usize,
    pub unscoped: usize,
    pub other_site: usize,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub attempts: Vec<Attempt>,
    pub trace: Trace,
}

fn valid_site(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && name.bytes().any(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
}

fn valid_directory(name: &str) -> bool {
    valid_site(name) && !name.contains(' ')
}

// Apply the shared HTTPS DNS policy to bare names too. Exclude every URL
// delimiter before constructing the authority, including port and userinfo.
fn valid_dns(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        && validate_push_callback_url(&format!("https://{name}")).is_ok()
}

fn endpoint(url: &str, allowed_hosts: &BTreeSet<String>) -> Result<String, Error> {
    if url.len() > MAX_URL_BYTES {
        return Err(Error::TooLarge);
    }
    validate_push_callback_url(url).map_err(|_| Error::InvalidEndpoint)?;
    let (_, rest) = url.split_once("://").ok_or(Error::InvalidEndpoint)?;
    let (authority, path) = rest.split_once('/').ok_or(Error::InvalidEndpoint)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if host.contains(':')
        || !(path.eq_ignore_ascii_case("autodiscover/autodiscover.xml")
            || path.eq_ignore_ascii_case("autodiscover/autodiscover.svc"))
    {
        return Err(Error::InvalidEndpoint);
    }
    let host = host.to_ascii_lowercase();
    if !allowed_hosts.contains(&host) {
        return Err(Error::UntrustedHost);
    }
    Ok(format!("https://{host}/{}", path.to_ascii_lowercase()))
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    DomainPointer,
    Endpoint,
    FallbackPointer,
}

struct Entry {
    kind: Kind,
    affinity: Affinity,
    domain_scoped: bool,
    eligible: bool,
    target: String,
}

impl Entry {
    fn rank(&self) -> (Kind, Affinity, bool, &str) {
        (self.kind, self.affinity, !self.domain_scoped, &self.target)
    }

    fn parse(
        scp: &Scp<'_>,
        lookup: &Lookup<'_>,
        allowed_hosts: &BTreeSet<String>,
    ) -> Result<Self, Error> {
        if scp.keywords.len() > MAX_KEYWORDS {
            return Err(Error::TooLarge);
        }
        let mut seen = BTreeSet::new();
        let mut affinity = Affinity::Unscoped;
        let mut domain_scoped = false;
        let mut domain_match = false;
        let mut pointer = None;
        for keyword in scp.keywords {
            if keyword.len() > MAX_KEYWORD_BYTES {
                return Err(Error::TooLarge);
            }
            if !seen.insert(keyword.to_ascii_lowercase()) {
                return Err(Error::Duplicate);
            }
            if keyword.eq_ignore_ascii_case(URL_GUID) || keyword.eq_ignore_ascii_case(POINTER_GUID)
            {
                continue;
            }
            let (key, value) = keyword.split_once('=').ok_or(Error::InvalidKeyword)?;
            if key.eq_ignore_ascii_case("Site") && valid_site(value) {
                if lookup.site.is_some_and(|s| value.eq_ignore_ascii_case(s)) {
                    affinity = Affinity::SameSite;
                } else if affinity != Affinity::SameSite {
                    affinity = Affinity::OtherSite;
                }
            } else if key.eq_ignore_ascii_case("Domain") && valid_dns(value) {
                domain_scoped = true;
                domain_match |= value.eq_ignore_ascii_case(lookup.domain);
            } else if key.eq_ignore_ascii_case("Ptr") && valid_directory(value) {
                if pointer.replace(value.to_ascii_lowercase()).is_some() {
                    return Err(Error::Duplicate);
                }
            } else {
                return Err(Error::InvalidKeyword);
            }
        }
        let (kind, target) = match (scp.endpoint, pointer) {
            (Some(url), None) if !seen.contains(POINTER_GUID) => {
                (Kind::Endpoint, endpoint(url, allowed_hosts)?)
            }
            (None, Some(target)) if !seen.contains(URL_GUID) => {
                let kind = if domain_scoped {
                    Kind::DomainPointer
                } else {
                    Kind::FallbackPointer
                };
                (kind, target)
            }
            _ => return Err(Error::InvalidBinding),
        };
        Ok(Self {
            kind,
            affinity,
            domain_scoped,
            eligible: !domain_scoped || domain_match,
            target,
        })
    }
}

fn increment(count: &mut usize) -> Result<(), Error> {
    *count = count.checked_add(1).ok_or(Error::TooLarge)?;
    Ok(())
}

// A back edge can also be a second incoming pointer. Check all components
// before rejecting repeated targets. The stack holds at most one entry per
// pointer and one exit per directory, independent of the lookup hop limit.
fn check_cycles(directories: &BTreeMap<String, Vec<Entry>>) -> Result<(), Error> {
    let mut active = BTreeSet::new();
    let mut complete = BTreeSet::new();
    let mut stack = Vec::new();
    for start in directories.keys() {
        stack.push((start, false));
        while let Some((directory, exiting)) = stack.pop() {
            if exiting {
                active.remove(directory);
                complete.insert(directory);
                continue;
            }
            if complete.contains(directory) {
                continue;
            }
            if !active.insert(directory) {
                return Err(Error::PointerCycle);
            }
            stack.push((directory, true));
            if let Some(entries) = directories.get(directory) {
                for entry in entries {
                    if entry.kind != Kind::Endpoint {
                        stack.push((&entry.target, false));
                    }
                }
            }
        }
    }
    Ok(())
}

// Walk even excluded branches. Recursion is bounded before each descent.
fn visit(
    directories: &mut BTreeMap<String, Vec<Entry>>,
    directory: &str,
    depth: usize,
    eligible: bool,
    plan: &mut Plan,
) -> Result<(), Error> {
    let mut entries = directories
        .remove(directory)
        .ok_or(Error::MissingDirectory)?;
    entries.sort_unstable_by(|a, b| a.rank().cmp(&b.rank()));
    for entry in entries {
        let include = eligible && entry.eligible;
        if !include {
            increment(&mut plan.trace.excluded_by_domain)?;
        }
        if entry.kind != Kind::Endpoint {
            let hops = depth.checked_add(1).ok_or(Error::PointerLimit)?;
            if hops > MAX_POINTER_HOPS {
                return Err(Error::PointerLimit);
            }
            if include {
                increment(&mut plan.trace.pointers_followed)?;
            }
            visit(directories, &entry.target, hops, include, plan)?;
        } else if include {
            plan.attempts.push(Attempt {
                url: entry.target,
                affinity: entry.affinity,
                domain_scoped: entry.domain_scoped,
                pointer_hops: depth,
            });
        }
    }
    Ok(())
}

// A later directory can offer a better site match for a shared URL. Keep
// the winning record at its original position in the directory traversal.
fn select_endpoints(plan: &mut Plan) -> Result<(), Error> {
    let candidates = std::mem::take(&mut plan.attempts);
    let mut best = BTreeMap::new();
    for (index, attempt) in candidates.iter().enumerate() {
        let rank = (attempt.affinity, !attempt.domain_scoped, index);
        let current = best.entry(attempt.url.as_str()).or_insert(rank);
        *current = rank.min(*current);
    }
    let selected: BTreeSet<_> = best.into_values().map(|(_, _, index)| index).collect();
    for (index, attempt) in candidates.into_iter().enumerate() {
        if selected.contains(&index) {
            increment(match attempt.affinity {
                Affinity::SameSite => &mut plan.trace.same_site,
                Affinity::Unscoped => &mut plan.trace.unscoped,
                Affinity::OtherSite => &mut plan.trace.other_site,
            })?;
            plan.attempts.push(attempt);
        }
    }
    Ok(())
}

/// Plan one complete tree of SCPs. Compare names case-insensitively. Multiple
/// sites or domains are alternatives. A domain mismatch excludes the subtree.
/// In each directory try matching domain pointers, local URLs, then unscoped
/// pointers. Within each group prefer same site, no site, then other sites,
/// breaking ties by explicit domain match and finally by canonical target.
/// Each canonical URL appears once, at its best eligible site and domain match.
/// An empty plan means no applicable SCP. Invalid input yields no partial plan.
pub fn plan_scp_lookup(lookup: &Lookup<'_>, records: &[Scp<'_>]) -> Result<Plan, Error> {
    if records.len() > MAX_RECORDS || lookup.allowed_hosts.len() > MAX_RECORDS {
        return Err(Error::TooLarge);
    }
    if !valid_directory(lookup.root)
        || !valid_dns(lookup.domain)
        || lookup.site.is_some_and(|s| !valid_site(s))
        || lookup.allowed_hosts.is_empty()
    {
        return Err(Error::InvalidLookup);
    }
    let mut allowed_hosts = BTreeSet::new();
    for host in lookup.allowed_hosts {
        if !valid_dns(host) {
            return Err(Error::InvalidLookup);
        }
        if !allowed_hosts.insert(host.to_ascii_lowercase()) {
            return Err(Error::Duplicate);
        }
    }
    let root = lookup.root.to_ascii_lowercase();
    let mut directories = BTreeMap::<String, Vec<Entry>>::new();
    for scp in records {
        if !valid_directory(scp.directory) {
            return Err(Error::InvalidDirectory);
        }
        let entry = Entry::parse(scp, lookup, &allowed_hosts)?;
        if entry.target == root {
            return Err(Error::PointerCycle);
        }
        directories
            .entry(scp.directory.to_ascii_lowercase())
            .or_default()
            .push(entry);
    }
    check_cycles(&directories)?;
    let mut pointer_targets = BTreeSet::new();
    if directories
        .values()
        .flatten()
        .any(|entry| entry.kind != Kind::Endpoint && !pointer_targets.insert(&entry.target))
    {
        return Err(Error::Duplicate);
    }
    let mut plan = Plan::default();
    plan.trace.records = records.len();
    if !records.is_empty() {
        visit(&mut directories, &root, 0, true, &mut plan)?;
    }
    if !directories.is_empty() {
        return Err(Error::UnreachableDirectory);
    }
    select_endpoints(&mut plan)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOKUP: Lookup<'static> = Lookup {
        root: "Forest",
        domain: "Example.org",
        site: Some("West Campus"),
        allowed_hosts: &[
            "a.example.org",
            "B.example.org",
            "c.example.org",
            "d.example.org",
        ],
    };
    const A: &str = "https://a.example.org/autodiscover/autodiscover.xml";
    const B: &str = "https://b.example.org/autodiscover/autodiscover.xml";
    const C: &str = "https://c.example.org/autodiscover/autodiscover.xml";
    const D: &str = "https://d.example.org/autodiscover/autodiscover.svc";

    fn url<'a>(endpoint: &'a str, keywords: &'a [&'a str]) -> Scp<'a> {
        Scp {
            directory: "forest",
            keywords,
            endpoint: Some(endpoint),
        }
    }

    fn pointer<'a>(directory: &'a str, keywords: &'a [&'a str]) -> Scp<'a> {
        Scp {
            directory,
            keywords,
            endpoint: None,
        }
    }

    fn urls(plan: &Plan) -> Vec<&str> {
        plan.attempts.iter().map(|a| a.url.as_str()).collect()
    }

    #[test]
    fn ranks_sites_domains_and_canonical_urls_independently_of_ldap_order() {
        let mut records = [
            url(A, &["Site=East"]),
            url(B, &[URL_GUID]),
            url(D, &["SITE=EAST", "site=west CAMPUS", "Site=South"]),
            url(
                "HTTPS://C.EXAMPLE.ORG:443/Autodiscover/Autodiscover.xml",
                &["Domain=other.org", "DOMAIN=EXAMPLE.ORG"],
            ),
            url(
                "https://a.example.org/autodiscover/autodiscover.svc",
                &["Domain=sub.example.org", "Site=West Campus"],
            ),
        ];
        let plan = plan_scp_lookup(&LOOKUP, &records).unwrap();
        assert_eq!(urls(&plan), [D, C, B, A]);
        assert!(plan.attempts[1].domain_scoped);
        assert_eq!(
            plan.trace,
            Trace {
                records: 5,
                excluded_by_domain: 1,
                pointers_followed: 0,
                same_site: 1,
                unscoped: 2,
                other_site: 1,
            }
        );
        records.reverse();
        assert_eq!(plan_scp_lookup(&LOOKUP, &records).unwrap(), plan);
        let unknown = Lookup {
            site: None,
            ..LOOKUP
        };
        assert_eq!(
            urls(&plan_scp_lookup(&unknown, &records).unwrap()),
            [C, B, A, D]
        );
    }

    #[test]
    fn domain_pointers_precede_urls_and_generic_pointers_are_last() {
        let records = [
            pointer("forest", &["Ptr=Backup"]),
            Scp {
                directory: "backup",
                ..url(A, &["Site=West Campus"])
            },
            url(B, &["Site=West Campus"]),
            pointer(
                "forest",
                &[POINTER_GUID, "pTr=Remote", "Domain=example.org"],
            ),
            Scp {
                directory: "REMOTE",
                ..url(C, &["Site=East"])
            },
            pointer("remote", &["Ptr=Next", "Domain=example.org"]),
            Scp {
                directory: "Next",
                ..url(D, &[])
            },
        ];
        let plan = plan_scp_lookup(&LOOKUP, &records).unwrap();
        assert_eq!(urls(&plan), [D, C, B, A]);
        assert_eq!(plan.trace.pointers_followed, 3);
        assert_eq!(
            plan.attempts
                .iter()
                .map(|a| a.pointer_hops)
                .collect::<Vec<_>>(),
            [2, 1, 0, 1]
        );

        let other = Lookup {
            domain: "another.example.org",
            ..LOOKUP
        };
        let plan = plan_scp_lookup(&other, &records).unwrap();
        assert_eq!(urls(&plan), [B, A]);
        assert_eq!(plan.trace.excluded_by_domain, 4);
        assert_eq!(plan.trace.pointers_followed, 1);
    }

    #[test]
    fn shared_urls_keep_the_best_eligible_site_and_domain_in_either_order() {
        let alias = "HTTPS://A.EXAMPLE.ORG:443/AutoDiscover/AutoDiscover.XML";
        let mut records = [
            url(A, &["Site=East"]),
            url(A, &["Site=West Campus"]),
            url(alias, &["Site=West Campus", "Domain=example.org"]),
            url(B, &["Site=West Campus", "Domain=other.org"]),
            url(B, &["Site=East"]),
            url(B, &[]),
            url(C, &["Site=West Campus"]),
        ];
        let plan = plan_scp_lookup(&LOOKUP, &records).unwrap();
        assert_eq!(urls(&plan), [A, C, B]);
        assert!(plan.attempts[0].domain_scoped);
        assert_eq!(plan.attempts[0].affinity, Affinity::SameSite);
        assert_eq!(plan.attempts[2].affinity, Affinity::Unscoped);
        assert_eq!(
            plan.trace,
            Trace {
                records: 7,
                excluded_by_domain: 1,
                pointers_followed: 0,
                same_site: 2,
                unscoped: 1,
                other_site: 0,
            }
        );
        records.reverse();
        assert_eq!(plan_scp_lookup(&LOOKUP, &records).unwrap(), plan);
    }

    #[test]
    fn shared_url_uses_the_winning_directory_position_and_hop_count() {
        let records = [
            url(A, &["Site=East", "Domain=example.org"]),
            url(B, &["Site=East"]),
            pointer("forest", &["Ptr=backup"]),
            Scp {
                directory: "backup",
                ..url(A, &["Site=West Campus"])
            },
        ];
        let plan = plan_scp_lookup(&LOOKUP, &records).unwrap();
        assert_eq!(urls(&plan), [B, A]);
        assert_eq!(plan.attempts[1].affinity, Affinity::SameSite);
        assert!(!plan.attempts[1].domain_scoped);
        assert_eq!(plan.attempts[1].pointer_hops, 1);
        assert_eq!(plan.trace.same_site, 1);
        assert_eq!(plan.trace.other_site, 1);
    }

    #[test]
    fn refuses_duplicate_hosts_keywords_and_ambiguous_objects() {
        let repeated_host = Lookup {
            allowed_hosts: &["A.example.org", "a.example.org"],
            ..LOOKUP
        };
        assert_eq!(plan_scp_lookup(&repeated_host, &[]), Err(Error::Duplicate));
        for keywords in [
            &["Site=X", "sITE=x"],
            &["Domain=EXAMPLE.ORG", "Domain=example.org"],
            &[URL_GUID, URL_GUID],
            &["Ptr=a", "Ptr=b"],
        ] {
            assert_eq!(
                plan_scp_lookup(&LOOKUP, &[url(A, keywords)]),
                Err(Error::Duplicate)
            );
        }
        for record in [
            pointer("forest", &[]),
            pointer("forest", &[URL_GUID, "Ptr=a"]),
            url(A, &["Ptr=a"]),
            url(A, &[POINTER_GUID]),
            url(A, &[POINTER_GUID, URL_GUID]),
        ] {
            assert_eq!(
                plan_scp_lookup(&LOOKUP, &[record]),
                Err(Error::InvalidBinding)
            );
        }
    }

    #[test]
    fn non_root_and_disconnected_cycles_take_precedence_over_other_graph_errors() {
        let cycle = [
            pointer("a", &["Ptr=B"]),
            pointer("b", &["Ptr=A", "Domain=other.org"]),
        ];
        for first in [pointer("forest", &["Ptr=a"]), url(A, &[])] {
            let mut records = [first, cycle[0], cycle[1]];
            assert_eq!(plan_scp_lookup(&LOOKUP, &records), Err(Error::PointerCycle));
            records.reverse();
            assert_eq!(plan_scp_lookup(&LOOKUP, &records), Err(Error::PointerCycle));
        }
        let shared = [
            pointer("forest", &["Ptr=a"]),
            pointer("forest", &["Ptr=b"]),
            pointer("a", &["Ptr=B"]),
            Scp {
                directory: "b",
                ..url(A, &[])
            },
        ];
        assert_eq!(plan_scp_lookup(&LOOKUP, &shared), Err(Error::Duplicate));
    }

    #[test]
    fn rejects_cycles_repeated_references_and_incomplete_snapshots_atomically() {
        for chain in [
            vec![pointer("forest", &["Ptr=FOREST"])],
            vec![pointer("forest", &["Ptr=a"]), pointer("A", &["Ptr=FoReSt"])],
        ] {
            assert_eq!(plan_scp_lookup(&LOOKUP, &chain), Err(Error::PointerCycle));
        }
        let records = [
            url(A, &[]),
            pointer("forest", &["Ptr=a"]),
            pointer("forest", &["Ptr=A", "Domain=example.org"]),
        ];
        assert_eq!(plan_scp_lookup(&LOOKUP, &records), Err(Error::Duplicate));
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &records[..2]),
            Err(Error::MissingDirectory)
        );
        assert_eq!(
            plan_scp_lookup(
                &LOOKUP,
                &[
                    url(A, &[]),
                    Scp {
                        directory: "other",
                        ..url(B, &[])
                    }
                ]
            ),
            Err(Error::UnreachableDirectory)
        );
        let excluded = [
            url(A, &[]),
            pointer("forest", &["Ptr=absent", "Domain=other.org"]),
        ];
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &excluded),
            Err(Error::MissingDirectory)
        );
    }

    #[test]
    fn enforces_pointer_depth_at_the_boundary() {
        let mut chain = vec![
            pointer("forest", &["Ptr=a"]),
            pointer("a", &["Ptr=b"]),
            pointer("b", &["Ptr=c"]),
            pointer("c", &["Ptr=d"]),
            pointer("d", &["Ptr=e"]),
            Scp {
                directory: "e",
                ..url(A, &[])
            },
        ];
        let plan = plan_scp_lookup(&LOOKUP, &chain).unwrap();
        assert_eq!(plan.attempts[0].pointer_hops, MAX_POINTER_HOPS);
        chain.push(pointer("e", &["Ptr=f"]));
        chain.push(Scp {
            directory: "f",
            ..url(B, &[])
        });
        assert_eq!(plan_scp_lookup(&LOOKUP, &chain), Err(Error::PointerLimit));
    }

    #[test]
    fn admits_only_trusted_https_autodiscover_bindings() {
        for bad in [
            "http://a.example.org/autodiscover/autodiscover.xml",
            "//a.example.org/autodiscover/autodiscover.xml",
            "https://[::1]/autodiscover/autodiscover.xml",
            "https://127.1/autodiscover/autodiscover.xml",
            "https://metadata.google.internal/autodiscover/autodiscover.xml",
            "https://a.example.org:8443/autodiscover/autodiscover.xml",
            "https://a.example.org:0443/autodiscover/autodiscover.xml",
            "https://a.example.org@b.example.org/autodiscover/autodiscover.xml",
            "https://a.example.org\\@b.example.org/autodiscover/autodiscover.xml",
            "https://a.example.org./autodiscover/autodiscover.xml",
            "https://a.example.org/../autodiscover/autodiscover.xml",
            "https://a.example.org/autodiscover%2fautodiscover.xml",
            "https://a.example.org/autodiscover/autodiscover.xml?next=/",
            "https://a.example.org/autodiscover/autodiscover.xml#frag",
            "https://a.example.org/autodiscover/autodiscover.xml\n",
            "https://a.example.org/ews/exchange.asmx",
        ] {
            assert_eq!(
                plan_scp_lookup(&LOOKUP, &[url(A, &[]), url(bad, &[])]),
                Err(Error::InvalidEndpoint)
            );
        }
        for host in [
            "localhost",
            "a.local",
            "metadata.google.internal",
            "localtest.me",
            "127.1",
            "0x7f.0x1",
            "2130706433",
            "[::1]",
            "127.0.0.1.nip.io",
            "a..example.org",
            "a.example.org:443",
            "a.example.org/",
            "*.example.org",
        ] {
            let lookup = Lookup {
                allowed_hosts: &[host],
                ..LOOKUP
            };
            assert_eq!(
                plan_scp_lookup(&lookup, &[url(A, &[])]),
                Err(Error::InvalidLookup)
            );
        }
        for host in [
            "other.example.org",
            "a.example.org.other.org",
            "sub.a.example.org",
        ] {
            let untrusted = format!("https://{host}/autodiscover/autodiscover.xml");
            assert_eq!(
                plan_scp_lookup(&LOOKUP, &[url(&untrusted, &[])]),
                Err(Error::UntrustedHost)
            );
        }
    }

    #[test]
    fn rejects_malformed_filters_instead_of_widening_scope() {
        for keyword in [
            "",
            "Site",
            "Site=",
            "Site= west",
            "Site=x\n",
            "Site=x=y",
            "Domain=*.example.org",
            "Domain=example.org.",
            "Domain=",
            "Domain=a@b.org",
            "Ptr=",
            "Ptr=ldap://example.org",
            "Ptr=../forest",
            "Other=value",
        ] {
            assert_eq!(
                plan_scp_lookup(&LOOKUP, &[url(A, &[keyword])]),
                Err(Error::InvalidKeyword)
            );
        }
        for lookup in [
            Lookup {
                domain: "a@example.org",
                ..LOOKUP
            },
            Lookup {
                site: Some(""),
                ..LOOKUP
            },
            Lookup { root: "", ..LOOKUP },
            Lookup {
                allowed_hosts: &[],
                ..LOOKUP
            },
        ] {
            assert_eq!(plan_scp_lookup(&lookup, &[]), Err(Error::InvalidLookup));
        }
    }

    #[test]
    fn bounds_inputs_and_returns_no_synthetic_fallbacks() {
        assert_eq!(plan_scp_lookup(&LOOKUP, &[]), Ok(Plan::default()));
        let plan = plan_scp_lookup(&LOOKUP, &[url(A, &["Domain=other.org"])]).unwrap();
        assert!(plan.attempts.is_empty());
        assert_eq!(plan.trace.excluded_by_domain, 1);
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &[url(A, &[]); MAX_RECORDS + 1]),
            Err(Error::TooLarge)
        );
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &[url(A, &["Site=x"; MAX_KEYWORDS + 1])]),
            Err(Error::TooLarge)
        );
        let large = "a".repeat(MAX_URL_BYTES + 1);
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &[url(&large, &[])]),
            Err(Error::TooLarge)
        );
        assert_eq!(
            plan_scp_lookup(&LOOKUP, &[url(A, &[&large])]),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn traces_and_debug_output_omit_private_input() {
        let plan = plan_scp_lookup(
            &LOOKUP,
            &[
                pointer("forest", &["Ptr=Branch"]),
                Scp {
                    directory: "branch",
                    ..url(A, &["Site=West Campus", "Domain=example.org"])
                },
            ],
        )
        .unwrap();
        let debug = format!("{plan:?} {:?} {:?}", plan.trace, plan.attempts).to_ascii_lowercase();
        for private in [
            "forest",
            "branch",
            "west",
            "example.org",
            "https",
            "autodiscover",
        ] {
            assert!(!debug.contains(private));
        }
        assert!(debug.contains("same_site: 1"));
    }
}
