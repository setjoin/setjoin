//! Admission for one Drive Git mirror sync. Share one guard per repository
//! across maintainers and upstream changes. The caller owns durable scheduling.
//! Use only the approved URL and pinned addresses with TLS hostname verification.
//! Disable redirects, proxies, Git rewrites, implicit ref updates and pruning.
//! Interpret an empty source as a deletion, never as a fetch of HEAD.
//! Recheck live authority, ancestry, branch protection, signed tags and audit
//! at the atomic ref write. A refspec alone cannot prove a fast-forward.
#![forbid(unsafe_code)]

use crate::git_pack_delta_guard::RepoScope;
use crate::git_ref_delete_acl_guard::{Grant, Role};
use crate::git_reflog_audit::{Protection, RefPolicy};
use crate::git_smart_http::validate_ref_name;
use crate::git_subrepo_mount::MAX_REMOTE_BYTES;
use crate::git_version_graph::MAX_PATH_DEPTH;
use setjoin_authz::{principals::UserPrincipal, ssrf};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::Generation,
};
use std::net::IpAddr;

pub const MAX_REFSPECS: usize = 32;
pub const MAX_REF_BYTES: usize = 255;
pub const MAX_ADDRESSES: usize = 16;
pub const MIN_SYNC_INTERVAL_SECS: i64 = 60;

/// Fixed reasons only. Never return or log the remote, refs or DNS answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Denied,
    InvalidTime,
    RateLimited,
    InvalidUpstream,
    InvalidPolicy,
    InvalidRefspec,
    RefNotAllowed,
    ProtectedRef,
}

pub struct MirrorAccess {
    repo: RepoScope,
    domain_id: Option<i64>,
    request: AuthorityKey,
    direct: bool,
    current: Option<Grant>,
}

impl MirrorAccess {
    /// Bind the routed repository to the verified actor and fresh repository
    /// ACL. Missing, revoked and expired grants must be supplied as None.
    pub fn for_user(user: &UserPrincipal, repo: RepoScope, current: Option<Grant>) -> Self {
        Self {
            repo,
            domain_id: user.domain_id(),
            request: AuthorityKey {
                actor: user.user(),
                scope: ResourceScope::Drive(repo.space_id),
                generation: user.generation(),
            },
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            current,
        }
    }

    fn require_direct_user(&self, repo: RepoScope) -> Result<(), Denial> {
        if !self.direct
            || self.repo != repo
            || self.domain_id != Some(repo.tenant_id)
            || self.request.scope != ResourceScope::Drive(repo.space_id)
            || self.request.generation == Generation(0)
        {
            return Err(Denial::Denied);
        }
        let grant = self.current.ok_or(Denial::Denied)?;
        if grant.tenant_id != repo.tenant_id
            || grant.role != Role::Maintainer
            || self.request.check_current(grant.authority).is_err()
        {
            return Err(Denial::Denied);
        }
        Ok(())
    }
}

/// One exact mapping per destination. Project default and HEAD branches as
/// protected. Force and deletion each require explicit permission.
pub struct MirrorRule<'a> {
    pub source: &'a str,
    pub destination: RefPolicy<'a>,
    pub allow_force: bool,
    pub allow_delete: bool,
}

/// Trusted repository snapshot. Resolve the configured upstream independently
/// of request data. Supply its complete current answer set and pin it for I/O.
pub struct MirrorPolicy<'a> {
    pub repo: RepoScope,
    pub upstream: &'a str,
    pub addresses: &'a [IpAddr],
    pub rules: &'a [MirrorRule<'a>],
}

/// Constant space per repository. No shared bucket pool or eviction.
pub struct MirrorSyncAclGuard {
    repo: RepoScope,
    next_allowed: i64,
}

impl MirrorSyncAclGuard {
    pub fn new(repo: RepoScope) -> Result<Self, Denial> {
        if repo.tenant_id <= 0 {
            return Err(Denial::Denied);
        }
        Ok(Self {
            repo,
            next_allowed: 0,
        })
    }

    /// Use server Unix seconds. Only a fully admitted batch consumes the
    /// interval, even when the subsequent transfer fails.
    pub fn admit(
        &mut self,
        access: MirrorAccess,
        policy: &MirrorPolicy<'_>,
        upstream: &str,
        refspecs: &[&str],
        now_secs: i64,
    ) -> Result<(), Denial> {
        access.require_direct_user(self.repo)?;
        if policy.repo != self.repo {
            return Err(Denial::Denied);
        }
        let next = now_secs
            .checked_add(MIN_SYNC_INTERVAL_SECS)
            .filter(|_| now_secs >= 0)
            .ok_or(Denial::InvalidTime)?;
        if now_secs < self.next_allowed {
            return Err(Denial::RateLimited);
        }
        if upstream.len() > MAX_REMOTE_BYTES
            || upstream != policy.upstream
            || !valid_upstream(upstream)
            || !(1..=MAX_ADDRESSES).contains(&policy.addresses.len())
            || !policy.addresses.iter().copied().all(public_address)
        {
            return Err(Denial::InvalidUpstream);
        }
        check_refspecs(policy.rules, refspecs)?;
        self.next_allowed = next;
        Ok(())
    }
}

fn public_address(ip: IpAddr) -> bool {
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(_) => true,
        // Only native global unicast. Exclude special assignments, 6to4
        // (embedded IPv4), and the additional documentation prefix.
        IpAddr::V6(v6) => {
            let [first, second, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && second < 0x0200)
                && first != 0x2002
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

fn valid_upstream(raw: &str) -> bool {
    const LOCAL_SUFFIXES: &[&str] = &[
        "localhost",
        "local",
        "internal",
        "lan",
        "home",
        "arpa",
        "onion",
    ];
    let Some((authority, path)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    // Check raw components before URL normalization. An alphabetic TLD
    // excludes numeric, octal and hexadecimal IPv4, including short forms.
    // As in git_subrepo_pin_guard, Authz's URL parser uses the same IDNA
    // and host parsing implementation as url::Host::parse.
    host.len() <= 253
        && suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        && !LOCAL_SUFFIXES
            .iter()
            .any(|name| suffix.eq_ignore_ascii_case(name))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && path.split('/').enumerate().all(|(depth, part)| {
            depth < MAX_PATH_DEPTH
                && part.len() <= 255
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && !part.ends_with('.')
                && part.bytes().all(portable_byte)
        })
        && ssrf::valid_url(raw)
}

fn portable_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
}

fn valid_ref(name: &str, prefix: &str) -> bool {
    name.len() <= MAX_REF_BYTES
        && validate_ref_name(name).is_ok()
        && name.strip_prefix(prefix).is_some_and(|short| {
            !short.eq_ignore_ascii_case("HEAD")
                && !short.starts_with("refs/")
                && short.bytes().all(|b| b == b'/' || portable_byte(b))
        })
}

fn check_refspecs(rules: &[MirrorRule<'_>], specs: &[&str]) -> Result<(), Denial> {
    if !(1..=MAX_REFSPECS).contains(&rules.len()) {
        return Err(Denial::InvalidPolicy);
    }
    if !(1..=MAX_REFSPECS).contains(&specs.len()) {
        return Err(Denial::InvalidRefspec);
    }
    for (index, rule) in rules.iter().enumerate() {
        let prefix = match rule.destination.protection {
            Protection::SignedTag { .. } => "refs/tags/",
            Protection::ProtectedBranch | Protection::UnprotectedBranch => "refs/heads/",
        };
        if !valid_ref(rule.source, prefix)
            || !valid_ref(rule.destination.name, prefix)
            || rules.iter().take(index).any(|other| {
                other
                    .destination
                    .name
                    .eq_ignore_ascii_case(rule.destination.name)
            })
        {
            return Err(Denial::InvalidPolicy);
        }
    }

    // Match only exact validated mappings. No shorthand, patterns, exclusions,
    // object expressions, matching pushes or duplicate writes to one ref.
    let mut seen = [false; MAX_REFSPECS];
    for &spec in specs {
        if spec.len() > 2 * MAX_REF_BYTES + 2 {
            return Err(Denial::InvalidRefspec);
        }
        let (force, mapping) = match spec.strip_prefix('+') {
            Some(rest) => (true, rest),
            None => (false, spec),
        };
        let (source, target) = mapping.split_once(':').ok_or(Denial::InvalidRefspec)?;
        let delete = source.is_empty();
        if force && delete {
            return Err(Denial::InvalidRefspec);
        }
        let (index, rule) = rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.destination.name == target)
            .ok_or(Denial::RefNotAllowed)?;
        let used = seen.get_mut(index).ok_or(Denial::InvalidPolicy)?;
        if *used {
            return Err(Denial::InvalidRefspec);
        }
        *used = true;
        if !delete && source != rule.source {
            return Err(Denial::RefNotAllowed);
        }
        if rule.destination.compliance_pinned
            || ((force || delete)
                && !matches!(rule.destination.protection, Protection::UnprotectedBranch))
        {
            return Err(Denial::ProtectedRef);
        }
        if (force && !rule.allow_force) || (delete && !rule.allow_delete) {
            return Err(Denial::RefNotAllowed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use Denial::*;

    const URL: &str = "https://git.example.org/team/project.git";
    const MAIN: &str = "refs/heads/trunk:refs/heads/main";
    const TOPIC: &str = "refs/heads/topic:refs/heads/topic";
    const PUBLIC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

    fn repo() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(12).unwrap(),
        }
    }

    fn access() -> MirrorAccess {
        let request = AuthorityKey {
            actor: ActorId::new(3).unwrap(),
            scope: ResourceScope::Drive(repo().space_id),
            generation: Generation(4),
        };
        MirrorAccess {
            repo: repo(),
            domain_id: Some(repo().tenant_id),
            request,
            direct: true,
            current: Some(Grant {
                tenant_id: repo().tenant_id,
                authority: request,
                role: Role::Maintainer,
            }),
        }
    }

    fn rules() -> [MirrorRule<'static>; 2] {
        [
            MirrorRule {
                source: "refs/heads/trunk",
                destination: RefPolicy {
                    name: "refs/heads/main",
                    protection: Protection::ProtectedBranch,
                    compliance_pinned: false,
                },
                allow_force: true,
                allow_delete: true,
            },
            MirrorRule {
                source: "refs/heads/topic",
                destination: RefPolicy {
                    name: "refs/heads/topic",
                    protection: Protection::UnprotectedBranch,
                    compliance_pinned: false,
                },
                allow_force: false,
                allow_delete: false,
            },
        ]
    }

    fn policy<'a>(rules: &'a [MirrorRule<'a>]) -> MirrorPolicy<'a> {
        MirrorPolicy {
            repo: repo(),
            upstream: URL,
            addresses: &[PUBLIC],
            rules,
        }
    }

    #[test]
    fn check_live_direct_maintainer_and_scope_before_inputs_or_cooldown() {
        let mut guard = MirrorSyncAclGuard::new(repo()).unwrap();
        let rules = rules();
        let mut policy = policy(&rules);
        let grant = access().current.unwrap();
        let other = RepoScope {
            tenant_id: 8,
            ..repo()
        };
        let space = SpaceId::new(13).unwrap();
        assert!(matches!(
            MirrorSyncAclGuard::new(RepoScope {
                tenant_id: 0,
                ..repo()
            }),
            Err(Denied)
        ));
        for caller in [
            MirrorAccess {
                current: None,
                ..access()
            },
            MirrorAccess {
                direct: false,
                ..access()
            },
            MirrorAccess {
                domain_id: None,
                ..access()
            },
            MirrorAccess {
                domain_id: Some(8),
                ..access()
            },
            MirrorAccess {
                repo: other,
                ..access()
            },
            MirrorAccess {
                repo: RepoScope {
                    space_id: space,
                    ..repo()
                },
                ..access()
            },
            MirrorAccess {
                current: Some(Grant {
                    role: Role::Writer,
                    ..grant
                }),
                ..access()
            },
            MirrorAccess {
                current: Some(Grant {
                    tenant_id: 8,
                    ..grant
                }),
                ..access()
            },
        ] {
            assert_eq!(guard.admit(caller, &policy, "bad", &[], 0), Err(Denied));
        }
        for authority in [
            AuthorityKey {
                actor: ActorId::new(6).unwrap(),
                ..grant.authority
            },
            AuthorityKey {
                scope: ResourceScope::Drive(space),
                ..grant.authority
            },
            AuthorityKey {
                generation: Generation(5),
                ..grant.authority
            },
        ] {
            let caller = MirrorAccess {
                current: Some(Grant { authority, ..grant }),
                ..access()
            };
            assert_eq!(guard.admit(caller, &policy, "bad", &[], 0), Err(Denied));
        }
        let zero = AuthorityKey {
            generation: Generation(0),
            ..grant.authority
        };
        let caller = MirrorAccess {
            request: zero,
            current: Some(Grant {
                authority: zero,
                ..grant
            }),
            ..access()
        };
        assert_eq!(guard.admit(caller, &policy, "bad", &[], 0), Err(Denied));
        policy.repo = other;
        assert_eq!(guard.admit(access(), &policy, "bad", &[], 0), Err(Denied));
        policy.repo = repo();
        assert_eq!(guard.admit(access(), &policy, URL, &[MAIN], 0), Ok(()));
        let revoked = MirrorAccess {
            current: None,
            ..access()
        };
        assert_eq!(guard.admit(revoked, &policy, URL, &[MAIN], 0), Err(Denied));
    }

    #[test]
    fn reject_unsafe_upstreams_even_if_configured_without_echoing_input() {
        let mut guard = MirrorSyncAclGuard::new(repo()).unwrap();
        let rules = rules();
        let mut policy = policy(&rules);
        for raw in [
            "ext::helper",
            "file:///repo",
            "ssh://git.example.org/repo",
            "git://git.example.org/repo",
            "git@example.org:repo",
            "http://git.example.org/repo",
            "https://@git.example.org/repo",
            "https://user:placeholder@git.example.org/repo",
            "https://git.example.org:8443/repo",
            "https://git.example.org:/repo",
            "https://git.example.org\\@localhost/repo",
            "https://git.example.org",
            "https://git.example.org/repo?token=placeholder",
            "https://git.example.org/repo#tip",
            "https://git.example.org//repo",
            "https://git.example.org/../repo",
            "https://git.example.org/%2e%2e/repo",
            "https://git.example.org/repo\n",
            "https://gi\tt.example.org/repo",
            "https://git.example.org/\u{200b}repo",
            "https://localhost/repo",
            "https://a.LOCALHOST/repo",
            "https://metadata.internal/repo",
            "https://127.0.0.1/repo",
            "https://127.1/repo",
            "https://2130706433/repo",
            "https://0x7f000001/repo",
            "https://0177.0.0.1/repo",
            "https://0x08.0x08.0x08.0x08/repo",
            "https://%31%32%37.0.0.1/repo",
            "https://[::1]/repo",
            "https://[::ffff:127.0.0.1]/repo",
            "https://[fe80::1]/repo",
            "https://git.example.org./repo",
            "https://git..org/repo",
            "https://xn--a.example.org/repo",
            "https://git.exa\u{202e}mple.org/repo",
        ] {
            policy.upstream = raw;
            let err = guard.admit(access(), &policy, raw, &[MAIN], 0).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidUpstream");
        }
        policy.upstream = "https://git.example.org:443/team/project.git";
        assert_eq!(
            guard.admit(access(), &policy, URL, &[MAIN], 0),
            Err(InvalidUpstream)
        );
        assert_eq!(
            guard.admit(access(), &policy, policy.upstream, &[MAIN], 0),
            Ok(())
        );
    }

    #[test]
    fn require_bounded_public_dns_answers_even_for_an_approved_host() {
        let mut guard = MirrorSyncAclGuard::new(repo()).unwrap();
        let rules = rules();
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
        ] {
            let answers = [PUBLIC, blocked.parse().unwrap()];
            let policy = MirrorPolicy {
                addresses: &answers,
                ..policy(&rules)
            };
            assert_eq!(
                guard.admit(access(), &policy, URL, &[MAIN], 0),
                Err(InvalidUpstream)
            );
        }
        for addresses in [&[][..], &[PUBLIC; MAX_ADDRESSES + 1][..]] {
            let policy = MirrorPolicy {
                addresses,
                ..policy(&rules)
            };
            assert_eq!(
                guard.admit(access(), &policy, URL, &[MAIN], 0),
                Err(InvalidUpstream)
            );
        }
        let addresses = ["2606:4700:4700::1111".parse().unwrap(), PUBLIC];
        let policy = MirrorPolicy {
            addresses: &addresses,
            ..policy(&rules)
        };
        assert_eq!(guard.admit(access(), &policy, URL, &[MAIN], 0), Ok(()));
    }

    #[test]
    fn protected_destinations_override_destructive_permissions() {
        let mut rules = rules();
        for spec in ["+refs/heads/trunk:refs/heads/main", ":refs/heads/main"] {
            assert_eq!(check_refspecs(&rules, &[spec]), Err(ProtectedRef));
        }
        assert_eq!(check_refspecs(&rules, &[MAIN, TOPIC]), Ok(()));
        let force = "+refs/heads/topic:refs/heads/topic";
        let delete = ":refs/heads/topic";
        assert_eq!(check_refspecs(&rules, &[force]), Err(RefNotAllowed));
        assert_eq!(check_refspecs(&rules, &[delete]), Err(RefNotAllowed));
        rules[1].allow_force = true;
        assert_eq!(check_refspecs(&rules, &[force]), Ok(()));
        assert_eq!(check_refspecs(&rules, &[delete]), Err(RefNotAllowed));
        rules[1].allow_delete = true;
        assert_eq!(check_refspecs(&rules, &[delete]), Ok(()));
        rules[1].destination.compliance_pinned = true;
        assert_eq!(check_refspecs(&rules, &[TOPIC]), Err(ProtectedRef));
        rules[1].destination = RefPolicy {
            name: "refs/tags/v1",
            protection: Protection::SignedTag {
                current: None,
                verified: None,
            },
            compliance_pinned: false,
        };
        rules[1].source = "refs/tags/v1";
        assert_eq!(
            check_refspecs(&rules, &["refs/tags/v1:refs/tags/v1"]),
            Ok(())
        );
        assert_eq!(
            check_refspecs(&rules, &[":refs/tags/v1"]),
            Err(ProtectedRef)
        );
        assert_eq!(
            check_refspecs(&rules, &["+refs/tags/v1:refs/tags/v1"]),
            Err(ProtectedRef)
        );
    }

    #[test]
    fn exact_mappings_only_and_validate_the_entire_policy() {
        let mut rules = rules();
        for spec in [
            "",
            ":",
            "+:",
            "--mirror",
            "refs/heads/main",
            "HEAD:refs/heads/main",
            "refs/heads/*:refs/heads/*",
            "^refs/heads/trunk:refs/heads/main",
            "refs/heads/topic:refs/heads/main",
            "refs/heads/trunk:refs/heads/MAIN",
            "refs/heads/trunk:refs/heads/main:other",
            "refs/heads/trunk:refs/heads/main\n",
            "refs/heads/trunk:refs/remotes/main",
            "+:refs/heads/main",
        ] {
            assert!(check_refspecs(&rules, &[spec]).is_err());
        }
        assert_eq!(check_refspecs(&rules, &[]), Err(InvalidRefspec));
        assert_eq!(check_refspecs(&rules, &[MAIN, MAIN]), Err(InvalidRefspec));
        assert_eq!(
            check_refspecs(&rules, &[TOPIC; MAX_REFSPECS + 1]),
            Err(InvalidRefspec)
        );
        assert_eq!(check_refspecs(&[], &[MAIN]), Err(InvalidPolicy));
        for invalid in [
            "refs/heads/MAIN",
            "refs/heads/HEAD",
            "refs/heads/refs/heads/topic",
            "refs/heads/../topic",
            "refs/heads/topic.lock",
            "refs/heads/to*",
            "refs/heads/\u{00ad}",
            "refs/heads/\u{034f}",
            "refs/heads/\u{180e}",
            "refs/heads/\u{2028}",
            "refs/heads/\u{2029}",
            "refs/heads/\u{e0061}",
            "refs/heads/\u{feff}",
            "refs/tags/topic",
            "refs/notes/topic",
        ] {
            rules[1].destination.name = invalid;
            assert_eq!(check_refspecs(&rules, &[MAIN]), Err(InvalidPolicy));
        }
    }

    #[test]
    fn upstream_length_is_bounded_before_parsing() {
        let mut guard = MirrorSyncAclGuard::new(repo()).unwrap();
        let rules = rules();
        let mut raw = String::from("https://git.example.org/");
        raw.push_str(&format!("{}/", "b".repeat(254)).repeat(15));
        raw.push_str(&"c".repeat(MAX_REMOTE_BYTES - raw.len()));
        let oversized = format!("{raw}d");
        let mut policy = policy(&rules);
        policy.upstream = &oversized;
        assert_eq!(
            guard.admit(access(), &policy, &oversized, &[MAIN], 0),
            Err(InvalidUpstream)
        );
        policy.upstream = &raw;
        assert_eq!(guard.admit(access(), &policy, &raw, &[MAIN], 0), Ok(()));
    }

    #[test]
    fn cap_policy_and_requested_mappings_without_truncating() {
        let names: Vec<_> = (0..=MAX_REFSPECS)
            .map(|i| format!("refs/heads/topic/{i}"))
            .collect();
        let mut rules: Vec<_> = names
            .iter()
            .map(|name| MirrorRule {
                source: name,
                destination: RefPolicy {
                    name,
                    protection: Protection::UnprotectedBranch,
                    compliance_pinned: false,
                },
                allow_force: true,
                allow_delete: false,
            })
            .collect();
        let specs: Vec<_> = names.iter().map(|name| format!("+{name}:{name}")).collect();
        let mut batch: Vec<_> = specs.iter().map(String::as_str).collect();
        assert_eq!(check_refspecs(&rules, &[batch[0]]), Err(InvalidPolicy));
        rules.pop();
        assert_eq!(check_refspecs(&rules, &batch), Err(InvalidRefspec));
        batch.pop();
        assert_eq!(check_refspecs(&rules, &batch), Ok(()));

        let prefix = "refs/heads/";
        let name = format!("{prefix}{}", "a".repeat(MAX_REF_BYTES - prefix.len()));
        assert!(valid_ref(&name, prefix));
        assert!(!valid_ref(&format!("{name}b"), prefix));
        let oversized = "a".repeat(2 * MAX_REF_BYTES + 3);
        assert_eq!(check_refspecs(&rules, &[&oversized]), Err(InvalidRefspec));
    }

    #[test]
    fn invalid_batches_and_times_do_not_consume_or_reset_an_interval() {
        let mut guard = MirrorSyncAclGuard::new(repo()).unwrap();
        let rules = rules();
        let policy = policy(&rules);
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.admit(access(), &policy, "bad", &[], now),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            guard.admit(access(), &policy, URL, &[TOPIC, ":refs/heads/main"], 0),
            Err(ProtectedRef)
        );
        assert_eq!(guard.admit(access(), &policy, URL, &[MAIN], 0), Ok(()));
        let mut other = access();
        other.request.actor = ActorId::new(9).unwrap();
        other.current.as_mut().unwrap().authority = other.request;
        assert_eq!(
            guard.admit(other, &policy, URL, &[TOPIC], 59),
            Err(RateLimited)
        );
        assert_eq!(guard.admit(access(), &policy, URL, &[TOPIC], 60), Ok(()));
        assert_eq!(
            guard.admit(access(), &policy, URL, &[MAIN], 0),
            Err(RateLimited)
        );
        assert_eq!(
            guard.admit(access(), &policy, URL, &[MAIN], -1),
            Err(InvalidTime)
        );
        assert_eq!(
            guard.admit(access(), &policy, URL, &[MAIN], i64::MAX),
            Err(InvalidTime)
        );
        assert_eq!(guard.admit(access(), &policy, URL, &[MAIN], 120), Ok(()));
    }
}
