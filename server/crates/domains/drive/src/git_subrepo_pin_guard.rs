//! Bind a complete .gitmodules blob to the gitlinks in the same Drive tree.
//! Use one guard across the checkout (at most 64 submodules) and abort on any
//! error. Consume only the returned pins, with Git configuration, URL rewrites,
//! redirects and automatic recursion disabled. Recheck access and verify the
//! fetched object is a commit with the pinned ID before checkout. This
//! preflight does no I/O.
#![forbid(unsafe_code)]

use crate::git_pack_index::{ObjectFormat, ObjectId};
use crate::git_submodule_guard::{Submodule, SubmoduleError, SubmoduleGuard, MAX_SUBMODULES};
use crate::git_subrepo_mount::{Mount, MountPolicy, Symlink};
use crate::git_version_graph::Oid;
use setjoin_authz::ssrf;

pub const MAX_ALLOWED_URLS: usize = 256;
pub const GITLINK_MODE: u32 = 0o160000;

/// Raw tree evidence. Preserve duplicate entries and the original path bytes.
#[derive(Clone, Copy)]
pub struct Gitlink<'a> {
    pub path: &'a str,
    pub mode: u32,
    pub commit: &'a str,
}

#[derive(Clone, Copy)]
pub struct PinnedSubmodule<'a> {
    pub module: Submodule<'a>,
    pub commit: ObjectId,
}

/// Rejections carry no repository, path, URL or object data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    InvalidPolicy,
    Manifest(SubmoduleError),
    TooManySubmodules,
    UrlDenied,
    GitlinkMismatch,
    InvalidMode,
    InvalidCommit,
    AllocationFailed,
}

pub struct SubrepoPinGuard<'a> {
    scope: MountPolicy<'a>,
    allowed_urls: &'a [&'a str],
    remaining: usize,
}

impl<'a> SubrepoPinGuard<'a> {
    /// Use the trusted grant's host, tenant and exact HTTPS repository URLs.
    /// No prefixes, aliases, wildcard matches or URL normalization.
    pub fn new(scope: MountPolicy<'a>, allowed_urls: &'a [&'a str]) -> Result<Self, PinError> {
        if allowed_urls.is_empty() || allowed_urls.len() > MAX_ALLOWED_URLS {
            return Err(PinError::InvalidPolicy);
        }
        for &remote in allowed_urls {
            // Validate each raw remote in isolation with a fixed safe mount
            // point. MountPolicy bounds the host and URL before URL parsing.
            let mount = Mount {
                path: "repo",
                remote,
            };
            scope
                .validate(&[mount], &[])
                .map_err(|_| PinError::InvalidPolicy)?;
            // Authz uses the url crate's host parser (including IDNA). Its
            // public IP allowance is too broad here, so also require a DNS
            // suffix, excluding numeric, octal and hexadecimal IP forms.
            if !ssrf::valid_url(remote)
                || !scope.host.rsplit_once('.').is_some_and(|(_, suffix)| {
                    suffix.bytes().all(|b| b.is_ascii_alphabetic())
                        && !suffix.eq_ignore_ascii_case("localhost")
                })
            {
                return Err(PinError::InvalidPolicy);
            }
        }
        Ok(Self {
            scope,
            allowed_urls,
            remaining: MAX_SUBMODULES,
        })
    }

    /// Supply the repository's object format, regular-file manifest, and
    /// complete gitlink and symlink inventories. Start at depth zero and use
    /// the returned module depth for each child. Pins follow manifest order.
    pub fn validate<'b>(
        &mut self,
        format: ObjectFormat,
        blob: &'b [u8],
        parent_depth: usize,
        gitlinks: &[Gitlink<'_>],
        symlinks: &[Symlink<'_>],
    ) -> Result<Vec<PinnedSubmodule<'b>>, PinError> {
        let remaining = self
            .remaining
            .checked_sub(gitlinks.len())
            .ok_or(PinError::TooManySubmodules)?;
        // Keep the parser's tentative charge local until every pin passes.
        let modules = SubmoduleGuard::new(self.scope)
            .validate_gitmodules(blob, parent_depth, symlinks)
            .map_err(PinError::Manifest)?;
        if modules.len() != gitlinks.len() {
            return Err(PinError::GitlinkMismatch);
        }
        let mut pins = Vec::new();
        pins.try_reserve_exact(modules.len())
            .map_err(|_| PinError::AllocationFailed)?;
        for module in modules {
            if !self.allowed_urls.contains(&module.url) {
                return Err(PinError::UrlDenied);
            }
            // Manifest paths are unique. With equal counts, an exact match
            // for every path also rules out duplicate and orphan gitlinks.
            let link = gitlinks
                .iter()
                .find(|link| link.path == module.path)
                .ok_or(PinError::GitlinkMismatch)?;
            if link.mode != GITLINK_MODE {
                return Err(PinError::InvalidMode);
            }
            pins.push(PinnedSubmodule {
                module,
                commit: parse_commit(link.commit, format)?,
            });
        }
        self.remaining = remaining;
        Ok(pins)
    }
}

fn parse_commit(text: &str, format: ObjectFormat) -> Result<ObjectId, PinError> {
    fn decode<const N: usize>(mut text: &str) -> Result<[u8; N], PinError> {
        let mut bytes = [0; N];
        for byte in &mut bytes {
            let (pair, rest) = text.split_at_checked(2).ok_or(PinError::InvalidCommit)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| PinError::InvalidCommit)?;
            text = rest;
        }
        if !text.is_empty() || bytes == [0; N] {
            return Err(PinError::InvalidCommit);
        }
        Ok(bytes)
    }
    // Reject signs accepted by from_str_radix, and bound work before scanning.
    if !matches!(text.len(), 40 | 64) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PinError::InvalidCommit);
    }
    Ok(match format {
        ObjectFormat::Sha1 => ObjectId::Sha1(decode(text)?),
        ObjectFormat::Sha256 => ObjectId::Sha256(Oid(decode(text)?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_submodule_guard::{MAX_GITMODULES_BYTES, MAX_SUBMODULE_DEPTH};
    use ObjectFormat::{Sha1, Sha256};

    const SCOPE: MountPolicy<'static> = MountPolicy {
        host: "git.example.invalid",
        tenant: "team",
    };
    const URL: &str = "https://git.example.invalid/team/lib.git";
    const OTHER: &str = "https://git.example.invalid/team/lib.git/other";
    const SHA1: &str = "3031323334353637383961626364656630313233";
    const LINK: Gitlink<'static> = Gitlink {
        path: "vendor/lib",
        mode: GITLINK_MODE,
        commit: SHA1,
    };

    fn section(name: &str, path: &str, url: &str) -> String {
        format!("[submodule \"{name}\"]\n\tpath = {path}\n\turl = {url}\n")
    }

    fn guard() -> SubrepoPinGuard<'static> {
        SubrepoPinGuard::new(SCOPE, &[URL]).unwrap()
    }

    fn check(blob: &str, links: &[Gitlink<'_>]) -> Result<(), PinError> {
        guard()
            .validate(Sha1, blob.as_bytes(), 0, links, &[])
            .map(drop)
    }

    #[test]
    fn binds_by_exact_path_in_manifest_order_and_decodes_both_formats() {
        let first = section("core", LINK.path, URL);
        let second = section("extra", "vendor/extra", OTHER);
        let blob = format!("{first}{second}").replace('\n', "\r\n");
        let extra_sha = "aB".repeat(20);
        let extra = Gitlink {
            path: "vendor/extra",
            commit: &extra_sha,
            ..LINK
        };
        let mut guard = SubrepoPinGuard::new(SCOPE, &[URL, OTHER]).unwrap();
        let pins = guard
            .validate(Sha1, blob.as_bytes(), 0, &[extra, LINK], &[])
            .unwrap();
        assert_eq!(pins.len(), 2);
        assert!(pins[0].module.name == "core" && pins[0].module.url == URL);
        assert_eq!(pins[0].commit, ObjectId::Sha1(*b"0123456789abcdef0123"));
        assert_eq!(pins[1].commit, ObjectId::Sha1([0xab; 20]));
        let sha256 = "CD".repeat(32);
        let nested = Gitlink {
            commit: &sha256,
            ..LINK
        };
        let pins = guard
            .validate(
                Sha256,
                first.as_bytes(),
                pins[0].module.depth,
                &[nested],
                &[],
            )
            .unwrap();
        assert_eq!(pins[0].module.depth, 2);
        assert_eq!(pins[0].commit, ObjectId::Sha256(Oid([0xcd; 32])));
    }

    #[test]
    fn rejects_floating_null_malformed_and_wrong_format_pins() {
        let blob = section("lib", LINK.path, URL);
        for (format, width) in [(Sha1, 40), (Sha256, 64)] {
            for commit in [
                "",
                "main",
                "HEAD",
                "refs/heads/main",
                "refs/tags/v1",
                "deadbeef",
                &"0".repeat(width),
                &"a".repeat(width - 1),
                &"a".repeat(width + 1),
                &"a".repeat(if width == 40 { 64 } else { 40 }),
                &format!("+{}", "a".repeat(width - 1)),
                &format!("{}g", "a".repeat(width - 1)),
                &format!("{}\n", "a".repeat(width - 1)),
                &format!("{}\u{202e}", "a".repeat(width - 3)),
            ] {
                let link = Gitlink { commit, ..LINK };
                assert_eq!(
                    guard()
                        .validate(format, blob.as_bytes(), 0, &[link], &[])
                        .err(),
                    Some(PinError::InvalidCommit)
                );
            }
        }
        for key in [
            "branch = main",
            "update = !helper",
            "commit = HEAD",
            "url = other",
        ] {
            assert!(check(&format!("{blob}{key}"), &[LINK]).is_err());
        }
    }

    #[test]
    fn enforces_exact_allowlist_and_validates_even_unused_policy_entries() {
        assert!(SubrepoPinGuard::new(SCOPE, &[]).is_err());
        assert!(SubrepoPinGuard::new(SCOPE, &[URL; MAX_ALLOWED_URLS + 1]).is_err());
        assert!(SubrepoPinGuard::new(
            MountPolicy {
                tenant: "..",
                ..SCOPE
            },
            &[URL]
        )
        .is_err());
        let error = check(&section("lib", LINK.path, OTHER), &[LINK]).unwrap_err();
        assert_eq!(format!("{error:?}"), "UrlDenied");
        for url in [
            "file:///repo",
            "ext::helper",
            "ssh://user@git.example.invalid/team/lib.git",
            "ssh://-oProxyCommand=helper/team/lib.git",
            "git://git.example.invalid/team/lib.git",
            "git@git.example.invalid:team/lib.git",
            "http://git.example.invalid/team/lib.git",
            "https://user@git.example.invalid/team/lib.git",
            "https://git.example.invalid.evil.invalid/team/lib.git",
            "https://git.example.invalid:443/team/lib.git",
            "https://git.example.invalid/other/lib.git",
            "https://git.example.invalid/team/../lib.git",
            "https://git.example.invalid/team/%2e%2e/lib.git",
            "https://git.example.invalid/team/lib.git#main",
            "https://git.example.invalid/team/lib.git?ref=main",
            "https://git.example.invalid/team/lib.git;helper",
            "https://git.example.invalid/team/lib.git\u{2028}",
        ] {
            assert!(SubrepoPinGuard::new(SCOPE, &[URL, url]).is_err());
            assert!(check(&section("lib", LINK.path, url), &[LINK]).is_err());
        }
    }

    #[test]
    fn even_configured_hosts_must_be_dns_names_with_valid_idna() {
        for host in [
            "192.0.2.1",
            "[2001:db8::1]",
            "3221225985",
            "0300.0.2.1",
            "0xc0000201",
            "0xc0.0x00.0x02.0x01",
            "git.localhost",
            "xn--a.example.invalid",
        ] {
            let url = format!("https://{host}/team/lib.git");
            let scope = MountPolicy { host, ..SCOPE };
            assert_eq!(
                SubrepoPinGuard::new(scope, &[&url]).err(),
                Some(PinError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn denies_traversal_and_hidden_configuration_in_all_path_sources() {
        for path in [
            "../lib",
            "dir/../lib",
            ".Git/config",
            "dir/.git",
            "a//b",
            r"a\b",
            "git~1",
            "--option",
            "dir/\tlib",
            "a\0b",
            "a\u{202e}b",
            "a\u{2029}b",
        ] {
            assert!(check(&section(path, LINK.path, URL), &[LINK]).is_err());
            let link = Gitlink { path, ..LINK };
            assert!(check(&section("lib", path, URL), &[link]).is_err());
            assert!(check(&section("lib", LINK.path, URL), &[link]).is_err());
        }
        let symlink = Symlink {
            path: "vendor",
            target: "elsewhere",
        };
        let blob = section("lib", LINK.path, URL);
        assert!(guard()
            .validate(Sha1, blob.as_bytes(), 0, &[LINK], &[symlink])
            .is_err());
    }

    #[test]
    fn requires_one_gitlink_per_module_and_no_unclaimed_entries() {
        let one = section("lib", LINK.path, URL);
        let two = format!("{one}{}", section("tools", "tools", URL));
        let alias = Gitlink {
            path: "Vendor/lib",
            ..LINK
        };
        let other = Gitlink {
            path: "tools",
            ..LINK
        };
        assert!(check("", &[LINK]).is_err());
        assert!(check(&one, &[]).is_err());
        assert!(check(&one, &[LINK, other]).is_err());
        assert!(check(&one, &[alias]).is_err());
        assert!(check(&two, &[LINK, LINK]).is_err());
        assert!(check(&format!("{one}{one}"), &[LINK, other]).is_err());
        let file = Gitlink {
            mode: 0o100644,
            ..LINK
        };
        assert_eq!(check(&one, &[file]), Err(PinError::InvalidMode));
    }

    #[test]
    fn bounds_complete_walk_and_charges_only_fully_pinned_manifests() {
        let one = section("lib", LINK.path, URL);
        let two = format!("{one}{}", section("tools", "tools", URL));
        let bad = Gitlink {
            path: "tools",
            commit: "HEAD",
            ..LINK
        };
        let mut guard = guard();
        let mut oversized = one.clone();
        oversized.push_str(&"\n".repeat(MAX_GITMODULES_BYTES + 1 - one.len()));
        assert_eq!(
            guard
                .validate(Sha1, oversized.as_bytes(), 0, &[LINK], &[])
                .err(),
            Some(PinError::Manifest(SubmoduleError::InputLimit))
        );
        assert_eq!(
            guard
                .validate(Sha1, one.as_bytes(), MAX_SUBMODULE_DEPTH, &[LINK], &[])
                .err(),
            Some(PinError::Manifest(SubmoduleError::DepthLimit))
        );
        assert_eq!(
            guard
                .validate(Sha1, one.as_bytes(), 0, &[LINK; MAX_SUBMODULES + 1], &[])
                .err(),
            Some(PinError::TooManySubmodules)
        );
        assert_eq!(
            guard
                .validate(Sha1, two.as_bytes(), 0, &[LINK, bad], &[])
                .err(),
            Some(PinError::InvalidCommit)
        );
        for _ in 0..MAX_SUBMODULES {
            assert!(guard
                .validate(Sha1, one.as_bytes(), 0, &[LINK], &[])
                .is_ok());
        }
        assert_eq!(
            guard.validate(Sha1, one.as_bytes(), 0, &[LINK], &[]).err(),
            Some(PinError::TooManySubmodules)
        );
    }
}
