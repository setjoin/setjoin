//! In-memory admission for a complete Drive Git mount snapshot. The caller
//! supplies the authenticated namespace and all symlinks (including those in
//! mounted trees) from the same snapshot. Reject incomplete inventories.
//! Recheck repository access and enforce no-follow traversal at checkout.
//! Fetches must not follow redirects or apply Git URL rewrites.
#![forbid(unsafe_code)]

use crate::git_version_graph::{MAX_PATH_BYTES, MAX_PATH_DEPTH};
use std::collections::BTreeSet;
use std::ops::Bound::{Included, Unbounded};

pub const MAX_MOUNTS: usize = 1024;
pub const MAX_SYMLINKS: usize = 1024;
pub const MAX_REMOTE_BYTES: usize = 4096;
const MAX_COMPONENT_BYTES: usize = 255;

/// Trusted server configuration and tenant slug from the verified grant.
#[derive(Clone, Copy)]
pub struct MountPolicy<'a> {
    pub host: &'a str,
    pub tenant: &'a str,
}

#[derive(Clone, Copy)]
pub struct Mount<'a> {
    /// Checkout-relative path. Components use ASCII letters, digits, dot,
    /// underscore and hyphen. Collisions are checked case-insensitively.
    pub path: &'a str,
    /// `https://HOST/TENANT/[group/.../]repo[.git]` with an exact tenant slug.
    pub remote: &'a str,
}

#[derive(Clone, Copy)]
pub struct Symlink<'a> {
    /// Relative to the outer checkout, like a mount path.
    pub path: &'a str,
    /// Raw link text, relative to the link's containing directory.
    pub target: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountError {
    LimitExceeded,
    InvalidScope,
    InvalidRemote,
    OutsideTenant,
    InvalidPath,
    OverlappingMounts,
    UnsafeSymlink,
}

impl MountPolicy<'_> {
    /// Check existing and proposed mounts together. Only direct relative
    /// links within one repository are supported. No I/O or partial admission.
    pub fn validate(&self, mounts: &[Mount<'_>], links: &[Symlink<'_>]) -> Result<(), MountError> {
        if mounts.len() > MAX_MOUNTS || links.len() > MAX_SYMLINKS {
            return Err(MountError::LimitExceeded);
        }
        if !valid_host(self.host) || !valid_slug(self.tenant) {
            return Err(MountError::InvalidScope);
        }

        let mut roots = Paths::default();
        for mount in mounts {
            self.check_remote(mount.remote)?;
            roots.insert(mount.path, MountError::OverlappingMounts)?;
        }

        let mut sources = Paths::default();
        for link in links {
            sources.insert(link.path, MountError::UnsafeSymlink)?;
        }
        for link in links {
            let source = path_key("", link.path)?;
            let parent = link.path.rsplit_once('/').map_or("", |(dir, _)| dir);
            let target = path_key(parent, link.target).map_err(|_| MountError::UnsafeSymlink)?;
            // A link to a parent of a mount exposes the mount through an
            // alias. Reject link chains as well, irrespective of input order.
            if roots.at_or_below(&source)
                || roots.at_or_below(&target)
                || roots.covering(&source) != roots.covering(&target)
                || sources.covering(&target).is_some()
                || sources.at_or_below(&target)
            {
                return Err(MountError::UnsafeSymlink);
            }
        }
        Ok(())
    }

    // Compare complete components before any URL decoding or normalization.
    fn check_remote(&self, remote: &str) -> Result<(), MountError> {
        if remote.len() > MAX_REMOTE_BYTES {
            return Err(MountError::LimitExceeded);
        }
        let (host, path) = remote
            .strip_prefix("https://")
            .and_then(|url| url.split_once('/'))
            .ok_or(MountError::InvalidRemote)?;
        let (tenant, repo) = path.split_once('/').ok_or(MountError::InvalidRemote)?;
        if !host.eq_ignore_ascii_case(self.host) || tenant != self.tenant {
            return Err(MountError::OutsideTenant);
        }
        if repo
            .split('/')
            .enumerate()
            .any(|(depth, name)| depth >= MAX_PATH_DEPTH || !valid_slug(name))
        {
            return Err(MountError::InvalidRemote);
        }
        Ok(())
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn valid_slug(name: &str) -> bool {
    name.len() <= MAX_COMPONENT_BYTES
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !name.ends_with('.')
        && name.bytes().all(portable_byte)
}

fn portable_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
}

// Portable ASCII excludes drive prefixes, streams, encoded separators, NTFS
// short-name aliases, spaces and ambiguous Unicode case/normalization rules.
fn valid_component(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_COMPONENT_BYTES
        || name.ends_with('.') // Includes both "." and "..".
        || matches!(name, ".git" | ".gitmodules")
        || !name.bytes().all(portable_byte)
    {
        return false;
    }
    let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
    !matches!(stem, "con" | "prn" | "aux" | "nul")
        && !matches!(
            stem.as_bytes(),
            [b'c', b'o', b'm', b'1'..=b'9'] | [b'l', b'p', b't', b'1'..=b'9']
        )
}

fn path_key(parent: &str, path: &str) -> Result<String, MountError> {
    let len = parent
        .len()
        .checked_add(usize::from(!parent.is_empty()))
        .and_then(|n| n.checked_add(path.len()))
        .filter(|&n| n <= MAX_PATH_BYTES)
        .ok_or(MountError::LimitExceeded)?;
    let mut key = String::new();
    key.try_reserve_exact(len.checked_add(1).ok_or(MountError::LimitExceeded)?)
        .map_err(|_| MountError::LimitExceeded)?;
    if !parent.is_empty() {
        key.push_str(parent);
        key.push('/');
    }
    key.push_str(path);
    key.make_ascii_lowercase();
    if key
        .split('/')
        .enumerate()
        .any(|(depth, name)| depth >= MAX_PATH_DEPTH || !valid_component(name))
    {
        return Err(MountError::InvalidPath);
    }
    key.push('/');
    Ok(key)
}

/// Disjoint, case-folded paths with a trailing slash to distinguish siblings
/// such as "lib" and "lib-old". Only the nearest sorted neighbors can overlap.
#[derive(Default)]
struct Paths(BTreeSet<String>);

impl Paths {
    fn insert(&mut self, path: &str, collision: MountError) -> Result<(), MountError> {
        let key = path_key("", path)?;
        if self.covering(&key).is_some() || self.at_or_below(&key) {
            return Err(collision);
        }
        self.0.insert(key);
        Ok(())
    }

    fn covering(&self, key: &str) -> Option<&String> {
        self.0
            .range::<str, _>((Unbounded, Included(key)))
            .next_back()
            .filter(|path| key.starts_with(path.as_str()))
    }

    fn at_or_below(&self, key: &str) -> bool {
        self.0
            .range::<str, _>((Included(key), Unbounded))
            .next()
            .is_some_and(|path| path.starts_with(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: MountPolicy<'static> = MountPolicy {
        host: "git.example.invalid",
        tenant: "team-a",
    };

    fn mount(path: &str) -> Mount<'_> {
        Mount {
            path,
            remote: "https://git.example.invalid/team-a/lib.git",
        }
    }

    #[test]
    fn admits_disjoint_mounts_and_direct_links_within_each_tree() {
        let mounts = [
            mount("vendor/lib"),
            Mount {
                path: "vendor/lib-old",
                remote: "https://GIT.example.invalid/team-a/tools/lib-v1.git",
            },
        ];
        let links = [
            Symlink {
                path: "vendor/latest",
                target: "lib-docs/readme",
            },
            Symlink {
                path: "vendor/lib/current",
                target: "src/main.rs",
            },
            Symlink {
                path: "vendor/lib-old/doc/index",
                target: "intro",
            },
        ];
        assert_eq!(POLICY.validate(&mounts, &links), Ok(()));
    }

    #[test]
    fn rejects_nonportable_paths_without_normalizing_them() {
        for path in [
            "",
            ".",
            "..",
            "/root",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            r"a\b",
            "C:dir",
            "C:/dir",
            r"\\host\share",
            "a:stream",
            "a/b.",
            "a /b",
            "a/.GiT/config",
            ".gitmodules",
            "GIT~1/config",
            "a/%2e%2e/b",
            "a/\0b",
            "a\nb",
            "a/\u{202e}b",
            "a/\u{ff0f}b",
            "a/*",
        ] {
            assert_eq!(
                POLICY.validate(&[mount(path)], &[]),
                Err(MountError::InvalidPath),
                "{path:?}"
            );
        }
    }

    #[test]
    fn rejects_devices_with_extensions_in_any_component() {
        for name in [
            "con",
            "PRN",
            "Aux.txt",
            "nul.tar.gz",
            "Com1",
            "com9.bin",
            "lPt1",
            "lpt9.ext",
            "COM\u{b9}",
            "LPT\u{b2}",
            "CONIN$",
            "conout$",
            "NUL .txt",
        ] {
            let path = format!("src/{name}/lib");
            assert_eq!(
                POLICY.validate(&[mount(&path)], &[]),
                Err(MountError::InvalidPath),
                "{name}"
            );
        }
        assert_eq!(
            POLICY.validate(&[mount("console/com10/lpt10")], &[]),
            Ok(())
        );
    }

    #[test]
    fn duplicate_and_ancestor_mounts_are_order_independent() {
        for path in ["lib", "LIB", "Lib/tools", "lib/sub/tree"] {
            let mut mounts = [mount("lib"), mount("lib-old"), mount(path)];
            for _ in 0..2 {
                assert_eq!(
                    POLICY.validate(&mounts, &[]),
                    Err(MountError::OverlappingMounts)
                );
                mounts.reverse();
            }
        }
    }

    #[test]
    fn rejects_untrusted_or_ambiguous_remote_namespaces() {
        for remote in [
            "https://git.example.invalid/team-b/lib.git",
            "https://git.example.invalid/team-a-other/lib.git",
            "https://git.example.invalid/Team-a/lib.git",
            "https://git.example.invalid.other.invalid/team-a/lib.git",
            "https://git.example.invalid@other.invalid/team-a/lib.git",
            "https://other.invalid@git.example.invalid/team-a/lib.git",
            "https://git.example.invalid:443/team-a/lib.git",
            "https://git.example.invalid/team-a%2fteam-b/lib.git",
        ] {
            let proposed = Mount {
                path: "new",
                remote,
            };
            assert_eq!(
                POLICY.validate(&[mount("old"), proposed], &[]),
                Err(MountError::OutsideTenant)
            );
        }
    }

    #[test]
    fn rejects_non_https_and_noncanonical_remotes() {
        for remote in [
            "http://git.example.invalid/team-a/lib.git",
            "ssh://git.example.invalid/team-a/lib.git",
            "git://git.example.invalid/team-a/lib.git",
            "file:///lib.git",
            "git.example.invalid:team-a/lib.git",
            "../lib.git",
            "https://git.example.invalid/team-a",
            "https://git.example.invalid/team-a/",
            "https://git.example.invalid/team-a//lib.git",
            "https://git.example.invalid/team-a/../team-b/lib.git",
            "https://git.example.invalid/team-a/%252e%252e/lib.git",
            "https://git.example.invalid/team-a/lib.git?ref=main",
            "https://git.example.invalid/team-a/lib.git#main",
            "https://git.example.invalid/team-a/lib.git\n",
            r"https://git.example.invalid/team-a/a\lib.git",
        ] {
            let proposed = Mount {
                path: "new",
                remote,
            };
            assert_eq!(
                POLICY.validate(&[proposed], &[]),
                Err(MountError::InvalidRemote)
            );
        }
    }

    #[test]
    fn invalid_trusted_scope_fails_even_for_an_empty_snapshot() {
        for host in [
            "",
            "git..invalid",
            "-git.invalid",
            "git.invalid/",
            "git.invalid:443",
        ] {
            let policy = MountPolicy { host, ..POLICY };
            assert_eq!(policy.validate(&[], &[]), Err(MountError::InvalidScope));
        }
        for tenant in ["", "..", "a/b", "a?b", "team-a "] {
            let policy = MountPolicy { tenant, ..POLICY };
            assert_eq!(policy.validate(&[], &[]), Err(MountError::InvalidScope));
        }
    }

    #[test]
    fn rejects_masks_aliases_and_escaping_targets() {
        for (path, target) in [
            ("VENDOR", "other"),
            ("vendor/lib", "elsewhere"),
            ("alias", "vendor"),
            ("alias", "VENDOR/lib"),
            ("vendor/alias", "Lib/private"),
            ("vendor/lib/link", "../sibling"),
            ("vendor/lib/link", "/outside"),
            ("vendor/lib/link", "C:/outside"),
            ("vendor/lib/link", r"..\other"),
            ("vendor/lib/link", "dir/NUL.txt"),
            ("vendor/lib/link", ""),
            ("vendor/lib/link", ".git/config"),
        ] {
            let link = Symlink { path, target };
            assert_eq!(
                POLICY.validate(&[mount("vendor/lib")], &[link]),
                Err(MountError::UnsafeSymlink),
                "{path} -> {target}"
            );
        }
    }

    #[test]
    fn rejects_chains_cycles_and_ambiguous_link_inventories() {
        let first = Symlink {
            path: "alias",
            target: "other/file",
        };
        for (path, target) in [
            ("other", "docs"),
            ("OTHER", "alias"),
            ("Alias", "docs"),
            ("alias/sub", "docs"),
        ] {
            let second = Symlink { path, target };
            for links in [[first, second], [second, first]] {
                assert_eq!(
                    POLICY.validate(&[mount("lib")], &links),
                    Err(MountError::UnsafeSymlink)
                );
            }
        }
    }

    const DIRECTORY_ALIAS: Symlink<'static> = Symlink {
        path: "alias",
        target: "dir",
    };
    const INNER_LINK: Symlink<'static> = Symlink {
        path: "dir/inner",
        target: "file",
    };

    #[test]
    fn rejects_directory_alias_chain_with_alias_first() {
        assert_eq!(
            POLICY.validate(&[], &[DIRECTORY_ALIAS, INNER_LINK]),
            Err(MountError::UnsafeSymlink)
        );
    }

    #[test]
    fn rejects_directory_alias_chain_with_inner_link_first() {
        assert_eq!(
            POLICY.validate(&[], &[INNER_LINK, DIRECTORY_ALIAS]),
            Err(MountError::UnsafeSymlink)
        );
    }

    #[test]
    fn symlink_byte_limit_includes_the_parent_directory() {
        // Sixteen 255-byte components with separators total 4095 bytes.
        let target = vec!["a".repeat(255); 16].join("/");
        let link = Symlink {
            path: "alias",
            target: &target,
        };
        assert_eq!(POLICY.validate(&[], &[link]), Ok(()));
        let nested = Symlink {
            path: "a/alias",
            ..link
        };
        assert_eq!(
            POLICY.validate(&[], &[nested]),
            Err(MountError::UnsafeSymlink)
        );
    }

    #[test]
    fn checks_limits_before_processing_and_after_joining() {
        let mounts = vec![mount("lib"); MAX_MOUNTS + 1];
        assert_eq!(
            POLICY.validate(&mounts, &[]),
            Err(MountError::LimitExceeded)
        );
        let links = vec![
            Symlink {
                path: "x",
                target: "y"
            };
            MAX_SYMLINKS + 1
        ];
        assert_eq!(POLICY.validate(&[], &links), Err(MountError::LimitExceeded));
        let long = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(
            POLICY.validate(&[mount(&long)], &[]),
            Err(MountError::LimitExceeded)
        );
        let remote = "a".repeat(MAX_REMOTE_BYTES + 1);
        let proposed = Mount {
            path: "lib",
            remote: &remote,
        };
        assert_eq!(
            POLICY.validate(&[proposed], &[]),
            Err(MountError::LimitExceeded)
        );
        let wide = "a".repeat(MAX_COMPONENT_BYTES + 1);
        assert_eq!(
            POLICY.validate(&[mount(&wide)], &[]),
            Err(MountError::InvalidPath)
        );
        let deep = vec!["a"; MAX_PATH_DEPTH].join("/");
        assert_eq!(POLICY.validate(&[mount(&deep)], &[]), Ok(()));
        let link = Symlink {
            path: &deep,
            target: "b/c",
        };
        assert_eq!(
            POLICY.validate(&[], &[link]),
            Err(MountError::UnsafeSymlink)
        );
    }
}
