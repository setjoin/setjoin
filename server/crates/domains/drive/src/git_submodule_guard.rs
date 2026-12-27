//! In-memory admission of Drive Git submodules. Use one guard for the entire
//! checkout, including siblings and nested repositories. Abort the walk on
//! any error. Only consume the returned entries, never load the blob as
//! general Git configuration. Disable URL rewrites, redirects and automatic
//! recursion, recheck repository access and enforce no-follow at checkout.
#![forbid(unsafe_code)]

use crate::git_subrepo_mount::{Mount, MountError, MountPolicy, Symlink, MAX_SYMLINKS};

pub const MAX_GITMODULES_BYTES: usize = 64 * 1024;
/// Total declared children across all manifests in one checkout.
pub const MAX_SUBMODULES: usize = 64;
/// Number of submodule edges from the root repository.
pub const MAX_SUBMODULE_DEPTH: usize = 8;
const MAX_LINE_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmoduleError {
    InputLimit,
    DepthLimit,
    TooManySubmodules,
    InvalidConfig,
    InvalidHost,
    OptionPrefix,
    ConflictingNames,
    Mount(MountError),
    AllocationFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submodule<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub url: &'a str,
    pub depth: usize,
}

pub struct SubmoduleGuard<'a> {
    policy: MountPolicy<'a>,
    remaining: usize,
}

impl<'a> SubmoduleGuard<'a> {
    /// Obtain the host and tenant from the verified grant, independently
    /// of any repository contents.
    pub fn new(policy: MountPolicy<'a>) -> Self {
        Self {
            policy,
            remaining: MAX_SUBMODULES,
        }
    }

    /// Supply the complete regular-file blob and symlink inventory from the
    /// same snapshot, relative to this repository. Reject missing evidence
    /// before calling. Start at depth zero and pass each returned child's
    /// depth when checking its own manifest.
    ///
    /// Accept a nonempty ASCII manifest with exactly one path and one URL
    /// per named section, in either order. Blank lines, whole-line comments
    /// and quoted values are allowed. Escapes and continuations are forbidden.
    /// URLs must use HTTPS on the configured DNS host and tenant. Names and
    /// checkout paths each form a disjoint set under Drive's mount rules.
    pub fn validate_gitmodules<'b>(
        &mut self,
        blob: &'b [u8],
        parent_depth: usize,
        links: &[Symlink<'_>],
    ) -> Result<Vec<Submodule<'b>>, SubmoduleError> {
        if blob.len() > MAX_GITMODULES_BYTES || links.len() > MAX_SYMLINKS {
            return Err(SubmoduleError::InputLimit);
        }
        let depth = parent_depth
            .checked_add(1)
            .filter(|&n| n <= MAX_SUBMODULE_DEPTH)
            .ok_or(SubmoduleError::DepthLimit)?;
        let entries = parse(blob, depth, self.remaining)?;
        let mut mounts = Vec::new();
        mounts
            .try_reserve_exact(entries.len())
            .map_err(|_| SubmoduleError::AllocationFailed)?;
        // Git also uses section names as paths under .git/modules. Check
        // them as a separate namespace with the same portable path rules.
        mounts.extend(entries.iter().map(|entry| Mount {
            path: entry.name,
            remote: entry.url,
        }));
        self.policy
            .validate(&mounts, &[])
            .map_err(|err| match err {
                MountError::OverlappingMounts => SubmoduleError::ConflictingNames,
                other => SubmoduleError::Mount(other),
            })?;
        // MountPolicy has bounded and matched the exact host. Require a DNS
        // suffix as well, excluding single-number and hexadecimal IP forms.
        if !self.policy.host.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.bytes().all(|b| b.is_ascii_alphabetic()) && !tld.eq_ignore_ascii_case("localhost")
        }) {
            return Err(SubmoduleError::InvalidHost);
        }
        for (mount, entry) in mounts.iter_mut().zip(&entries) {
            mount.path = entry.path;
        }
        self.policy
            .validate(&mounts, links)
            .map_err(SubmoduleError::Mount)?;
        self.remaining = self
            .remaining
            .checked_sub(entries.len())
            .ok_or(SubmoduleError::TooManySubmodules)?;
        Ok(entries)
    }
}

fn parse(blob: &[u8], depth: usize, limit: usize) -> Result<Vec<Submodule<'_>>, SubmoduleError> {
    let text = std::str::from_utf8(blob).map_err(|_| SubmoduleError::InvalidConfig)?;
    for line in text.lines() {
        if line.len() > MAX_LINE_BYTES {
            return Err(SubmoduleError::InputLimit);
        }
        if !line.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
            return Err(SubmoduleError::InvalidConfig);
        }
    }
    let mut lines = text
        .lines()
        .map(|line| line.trim_matches([' ', '\t']))
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']));
    let mut entries = Vec::new();
    while let Some(header) = lines.next() {
        if entries.len() >= limit {
            return Err(SubmoduleError::TooManySubmodules);
        }
        let name = header
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix("\"]"))
            .and_then(|s| s.split_once([' ', '\t']))
            .filter(|(kind, _)| kind.eq_ignore_ascii_case("submodule"))
            .and_then(|(_, s)| s.trim_start_matches([' ', '\t']).strip_prefix('"'))
            .ok_or(SubmoduleError::InvalidConfig)?;
        let (first, a) = assignment(lines.next())?;
        let (second, b) = assignment(lines.next())?;
        let (path, url) =
            if first.eq_ignore_ascii_case("path") && second.eq_ignore_ascii_case("url") {
                (a, b)
            } else if first.eq_ignore_ascii_case("url") && second.eq_ignore_ascii_case("path") {
                (b, a)
            } else {
                return Err(SubmoduleError::InvalidConfig);
            };
        if url.starts_with('-')
            || [name, path]
                .iter()
                .any(|s| s.split('/').any(|part| part.starts_with('-')))
        {
            return Err(SubmoduleError::OptionPrefix);
        }
        entries
            .try_reserve(1)
            .map_err(|_| SubmoduleError::AllocationFailed)?;
        entries.push(Submodule {
            name,
            path,
            url,
            depth,
        });
    }
    if entries.is_empty() {
        return Err(SubmoduleError::InvalidConfig);
    }
    Ok(entries)
}

fn assignment(line: Option<&str>) -> Result<(&str, &str), SubmoduleError> {
    let (key, raw) = line
        .and_then(|s| s.split_once('='))
        .ok_or(SubmoduleError::InvalidConfig)?;
    let raw = raw.trim_start_matches([' ', '\t']);
    let value = match raw.strip_prefix('"') {
        Some(quoted) => quoted
            .strip_suffix('"')
            .ok_or(SubmoduleError::InvalidConfig)?,
        None => raw,
    };
    Ok((key.trim_end_matches([' ', '\t']), value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::MAX_PATH_DEPTH;

    const POLICY: MountPolicy<'static> = MountPolicy {
        host: "git.example.invalid",
        tenant: "team",
    };
    const URL: &str = "https://git.example.invalid/team/lib.git";

    fn section(name: &str, path: &str, url: &str) -> String {
        format!("[submodule \"{name}\"]\n\tpath = {path}\n\turl = {url}\n")
    }

    fn validate(text: &str) -> Result<Vec<Submodule<'_>>, SubmoduleError> {
        SubmoduleGuard::new(POLICY).validate_gitmodules(text.as_bytes(), 0, &[])
    }

    #[test]
    fn preserves_order_and_values_with_comments_quotes_and_crlf() {
        let input = concat!(
            "# dependencies\r\n[Submodule \"vendor/lib\"]\r\n",
            "\tURL=\"https://GIT.example.invalid/team/tools/lib.git\"\r\n",
            " ; checkout\r\n\tPath = \"vendor/lib\"\r\n\r\n",
            "[submodule \"second\"]\npath=vendor/lib-old\n",
            "url=https://git.example.invalid/team/lib.git"
        );
        assert_eq!(
            validate(input),
            Ok(vec![
                Submodule {
                    name: "vendor/lib",
                    path: "vendor/lib",
                    url: "https://GIT.example.invalid/team/tools/lib.git",
                    depth: 1,
                },
                Submodule {
                    name: "second",
                    path: "vendor/lib-old",
                    url: URL,
                    depth: 1,
                },
            ])
        );
    }

    #[test]
    fn rejects_untrusted_transports_authorities_and_credential_fields() {
        for url in [
            "ext::helper",
            "file:///repo",
            "ssh://git.example.invalid/team/lib",
            "git@git.example.invalid:team/lib.git",
            "git://git.example.invalid/team/lib",
            "http://git.example.invalid/team/lib",
            "../lib",
            "//git.example.invalid/team/lib",
            "https://user@git.example.invalid/team/lib",
            "https://user:@git.example.invalid/team/lib",
            "https://git.example.invalid@other.invalid/team/lib",
            "https://git.example.invalid:443/team/lib",
            "https://git.example.invalid/other/lib",
            "https://git.example.invalid/team/lib?token=x",
            "https://git.example.invalid/team/lib#fragment",
            "https://git.example.invalid/team/%252e%252e/lib",
            "https://git.example.invalid/team/../lib",
            "https://git.example.invalid/team/-lib",
            r"https://git.example.invalid/team/a\lib",
        ] {
            assert!(
                validate(&section("lib", "vendor/lib", url)).is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn rejects_ip_literals_even_when_configured_as_the_trusted_host() {
        for host in [
            "192.0.2.1",
            "[2001:db8::1]",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.01",
            "0x7f.0x1",
            "localhost",
            "git.localhost",
        ] {
            let input = section("lib", "lib", &format!("https://{host}/team/lib"));
            let mut guard = SubmoduleGuard::new(MountPolicy { host, ..POLICY });
            assert!(
                guard.validate_gitmodules(input.as_bytes(), 0, &[]).is_err(),
                "{host}"
            );
        }
    }

    #[test]
    fn rejects_options_and_unsafe_paths_in_both_namespaces() {
        for path in [
            "",
            ".",
            "..",
            "../lib",
            "a/../../b",
            "/lib",
            "a//b",
            "a/",
            r"a\b",
            "C:/lib",
            "a/%2elib",
            ".Git/config",
            ".gitmodules",
            "git~1",
            "AUX.txt",
            "-lib",
            "vendor/--config",
            "a b",
            "lib.",
            "a\u{202e}b",
        ] {
            assert!(validate(&section(path, "lib", URL)).is_err(), "{path}");
            assert!(validate(&section("lib", path, URL)).is_err(), "{path}");
        }
        for input in [
            section("-name", "lib", URL),
            section("lib", "\"-path\"", URL),
            section("lib", "lib", "\"--upload-pack=helper\""),
        ] {
            assert_eq!(validate(&input), Err(SubmoduleError::OptionPrefix));
        }
    }

    #[test]
    fn refuses_ambiguous_or_incomplete_configuration_without_partial_results() {
        let valid = section("lib", "lib", URL);
        for input in [
            "path=lib",
            "[submodule.lib]",
            "[submodule lib]",
            "[submodule \"lib\"]\npath=lib",
            "[submodule \"lib\"]\npath=lib\nPATH=lib",
            "[submodule \"lib\"]\nurl=x\nURL=y",
            "[include]\npath=x",
            "[submodule \"lib\"]\nupdate=!helper\npath=lib",
            "# comment\0",
            "# comment\rhidden",
            "# comment\r",
        ] {
            assert!(validate(&format!("{valid}{input}")).is_err(), "{input:?}");
        }
        for input in [
            String::new(),
            String::from("# only comments"),
            format!("path=lib\n{valid}"),
            format!("{valid}url={URL}"),
            format!("{valid}update=!helper"),
            format!("{valid}branch=--option"),
            format!("{valid}[submodule \"other\"]"),
            section("lib", "\"unterminated", URL),
            section("lib", "lib\\\nmore", URL),
            section("lib", "lib", &format!("{URL} # comment")),
        ] {
            assert!(validate(&input).is_err());
        }
        assert_eq!(
            SubmoduleGuard::new(POLICY).validate_gitmodules(b"#\xff", 0, &[]),
            Err(SubmoduleError::InvalidConfig)
        );
    }

    #[test]
    fn rejects_duplicate_sections_and_overlapping_checkout_paths_in_either_order() {
        let first = section("lib", "vendor/lib", URL);
        for (second, error) in [
            (
                section("lib", "other", URL),
                SubmoduleError::ConflictingNames,
            ),
            (
                section("LIB", "other", URL),
                SubmoduleError::ConflictingNames,
            ),
            (
                section("lib/tools", "other", URL),
                SubmoduleError::ConflictingNames,
            ),
            (
                section("other", "Vendor/LIB", URL),
                SubmoduleError::Mount(MountError::OverlappingMounts),
            ),
            (
                section("other", "vendor/lib/src", URL),
                SubmoduleError::Mount(MountError::OverlappingMounts),
            ),
        ] {
            assert_eq!(validate(&format!("{first}{second}")), Err(error));
            assert_eq!(validate(&format!("{second}{first}")), Err(error));
        }
    }

    #[test]
    fn checks_symlink_inventory_for_metadata_masks_and_aliases() {
        let input = section("lib", "vendor/lib", URL);
        for (path, target) in [
            (".gitmodules", "other"),
            ("Vendor", "other"),
            ("vendor/LIB", "other"),
            ("alias", "vendor"),
            ("alias", "vendor/lib"),
        ] {
            let mut guard = SubmoduleGuard::new(POLICY);
            let links = [Symlink { path, target }];
            assert!(guard
                .validate_gitmodules(input.as_bytes(), 0, &links)
                .is_err());
        }
        let safe = [Symlink {
            path: "vendor/lib-old",
            target: "docs",
        }];
        assert!(SubmoduleGuard::new(POLICY)
            .validate_gitmodules(input.as_bytes(), 0, &safe)
            .is_ok());
    }

    #[test]
    fn limits_path_components_and_recursive_checkout_depth_independently() {
        let path = vec!["a"; MAX_PATH_DEPTH].join("/");
        assert!(validate(&section("lib", &format!("{path}/x"), URL)).is_err());
        let input = section("lib", &path, URL);
        let mut guard = SubmoduleGuard::new(POLICY);
        let mut depth = 0;
        for expected in 1..=MAX_SUBMODULE_DEPTH {
            let entries = guard
                .validate_gitmodules(input.as_bytes(), depth, &[])
                .unwrap();
            depth = entries[0].depth;
            assert_eq!(depth, expected);
        }
        for excessive in [depth, usize::MAX] {
            assert_eq!(
                guard.validate_gitmodules(input.as_bytes(), excessive, &[]),
                Err(SubmoduleError::DepthLimit)
            );
        }
    }

    #[test]
    fn bounds_file_and_line_bytes_even_for_comments() {
        let mut input = section("lib", "lib", URL);
        input.push('#');
        input.push_str(&"a".repeat(MAX_LINE_BYTES - 1));
        assert!(validate(&input).is_ok());
        assert_eq!(
            validate(&format!("{input}a")),
            Err(SubmoduleError::InputLimit)
        );
        input.push_str(&"\n".repeat(MAX_GITMODULES_BYTES - input.len()));
        assert!(validate(&input).is_ok());
        input.push('\n');
        assert_eq!(validate(&input), Err(SubmoduleError::InputLimit));
    }

    #[test]
    fn counts_all_children_across_the_walk_and_charges_only_complete_files() {
        let one = section("lib", "lib", URL);
        let mut many = String::new();
        for n in 1..MAX_SUBMODULES {
            let name = format!("lib{n}");
            many.push_str(&section(&name, &name, URL));
        }
        let full = format!("{many}{one}");
        assert_eq!(validate(&full).unwrap().len(), MAX_SUBMODULES);
        assert_eq!(
            validate(&format!("{full}{}", section("extra", "extra", URL))),
            Err(SubmoduleError::TooManySubmodules)
        );
        let mut guard = SubmoduleGuard::new(POLICY);
        assert!(guard.validate_gitmodules(many.as_bytes(), 0, &[]).is_ok());
        assert_eq!(
            guard.validate_gitmodules(full.as_bytes(), 1, &[]),
            Err(SubmoduleError::TooManySubmodules)
        );
        assert!(guard.validate_gitmodules(one.as_bytes(), 1, &[]).is_ok());
        assert_eq!(
            guard.validate_gitmodules(one.as_bytes(), 1, &[]),
            Err(SubmoduleError::TooManySubmodules)
        );
    }
}
