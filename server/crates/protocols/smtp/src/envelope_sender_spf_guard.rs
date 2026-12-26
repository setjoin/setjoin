//! MAIL FROM authorization for one tenant. Use the original bracketed reverse
//! path, before any trimming or display-name parsing. The listener separately
//! validates ESMTP parameters and rechecks live grants at DATA.
//!
//! Only the submission entry point is for SASL clients. Never infer an internal
//! delivery report or auto-reply from headers, DSN options or a null sender.
//! SPF authenticates a domain for a peer IP and cannot grant mailbox access.
#![forbid(unsafe_code)]

use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;

pub const MAX_BLOCKED_DOMAINS: usize = 1024;
const MAX_DOMAIN_BYTES: usize = 253;

/// Current verified SASL account and live submission eligibility. Use the
/// directory email even when the login name was an alias. Pass None on
/// authentication loss, revocation or unavailable session evidence.
#[derive(Clone, Copy)]
pub struct SaslIdentity<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub email: &'a str,
    pub guest: bool,
    pub agent: bool,
    pub impersonated: bool,
    pub can_submit: bool,
}

impl SaslIdentity<'_> {
    fn require_direct_user(&self, tenant_id: i64) -> Result<(), Rejection> {
        if self.tenant_id != tenant_id
            || self.user_id <= 0
            || self.guest
            || self.agent
            || self.impersonated
            || !self.can_submit
        {
            return Err(Rejection::Denied);
        }
        Ok(())
    }
}

/// Effective mode from the submission lookup. Only send-as permits using a
/// delegate's target mailbox as the envelope sender.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Owner,
    SendAs,
    SendOnBehalf,
}

/// One live address resolution, scoped to the authenticated user. Supply the
/// exact owned mailbox, alias or delegated address verified by the directory.
/// Never copy the claimed path into this record. Missing, ambiguous, disabled
/// or revoked grants must yield None, even for the primary address.
#[derive(Clone, Copy)]
pub struct ResolvedSender<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub user_email: &'a str,
    pub address: &'a str,
    pub permission: Permission,
}

#[derive(Clone, Copy)]
pub enum Generated {
    Dsn,
    AutoReply,
}

/// Identity for a subsequent SPF evaluation. No DNS verdict is implied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpfIdentity {
    MailFrom,
    Helo,
}

/// Do not disclose which grant, address or domain rule caused a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidPath,
    Denied,
}

pub struct EnvelopeSenderSpfGuard<'a> {
    tenant_id: i64,
    blocked_domains: &'a [&'a str],
}

impl<'a> EnvelopeSenderSpfGuard<'a> {
    /// Borrow a complete tenant blocklist. Each entry covers the domain
    /// itself and all its descendants. Reject malformed or oversized lists
    /// in full. Count duplicates against the limit.
    pub fn new(tenant_id: i64, blocked_domains: &'a [&'a str]) -> Result<Self, Rejection> {
        if tenant_id <= 0
            || blocked_domains.len() > MAX_BLOCKED_DOMAINS
            || blocked_domains.iter().any(|domain| !valid_domain(domain))
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            blocked_domains,
        })
    }

    /// Check a single `<local@domain>` against independent session and directory
    /// evidence. No client submission may use the null reverse path.
    pub fn admit_submission(
        &self,
        sasl: Option<SaslIdentity<'_>>,
        sender: Option<ResolvedSender<'_>>,
        reverse_path: &str,
    ) -> Result<SpfIdentity, Rejection> {
        let sasl = sasl.ok_or(Rejection::Denied)?;
        sasl.require_direct_user(self.tenant_id)?;
        let sender = sender.ok_or(Rejection::Denied)?;
        if sender.tenant_id != self.tenant_id
            || sender.user_id != sasl.user_id
            || !matches!(sender.permission, Permission::Owner | Permission::SendAs)
            || mailbox_domain(sasl.email).is_none()
            || !sasl.email.eq_ignore_ascii_case(sender.user_email)
        {
            return Err(Rejection::Denied);
        }

        if reverse_path.len() > MAX_MAILBOX_BYTES + 2 {
            return Err(Rejection::InvalidPath);
        }
        let address = reverse_path
            .strip_prefix('<')
            .and_then(|inner| inner.strip_suffix('>'))
            .ok_or(Rejection::InvalidPath)?;
        let domain = mailbox_domain(address).ok_or(Rejection::InvalidPath)?;
        // ASCII case folding on both parts preserves all dots and plus tags.
        // Equality with validated mailboxes also bounds both directory fields.
        if !address.eq_ignore_ascii_case(sender.address) || self.blocked(domain) {
            return Err(Rejection::Denied);
        }
        Ok(SpfIdentity::MailFrom)
    }

    /// For a trusted local generator only. Both generators must use exactly
    /// `<>`. The generator still owns loop suppression and recipient policy.
    pub fn admit_generated(
        &self,
        tenant_id: i64,
        source: Generated,
        reverse_path: &str,
    ) -> Result<SpfIdentity, Rejection> {
        if tenant_id != self.tenant_id || reverse_path != "<>" {
            return Err(Rejection::Denied);
        }
        match source {
            Generated::Dsn | Generated::AutoReply => Ok(SpfIdentity::Helo),
        }
    }

    fn blocked(&self, domain: &str) -> bool {
        self.blocked_domains.iter().any(|entry| {
            domain
                .len()
                .checked_sub(entry.len())
                .and_then(|at| domain.split_at_checked(at))
                .is_some_and(|(prefix, suffix)| {
                    (prefix.is_empty() || prefix.ends_with('.'))
                        && suffix.eq_ignore_ascii_case(entry)
                })
        })
    }
}

// Strict ASCII dot-atoms exclude all controls, whitespace, bidi characters,
// fillers and variation selectors. International domains require DNS A-labels.
fn mailbox_domain(address: &str) -> Option<&str> {
    if address.len() > MAX_MAILBOX_BYTES {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && valid_domain(domain))
    .then_some(domain)
}

fn valid_domain(domain: &str) -> bool {
    if domain.len() > MAX_DOMAIN_BYTES
        || !domain.contains('.')
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    // reqwest re-exports url::Url. HTTPS uses the same special-host parser
    // as url::Host::parse. The label checks exclude URL syntax and percent
    // escapes. Require a DNS host unchanged except for ASCII case.
    const SCHEME: &str = "https://";
    let mut input = String::new();
    if input
        .try_reserve_exact(SCHEME.len() + MAX_DOMAIN_BYTES)
        .is_err()
    {
        return false;
    }
    input.push_str(SCHEME);
    input.push_str(domain);
    reqwest::Url::parse(&input).is_ok_and(|url| {
        url.domain()
            .is_some_and(|host| host.eq_ignore_ascii_case(domain))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Rejection::*;
    use SpfIdentity::*;

    const SASL: SaslIdentity<'static> = SaslIdentity {
        tenant_id: 1,
        user_id: 7,
        email: "Owner@Example.test",
        guest: false,
        agent: false,
        impersonated: false,
        can_submit: true,
    };
    const OWNER: ResolvedSender<'static> = ResolvedSender {
        tenant_id: 1,
        user_id: 7,
        user_email: "owner@example.test",
        address: "owner@example.test",
        permission: Permission::Owner,
    };
    const PATH: &str = "<owner@example.test>";

    fn guard() -> EnvelopeSenderSpfGuard<'static> {
        EnvelopeSenderSpfGuard::new(1, &["Blocked.Test"]).unwrap()
    }

    fn submit(address: &str, permission: Permission) -> Result<SpfIdentity, Rejection> {
        let sender = ResolvedSender {
            address,
            permission,
            ..OWNER
        };
        guard().admit_submission(Some(SASL), Some(sender), &format!("<{address}>"))
    }

    #[test]
    fn exact_owner_alias_and_send_as_only() {
        let guard = guard();
        assert_eq!(
            guard.admit_submission(Some(SASL), Some(OWNER), "<OWNER@EXAMPLE.test>"),
            Ok(MailFrom)
        );
        assert_eq!(
            submit("a.b+tag@example.test", Permission::Owner),
            Ok(MailFrom)
        );
        assert_eq!(
            submit("team@xn--bcher-kva.test", Permission::SendAs),
            Ok(MailFrom)
        );
        assert_eq!(
            submit("team@example.test", Permission::SendOnBehalf),
            Err(Denied)
        );

        for path in [
            "<other@example.test>",
            "<owner@elsewhere.test>",
            "<owner+tag@example.test>",
            "<own.er@example.test>",
            "<owner@example.test.other.test>",
        ] {
            for permission in [Permission::Owner, Permission::SendAs] {
                let sender = ResolvedSender {
                    permission,
                    ..OWNER
                };
                assert_eq!(
                    guard.admit_submission(Some(SASL), Some(sender), path),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn every_mail_requires_current_direct_authentication_and_a_live_resolution() {
        let guard = guard();
        for sasl in [
            None,
            Some(SaslIdentity {
                guest: true,
                ..SASL
            }),
            Some(SaslIdentity {
                agent: true,
                ..SASL
            }),
            Some(SaslIdentity {
                impersonated: true,
                ..SASL
            }),
            Some(SaslIdentity {
                can_submit: false,
                ..SASL
            }),
            Some(SaslIdentity {
                tenant_id: 2,
                ..SASL
            }),
            Some(SaslIdentity { user_id: 0, ..SASL }),
            Some(SaslIdentity { user_id: 8, ..SASL }),
            Some(SaslIdentity {
                email: "other@example.test",
                ..SASL
            }),
        ] {
            assert_eq!(guard.admit_submission(sasl, Some(OWNER), PATH), Err(Denied));
        }
        let delegated = ResolvedSender {
            permission: Permission::SendAs,
            address: "team@other.test",
            ..OWNER
        };
        let path = "<team@other.test>";
        assert_eq!(
            guard.admit_submission(Some(SASL), Some(delegated), path),
            Ok(MailFrom)
        );
        for sender in [
            None,
            Some(ResolvedSender {
                tenant_id: 2,
                ..delegated
            }),
            Some(ResolvedSender {
                user_id: 8,
                ..delegated
            }),
            Some(ResolvedSender {
                user_email: "other@example.test",
                ..delegated
            }),
        ] {
            assert_eq!(
                guard.admit_submission(Some(SASL), sender, path),
                Err(Denied)
            );
        }
        assert_eq!(guard.admit_submission(Some(SASL), None, PATH), Err(Denied));
    }

    #[test]
    fn only_local_reports_and_auto_replies_use_literal_null_and_helo() {
        let guard = guard();
        assert!(guard
            .admit_submission(Some(SASL), Some(OWNER), "<>")
            .is_err());
        assert!(guard.admit_submission(None, None, "<>").is_err());
        for kind in [Generated::Dsn, Generated::AutoReply] {
            assert_eq!(guard.admit_generated(1, kind, "<>"), Ok(Helo));
            assert_eq!(guard.admit_generated(2, kind, "<>"), Err(Denied));
            for path in ["", " ", " <>", "< >", "<<>>", "<>\r\n", "<> RET=FULL", PATH] {
                assert_eq!(guard.admit_generated(1, kind, path), Err(Denied));
            }
        }
    }

    #[test]
    fn blocks_cover_apex_and_descendants_across_permissions() {
        for permission in [Permission::Owner, Permission::SendAs] {
            for address in ["a@BLOCKED.test", "a@b.c.blocked.TEST"] {
                assert_eq!(submit(address, permission), Err(Denied));
            }
            for address in ["a@unblocked.test", "a@blocked.test.other", "a@a.test"] {
                assert_eq!(submit(address, permission), Ok(MailFrom));
            }
        }
    }

    #[test]
    fn policy_is_bounded_and_never_partially_applied() {
        assert!(matches!(
            EnvelopeSenderSpfGuard::new(0, &[]),
            Err(InvalidPolicy)
        ));
        let entries = vec!["a.test"; MAX_BLOCKED_DOMAINS];
        assert!(EnvelopeSenderSpfGuard::new(1, &entries).is_ok());
        let mut oversized = entries;
        oversized.push("other.test");
        assert!(matches!(
            EnvelopeSenderSpfGuard::new(1, &oversized),
            Err(InvalidPolicy)
        ));
        let label = "d".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "d".repeat(61));
        assert!(EnvelopeSenderSpfGuard::new(1, &[&max]).is_ok());
        assert!(matches!(
            EnvelopeSenderSpfGuard::new(1, &[&format!("{max}d")]),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn reject_host_rewrites_ip_literals_and_malformed_dns_everywhere() {
        for host in [
            "",
            "localhost",
            ".a.test",
            "a.test.",
            "a..test",
            "a_.test",
            "-a.test",
            "a-.test",
            "*.test",
            "a.test:25",
            "a.test/path",
            "a.test#x",
            "%61.test",
            "xn--a.test",
            "b\u{fc}cher.test",
            "192.0.2.1",
            "[IPv6:2001:db8::1]",
            "192.1",
            "0xc0.0.2.1",
            "0300.0.2.1",
            &format!("{}.test", "x".repeat(64)),
        ] {
            assert_eq!(
                submit(&format!("a@{host}"), Permission::Owner),
                Err(InvalidPath)
            );
            assert!(matches!(
                EnvelopeSenderSpfGuard::new(1, &["good.test", host]),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn enforce_octet_limits_and_dot_atom_syntax_even_with_matching_evidence() {
        let local = "a".repeat(64);
        let label = "d".repeat(63);
        let address = format!("{local}@{label}.{label}.{}", "d".repeat(61));
        assert_eq!(address.len(), MAX_MAILBOX_BYTES);
        assert_eq!(submit(&address, Permission::Owner), Ok(MailFrom));
        assert_eq!(
            submit(&format!("{address}a"), Permission::Owner),
            Err(InvalidPath)
        );
        assert_eq!(
            submit(&format!("{local}x@a.test"), Permission::Owner),
            Err(InvalidPath)
        );
        for address in [
            "@a.test",
            "a",
            "a@@b.test",
            "a@b@c.test",
            "a..b@a.test",
            ".a@a.test",
            "a.@a.test",
            "a b@a.test",
            "\"a\"@a.test",
            "a(b)@a.test",
            "<a@a.test>",
        ] {
            assert_eq!(submit(address, Permission::Owner), Err(InvalidPath));
        }
        for path in [
            "",
            "owner@example.test",
            "<owner@example.test",
            " <owner@example.test>",
            "Name <owner@example.test>",
            "<owner@example.test> SIZE=1",
            "<owner@example.test>\r\nRCPT TO:<a@example.test>",
        ] {
            assert_eq!(
                guard().admit_submission(Some(SASL), Some(OWNER), path),
                Err(InvalidPath)
            );
        }
    }

    #[test]
    fn controls_and_invisibles_never_normalize_into_valid_evidence() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let email = format!("ow{c}ner@example.test");
            assert_eq!(submit(&email, Permission::Owner), Err(InvalidPath));
            let sasl = SaslIdentity {
                email: &email,
                ..SASL
            };
            let sender = ResolvedSender {
                user_email: &email,
                ..OWNER
            };
            assert_eq!(
                guard().admit_submission(Some(sasl), Some(sender), PATH),
                Err(Denied)
            );
            let domain = format!("ex{c}ample.test");
            assert!(EnvelopeSenderSpfGuard::new(1, &[&domain]).is_err());
            assert_eq!(
                submit(&format!("owner@{domain}"), Permission::Owner),
                Err(InvalidPath)
            );
        }
    }

    #[test]
    fn decisions_contain_only_fixed_diagnostics() {
        let ok = submit("private@example.test", Permission::Owner);
        let denied = submit("private@blocked.test", Permission::SendAs);
        let invalid = submit("private@localhost", Permission::Owner);
        assert_eq!(
            format!("{ok:?} {denied:?} {invalid:?}"),
            "Ok(MailFrom) Err(Denied) Err(InvalidPath)"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_4501),
            ..ProptestConfig::default()
        })]

        #[test]
        fn an_extra_character_never_expands_authority(at in 0..=PATH.len(), c in any::<char>()) {
            let mut path = PATH.to_owned();
            path.insert(at, c);
            prop_assert!(guard().admit_submission(Some(SASL), Some(OWNER), &path).is_err());
        }
    }
}
