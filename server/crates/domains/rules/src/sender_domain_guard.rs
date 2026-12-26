//! Offline transport predicates for one authorized tenant snapshot. Supply the
//! bare domain of the single resolved sender and trusted authentication evidence
//! for this message. Domain membership alone never exempts a sender from checks.
//! On any error stop evaluation without granting an exception.
#![forbid(unsafe_code)]

/// Per inventory, counting duplicates before any matching.
pub const MAX_DOMAINS: usize = 100;

#[derive(Clone, Copy)]
pub enum DomainRule<'a> {
    Exact(&'a str),
    /// Includes the named domain itself and descendants at any depth.
    IncludeSubdomains(&'a str),
}

impl<'a> DomainRule<'a> {
    fn domain(self) -> &'a str {
        match self {
            Self::Exact(name) | Self::IncludeSubdomains(name) => name,
        }
    }

    fn matches(self, sender: &str) -> bool {
        let base = self.domain();
        let Some(offset) = sender.len().checked_sub(base.len()) else {
            return false;
        };
        sender
            .split_at_checked(offset)
            .is_some_and(|(prefix, suffix)| {
                (prefix.is_empty()
                    || (matches!(self, Self::IncludeSubdomains(_)) && prefix.ends_with('.')))
                    && suffix.eq_ignore_ascii_case(base)
            })
    }
}

/// Validated once and borrowed immutably across messages.
pub struct Policy<'a> {
    tenant_id: i64,
    accepted: &'a [DomainRule<'a>],
    remote: &'a [DomainRule<'a>],
    spoof_exceptions: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    Limit,
    InvalidPolicy,
    ConflictingDomains,
    UnlistedException,
    InvalidSender,
    InvalidAuthentication,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainClass {
    Accepted,
    Remote,
    Unlisted,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub class: DomainClass,
    /// False keeps all spoofing checks active, even for accepted domains.
    pub spoof_exception: bool,
}

fn valid_domain(name: &str) -> bool {
    if name.len() > 253
        || !name.split('.').all(|label| {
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
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // The shared URL validator accepts public IPs. Exclude every WHATWG
    // "ends in a number" spelling, including octal, bare 0x and overflow.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    // HTTPS uses the same special-host parser as url::Host::parse, including
    // IDNA validation of A-labels. The ASCII grammar above excludes escapes,
    // userinfo, ports and non-host components. No network access.
    setjoin_authz::ssrf::valid_url(&format!("https://{name}"))
}

impl<'a> Policy<'a> {
    /// Supply complete inventories. Empty lists match nothing. A spoofing
    /// exception names one exact domain covered by either inventory.
    pub fn new(
        tenant_id: i64,
        accepted: &'a [DomainRule<'a>],
        remote: &'a [DomainRule<'a>],
        spoof_exceptions: &'a [&'a str],
    ) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if accepted.len() > MAX_DOMAINS
            || remote.len() > MAX_DOMAINS
            || spoof_exceptions.len() > MAX_DOMAINS
        {
            return Err(Error::Limit);
        }
        if accepted
            .iter()
            .chain(remote)
            .any(|rule| !valid_domain(rule.domain()))
            || spoof_exceptions.iter().any(|name| !valid_domain(name))
        {
            return Err(Error::InvalidPolicy);
        }
        // Two DNS subtrees intersect only if one contains the other's root.
        if accepted.iter().any(|a| {
            remote
                .iter()
                .any(|r| a.matches(r.domain()) || r.matches(a.domain()))
        }) {
            return Err(Error::ConflictingDomains);
        }
        let policy = Self {
            tenant_id,
            accepted,
            remote,
            spoof_exceptions,
        };
        if spoof_exceptions
            .iter()
            .any(|name| policy.classify(name) == DomainClass::Unlisted)
        {
            return Err(Error::UnlistedException);
        }
        Ok(policy)
    }

    fn classify(&self, name: &str) -> DomainClass {
        if self.accepted.iter().any(|rule| rule.matches(name)) {
            DomainClass::Accepted
        } else if self.remote.iter().any(|rule| rule.matches(name)) {
            DomainClass::Remote
        } else {
            DomainClass::Unlisted
        }
    }

    /// Pass the independently resolved tenant and the domain proven by the
    /// transport verifier. Use None for failed, missing or uncertain evidence.
    /// Never derive authentication from a sender-supplied header.
    pub fn evaluate(
        &self,
        tenant_id: i64,
        sender_domain: &str,
        authenticated_domain: Option<&str>,
    ) -> Result<Decision, Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::InvalidScope);
        }
        if !valid_domain(sender_domain) {
            return Err(Error::InvalidSender);
        }
        if authenticated_domain.is_some_and(|name| !valid_domain(name)) {
            return Err(Error::InvalidAuthentication);
        }
        let spoof_exception = authenticated_domain
            .is_some_and(|name| name.eq_ignore_ascii_case(sender_domain))
            && self
                .spoof_exceptions
                .iter()
                .any(|name| name.eq_ignore_ascii_case(sender_domain));
        Ok(Decision {
            class: self.classify(sender_domain),
            spoof_exception,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::DomainClass::{Accepted, Remote, Unlisted};
    use super::DomainRule::{Exact, IncludeSubdomains};
    use super::*;

    #[test]
    fn exact_and_descendant_matches_observe_label_boundaries() -> Result<(), Error> {
        let accepted = [Exact("HQ.test"), IncludeSubdomains("Example.com")];
        let remote = [IncludeSubdomains("partner.test"), Exact("outside.test")];
        let policy = Policy::new(1, &accepted, &remote, &[])?;
        for (name, class) in [
            ("hq.TEST", Accepted),
            ("sub.hq.test", Unlisted),
            ("example.com", Accepted),
            ("a.b.EXAMPLE.COM", Accepted),
            ("evil-example.com", Unlisted),
            ("notexample.com", Unlisted),
            ("example.com.evil", Unlisted),
            ("PARTNER.test", Remote),
            ("a-b.partner.TEST", Remote),
            ("a.b-partner.test", Unlisted),
            ("outside.test", Remote),
            ("sub.outside.test", Unlisted),
            ("a.b", Unlisted),
        ] {
            assert_eq!(
                policy.evaluate(1, name, Some(name))?,
                Decision {
                    class,
                    spoof_exception: false
                }
            );
        }
        Ok(())
    }

    #[test]
    fn exception_requires_exact_evidence_and_exact_listing() -> Result<(), Error> {
        let accepted = [IncludeSubdomains("org.test")];
        let remote = [Exact("partner.test")];
        let exceptions = ["ORG.test", "mail.org.test", "partner.test"];
        let policy = Policy::new(1, &accepted, &remote, &exceptions)?;
        for (sender, proof, expected) in [
            ("org.test", None, false),
            ("org.test", Some("ORG.TEST"), true),
            ("org.test", Some("mail.org.test"), false),
            ("mail.org.test", Some("org.test"), false),
            ("MAIL.org.test", Some("mail.org.test"), true),
            ("other.org.test", Some("other.org.test"), false),
            ("partner.test", Some("partner.test"), true),
            ("evil-partner.test", Some("partner.test"), false),
            ("unlisted.test", Some("unlisted.test"), false),
        ] {
            assert_eq!(policy.evaluate(1, sender, proof)?.spoof_exception, expected);
        }
        assert_eq!(
            policy.evaluate(2, "org.test", Some("org.test")),
            Err(Error::InvalidScope)
        );
        Ok(())
    }

    #[test]
    fn policy_rejects_ambiguity_before_any_message() -> Result<(), Error> {
        let parent = [IncludeSubdomains("org.test")];
        for conflicting in [
            Exact("ORG.test"),
            Exact("a.org.test"),
            IncludeSubdomains("b.org.test"),
        ] {
            assert_eq!(
                Policy::new(1, &parent, &[conflicting], &[]).err(),
                Some(Error::ConflictingDomains)
            );
            assert_eq!(
                Policy::new(1, &[conflicting], &parent, &[]).err(),
                Some(Error::ConflictingDomains)
            );
        }
        let exact = [Exact("org.test")];
        let remote = [IncludeSubdomains("sub.org.test")];
        let policy = Policy::new(1, &exact, &remote, &[])?;
        assert_eq!(policy.evaluate(1, "sub.org.test", None)?.class, Remote);
        assert_eq!(
            Policy::new(1, &exact, &[], &["org.test", "other.org.test"]).err(),
            Some(Error::UnlistedException)
        );
        assert_eq!(
            Policy::new(0, &[], &[], &[]).err(),
            Some(Error::InvalidScope)
        );
        let empty = Policy::new(1, &[], &[], &[])?;
        assert_eq!(
            empty.evaluate(1, "org.test", Some("org.test"))?,
            Decision {
                class: Unlisted,
                spoof_exception: false
            }
        );
        Ok(())
    }

    fn reject_everywhere(bad: &str) -> Result<(), Error> {
        let good = Exact("org.test");
        let accepted = [good];
        assert_eq!(
            Policy::new(1, &[good, Exact(bad)], &[], &[]).err(),
            Some(Error::InvalidPolicy)
        );
        assert_eq!(
            Policy::new(1, &[good], &[IncludeSubdomains(bad)], &[]).err(),
            Some(Error::InvalidPolicy)
        );
        assert_eq!(
            Policy::new(1, &[good], &[], &["org.test", bad]).err(),
            Some(Error::InvalidPolicy)
        );
        let policy = Policy::new(1, &accepted, &[], &["org.test"])?;
        assert_eq!(policy.evaluate(1, bad, None), Err(Error::InvalidSender));
        assert_eq!(
            policy.evaluate(1, "unlisted.test", Some(bad)),
            Err(Error::InvalidAuthentication)
        );
        Ok(())
    }

    #[test]
    fn rejects_numeric_hosts_and_literals_including_public_ips() -> Result<(), Error> {
        for name in [
            "8.8.8.8",
            "8.1",
            "010.010.010.010",
            "0X08.0x8",
            "8.0x",
            "134744072",
            "999.999.999.999",
            "name.09",
            "name.0XFF",
            "name.0x100000000",
            "2001:db8::1",
            "[2001:db8::1]",
            "[IPv6:2001:db8::1]",
        ] {
            reject_everywhere(name)?;
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_hosts_and_controls_without_normalizing() -> Result<(), Error> {
        for name in [
            "",
            "localhost",
            ".org.test",
            "org.test.",
            "org..test",
            "-org.test",
            "org-.test",
            "org_test.com",
            "*.org.test",
            " org.test",
            "org.test ",
            "a@org.test",
            "org.test:443",
            "org.test/path",
            "org%2etest",
            "org\u{3002}test",
            "bücher.test",
            "xn--a.test",
            "org.test\0",
            "org.test\r\n",
            "org.test\t",
            "org.test\u{7f}",
            "org.test\u{85}",
            "org.test\u{061c}",
            "org.test\u{2028}",
            "org.test\u{2029}",
            "org.test\u{202e}",
            "org.test\u{2066}",
        ] {
            reject_everywhere(name)?;
        }
        assert!(valid_domain("xn--bcher-kva.test"));
        assert!(valid_domain("123.org.test"));
        Ok(())
    }

    #[test]
    fn limits_include_all_rows_and_dns_octets() -> Result<(), Error> {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(valid_domain(&longest));
        reject_everywhere(&format!("{longest}b"))?;
        reject_everywhere(&format!("{label}b.test"))?;

        let accepted = [Exact("org.test"); MAX_DOMAINS];
        let remote = [Exact("partner.test"); MAX_DOMAINS];
        let exceptions = ["org.test"; MAX_DOMAINS];
        let policy = Policy::new(1, &accepted, &remote, &exceptions)?;
        assert!(
            policy
                .evaluate(1, "org.test", Some("org.test"))?
                .spoof_exception
        );
        let excess = [Exact("org.test"); MAX_DOMAINS + 1];
        assert_eq!(Policy::new(1, &excess, &[], &[]).err(), Some(Error::Limit));
        assert_eq!(Policy::new(1, &[], &excess, &[]).err(), Some(Error::Limit));
        assert_eq!(
            Policy::new(1, &accepted, &[], &["org.test"; MAX_DOMAINS + 1]).err(),
            Some(Error::Limit)
        );
        Ok(())
    }

    #[test]
    fn diagnostics_retain_no_sender_or_policy_text() -> Result<(), Error> {
        let policy = Policy::new(1, &[Exact("private.test")], &[], &[])?;
        let result = policy.evaluate(1, "private.test", Some("sensitive.test."));
        assert_eq!(format!("{result:?}"), "Err(InvalidAuthentication)");
        let error = Policy::new(1, &[], &[], &["private.test"]).err();
        assert_eq!(format!("{error:?}"), "Some(UnlistedException)");
        Ok(())
    }
}
