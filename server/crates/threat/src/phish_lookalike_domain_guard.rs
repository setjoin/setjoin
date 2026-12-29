//! Pure sender-domain preflight. Build one immutable guard from the authenticated
//! tenant's complete list of protected tenant and brand domains. Replace it on
//! policy change. Only Ok(()) passes this check. It does not authenticate mail.
//!
//! Compare whole DNS names, including the suffix. Accept canonical IDNs in
//! either spelling, with a conservative repertoire of single-script labels.
//! Visual folds cover selected Latin, Greek, Cyrillic and digit lookalikes.
//! Unsupported scripts and noncanonical Unicode spellings fail closed.
#![forbid(unsafe_code)]

use reqwest::Url;

pub const MAX_PROTECTED_DOMAINS: usize = 64;
pub const MAX_DOMAIN_BYTES: usize = 253;
pub const MAX_EDIT_DISTANCE: usize = 2;
pub const MAX_COMPARISON_CELLS: usize = 262_144;
const MAX_LABEL_BYTES: usize = 63;

pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    pub protected_domains: &'a [&'a str],
    /// Inclusive Levenshtein threshold in Unicode scalars, from 1 to 2.
    pub max_edit_distance: usize,
    /// Per check, charge the full matrix area for every protected name.
    pub max_comparison_cells: usize,
}

/// Internal diagnostics only. Withhold these from the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidDomain,
    MixedScript,
    Confusable,
    Lookalike,
    BudgetExceeded,
    Capacity,
}

// No Debug on the policy, guard or names. Only the host varies in this URL.
struct Domain {
    canonical: Url,
    skeleton: Vec<char>,
}

pub struct PhishLookalikeDomainGuard {
    tenant_id: i64,
    protected: Vec<Domain>,
    total_chars: usize,
    max_edit_distance: usize,
    max_comparison_cells: usize,
}

impl PhishLookalikeDomainGuard {
    pub fn new(tenant_id: i64, policy: TenantPolicy<'_>) -> Result<Self, Denial> {
        if tenant_id <= 0 || tenant_id != policy.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_PROTECTED_DOMAINS).contains(&policy.protected_domains.len())
            || !(1..=MAX_EDIT_DISTANCE).contains(&policy.max_edit_distance)
            || !(1..=MAX_COMPARISON_CELLS).contains(&policy.max_comparison_cells)
        {
            return Err(Denial::InvalidPolicy);
        }

        let mut protected = Vec::new();
        protected
            .try_reserve_exact(policy.protected_domains.len())
            .map_err(|_| Denial::Capacity)?;
        let mut total_chars = 0usize;
        for name in policy.protected_domains {
            let domain = parse_domain(name).map_err(|error| match error {
                Denial::Capacity => Denial::Capacity,
                _ => Denial::InvalidPolicy,
            })?;
            total_chars = total_chars
                .checked_add(domain.skeleton.len())
                .ok_or(Denial::BudgetExceeded)?;
            protected.push(domain);
        }
        Ok(Self {
            tenant_id,
            protected,
            total_chars,
            max_edit_distance: policy.max_edit_distance,
            max_comparison_cells: policy.max_comparison_cells,
        })
    }

    /// Supply the authenticated tenant and a bare domain, without a mailbox,
    /// port, root dot or URL syntax. Never pass a truncated domain or list.
    pub fn check(&self, tenant_id: i64, name: &str) -> Result<(), Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::InvalidScope);
        }
        let candidate = parse_domain(name)?;
        // Preflight even exact matches. No prefix of the list can bypass a limit.
        let cells = self
            .total_chars
            .checked_mul(candidate.skeleton.len())
            .ok_or(Denial::BudgetExceeded)?;
        if cells > self.max_comparison_cells {
            return Err(Denial::BudgetExceeded);
        }
        // A protected name may be one edit from another protected name.
        // Only canonical host equality grants this exception.
        if self
            .protected
            .iter()
            .any(|p| p.canonical == candidate.canonical)
        {
            return Ok(());
        }
        if self
            .protected
            .iter()
            .any(|p| p.skeleton == candidate.skeleton)
        {
            return Err(Denial::Confusable);
        }
        for other in &self.protected {
            if candidate.skeleton.len().abs_diff(other.skeleton.len()) <= self.max_edit_distance
                && distance(&candidate.skeleton, &other.skeleton)? <= self.max_edit_distance
            {
                return Err(Denial::Lookalike);
            }
        }
        Ok(())
    }
}

// Check before IDNA can discard or map an invisible character. The allowlist
// also excludes whitespace, controls, bidi marks, URL escapes and delimiters.
fn label_char(c: char) -> bool {
    c == '-'
        || (c.is_alphanumeric()
            && !matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}'
            ))
}

fn parse_domain(input: &str) -> Result<Domain, Denial> {
    if input.len() > MAX_DOMAIN_BYTES
        || !input.contains('.')
        || input.chars().any(|c| c != '.' && !label_char(c))
    {
        return Err(Denial::InvalidDomain);
    }
    // reqwest re-exports Url. For HTTPS, set_host uses the same parser as
    // url::Host::parse. domain() excludes IP literals including short/hex IPv4.
    let mut canonical =
        Url::parse("https://invalid.invalid/").map_err(|_| Denial::InvalidDomain)?;
    canonical
        .set_host(Some(input))
        .map_err(|_| Denial::InvalidDomain)?;
    let ascii = canonical.domain().ok_or(Denial::InvalidDomain)?;
    if ascii.len() > MAX_DOMAIN_BYTES {
        return Err(Denial::InvalidDomain);
    }
    let mut skeleton = Vec::new();
    skeleton
        .try_reserve_exact(ascii.len())
        .map_err(|_| Denial::Capacity)?;
    let mut originals = input.split('.');
    for label in ascii.split('.') {
        let raw = originals.next().ok_or(Denial::InvalidDomain)?;
        if label.is_empty()
            || label.len() > MAX_LABEL_BYTES
            || label.starts_with('-')
            || label.ends_with('-')
            || (raw.is_ascii() && !label.eq_ignore_ascii_case(raw))
        {
            return Err(Denial::InvalidDomain);
        }
        if !skeleton.is_empty() {
            skeleton.push('.');
        }
        if let Some(payload) = label.strip_prefix("xn--") {
            let decoded = decode_punycode(payload)?;
            if !raw.is_ascii()
                && !raw
                    .chars()
                    .flat_map(char::to_lowercase)
                    .eq(decoded.iter().copied())
            {
                return Err(Denial::InvalidDomain);
            }
            check_label(&decoded)?;
            skeleton.extend(decoded.into_iter().map(fold));
        } else {
            // RFC 5890 §2.3.1 reserves LDH labels with hyphens in positions
            // three and four. The A-label branch above handles xn--.
            if label.get(2..4) == Some("--") {
                return Err(Denial::InvalidDomain);
            }
            // Reject compatibility spellings (e.g. fullwidth ASCII) instead
            // of letting them inherit an exact-match exception.
            if !raw.is_ascii() || !label.chars().all(label_char) {
                return Err(Denial::InvalidDomain);
            }
            skeleton.extend(label.chars().map(fold));
        }
    }
    if originals.next().is_some() {
        return Err(Denial::InvalidDomain);
    }
    Ok(Domain {
        canonical,
        skeleton,
    })
}

fn check_label(label: &[char]) -> Result<(), Denial> {
    if label.first() == Some(&'-')
        || label.last() == Some(&'-')
        || matches!(label, [_, _, '-', '-', ..])
    {
        return Err(Denial::InvalidDomain);
    }
    // ASCII digits and hyphens are neutral. Reject unsupported characters
    // rather than grouping unrelated scripts together as "other".
    let mut script = None;
    for &c in label {
        if !label_char(c) {
            return Err(Denial::InvalidDomain);
        }
        let current = match c {
            '-' | '0'..='9' => continue,
            'a'..='z' | '\u{c0}'..='\u{24f}' | '\u{1e00}'..='\u{1eff}' => "Latin",
            '\u{3e2}'..='\u{3ef}' | '\u{2c80}'..='\u{2cff}' => "Coptic",
            '\u{370}'..='\u{3e1}' | '\u{3f0}'..='\u{3ff}' | '\u{1f00}'..='\u{1fff}' => "Greek",
            '\u{400}'..='\u{52f}' | '\u{a640}'..='\u{a69f}' => "Cyrillic",
            '\u{530}'..='\u{58f}' => "Armenian",
            '\u{590}'..='\u{5ff}' => "Hebrew",
            '\u{600}'..='\u{6ff}' | '\u{750}'..='\u{77f}' => "Arabic",
            '\u{900}'..='\u{97f}' => "Devanagari",
            '\u{e00}'..='\u{e7f}' => "Thai",
            '\u{10a0}'..='\u{10ff}' => "Georgian",
            '\u{3040}'..='\u{309f}' => "Hiragana",
            '\u{30a0}'..='\u{30ff}' => "Katakana",
            '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{20000}'..='\u{323af}' => "Han",
            '\u{1100}'..='\u{11ff}' | '\u{ac00}'..='\u{d7a3}' => "Hangul",
            _ => return Err(Denial::InvalidDomain),
        };
        if script
            .replace(current)
            .is_some_and(|previous| previous != current)
        {
            return Err(Denial::MixedScript);
        }
    }
    Ok(())
}

// Apply the same visual folds on both sides, including single-script spoofs.
fn fold(c: char) -> char {
    match c {
        'а' | 'α' | 'à'..='å' => 'a',
        'в' | 'β' => 'b',
        'с' | 'ϲ' | 'ç' => 'c',
        'ԁ' => 'd',
        'е' | 'ε' | 'è'..='ë' => 'e',
        'н' | 'η' | 'һ' => 'h',
        'і' | 'ι' | 'ı' | 'ì'..='ï' | 'i' | '1' | 'ӏ' => 'l',
        'ј' => 'j',
        'к' | 'κ' => 'k',
        'м' | 'μ' => 'm',
        'ñ' => 'n',
        'о' | 'ο' | '0' | 'ò'..='ö' => 'o',
        'р' | 'ρ' => 'p',
        'ѕ' | '5' => 's',
        'т' | 'τ' => 't',
        'ù'..='ü' => 'u',
        'ν' => 'v',
        'х' | 'χ' => 'x',
        'у' | 'υ' | 'ý' | 'ÿ' => 'y',
        'ζ' => 'z',
        _ => c,
    }
}

// RFC 3492 sections 5 and 6.1, using Bootstring's Punycode parameters.
fn adapt_bias(delta: u32, points: u32, first: bool) -> Option<u32> {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta = delta.checked_add(delta.checked_div(points)?)?;
    let mut k = 0u32;
    while delta > 455 {
        delta /= 35;
        k = k.checked_add(36)?;
    }
    k.checked_add(
        36u32
            .checked_mul(delta)?
            .checked_div(delta.checked_add(38)?)?,
    )
}

// Section 6.2. Url validates IDNA but exposes only the ASCII spelling.
// Each scalar consumes at least one byte of the bounded A-label payload.
fn decode_punycode(payload: &str) -> Result<Vec<char>, Denial> {
    let (basic, encoded) = match payload.rsplit_once('-') {
        Some(("", _)) | Some((_, "")) => return Err(Denial::InvalidDomain),
        Some(parts) => parts,
        None => ("", payload),
    };
    if encoded.is_empty() || payload.len() > 59 || !payload.is_ascii() {
        return Err(Denial::InvalidDomain);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(payload.len())
        .map_err(|_| Denial::Capacity)?;
    output.extend(basic.chars());
    decode_digits(encoded, &mut output).ok_or(Denial::InvalidDomain)?;
    Ok(output)
}

fn decode_digits(encoded: &str, output: &mut Vec<char>) -> Option<()> {
    let mut digits = encoded.bytes().peekable();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    while digits.peek().is_some() {
        let old = i;
        let mut weight = 1u32;
        let mut k = 36u32;
        loop {
            let digit = match digits.next()? {
                b @ b'a'..=b'z' => u32::from(b.checked_sub(b'a')?),
                b @ b'0'..=b'9' => u32::from(b.checked_sub(b'0')?).checked_add(26)?,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let threshold = k.saturating_sub(bias).clamp(1, 26);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36u32.checked_sub(threshold)?)?;
            k = k.checked_add(36)?;
        }
        let points = u32::try_from(output.len()).ok()?.checked_add(1)?;
        bias = adapt_bias(i.checked_sub(old)?, points, old == 0)?;
        n = n.checked_add(i.checked_div(points)?)?;
        i = i.checked_rem(points)?;
        let mut carry = char::from_u32(n)?;
        for slot in output.get_mut(usize::try_from(i).ok()?..)? {
            std::mem::swap(slot, &mut carry);
        }
        output.push(carry);
        i = i.checked_add(1)?;
    }
    Some(())
}

// One row of Levenshtein costs. Keep the zeroth column in a scalar.
fn distance(left: &[char], right: &[char]) -> Result<usize, Denial> {
    let mut costs = [0usize; MAX_DOMAIN_BYTES];
    let row = costs.get_mut(..right.len()).ok_or(Denial::BudgetExceeded)?;
    for (cell, value) in row.iter_mut().zip(1..) {
        *cell = value;
    }
    let mut result = right.len();
    for (index, a) in left.iter().enumerate() {
        let mut diagonal = index;
        result = index.checked_add(1).ok_or(Denial::BudgetExceeded)?;
        for (above, b) in row.iter_mut().zip(right) {
            let replace = diagonal
                .checked_add(usize::from(a != b))
                .ok_or(Denial::BudgetExceeded)?;
            let insert_or_delete = result
                .min(*above)
                .checked_add(1)
                .ok_or(Denial::BudgetExceeded)?;
            result = replace.min(insert_or_delete);
            diagonal = *above;
            *above = result;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy<'static> = TenantPolicy {
        tenant_id: 7,
        protected_domains: &["apple.test", "office.test", "bücher.example"],
        max_edit_distance: 1,
        max_comparison_cells: MAX_COMPARISON_CELLS,
    };

    fn guard() -> PhishLookalikeDomainGuard {
        PhishLookalikeDomainGuard::new(7, POLICY).unwrap()
    }

    #[test]
    fn tenant_scope_precedes_all_input_checks() {
        for tenant in [0, -1, 8] {
            let policy = TenantPolicy {
                protected_domains: &[],
                ..POLICY
            };
            assert_eq!(
                PhishLookalikeDomainGuard::new(tenant, policy).err(),
                Some(Denial::InvalidScope)
            );
            assert_eq!(guard().check(tenant, ""), Err(Denial::InvalidScope));
        }
        let policy = TenantPolicy {
            tenant_id: 0,
            ..POLICY
        };
        assert_eq!(
            PhishLookalikeDomainGuard::new(0, policy).err(),
            Some(Denial::InvalidScope)
        );
    }

    #[test]
    fn exact_matches_use_canonical_hosts_and_scripts_are_per_label() {
        let guard = guard();
        for name in [
            "APPLE.TEST",
            "BÜCHER.example",
            "XN--BCHER-KVA.example",
            "例子.test",
            "xn--fsqu00a.test",
            "пример.test",
            "παράδειγμα.test",
            "한글.test",
            "mail-2.example",
        ] {
            assert_eq!(guard.check(7, name), Ok(()));
        }
        let policy = TenantPolicy {
            protected_domains: &["book.test", "books.test"],
            ..POLICY
        };
        let adjacent = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(adjacent.check(7, "books.test"), Ok(()));
    }

    #[test]
    fn reserved_ldh_labels_are_invalid_in_candidates_and_policy() {
        let guard = guard();
        for name in ["ab--cd.test", "mail.AB--cd.test", "example.12--xy"] {
            assert_eq!(guard.check(7, name), Err(Denial::InvalidDomain));
            let policy = TenantPolicy {
                protected_domains: &["apple.test", name],
                ..POLICY
            };
            assert_eq!(
                PhishLookalikeDomainGuard::new(7, policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for name in [
            "a--bc.test",
            "abc--d.test",
            "é--x.example",
            "XN--BCHER-KVA.example",
        ] {
            assert_eq!(guard.check(7, name), Ok(()));
        }
    }

    #[test]
    fn mixed_labels_fail_in_both_spellings_anywhere_in_the_name() {
        let guard = guard();
        for name in [
            "аpple.test",
            "XN--PPLE-43D.test",
            "mail.аpple.test",
            "mail.xn--pple-43d.test",
            "mail.exαmple",
            "ρа.test",
            "α\u{3e3}.test",
            "a例b例.test",
            "xn--ab-qt3cb.test",
        ] {
            assert_eq!(guard.check(7, name), Err(Denial::MixedScript));
        }
    }

    #[test]
    fn confusable_keys_never_grant_trust() {
        let guard = guard();
        for name in [
            "аррӏе.test",
            "xn--80ak6aa92e.test",
            "app1e.test",
            "0ff1ce.test",
            "bucher.example",
            "àpplé.test",
        ] {
            assert_eq!(guard.check(7, name), Err(Denial::Confusable));
        }
        assert_eq!(
            guard.check(7, "ａｐｐｌｅ.test"),
            Err(Denial::InvalidDomain)
        );
        let policy = TenantPolicy {
            protected_domains: &["xn--80ak6aa92e.test"],
            ..POLICY
        };
        let guard = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(guard.check(7, "аррӏе.test"), Ok(()));
        assert_eq!(guard.check(7, "apple.test"), Err(Denial::Confusable));
    }

    #[test]
    fn distance_counts_scalars_and_includes_the_suffix() {
        let guard = guard();
        for name in [
            "aple.test",
            "appple.test",
            "apply.test",
            "apple.tes",
            "bücheß.example",
        ] {
            assert_eq!(guard.check(7, name), Err(Denial::Lookalike));
        }
        assert_eq!(guard.check(7, "axpze.test"), Ok(()));
        let policy = TenantPolicy {
            max_edit_distance: 2,
            ..POLICY
        };
        let two = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(two.check(7, "axpze.test"), Err(Denial::Lookalike));
        assert_eq!(two.check(7, "axyze.test"), Ok(()));
    }

    #[test]
    fn malformed_and_ip_hosts_are_rejected() {
        let guard = guard();
        for name in [
            "",
            "localhost",
            "例子",
            ".",
            ".test",
            "mail..test",
            "mail.test.",
            "-mail.test",
            "mail-.test",
            "mail._test",
            " mail.test",
            "mail.test ",
            "mail.test:443",
            "https://mail.test",
            "mail.test/",
            "user@mail.test",
            "mail%2etest.net",
            "192.0.2.1",
            "127.1",
            "0x7f.1",
            "0177.0.1",
            "2130706433",
            "[::1]",
            "::1",
            "[::ffff:192.0.2.1]",
            "999.999.999.999",
            "xn--.test",
            "xn--a.test",
            "xn--abc-.test",
            "xn---abc.test",
            "xn--999999999999999999.test",
            "xn--bücher.test",
        ] {
            assert_eq!(guard.check(7, name), Err(Denial::InvalidDomain));
        }
    }

    #[test]
    fn invisible_characters_fail_before_mapping_on_both_sides() {
        let guard = guard();
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{7f}',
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
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let name = format!("ap{c}ple.test");
            assert_eq!(guard.check(7, &name), Err(Denial::InvalidDomain));
            let policy = TenantPolicy {
                protected_domains: &[&name],
                ..POLICY
            };
            assert_eq!(
                PhishLookalikeDomainGuard::new(7, policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn dns_limits_also_apply_after_idna_expansion() {
        let guard = guard();
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(guard.check(7, &longest), Ok(()));
        for name in [
            format!("{longest}b"),
            format!("{label}a.test"),
            format!("{}.test", "ü".repeat(58)),
            format!("{label}.{label}.{label}.{}", "ü.".repeat(12) + "test"),
            "a".repeat(100_000),
        ] {
            assert_eq!(guard.check(7, &name), Err(Denial::InvalidDomain));
            let policy = TenantPolicy {
                protected_domains: &[&name],
                ..POLICY
            };
            assert_eq!(
                PhishLookalikeDomainGuard::new(7, policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn no_silent_truncation_or_partial_policy() {
        let full = ["a.test"; MAX_PROTECTED_DOMAINS];
        let policy = TenantPolicy {
            protected_domains: &full,
            ..POLICY
        };
        assert!(PhishLookalikeDomainGuard::new(7, policy).is_ok());
        for policy in [
            TenantPolicy {
                protected_domains: &[],
                ..POLICY
            },
            TenantPolicy {
                protected_domains: &["a.test"; MAX_PROTECTED_DOMAINS + 1],
                ..POLICY
            },
            TenantPolicy {
                protected_domains: &["a.test", "xn--a.test"],
                ..POLICY
            },
            TenantPolicy {
                protected_domains: &["a.test", "0x7f.1"],
                ..POLICY
            },
            TenantPolicy {
                protected_domains: &["a.test", "аpple.test"],
                ..POLICY
            },
            TenantPolicy {
                max_edit_distance: 0,
                ..POLICY
            },
            TenantPolicy {
                max_edit_distance: MAX_EDIT_DISTANCE + 1,
                ..POLICY
            },
            TenantPolicy {
                max_comparison_cells: 0,
                ..POLICY
            },
            TenantPolicy {
                max_comparison_cells: MAX_COMPARISON_CELLS + 1,
                ..POLICY
            },
            TenantPolicy {
                max_comparison_cells: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                PhishLookalikeDomainGuard::new(7, policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn charge_the_entire_list_before_any_match() {
        // Two three-scalar names times three candidate scalars.
        let policy = TenantPolicy {
            protected_domains: &["a.b", "c.d"],
            max_comparison_cells: 18,
            ..POLICY
        };
        let guard = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(guard.check(7, "x.y"), Ok(()));
        assert_eq!(guard.check(7, "c.b"), Err(Denial::Lookalike));
        assert_eq!(guard.check(7, "xx.y"), Err(Denial::BudgetExceeded));
        let policy = TenantPolicy {
            max_comparison_cells: 17,
            ..POLICY
        };
        let guard = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(guard.check(7, "a.b"), Err(Denial::BudgetExceeded));
        assert_eq!(guard.check(7, "x.y"), Err(Denial::BudgetExceeded));
    }

    #[test]
    fn hard_budget_applies_even_when_every_name_fits_dns_limits() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let policy = TenantPolicy {
            protected_domains: &[name.as_str(); 5],
            ..POLICY
        };
        let guard = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(guard.check(7, &name), Err(Denial::BudgetExceeded));
    }

    #[test]
    fn diagnostics_emit_only_fixed_codes() {
        let policy = TenantPolicy {
            protected_domains: &["private-brand.test"],
            ..POLICY
        };
        let guard = PhishLookalikeDomainGuard::new(7, policy).unwrap();
        assert_eq!(
            format!("{:?}", guard.check(7, "private-brands.test")),
            "Err(Lookalike)"
        );
        assert_eq!(
            format!("{:?}", guard.check(7, "private-brand.test/")),
            "Err(InvalidDomain)"
        );
    }
}
