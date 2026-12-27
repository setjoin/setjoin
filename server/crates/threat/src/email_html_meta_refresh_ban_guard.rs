//! Offline screening of one complete, transfer-decoded UTF-8 HTML mail part.
//! Supply original bytes before expanding references. Serialize trusted observations
//! and inspections per immutable binding. Restore durable stops, policy floors
//! and replay protection across processes and restarts.
//!
//! Only static, balanced markup and explicit allowlisted HTTPS targets pass.
//! Withhold incomplete reads and all denials. No fetch, rendering, delivery or
//! quarantine release is authorized here. Sanitize separately before display.
#![forbid(unsafe_code)]

pub use crate::email_html_meta_refresh_guard::{Binding, Request, MAX_BYTES, MAX_DEPTH, MAX_TAGS};
pub use crate::html_meta_refresh_guard::Denial as HtmlDenial;
use crate::{
    email_html_form_action_ban_guard as forms, html_meta_refresh_guard as html,
    qr_phish_redirect_guard as targets,
};
use reqwest::Url;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_HOSTS: usize = 128;
pub const MAX_TARGETS: usize = 1024;
const MAX_RECEIPTS: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Permanent evidence in increasing order of precedence. A confirmed
/// quarantine permanently stops this generation even after revocation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Quarantined,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    /// Temporary review pending. Only an authorized inspection may report it.
    Quarantined,
    Stopped(Terminal),
}

/// Inclusive limits. Count every target occurrence, including duplicates.
/// Images, when enabled, are subject to the same HTTPS policy as links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_tags: usize,
    pub max_depth: usize,
    pub max_targets: usize,
    pub allow_images: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub limits: Limits,
    /// Nonempty, distinct bare DNS names. No wildcard or suffix matching.
    pub allowed_hosts: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Deliver known stops even when policy lookup fails.
    pub policy: Option<Policy<'a>>,
}

/// Internal classifications only. Never echo input or library errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    Html(HtmlDenial),
    UnsupportedMarkup,
    DepthLimit,
    TargetLimit,
    UnsafeTarget,
}

struct Floor {
    limits: Limits,
    hosts: Vec<String>,
}

impl Floor {
    fn validate(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        let limits = policy.limits;
        if policy.tenant_id != tenant
            || !(1..=MAX_BYTES).contains(&limits.max_bytes)
            || !(1..=MAX_TAGS).contains(&limits.max_tags)
            || !(1..=MAX_DEPTH).contains(&limits.max_depth)
            || !(1..=MAX_TARGETS).contains(&limits.max_targets)
            || !(1..=MAX_HOSTS).contains(&policy.allowed_hosts.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut hosts = Vec::new();
        hosts
            .try_reserve(policy.allowed_hosts.len())
            .map_err(|_| Denial::Capacity)?;
        for &name in policy.allowed_hosts {
            if !(1..=253).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            {
                return Err(Denial::InvalidPolicy);
            }
            // Apply exactly the same public DNS and special-host rules at
            // configuration time. Reuse the bounded buffer for the owned name.
            let mut host = String::new();
            host.try_reserve(253 + "https://".len())
                .map_err(|_| Denial::Capacity)?;
            host.push_str("https://");
            host.push_str(name);
            let url = https(&host).map_err(|e| match e {
                Denial::Capacity => e,
                _ => Denial::InvalidPolicy,
            })?;
            let domain = url.domain().ok_or(Denial::InvalidPolicy)?;
            if !domain.eq_ignore_ascii_case(name) {
                return Err(Denial::InvalidPolicy);
            }
            host.clear();
            host.push_str(domain);
            hosts.push(host);
        }
        hosts.sort_unstable();
        if hosts
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a == b))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { limits, hosts })
    }

    fn allows(&self, host: &str) -> bool {
        self.hosts
            .binary_search_by(|name| name.as_str().cmp(host))
            .is_ok()
    }

    fn intersect(&self, mut live: Self) -> Result<Self, Denial> {
        live.hosts.retain(|host| self.allows(host));
        if live.hosts.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        let held = self.limits;
        let next = &mut live.limits;
        next.max_bytes = next.max_bytes.min(held.max_bytes);
        next.max_tags = next.max_tags.min(held.max_tags);
        next.max_depth = next.max_depth.min(held.max_depth);
        next.max_targets = next.max_targets.min(held.max_targets);
        next.allow_images &= held.allow_images;
        Ok(live)
    }
}

pub struct EmailHtmlMetaRefreshBanGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Floor,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

fn digest(binding: Binding) -> CtOutput<Sha256> {
    CtOutput::new(binding.sha256.into())
}

impl EmailHtmlMetaRefreshBanGuard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || digest(binding) == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::validate(binding.tenant_id, policy)?,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    fn require_binding(&self, other: Binding) -> Result<(), Denial> {
        if other.tenant_id != self.binding.tenant_id
            || other.message_id != self.binding.message_id
            || other.generation != self.binding.generation
            || digest(other) != digest(self.binding)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    /// Clockless trusted lifecycle evidence. Temporary review never clears
    /// or conceals a permanent stop.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        self.require_binding(live.binding)?;
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Use sealed principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Access::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.require_binding(request.binding)?;
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let candidate = Floor::validate(self.binding.tenant_id, policy)?;
        let floor = self.held_floor.intersect(candidate)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        // A valid tightening survives a rejected inspection. Invalid policy
        // or time cannot advance the clock or evict any receipt.
        self.held_floor = floor;
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if request.scan_id <= 0
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|&(id, _)| id == request.scan_id) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        if request.html.len() > self.held_floor.limits.max_bytes {
            return Err(Denial::Html(HtmlDenial::ByteLimit));
        }
        if CtOutput::new(Sha256::digest(request.html)) != digest(self.binding) {
            return Err(Denial::InvalidBinding);
        }
        screen(request.html, &self.held_floor)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// Security column of admin-identity's private PERM_CLASSES, checked for
// parity below. Shared permissions are valid only under the security class.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global: bool,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            global: !admin.global_permissions().is_empty(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn https(raw: &str) -> Result<Url, Denial> {
    // Shared validation covers raw authority (including empty userinfo),
    // percent-encoded UTF-8, ports, public names and IPs after to_canonical().
    targets::inspect_message(
        targets::DecodePolicy {
            max_qr_codes: 1,
            max_decoded_bytes: targets::MAX_PAYLOAD_BYTES,
            max_payload_bytes: targets::MAX_PAYLOAD_BYTES,
        },
        &[raw.as_bytes()],
    )
    .map_err(|reason| match reason {
        targets::Denial::AtCapacity => Denial::Capacity,
        _ => Denial::UnsafeTarget,
    })?;
    // reqwest re-exports url::Url. The HTTPS special-host parser uses
    // the same Host::parse_cow as url::Host::parse. Require a DNS domain
    // even for public literals, including legacy numeric IPv4 spellings.
    let url = Url::parse(raw).map_err(|_| Denial::UnsafeTarget)?;
    if url.scheme() != "https" || url.domain().is_none() {
        return Err(Denial::UnsafeTarget);
    }
    Ok(url)
}

const MALFORMED: Denial = Denial::Html(HtmlDenial::MalformedHtml);

const CONTAINERS: &[&str] = &[
    "html",
    "head",
    "title",
    "body",
    "main",
    "article",
    "section",
    "header",
    "footer",
    "div",
    "span",
    "p",
    "a",
    "map",
    "strong",
    "em",
    "b",
    "i",
    "u",
    "s",
    "small",
    "sub",
    "sup",
    "pre",
    "code",
    "blockquote",
    "center",
    "font",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "ul",
    "ol",
    "li",
    "dl",
    "dt",
    "dd",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    "colgroup",
    "caption",
];
const PASSIVE_ATTRIBUTES: &[&str] = &[
    "content",
    "name",
    "id",
    "class",
    "title",
    "alt",
    "lang",
    "dir",
    "role",
    "aria-label",
    "aria-hidden",
    "rel",
    "target",
    "type",
    "width",
    "height",
    "align",
    "valign",
    "color",
    "bgcolor",
    "face",
    "size",
    "border",
    "cellpadding",
    "cellspacing",
    "colspan",
    "rowspan",
];

fn screen(bytes: &[u8], floor: &Floor) -> Result<(), Denial> {
    let limits = floor.limits;
    // Validate the complete token stream before walking raw delimiters.
    // The redirect scanner decodes references and rejects active schemes.
    html::inspect(
        bytes,
        html::Limits {
            max_bytes: limits.max_bytes,
            max_tags: limits.max_tags,
        },
    )
    .map_err(Denial::Html)?;
    // The mail profile additionally rejects ALL base elements, forms and
    // controls, including layout references and invisibles inside comments.
    forms::inspect(
        bytes,
        forms::Limits {
            max_bytes: limits.max_bytes,
            max_elements: limits.max_tags,
        },
    )
    .map_err(|reason| match reason {
        forms::Denial::Capacity => Denial::Capacity,
        forms::Denial::Obfuscation => Denial::Html(HtmlDenial::Obfuscation),
        _ => Denial::UnsupportedMarkup,
    })?;

    let mut rest =
        std::str::from_utf8(bytes).map_err(|_| Denial::Html(HtmlDenial::InvalidEncoding))?;
    let mut open: Vec<&str> = Vec::new();
    open.try_reserve(limits.max_depth)
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = limits.max_targets;
    while let Some((_, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(MALFORMED)?.1;
        } else if let Some(doctype) = tag.strip_prefix('!') {
            rest = doctype.split_once('>').ok_or(MALFORMED)?.1;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = token(end)?;
            if !open
                .pop()
                .is_some_and(|start| start.eq_ignore_ascii_case(name))
            {
                return Err(MALFORMED);
            }
            rest = tail.trim_ascii_start().strip_prefix('>').ok_or(MALFORMED)?;
        } else {
            let (name, tail) = token(tag)?;
            let void = one_of(name, &["meta", "br", "hr", "wbr", "col", "img", "area"]);
            if name.eq_ignore_ascii_case("img") && !limits.allow_images {
                return Err(Denial::UnsupportedMarkup);
            }
            if !void {
                // Keep alternate tokenizer modes, foreign content, scripts,
                // embedded documents and CSS outside the accepted profile.
                if !one_of(name, CONTAINERS) {
                    return Err(Denial::UnsupportedMarkup);
                }
                if open.len() >= limits.max_depth {
                    return Err(Denial::DepthLimit);
                }
                open.push(name);
            }
            rest = attributes(tail, void, floor, &mut remaining)?;
        }
    }
    if !open.is_empty() {
        return Err(MALFORMED);
    }
    Ok(())
}

fn one_of(name: &str, allowed: &[&str]) -> bool {
    allowed.iter().any(|item| name.eq_ignore_ascii_case(item))
}

fn token(input: &str) -> Result<(&str, &str), Denial> {
    input
        .find([' ', '=', '/', '>'])
        .and_then(|end| input.split_at_checked(end))
        .filter(|(name, _)| !name.is_empty())
        .ok_or(MALFORMED)
}

fn attributes<'a>(
    mut rest: &'a str,
    void: bool,
    floor: &Floor,
    remaining: &mut usize,
) -> Result<&'a str, Denial> {
    loop {
        let next = rest.trim_ascii_start();
        if let Some(tail) = next.strip_prefix('>') {
            return Ok(tail);
        }
        if let Some(tail) = next.strip_prefix("/>") {
            return if void { Ok(tail) } else { Err(MALFORMED) };
        }
        let (key, tail) = token(next)?;
        let target = one_of(key, &["href", "src", "cite", "longdesc", "background"]);
        // Never treat a decoded quote or '>' as an attribute boundary.
        let value = tail
            .trim_ascii_start()
            .strip_prefix('=')
            .ok_or(MALFORMED)?
            .trim_ascii_start();
        let (raw, tail) = match value.chars().next() {
            Some(q @ ('\'' | '"')) => value
                .strip_prefix(q)
                .and_then(|v| v.split_once(q))
                .ok_or(MALFORMED)?,
            _ => value
                .find([' ', '>'])
                .and_then(|i| value.split_at_checked(i))
                .ok_or(MALFORMED)?,
        };
        if target {
            *remaining = remaining.checked_sub(1).ok_or(Denial::TargetLimit)?;
            if key.eq_ignore_ascii_case("background") && !floor.limits.allow_images {
                return Err(Denial::UnsupportedMarkup);
            }
            check_target(raw, floor)?;
        } else if key.eq_ignore_ascii_case("http-equiv") {
            // Unknown directives (including legacy redirect extensions)
            // must not pass just because they differ from "refresh".
            if !raw.eq_ignore_ascii_case("content-type") {
                return Err(Denial::UnsupportedMarkup);
            }
        } else if key.eq_ignore_ascii_case("charset") {
            if !raw.eq_ignore_ascii_case("utf-8") {
                return Err(Denial::UnsupportedMarkup);
            }
        } else if !one_of(key, PASSIVE_ATTRIBUTES) {
            return Err(Denial::UnsupportedMarkup);
        }
        rest = tail;
    }
}

fn check_target(raw: &str, floor: &Floor) -> Result<(), Denial> {
    if raw.len() > targets::MAX_PAYLOAD_BYTES {
        return Err(Denial::UnsafeTarget);
    }
    // Only escaped ampersands are supported in URL attributes. Never
    // validate an authority that a later entity expansion could change.
    let mut decoded = String::new();
    decoded
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    let mut parts = raw.split('&');
    decoded.push_str(parts.next().ok_or(Denial::UnsafeTarget)?);
    for part in parts {
        let tail = part
            .strip_prefix("amp;")
            .or_else(|| part.strip_prefix("AMP;"))
            .ok_or(Denial::UnsafeTarget)?;
        decoded.push('&');
        decoded.push_str(tail);
    }
    let url = https(&decoded)?;
    if !url.domain().is_some_and(|host| floor.allows(host)) {
        return Err(Denial::UnsafeTarget);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_tags: MAX_TAGS,
        max_depth: MAX_DEPTH,
        max_targets: MAX_TARGETS,
        allow_images: true,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        limits: LIMITS,
        allowed_hosts: &["img.example.com", "example.com"],
    };
    const STRICT: Policy<'static> = Policy {
        allowed_hosts: &["EXAMPLE.COM"],
        limits: Limits {
            max_bytes: 96,
            max_tags: 4,
            max_depth: 1,
            max_targets: 1,
            allow_images: false,
        },
        ..POLICY
    };

    fn fixture(bytes: &[u8]) -> (EmailHtmlMetaRefreshBanGuard, Live<'static>, Request<'_>) {
        let binding = Binding {
            tenant_id: 7,
            message_id: 9,
            generation: Generation(31),
            sha256: Sha256::digest(bytes).into(),
        };
        let guard = EmailHtmlMetaRefreshBanGuard::new(binding, POLICY).unwrap();
        let live = Live {
            binding,
            state: State::Active,
            policy: Some(POLICY),
        };
        let request = Request {
            binding,
            scan_id: 1,
            expires_at: 100,
            html: bytes,
        };
        (guard, live, request)
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn inspect(input: &str) -> Result<(), Denial> {
        let (mut guard, live, request) = fixture(input.as_bytes());
        guard.check(&live, request, 0, allow)
    }

    #[test]
    fn static_mail_with_exact_https_hosts_passes() {
        assert_eq!(
            inspect(concat!(
                "<!DOCTYPE html><!-- hello --><html><head><meta charset=utf-8>",
                "<meta http-equiv='Content-Type' content='text/html; charset=utf-8'>",
                "<title>Refresh</title></head><body><p title='2 > 1 &quot;'>",
                "<A HREF = 'HTTPS://EXAMPLE.com:443/a%20b?one=1&amp;two=2'>",
                "&#x4e2d;</a><img src=https://img.example.com/icon /></p></body></html>"
            )),
            Ok(())
        );
    }

    #[test]
    fn directives_and_active_content_fail_even_after_quoted_delimiters() {
        for input in [
            "<meta http-equiv=refresh>",
            "<MeTa content='999;url=https://example.com' HTTP-EQUIV = ' Refresh '/>",
            "<meta title='>&quot;' http-equiv=other http-equiv='r&#101;f&#x72;esh'>",
            "<meta http-equiv='r e f r e s h'>",
            "<meta http-equiv=refresh/>",
        ] {
            assert_eq!(inspect(input), Err(Denial::Html(HtmlDenial::MetaRefresh)));
        }
        for input in [
            "<base>",
            "<meta http-equiv=location content='http://example.com'>",
            "<meta charset=utf-7>",
            "<BASE target='_blank'>",
            "<base href='https://example.com'>",
            "<x:base href='/'>",
            "<div xml:base='/'></div>",
            "<meta http-equiv='re&amp;#102;resh'>",
            "<me<!-- -->ta http-equiv=refresh>",
            "<!--><meta http-equiv=refresh>-->",
            "&lt;meta http-equiv=refresh&gt;",
            "<a href='jAvAsCrIpT:alert(1)'>x</a>",
            "<img src='d&#97;ta&colon;text/html,body'>",
            "<img srcset='https://example.com 1x, data:x 2x'>",
            "<p style='background:url(http://example.com)'></p>",
            "<script>location.replace('/')</script>",
            "<body onload='redirect()'></body>",
            "<iframe srcdoc='x'></iframe>",
            "<svg><set attributeName=href></set></svg>",
            "<form action='https://example.com/'></form>",
            "<a ping='http://example.com'>go</a>",
            "<link rel=preload href='http://example.com'>",
        ] {
            assert!(inspect(input).is_err());
        }
    }

    #[test]
    fn unsafe_or_ambiguous_targets_never_echo_private_input() {
        for target in [
            "//example.com",
            "/path",
            "http://example.com",
            "cid:part",
            "https://example.com.evil.com",
            "https://sub.example.com",
            "https://example.com.",
            "https://example.com:8443",
            "https://@example.com",
            "https://sender@example.com",
            "https://example.com@evil.com",
            "https://example.com\\@evil.com",
            "https://%65xample.com",
            "https://example.com&#64;evil.com",
            "https://2130706433",
            "https://0x7f.0.0.1",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:1.1.1.1]",
            "https://1.1.1.1",
            "https://example.com/%0C",
            "https://example.com/%E2%80%AE",
            "https://example.com/%EF%B8%8F",
            "https://example.com/%E3%85%A4",
            "https://example.com/%F3%A0%84%80",
        ] {
            let body = format!("<a title='>' href='{target}'>private body</a>");
            assert_eq!(format!("{:?}", inspect(&body)), "Err(UnsafeTarget)");
        }
        for input in [
            "<a href='https://example.com' HREF='http://example.com'></a>",
            "<table background='http://example.com'></table>",
            "<img src='http://example.com'>",
            "<blockquote cite='http://example.com'></blockquote>",
        ] {
            assert_eq!(inspect(input), Err(Denial::UnsafeTarget));
        }
        let long = "a".repeat(targets::MAX_PAYLOAD_BYTES);
        assert_eq!(
            inspect(&format!("<a href='https://example.com/{long}'></a>")),
            Err(Denial::UnsafeTarget)
        );
    }

    #[test]
    fn rejects_raw_and_referenced_controls_and_invisibles() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{2028}', '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert!(inspect(&format!("a{c}b")).is_err());
            assert!(inspect(&format!("a&#{};b", u32::from(c))).is_err());
            assert!(inspect(&format!("<!--&#x{:x};-->", u32::from(c))).is_err());
        }
        for input in [
            "&Tab;",
            "&NewLine;",
            "&#x000c",
            "&#13",
            "&nbsp;",
            "&#4294967296;",
        ] {
            assert!(inspect(input).is_err());
        }
    }

    #[test]
    fn malformed_or_incomplete_input_fails_and_budgets_are_inclusive() {
        for input in [
            "",
            " ",
            "<",
            "<div/>",
            "<p>",
            "</b>",
            "<b></p>",
            "<a href='>",
        ] {
            assert!(inspect(input).is_err());
        }
        let (mut guard, live, req) = fixture(b"\xff");
        assert_eq!(
            guard.check(&live, req, 0, allow),
            Err(Denial::Html(HtmlDenial::InvalidEncoding))
        );
        let bytes = b"<a href='https://example.com'>ok</a>";
        let (mut guard, live, req) = fixture(bytes);
        let limits = Limits {
            max_bytes: bytes.len(),
            max_tags: 2,
            ..STRICT.limits
        };
        let exact = Live {
            policy: Some(Policy { limits, ..STRICT }),
            ..live
        };
        assert_eq!(guard.check(&exact, req, 0, allow), Ok(()));
    }

    #[test]
    fn binding_precedes_all_observations_and_disclosures() {
        let (mut guard, live, req) = fixture(b"body");
        let key = req.binding;
        let stop = Live {
            state: State::Stopped(Terminal::Quarantined),
            ..live
        };
        for binding in [
            Binding {
                tenant_id: 0,
                ..key
            },
            Binding {
                message_id: -1,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                sha256: [0; 32],
                ..key
            },
        ] {
            assert_eq!(
                EmailHtmlMetaRefreshBanGuard::new(binding, POLICY).err(),
                Some(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            guard.check(
                &live,
                Request {
                    html: b"changed",
                    ..req
                },
                0,
                allow
            ),
            Err(Denial::InvalidBinding)
        );
        assert!(guard.receipts.is_empty());
        for latched in [false, true] {
            if latched {
                assert_eq!(
                    guard.observe(&stop),
                    Err(Denial::Stopped(Terminal::Quarantined))
                );
            }
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..key
                },
                Binding {
                    message_id: 10,
                    ..key
                },
                Binding {
                    generation: Generation(32),
                    ..key
                },
                Binding {
                    sha256: [1; 32],
                    ..key
                },
            ] {
                for state in [
                    stop.state,
                    State::Quarantined,
                    State::Stopped(Terminal::LegalHold),
                ] {
                    let snapshot = Live { state, ..live };
                    assert_eq!(
                        guard.check(
                            &snapshot,
                            Request { binding, ..req },
                            -1,
                            |_| unreachable!()
                        ),
                        Err(Denial::InvalidBinding)
                    );
                    assert_eq!(
                        guard.observe(&Live {
                            binding,
                            ..snapshot
                        }),
                        Err(Denial::InvalidBinding)
                    );
                }
                assert_eq!(guard.terminal, latched.then_some(Terminal::Quarantined));
            }
        }
    }

    #[test]
    fn clockless_stops_escalate_without_policy_or_authorization() {
        use Terminal::*;
        let (mut guard, live, req) = fixture(b"body");
        for reason in [
            Disabled,
            Revoked,
            Quarantined,
            Compromised,
            Locked,
            Immutable,
            LegalHold,
        ] {
            let stop = Live {
                state: State::Stopped(reason),
                policy: None,
                ..live
            };
            let expected = Err(Denial::Stopped(reason));
            assert_eq!(
                guard.check(&stop, req, i64::MAX, |_| unreachable!()),
                expected
            );
            assert_eq!(guard.observe(&live), expected);
            if reason >= Quarantined {
                assert_eq!(
                    guard.observe(&Live {
                        state: State::Stopped(Revoked),
                        ..live
                    }),
                    expected
                );
            }
        }
        assert_eq!(guard.last_now, None);
    }

    #[test]
    fn authorization_precedes_temporary_review_policy_clock_inventory_and_replay() {
        let (mut guard, live, req) = fixture(b"body");
        let review = Live {
            state: State::Quarantined,
            policy: Some(STRICT),
            ..live
        };
        assert_eq!(guard.observe(&review), Ok(()));
        for snapshot in [
            review,
            Live {
                policy: None,
                ..live
            },
            live,
        ] {
            let invalid = Request {
                scan_id: 0,
                html: b"\xff",
                ..req
            };
            assert_eq!(
                guard.check(&snapshot, invalid, i64::MAX, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.last_now, None);
        assert_eq!(guard.held_floor.limits, LIMITS);
        assert_eq!(
            guard.check(&review, req, 0, allow),
            Err(Denial::Quarantined)
        );
        assert_eq!(guard.check(&live, req, 0, allow), Ok(()));
        assert_eq!(
            guard.check(&live, req, 1, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.last_now, Some(0));
    }

    #[test]
    fn stale_looser_policy_never_restores_any_limit_image_flag_or_host() {
        for (input, denial) in [
            ("<img src='https://example.com'>", Denial::UnsupportedMarkup),
            (
                "<a href='https://img.example.com'></a>",
                Denial::UnsafeTarget,
            ),
            (
                "<a href='https://example.com' href='https://example.com'></a>",
                Denial::TargetLimit,
            ),
            ("<p><b></b></p>", Denial::DepthLimit),
            ("<br><br><br><br><br>", Denial::Html(HtmlDenial::TagLimit)),
            ("x".repeat(97).as_str(), Denial::Html(HtmlDenial::ByteLimit)),
        ] {
            let (mut guard, live, req) = fixture(input.as_bytes());
            let tightened = Live {
                policy: Some(STRICT),
                ..live
            };
            for snapshot in [tightened, live] {
                assert_eq!(guard.check(&snapshot, req, 1, allow), Err(denial));
                assert_eq!(guard.held_floor.limits, STRICT.limits);
                assert_eq!(guard.held_floor.hosts, ["example.com"]);
                assert!(guard.receipts.is_empty());
            }
        }
    }

    #[test]
    fn disjoint_valid_allowlist_is_atomic_even_at_receipt_expiry() {
        let (mut guard, live, req) = fixture(b"body");
        let tightened = Live {
            policy: Some(STRICT),
            ..live
        };
        assert_eq!(guard.check(&tightened, req, 1, allow), Ok(()));
        let disjoint = Policy {
            allowed_hosts: &["img.example.com"],
            limits: Limits {
                max_bytes: 1,
                ..LIMITS
            },
            ..POLICY
        };
        assert!(Floor::validate(7, disjoint).is_ok());
        for state in [State::Active, State::Quarantined] {
            let other = Live {
                state,
                policy: Some(disjoint),
                ..live
            };
            assert_eq!(
                guard.check(&other, req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.held_floor.limits, STRICT.limits);
            assert_eq!(guard.held_floor.hosts, ["example.com"]);
            assert_eq!(guard.last_now, Some(1));
            assert_eq!(guard.receipts, [(1, 100)]);
        }
        assert_eq!(guard.check(&live, req, 2, allow), Err(Denial::Replay));
        assert_eq!(
            guard.check(&live, Request { scan_id: 2, ..req }, 2, allow),
            Ok(())
        );
    }

    #[test]
    fn invalid_snapshots_cannot_tighten_or_poison_the_clock() {
        let (mut guard, live, req) = fixture(b"body");
        assert_eq!(guard.check(&live, req, 1, allow), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECONDS, i64::MAX] {
            let strict = Live {
                policy: Some(STRICT),
                ..live
            };
            assert_eq!(
                guard.check(&strict, req, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..STRICT
            }),
            Some(Policy {
                allowed_hosts: &[],
                ..STRICT
            }),
            Some(Policy {
                allowed_hosts: &["example.com", "EXAMPLE.COM"],
                ..STRICT
            }),
            Some(Policy {
                allowed_hosts: &["example.com"; MAX_HOSTS + 1],
                ..STRICT
            }),
        ] {
            assert_eq!(
                guard.check(&Live { policy, ..live }, req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for host in [
            "",
            "*.example.com",
            "localhost",
            "https://example.com",
            "example.com.",
            "example.com:443",
            "0x7f.1",
            "1.1.1.1",
            "[::1]",
            "a..com",
            "bad\u{115f}.com",
        ] {
            let policy = Policy {
                allowed_hosts: &["example.com", host],
                ..STRICT
            };
            assert_eq!(
                EmailHtmlMetaRefreshBanGuard::new(req.binding, policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for n in [0, usize::MAX] {
            for limits in [
                Limits {
                    max_bytes: n,
                    ..STRICT.limits
                },
                Limits {
                    max_tags: n,
                    ..STRICT.limits
                },
                Limits {
                    max_depth: n,
                    ..STRICT.limits
                },
                Limits {
                    max_targets: n,
                    ..STRICT.limits
                },
            ] {
                let policy = Some(Policy { limits, ..STRICT });
                assert_eq!(
                    guard.check(&Live { policy, ..live }, req, 100, allow),
                    Err(Denial::InvalidPolicy)
                );
            }
        }
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.held_floor.limits, LIMITS);
        assert_eq!(guard.held_floor.hosts.len(), 2);
        assert_eq!(guard.receipts, [(1, 100)]);
    }

    #[test]
    fn replay_is_local_bounded_and_reclaimed_at_exclusive_expiry() {
        let (mut guard, live, req) = fixture(b"body");
        for invalid in [
            Request { scan_id: 0, ..req },
            Request {
                expires_at: i64::MAX,
                ..req
            },
            Request {
                expires_at: 0,
                ..req
            },
        ] {
            assert_eq!(
                guard.check(&live, invalid, 0, allow),
                Err(Denial::InvalidScan)
            );
        }
        for n in 1..=MAX_RECEIPTS {
            let request = Request {
                scan_id: i64::try_from(n).unwrap(),
                ..req
            };
            assert_eq!(guard.check(&live, request, 0, allow), Ok(()));
        }
        let (mut other, snapshot, request) = fixture(b"other");
        assert_eq!(other.check(&snapshot, request, 0, allow), Ok(()));
        assert_eq!(guard.check(&live, req, 99, allow), Err(Denial::Replay));
        let next = Request {
            scan_id: 1000,
            expires_at: 110,
            ..req
        };
        assert_eq!(guard.check(&live, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            guard.check(&live, req, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(guard.check(&live, next, 100, allow), Ok(()));
        assert_eq!(guard.receipts, [(1000, 110)]);
        assert_eq!(
            guard.check(&live, req, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn security_projection_matches_the_issuer_including_shared_permissions() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, rest) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = rest.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn only_direct_same_tenant_single_role_security_admission_passes() {
        let actor = ActorId::new(4).unwrap();
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mail.security".to_owned()]);
        let base = Access {
            user: (actor, Generation(2)),
            admin: (actor, Generation(2)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
            global: false,
        };
        let (mut guard, live, request) = fixture(b"ok");
        assert_ne!(request.binding.generation, base.user.1);
        assert_eq!(
            guard.check(&live, request, 0, |tenant| base.authorize(tenant)),
            Ok(())
        );
        let all = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..base
            }
            .authorize(7),
            Ok(())
        );
        for invalid in [
            Access {
                guest: true,
                ..base
            },
            Access {
                impersonated: true,
                ..base
            },
            Access {
                agent: true,
                ..base
            },
            Access {
                domain: None,
                ..base
            },
            Access {
                domain: Some(8),
                ..base
            },
            Access {
                admin_scope: None,
                ..base
            },
            Access {
                admin_scope: Some(8),
                ..base
            },
            Access { roles: 0, ..base },
            Access { roles: 2, ..base },
            Access {
                global: true,
                ..base
            },
            Access {
                unconfined: false,
                ..base
            },
            Access {
                classes: None,
                ..base
            },
            Access {
                admin: (actor, Generation(1)),
                ..base
            },
            Access {
                admin: (ActorId::new(5).unwrap(), Generation(2)),
                ..base
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..base
            },
        ] {
            assert_eq!(invalid.authorize(7), Err(Denial::Forbidden));
        }
        for class in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                Access {
                    classes: Some(&class),
                    ..base
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
        for extra in ["users.impersonate", "audit.read", "mail.*", "unknown"] {
            let mixed = BTreeSet::from(["mail.security".into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &mixed,
                    ..base
                }
                .authorize(7),
                Err(Denial::Forbidden)
            );
        }
        let missing = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            Access {
                permissions: &missing,
                ..base
            }
            .authorize(7),
            Err(Denial::Forbidden)
        );
    }
}
