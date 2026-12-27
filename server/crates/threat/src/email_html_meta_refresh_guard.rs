//! Offline screening of one complete transfer-decoded UTF-8 HTML email part.
//! Bind the original bytes before expanding references. Serialize inspections
//! and trusted observations on one guard per immutable binding. The caller
//! owns durable stops, policy floors and cross-process replay protection.
//!
//! Require a single tenant-scoped mail security role. Mail must have balanced
//! tags, no controls (including line breaks), and only explicit public HTTPS
//! or CID targets selected by policy. Static CSS may use media queries.
//! Unsupported or ambiguous markup fails closed.
//!
//! Withhold incomplete input and every denial. A pass neither releases a
//! quarantine nor replaces sanitization. No link is resolved or fetched.
#![forbid(unsafe_code)]

pub use crate::html_meta_refresh_guard::{Denial as HtmlDenial, MAX_BYTES, MAX_TAGS};
pub use crate::html_smuggling_guard::MAX_DEPTH;
use crate::{html_meta_refresh_guard as redirects, qr_phish_redirect_guard as targets};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;
pub const HTTPS: u8 = 1;
pub const CID: u8 = 2;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
    /// Server-computed SHA-256 of the complete decoded HTML part.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

/// Declaration order defines permanent stop precedence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Stopped(Terminal),
}

/// Inclusive limits. Every tag, comment and doctype costs one tag.
/// Depth counts simultaneously open non-void elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_tags: usize,
    pub max_depth: usize,
    /// Nonempty subset of HTTPS | CID for explicit link and resource targets.
    pub allowed_schemes: u8,
    /// Permit static styles only. Active CSS is always denied.
    pub allow_styles: bool,
}

impl Limits {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_TAGS).contains(&self.max_tags)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || self.allowed_schemes == 0
            || self.allowed_schemes & !(HTTPS | CID) != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_tags: self.max_tags.min(live.max_tags),
            max_depth: self.max_depth.min(live.max_depth),
            allowed_schemes: self.allowed_schemes & live.allowed_schemes,
            allow_styles: self.allow_styles && live.allow_styles,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Known stops are authoritative even if policy lookup failed.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued scan identifier and its immutable exclusive expiry.
    pub scan_id: i64,
    pub expires_at: i64,
    pub html: &'a [u8],
}

/// Fixed internal reasons only. Never forward input or parser diagnostics.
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
    DepthLimit,
    ActiveContent,
    UnsafeStyle,
    UnsafeTarget,
}

pub struct EmailHtmlMetaRefreshGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailHtmlMetaRefreshGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor.validate()?,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Clockless trusted lifecycle evidence. Only authorized inspections
    /// disclose reversible quarantine.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        self.terminal.map_or(Ok(()), |r| Err(Denial::Stopped(r)))
    }

    /// Supply sealed principals from the same live admission and UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        let policy = live
            .policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.tighten(policy.limits)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }

        // Commit only a validated, nonempty intersection and a valid clock.
        // Even quarantine or a rejected scan must retain a valid tightening.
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
        if request.html.len() > floor.max_bytes {
            return Err(Denial::Html(HtmlDenial::ByteLimit));
        }
        if CtOutput::new(Sha256::digest(request.html)) != self.binding.digest() {
            return Err(Denial::InvalidBinding);
        }
        screen(request.html, floor)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// Security projection of admin-identity's private PERM_CLASSES, including
// shared permissions. The parity test guards against policy drift.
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

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&["mail.security"]),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Tenant-only: scope, object reach and permission must come from one role.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

const MALFORMED: Denial = Denial::Html(HtmlDenial::MalformedHtml);
const OBFUSCATED: Denial = Denial::Html(HtmlDenial::Obfuscation);

fn screen(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    // Use the shared tokenizer for byte/tag limits, quoted attributes,
    // reference expansion, invisibles, refresh, base and active URI schemes.
    redirects::inspect(
        bytes,
        redirects::Limits {
            max_bytes: limits.max_bytes,
            max_tags: limits.max_tags,
        },
    )
    .map_err(Denial::Html)?;
    let mut rest =
        std::str::from_utf8(bytes).map_err(|_| Denial::Html(HtmlDenial::InvalidEncoding))?;
    // The shared profile permits ASCII layout whitespace. Mail rejects even
    // those controls, including references in text and directives.
    if rest.chars().any(char::is_control) || rest.split('&').skip(1).any(layout_reference) {
        return Err(OBFUSCATED);
    }

    // Enforce the stricter mail subset on the original delimiters. Never
    // allow an expanded quote or '>' to change the nesting or attribute list.
    let mut open: Vec<&str> = Vec::new();
    open.try_reserve(limits.max_depth)
        .map_err(|_| Denial::Capacity)?;
    let mut scratch = String::new();
    scratch
        .try_reserve(rest.len())
        .map_err(|_| Denial::Capacity)?;
    while let Some((text, tag)) = rest.split_once('<') {
        if let Some(name) = open.last().filter(|name| one_of(name, &["style", "title"])) {
            // In RAWTEXT and RCDATA even a comment opener is text.
            if !tag.starts_with('/') {
                return Err(OBFUSCATED);
            }
            if name.eq_ignore_ascii_case("style") {
                check_style(text, limits, &mut scratch)?;
            }
        }
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(MALFORMED)?;
            // The shared scanner intentionally skips comment contents.
            if body.contains('&') {
                return Err(OBFUSCATED);
            }
            rest = tail;
        } else if let Some(doctype) = tag.strip_prefix('!') {
            rest = doctype.split_once('>').ok_or(MALFORMED)?.1;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = name_token(end)?;
            if !open
                .pop()
                .is_some_and(|start| start.eq_ignore_ascii_case(name))
            {
                return Err(MALFORMED);
            }
            rest = tail.trim_ascii_start().strip_prefix('>').ok_or(MALFORMED)?;
        } else {
            let (name, tail) = name_token(tag)?;
            // Exclude foreign content, alternative tokenizer modes, script
            // bodies and external stylesheets from the supported subset.
            if name.contains(':')
                || one_of(
                    name,
                    &[
                        "script",
                        "svg",
                        "math",
                        "iframe",
                        "frame",
                        "object",
                        "embed",
                        "link",
                        "xmp",
                        "noembed",
                        "noframes",
                        "noscript",
                        "plaintext",
                        "textarea",
                    ],
                )
            {
                return Err(Denial::ActiveContent);
            }
            let void = one_of(
                name,
                &[
                    "area", "base", "br", "col", "hr", "img", "input", "meta", "param", "source",
                    "track", "wbr",
                ],
            );
            if !void {
                if open.len() >= limits.max_depth {
                    return Err(Denial::DepthLimit);
                }
                open.push(name);
            }
            rest = attributes(tail, void, limits, &mut scratch)?;
        }
    }
    if !open.is_empty() {
        return Err(MALFORMED);
    }
    Ok(())
}

fn layout_reference(input: &str) -> bool {
    let Some(number) = input.strip_prefix('#') else {
        return input.starts_with("Tab;") || input.starts_with("NewLine;");
    };
    let (digits, radix) = number
        .strip_prefix(['x', 'X'])
        .map_or((number, 10), |hex| (hex, 16));
    let count = digits.chars().take_while(|c| c.is_digit(radix)).count();
    digits
        .get(..count)
        .and_then(|s| u32::from_str_radix(s, radix).ok())
        .is_some_and(|v| matches!(v, 9 | 10 | 13))
}

fn one_of(value: &str, names: &[&str]) -> bool {
    names.iter().any(|s| value.eq_ignore_ascii_case(s))
}

// Names and attribute syntax already passed redirects::inspect.
fn name_token(input: &str) -> Result<(&str, &str), Denial> {
    let end = input.find([' ', '=', '/', '>']).ok_or(MALFORMED)?;
    input
        .split_at_checked(end)
        .filter(|(name, _)| !name.is_empty())
        .ok_or(MALFORMED)
}

fn attributes<'a>(
    mut rest: &'a str,
    void: bool,
    limits: Limits,
    scratch: &mut String,
) -> Result<&'a str, Denial> {
    loop {
        let next = rest.trim_ascii_start();
        if let Some(tail) = next.strip_prefix('>') {
            return Ok(tail);
        }
        if let Some(tail) = next.strip_prefix("/>") {
            // A slash does not close a non-void element in HTML.
            return if void { Ok(tail) } else { Err(MALFORMED) };
        }
        let (name, tail) = name_token(next)?;
        if name.contains(':')
            || name.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("on"))
            || one_of(
                name,
                &[
                    "srcdoc",
                    "srcset",
                    "imagesrcset",
                    "ping",
                    "dynsrc",
                    "lowsrc",
                ],
            )
        {
            return Err(Denial::ActiveContent);
        }
        let Some(input) = tail.trim_ascii_start().strip_prefix('=') else {
            rest = tail;
            continue;
        };
        let input = input.trim_ascii_start();
        let (value, tail) = match input.chars().next() {
            Some(q @ ('\'' | '"')) => input
                .strip_prefix(q)
                .and_then(|s| s.split_once(q))
                .ok_or(MALFORMED)?,
            _ => input
                .find([' ', '>'])
                .and_then(|i| input.split_at_checked(i))
                .ok_or(MALFORMED)?,
        };
        if name.eq_ignore_ascii_case("style") {
            check_style(value, limits, scratch)?;
        } else if one_of(
            name,
            &[
                "href",
                "src",
                "background",
                "poster",
                "action",
                "formaction",
                "cite",
                "longdesc",
            ],
        ) {
            check_target(value, limits, scratch)?;
        }
        rest = tail;
    }
}

fn check_style(raw: &str, limits: Limits, scratch: &mut String) -> Result<(), Denial> {
    // No CSS escapes, references, comments or resource loading in static
    // styles. This also closes split-keyword and alternate decoding paths.
    if !limits.allow_styles || raw.contains(['\\', '&']) || raw.contains("/*") {
        return Err(Denial::UnsafeStyle);
    }
    // Only @media is supported. In particular, reject @import even when
    // its target is a quoted string with no url() function.
    for rule in raw.split('@').skip(1) {
        let (keyword, tail) = rule.split_at_checked(5).ok_or(Denial::UnsafeStyle)?;
        if !keyword.eq_ignore_ascii_case("media") || !tail.starts_with([' ', '(']) {
            return Err(Denial::UnsafeStyle);
        }
    }
    scratch.clear();
    for c in raw.chars().filter(|&c| c != ' ') {
        scratch.push(c.to_ascii_lowercase());
    }
    if [
        "expression(",
        "url(",
        "src(",
        "image(",
        "image-set(",
        "behavior:",
        "-moz-binding:",
    ]
    .iter()
    .any(|s| scratch.contains(s))
    {
        return Err(Denial::UnsafeStyle);
    }
    Ok(())
}

fn check_target(raw: &str, limits: Limits, scratch: &mut String) -> Result<(), Denial> {
    if raw.len() > targets::MAX_PAYLOAD_BYTES {
        return Err(Denial::UnsafeTarget);
    }
    let (scheme, rest) = raw.split_once(':').ok_or(Denial::UnsafeTarget)?;
    if scheme.eq_ignore_ascii_case("cid")
        && limits.allowed_schemes & CID != 0
        && !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b'+'))
    {
        return Ok(());
    }
    if !scheme.eq_ignore_ascii_case("https") || limits.allowed_schemes & HTTPS == 0 {
        return Err(Denial::UnsafeTarget);
    }
    // Accept only the literal HTTPS spelling with escaped query separators.
    // Do not let the browser expand references after authority validation.
    scratch.clear();
    let mut parts = raw.split('&');
    scratch.push_str(parts.next().ok_or(Denial::UnsafeTarget)?);
    for part in parts {
        let tail = part
            .strip_prefix("amp;")
            .or_else(|| part.strip_prefix("AMP;"))
            .ok_or(Denial::UnsafeTarget)?;
        scratch.push('&');
        scratch.push_str(tail);
    }
    // Shared HTTP parser uses url::Host::parse semantics through reqwest,
    // classifies IPs after to_canonical() and checks escaped UTF-8.
    targets::inspect_message(
        targets::DecodePolicy {
            max_qr_codes: 1,
            max_payload_bytes: targets::MAX_PAYLOAD_BYTES,
            max_decoded_bytes: targets::MAX_PAYLOAD_BYTES,
        },
        &[scratch.as_bytes()],
    )
    .map_err(|reason| match reason {
        targets::Denial::AtCapacity => Denial::Capacity,
        _ => Denial::UnsafeTarget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_tags: MAX_TAGS,
        max_depth: MAX_DEPTH,
        allowed_schemes: HTTPS | CID,
        allow_styles: true,
    };

    fn fixture(html: &[u8]) -> (EmailHtmlMetaRefreshGuard, Live, Request<'_>) {
        let binding = Binding {
            tenant_id: 7,
            message_id: 9,
            generation: Generation(1),
            sha256: Sha256::digest(html).into(),
        };
        let guard = EmailHtmlMetaRefreshGuard::new(binding, LIMITS).unwrap();
        let live = Live {
            binding,
            state: State::Active,
            policy: Some(Policy {
                tenant_id: 7,
                limits: LIMITS,
            }),
        };
        let request = Request {
            binding,
            scan_id: 1,
            expires_at: 100,
            html,
        };
        (guard, live, request)
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn inspect(html: &str) -> Result<(), Denial> {
        let (mut guard, live, request) = fixture(html.as_bytes());
        guard.check(&live, request, 0, allow)
    }

    #[test]
    fn static_mail_and_quoted_delimiters_pass() {
        assert_eq!(
            inspect(concat!(
                "<!DOCTYPE html><!-- greeting --><html><head>",
                "<meta charset=utf-8><meta http-equiv='Content-Type' content='text/html'>",
                "<base target='_blank'><title>Report</title>",
                "<style>@media screen {p {color: blue}}</style></head><body>",
                "<p title='2 > 1 &amp; 3 &quot; 4' style='color: red'>Metadata: &#x4e2d;</P>",
                "<a href='HTTPS://example.com/?a=1&amp;b=2'>Refresh</a>",
                "<img src='cid:logo@example.com' /><br></body></html>"
            )),
            Ok(())
        );
    }

    #[test]
    fn blocks_refresh_base_and_script_redirects_even_after_quoted_delimiters() {
        for html in [
            "<meta http-equiv=refresh>",
            "<meta http-equiv=refresh/>",
            "<MeTa content='600;url=/next' HTTP-EQUIV = ' ReFrEsH ' />",
            "<meta title='>&quot;' http-equiv='r&#101;f&#x72;esh'>",
            "<meta http-equiv=other HTTP-EQUIV='r e f r e s h'>",
        ] {
            assert_eq!(inspect(html), Err(Denial::Html(HtmlDenial::MetaRefresh)));
        }
        for html in [
            "<base href>",
            "<BASE target=x HREF=''>",
            "<base x:href='/'>",
        ] {
            assert_eq!(inspect(html), Err(Denial::Html(HtmlDenial::BaseHref)));
        }
        for html in [
            "<script>location.replace('/')</script>",
            "<ScRiPt src='https://example.com/'></ScRiPt>",
            "<body onLoad='location.href=1'></body>",
            "<a title='>' x:onclick='location=1'>Go</a>",
            "<iframe srcdoc='&lt;meta http-equiv=refresh&gt;'></iframe>",
            "<div xml:base='/other'></div>",
            "<svg><set attributeName=href to='/other'></set></svg>",
            "<meta/ http-equiv=refresh>",
            "<me<!-- -->ta http-equiv=refresh>",
            "<meta http-equiv='re&amp;#102;resh'>",
            "<!--><base href=x>-->",
            "&lt;meta http-equiv=refresh&gt;",
        ] {
            assert!(inspect(html).is_err());
        }
    }

    #[test]
    fn active_schemes_and_css_do_not_depend_on_policy_flags() {
        for html in [
            "<a href=JaVaScRiPt:x>go</a>",
            "<img src='d&#97;ta&colon;image/png;base64,AA=='>",
            "<div title='v b&#x73;cript&#58;x'></div>",
            "<img srcset='one 1x, data:text/html,x 2x'>",
            "<p style='background:url(j a v a s c r i p t:x)'></p>",
            "<style>p{background:url(VBSCRIPT:x)}</style>",
        ] {
            assert_eq!(inspect(html), Err(Denial::Html(HtmlDenial::UnsafeUri)));
        }
        for html in [
            "<style>p {width: ExPrEsSiOn (x)}</style>",
            "<div STYLE='width: e x p r e s s i o n (x)'></div>",
            "<p style='width:expr&#101;ssion(x)'></p>",
            "<style>@iMpOrT 'a.css'</style>",
            "<style>@media screen { @import 'a.css' }</style>",
            "<style>@mediafoo 'a.css'</style>",
            "<p style='&#64;import url(x)'></p>",
            "<style>@im/**/port 'x'</style>",
            "<style>@\\69mport 'x'</style>",
            "<p style='width:ex\\70 ression(x)'></p>",
            "<style><!-- unsafe --></style>",
            "<style><a></a></style>",
            "<title><!-- unsafe --></title>",
            "<p style='background:url(https://example.com)'></p>",
        ] {
            assert!(inspect(html).is_err());
        }
    }

    #[test]
    fn each_allowed_scheme_is_enforced_on_the_actual_attribute() {
        let image = b"<img src='cid:logo'>";
        let link = b"<a href='https://example.com'>open</a>";
        let only_cid = Limits {
            allowed_schemes: CID,
            ..LIMITS
        };
        let only_https = Limits {
            allowed_schemes: HTTPS,
            ..LIMITS
        };
        assert_eq!(screen(image, only_cid), Ok(()));
        assert_eq!(screen(link, only_cid), Err(Denial::UnsafeTarget));
        assert_eq!(screen(image, only_https), Err(Denial::UnsafeTarget));
        assert_eq!(screen(link, only_https), Ok(()));
        assert_eq!(
            screen(b"<img src='cid:logo' SRC='https://example.com'>", only_cid),
            Err(Denial::UnsafeTarget)
        );
    }

    #[test]
    fn targets_are_checked_without_leaking_content() {
        for target in [
            "//example.com",
            "cid:",
            "http://example.com",
            "https://@example.com",
            "https://2130706433",
            "https://[::ffff:127.0.0.1]",
            "https://example.com/%0C",
            "https://example.com/%E2%80%AE",
            "https://example.com/&#37;0c",
            "https://sender@example.com/?private",
        ] {
            let html = format!("<a href='{target}'>private body</a>");
            assert_eq!(format!("{:?}", inspect(&html)), "Err(UnsafeTarget)");
        }
    }

    #[test]
    fn controls_and_invisibles_are_denied_raw_and_encoded() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            assert!(inspect(&format!("a{c}b")).is_err());
            assert!(inspect(&format!("a&#{};b", u32::from(c))).is_err());
            assert!(inspect(&format!("<!--&#x{:x};-->", u32::from(c))).is_err());
            assert!(inspect(&format!("<p title='&#{};'></p>", u32::from(c))).is_err());
        }
        for value in [
            "&Tab;",
            "&NewLine;",
            "&#x000a",
            "&#13",
            "&nbsp;",
            "&#4294967296;",
        ] {
            assert!(inspect(value).is_err());
        }
    }

    #[test]
    fn bounds_are_inclusive_and_malformed_input_is_never_repaired() {
        let small = Limits {
            max_bytes: 11,
            max_tags: 3,
            max_depth: 1,
            ..LIMITS
        };
        assert_eq!(screen(b"<p><br></p>", small), Ok(()));
        assert_eq!(
            screen(b"<p><br></p>!", small),
            Err(Denial::Html(HtmlDenial::ByteLimit))
        );
        assert_eq!(screen(b"<p><b>", small), Err(Denial::DepthLimit));
        assert_eq!(
            screen(b"\xff", small),
            Err(Denial::Html(HtmlDenial::InvalidEncoding))
        );
        let tags = Limits {
            max_tags: 2,
            ..LIMITS
        };
        assert_eq!(
            screen(b"<p><!--x--></p>", tags),
            Err(Denial::Html(HtmlDenial::TagLimit))
        );
        let deep = format!("{}{}", "<b>".repeat(MAX_DEPTH), "</b>".repeat(MAX_DEPTH));
        assert_eq!(inspect(&deep), Ok(()));
        assert_eq!(inspect(&format!("<i>{deep}</i>")), Err(Denial::DepthLimit));
        for html in [
            "",
            " ",
            "<",
            "<div/>",
            "<b>",
            "</p>",
            "<b></i>",
            "<p title='>",
        ] {
            assert_eq!(inspect(html), Err(MALFORMED));
        }
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_latches() {
        let (mut guard, live, req) = fixture(b"body");
        let key = req.binding;
        let stop = Live {
            state: State::Stopped(Terminal::LegalHold),
            ..live
        };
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
                generation: Generation(2),
                ..key
            },
            Binding {
                sha256: [0; 32],
                ..key
            },
            Binding {
                sha256: [4; 32],
                ..key
            },
        ] {
            for state in [stop.state, State::Quarantined] {
                assert_eq!(
                    guard.check(
                        &Live { state, ..live },
                        Request { binding, ..req },
                        -1,
                        |_| unreachable!()
                    ),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(
                guard.observe(&Live { binding, ..stop }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&live), Ok(()));
        }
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
                EmailHtmlMetaRefreshGuard::new(binding, LIMITS).err(),
                Some(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            guard.check(
                &live,
                Request {
                    html: b"other",
                    ..req
                },
                1,
                allow
            ),
            Err(Denial::InvalidBinding)
        );
        assert!(guard.receipts.is_empty());
        assert_eq!(
            guard.observe(&stop),
            Err(Denial::Stopped(Terminal::LegalHold))
        );
        let binding = Binding {
            message_id: 10,
            ..key
        };
        assert_eq!(
            guard.check(&live, Request { binding, ..req }, 1, |_| unreachable!()),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live { binding, ..live }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn terminal_evidence_escalates_before_authorization() {
        use Terminal::*;
        let (mut guard, live, req) = fixture(b"body");
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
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
            assert_eq!(
                guard.observe(&Live {
                    state: State::Stopped(Disabled),
                    ..live
                }),
                expected
            );
            assert_eq!(guard.check(&live, req, 0, |_| unreachable!()), expected);
        }
        assert_eq!(guard.last_now, None);
    }

    #[test]
    fn authorization_precedes_quarantine_clock_limits_and_replay() {
        let (mut guard, live, req) = fixture(b"body");
        let quarantine = Live {
            state: State::Quarantined,
            ..live
        };
        assert_eq!(guard.observe(&quarantine), Ok(()));
        for snapshot in [
            quarantine,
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
        assert_eq!(guard.check(&live, req, 0, allow), Ok(()));
        assert_eq!(
            guard.check(&live, req, 1, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.last_now, Some(0));
    }

    fn with_limits(live: Live, limits: Limits) -> Live {
        Live {
            policy: Some(Policy {
                tenant_id: 7,
                limits,
            }),
            ..live
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_quarantine_or_denial_tightenings() {
        let tight = Limits {
            max_bytes: 64,
            max_tags: 4,
            max_depth: 1,
            allowed_schemes: HTTPS,
            allow_styles: false,
        };
        for (html, denial) in [
            ("<img src='cid:logo'>", Denial::UnsafeTarget),
            ("<p style='color:red'></p>", Denial::UnsafeStyle),
            ("<p><b>x</b></p>", Denial::DepthLimit),
            ("<br><br><br><br><br>", Denial::Html(HtmlDenial::TagLimit)),
            (
                "01234567890123456789012345678901234567890123456789012345678901234",
                Denial::Html(HtmlDenial::ByteLimit),
            ),
        ] {
            let (mut guard, live, req) = fixture(html.as_bytes());
            let strict = with_limits(live, tight);
            let quarantine = Live {
                state: State::Quarantined,
                ..strict
            };
            assert_eq!(
                guard.check(&quarantine, req, 0, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.held_floor, LIMITS);
            assert_eq!(
                guard.check(&quarantine, req, 0, allow),
                Err(Denial::Quarantined)
            );
            assert_eq!(guard.check(&live, req, 1, allow), Err(denial));
            assert_eq!(guard.held_floor, tight);
            let (mut fresh, _, _) = fixture(html.as_bytes());
            for snapshot in [strict, live] {
                assert_eq!(fresh.check(&snapshot, req, 2, allow), Err(denial));
                assert!(fresh.receipts.is_empty());
            }
        }
    }

    #[test]
    fn disjoint_policy_is_atomic_even_at_receipt_expiry() {
        let (mut guard, live, req) = fixture(b"body");
        let held = Limits {
            allowed_schemes: HTTPS,
            ..LIMITS
        };
        assert_eq!(guard.check(&with_limits(live, held), req, 1, allow), Ok(()));
        let disjoint = Limits {
            allowed_schemes: CID,
            max_bytes: 1,
            allow_styles: false,
            ..LIMITS
        };
        assert_eq!(disjoint.validate(), Ok(disjoint));
        for state in [State::Active, State::Quarantined] {
            let snapshot = with_limits(Live { state, ..live }, disjoint);
            assert_eq!(
                guard.check(&snapshot, req, req.expires_at, allow),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.held_floor, held);
            assert_eq!(guard.last_now, Some(1));
            assert_eq!(guard.receipts, [(1, 100)]);
        }
        assert_eq!(guard.check(&live, req, 2, allow), Err(Denial::Replay));
        assert_eq!(
            guard.check(&live, Request { scan_id: 2, ..req }, 3, allow),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_clock_never_change_state() {
        let (mut guard, live, req) = fixture(b"body");
        assert_eq!(guard.check(&live, req, 1, allow), Ok(()));
        let tight = Limits {
            max_bytes: 1,
            ..LIMITS
        };
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check(&with_limits(live, tight), req, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        for limits in [
            Limits {
                max_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_bytes: usize::MAX,
                ..LIMITS
            },
            Limits {
                max_depth: 0,
                ..tight
            },
            Limits {
                max_depth: MAX_DEPTH + 1,
                ..tight
            },
            Limits {
                max_tags: 0,
                ..tight
            },
            Limits {
                max_tags: MAX_TAGS + 1,
                ..tight
            },
            Limits {
                allowed_schemes: 0,
                ..tight
            },
            Limits {
                allowed_schemes: u8::MAX,
                ..tight
            },
        ] {
            assert_eq!(
                EmailHtmlMetaRefreshGuard::new(req.binding, limits).err(),
                Some(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.check(&with_limits(live, limits), req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                limits: tight,
            }),
        ] {
            assert_eq!(
                guard.check(&Live { policy, ..live }, req, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.held_floor, LIMITS);
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.receipts, [(1, 100)]);
    }

    #[test]
    fn replay_is_local_and_expired_slots_are_reclaimed() {
        let (mut guard, live, req) = fixture(b"body");
        for invalid in [
            Request { scan_id: 0, ..req },
            Request {
                expires_at: 0,
                ..req
            },
            Request {
                expires_at: i64::MAX,
                ..req
            },
        ] {
            assert_eq!(
                guard.check(&live, invalid, 0, allow),
                Err(Denial::InvalidScan)
            );
        }
        for id in 1..=MAX_RECEIPTS {
            let request = Request {
                scan_id: i64::try_from(id).unwrap(),
                ..req
            };
            assert_eq!(guard.check(&live, request, 0, allow), Ok(()));
        }
        let (mut other, other_live, other_req) = fixture(b"other body");
        assert_eq!(other.check(&other_live, other_req, 0, allow), Ok(()));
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
    fn security_subset_matches_canonical_sod_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn requires_one_tenant_role_with_enforced_security_permissions() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let valid = |permissions: &BTreeSet<String>| {
            require_security(7, Some(7), 1, true, Some(&security), permissions, false)
        };
        assert_eq!(valid(&all), Ok(()));
        assert_eq!(valid(&mail), Ok(()));
        assert_eq!(valid(&BTreeSet::new()), Err(Denial::Forbidden));
        for (scope, roles, unconfined, global) in [
            (None, 1, true, false),
            (Some(8), 1, true, false),
            (Some(7), 0, true, false),
            (Some(7), 2, true, false),
            (Some(7), 1, false, false),
            (Some(7), 1, true, true),
        ] {
            assert_eq!(
                require_security(7, scope, roles, unconfined, Some(&security), &mail, global),
                Err(Denial::Forbidden)
            );
        }
        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for classes in [None, Some(&audit), Some(&mixed)] {
            assert_eq!(
                require_security(7, Some(7), 1, true, classes, &mail, false),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "mail.*",
            "users.create",
            "audit.read",
            "unknown",
        ] {
            let mut permissions = mail.clone();
            permissions.insert(extra.to_owned());
            assert_eq!(valid(&permissions), Err(Denial::Forbidden));
        }
    }
}
