import DOMPurify from 'dompurify';
import { SvelteMap } from 'svelte/reactivity';
import type { Email } from '$lib/types/jmap';

// Prepend before any message markup. The escaped initial keeps the inline-style
// CSP keyword out of source literals while emitting the standard directive.
export const RESTRICTED_FRAME_CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data: blob:; style-src '\u0075nsafe-inline'">`;

const ALLOWED_TAGS = [
    'b', 'i', 'em', 'strong', 'a', 'p', 'br', 'ul', 'ol', 'li',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'blockquote', 'pre', 'code', 'img', 'div', 'span',
    'table', 'thead', 'tbody', 'tr', 'td', 'th', 'colgroup', 'col',
];

const ALLOWED_ATTR = [
    'href', 'src', 'alt', 'title', 'class', 'style',
    'width', 'height', 'colspan', 'rowspan',
];

// Reject resource functions (including string-valued image candidates), legacy
// expressions and any escape or comment opener left after bounded decoding.
const CSS_EXFIL = /\\|\/\*|@import|(?:url|expression|(?:-webkit-)?image-set|src|cross-fade)\s*\(/i;

// CSS canonicalization primitives. The browser decodes backslash escapes and
// skips comments while PARSING a style value, so a raw-string regex sees
// different tokens than the CSS engine does: `\75 rl(https://evil)` IS
// `url(https://evil)` once parsed, and `expr/*x*/ession(` was the classic IE
// comment-split. Testing CSS_EXFIL on the raw value therefore lets escaped
// identifiers carry remote-load declarations past the gate
// (occ_febfa41fc7d0cc4e234a86c1). canonicalizeCSS resolves both first,
// producing the text the CSS engine will actually act on — the canonicalized
// value is also what we hand back in the style attribute, so the exfil test
// and the delivered bytes can never disagree again.
const CSS_COMMENT = /\/\*[\s\S]*?\*\//g;
const CSS_ESCAPE = /\\(?:([0-9a-fA-F]{1,6})[\t\n\f\r ]?|(.))/g;

function canonicalizeCSS(value: string): string {
    // Decode one layer at a time. A decoded backslash can start another hex
    // escape, and decoded punctuation can form a new comment.
    for (let pass = 0; pass < 8; pass++) {
        const next = value.replace(CSS_COMMENT, '').replace(CSS_ESCAPE, (_, hex: string | undefined, char: string) => {
            if (!hex) return char;
            const cp = parseInt(hex, 16);
            return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '\uFFFD';
        });
        if (next === value) break;
        value = next;
    }
    return value;
}

// WHATWG URL preprocessing, then reject any remaining C0 controls.
function normalizeImageURL(value: string): string {
    let start = 0;
    let end = value.length;
    while (start < end && value.charCodeAt(start) <= 0x20) start++;
    while (end > start && value.charCodeAt(end - 1) <= 0x20) end--;
    const url = value.slice(start, end).replace(/[\t\n\r]/g, '');
    for (let i = 0; i < url.length; i++) {
        if (url.charCodeAt(i) < 0x20) return '';
    }
    return url;
}

const REMOTE_URL = /^(?:https?:|[/\\]{2})/i;
const INLINE_BLOB = /^\/api\/blobs\/[a-fA-F0-9]{64}$/;
const CID_SOURCE = /^cid:(?:[a-z0-9.!$&'*+_~=-]|%[0-9a-f]{2})+(?:@[a-z0-9.-]+)?$/i;
const RASTER_DATA = /^data:image\/(?:png|apng|gif|jpe?g|webp|avif|bmp)(?:;base64)?,/i;

function isNetworkImage(src: string): boolean {
    return !!src && !INLINE_BLOB.test(src) && (REMOTE_URL.test(src) || !/^[a-z][a-z0-9+.-]*:/i.test(src));
}

// ponytail: curated best-effort list of common ESP (email service provider)
// tracking domains — sender-analytics/marketing platforms whose 1x1 pixels and
// click-wrapper links are the overwhelming majority of tracking seen in real
// mail. Not exhaustive; isZeroArea + wrapper-host heuristics below catch the
// self-hosted/unknown-domain case. Extend as new trackers get reported.
const TRACKER_DOMAINS = [
    'sendgrid.net',
    'mailchimp.com',
    'list-manage.com',
    'mandrillapp.com',
    'customer.io',
    'iterable.com',
    'braze.com',
    'hubspot.com',
    'hs-analytics.net',
    'klaviyo.com',
    'marketo.net',
    'mailgun.org',
    'sparkpostmail.com',
] as const;

function isTrackerDomain(hostname: string): boolean {
    const h = hostname.toLowerCase();
    return TRACKER_DOMAINS.some((d) => h === d || h.endsWith('.' + d));
}

// Wrapper-link host heuristics (Item B): click-tracking redirectors commonly
// front their links with a numbered subdomain (SendGrid-style `url1234.foo.com`)
// or a `click.`/`links.` subdomain. Combined with TRACKER_DOMAINS in
// looksLikeWrapperHost.
const WRAPPER_HOST_RE = /^(?:url\d+\.|click\.|links\.)/i;

function looksLikeWrapperHost(hostname: string): boolean {
    const h = hostname.toLowerCase();
    return WRAPPER_HOST_RE.test(h) || isTrackerDomain(h);
}

// Best-effort hostname extraction — never throws. Handles protocol-relative
// (`//host/…`) URLs; anything else that fails to parse (relative paths,
// mailto:, javascript:, malformed input) yields ''.
function extractHostname(url: string): string {
    try {
        const trimmed = url.trim();
        const abs = /^[/\\]{2}/.test(trimmed) ? 'https:' + trimmed : trimmed;
        return new URL(abs).hostname;
    } catch {
        return '';
    }
}

// A `width`/`height` of 0 or 1(px) is the classic tracking-pixel dimension; so
// is `display:none`/`visibility:hidden`, or an inline width/height style of
// 0-1px. Any one of these on a remote <img> is enough to classify it as a
// tracker regardless of its domain (self-hosted trackers included).
const ZERO_OR_ONE_PX = /^\s*(0|1)(px)?\s*$/i;

function isZeroArea(el: Element): boolean {
    const w = el.getAttribute('width');
    const h = el.getAttribute('height');
    if ((w && ZERO_OR_ONE_PX.test(w)) || (h && ZERO_OR_ONE_PX.test(h))) return true;

    const style = canonicalizeCSS(el.getAttribute('style') || '');
    if (/display\s*:\s*none/i.test(style) || /visibility\s*:\s*hidden/i.test(style)) return true;

    const widthDecl = style.match(/(?:^|;)\s*width\s*:\s*(\d+)px\s*(?:;|$)/i);
    const heightDecl = style.match(/(?:^|;)\s*height\s*:\s*(\d+)px\s*(?:;|$)/i);
    if ((widthDecl && Number(widthDecl[1]) <= 1) || (heightDecl && Number(heightDecl[1]) <= 1)) return true;

    return false;
}

// Decodes a `/link-protect?token=<payload>.<sig>` redirect (see
// mailserver/internal/linkprotect) to the ORIGINAL destination URL, purely
// client-side. The token is a base64(JSON).base64(HMAC-sig) pair — the JSON
// payload (which carries the real URL as `.u`) is readable without verifying
// the signature; we only use it to resolve the host for tracker/mismatch
// classification, never to auto-navigate, so an unverifiable/tampered token
// is harmless here. Returns null (fall back to the raw href) on anything
// that doesn't parse — malformed token, foreign token shape, etc.
function decodeLinkProtectToken(href: string): string | null {
    const m = href.match(/^\/link-protect\?token=([^&]+)/);
    if (!m) return null;
    try {
        const payloadB64 = m[1].split('.')[0];
        const padded = payloadB64.replace(/-/g, '+').replace(/_/g, '/');
        const pad = padded.length % 4 === 0 ? '' : '='.repeat(4 - (padded.length % 4));
        const json = atob(padded + pad);
        const claims = JSON.parse(json) as { u?: unknown };
        return typeof claims.u === 'string' ? claims.u : null;
    } catch {
        return null;
    }
}

// If the anchor's visible text itself looks like a URL, return its host —
// used to catch the classic phish/tracker signature where the DISPLAYED text
// says one domain but the href resolves somewhere else.
function extractHostFromVisibleText(text: string): string | null {
    const t = text.trim();
    if (/^https?:\/\//i.test(t)) return extractHostname(t) || null;
    if (/^www\.[a-z0-9.-]+\.[a-z]{2,}/i.test(t)) return extractHostname('http://' + t) || null;
    return null;
}

// Classifies + tags a single <a> element in place (Item B). Flags via a
// native `title="via <host>"` tooltip — no href rewrite, no post-render JS
// (works inside the sandbox="" reading-pane iframe). link_protect (server-side,
// click-time verdict engine) is a different concern; this only DECODES its
// token to see through the redirect, it does not duplicate its verdict.
function classifyAndTagLink(el: Element): void {
    const rawHref = el.getAttribute('href');
    if (!rawHref) return;

    const resolved = decodeLinkProtectToken(rawHref) ?? rawHref;
    const resolvedHost = extractHostname(resolved);
    if (!resolvedHost) return;

    const textHost = extractHostFromVisibleText(el.textContent || '');
    const flagged = looksLikeWrapperHost(resolvedHost) || (!!textHost && textHost !== resolvedHost);
    if (flagged) {
        el.setAttribute('title', `via ${resolvedHost}`);
    }
}

// Match the MIME renderer's literal, ASCII case-insensitive IDs. Keep URI
// escapes literal and let the HTML parser resolve character references.
function cidKey(reference: string): string {
    return reference.replace(/[A-Z]/g, letter => letter.toLowerCase());
}

// Per-call hook state. DOMPurify.sanitize is synchronous, so set-before /
// reset-after around each call is race-free (no concurrent sanitize calls
// share these).
let allowRemoteImages = false;
let allowCid = false;
let loadEverything = false; // per-message "load everything" escape hatch — also loads tracker-classified images
let trackerCount = 0;
let inlineImageBlobs: ReadonlyMap<string, string | null> | undefined;

function sanitizeImageSource(el: Element, value: string): string {
    const src = normalizeImageURL(value);
    if (!src) return '';
    if (/^cid:/i.test(src)) {
        if (!allowCid || src !== value || !CID_SOURCE.test(src)) return '';
        const blob = inlineImageBlobs?.get(cidKey(src));
        // Missing and ambiguous IDs stay literal. Only a unique digest becomes a URL.
        if (blob === undefined || blob === null) return src;
        const path = `/api/blobs/${blob}`;
        return INLINE_BLOB.test(path) ? path : '';
    }
    if (RASTER_DATA.test(src) || INLINE_BLOB.test(src)) return src;
    if (!isNetworkImage(src)) return '';

    // Relative paths can also redirect or carry a tracking pixel.
    const host = extractHostname(decodeLinkProtectToken(src) ?? src);
    const tracker = isTrackerDomain(host) || isZeroArea(el);
    if (tracker) trackerCount++;
    return allowRemoteImages && (!tracker || loadEverything) ? src : '';
}

let hookInstalled = false;
function installStyleHook() {
    if (hookInstalled) return;
    hookInstalled = true;

    DOMPurify.addHook('uponSanitizeElement', (node, data) => {
        if (data.tagName === 'a') classifyAndTagLink(node as Element);
    });

    DOMPurify.addHook('uponSanitizeAttribute', (node, data) => {
        if (data.attrName === 'style') {
            // Filter the same canonical declarations we deliver to the browser.
            data.attrValue = canonicalizeCSS(data.attrValue);
            if (CSS_EXFIL.test(data.attrValue)) {
                data.attrValue = data.attrValue
                    .split(';')
                    .filter((decl) => !CSS_EXFIL.test(decl))
                    .join(';');
            }
        }
        if (data.attrName === 'srcset') {
            // Candidate lists are outside ALLOWED_ATTR, even with image opt-in.
            data.keepAttr = false;
        } else if (data.attrName === 'src') {
            data.attrValue = node.nodeName === 'IMG' ? sanitizeImageSource(node, data.attrValue) : '';
            if (!data.attrValue) data.keepAttr = false;
        }
    });
}

/** Out-param populated with the tracker-image count for a single sanitizeHTML/
 *  renderEmailBodyHTML call (Item A). Optional — callers who don't need the
 *  count (e.g. the print helper) just omit it. */
export interface TrackerCountOut {
    trackersBlocked: number;
}

export function sanitizeHTML(
    html: string,
    opts?: { allowRemoteImages?: boolean; loadEverything?: boolean; allowCid?: boolean },
    out?: TrackerCountOut,
): string {
    installStyleHook();
    allowRemoteImages = opts?.allowRemoteImages ?? false;
    allowCid = opts?.allowCid === true;
    loadEverything = opts?.loadEverything ?? false;
    trackerCount = 0;
    try {
        const result = DOMPurify.sanitize(html, {
            ALLOWED_TAGS,
            ALLOWED_ATTR,
            ALLOW_DATA_ATTR: false,
        });
        if (out) out.trackersBlocked = trackerCount;
        return result;
    } finally {
        allowRemoteImages = false;
        allowCid = false;
        loadEverything = false;
    }
}

// Render an email's HTML body for display. Resolve whole image sources during
// sanitization so a short CID cannot rewrite longer IDs or text. Shared
// by the reading-pane card and the print helper — do NOT re-inline this logic.
export function renderEmailBodyHTML(
    email: Pick<Email, 'bodyHTML' | 'inlineImages'>,
    opts?: { allowRemoteImages?: boolean; loadEverything?: boolean },
    out?: TrackerCountOut,
): string {
    if (!email.bodyHTML) {
        if (out) out.trackersBlocked = 0;
        return '';
    }
    const readerOptions = { ...opts, allowCid: true };
    if (!email.inlineImages) return sanitizeHTML(email.bodyHTML, readerOptions, out);
    const blobs = new SvelteMap<string, string | null>();
    for (const [cid, sha256] of Object.entries(email.inlineImages)) {
        if (cid.length <= 4 || !/^cid:/i.test(cid)) continue;
        const key = cidKey(cid);
        // A legacy message can contain multiple spellings of one ID.
        // Avoid picking a part based on the order of JSON object keys.
        blobs.set(key, blobs.has(key) ? null : sha256);
    }
    inlineImageBlobs = blobs;
    try {
        return sanitizeHTML(email.bodyHTML, readerOptions, out);
    } finally {
        inlineImageBlobs = undefined;
    }
}

// C2 fix: the OUTBOUND compose profile — pinned here (not left to a per-call
// `{ allowRemoteImages: true }` at the call site) so no future compose caller
// can silently regress to sanitizeHTML's inbound-safe allowRemoteImages=false
// default. The user's own inserted remote <img> must survive send; script/
// handler/style-exfil stripping is unchanged (same ALLOWED_TAGS/ATTR + hooks).
export function sanitizeOutboundHTML(html: string): string {
    return sanitizeHTML(html, { allowRemoteImages: true, allowCid: true });
}

// Organization templates have no resource or author CSS opt-in. Parse in inert
// template contents first, so even discarded elements never enter a live DOM.
// Keep image descriptions as text, never the image itself.
export function sanitizeTemplateFragment(html: string): DocumentFragment {
    const inert = document.createElement('template');
    inert.innerHTML = html;
    const fragment = DOMPurify.sanitize(inert.content, {
        ALLOWED_TAGS: [
            'p', 'br', 'div', 'strong', 'b', 'em', 'i', 'ul', 'ol', 'li',
            'h2', 'h3', 'blockquote', 'table', 'tbody', 'tr', 'th', 'td', 'img',
        ],
        ALLOWED_ATTR: ['alt'],
        ALLOW_DATA_ATTR: false,
        ALLOW_ARIA_ATTR: false,
        RETURN_DOM_FRAGMENT: true,
    });
    for (const image of fragment.querySelectorAll('img')) image.replaceWith(image.alt);
    return fragment;
}

// Text→HTML boundary (occ_b60bbe1192d7e36f597f1d56): plain TEXT interpolated
// into the editor (a text-only mail's reply quote, a draft's bodyText) must be
// entity-encoded before the newline→<br> pass — raw interpolation lets
// attacker-authored text (`<img src="https://…">`) become real markup the
// moment the editor parses it, bypassing this module's remote-image gate
// entirely. The two boundaries are therefore: untrusted HTML → sanitizeHTML;
// plain text interpolated as HTML → escapeHTML first. Element-content
// contexts only — attribute contexts need additional quoting discipline.
export function escapeHTML(text: string): string {
	return text
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

// Parse in inert template contents so character references are decoded without
// initiating any image requests. Only the sanitizer decides what can load.
export function hasRemoteImages(html: string): boolean {
    if (!/<img\b/i.test(html)) return false;
    const template = document.createElement('template');
    template.innerHTML = html;
    for (const image of template.content.querySelectorAll('img')) {
        if (isNetworkImage(normalizeImageURL(image.getAttribute('src') ?? ''))) return true;
        const candidates = image.getAttribute('srcset');
        if (candidates?.split(',').some(candidate => REMOTE_URL.test(normalizeImageURL(candidate)))) return true;
    }
    return false;
}

// The parent-DOM height measurer must never load a second copy of an image.
// Keep layout attributes and inline raster data from the sanitized frame body.
export function measurementHTML(sanitized: string): string {
    if (!/<img\b/i.test(sanitized)) return sanitized;
    const template = document.createElement('template');
    template.innerHTML = sanitized;
    for (const image of template.content.querySelectorAll('img')) {
        image.removeAttribute('srcset');
        if (!RASTER_DATA.test(image.getAttribute('src') ?? '')) image.removeAttribute('src');
    }
    return template.innerHTML;
}
