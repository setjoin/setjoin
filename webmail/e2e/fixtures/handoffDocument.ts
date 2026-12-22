import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const HANDOFF_ORIGIN = 'http://127.0.0.1:19861';
const HANDOFF_URL = `${HANDOFF_ORIGIN}/handoff`;
const HANDOFF_POST_URL = `${HANDOFF_ORIGIN}/mock/handoff`;
const HANDOFF_BLANK_HTML = '<!DOCTYPE html><html><head></head><body></body></html>';

const HTML_LENGTH = 914;
const HTML_SHA256 = '0d58da343a2a2a8efb3fa37473eaf910bbecc3dfb5e3b19917b872cc44a078ea';
const SCRIPT_LENGTH = 122;
const SCRIPT_SHA256 = '0233dd2526d999e5879c4739ca4bc915acbc15359e4de45bb3d76eb5f6741ea1';
const SCRIPT_CSP_HASH = 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE=';

export const HISTORICAL_OBSOLETE_CSP =
	`default-src; script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE='; reflected-xss block; referrer no-referrer;`;
export const EXPECTED_CORRECTED_CSP =
	`default-src 'none'; script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE=';`;
export const EXPECTED_REFERRER_POLICY = 'no-referrer';
export const HISTORICAL_RESPONSE_HEADERS: Record<string, string> = {
	'content-security-policy': HISTORICAL_OBSOLETE_CSP,
};
export const HISTORICAL_REFLECTED_XSS_CONSOLE =
	/^(?=.*\breflected-xss\b)(?=.*(?:content.security.policy|CSP))(?=.*(?:deprecated|ignored|removed|obsolete|unrecognized|not supported)).+$/i;
export const HISTORICAL_REFERRER_CONSOLE =
	/^(?=.*\breferrer\b)(?=.*(?:content.security.policy|CSP))(?=.*(?:deprecated|ignored|removed|obsolete|unrecognized|not supported)).+$/i;

const IDENTITY_SAML_SOURCE = readFileSync(
	resolve(process.cwd(), '../server/crates/domains/identity/src/saml.rs'),
	'utf8',
).replace(/\r\n/g, '\n');
const AUTH_SAML_SOURCE = readFileSync(
	resolve(process.cwd(), '../server/bins/auth/src/saml.rs'),
	'utf8',
).replace(/\r\n/g, '\n');

function sha256Hex(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('hex');
}

function sha256Base64(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('base64');
}

function requireSingle(haystack: string, needle: string, label: string): void {
	const count = haystack.split(needle).length - 1;
	if (count !== 1) {
		throw new Error(`${label} must occur exactly once in the public handoff template (found ${count})`);
	}
}

function extractHandoffLiteral(source: string): string {
	const opener = 'r#"<!DOCTYPE html>';
	requireSingle(source, opener, 'POST document');
	const start = source.indexOf(opener);
	if (start === -1) throw new Error('Public SAML handoff template start not found');
	const contentStart = start + 'r#"'.length;
	const closer = '</html>"#,';
	const end = source.indexOf(closer, contentStart);
	if (end === -1) throw new Error('Public SAML handoff template end not found');
	return source.slice(contentStart, end + '</html>'.length);
}

// Keep the input bound to the actual POST response, never a different
// response with a similar header. Compiled listener tests check serialization.
function responseArm(source: string): string {
	const marker = 'fn saml_login_reply(';
	requireSingle(source, marker, 'Login reply');
	const matches = [...source.slice(source.indexOf(marker)).matchAll(
		/match\s+flow\.post\s*\{\s*Some\(html\)\s*=>\s*([\s\S]*?)\bNone\s*=>/g
	)];
	if (matches.length !== 1) throw new Error('Ambiguous POST reply');
	return matches[0][1];
}

function extractHeader(arm: string, name: string, optional = false): string | undefined {
	const literals = [...arm.matchAll(/\.header\(\s*"([^"]+)"\s*,\s*"([^"\\]*)"\s*,?\s*\)/g)]
		.filter(([, field]) => field.toLowerCase() === name);
	const mentions = arm.toLowerCase().split('"' + name + '"').length - 1;
	if (optional && mentions === 0) return undefined;
	if (mentions !== 1 || literals.length !== 1) throw new Error('Expected one literal header for ' + name);
	return literals[0][2];
}

const HANDOFF_LITERAL = extractHandoffLiteral(IDENTITY_SAML_SOURCE);
if (Buffer.byteLength(HANDOFF_LITERAL, 'utf8') !== HTML_LENGTH) {
	throw new Error('Public SAML handoff template length drifted');
}
if (sha256Hex(HANDOFF_LITERAL) !== HTML_SHA256) {
	throw new Error('Public SAML handoff template digest drifted');
}
requireSingle(HANDOFF_LITERAL, '<script>', 'Handoff script opening tag');
const HANDOFF_SCRIPT = /<script>([\s\S]*?)<\/script>/.exec(HANDOFF_LITERAL)?.[1];
if (HANDOFF_SCRIPT === undefined) throw new Error('Public handoff script not found');
if (Buffer.byteLength(HANDOFF_SCRIPT, 'utf8') !== SCRIPT_LENGTH) {
	throw new Error('Public SAML handoff script length drifted');
}
if (sha256Hex(HANDOFF_SCRIPT) !== SCRIPT_SHA256) {
	throw new Error('Public SAML handoff script digest drifted');
}
if (`sha256-${sha256Base64(HANDOFF_SCRIPT)}` !== SCRIPT_CSP_HASH) {
	throw new Error('Public SAML handoff script CSP hash drifted');
}
requireSingle(HANDOFF_LITERAL, 'type="hidden" name="SAMLRequest" value="{}"', 'SAMLRequest hidden field');
requireSingle(HANDOFF_LITERAL, 'type="hidden" name="RelayState" value="{relay}"', 'RelayState hidden field');
requireSingle(HANDOFF_LITERAL, '<button id="SAMLSubmitButton" type="submit"', 'Submit button');
requireSingle(HANDOFF_LITERAL, 'type="submit"', 'Submit button type');
requireSingle(HANDOFF_LITERAL, 'action="{}"', 'Handoff form action');

const HANDOFF_HTML = HANDOFF_LITERAL
	.replace('action="{}"', `action="${HANDOFF_POST_URL}"`)
	.replace('value="{}"', 'value="sample-request"')
	.replace('value="{relay}"', 'value="sample-state"');
if (HANDOFF_HTML.includes('{}') || HANDOFF_HTML.includes('{relay}')) {
	throw new Error('Unresolved public handoff template placeholder');
}
if (
	!HANDOFF_HTML.includes('name="SAMLRequest" value="sample-request"') ||
	!HANDOFF_HTML.includes('name="RelayState" value="sample-state"')
) {
	throw new Error('Rendered handoff inert fields missing');
}

const arm = responseArm(AUTH_SAML_SOURCE);
const CURRENT_CSP = extractHeader(arm, 'content-security-policy');
if (CURRENT_CSP === undefined) {
	throw new Error('Public auth SAML Content-Security-Policy header not found');
}
const CURRENT_REFERRER_POLICY = extractHeader(arm, 'referrer-policy', true);
const CURRENT_RESPONSE_HEADERS: Record<string, string> = {
	'content-security-policy': CURRENT_CSP,
	...(CURRENT_REFERRER_POLICY === undefined ? {} : { 'referrer-policy': CURRENT_REFERRER_POLICY }),
};

export {
	HANDOFF_URL,
	HANDOFF_POST_URL,
	HANDOFF_HTML,
	HANDOFF_BLANK_HTML,
	CURRENT_RESPONSE_HEADERS,
};
