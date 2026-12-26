import { isProxy } from "node:util/types";

export const MAX_CLIPBOARD_BYTES = 64 * 1024;

function onlyFlag(value: unknown, key: string, expected: boolean): boolean {
	if (
		typeof value !== "object" ||
		value === null ||
		isProxy(value) ||
		Object.getPrototypeOf(value) !== Object.prototype ||
		Reflect.ownKeys(value).length !== 1
	) {
		return false;
	}
	const descriptor = Object.getOwnPropertyDescriptor(value, key);
	return !!descriptor && Object.hasOwn(descriptor, "value") && descriptor.value === expected;
}

// Only these tags may be discarded while preserving their text. Never decode entities.
const formatting = new Set(
	(
		"html body p div span a b i u s strong em small del ins mark sub sup code pre blockquote " +
		"h1 h2 h3 h4 h5 h6 ul ol li dl dt dd table thead tbody tfoot tr th td section article " +
		"header footer main nav aside figure figcaption font br hr wbr img input link meta embed source"
	).split(" "),
);
const hidden = new Set([
	"head",
	"title",
	"template",
	"noscript",
	"iframe",
	"object",
	"svg",
	"math",
]);

function plainText(input: unknown): string | null {
	// Charge the original text before stripping anything. Reject lone surrogates
	// instead of letting UTF-8 encoding silently substitute replacement characters.
	if (
		typeof input !== "string" ||
		input.length > MAX_CLIPBOARD_BYTES ||
		Buffer.byteLength(input, "utf8") > MAX_CLIPBOARD_BYTES ||
		/\p{Cs}/u.test(input)
	) {
		return null;
	}
	// Preserve HTML whitespace until tokenization so <script\nsrc=...> stays a script.
	const text = input.replace(/(?![\t\n\f\r])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "");
	// Match only at the current delimiter. A quoted '>' cannot end an attribute.
	// Only ASCII whitespace delimits HTML tag names.
	const tag = /<(\/?)([a-z][a-z0-9:-]*)(?=[ \t\n\f\r/>])(?:[^<>"']|"[^"]*"|'[^']*')*>/iy;
	const rawEnd = /<\/(script|style)[ \t\n\f\r]*>/gi;
	const suppressed: string[] = [];
	let output = "";
	let cursor = 0;
	while (cursor < text.length) {
		const start = text.indexOf("<", cursor);
		if (start < 0) {
			if (!suppressed.length) output += text.slice(cursor);
			break;
		}
		if (!suppressed.length) output += text.slice(cursor, start);
		if (text.startsWith("<!--", start)) {
			const end = text.indexOf("-->", start + 4);
			if (end < 0) return null;
			cursor = end + 3;
			continue;
		}
		// Preserve plain comparisons only when the following character stays literal.
		if (/[ 0-9]/u.test(text.charAt(start + 1))) {
			if (!suppressed.length) output += "<";
			cursor = start + 1;
			continue;
		}
		tag.lastIndex = start;
		const match = tag.exec(text);
		if (!match) return null;
		cursor = tag.lastIndex;
		const name = match[2].toLowerCase();
		if (name === "script" || name === "style") {
			// Raw code can contain '<' comparisons. Skip directly to its closing tag.
			rawEnd.lastIndex = cursor;
			if (match[1] || rawEnd.exec(text)?.[1].toLowerCase() !== name) return null;
			cursor = rawEnd.lastIndex;
		} else if (hidden.has(name)) {
			if (!match[1]) suppressed.push(name);
			else if (suppressed.pop() !== name) return null;
		} else if (!suppressed.length && !formatting.has(name)) {
			return null;
		}
	}
	if (suppressed.length || !output.trim()) return null;
	return output.replace(/[\t\n\f\r]/g, "");
}

function createSession() {
	let active = true;
	let locked = true;

	function setLocked(...args: [state: boolean]) {
		locked = args.length !== 1 || args[0] !== false;
	}

	function copy(...args: [input: unknown, context: { sensitive: boolean }]) {
		if (!active || locked || args.length !== 2 || !onlyFlag(args[1], "sensitive", false)) {
			return null;
		}
		return plainText(args[0]);
	}

	function paste(...args: [input: unknown]) {
		return active && !locked && args.length === 1 ? plainText(args[0]) : null;
	}

	function revoke() {
		active = false;
	}

	return Object.freeze({ copy, paste, setLocked, revoke });
}

/**
 * ADR-013: bind a fresh session in main after sender and account validation.
 * Main supplies lock state and copy sensitivity independently of renderer input.
 * Use results only as literal text (writeText / textContent), never HTML or URLs.
 * A null result denies the operation. Never fall back to the input or log it.
 */
export function createOfflineClipboardGuard(options: { enabled?: boolean } = {}) {
	const enabled = onlyFlag(options, "enabled", true);
	let session: ReturnType<typeof createSession> | null = null;

	function switchAccount(...args: [accountId: string | null]) {
		session?.revoke();
		const [accountId] = args;
		session =
			enabled &&
			args.length === 1 &&
			typeof accountId === "string" &&
			/^[1-9][0-9]{0,15}$/.test(accountId) &&
			Number.isSafeInteger(Number(accountId))
				? createSession()
				: null;
		return session;
	}

	return Object.freeze({ switchAccount, logout: () => switchAccount(null) });
}
