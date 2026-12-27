import { isIPv4 } from "node:net";
import { domainToASCII } from "node:url";

export const MAX_WINDOW_URL_BYTES = 8192;

const ALLOW = Object.freeze({ action: "allow", externalHandoff: false } as const);
const DENY = Object.freeze({ action: "deny", externalHandoff: false } as const);
const HANDOFF = Object.freeze({ action: "deny", externalHandoff: true } as const);

const unsafeText = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\\]/u;

function validHost(host: string): boolean {
	// URL validates bracketed IPv6 and converts international names to ASCII,
	// but also accepts wildcards, punctuation and empty DNS labels.
	if (host.startsWith("[")) return true;
	return (
		host.length <= 253 &&
		host.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
	);
}

function parseWebUrl(input: unknown, originOnly = false): URL | null {
	if (
		typeof input !== "string" ||
		input.length > MAX_WINDOW_URL_BYTES ||
		Buffer.byteLength(input) > MAX_WINDOW_URL_BYTES ||
		/\s/u.test(input) ||
		unsafeText.test(input)
	) {
		return null;
	}

	// Check the literal authority before URL can repair missing slashes, discard
	// empty userinfo or normalize a configured path such as /mail/.. to /.
	const prefix = /^https?:\/\/([^/?#]+)/i.exec(input);
	if (!prefix || /[@%\u3002\uff0e\uff61]/u.test(prefix[1]) || prefix[1].endsWith(":")) return null;
	if (originOnly && input !== prefix[0] && input !== `${prefix[0]}/`) return null;

	try {
		// The OS receives the original string. Reject aliases that the WHATWG
		// host parser rewrites as IPv4, including short, hex and octal forms.
		const host = prefix[1].replace(/:\d+$/, "");
		const ascii = domainToASCII(host);
		if (isIPv4(ascii) && host !== ascii) return null;
		if (unsafeText.test(decodeURIComponent(input))) return null;
		const url = new URL(input);
		if (url.username || url.password || !validHost(url.hostname) || url.port === "0") return null;
		if (url.protocol === "https:") return url;
		// Only a configured local development server may navigate over HTTP.
		if (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
			return url;
		}
	} catch {
		// URL parser errors can carry the entire input, including query tokens.
		return null;
	}
	return null;
}

/**
 * ADR-013 main-process decisions. Bind one trusted app origin per window.
 * For will-navigate, call preventDefault() if willNavigate(url).action === "deny".
 * In setWindowOpenHandler, use windowOpen(details.url). Always deny the popup.
 * Only hand the checked string to openExternal when externalHandoff is true.
 */
export function createOfflineWindowNavGuard(appOrigin: unknown) {
	const origin = parseWebUrl(appOrigin, true)?.origin;

	function willNavigate(target: unknown) {
		if (!origin) return DENY;
		return parseWebUrl(target)?.origin === origin ? ALLOW : DENY;
	}

	function windowOpen(target: unknown) {
		if (!origin) return DENY;
		const url = parseWebUrl(target);
		return url?.protocol === "https:" && url.origin !== origin ? HANDOFF : DENY;
	}

	return Object.freeze({ willNavigate, windowOpen });
}
