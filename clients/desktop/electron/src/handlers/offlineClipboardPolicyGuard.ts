import { isProxy } from "node:util/types";
import { MAX_CLIPBOARD_BYTES } from "./offlineClipboardGuard";

export const CLIPBOARD_COOLDOWN_MS = 500;

export interface OfflineClipboardPolicyOptions {
	readonly enabled?: boolean;
}

export type OfflineClipboardPolicy =
	| {
			readonly operation: "copy";
			readonly clipboardAllowed: boolean;
			readonly sensitivityLabel: "normal" | "personal" | "private" | "confidential" | "restricted";
	  }
	| { readonly operation: "paste"; readonly clipboardAllowed: boolean };

type SessionState = "locked" | "unlocked" | "suspended" | "revoked";
type DenialReason =
	| Exclude<SessionState, "unlocked">
	| "disabled"
	| "invalid-clock"
	| "clock-regression"
	| "rate-limited"
	| "clipboard-denied"
	| "copy-blocked"
	| "invalid-request"
	| "unsupported-mime"
	| "too-large"
	| "unsafe-paste";

function deny(reason: DenialReason) {
	return Object.freeze({ allowed: false, reason } as const);
}

function allow(operation: OfflineClipboardPolicy["operation"]) {
	return Object.freeze({ allowed: true, operation } as const);
}

export type OfflineClipboardPolicyDecision = ReturnType<typeof allow> | ReturnType<typeof deny>;

function plain(value: unknown): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		!Array.isArray(value) &&
		Object.getPrototypeOf(value) === Object.prototype
	);
}

function own(record: object, key: string): unknown {
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable === true && Object.hasOwn(field, "value") ? field.value : undefined;
}

function unsafePaste(text: string): boolean {
	// Treat every paste as external. URL parsers discard tabs and newlines.
	// Check the file scheme boundary before removing them so "profile:" is
	// ordinary text and a file URI on the next line still gets caught.
	if (/\bf[\t\r\n]*i[\t\r\n]*l[\t\r\n]*e\s*:/i.test(text)) return true;
	const literal = text.replace(/[\t\r\n]/g, "");
	return (
		/<[a-z!/?]/i.test(literal) ||
		/(?:javascript|vbscript)\s*:/i.test(literal) ||
		/data\s*:\s*(?:text\/html|image\/svg\+xml|application\/xhtml\+xml)/i.test(literal)
	);
}

function checkPayload(
	payload: unknown,
	operation: OfflineClipboardPolicy["operation"],
): DenialReason | null {
	if (!plain(payload) || Reflect.ownKeys(payload).length !== 2) return "invalid-request";
	if (own(payload, "mimeType") !== "text/plain") return "unsupported-mime";
	const text = own(payload, "text");
	if (typeof text !== "string") return "invalid-request";
	if (text.length > MAX_CLIPBOARD_BYTES || Buffer.byteLength(text, "utf8") > MAX_CLIPBOARD_BYTES) {
		return "too-large";
	}
	if (
		!text.trim() ||
		/(?![\t\r\n])[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(text)
	) {
		return "invalid-request";
	}
	if (operation === "paste" && unsafePaste(text)) return "unsafe-paste";
	return null;
}

/**
 * ADR-013 main only. Bind per authenticated login after sender validation.
 * Main supplies the operation, current DLP policy and monotonic milliseconds
 * independently of the { mimeType, text } snapshot. Only the normal label
 * permits export. Revoke before logout or switching accounts.
 * On approval use that same string immediately as literal text. Never re-read
 * the clipboard, invoke automatic edit roles, interpret markup or open URLs.
 */
export function createOfflineClipboardPolicyGuard(
	...config: [options?: OfflineClipboardPolicyOptions]
) {
	const [options] = config;
	const enabled =
		config.length === 1 &&
		plain(options) &&
		Reflect.ownKeys(options).length === 1 &&
		own(options, "enabled") === true;
	let state: SessionState = "locked";
	let lastSeenMs = 0;
	let lastAllowedMs: number | null = null;

	function decide(
		...args: [payload: unknown, policy: OfflineClipboardPolicy, nowMs: number]
	): OfflineClipboardPolicyDecision {
		if (!enabled) return deny("disabled");
		if (state === "revoked") return deny("revoked");
		if (args.length !== 3) return deny("invalid-request");
		const [payload, policy, nowMs] = args;
		if (!Number.isSafeInteger(nowMs) || nowMs < 0 || Object.is(nowMs, -0)) {
			return deny("invalid-clock");
		}
		if (nowMs < lastSeenMs) return deny("clock-regression");
		lastSeenMs = nowMs;
		if (state !== "unlocked") return deny(state);

		if (!plain(policy)) return deny("clipboard-denied");
		const operation = own(policy, "operation");
		if (
			(operation !== "copy" && operation !== "paste") ||
			Reflect.ownKeys(policy).length !== (operation === "copy" ? 3 : 2) ||
			own(policy, "clipboardAllowed") !== true
		) {
			return deny("clipboard-denied");
		}
		if (operation === "copy" && own(policy, "sensitivityLabel") !== "normal") {
			return deny("copy-blocked");
		}

		// Share one budget across directions and lock transitions. Only charge
		// successful admissions, using subtraction to avoid deadline overflow.
		if (lastAllowedMs !== null && nowMs - lastAllowedMs < CLIPBOARD_COOLDOWN_MS) {
			return deny("rate-limited");
		}
		const reason = checkPayload(payload, operation);
		if (reason) return deny(reason);
		lastAllowedMs = nowMs;
		return allow(operation);
	}

	function unlock(...args: []) {
		if (enabled && state !== "revoked" && args.length === 0) state = "unlocked";
	}

	function lock() {
		if (state === "unlocked") state = "locked";
	}

	function suspend() {
		if (state !== "revoked") state = "suspended";
	}

	function revoke() {
		state = "revoked";
	}

	return Object.freeze({ decide, unlock, lock, suspend, revoke });
}
