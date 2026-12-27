import { isProxy } from "node:util/types";

export const MAX_CUSTOM_WORDS = 1024;
export const MAX_CUSTOM_WORD_BYTES = 128;
export const MAX_CUSTOM_DICTIONARY_BYTES = 64 * 1024;
const LOCALES = ["en-US", "de-DE", "zh-CN"] as const;

export interface OfflineSpellcheckOptions {
	readonly enabled?: boolean;
}

export interface OfflineDictionary {
	readonly installedLocale: string;
	readonly downloadsDisabled: boolean;
}

/** Main's current count and sum of UTF-8 word bytes, excluding storage overhead. */
export interface OfflineCustomWordUsage {
	readonly wordCount: number;
	readonly totalBytes: number;
}

function deny<Reason extends string>(reason: Reason) {
	return Object.freeze({ allowed: false, reason } as const);
}

export type OfflineDictionaryDecision =
	| Readonly<{ allowed: false; reason: "disabled" | "invalid-locale" | "dictionary-unavailable" }>
	| Readonly<{ allowed: true; locale: (typeof LOCALES)[number] }>;

export type OfflineCustomWordDecision =
	| Readonly<{
			allowed: false;
			reason: "disabled" | "invalid-word" | "invalid-usage" | "dictionary-full";
	  }>
	| Readonly<{ allowed: true; word: string }>;

function plain(value: unknown, size: number): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		Object.getPrototypeOf(value) === Object.prototype &&
		Reflect.ownKeys(value).length === size
	);
}

function own(record: object, key: string): unknown {
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable === true && Object.hasOwn(field, "value") ? field.value : undefined;
}

function count(value: unknown): value is number {
	return (
		typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0)
	);
}

// Keep the original spelling. Only allow internal apostrophes and hyphens.
// Some invisible characters (including U+034F) are themselves combining marks.
function validWord(word: string): boolean {
	return (
		word.length <= MAX_CUSTOM_WORD_BYTES &&
		!/\p{Default_Ignorable_Code_Point}/u.test(word) &&
		/^\p{L}[\p{L}\p{M}\p{Nd}]*(?:['’-]\p{L}[\p{L}\p{M}\p{Nd}]*)*$/u.test(word)
	);
}

/**
 * ADR-013 main only, behind sender validation. Main must verify the installed
 * dictionary and block downloads independently. Electron's list of supported
 * languages does not prove local availability. Never fall back to a download.
 * Serialize each add with a fresh usage snapshot and the native write under
 * the same dictionary lock. Keep words and decisions off logs and IPC.
 */
export function createOfflineSpellcheckGuard(...config: [options?: OfflineSpellcheckOptions]) {
	const options = config[0];
	const enabled = config.length === 1 && plain(options, 1) && own(options, "enabled") === true;

	function selectDictionary(
		...args: [locale: unknown, local: OfflineDictionary]
	): OfflineDictionaryDecision {
		if (!enabled) return deny("disabled");
		const [requested, local] = args;
		const locale = LOCALES.find((code) => code === requested);
		if (args.length !== 2 || !locale) return deny("invalid-locale");
		if (
			!plain(local, 2) ||
			own(local, "installedLocale") !== locale ||
			own(local, "downloadsDisabled") !== true
		) {
			return deny("dictionary-unavailable");
		}
		return Object.freeze({ allowed: true, locale } as const);
	}

	function addWord(
		...args: [word: unknown, usage: OfflineCustomWordUsage]
	): OfflineCustomWordDecision {
		if (!enabled) return deny("disabled");
		const [word, usage] = args;
		if (args.length !== 2 || typeof word !== "string" || !validWord(word)) {
			return deny("invalid-word");
		}
		const wordBytes = Buffer.byteLength(word, "utf8");
		if (wordBytes > MAX_CUSTOM_WORD_BYTES) return deny("invalid-word");
		if (!plain(usage, 2)) return deny("invalid-usage");
		const words = own(usage, "wordCount");
		const bytes = own(usage, "totalBytes");
		if (!count(words) || !count(bytes)) return deny("invalid-usage");
		if (words >= MAX_CUSTOM_WORDS || bytes >= MAX_CUSTOM_DICTIONARY_BYTES) {
			return deny("dictionary-full");
		}
		if (bytes < words || bytes > words * MAX_CUSTOM_WORD_BYTES) return deny("invalid-usage");
		if (wordBytes > MAX_CUSTOM_DICTIONARY_BYTES - bytes) {
			return deny("dictionary-full");
		}
		return Object.freeze({ allowed: true, word } as const);
	}

	return Object.freeze({ selectDictionary, addWord });
}
