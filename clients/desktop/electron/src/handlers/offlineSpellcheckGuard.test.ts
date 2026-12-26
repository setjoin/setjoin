import { describe, expect, it, vi } from "vitest";
import {
	createOfflineSpellcheckGuard,
	MAX_CUSTOM_DICTIONARY_BYTES,
	MAX_CUSTOM_WORD_BYTES,
	MAX_CUSTOM_WORDS,
	type OfflineCustomWordDecision,
	type OfflineDictionaryDecision,
} from "./offlineSpellcheckGuard";

const enabled = { enabled: true };
const local = { installedLocale: "en-US", downloadsDisabled: true };
const empty = { wordCount: 0, totalBytes: 0 };
const privateUrl = "https://example.invalid/private-marker.bdic";

function denied(decision: OfflineDictionaryDecision | OfflineCustomWordDecision, reason: string) {
	expect(decision).toStrictEqual({ allowed: false, reason });
	expect(Reflect.ownKeys(decision)).toEqual(["allowed", "reason"]);
	expect(Object.isFrozen(decision)).toBe(true);
}

function malformed(record: object, trap: () => never): unknown[] {
	const revoked = Proxy.revocable(record, {});
	revoked.revoke();
	return [
		null,
		undefined,
		[],
		{},
		Object.create(record),
		Object.assign(Object.create(null), record),
		{ ...record, url: privateUrl },
		{ ...record, [Symbol()]: true },
		Object.defineProperty({ ...record }, "extra", { value: privateUrl }),
		new Proxy(record, {
			get: trap,
			getPrototypeOf: trap,
			ownKeys: trap,
			getOwnPropertyDescriptor: trap,
		}),
		revoked.proxy,
		...Object.keys(record).flatMap((key) => [
			Object.defineProperty({ ...record }, key, { enumerable: false }),
			Object.defineProperty({ ...record }, key, { get: trap }),
		]),
	];
}

describe("offline spellcheck policy", () => {
	it("defaults off and snapshots exactly one plain, explicit opt-in", () => {
		const trap = vi.fn(() => {
			throw new Error(privateUrl);
		});
		const off = createOfflineSpellcheckGuard();
		denied(off.selectDictionary("en-US", local), "disabled");
		denied(off.addWord("private-marker", empty), "disabled");
		for (const options of [
			...malformed(enabled, trap),
			{ enabled: false },
			{ enabled: 1 },
			{ enabled: "true" },
		]) {
			const guard = Reflect.apply(createOfflineSpellcheckGuard, null, [options]);
			denied(guard.selectDictionary("en-US", local), "disabled");
			denied(guard.addWord("private-marker", empty), "disabled");
		}
		const extra = Reflect.apply(createOfflineSpellcheckGuard, null, [enabled, enabled]);
		denied(extra.addWord("private-marker", empty), "disabled");
		expect(trap).not.toHaveBeenCalled();

		const options = { enabled: true };
		const guard = createOfflineSpellcheckGuard(options);
		options.enabled = false;
		expect(Object.isFrozen(guard)).toBe(true);
		expect(guard.selectDictionary("en-US", local).allowed).toBe(true);
	});

	it("rejects ambiguous native snapshots without executing getters or proxy traps", () => {
		const trap = vi.fn(() => {
			throw new Error(privateUrl);
		});
		const { selectDictionary, addWord } = createOfflineSpellcheckGuard(enabled);
		for (const source of malformed(local, trap)) {
			denied(Reflect.apply(selectDictionary, null, ["en-US", source]), "dictionary-unavailable");
		}
		for (const usage of malformed(empty, trap)) {
			denied(Reflect.apply(addWord, null, ["private-marker", usage]), "invalid-usage");
		}
		const hostile = { toString: trap, valueOf: trap };
		for (const input of [hostile, new Proxy(hostile, { get: trap, getPrototypeOf: trap })]) {
			denied(selectDictionary(input, local), "invalid-locale");
			denied(addWord(input, empty), "invalid-word");
		}
		expect(trap).not.toHaveBeenCalled();
	});
});

describe("offline dictionaries", () => {
	const { selectDictionary } = createOfflineSpellcheckGuard(enabled);

	it("requires an exact local match and independent download blocking", () => {
		for (const locale of ["en-US", "de-DE", "zh-CN"]) {
			const source = { ...local, installedLocale: locale };
			const decision = selectDictionary(locale, source);
			expect(decision).toStrictEqual({ allowed: true, locale });
			expect(Object.isFrozen(decision)).toBe(true);
			for (const downloadsDisabled of [false, undefined, 1, "true"]) {
				const input = { ...source, downloadsDisabled };
				denied(Reflect.apply(selectDictionary, null, [locale, input]), "dictionary-unavailable");
			}
		}
		denied(selectDictionary("de-DE", local), "dictionary-unavailable");
		denied(
			selectDictionary("en-US", { ...local, installedLocale: privateUrl }),
			"dictionary-unavailable",
		);
	});

	it("never normalizes, negotiates or accepts a URL or extra arguments", () => {
		for (const locale of [
			null,
			false,
			1,
			["en-US"],
			{ locale: "en-US" },
			"",
			"en",
			"en-us",
			"en_US",
			"en-GB",
			"fr-FR",
			"en-US-x-test",
			" en-US",
			"en-US\n",
			"en-US\u200b",
			"en-US\u0000",
			"__proto__",
			"../en-US.bdic",
			"file:///en-US.bdic",
			privateUrl,
		]) {
			denied(
				selectDictionary(locale, { ...local, installedLocale: String(locale) }),
				"invalid-locale",
			);
		}
		for (const args of [[], ["en-US"], ["en-US", local, privateUrl]]) {
			denied(Reflect.apply(selectDictionary, null, args), "invalid-locale");
		}
	});
});

describe("offline custom words", () => {
	const { addWord } = createOfflineSpellcheckGuard(enabled);

	it("preserves spelling and admits exact UTF-8 byte fits", () => {
		const exact = "é".repeat(MAX_CUSTOM_WORD_BYTES / 2);
		for (const word of ["SetJoin", "co-op", "O’Neill", "can't", "邮件", "Gru\u0308ße", exact]) {
			const decision = addWord(word, empty);
			expect(decision).toStrictEqual({ allowed: true, word });
			expect(Object.isFrozen(decision)).toBe(true);
		}
		denied(addWord(`${exact}a`, empty), "invalid-word");
		denied(addWord("a".repeat(MAX_CUSTOM_WORD_BYTES + 1), empty), "invalid-word");
	});

	it("rejects controls, bidi marks, invisible characters and malformed Unicode anywhere", () => {
		for (const char of [
			"\0",
			"\t",
			"\n",
			"\r",
			"\u007f",
			"\u0085",
			"\u00ad",
			"\u034f",
			"\u061c",
			"\u180e",
			"\u200b",
			"\u200c",
			"\u200d",
			"\u200f",
			"\u2028",
			"\u2029",
			"\u202e",
			"\u2060",
			"\u2066",
			"\u2069",
			"\ufeff",
			"\ud800",
			"\udfff",
			"\u{e0061}",
		]) {
			for (const word of [`${char}word`, `wo${char}rd`, `word${char}`]) {
				denied(addWord(word, empty), "invalid-word");
			}
		}
	});

	it("denies non-words and ambiguous requests without returning entries or URLs", () => {
		for (const word of [
			null,
			undefined,
			42,
			true,
			["word"],
			{ word: "private-marker" },
			"",
			" ",
			"two words",
			" word",
			"word ",
			"wo\u00a0rd",
			"-",
			"-word",
			"word-",
			"a--b",
			privateUrl,
		]) {
			denied(addWord(word, empty), "invalid-word");
		}
		for (const args of [[], ["private-marker"], ["private-marker", empty, privateUrl]]) {
			denied(Reflect.apply(addWord, null, args), "invalid-word");
		}
	});

	it("checks the count and remaining UTF-8 bytes independently before each write", () => {
		const last = { wordCount: MAX_CUSTOM_WORDS - 1, totalBytes: MAX_CUSTOM_DICTIONARY_BYTES - 3 };
		denied(addWord("äö", last), "dictionary-full");
		expect(addWord("字", last).allowed).toBe(true);
		denied(
			addWord("private-marker", { ...last, totalBytes: MAX_CUSTOM_DICTIONARY_BYTES }),
			"dictionary-full",
		);
		denied(
			addWord("private-marker", { wordCount: MAX_CUSTOM_WORDS, totalBytes: 4096 }),
			"dictionary-full",
		);
		denied(addWord("word", { ...last, wordCount: Number.MAX_SAFE_INTEGER }), "dictionary-full");
		denied(addWord("word", { ...last, totalBytes: Number.MAX_SAFE_INTEGER }), "dictionary-full");
	});

	it("rejects noncanonical and inconsistent native usage", () => {
		for (const value of [-0, -1, 0.5, NaN, Infinity, 2 ** 53, "0", 0n, false, null, undefined]) {
			for (const key of ["wordCount", "totalBytes"]) {
				denied(addWord("private-marker", { ...empty, [key]: value }), "invalid-usage");
			}
		}
		denied(addWord("word", { wordCount: 2, totalBytes: 1 }), "invalid-usage");
		denied(
			addWord("word", { wordCount: 1, totalBytes: MAX_CUSTOM_WORD_BYTES + 1 }),
			"invalid-usage",
		);
	});
});
