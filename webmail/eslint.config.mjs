import js from '@eslint/js';
import playwright from 'eslint-plugin-playwright';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import { diffMultisetOccurrences, setjoinRatchetPlugin } from './eslint-ratchets.mjs';

const UNUSED_VARS_RULE = [
	'error',
	{
		argsIgnorePattern: '^_',
		varsIgnorePattern: '^_',
		caughtErrorsIgnorePattern: '^_',
		ignoreRestSiblings: true,
	},
];

// ── Route raw-fetch ratchet (WP5, decision 5A; retired to zero in #709) ─────
//
// Routes must load/save through the typed seams ($lib/http.ts, admin/transport.ts,
// admin/client.ts, jmap/client.ts, $lib/composables/settings-resource.svelte.ts,
// $lib/edge/client.ts) instead of hand-rolling fetch + res.ok + login-redirect
// chains. The 2026-09-30 census froze 20 route files / 71 raw fetch calls; WP5
// + #561 burned down 5 routes, and #709 retired all remaining 15 routes (40
// calls), bringing ROUTE_RAW_FETCH_BASELINE to zero (0 files / 0 calls).
//
// Any raw fetch(), window.fetch(), or globalThis.fetch() under src/routes/**
// (outside *.test.* / *.spec.* mocks) now fails lint immediately with noBaseline.
// Never silence this rule with in-file disables or re-add baseline entries.
const ROUTE_RAW_FETCH_BASELINE = {};

// Baseline validation: stale or unreasoned entries are rejected outright.
// Exported so the ratchet selftests pin the same rejection.
export function assertRouteRawFetchBaselineWellFormed(baseline) {
	for (const [file, entry] of Object.entries(baseline)) {
		if (
			!entry ||
			!Array.isArray(entry.calls) ||
			entry.calls.length < 1 ||
			!entry.calls.every((fp) => typeof fp === 'string' && fp.trim().length > 0) ||
			typeof entry.reason !== 'string' ||
			entry.reason.trim().length < 8
		) {
			throw new Error(
				`route-raw-fetch baseline entry '${file}' must carry a non-empty calls fingerprint array and a non-empty reason`
			);
		}
	}
}

assertRouteRawFetchBaselineWellFormed(ROUTE_RAW_FETCH_BASELINE);

function isRawFetchCallee(callee) {
	if (callee.type === 'Identifier') return callee.name === 'fetch';
	if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
		if (callee.property.name !== 'fetch') return false;
		return callee.object.type === 'Identifier' && (callee.object.name === 'window' || callee.object.name === 'globalThis');
	}
	return false;
}

// The call fingerprint: `<callee> <METHOD> <first-argument source>` with
// whitespace collapsed. Reformatting the call keeps the fingerprint; changing
// the callee (bare vs window./globalThis.), the method, or the URL/target
// expression changes it. Exported for the ratchet selftests.
export function rawFetchCallFingerprint(context, node) {
	const collapse = (text) => text.replace(/\s+/g, ' ').trim();
	const callee = collapse(context.sourceCode.getText(node.callee));
	const arg0 =
		node.arguments.length > 0 ? collapse(context.sourceCode.getText(node.arguments[0])) : '<no-arguments>';
	let method = 'GET';
	const init = node.arguments[1];
	if (init && init.type === 'ObjectExpression') {
		for (const prop of init.properties) {
			if (
				prop.type === 'Property' &&
				!prop.computed &&
				((prop.key.type === 'Identifier' && prop.key.name === 'method') ||
					(prop.key.type === 'Literal' && prop.key.value === 'method')) &&
				prop.value.type === 'Literal' &&
				typeof prop.value.value === 'string'
			) {
				method = String(prop.value.value).toUpperCase();
			}
		}
	}
	return `${callee} ${method} ${arg0}`;
}

// Named export: the ratchet's selftest drives this rule through RuleTester.
export const routeRawFetchRule = {
	meta: {
		type: 'problem',
		docs: {
			description:
				'Route-only raw-fetch ratchet: raw fetch, window.fetch and globalThis.fetch calls under src/routes/** are bound to EXACT frozen call fingerprints per file (WP5 decision 5A) — new calls, and replacements of grandfathered calls at an unchanged count, both fail. Route through $lib/http.ts or $lib/composables/settings-resource.svelte.ts instead.',
		},
		schema: [
			{
				type: 'object',
				properties: {
					baseline: {
						type: 'object',
						additionalProperties: {
							type: 'object',
							properties: {
								calls: { type: 'array', items: { type: 'string', minLength: 1 }, minItems: 1 },
								reason: { type: 'string' },
							},
							required: ['calls', 'reason'],
							additionalProperties: false,
						},
					},
				},
				additionalProperties: false,
			},
		],
		messages: {
			noBaseline:
				'Raw fetch() in a route has no baseline entry — route it through the $lib/http seam or the settings-resource composable (src/lib/composables/README.md). New raw route fetches fail this ratchet.',
			unknownCall:
				'Raw fetch() call [{{fingerprint}}] is not one of this route\'s frozen baseline fingerprints — replacing an old call with a new one fails the ratchet even at an unchanged count. Route it through the $lib/http seam / settings-resource composable. Frozen calls: {{calls}}. Baseline reason: {{reason}}',
			staleBaseline:
				'Baseline fingerprint(s) [{{missing}}] no longer exist in this route — the entry is STALE. Shrink the baseline (and the census in src/lib/composables/README.md) in the same change. Baseline reason: {{reason}}',
		},
	},
	create(context) {
		const filename = String(context.filename ?? '').replace(/\\/g, '/');
		const routeIdx = filename.indexOf('src/routes/');
		if (routeIdx === -1) return {};
		// Fetch mocks in route tests stay allowed.
		if (/\.(test|spec)\.[cm]?[jt]s$/.test(filename)) return {};
		const options = context.options[0] ?? {};
		const baseline = options.baseline ?? ROUTE_RAW_FETCH_BASELINE;
		const routePath = filename.slice(routeIdx + 'src/routes/'.length);
		const calls = [];
		return {
			CallExpression(node) {
				if (isRawFetchCallee(node.callee)) calls.push(node);
			},
			'Program:exit'() {
				const entry = baseline[routePath];
				if (!entry) {
					for (const node of calls) context.report({ node, messageId: 'noBaseline' });
					return;
				}
				// Multiset comparison: per-fingerprint counts must match exactly.
				// Occurrence i (0-based) of a fingerprint is covered iff the
				// baseline lists more than i copies of it — so a NEW call, a
				// REPLACEMENT at an unchanged count, and a DUPLICATE of a
				// grandfathered call all report unknownCall, while a removed
				// call leaves an unconsumed baseline fingerprint (stale below).
				const { unexpectedIndices, missing } = diffMultisetOccurrences(
					calls.map((node) => rawFetchCallFingerprint(context, node)),
					entry.calls,
				);
				for (const idx of unexpectedIndices) {
					const node = calls[idx];
					context.report({
						node,
						messageId: 'unknownCall',
						data: {
							fingerprint: rawFetchCallFingerprint(context, node),
							calls: entry.calls.join(' | '),
							reason: entry.reason,
						},
					});
				}
				if (missing.length > 0) {
					context.report({
						node: calls[0] ?? context.sourceCode.ast,
						messageId: 'staleBaseline',
						data: { missing: missing.join(' | '), reason: entry.reason },
					});
				}
			},
		};
	},
};

// Named exports for the ratchet's selftests (src/routes/route-raw-fetch.rule.test.ts).
export const routeRawFetchBaseline = ROUTE_RAW_FETCH_BASELINE;
export const routeRawFetchPlugin = { rules: { 'no-new-raw-fetch': routeRawFetchRule } };

// ── Lib raw-fetch rule (Issue #761 AC3) ─────────────────────────────────────
//
// All production library modules under src/lib/** must route HTTP calls through
// $lib/http.ts (httpRequest / typedFetch) or $lib/edge/client.ts, except the
// explicit low-level exemptions below.
const LIB_RAW_FETCH_EXEMPT = new Set([
	'src/lib/http.ts',
	'src/lib/auth/dpop.ts',
	'src/lib/native/sw-coordinator.ts',
	'src/service-worker.ts',
]);

export const libRawFetchRule = {
	meta: {
		type: 'problem',
		docs: {
			description:
				'Forbid raw fetch(), window.fetch(), and globalThis.fetch() inside src/lib/** outside explicit low-level exemptions; route through $lib/http.ts or $lib/edge/client.ts.',
		},
		schema: [],
		messages: {
			noRawFetch:
				'Raw fetch() inside src/lib/** is forbidden ({{fingerprint}}) — route through $lib/http.ts (httpRequest / typedFetch) or $lib/edge/client.ts so DPoP, 401 recovery, and remediation apply.',
		},
	},
	create(context) {
		const filename = String(context.filename ?? '').replace(/\\/g, '/');
		const libIdx = filename.indexOf('src/lib/');
		if (libIdx === -1) return {};
		if (/\.(test|spec)\.[cm]?[jt]s$/.test(filename) || filename.includes('/__tests__/')) {
			return {};
		}
		const relPath = filename.slice(libIdx);
		if (LIB_RAW_FETCH_EXEMPT.has(relPath)) return {};
		return {
			CallExpression(node) {
				if (isRawFetchCallee(node.callee)) {
					context.report({
						node,
						messageId: 'noRawFetch',
						data: { fingerprint: rawFetchCallFingerprint(context, node) },
					});
				}
			},
		};
	},
};

export const libRawFetchPlugin = { rules: { 'no-new-raw-fetch': libRawFetchRule } };

const DOM_SELECTOR_METHODS = new Set([
	'querySelector',
	'querySelectorAll',
	'closest',
	'matches',
]);
const ARIA_LABEL_ATTR_RE = /\[\s*aria-label\b/i;

function selectorText(node) {
	if (!node) return null;
	if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
	if (node.type === 'TemplateLiteral') {
		return node.quasis.map((q) => q.value.raw ?? '').join('');
	}
	return null;
}

/**
 * Ban DOM queries matching `[aria-label=...]` in production source so
 * cross-component hooks cannot break under EN/ZH/DE localization.
 */
export const noAriaLabelDomQueryRule = {
	meta: {
		type: 'problem',
		docs: {
			description:
				'Forbid querySelector/closest/matches selectors targeting localized [aria-label] attributes; use data-* attributes instead.',
		},
		messages: {
			noAriaLabelSelector:
				'Do not query DOM elements by [aria-label=...] ({{method}}), because aria-label is localized across EN/ZH/DE. Add and query a locale-independent data-* attribute instead.',
		},
		schema: [],
	},
	create(context) {
		const filename = String(context.filename ?? '').replace(/\\/g, '/');
		if (!filename.includes('src/')) return {};
		if (/\.(test|spec)\.[cm]?[jt]s$/.test(filename) || filename.includes('/__tests__/')) {
			return {};
		}
		return {
			CallExpression(node) {
				if (node.callee.type !== 'MemberExpression' || node.callee.computed) return;
				const prop = node.callee.property;
				if (!prop || prop.type !== 'Identifier' || !DOM_SELECTOR_METHODS.has(prop.name)) {
					return;
				}
				const sel = selectorText(node.arguments[0]);
				if (sel && ARIA_LABEL_ATTR_RE.test(sel)) {
					context.report({
						node: node.arguments[0] ?? node,
						messageId: 'noAriaLabelSelector',
						data: { method: prop.name },
					});
				}
			},
		};
	},
};

export const noAriaLabelDomQueryPlugin = {
	rules: { 'no-aria-label-dom-query': noAriaLabelDomQueryRule },
};

export default tseslint.config(
	{
		ignores: [
			'.svelte-kit/**',
			'build/**',
			'coverage/**',
			'node_modules/**',
			'playwright-report/**',
			'static/**',
			'test-results/**'
		]
	},
	js.configs.recommended,
	...tseslint.configs.recommended,
	...svelte.configs['flat/recommended'],
	{
		files: ['**/*.{js,mjs,mts,ts}'],
		languageOptions: {
			globals: {
				...globals.browser,
				...globals.node
			}
		},
		rules: {
			// TypeScript resolves names more accurately than ESLint's JS-only rule.
			'no-undef': 'off',
			'no-redeclare': 'off',
			'@typescript-eslint/no-explicit-any': 'off',
			'@typescript-eslint/no-unused-expressions': 'off',
			'@typescript-eslint/no-unused-vars': UNUSED_VARS_RULE
		}
	},
	{
		files: ['**/*.svelte.{js,ts}'],
		plugins: { 'setjoin-ratchet': setjoinRatchetPlugin },
		languageOptions: {
			parser: tseslint.parser
		},
		rules: {
			'no-useless-assignment': 'off',
			'svelte/no-navigation-without-resolve': 'off',
			'svelte/prefer-svelte-reactivity': 'off',
			'setjoin-ratchet/prefer-svelte-reactivity': 'error'
		}
	},
	{
		files: ['**/*.svelte'],
		plugins: { 'setjoin-ratchet': setjoinRatchetPlugin },
		languageOptions: {
			globals: globals.browser,
			parserOptions: {
				parser: tseslint.parser
			}
		},
		rules: {
			'no-undef': 'off',
			'@typescript-eslint/no-explicit-any': 'off',
			'@typescript-eslint/no-unused-expressions': 'off',
			'@typescript-eslint/no-unused-vars': UNUSED_VARS_RULE,
			'no-useless-assignment': 'off',
			// Tracked via #708 C1 ratchets / strict checks; remaining legacy migration
			// rules stay tracked separately.
			'svelte/no-navigation-without-resolve': 'off',
			'svelte/no-unused-svelte-ignore': 'error',
			'svelte/no-useless-children-snippet': 'off',
			'svelte/prefer-svelte-reactivity': 'off',
			'svelte/prefer-writable-derived': 'off',
			'svelte/require-each-key': 'off',
			'svelte/valid-prop-names-in-kit-pages': 'off',
			'setjoin-ratchet/require-each-key': 'error',
			'setjoin-ratchet/prefer-svelte-reactivity': 'error',
			'setjoin-ratchet/no-raw-title-attr': 'error'
		}
	},
	{
		// #708 C1: Type-aware promise safety across src/**/*.ts, e2e/**/*.ts, and rehearsal/**/*.ts.
		// Lint-latency benchmark (Windows NTFS): 32839 ms pre-C1 vs 161148 ms cold /
		// 84362 ms warm post-C1 (+51.5s warm, ~2.6x). Decision: keep .svelte templates
		// out of projectService to preserve the lint latency budget unless widened later.
		files: ['src/**/*.ts', 'e2e/**/*.ts', 'rehearsal/**/*.ts'],
		languageOptions: {
			parserOptions: {
				projectService: {
					allowDefaultProject: [
						'e2e/planted.spec.ts',
						'src/planted-type-aware.ts',
						'src/lib/warmup.ts',
						'src/lib/sample.ts',
						'src/routes/sample.test.ts',
						'src/lib/sample.spec.ts',
						'src/lib/__tests__/helper.ts',
					],
				},
				tsconfigRootDir: import.meta.dirname,
			}
		},
		rules: {
			'@typescript-eslint/no-floating-promises': 'error',
			'@typescript-eslint/no-misused-promises': 'error'
		}
	},
	{
		files: ['e2e/**/*.ts'],
		plugins: { playwright },
		rules: {
			'no-empty-pattern': 'off',
			'playwright/no-wait-for-timeout': 'error',
			'playwright/no-force-option': 'error',
			'playwright/no-networkidle': 'error',
			'playwright/missing-playwright-await': 'error',
			'playwright/no-element-handle': 'error',
			'playwright/no-skipped-test': ['error', { allowConditional: true }]
		}
	},
	{
		files: ['e2e/**/*.spec.ts'],
		rules: {
			'no-restricted-imports': [
				'error',
				{
					paths: [
						{
							name: '@playwright/test',
							allowTypeImports: true,
							message: "Import test, expect, and Playwright helpers from './fixtures/test' (or '../../fixtures/test' in subdirectories) instead of '@playwright/test' so the fail-closed browser error guard wraps every spec.",
						},
					],
				},
			],
		},
	},
	{
		files: ['**/*.test.ts'],
		rules: {
			'@typescript-eslint/no-this-alias': 'off',
			'no-useless-assignment': 'off'
		}
	},
	{
		files: [
			'src/lib/offline/recovery.ts',
			'src/lib/search/searchIntent.ts',
			'src/lib/validation.ts'
		],
		rules: {
			'no-control-regex': 'off'
		}
	},
	{
		// Route-only raw-fetch ratchet (WP5 decision 5A): see the baseline block
		// above. Test files stay exempt (fetch mocks are allowed) — enforced both
		// here and inside the rule so the selftests pin the same behavior.
		files: ['src/routes/**/*.{svelte,js,jsx,mjs,cjs,ts,tsx,mts,cts}'],
		ignores: ['src/routes/**/*.{test,spec}.{js,mjs,cjs,ts,mts,cts}'],
		plugins: { 'route-raw-fetch': routeRawFetchPlugin },
		rules: {
			'route-raw-fetch/no-new-raw-fetch': 'error'
		}
	},
	{
		// Lib raw-fetch rule (#761 AC3): forbid unexempted raw fetch() in src/lib/**.
		files: ['src/lib/**/*.{svelte,js,jsx,mjs,cjs,ts,tsx,mts,cts}'],
		ignores: [
			'src/lib/**/*.{test,spec}.{js,mjs,cjs,ts,mts,cts}',
			'src/lib/**/__tests__/**',
		],
		plugins: { 'lib-raw-fetch': libRawFetchPlugin },
		rules: {
			'lib-raw-fetch/no-new-raw-fetch': 'error',
		},
	},
	{
		// Locale-independent DOM hook enforcement (#689 retro) + browser-native
		// popup ban (#698) in production source (test files stay exempt).
		files: ['src/**/*.{svelte,js,mjs,ts}'],
		ignores: [
			'src/**/*.{test,spec}.{js,mjs,cjs,ts,mts,cts}',
			'src/**/__tests__/**'
		],
		plugins: { 'webmail-i18n': noAriaLabelDomQueryPlugin },
		rules: {
			'webmail-i18n/no-aria-label-dom-query': 'error',
			'no-restricted-globals': [
				'error',
				...[
					'alert',
					'confirm',
					'prompt'
				].map((name) => ({
					name,
					message: 'Browser-native popups (alert/confirm/prompt) are banned in production code; use Dialog, ConfirmDestructive, or showToast().'
				}))
			],
			'no-restricted-properties': [
				'error',
				...[
					['window', 'alert'],
					['window', 'confirm'],
					['window', 'prompt'],
					['globalThis', 'alert'],
					['globalThis', 'confirm'],
					['globalThis', 'prompt']
				].map(([object, property]) => ({
					object,
					property,
					message: 'Browser-native popups (alert/confirm/prompt) are banned in production code; use Dialog, ConfirmDestructive, or showToast().'
				}))
			]
		}
	},
	{
		// Prevent eager DevicePixelRatio -> window.matchMedia() crashes in jsdom/headless
		// environments (#972 / #1513 retro).
		files: ['src/**/*.{svelte,js,mjs,ts}'],
		rules: {
			'no-restricted-imports': [
				'error',
				{
					paths: [
						{
							name: 'svelte/reactivity/window',
							message: "Do not import from 'svelte/reactivity/window': its module initialization calls window.matchMedia() via DevicePixelRatio and crashes jsdom/headless environments. Use explicit guarded window listeners or browser-safe $state helpers instead."
						}
					]
				}
			]
		}
	},
	{
		// Catch Svelte 5 runes placed in plain .ts/.test.ts files at lint time instead of
		// failing at Vitest runtime with rune_outside_svelte (#1513 retro).
		files: ['src/**/*.{js,mjs,ts}'],
		ignores: [
			'src/**/*.svelte.{js,mjs,ts}',
			'src/**/*.svelte.{test,spec}.{js,mjs,ts}',
			'src/**/*.d.ts'
		],
		rules: {
			'no-restricted-syntax': [
				'error',
				{
					selector: 'CallExpression[callee.name=/^\\$(state|derived|effect|props|bindable|inspect)$/], MemberExpression[object.name=/^\\$(state|derived|effect|props|bindable|inspect)$/]',
					message: 'Svelte 5 runes only compile inside .svelte, .svelte.ts, or .svelte.test.ts files; rename this file accordingly.'
				}
			]
		}
	}
);
