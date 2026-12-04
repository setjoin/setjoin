// Selftests for #710 C3 raw HTML title attribute ratchet (eslint-ratchets.mjs).

import { describe, expect, it } from 'vitest';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ESLint, RuleTester } from 'eslint';
import svelte from 'eslint-plugin-svelte';
import tseslint from 'typescript-eslint';
import {
	RAW_TITLE_ATTR_BASELINE,
	assertRatchetBaselineFilesExist,
	assertRatchetBaselineWellFormed,
	ratchetedNoRawTitleAttrRule,
	// eslint-ratchets.mjs is a plain .mjs config helper (allowJs:false).
	// @ts-expect-error — untyped .mjs import
} from '../../eslint-ratchets.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const webmailRoot = resolve(here, '../..');

const svelteParser = svelte.configs['flat/recommended'].find(
	(cfg) => cfg.languageOptions?.parser,
)?.languageOptions?.parser;

if (!svelteParser) {
	throw new Error('Could not resolve svelte-eslint-parser from eslint-plugin-svelte');
}

const svelteTester = new RuleTester({
	languageOptions: {
		parser: svelteParser,
		parserOptions: {
			parser: tseslint.parser,
		},
	},
});

const PLANTED_SVELTE = '/proj/src/lib/PlantedRawTitle.svelte';

svelteTester.run('setjoin-ratchet/no-raw-title-attr', ratchetedNoRawTitleAttrRule, {
	valid: [
		{
			// Semantic component title props (non-forwarding) are allowed.
			code: `<Dialog open title="Confirm" /><Card title="Info" /><EmptyState title="Empty" /><Drawer open title="Details" />`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
		},
		{
			// WCAG 4.1.2 / Svelte a11y requires title on <iframe>.
			code: `<iframe title="Email HTML content"></iframe>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
		},
		{
			// Accessible button without raw title attribute.
			code: `<button type="button" aria-label="Save">Save</button>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
		},
		{
			// Files outside src/ are outside ratchet scope.
			code: `<span title="outside">ok</span>`,
			filename: '/proj/e2e/fixture.svelte',
			options: [{ baseline: {} }],
		},
		{
			// Exact baseline match passes even when sibling attributes change.
			code: `<span class="updated" title="Legacy tip">text</span>`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRawTitle.svelte': {
							occurrences: ['<span title="Legacy tip">'],
							reason: 'grandfathered raw title attribute',
						},
					},
				},
			],
		},
		{
			// Multiset semantics allow duplicates only up to frozen count.
			code: `<span title="dup">a</span><span title="dup">b</span>`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRawTitle.svelte': {
							occurrences: ['<span title="dup">', '<span title="dup">'],
							reason: 'two grandfathered identical raw titles',
						},
					},
				},
			],
		},
	],
	invalid: [
		{
			// New raw HTML title in a clean file fails with noBaseline.
			code: `<span title="tip">Hello</span>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			// Shorthand {title} attribute on HTML element fails with noBaseline.
			code: `<script>let title = 'tip';</script><button {title}>Save</button>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			// Forwarding UI primitives spread ...rest onto native HTML elements.
			code: `<Button title="Save">Save</Button>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			// Dynamic <svelte:element> with raw title fails with noBaseline.
			code: `<script>let tag = 'span';</script><svelte:element this={tag} title="tip">x</svelte:element>`,
			filename: PLANTED_SVELTE,
			options: [{ baseline: {} }],
			errors: [{ messageId: 'noBaseline' }],
		},
		{
			// Adding a second raw title exceeds baseline multiset -> unknownOccurrence.
			code: `<span title="legacy">a</span><span title="extra">b</span>`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRawTitle.svelte': {
							occurrences: ['<span title="legacy">'],
							reason: 'single legacy raw title',
						},
					},
				},
			],
			errors: [{ messageId: 'unknownOccurrence' }],
		},
		{
			// Replacing an old raw title at equal count fails BOTH unknownOccurrence and staleBaseline.
			code: `<span title="replacement">b</span>`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRawTitle.svelte': {
							occurrences: ['<span title="legacy">'],
							reason: 'old raw title must be shrunk cleanly',
						},
					},
				},
			],
			errors: [{ messageId: 'unknownOccurrence' }, { messageId: 'staleBaseline' }],
		},
		{
			// Removing the last violation without shrinking the baseline fails staleBaseline.
			code: `<button type="button" aria-label="Save">Save</button>`,
			filename: PLANTED_SVELTE,
			options: [
				{
					baseline: {
						'src/lib/PlantedRawTitle.svelte': {
							occurrences: ['<span title="legacy">'],
							reason: 'now resolved; baseline entry must be deleted',
						},
					},
				},
			],
			errors: [{ messageId: 'staleBaseline' }],
		},
	],
});

describe('RAW_TITLE_ATTR_BASELINE integrity', () => {
	it('is well-formed and references only existing webmail source files', () => {
		expect(() => assertRatchetBaselineWellFormed(RAW_TITLE_ATTR_BASELINE, 'no-raw-title-attr')).not.toThrow();
		expect(() =>
			assertRatchetBaselineFilesExist(RAW_TITLE_ATTR_BASELINE, webmailRoot, 'no-raw-title-attr'),
		).not.toThrow();
	});
});

describe('live eslint.config.mjs raw title attribute ratchet', () => {
	const eslint = new ESLint({
		cwd: webmailRoot,
		overrideConfigFile: resolve(webmailRoot, 'eslint.config.mjs'),
	});

	async function lintSnippet(code: string, relativePath: string) {
		const [result] = await eslint.lintText(code, {
			filePath: resolve(webmailRoot, relativePath),
		});
		return result.messages;
	}

	it('rejects newly planted raw title attribute on HTML element in Svelte', async () => {
		const msgs = await lintSnippet(
			`<button type="button" title="Save">Save</button>\n`,
			'src/lib/PlantedRatchet.svelte',
		);
		expect(msgs.some((m) => m.ruleId === 'setjoin-ratchet/no-raw-title-attr' && m.severity === 2)).toBe(true);
	});

	it('allows WCAG iframe title and semantic component title props', async () => {
		const msgs = await lintSnippet(
			`<iframe title="Preview"></iframe>\n<Dialog open title="OK">x</Dialog>\n`,
			'src/lib/PlantedRatchet.svelte',
		);
		expect(msgs.some((m) => m.ruleId === 'setjoin-ratchet/no-raw-title-attr')).toBe(false);
	});
});
