/// <reference types="node" />
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, relative } from 'node:path';

/**
 * Spacing-token contract lint & full-SPA ratchet (DESIGN.md §4/§7).
 *
 * The token-only contract extends from colour to SPACING: component `<style>`
 * blocks must express gap/padding/margin/height/width/inset via the 4px-grid
 * spacing + layout tokens (`--space-*`, `--row-height`, `--control-height*`,
 * `--sidebar-width`, ...), not raw px/rem/em.
 *
 * Enforcement:
 * 1. All UI primitives (`src/lib/components/ui/*.svelte`) have **zero**
 *    non-hairline raw-px spacing violations (no baseline entries permitted).
 * 2. All other SPA components (`src/**\/*.svelte`) are governed by an
 *    exact-occurrence multiset ratchet (`spacing-lint-baseline.json`):
 *    - Any new raw-px declaration fails (addition-blocking).
 *    - Replacing an old raw-px declaration at an unchanged count fails
 *      (exact fingerprint multiset).
 *    - Removing a legacy declaration without shrinking/removing its baseline
 *      entry fails (stale-baseline check).
 *    - Documented exceptions: `±1px` hairlines (`1px`, `-1px`), `var(--token)`
 *      and token-only `calc(...)`/`min(...)` expressions, media/container query
 *      preludes, CSS comments, and non-px/rem/em units (`0`, `%`, `vh`, `ch`).
 */

const uiDir = dirname(fileURLToPath(import.meta.url)); // src/lib/components/ui
const srcDir = join(uiDir, '../../..'); // src
const baselinePath = join(uiDir, 'spacing-lint-baseline.json');

const GOVERNED_PROPS = new Set([
	'gap',
	'row-gap',
	'column-gap',
	'padding',
	'padding-top',
	'padding-right',
	'padding-bottom',
	'padding-left',
	'margin',
	'margin-top',
	'margin-right',
	'margin-bottom',
	'margin-left',
	'height',
	'min-height',
	'max-height',
	'width',
	'min-width',
	'max-width',
	'top',
	'right',
	'bottom',
	'left',
	'inset',
]);

export function extractStyleBlocks(svelteSource: string): string[] {
	const blocks: string[] = [];
	const re = /<style[^>]*>([\s\S]*?)<\/style>/g;
	let m: RegExpExecArray | null;
	while ((m = re.exec(svelteSource)) !== null) {
		blocks.push(m[1]);
	}
	return blocks;
}

function stripCssComments(css: string): string {
	return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

/**
 * Iteratively strip `var(--token)` and nested token-only `var(--a, var(--b))`
 * calls while preserving any `var(--token, <literal>)` fallback so literal
 * fallbacks like `var(--space-2, 6px)` are still detected.
 */
function stripTokenOnlyVars(value: string): string {
	let stripped = value;
	let prev: string;
	do {
		prev = stripped;
		stripped = stripped.replace(/var\(\s*--[A-Za-z0-9_-]+\s*(?:,\s*)?\)/g, '');
	} while (stripped !== prev);
	return stripped;
}

export function extractRawSpacingOccurrences(svelteSource: string): string[] {
	const occurrences: string[] = [];
	for (const rawBlock of extractStyleBlocks(svelteSource)) {
		const clean = stripCssComments(rawBlock);
		let buf = '';
		let parenDepth = 0;
		let quote: '"' | "'" | null = null;

		const flushDecl = (chunk: string) => {
			const colon = chunk.indexOf(':');
			if (colon === -1) return;
			const prop = chunk.slice(0, colon).trim().toLowerCase();
			if (!GOVERNED_PROPS.has(prop)) return;
			const val = chunk.slice(colon + 1).replace(/\s+/g, ' ').trim();
			if (!val) return;
			const stripped = stripTokenOnlyVars(val);
			const rawDims = stripped.match(/-?\d*\.?\d+(?:px|rem|em)\b/g) ?? [];
			const hasViolation = rawDims.some(
				(dim) => !(dim.endsWith('px') && Math.abs(parseFloat(dim)) === 1),
			);
			if (hasViolation) {
				occurrences.push(`${prop}: ${val}`);
			}
		};

		for (let i = 0; i < clean.length; i += 1) {
			const ch = clean[i];
			if (quote) {
				buf += ch;
				if (ch === '\\' && i + 1 < clean.length) {
					buf += clean[++i];
				} else if (ch === quote) {
					quote = null;
				}
				continue;
			}
			if (ch === '"' || ch === "'") {
				quote = ch;
				buf += ch;
			} else if (ch === '(') {
				parenDepth += 1;
				buf += ch;
			} else if (ch === ')') {
				parenDepth = Math.max(0, parenDepth - 1);
				buf += ch;
			} else if (parenDepth === 0 && ch === '{') {
				// Discard selector or @media/@container/@supports prelude.
				buf = '';
			} else if (parenDepth === 0 && (ch === ';' || ch === '}')) {
				flushDecl(buf);
				buf = '';
			} else {
				buf += ch;
			}
		}
	}
	return occurrences.sort();
}

function countBy(items: readonly string[]): Map<string, number> {
	const counts = new Map<string, number>();
	for (const item of items) {
		counts.set(item, (counts.get(item) ?? 0) + 1);
	}
	return counts;
}

export function diffSpacingMultiset(
	actual: readonly string[],
	expected: readonly string[],
): { unexpected: string[]; missing: string[] } {
	const expectedCounts = countBy(expected);
	const seen = new Map<string, number>();
	const unexpected: string[] = [];

	for (const fp of actual) {
		const count = seen.get(fp) ?? 0;
		seen.set(fp, count + 1);
		if (count >= (expectedCounts.get(fp) ?? 0)) {
			unexpected.push(fp);
		}
	}

	const missing: string[] = [];
	for (const [fp, expectedCount] of expectedCounts) {
		const present = seen.get(fp) ?? 0;
		for (let i = present; i < expectedCount; i += 1) {
			missing.push(fp);
		}
	}

	return { unexpected: unexpected.sort(), missing: missing.sort() };
}

export function evaluateSpacingRatchet(
	filesToSource: Record<string, string>,
	baseline: Record<string, string[]>,
): string[] {
	const errors: string[] = [];

	for (const [file, entries] of Object.entries(baseline)) {
		if (file.includes('\\') || file.startsWith('src/') || !file.endsWith('.svelte')) {
			errors.push(`Invalid baseline key '${file}': must be a POSIX src-relative .svelte path`);
			continue;
		}
		if (file.startsWith('lib/components/ui/')) {
			errors.push(`UI primitive '${file}' must have zero raw-px spacing and cannot carry a baseline entry`);
			continue;
		}
		if (!Array.isArray(entries) || entries.length === 0 || !entries.every((e) => typeof e === 'string' && e.trim().length > 0)) {
			errors.push(`Baseline entry '${file}' must be a non-empty array of declaration fingerprints`);
			continue;
		}
		if (!(file in filesToSource)) {
			errors.push(`Stale baseline entry '${file}': file does not exist on disk`);
		}
	}

	for (const [file, source] of Object.entries(filesToSource).sort(([a], [b]) => a.localeCompare(b))) {
		const actual = extractRawSpacingOccurrences(source);
		if (file.startsWith('lib/components/ui/')) {
			if (actual.length > 0) {
				errors.push(
					`UI primitive '${file}' introduced raw-px spacing [${actual.join(' | ')}] — use --space-* / layout tokens`,
				);
			}
			continue;
		}

		const expected = baseline[file];
		if (!expected) {
			if (actual.length > 0) {
				errors.push(
					`'${file}' has no spacing baseline and introduced raw-px spacing [${actual.join(' | ')}] — use --space-* / layout tokens`,
				);
			}
			continue;
		}

		const { unexpected, missing } = diffSpacingMultiset(actual, expected);
		if (unexpected.length > 0) {
			errors.push(
				`'${file}' introduced/changed raw-px spacing [${unexpected.join(' | ')}] not in frozen baseline — use --space-* / layout tokens`,
			);
		}
		if (missing.length > 0) {
			errors.push(
				`'${file}' removed legacy raw-px spacing [${missing.join(' | ')}] — shrink or delete its spacing-lint-baseline.json entry`,
			);
		}
	}

	return errors;
}

function collectSvelteFiles(dir: string): Record<string, string> {
	const out: Record<string, string> = {};
	const walk = (cur: string) => {
		for (const ent of readdirSync(cur, { withFileTypes: true })) {
			const full = join(cur, ent.name);
			if (ent.isDirectory()) {
				walk(full);
			} else if (ent.name.endsWith('.svelte')) {
				const rel = relative(srcDir, full).replace(/\\/g, '/');
				out[rel] = readFileSync(full, 'utf-8');
			}
		}
	};
	walk(dir);
	return out;
}

const allSvelteFiles = collectSvelteFiles(srcDir);
const uiPrimitives = Object.keys(allSvelteFiles)
	.filter((rel) => rel.startsWith('lib/components/ui/'))
	.map((rel) => rel.slice('lib/components/ui/'.length))
	.sort();
const spaBaseline = JSON.parse(readFileSync(baselinePath, 'utf-8')) as Record<string, string[]>;

describe('spacing-lint engine (planted violations & documented exceptions)', () => {
	it('allows documented hairline, token-only, prelude, comment, and non-px unit exceptions', () => {
		const cleanSvelte = `
			<style>
				/* padding: 16px; margin: 24px; */
				.box {
					width: 1px;
					margin-top: -1px;
					padding: 1px var(--space-2);
					gap: calc(var(--space-1) + var(--space-0-5));
					color: var(--text-primary);
					max-width: min(var(--tooltip-max-width), calc(100vw - var(--space-4)));
					height: var(--row-height, var(--space-8));
					padding-left: 0;
					min-width: 100%;
					max-height: 82vh;
				}
				.box::before {
					content: "padding: 12px; margin: 8px;";
				}
				@media (max-width: 767px) {
					.box {
						width: 100vw;
					}
				}
				@container (min-width: 400px) {
					.box {
						gap: var(--space-3);
					}
				}
			</style>
		`;
		expect(extractRawSpacingOccurrences(cleanSvelte)).toEqual([]);
	});

	it('detects raw px/rem/em spacing including inside literal var(--token, 6px) fallbacks', () => {
		const badSvelte = `
			<style>
				.a { gap: var(--space-2, 6px); padding: 12px 16px; margin-left: 1.5rem; }
			</style>
		`;
		expect(extractRawSpacingOccurrences(badSvelte)).toEqual([
			'gap: var(--space-2, 6px)',
			'margin-left: 1.5rem',
			'padding: 12px 16px',
		]);
	});

	it('rejects newly planted raw-px spacing in a clean SPA component', () => {
		const errors = evaluateSpacingRatchet(
			{ 'routes/demo/+page.svelte': '<style>.x { padding: 12px; }</style>' },
			{},
		);
		expect(errors).toHaveLength(1);
		expect(errors[0]).toMatch(/has no spacing baseline.*padding: 12px/);
	});

	it('rejects raw-px spacing in any UI primitive even if baselined', () => {
		const errors = evaluateSpacingRatchet(
			{ 'lib/components/ui/Demo.svelte': '<style>.x { gap: 6px; }</style>' },
			{ 'lib/components/ui/Demo.svelte': ['gap: 6px'] },
		);
		expect(errors.length).toBeGreaterThanOrEqual(2);
		expect(errors.some((e) => e.includes('cannot carry a baseline entry'))).toBe(true);
		expect(errors.some((e) => e.includes('introduced raw-px spacing [gap: 6px]'))).toBe(true);
	});

	it('rejects adding a duplicate raw-px declaration beyond the frozen multiset', () => {
		const errors = evaluateSpacingRatchet(
			{ 'lib/components/Foo.svelte': '<style>.a { gap: 8px; } .b { gap: 8px; }</style>' },
			{ 'lib/components/Foo.svelte': ['gap: 8px'] },
		);
		expect(errors).toEqual([
			`'lib/components/Foo.svelte' introduced/changed raw-px spacing [gap: 8px] not in frozen baseline — use --space-* / layout tokens`,
		]);
	});

	it('rejects replacing a legacy declaration at an unchanged count (both unexpected and stale)', () => {
		const errors = evaluateSpacingRatchet(
			{ 'lib/components/Foo.svelte': '<style>.a { padding: 16px; }</style>' },
			{ 'lib/components/Foo.svelte': ['padding: 12px'] },
		);
		expect(errors).toHaveLength(2);
		expect(errors[0]).toMatch(/introduced\/changed.*padding: 16px/);
		expect(errors[1]).toMatch(/removed legacy.*padding: 12px/);
	});

	it('rejects removing a legacy declaration without shrinking the baseline entry', () => {
		const errors = evaluateSpacingRatchet(
			{ 'lib/components/Foo.svelte': '<style>.a { padding: var(--space-3); }</style>' },
			{ 'lib/components/Foo.svelte': ['padding: 12px'] },
		);
		expect(errors).toEqual([
			`'lib/components/Foo.svelte' removed legacy raw-px spacing [padding: 12px] — shrink or delete its spacing-lint-baseline.json entry`,
		]);
	});

	it('rejects orphaned, non-POSIX, or empty baseline entries', () => {
		const errors = evaluateSpacingRatchet(
			{},
			{
				'lib/components/Missing.svelte': ['gap: 8px'],
				'lib\\components\\Win.svelte': ['gap: 8px'],
				'lib/components/Empty.svelte': [],
			},
		);
		expect(errors).toHaveLength(3);
	});
});

describe('spacing-token contract — zero-baseline UI primitives + full-SPA ratchet', () => {
	it('discovers all UI primitives and full webmail Svelte SPA components on disk', () => {
		expect(uiPrimitives.length).toBeGreaterThanOrEqual(26);
		expect(Object.keys(allSvelteFiles).length).toBeGreaterThanOrEqual(250);
	});

	for (const file of uiPrimitives) {
		it(`ui/${file}: has zero non-hairline raw-px spacing`, () => {
			const rel = `lib/components/ui/${file}`;
			expect(extractRawSpacingOccurrences(allSvelteFiles[rel])).toEqual([]);
		});
	}

	it('enforces the exact-occurrence spacing ratchet across all webmail Svelte components', () => {
		expect(evaluateSpacingRatchet(allSvelteFiles, spaBaseline)).toEqual([]);
	});

	it('fails red when a regression is injected into the live SPA file map against spaBaseline', () => {
		const mutated = {
			...allSvelteFiles,
			'lib/components/ui/Button.svelte': `${allSvelteFiles['lib/components/ui/Button.svelte']}\n<style>.planted { gap: 14px; }</style>`,
			'routes/+layout.svelte': `${allSvelteFiles['routes/+layout.svelte']}\n<style>.planted { padding: 14px; }</style>`,
		};
		const errors = evaluateSpacingRatchet(mutated, spaBaseline);
		expect(errors.some((e) => e.includes('lib/components/ui/Button.svelte') && e.includes('gap: 14px'))).toBe(true);
		expect(errors.some((e) => e.includes('routes/+layout.svelte') && e.includes('padding: 14px'))).toBe(true);
	});
});
