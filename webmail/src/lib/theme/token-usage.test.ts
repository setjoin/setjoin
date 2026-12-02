/// <reference types="node" />
import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

interface TokenUsageBaseline {
	unknownTokens: Record<string, string[]>;
	literalFallbacks: Record<string, number>;
}

interface VarCall {
	name: string;
	fallback: string | null;
}

const themeDir = dirname(fileURLToPath(import.meta.url));
const srcDir = join(themeDir, '../..');
const baseline = JSON.parse(
	readFileSync(join(themeDir, 'token-usage-baseline.json'), 'utf-8'),
) as TokenUsageBaseline;

function stripCssComments(css: string): string {
	return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

function walkFiles(dir: string, exts: ReadonlySet<string>): string[] {
	if (!existsSync(dir)) return [];
	const out: string[] = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const full = join(dir, entry.name);
		if (entry.isDirectory()) {
			out.push(...walkFiles(full, exts));
		} else if (entry.isFile()) {
			const dot = entry.name.lastIndexOf('.');
			if (dot !== -1 && exts.has(entry.name.slice(dot))) {
				out.push(full);
			}
		}
	}
	return out.sort((a, b) => toPosixRel(a).localeCompare(toPosixRel(b)));
}

function toPosixRel(fullPath: string): string {
	return relative(srcDir, fullPath).replace(/\\/g, '/');
}

function extractStyleBlocks(svelteSource: string): string[] {
	const blocks: string[] = [];
	const re = /<style[^>]*>([\s\S]*?)<\/style>/g;
	let m: RegExpExecArray | null;
	while ((m = re.exec(svelteSource)) !== null) {
		blocks.push(m[1]);
	}
	return blocks;
}

export function findCssVarCalls(cssText: string): VarCall[] {
	const cleaned = stripCssComments(cssText);
	const calls: VarCall[] = [];
	let i = 0;
	while (i < cleaned.length) {
		const idx = cleaned.indexOf('var(', i);
		if (idx === -1) break;
		const prev = idx > 0 ? cleaned[idx - 1] : '';
		if (prev && /[A-Za-z0-9_-]/.test(prev)) {
			i = idx + 4;
			continue;
		}
		let depth = 1;
		let j = idx + 4;
		while (j < cleaned.length && depth > 0) {
			if (cleaned[j] === '(') depth += 1;
			else if (cleaned[j] === ')') depth -= 1;
			j += 1;
		}
		const inner = cleaned.slice(idx + 4, j - 1).trim();
		let commaPos = -1;
		let nestedDepth = 0;
		for (let k = 0; k < inner.length; k += 1) {
			if (inner[k] === '(') nestedDepth += 1;
			else if (inner[k] === ')') nestedDepth -= 1;
			else if (inner[k] === ',' && nestedDepth === 0) {
				commaPos = k;
				break;
			}
		}
		const name = (commaPos !== -1 ? inner.slice(0, commaPos) : inner).trim();
		const fallback = commaPos !== -1 ? inner.slice(commaPos + 1).trim() : null;
		if (name.startsWith('--')) {
			calls.push({ name, fallback });
		}
		i = idx + 4;
	}
	return calls;
}

export function collectDeclaredTokens(rootDir: string): Set<string> {
	const declared = new Set<string>();
	const files = walkFiles(rootDir, new Set(['.css', '.svelte', '.ts', '.js']));
	for (const full of files) {
		if (/\.(test|spec)\.[jt]s$/.test(full)) continue;
		const text = readFileSync(full, 'utf-8');
		if (full.endsWith('.css') || full.endsWith('.svelte')) {
			const parts = full.endsWith('.svelte') ? extractStyleBlocks(text) : [text];
			for (const part of parts) {
				const cleaned = stripCssComments(part);
				const re = /(?<![A-Za-z0-9_-])(--[A-Za-z0-9_-]+)\s*:/g;
				let m: RegExpExecArray | null;
				while ((m = re.exec(cleaned)) !== null) {
					declared.add(m[1]);
				}
			}
		}
		if (full.endsWith('.svelte')) {
			const tplRe = /style:(--[A-Za-z0-9_-]+)/g;
			let m: RegExpExecArray | null;
			while ((m = tplRe.exec(text)) !== null) {
				declared.add(m[1]);
			}
		}
		const jsRe = /setProperty\(\s*['"](--[A-Za-z0-9_-]+)['"]/g;
		let m: RegExpExecArray | null;
		while ((m = jsRe.exec(text)) !== null) {
			declared.add(m[1]);
		}
	}
	return declared;
}

export function analyzeCssBlock(
	cssText: string,
	declared: ReadonlySet<string>,
): { unknown: string[]; literalFallbacks: number } {
	const unknown = new Set<string>();
	let literalFallbacks = 0;
	for (const { name, fallback } of findCssVarCalls(cssText)) {
		if (!declared.has(name)) {
			unknown.add(name);
		}
		if (fallback !== null && !fallback.startsWith('var(--')) {
			literalFallbacks += 1;
		}
	}
	return { unknown: [...unknown].sort(), literalFallbacks };
}

describe('DESIGN.md CSS token usage ratchet', () => {
	const declaredTokens = collectDeclaredTokens(srcDir);
	const styleFiles = walkFiles(srcDir, new Set(['.css', '.svelte']));

	it('recognizes valid tracking tokens while rejecting unknown var(--name, literal) fallbacks', () => {
		const planted = analyzeCssBlock(
			'.kbd { letter-spacing: var(--tracking-label, 0.03em); }',
			declaredTokens,
		);
		expect(planted.unknown).toEqual(['--tracking-label']);
		expect(planted.literalFallbacks).toBe(1);

		const clean = analyzeCssBlock(
			'.kbd { letter-spacing: var(--tracking-caps); color: var(--accent, var(--text-primary)); }',
			declaredTokens,
		);
		expect(clean.unknown).toEqual([]);
		expect(clean.literalFallbacks).toBe(0);
	});

	it('introduces no new undefined CSS custom properties (exact ratchet)', () => {
		const observed: Record<string, string[]> = {};
		for (const full of styleFiles) {
			const text = readFileSync(full, 'utf-8');
			const parts = full.endsWith('.svelte') ? extractStyleBlocks(text) : [text];
			const unknown = new Set<string>();
			for (const part of parts) {
				for (const name of analyzeCssBlock(part, declaredTokens).unknown) {
					unknown.add(name);
				}
			}
			if (unknown.size > 0) {
				observed[toPosixRel(full)] = [...unknown].sort();
			}
		}
		expect(observed).toEqual(baseline.unknownTokens);
	});

	it('introduces no new var(--token, literal) fallback literals (exact ratchet)', () => {
		const observed: Record<string, number> = {};
		for (const full of styleFiles) {
			const text = readFileSync(full, 'utf-8');
			const parts = full.endsWith('.svelte') ? extractStyleBlocks(text) : [text];
			let count = 0;
			for (const part of parts) {
				count += analyzeCssBlock(part, declaredTokens).literalFallbacks;
			}
			if (count > 0) {
				observed[toPosixRel(full)] = count;
			}
		}
		expect(observed).toEqual(baseline.literalFallbacks);
	});
});
