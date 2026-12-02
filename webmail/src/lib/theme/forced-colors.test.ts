/// <reference types="node" />
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const themeDir = dirname(fileURLToPath(import.meta.url)); // src/lib/theme
const uiDir = join(themeDir, '../components/ui');
const globalCss = readFileSync(join(themeDir, 'global.css'), 'utf-8');
const forcedColorsPath = join(themeDir, 'forced-colors.css');

function readGlobalThemeWithForcedColors(): string {
	const forcedCss = existsSync(forcedColorsPath)
		? readFileSync(forcedColorsPath, 'utf-8')
		: '';
	return `${globalCss}\n${forcedCss}`;
}

function extractMediaBlock(css: string, query: string): string {
	const idx = css.indexOf(query);
	if (idx === -1) return '';
	const open = css.indexOf('{', idx);
	if (open === -1) return '';
	let depth = 0;
	for (let i = open; i < css.length; i++) {
		if (css[i] === '{') depth++;
		else if (css[i] === '}' && --depth === 0) return css.slice(open + 1, i);
	}
	return '';
}

describe('global OS forced-colors contract (#734)', () => {
	it('imports forced-colors.css from global.css and defines @media (forced-colors: active)', () => {
		expect(globalCss).toContain("@import './forced-colors.css'");
		expect(existsSync(forcedColorsPath)).toBe(true);
		const css = readGlobalThemeWithForcedColors();
		expect(css).toMatch(/@media\s*\(\s*forced-colors:\s*active\s*\)/);
	});

	it('maps :focus-visible to 2px solid Highlight outline with 2px offset', () => {
		const block = extractMediaBlock(
			readGlobalThemeWithForcedColors(),
			'@media (forced-colors: active)',
		);
		expect(block).toMatch(/:focus-visible/);
		expect(block).toMatch(/outline:\s*2px\s+solid\s+Highlight/);
		expect(block).toMatch(/outline-offset:\s*2px/);
	});

	it('preserves ButtonBorder / CanvasText boundaries on cards, inputs, selects, textareas, menus, dialogs, drawers, toolbars, and tables', () => {
		const block = extractMediaBlock(
			readGlobalThemeWithForcedColors(),
			'@media (forced-colors: active)',
		);
		for (const selector of [
			'input',
			'select',
			'textarea',
			'[role="dialog"]',
			'[role="menu"]',
			'[role="toolbar"]',
			'table',
			'.card',
			'.sj-drawer',
		]) {
			expect(block, `missing boundary rule for ${selector}`).toContain(selector);
		}
		expect(block).toMatch(/ButtonBorder|CanvasText/);
	});

	it('maps selected/checked/active states to Highlight / HighlightText and disabled states to GrayText', () => {
		const block = extractMediaBlock(
			readGlobalThemeWithForcedColors(),
			'@media (forced-colors: active)',
		);
		expect(block).toContain('Highlight');
		expect(block).toContain('HighlightText');
		expect(block).toMatch(/\[aria-selected="true"\]/);
		expect(block).toMatch(/\[aria-current/);
		expect(block).toMatch(/:disabled/);
		expect(block).toMatch(/\[aria-disabled="true"\]/);
		expect(block).toContain('GrayText');
	});
});

const SYSTEM_COLOR_RE =
	/\b(Canvas|CanvasText|Highlight|HighlightText|ButtonFace|ButtonText|ButtonBorder|GrayText|LinkText)\b/;

const FOCUSABLE_PRIMITIVES = new Set([
	'Button.svelte',
	'Checkbox.svelte',
	'DateTimePicker.svelte',
	'Dialog.svelte',
	'IconButton.svelte',
	'Input.svelte',
	'Menu.svelte',
	'Pagination.svelte',
	'Radio.svelte',
	'Resizer.svelte',
	'Select.svelte',
	'SidebarItem.svelte',
	'Slider.svelte',
	'Switch.svelte',
	'Table.svelte',
	'Tabs.svelte',
	'Tag.svelte',
	'Textarea.svelte',
	'Toast.svelte',
]);

const DISABLEABLE_PRIMITIVES = new Set([
	'Button.svelte',
	'Checkbox.svelte',
	'IconButton.svelte',
	'Input.svelte',
	'Pagination.svelte',
	'Radio.svelte',
	'Select.svelte',
	'Slider.svelte',
	'Switch.svelte',
	'Textarea.svelte',
	'Toast.svelte',
]);

function extractStyleBlock(svelteSource: string): string {
	const match = svelteSource.match(/<style[^>]*>([\s\S]*?)<\/style>/);
	return match ? match[1] : '';
}

function stripCssComments(css: string): string {
	return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

const uiPrimitives = readdirSync(uiDir)
	.filter((f) => f.endsWith('.svelte'))
	.sort();

describe('UI primitives @media (forced-colors: active) contract (#734)', () => {
	it('discovers all UI primitive .svelte files on disk', () => {
		expect(uiPrimitives.length).toBeGreaterThanOrEqual(28);
	});

	for (const file of uiPrimitives) {
		it(`${file}: declares @media (forced-colors: active) at the bottom of <style> using system colors`, () => {
			const src = readFileSync(join(uiDir, file), 'utf-8');
			const style = stripCssComments(extractStyleBlock(src)).trim();
			expect(style.length, `${file} must have a <style> block`).toBeGreaterThan(0);

			const query = '@media (forced-colors: active)';
			const block = extractMediaBlock(style, query);
			expect(block, `${file} is missing ${query}`).not.toBe('');
			expect(block, `${file} forced-colors block must use CSS system colors`).toMatch(SYSTEM_COLOR_RE);

			// Must appear at the very bottom of <style> (trailing block ends with `}`).
			const lastIdx = style.lastIndexOf(query);
			const open = style.indexOf('{', lastIdx);
			let depth = 0;
			let close = -1;
			for (let i = open; i < style.length; i++) {
				if (style[i] === '{') depth++;
				else if (style[i] === '}' && --depth === 0) {
					close = i;
					break;
				}
			}
			expect(close, `${file} forced-colors block must close cleanly`).toBe(style.length - 1);

			if (FOCUSABLE_PRIMITIVES.has(file)) {
				expect(block, `${file} must define 2px solid Highlight focus outline`).toMatch(
					/outline:\s*2px\s+solid\s+Highlight/,
				);
				expect(block, `${file} must define outline-offset: 2px`).toMatch(/outline-offset:\s*2px/);
			}

			if (DISABLEABLE_PRIMITIVES.has(file)) {
				expect(block, `${file} must map disabled state to GrayText`).toContain('GrayText');
			}
		});
	}
});
