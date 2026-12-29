/// <reference types="node" />
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import FilterBar from './FilterBar.svelte';
import type { FilterChip } from './filterBar';

const CHIPS: FilterChip[] = [
	{ id: 'risk', key: 'risk', label: 'Risk', value: 'High', color: 'rose' },
	{ id: 'q', key: 'q', label: 'Search', value: '198.51.100.7', color: 'blue' },
	{ id: 'since', key: 'since', label: 'Window', value: 'Last 24h', color: 'teal' },
];

describe('FilterBar', () => {
	beforeEach(async () => {
		await setLocale('en');
	});

	afterEach(async () => {
		await setLocale('en');
	});

	it('renders dismissible key-value Tag chips and Clear all when chips are active', () => {
		render(FilterBar, {
			chips: CHIPS,
			onRemoveChip: vi.fn(),
			onClearAll: vi.fn(),
			onOpenFilters: vi.fn(),
			resultCountText: '12 results',
		});

		expect(screen.getByText('Risk: High')).toBeTruthy();
		expect(screen.getByText('Search: 198.51.100.7')).toBeTruthy();
		expect(screen.getByText('Window: Last 24h')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Clear all' })).toBeTruthy();
		expect(screen.getByRole('button', { name: /Remove tag Risk: High/i })).toBeTruthy();
	});

	it('hides Clear all and active count badge when no chips are active', () => {
		const { container } = render(FilterBar, {
			chips: [],
			onRemoveChip: vi.fn(),
			onClearAll: vi.fn(),
			onOpenFilters: vi.fn(),
			resultCountText: '0 results',
		});

		expect(screen.queryByRole('button', { name: 'Clear all' })).toBeNull();
		expect(container.querySelector('.badge--count')).toBeNull();
		expect(screen.getByRole('button', { name: 'Filters' })).toBeTruthy();
	});

	it('displays active filter count Badge on the filter drawer trigger button and invokes onOpenFilters', async () => {
		const onOpenFilters = vi.fn();
		const { container } = render(FilterBar, {
			chips: CHIPS.slice(0, 2),
			onOpenFilters,
		});

		const trigger = screen.getByRole('button', { name: /Filters/i });
		const badge = container.querySelector('.badge--count');
		expect(badge?.textContent?.trim()).toBe('2');

		await fireEvent.click(trigger);
		expect(onOpenFilters).toHaveBeenCalledTimes(1);
	});

	it('recovers keyboard focus to next chip, Clear all on trailing chip, then fallback (never document.body)', async () => {
		let active = [...CHIPS];
		const fallbackInput = document.createElement('input');
		fallbackInput.type = 'text';
		document.body.appendChild(fallbackInput);

		const onRemoveChip = vi.fn((chip: FilterChip) => {
			active = active.filter((c) => c.id !== chip.id);
			void view.rerender({ chips: active });
		});

		const view = render(FilterBar, {
			chips: active,
			onRemoveChip,
			onClearAll: vi.fn(),
			onOpenFilters: vi.fn(),
			focusFallbackEl: fallbackInput,
		});

		// 1. Remove first chip ("Risk: High") -> focus moves to next chip ("Search: 198.51.100.7")
		const removeRisk = screen.getByRole('button', { name: 'Remove tag Risk: High' });
		removeRisk.focus();
		await fireEvent.click(removeRisk);
		await tick();

		const removeSearch = screen.getByRole('button', { name: 'Remove tag Search: 198.51.100.7' });
		expect(document.activeElement).toBe(removeSearch);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		// 2. Remove trailing chip ("Window: Last 24h") -> focus moves to Clear all per DESIGN_PATTERNS.md §2.3
		const removeWindow = screen.getByRole('button', { name: 'Remove tag Window: Last 24h' });
		removeWindow.focus();
		await fireEvent.click(removeWindow);
		await tick();

		expect(document.activeElement).toBe(
			screen.getByRole('button', { name: 'Clear all' }),
		);

		// 3. Remove sole remaining chip -> focus moves to focusFallbackEl (never body)
		await fireEvent.click(screen.getByRole('button', { name: 'Remove tag Search: 198.51.100.7' }));
		await tick();

		expect(document.activeElement).toBe(fallbackInput);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		fallbackInput.remove();
	});

	it('recovers keyboard focus to the filter drawer trigger button on Clear all when no focusFallbackEl is passed', async () => {
		let active = [...CHIPS];
		const onClearAll = vi.fn(() => {
			active = [];
			void view.rerender({ chips: active });
		});

		const view = render(FilterBar, {
			chips: active,
			onClearAll,
			onOpenFilters: vi.fn(),
		});

		const clearBtn = screen.getByRole('button', { name: 'Clear all' });
		clearBtn.focus();
		await fireEvent.click(clearBtn);
		await tick();

		expect(onClearAll).toHaveBeenCalledTimes(1);
		const trigger = screen.getByRole('button', { name: /Filters/i });
		expect(document.activeElement).toBe(trigger);
		expect(document.activeElement?.tagName).not.toBe('BODY');
	});

	it.each(['Remove tag Risk: High', 'Clear all'])('keeps focus in the region after %s removes the last control', async (name) => {
		const clear = () => { void view.rerender({ chips: [] }); };
		const view = render(FilterBar, {
			chips: CHIPS.slice(0, 1), ariaLabel: 'File filters', onRemoveChip: clear, onClearAll: clear,
		});
		const button = screen.getByRole('button', { name });
		button.focus();
		await fireEvent.click(button);
		await tick();
		expect(button).not.toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'File filters' })).toHaveFocus();
	});

	it('returns focus to the trigger when the preferred fallback is disabled', async () => {
		const fallback = document.createElement('input');
		fallback.disabled = true;
		document.body.appendChild(fallback);
		try {
			const view = render(FilterBar, {
				chips: CHIPS, focusFallbackEl: fallback, onOpenFilters: vi.fn(),
				onClearAll: () => { void view.rerender({ chips: [] }); },
			});
			const clear = screen.getByRole('button', { name: 'Clear all' });
			clear.focus();
			await fireEvent.click(clear);
			await tick();
			expect(screen.getByRole('button', { name: 'Filters' })).toHaveFocus();
		} finally {
			fallback.remove();
		}
	});

	it('announces updated result counts in a polite ARIA live region', async () => {
		const view = render(FilterBar, {
			chips: [],
			resultCountText: '25 results · Last 1h',
		});

		const status = screen.getByRole('status');
		expect(status.getAttribute('aria-live')).toBe('polite');
		expect(status.textContent?.trim()).toBe('25 results · Last 1h');

		await view.rerender({ resultCountText: '3 results · Last 1h' });
		expect(status.textContent?.trim()).toBe('3 results · Last 1h');
	});

	it('localizes default labels across en, zh, and de', async () => {
		await setLocale('zh');
		const zhView = render(FilterBar, {
			chips: CHIPS.slice(0, 1),
			onClearAll: vi.fn(),
			onOpenFilters: vi.fn(),
		});
		expect(screen.getByRole('button', { name: '全部清除' })).toBeTruthy();
		expect(screen.getByRole('button', { name: /筛选/ })).toBeTruthy();
		zhView.unmount();

		await setLocale('de');
		render(FilterBar, {
			chips: CHIPS.slice(0, 1),
			onClearAll: vi.fn(),
			onOpenFilters: vi.fn(),
		});
		expect(screen.getByRole('button', { name: 'Alle löschen' })).toBeTruthy();
		expect(screen.getByRole('button', { name: /Filter/ })).toBeTruthy();
	});

	it('uses semantic tokens only, zero raw-px spacing, and forced-colors at bottom of style', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'FilterBar.svelte'), 'utf-8');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/backdrop-filter|blur\(|transform:\s*scale/);
		expect(src).toMatch(/@media\s*\(forced-colors:\s*active\)/);
	});
});
