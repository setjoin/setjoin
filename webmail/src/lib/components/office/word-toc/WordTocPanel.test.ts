import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import WordTocPanel from './WordTocPanel.svelte';
import type { Caption, CrossReference, Heading } from './validator';

const headings: Heading[] = [
	{ paragraph: 0, level: 1, text: 'Overview', page_number: 1, bookmark: '_Toc1' },
	{ paragraph: 3, level: 3, text: 'Methods', page_number: 2, bookmark: '_Toc2' },
	{ paragraph: 5, level: 9, text: 'Samples', page_number: 3, bookmark: '_Toc3' },
	{ paragraph: 8, level: 1, text: 'Appendix', page_number: 1, bookmark: '_Toc4' },
];

const figure: Caption = { target: '_Ref1', label: 'Figure', object: 'Figure 2', text: 'Map', page: 4 };
const table: Caption = { target: '_Ref3', label: 'Table', object: 'Table 1', text: 'Results' };
const references: CrossReference[] = [
	{ id: 'A', target: '_Ref1', label: 'Figure', kind: 'object', cached: 'Figure 1' },
	{ id: 'B', target: '_Ref3', label: 'Table', kind: 'text', cached: 'Results' },
	{ id: 'C', target: '_Ref3', label: 'Table', kind: 'pageNumber', cached: '6' },
	{ id: 'D', target: '_Ref5', label: 'Figure', kind: 'text', cached: 'Route' },
];

function props() {
	return { headings, captions: [figure, table], references, onJump: vi.fn() };
}

function item(name: RegExp) {
	return screen.getByRole('treeitem', { name });
}

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	try {
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('WordTocPanel', () => {
	it('uses tree depth for navigation and announces the actual Word heading level and page', async () => {
		const input = props();
		render(WordTocPanel, { ...input, activeParagraph: 3 });
		const tree = screen.getByRole('tree', { name: 'Headings' });
		const rows = within(tree).getAllByRole('treeitem');
		expect(rows.map(row => row.getAttribute('aria-level'))).toEqual(['1', '2', '3', '1']);
		expect(rows[1]).toHaveAttribute('aria-current', 'location');
		expect(rows[1]).toHaveAttribute('tabindex', '0');
		expect(rows[2]).toHaveAccessibleName('Samples, heading 9, page 3');
		expect(rows[2]).not.toHaveAttribute('aria-expanded');
		expect(rows[3]).toHaveAttribute('aria-posinset', '2');
		expect(rows[3]).toHaveAttribute('aria-setsize', '2');

		rows[1].focus();
		async function move(key: string, name: RegExp) {
			await fireEvent.keyDown(document.activeElement!, { key });
			expect(item(name)).toHaveFocus();
			expect(item(name)).toHaveAttribute('tabindex', '0');
			expect(within(tree).getAllByRole('treeitem').filter(row => row.tabIndex === 0)).toHaveLength(1);
		}

		await move('ArrowRight', /^Samples/);
		await move('ArrowLeft', /^Methods/);
		await move('ArrowLeft', /^Methods/);
		expect(screen.queryByText('Samples')).toBeNull();
		await move('ArrowDown', /^Appendix/);
		await move('ArrowUp', /^Methods/);
		await move('ArrowRight', /^Methods/);
		expect(item(/^Samples/)).toBeVisible();
		await move('Home', /^Overview/);
		await move('End', /^Appendix/);
		expect(input.onJump).not.toHaveBeenCalled();
		await move('Enter', /^Appendix/);
		await move(' ', /^Appendix/);
		await fireEvent.click(item(/^Samples/));
		expect(input.onJump.mock.calls).toEqual([[8], [8], [5]]);
	});

	it('announces validation and filter changes in one persistent live region', async () => {
		const { rerender } = render(WordTocPanel, props());
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Showing 4 of 4. Out of date 1 · Broken 1 · Pending 1');
		const rows = screen.getAllByRole('listitem');
		expect(within(rows[0]).getByText('In document').parentElement).toHaveTextContent('Figure 1');
		expect(within(rows[0]).getByText('Expected').parentElement).toHaveTextContent('Figure 2');
		expect(rows[1]).toHaveTextContent('Table · Caption text');
		expect(rows[2]).toHaveTextContent('Awaiting pagination');
		expect(rows[3]).toHaveTextContent('The target is missing');
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Hide up-to-date references' }));
		expect(status).toHaveTextContent('Showing 3 of 4');
		expect(screen.queryByText('Results')).toBeNull();

		await rerender({ captions: [
			{ ...figure, object: 'Figure 1' },
			{ ...table, page: 6 },
			{ ...figure, target: '_Ref5', text: 'Route' },
		] });
		expect(status).toHaveTextContent('All references are up to date.');
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ captions: [] });
		expect(status).toHaveTextContent('Showing 4 of 4. Out of date 0 · Broken 4 · Pending 0');
		await rerender({ references: [] });
		expect(status).toBe(screen.getByRole('status'));
		expect(status).toHaveTextContent('No figure or table references.');
	});

	it('switches EN, ZH and DE in place without changing document fields or view state', async () => {
		const input = props();
		render(WordTocPanel, input);
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button', { name: 'Collapse Overview' }));
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(screen.getAllByRole('treeitem')).toHaveLength(2);

		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { name: '目录' })).toBeVisible();
		expect(screen.getByRole('tree', { name: '标题' })).toBeVisible();
		expect(item(/^Overview/)).toHaveAccessibleName('Overview，1 级标题，第 1 页');
		expect(screen.getByRole('checkbox', { name: '隐藏已是最新的引用' })).toBeChecked();
		expect(status).toHaveTextContent('共 4 条，显示 3 条。需要更新 1 条');
		expect(screen.getByText(/请您重新选择题注/)).toBeVisible();
		expect(screen.getByText('Figure 2')).toBeVisible();

		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { name: 'Inhaltsverzeichnis' })).toBeVisible();
		expect(screen.getByRole('checkbox', { name: 'Aktuelle Verweise ausblenden' })).toBeChecked();
		expect(screen.getByText(/Wählen Sie eine neue Beschriftung/)).toBeVisible();
		expect(status).toHaveTextContent('3 von 4 angezeigt. Veraltet 1 · Ungültig 1 · Ausstehend 1');
		expect(screen.queryByText('Methods')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Erweitern Overview' }));
		expect(item(/^Methods/)).toBeVisible();
		expect(input.onJump).not.toHaveBeenCalled();
	});

	it('updates cached TOC diagnostics without disabling the paragraph outline', async () => {
		const entries = headings.map(h => ({
			page_ref: h.bookmark ?? null, text: h.text, level: h.level, page_number: h.page_number,
		}));
		const { rerender } = render(WordTocPanel, { ...props(), references: [], entries });
		expect(screen.getByText('Up to date')).toBeVisible();
		await rerender({ entries: entries.slice(1) });
		expect(screen.getByText('Out of date')).toBeVisible();
		await rerender({ entries: [{ ...entries[0], hyperlink: '_Toc4' }] });
		expect(screen.getByText('Broken bookmarks')).toBeVisible();
		expect(item(/^Overview/)).toBeVisible();
	});

	it('handles empty and invalid headings independently of escaped reference content', async () => {
		const text = '<strong>Results</strong>';
		const { container, rerender } = render(WordTocPanel, {
			...props(), headings: [], references: [{ ...references[1], cached: text }],
		});
		expect(screen.getByText(/Apply a heading style/)).toBeVisible();
		expect(screen.getByText(text)).toBeVisible();
		expect(container.querySelector('bdi strong')).toBeNull();
		await rerender({ headings: [headings[0], headings[0]] });
		expect(screen.getByRole('alert')).toHaveTextContent('The heading data is invalid');
		expect(screen.queryByRole('tree')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Out of date 1');
	});
});
