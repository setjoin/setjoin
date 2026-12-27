import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import DocxOutlineTocPanel from './DocxOutlineTocPanel.svelte';

const headings = [
	{ paragraph: 0, level: 1, text: 'Overview', page_number: 1 },
	{ paragraph: 3, level: 2, text: 'Scope', page_number: 2 },
	{ paragraph: 5, level: 4, text: 'Exclusions', page_number: 3 },
	{ paragraph: 9, level: 2, text: 'Timeline', page_number: 5 },
	{ paragraph: 12, level: 1, text: 'Appendix', page_number: 1 },
];

function item(name: RegExp) {
	return screen.getByRole('treeitem', { name });
}

function action() {
	return screen.getByRole('button', { name: 'Regenerate TOC' });
}

describe('DocxOutlineTocPanel', () => {
	it('shows levels 1–6, section page numbers and the editor’s current location', async () => {
		const levels = Array.from({ length: 7 }, (_, index) => ({
			paragraph: index, level: index + 1, text: 'Section ' + index, page_number: index + 1,
		}));
		const onJump = vi.fn();
		const { rerender } = render(DocxOutlineTocPanel, {
			headings: levels, activeParagraph: 0, onJump,
		});
		const panel = screen.getByRole('complementary', { name: 'Document outline' });
		const tree = within(panel).getByRole('tree', { name: 'Headings' });
		const rows = within(tree).getAllByRole('treeitem');
		expect(rows).toHaveLength(6);
		rows.forEach((row, index) => {
			expect(row).toHaveAttribute('aria-level', String(index + 1));
			expect(row).toHaveAccessibleName(`Section ${index}, page ${index + 1}`);
		});
		expect(rows[0]).toHaveAttribute('aria-current', 'location');
		expect(rows[5]).not.toHaveAttribute('aria-expanded');
		await rerender({ headings, activeParagraph: 12 });
		expect(item(/^Overview/)).not.toHaveAttribute('aria-current');
		expect(item(/^Appendix, page 1$/)).toHaveAttribute('aria-current', 'location');
		expect(within(item(/^Appendix/)).getByText('1')).toBeVisible();
		await fireEvent.click(item(/^Scope/));
		expect(onJump).toHaveBeenCalledWith(3);
		expect(item(/^Appendix/)).toHaveAttribute('aria-current', 'location');
	});

	it('collapses whole branches and reveals matching paths without losing the prior expansion state', async () => {
		const onJump = vi.fn();
		render(DocxOutlineTocPanel, { headings, onJump });
		const search = screen.getByRole('searchbox', { name: 'Search headings' });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await fireEvent.click(screen.getByRole('button', { name: 'Collapse Overview' }));
		expect(item(/^Overview/)).toHaveAttribute('aria-expanded', 'false');
		expect(screen.getAllByRole('treeitem')).toHaveLength(2);
		await fireEvent.input(search, { target: { value: ' EXCL ' } });
		expect(status).toHaveTextContent('1 match');
		expect(screen.getAllByRole('treeitem')).toHaveLength(3);
		expect(item(/^Overview/)).toHaveAttribute('aria-expanded', 'true');
		expect(item(/^Scope/)).toHaveAttribute('aria-expanded', 'true');
		expect(item(/^Exclusions/)).toBeVisible();
		await fireEvent.input(search, { target: { value: 'absent' } });
		expect(status).toHaveTextContent('No matching headings.');
		expect(screen.queryByRole('tree')).toBeNull();
		await fireEvent.keyDown(search, { key: 'Escape' });
		expect(search).toHaveValue('');
		expect(item(/^Overview/)).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.click(screen.getByRole('button', { name: 'Expand Overview' }));
		expect(screen.getAllByRole('treeitem')).toHaveLength(headings.length);
		expect(onJump).not.toHaveBeenCalled();
	});

	it('moves one tab stop across visible rows and jumps only on activation', async () => {
		const onJump = vi.fn();
		render(DocxOutlineTocPanel, { headings, activeParagraph: 3, onJump });
		const search = screen.getByRole('searchbox');
		expect(item(/^Scope/)).toHaveAttribute('tabindex', '0');
		async function move(key: string, name: RegExp) {
			await fireEvent.keyDown(document.activeElement!, { key });
			expect(item(name)).toHaveFocus();
			expect(item(name)).toHaveAttribute('tabindex', '0');
			expect(screen.getAllByRole('treeitem').filter(row => row.tabIndex === 0)).toHaveLength(1);
		}
		search.focus();
		await move('ArrowDown', /^Overview/);
		await move('ArrowRight', /^Scope/);
		await move('ArrowRight', /^Exclusions/);
		await move('ArrowLeft', /^Scope/);
		await move('ArrowLeft', /^Scope/);
		expect(screen.queryByText('Exclusions')).toBeNull();
		await move('ArrowDown', /^Timeline/);
		await move('ArrowUp', /^Scope/);
		await move('ArrowRight', /^Scope/);
		expect(item(/^Exclusions/)).toBeVisible();
		await move('End', /^Appendix/);
		expect(onJump).not.toHaveBeenCalled();
		await move('Enter', /^Appendix/);
		await move('Home', /^Overview/);
		await move(' ', /^Overview/);
		expect(onJump.mock.calls).toEqual([[12], [0]]);
		await fireEvent.keyDown(item(/^Overview/), { key: 'Escape' });
		expect(search).toHaveFocus();
	});

	it.each([
		{ key: 'ArrowLeft', altKey: true },
		{ key: 'End', ctrlKey: true },
		{ key: 'Enter', metaKey: true },
	])('leaves modified row shortcuts alone: %o', async (shortcut) => {
		const onJump = vi.fn();
		render(DocxOutlineTocPanel, { headings, onJump });
		const row = item(/^Overview/);
		row.focus();
		const event = new KeyboardEvent('keydown', { ...shortcut, bubbles: true, cancelable: true });
		await fireEvent(row, event);
		expect(event.defaultPrevented).toBe(false);
		expect(row).toHaveFocus();
		expect(row).toHaveAttribute('aria-expanded', 'true');
		expect(onJump).not.toHaveBeenCalled();
	});

	it('keeps the stale badge until confirmation and prevents duplicate regeneration', async () => {
		let complete!: () => void;
		const pending = new Promise<void>(resolve => { complete = resolve; });
		const onRegenerate = vi.fn(() => pending);
		const { rerender } = render(DocxOutlineTocPanel, {
			headings, dirty: true, onJump: vi.fn(), onRegenerate,
		});
		const button = action();
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Regenerating');
		await fireEvent.click(button);
		expect(onRegenerate).toHaveBeenCalledOnce();
		complete();
		await pending;
		expect(screen.getByText('Out of date')).toBeVisible();
		await rerender({ dirty: false });
		expect(screen.queryByText('Out of date')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Table of contents regenerated.');
		expect(button).toBeEnabled();
	});

	it('does not repeat a regeneration announcement after an edit and undo', async () => {
		const { rerender } = render(DocxOutlineTocPanel, {
			headings, dirty: false, onJump: vi.fn(), onRegenerate: vi.fn(),
		});
		const status = screen.getByRole('status');
		await fireEvent.click(action());
		expect(status).toHaveTextContent('Table of contents regenerated.');
		await rerender({ dirty: true });
		expect(status).toBeEmptyDOMElement();
		await rerender({ dirty: false });
		expect(status).toBeEmptyDOMElement();
	});

	it('announces only search results when filtering after regeneration', async () => {
		render(DocxOutlineTocPanel, { headings, onJump: vi.fn(), onRegenerate: vi.fn() });
		const status = screen.getByRole('status');
		const search = screen.getByRole('searchbox');
		await fireEvent.click(action());
		expect(status).toHaveTextContent('Table of contents regenerated.');
		await fireEvent.input(search, { target: { value: 'Scope' } });
		expect(status).toHaveTextContent(/^1 match\.$/);
		await fireEvent.input(search, { target: { value: 'absent' } });
		expect(status).toHaveTextContent(/^No matching headings\.$/);
		await fireEvent.keyDown(search, { key: 'Escape' });
		expect(status).toBeEmptyDOMElement();
	});

	it('reports a safe error and allows retry after a failed refresh', async () => {
		const onRegenerate = vi.fn().mockRejectedValueOnce(new Error('private details')).mockResolvedValue(undefined);
		render(DocxOutlineTocPanel, { headings, onJump: vi.fn(), onRegenerate });
		await fireEvent.click(action());
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not regenerate');
		expect(screen.queryByText(/private details/)).toBeNull();
		expect(action()).toBeEnabled();
		await fireEvent.click(action());
		expect(onRegenerate).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('regenerated');
	});

	it('allows read-only navigation and hides content and controls on revocation', async () => {
		const onRegenerate = vi.fn();
		const onJump = vi.fn();
		const { rerender } = render(DocxOutlineTocPanel, {
			headings, readOnly: true, onJump, onRegenerate,
		});
		expect(screen.getByText('Read only')).toBeVisible();
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onRegenerate).not.toHaveBeenCalled();
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'Scope' } });
		await fireEvent.click(item(/^Scope/));
		expect(onJump).toHaveBeenCalledWith(3);
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(screen.queryByText('Scope')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('searchbox')).toBeNull();
		await rerender({ revoked: false });
		expect(screen.getByRole('searchbox')).toHaveValue('');
	});

	it('ignores late refresh results after access is revoked and restored', async () => {
		let complete!: () => void;
		const pending = new Promise<void>(resolve => { complete = resolve; });
		const { rerender } = render(DocxOutlineTocPanel, {
			headings, onJump: vi.fn(), onRegenerate: () => pending,
		});
		await fireEvent.click(action());
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		complete();
		await pending;
		await rerender({ activeParagraph: 3 });
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(action()).toBeEnabled();
	});

	it('explains an empty outline and disables unavailable actions', async () => {
		const { rerender } = render(DocxOutlineTocPanel, { headings: [], onJump: vi.fn() });
		expect(screen.getByText(/Apply a Heading/)).toBeVisible();
		expect(screen.getByRole('searchbox')).toBeDisabled();
		expect(screen.queryByRole('tree')).toBeNull();
		expect(action()).toBeDisabled();
		await rerender({ headings });
		expect(action()).toBeDisabled();
	});

	it.each([{ level: 0 }, { text: '  ' }, { page_number: -1 }, { paragraph: 0 }])(
		'rejects invalid outline data %o before rendering duplicate or unusable targets',
		(change) => {
			render(DocxOutlineTocPanel, {
				headings: [headings[0], { ...headings[1], ...change }],
				onJump: vi.fn(), onRegenerate: vi.fn(),
			});
			expect(screen.getByRole('alert')).toHaveTextContent('Invalid heading data');
			expect(screen.queryByRole('treeitem')).toBeNull();
			expect(action()).toBeDisabled();
		},
	);
});
