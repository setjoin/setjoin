import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import panelSource from './DocxCommentThreadPanel.svelte?raw';
import DocxCommentThreadPanel, {
	type DocxCommentAction, type DocxCommentThread
} from './DocxCommentThreadPanel.svelte';

const timestampUtc = '2026-10-05T09:12:00Z';
const reply = { id: 7, parentId: 0, author: 'Lin', body: 'Checking.', timestampUtc };
const nested = { id: 8, parentId: 7, author: 'Ari', body: 'Confirmed.', timestampUtc };
const thread = {
	id: 0, author: 'Sam', body: 'Check the dates.', anchorText: 'Section 4', timestampUtc,
	resolved: false, replies: [nested, reply, { ...reply, id: 9, author: 'Jo' }]
} satisfies DocxCommentThread;
const resolved = {
	id: 1, author: 'Lee', body: 'Approved.', timestampUtc, resolved: true, replies: []
} satisfies DocxCommentThread;

function setup(threads: readonly DocxCommentThread[] | null = [thread, resolved], canReview = true) {
	const onReview = vi.fn<(action: DocxCommentAction) => void | Promise<void>>();
	return { ...render(DocxCommentThreadPanel, { threads, canReview, onReview }), onReview };
}

const button = (name: string) => screen.getByRole('button', { name });
const status = () => screen.getByRole('status');

afterEach(() => setLocale('en'));

describe('DocxCommentThreadPanel', () => {
	it('preserves focus, disabled controls and thread status dots in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, forced?: 'none' | 'active') {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === `(forced-colors: ${forced})`);
			const rules = forced ? media?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		for (const selector of ['.comments :global(button.sj-btn:focus-visible)', 'textarea:focus-visible']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, 'none')).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, 'active')).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		expect(style('.comments', 'active')?.border).toBe('1px solid buttonborder');
		expect(style('h3::before', 'active')?.border).toBe('1px solid canvastext');
		for (const selector of ['textarea:disabled', '.comments :global(button.sj-btn:disabled)']) {
			expect(style(selector, 'active')).toMatchObject({
				color: 'graytext', borderColor: 'graytext', opacity: '1'
			});
		}
	});

	it('orders descendants under their parents, preserves siblings and caps visual depth', () => {
		const replies = [
			...thread.replies,
			{ ...reply, id: 10, parentId: 8, author: 'Kim' },
			{ ...reply, id: 11, parentId: 10, author: 'Pat' }
		];
		setup([{ ...thread, replies }, resolved]);
		const panel = screen.getByRole('complementary', { name: 'Comments' });
		const rows = within(panel).getAllByRole('article');
		expect(rows.map(row => row.querySelector('strong')?.textContent))
			.toEqual(['Sam', 'Lin', 'Ari', 'Kim', 'Pat', 'Jo', 'Lee']);
		expect(rows.map(row => row.dataset.depth)).toEqual(['0', '1', '2', '3', '3', '1', '0']);
		expect(rows[4]).toHaveTextContent('In reply to Kim');
		expect(within(rows[4]).getByRole('button', { name: 'Reply to Pat' })).toBeEnabled();
		expect(screen.getByText('Section 4')).toBeVisible();
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(replies.map(item => item.id)).toEqual([8, 7, 9, 10, 11]);
	});

	it('counts the root toward the 32-level reply limit independently of indentation', async () => {
		const chain = Array.from({ length: 32 }, (_, i) => ({
			...reply, id: i + 1, parentId: i, author: `Level ${i + 2}`
		}));
		const { rerender, onReview } = setup([{ ...thread, replies: chain.slice(0, 31) }]);
		expect(button('Reply to Level 31')).toBeEnabled();
		expect(button('Reply to Level 32')).toBeDisabled();
		await fireEvent.click(button('Reply to Level 32'));
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ threads: [{ ...thread, replies: chain }] });
		expect(status()).toHaveTextContent('Comments unavailable.');
		expect(screen.queryByRole('article')).toBeNull();
		expect(onReview).not.toHaveBeenCalled();
	});

	it('isolates plain text and strips bidi controls from names, content and accessible labels', () => {
		const controls = '\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069';
		const { container } = setup([{
			...thread, author: controls + 'علي', body: '<img src=x>' + controls, anchorText: '中文' + controls,
			replies: [{ ...reply, author: 'א' + controls, body: controls + 'Hola' }]
		}]);
		expect(container.querySelector('img')).toBeNull();
		expect(container.textContent).not.toMatch(/\p{Bidi_Control}/u);
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['中文', 'علي', '<img src=x>', 'א', 'علي', 'Hola']);
		expect(button('Reply to علي')).toBeVisible();
		expect(button('Resolve — علي (#0)')).toBeVisible();
		expect(button('Reply to א')).toBeVisible();
	});

	it('distinguishes unavailable data from an empty document and clears prior content', async () => {
		const { rerender } = setup(null);
		expect(status()).toHaveTextContent('Comments unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ threads: [] });
		expect(status()).toHaveTextContent('No comments.');
		await rerender({ threads: [thread] });
		await fireEvent.click(button('Reply to Sam'));
		await rerender({ threads: null });
		expect(status()).toHaveTextContent('Comments unavailable.');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByText(thread.body)).toBeNull();
	});

	it('rechecks calendar validity when the host replaces a comment timestamp', async () => {
		const { rerender } = setup([resolved]);
		expect(screen.getByText('2026-10-05 09:12 UTC')).toHaveAttribute('datetime', timestampUtc);
		await rerender({ threads: [{ ...resolved, timestampUtc: '2100-02-29T09:12:00Z' }] });
		expect(status()).toHaveTextContent('Comments unavailable.');
		expect(screen.queryByText(resolved.body)).toBeNull();
		await rerender({ threads: [{ ...resolved, timestampUtc: '2000-02-29T09:12:00Z' }] });
		expect(screen.getByText('2000-02-29 09:12 UTC')).toHaveAttribute('datetime', '2000-02-29T09:12:00Z');
	});

	it('preserves a valid leap day with fractional seconds', () => {
		const leapDay = '2024-02-29T23:59:59.123456789Z';
		setup([{ ...resolved, timestampUtc: leapDay }]);
		expect(screen.getByText('2024-02-29 23:59 UTC')).toHaveAttribute('datetime', leapDay);
	});

	it.each([
		['February 30', [{ ...resolved, timestampUtc: '2024-02-30T09:12:00Z' }]],
		['non-leap day in a reply', [{ ...thread, replies: [{ ...reply, timestampUtc: '2026-02-29T09:12:00.1Z' }] }]],
		['April 31', [{ ...resolved, timestampUtc: '2026-04-31T09:12:00Z' }]],
		['midnight rollover', [{ ...resolved, timestampUtc: '2026-10-05T24:00:00Z' }]],
		['duplicate root', [thread, thread]],
		['duplicate reply', [{ ...thread, replies: [reply, reply] }]],
		['root colliding with a reply', [thread, { ...resolved, id: 7 }]],
		['duplicate across threads', [thread, { ...resolved, replies: [{ ...reply, parentId: 1 }] }]],
		['missing parent', [{ ...thread, replies: [nested] }]],
		['cross-thread parent', [thread, { ...resolved, replies: [{ ...nested, id: 10 }] }]],
		['cycle', [{ ...thread, replies: [nested, { ...reply, parentId: 8 }] }]],
		['self-reference', [{ ...thread, replies: [{ ...reply, parentId: 7 }] }]],
		['negative ID', [{ ...resolved, id: -1 }]],
		['fractional ID', [{ ...resolved, id: 1.2 }]],
		['out-of-range ID', [{ ...thread, id: 2 ** 32, replies: [] }]],
		['empty author after stripping', [{ ...thread, author: '\u202e' }]],
		['oversized body', [{ ...thread, body: 'x'.repeat(16_385) }]],
		['too many comments', [{ ...thread, replies: Array.from({ length: 1024 }, (_, i) => ({ ...reply, id: i + 1 })) }]]
	] as const)('rejects the whole snapshot for %s', (_reason, threads) => {
		const { onReview } = setup(threads);
		expect(status()).toHaveTextContent('Comments unavailable.');
		expect(screen.queryByRole('article')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onReview).not.toHaveBeenCalled();
	});

	it('requires both a grant and a callback before offering edits', async () => {
		const { rerender, onReview } = setup([thread, resolved], false);
		expect(status()).toHaveTextContent('Read-only');
		expect(screen.getByText(thread.body)).toBeVisible();
		for (const control of screen.getAllByRole('button')) {
			expect(control).toBeDisabled();
			await fireEvent.click(control);
		}
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ canReview: true, onReview: undefined });
		expect(button('Reply to Sam')).toBeDisabled();
		expect(button('Reopen — Lee (#1)')).toBeDisabled();
	});

	it('distinguishes actions on two open threads by the same author', async () => {
		const { onReview } = setup([thread, { ...resolved, resolved: false, author: thread.author }]);
		expect(button('Resolve — Sam (#0)')).toBeEnabled();
		await fireEvent.click(button('Resolve — Sam (#1)'));
		expect(onReview).toHaveBeenCalledExactlyOnceWith({ type: 'resolve', commentId: 1 });
	});

	it('requests resolve and reopen on the root and waits for refreshed data', async () => {
		const { onReview, rerender } = setup([thread]);
		await fireEvent.click(button('Resolve — Sam (#0)'));
		expect(onReview).toHaveBeenCalledWith({ type: 'resolve', commentId: 0 });
		expect(screen.getByRole('heading', { name: 'Open' })).toBeVisible();
		await rerender({ threads: [{ ...thread, resolved: true }] });
		expect(screen.getByRole('heading', { name: 'Resolved' })).toBeVisible();
		expect(screen.getByText(nested.body)).toBeVisible();
		await fireEvent.click(button('Reopen — Sam (#0)'));
		expect(onReview).toHaveBeenLastCalledWith({ type: 'reopen', commentId: 0 });
		expect(button('Reopen — Sam (#0)')).toBeEnabled();
	});

	it('keeps actions locked if a refreshed snapshot arrives before the callback settles', async () => {
		const { onReview, rerender } = setup([thread]);
		let finish!: () => void;
		onReview.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
		await fireEvent.click(button('Resolve — Sam (#0)'));
		await rerender({ threads: [{ ...thread, resolved: true }] });
		expect(button('Reopen — Sam (#0)')).toBeDisabled();
		expect(button('Reply to Sam')).toBeDisabled();
		finish();
		await waitFor(() => expect(button('Reopen — Sam (#0)')).toBeEnabled());
		expect(onReview).toHaveBeenCalledTimes(1);
	});

	it('validates Word text and posts only cleaned text and the immediate parent ID', async () => {
		const { onReview } = setup();
		await fireEvent.click(button('Reply to Lin'));
		const field = screen.getByRole('textbox', { name: 'Reply to Lin' });
		expect(field).toHaveFocus();
		for (const value of ['  \n\u202e ', 'bad' + String.fromCharCode(1), 'x'.repeat(16_385)]) {
			await fireEvent.input(field, { target: { value } });
			await fireEvent.click(button('Post reply'));
			expect(field).toHaveAttribute('aria-invalid', 'true');
			expect(field).toHaveAccessibleDescription(/Enter a non-empty reply/);
		}
		await fireEvent.input(field, { target: { value: '  Updated\u202e\n日期。 ' } });
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.keyDown(field, { key: 'Enter' });
		await fireEvent.keyDown(field, { key: 'Enter', ctrlKey: true, isComposing: true });
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.keyDown(field, { key: 'Enter', ctrlKey: true });
		expect(onReview.mock.calls).toEqual([[{ type: 'reply', parentId: 7, body: 'Updated\n日期。' }]]);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(button('Reply to Lin')).toHaveFocus();
		expect(screen.queryByText('Updated 日期。')).toBeNull();
	});

	it('keeps failed drafts private and editable and restores focus on Escape', async () => {
		const { onReview } = setup();
		onReview.mockRejectedValueOnce(new Error('private detail'));
		await fireEvent.click(button('Reply to Sam'));
		const field = screen.getByRole('textbox');
		await fireEvent.input(field, { target: { value: 'Check again.' } });
		await fireEvent.click(button('Post reply'));
		expect(onReview).toHaveBeenCalledWith({ type: 'reply', parentId: 0, body: 'Check again.' });
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save the change. Try again.');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(field).toHaveValue('Check again.');
		expect(field).toBeEnabled();
		await fireEvent.keyDown(field, { key: 'Escape' });
		expect(button('Reply to Sam')).toHaveFocus();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('prevents duplicate submissions and ignores late failures after revocation', async () => {
		const { onReview, rerender } = setup();
		let fail!: () => void;
		onReview.mockReturnValueOnce(new Promise<void>((_, reject) => { fail = () => reject(new Error()); }));
		await fireEvent.click(button('Reply to Lin'));
		const field = screen.getByRole('textbox');
		await fireEvent.input(field, { target: { value: 'Private draft' } });
		await fireEvent.click(button('Post reply'));
		expect(status()).toHaveTextContent('Saving');
		expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'true');
		expect(button('Post reply')).toBeDisabled();
		await fireEvent.keyDown(field, { key: 'Enter', metaKey: true });
		expect(onReview).toHaveBeenCalledTimes(1);
		await rerender({ canReview: false });
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ canReview: true });
		await fireEvent.click(button('Reply to Lin'));
		fail();
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(button('Post reply')).toBeEnabled();
	});

	it('switches Chinese and German copy in place without losing the reply', async () => {
		const { rerender } = setup();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { name: '批注' })).toBeVisible();
		expect(button('重新打开 — Lee (#1)')).toBeEnabled();
		await fireEvent.click(button('回复 Sam'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '草稿' } });
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { name: 'Kommentare' })).toBeVisible();
		expect(screen.getByRole('textbox')).toHaveValue('草稿');
		await fireEvent.click(button('Abbrechen'));
		expect(button('Erledigen — Sam (#0)')).toBeEnabled();
		await rerender({ threads: null });
		expect(status()).toHaveTextContent('Kommentare nicht verfügbar.');
	});
});
