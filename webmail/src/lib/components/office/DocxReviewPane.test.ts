import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import DocxReviewPane, { type DocxReviewAction, type DocxReviewItem } from './DocxReviewPane.svelte';

const timestampUtc = '2026-10-05T09:12:00Z';
const thread = {
	kind: 'comment', id: 0, author: 'Sam', timestampUtc, resolved: false,
	anchorText: 'Section 4', body: 'Confirm <terms> & dates',
	replies: [
		{ id: 7, parentId: 0, author: 'Lin', timestampUtc, body: 'Checking now.' },
		{ id: 8, parentId: 7, author: 'Ari', timestampUtc, body: 'Dates confirmed.' }
	]
} satisfies DocxReviewItem;
const resolved = {
	kind: 'comment', id: 4, author: 'Lee', timestampUtc, resolved: true, body: 'Approved.', replies: []
} satisfies DocxReviewItem;
const insertion = {
	kind: 'insertion', id: 0, author: 'Lin', timestampUtc, text: 'within ten days'
} satisfies DocxReviewItem;
const deletion = {
	kind: 'deletion', id: 12, author: 'Sam', timestampUtc, text: 'immediately'
} satisfies DocxReviewItem;
const items = [thread, insertion, resolved, deletion];

function setup(canReview = true) {
	const onReview = vi.fn<(action: DocxReviewAction) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(DocxReviewPane, { items, canReview, onReview });
	const filter = screen.getByRole('combobox', { name: 'Filter' });
	const status = screen.getByRole('status');
	return { ...view, onReview, filter, status };
}

function button(name: string | RegExp) {
	return screen.getByRole('button', { name });
}

// jsdom omits the browser's default button activation for Enter and Space.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	expect(target).toBeInstanceOf(HTMLButtonElement);
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

describe('DOCX review pane', () => {
	it('groups chained replies, preserves attribution and marks inserted and deleted text', () => {
		const { status } = setup();
		expect(screen.getByRole('complementary', { name: 'Review' })).toBeVisible();
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('4 of 4 items');
		expect(screen.getByText(thread.anchorText)).toBeVisible();
		expect(screen.getByText(thread.body)).toBeVisible();
		const replies = within(screen.getByRole('list', { name: 'Replies to Sam' }));
		expect(replies.getAllByRole('listitem')).toHaveLength(2);
		expect(replies.getByText('In reply to Lin')).toBeVisible();
		expect(replies.getByText('Dates confirmed.')).toBeVisible();
		expect(within(button(/^Insertion/)).getByText('2026-10-05 09:12 UTC')).toHaveAttribute('datetime', timestampUtc);
		expect(screen.getByText(insertion.text).tagName).toBe('INS');
		expect(screen.getByText(deletion.text).tagName).toBe('DEL');
	});

	it('filters by thread state or change kind and distinguishes empty results from an empty document', async () => {
		const { filter, status, rerender } = setup();
		for (const [value, text] of [
			['open', thread.body], ['resolved', resolved.body], ['insertions', insertion.text], ['deletions', deletion.text]
		]) {
			await fireEvent.change(filter, { target: { value } });
			expect(screen.getByText(text)).toBeVisible();
			expect(screen.getAllByRole('heading', { level: 3 })).toHaveLength(1);
			expect(status).toHaveTextContent('1 of 4 items');
		}
		await rerender({ items: [thread] });
		expect(screen.getByText('No matching review items.')).toBeVisible();
		await fireEvent.change(filter, { target: { value: 'all' } });
		expect(screen.getByText(thread.body)).toBeVisible();
		await rerender({ items: [] });
		expect(screen.getByText('No comments or tracked changes.')).toBeVisible();
	});

	it('moves focus among visible headings and toggles their linked details with Enter and Space', async () => {
		const { onReview } = setup();
		const first = button(/^Open comment/);
		const second = button(/^Insertion/);
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(second).toHaveFocus();
		expect(second).toHaveAttribute('aria-controls', screen.getByText(insertion.text).closest('div')?.id);
		await activate(second, 'Enter');
		expect(second).toHaveAttribute('aria-expanded', 'false');
		expect(screen.getByText(insertion.text)).not.toBeVisible();
		expect(screen.getByText(thread.body)).toBeVisible();
		await activate(second, ' ');
		expect(second).toHaveAttribute('aria-expanded', 'true');
		await fireEvent.keyDown(second, { key: 'ArrowUp' });
		expect(first).toHaveFocus();
		expect(onReview).not.toHaveBeenCalled();
	});

	it.each([
		['insertions', 'Accept', insertion.id, 'accepted'],
		['deletions', 'Reject', deletion.id, 'rejected']
	] as const)('applies a decision to %s and restores focus when the last result disappears', async (value, decision, revisionId, verb) => {
		const { filter, onReview, rerender, status } = setup();
		await fireEvent.change(filter, { target: { value } });
		onReview.mockImplementationOnce(async () => {
			await rerender({ items: [thread, resolved] });
		});
		const action = button(decision);
		action.focus();
		await fireEvent.click(action);
		expect(onReview).toHaveBeenCalledWith({ type: decision.toLowerCase(), revisionId });
		await waitFor(() => expect(status).toHaveTextContent(`Revision ${verb}.`));
		expect(screen.getByText('No matching review items.')).toBeVisible();
		expect(filter).toHaveFocus();
	});

	it('does not present an unknown review kind as an actionable deletion', async () => {
		const { rerender } = setup();
		const unknown = { ...insertion, kind: 'formatting' } as unknown as DocxReviewItem;
		await rerender({ items: [unknown] });
		expect(screen.queryByRole('button', { name: /^(Deletion|Accept|Reject)/ })).toBeNull();
		await rerender({ items: [unknown, insertion] });
		expect(button('Accept')).toBeDisabled();
		expect(button('Reject')).toBeDisabled();
	});

	it('checks revision IDs across filters independently of comment IDs', async () => {
		const { filter, rerender, onReview } = setup();
		await rerender({ items: [thread, insertion, { ...deletion, id: insertion.id }] });
		expect(button('Resolve')).toBeEnabled();
		await fireEvent.change(filter, { target: { value: 'insertions' } });
		for (const name of ['Accept', 'Reject']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		await rerender({ items: [insertion, { ...insertion, text: 'Another change' }] });
		expect(screen.getAllByRole('button', { name: 'Accept' })).toHaveLength(2);
		await rerender({ items: [{ ...insertion, id: -1 }] });
		expect(button('Accept')).toBeDisabled();
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ items });
		expect(button('Accept')).toBeEnabled();
	});

	it('blocks root decisions when a reply shares the root ID', async () => {
		const { rerender, onReview } = setup();
		await rerender({ items: [thread, { ...resolved, id: thread.replies[0].id }] });
		expect(button('Reopen')).toBeDisabled();
		await fireEvent.click(button('Reopen'));
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ items });
		expect(button('Reopen')).toBeEnabled();
	});

	it('resolves and reopens the root without detaching its replies', async () => {
		const { onReview, rerender, status } = setup();
		await fireEvent.click(button('Resolve'));
		expect(onReview).toHaveBeenCalledWith({ type: 'resolve', commentId: 0 });
		expect(status).toHaveTextContent('Comment resolved.');
		await rerender({ items: [{ ...thread, resolved: true }] });
		expect(button(/^Resolved comment/)).toBeVisible();
		expect(screen.getByText('Dates confirmed.')).toBeVisible();
		await fireEvent.click(button('Reopen'));
		expect(onReview).toHaveBeenLastCalledWith({ type: 'reopen', commentId: 0 });
		expect(status).toHaveTextContent('Comment reopened.');
		await rerender({ items: [thread] });
		expect(button('Resolve')).toBeEnabled();
	});

	it('blocks a reply beyond level 32 even when the parent appears later in the list', async () => {
		const { rerender, onReview } = setup();
		const replies = Array.from({ length: 31 }, (_, i) => ({
			...thread.replies[0], id: i + 1, parentId: i, author: `Level ${i + 2}`
		})).reverse();
		await rerender({ items: [{ ...thread, replies }] });
		expect(button('Reply to Level 31')).toBeEnabled();
		expect(button('Reply to Level 32')).toBeDisabled();
		await fireEvent.click(button('Reply to Level 32'));
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(onReview).not.toHaveBeenCalled();
	});

	it('keeps replies available when another thread has a long anchor', async () => {
		const { rerender } = setup();
		await rerender({ items: [thread, { ...resolved, anchorText: 'x'.repeat(16_385) }] });
		await fireEvent.click(button('Reply to Lin'));
		expect(screen.getByRole('textbox', { name: 'Reply to Lin' })).toBeEnabled();
	});

	it('validates a nested reply and posts only its parent ID and trimmed text', async () => {
		const { onReview, status, rerender } = setup();
		await fireEvent.click(button('Reply to Lin'));
		const field = screen.getByRole('textbox', { name: 'Reply to Lin' });
		expect(field).toHaveFocus();
		await fireEvent.input(field, { target: { value: '  \n ' } });
		await fireEvent.click(button('Post reply'));
		expect(field).toHaveAttribute('aria-invalid', 'true');
		expect(field).toHaveAccessibleDescription('Enter a reply.');
		await fireEvent.input(field, { target: { value: 'word' + String.fromCharCode(1) } });
		await fireEvent.click(button('Post reply'));
		expect(screen.getByRole('alert')).toHaveTextContent('Remove characters');
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.input(field, { target: { value: '  Reviewed\nby legal. ' } });
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.keyDown(field, { key: 'Enter' });
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.keyDown(field, { key: 'Enter', ctrlKey: true });
		expect(onReview).toHaveBeenCalledWith({ type: 'reply', parentId: 7, body: 'Reviewed\nby legal.' });
		expect(status).toHaveTextContent('Reply posted.');
		expect(field).not.toBeInTheDocument();
		const reply = { id: 11, parentId: 7, author: 'Lee', timestampUtc, body: 'Reviewed\nby legal.' };
		await rerender({ items: [{ ...thread, replies: [...thread.replies, reply] }] });
		expect(screen.getByText('Reviewed by legal.')).toBeVisible();
	});

	it('keeps drafts through filtering and equivalent refreshes but discards removed or rebound targets', async () => {
		const { filter, rerender, onReview } = setup();
		await fireEvent.click(button('Reply to Sam'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Private draft' } });
		await fireEvent.change(filter, { target: { value: 'insertions' } });
		await rerender({ items: [{ ...thread }, insertion] });
		await fireEvent.change(filter, { target: { value: 'all' } });
		expect(screen.getByRole('textbox')).toHaveValue('Private draft');

		await rerender({ items: [{ ...resolved, id: thread.id }] });
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(button('Reply to Lee'));
		expect(screen.getByRole('textbox')).toHaveValue('');
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Another draft' } });
		await rerender({ items: [] });
		await rerender({ items: [{ ...resolved, id: thread.id }] });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(onReview).not.toHaveBeenCalled();
	});

	it('discards a nested reply when a different thread reuses the same IDs', async () => {
		const { rerender } = setup();
		await fireEvent.click(button('Reply to Ari'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Private draft' } });
		await rerender({ items: [{ ...thread, body: 'Different topic' }] });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(button('Reply to Ari')).toBeEnabled();
	});

	it('keeps the draft after a failed save and returns focus on Escape', async () => {
		const { onReview } = setup();
		onReview.mockRejectedValueOnce(new Error('internal detail'));
		await fireEvent.click(button('Reply to Sam'));
		const field = screen.getByRole('textbox');
		await fireEvent.input(field, { target: { value: 'Please check.' } });
		await fireEvent.click(button('Post reply'));
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save this review. Try again.');
		expect(field).toHaveValue('Please check.');
		expect(button('Post reply')).toBeEnabled();
		await fireEvent.keyDown(field, { key: 'Escape' });
		expect(button('Reply to Sam')).toHaveFocus();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(onReview).toHaveBeenCalledTimes(1);
	});

	it.each([false, 'false'])('permits inspection but blocks writes with canReview = %j', async canReview => {
		const { filter, status, onReview } = setup(canReview as boolean);
		expect(status).toHaveTextContent('Read-only.');
		for (const control of screen.getAllByRole('button', { name: /^(Reply|Resolve$|Reopen|Accept|Reject)/ })) {
			expect(control).toBeDisabled();
			await fireEvent.click(control);
		}
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.change(filter, { target: { value: 'open' } });
		expect(screen.getByText('Dates confirmed.')).toBeVisible();
		expect(onReview).not.toHaveBeenCalled();
	});

	it('blocks duplicate submissions and discards drafts and late completions after revocation', async () => {
		const { onReview, status, rerender } = setup();
		let finish!: () => void;
		onReview.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
		await fireEvent.click(button('Reply to Sam'));
		const field = screen.getByRole('textbox');
		await fireEvent.input(field, { target: { value: 'Draft' } });
		await fireEvent.click(button('Post reply'));
		expect(status).toHaveTextContent('Saving');
		expect(screen.getByRole('list', { name: 'Review items' })).toHaveAttribute('aria-busy', 'true');
		expect(button('Post reply')).toBeDisabled();
		await fireEvent.keyDown(field, { key: 'Enter', ctrlKey: true });
		expect(onReview).toHaveBeenCalledTimes(1);
		await rerender({ canReview: false });
		expect(status).toHaveTextContent('Read-only.');
		expect(field).not.toBeInTheDocument();
		expect(button('Resolve')).toBeDisabled();
		await rerender({ canReview: true });
		await fireEvent.click(button('Reply to Sam'));
		finish();
		await waitFor(() => expect(button('Post reply')).toBeEnabled());
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(status).not.toHaveTextContent('Reply posted.');
	});
});
