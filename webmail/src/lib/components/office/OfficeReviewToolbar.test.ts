import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { setLocale } from '$lib/i18n';
import OfficeReviewToolbar, { type OfficeReviewAction } from './OfficeReviewToolbar.svelte';

type Props = ComponentProps<typeof OfficeReviewToolbar>;

function setup(overrides: Partial<Props> = {}) {
	const onReview = vi.fn<(action: OfficeReviewAction) => void | Promise<void>>();
	const props: Props = {
		family: 'word', revisionIds: [12, 0, 8], currentRevisionId: 0,
		commentCount: 3, onReview, ...overrides
	};
	return { ...render(OfficeReviewToolbar, { props }), onReview };
}

const button = (name: string) => screen.getByRole('button', { name });
const status = () => screen.getByRole('status');

afterEach(() => setLocale('en'));

describe('OfficeReviewToolbar', () => {
	it('keeps decisions on revision zero and navigates by document order without moving the selection locally', async () => {
		const { onReview, rerender } = setup();
		const bar = screen.getByRole('toolbar', { name: 'Word review' });
		expect(bar).toHaveAttribute('aria-busy', 'false');
		expect(bar).toHaveAccessibleDescription('Tracked changes 2 / 3');
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(status()).toHaveAttribute('aria-atomic', 'true');
		expect(within(button('Comments 3')).getByText('3')).toBeVisible();
		await fireEvent.click(button('Previous change'));
		await fireEvent.click(button('Next change'));
		await fireEvent.click(button('Accept change'));
		expect(status()).toHaveTextContent('Change accepted.');
		await fireEvent.click(button('Reject change'));
		expect(status()).toHaveTextContent('Change rejected.');
		await fireEvent.click(button('Comments 3'));
		expect(onReview.mock.calls).toEqual([
			[{ type: 'previous', revisionId: 12 }], [{ type: 'next', revisionId: 8 }],
			[{ type: 'accept', revisionId: 0 }], [{ type: 'reject', revisionId: 0 }],
			[{ type: 'comments' }]
		]);
		expect(status()).toHaveTextContent('Tracked changes 2 / 3');
		await rerender({ currentRevisionId: 8, commentCount: 105 });
		expect(button('Next change')).toBeDisabled();
		expect(status()).toHaveTextContent('Tracked changes 3 / 3');
		expect(within(button('Comments 105')).getByText('99+')).toBeVisible();
	});

	it('skips unavailable commands and maintains one tab stop through arrow, Home and End navigation', async () => {
		const { onReview } = setup({ currentRevisionId: 12 });
		const next = button('Next change');
		const comments = button('Comments 3');
		expect(button('Previous change')).toBeDisabled();
		expect(next).toHaveAttribute('tabindex', '0');
		next.focus();
		await fireEvent.keyDown(next, { key: 'ArrowLeft' });
		expect(comments).toHaveFocus();
		await fireEvent.keyDown(comments, { key: 'ArrowRight' });
		expect(next).toHaveFocus();
		await fireEvent.keyDown(next, { key: 'End' });
		expect(comments).toHaveFocus();
		await fireEvent.keyDown(comments, { key: 'Home' });
		await fireEvent.keyDown(next, { key: 'ArrowRight' });
		const accept = button('Accept change');
		expect(accept).toHaveFocus();
		expect(screen.getAllByRole('button').filter(item => item.tabIndex === 0)).toEqual([accept]);
		expect(onReview).not.toHaveBeenCalled();
	});

	it('handles only the advertised toolbar shortcuts and ignores composition, repeats and extra modifiers', async () => {
		const { onReview } = setup();
		const target = button('Next change');
		target.focus();
		const key = { key: 'a', altKey: true };
		await fireEvent.keyDown(document.body, key);
		for (const extra of [{ isComposing: true }, { repeat: true }, { ctrlKey: true },
			{ metaKey: true }, { shiftKey: true }, { altKey: false }]) {
			await fireEvent.keyDown(target, { ...key, ...extra });
		}
		expect(onReview).not.toHaveBeenCalled();
		for (const [label, shortcut, type] of [
			['Previous change', 'P', 'previous'], ['Next change', 'N', 'next'],
			['Accept change', 'A', 'accept'], ['Reject change', 'R', 'reject'], ['Comments 3', 'C', 'comments']
		]) {
			expect(button(label)).toHaveAttribute('aria-keyshortcuts', `Alt+${shortcut}`);
			expect(within(button(label)).getByText(`Alt+${shortcut}`)).toBeVisible();
			expect(await fireEvent.keyDown(target, { key: shortcut.toLowerCase(), altKey: true })).toBe(false);
			expect(onReview).toHaveBeenLastCalledWith(expect.objectContaining({ type }));
		}
		expect(onReview).toHaveBeenCalledTimes(5);
	});

	it('uses the physical Option shortcut for symbols and dead keys while preferring a typed letter', async () => {
		const { onReview } = setup();
		const target = button('Comments 3');
		await fireEvent.keyDown(target, { altKey: true, key: 'å', code: 'KeyA' });
		await fireEvent.keyDown(target, { altKey: true, key: 'Dead', code: 'KeyN' });
		await fireEvent.keyDown(target, { altKey: true, key: 'r', code: 'KeyA' });
		expect(onReview.mock.calls).toEqual([
			[{ type: 'accept', revisionId: 0 }], [{ type: 'next', revisionId: 8 }], [{ type: 'reject', revisionId: 0 }]
		]);
	});

	it('never accepts a missing selection and still exposes comments in an empty document', async () => {
		const { onReview, rerender } = setup({ currentRevisionId: 99, commentCount: 0 });
		expect(status()).toHaveTextContent('Select a change');
		expect(button('Accept change')).toBeDisabled();
		expect(button('Reject change')).toBeDisabled();
		await fireEvent.click(button('Next change'));
		expect(onReview).toHaveBeenCalledExactlyOnceWith({ type: 'next', revisionId: 12 });
		await rerender({ revisionIds: [], currentRevisionId: null });
		expect(status()).toHaveTextContent('No tracked changes');
		expect(button('Previous change')).toBeDisabled();
		expect(button('Next change')).toBeDisabled();
		expect(button('Comments 0')).toHaveAttribute('tabindex', '0');
	});

	it('withholds decisions and navigation to repeated revision IDs until the list is unambiguous', async () => {
		const { onReview, rerender } = setup({ revisionIds: [0, 0, 8] });
		expect(status()).toHaveTextContent('Select a change');
		expect(button('Accept change')).toBeDisabled();
		expect(button('Reject change')).toBeDisabled();
		await fireEvent.keyDown(button('Comments 3'), { altKey: true, key: 'a' });
		await rerender({ currentRevisionId: 8 });
		expect(button('Previous change')).toBeDisabled();
		expect(button('Accept change')).toBeEnabled();
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ revisionIds: [0, 8] });
		await fireEvent.click(button('Previous change'));
		expect(onReview).toHaveBeenCalledExactlyOnceWith({ type: 'previous', revisionId: 0 });
	});

	it('keeps navigation and comments available in read-only mode while blocking decisions', async () => {
		const { onReview } = setup({ readOnly: true });
		expect(status()).toHaveTextContent('Read-only');
		for (const label of ['Accept change', 'Reject change']) {
			expect(button(label)).toBeDisabled();
			expect(button(label)).not.toHaveAttribute('aria-keyshortcuts');
			await fireEvent.click(button(label));
		}
		await fireEvent.keyDown(button('Next change'), { key: 'r', altKey: true });
		await fireEvent.keyDown(button('Next change'), { key: '®', code: 'KeyR', altKey: true });
		expect(onReview).not.toHaveBeenCalled();
		expect(button('Previous change')).toBeEnabled();
		expect(button('Next change')).toBeEnabled();
		expect(button('Comments 3')).toBeEnabled();
	});

	it('distinguishes externally busy, disabled, failed and unwired controls', async () => {
		const { onReview, rerender } = setup({ busy: true });
		const bar = screen.getByRole('toolbar');
		expect(status()).toHaveTextContent('Review in progress');
		expect(bar).toHaveAttribute('aria-busy', 'true');
		for (const props of [
			{ busy: true }, { busy: false, disabled: true }, { disabled: false, error: true }
		]) {
			await rerender(props);
			expect(bar).toHaveAttribute('aria-disabled', 'true');
			for (const item of screen.getAllByRole('button')) {
				expect(item).toBeDisabled();
				await fireEvent.click(item);
			}
		}
		expect(bar).toHaveAccessibleDescription('Could not load the review. Refresh the document.');
		expect(screen.getByRole('alert')).toBeVisible();
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ error: false, onReview: undefined });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status()).toHaveTextContent('Review unavailable');
		expect(button('Accept change')).toBeDisabled();
	});

	it('serializes actions, reports a safe error and permits retry after rejection', async () => {
		const { onReview } = setup();
		const request = Promise.withResolvers<void>();
		onReview.mockReturnValueOnce(request.promise);
		const accept = button('Accept change');
		accept.focus();
		accept.click();
		accept.click();
		await tick();
		expect(screen.getByRole('toolbar')).toHaveAttribute('aria-busy', 'true');
		expect(status()).toHaveTextContent('Review in progress');
		for (const item of screen.getAllByRole('button')) expect(item).toBeDisabled();
		await fireEvent.keyDown(accept, { altKey: true, key: 'r' });
		expect(onReview).toHaveBeenCalledTimes(1);
		request.reject(new Error('private server message'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Check the document and try again.');
		expect(document.body).not.toHaveTextContent('private server message');
		expect(accept).toHaveFocus();
		await fireEvent.click(accept);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status()).toHaveTextContent('Change accepted.');
		expect(onReview).toHaveBeenCalledTimes(2);
	});

	it.each(['presentation', 'constructor'])('withholds spreadsheet review for unsupported family %s', async family => {
		const { onReview, rerender } = setup({ family: 'sheet', auditWarnings: [] });
		expect(button('Formula audit')).toBeEnabled();
		await rerender({ family: family as Props['family'] });
		expect(screen.getByRole('alert')).toHaveTextContent('Review unavailable');
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('No formula warnings')).toBeNull();
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ family: 'word' });
		expect(button('Accept change')).toBeEnabled();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('summarizes Excel findings by category and distinguishes an empty audit from missing results', async () => {
		const { onReview, rerender } = setup({ family: 'sheet' });
		expect(screen.getByRole('toolbar', { name: 'Excel review' })).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Accept change' })).toBeNull();
		expect(status()).toHaveTextContent('No audit results');
		const audit = button('Formula audit');
		expect(audit).toBeDisabled();
		await rerender({ auditWarnings: [] });
		expect(status()).toHaveTextContent('No formula warnings');
		await rerender({ auditWarnings: ['volatile', 'circular', 'unresolved', 'circular'] });
		expect(status()).toHaveTextContent('Formula warnings 4 · Circular references 2 · Unresolved dependencies 1 · Volatile functions 1');
		expect(audit).toHaveAttribute('aria-keyshortcuts', 'Alt+W');
		await fireEvent.keyDown(button('Comments 3'), { key: 'w', altKey: true });
		expect(onReview).toHaveBeenCalledExactlyOnceWith({ type: 'audit' });
	});

	it.each([{ disabled: true }, { onReview: undefined }, { readOnly: true }, { error: true }])(
		'discards completed and pending decisions when review state changes to %o', async (change) => {
			const { onReview, rerender } = setup();
			const restore = { disabled: false, readOnly: false, error: false, onReview };
			await fireEvent.click(button('Accept change'));
			expect(status()).toHaveTextContent('Change accepted.');
			await rerender(change);
			await rerender(restore);
			expect(status()).not.toHaveTextContent('Change accepted.');

			const request = Promise.withResolvers<void>();
			onReview.mockReturnValueOnce(request.promise);
			await fireEvent.click(button('Reject change'));
			expect(status()).toHaveTextContent('Review in progress');
			await rerender(change);
			expect(screen.getByRole('toolbar')).toHaveAttribute('aria-busy', 'false');
			await rerender(restore);
			request.reject(new Error('old decision'));
			await expect(request.promise).rejects.toThrow('old decision');
			await tick();
			expect(screen.queryByRole('alert')).toBeNull();
			expect(button('Accept change')).toBeEnabled();
		}
	);

	it('clears read-only navigation errors when editing resumes', async () => {
		const { onReview, rerender } = setup({ readOnly: true });
		onReview.mockRejectedValueOnce(new Error('navigation failed'));
		await fireEvent.click(button('Next change'));
		expect(await screen.findByRole('alert')).toBeVisible();
		await rerender({ readOnly: false });
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('ignores a pending Word action that fails after switching to Excel', async () => {
		const { onReview, rerender } = setup();
		const request = Promise.withResolvers<void>();
		onReview.mockReturnValueOnce(request.promise);
		await fireEvent.click(button('Accept change'));
		await rerender({ family: 'sheet', auditWarnings: [] });
		expect(button('Formula audit')).toBeEnabled();
		request.reject(new Error('old document'));
		await expect(request.promise).rejects.toThrow('old document');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status()).toHaveTextContent('No formula warnings');
	});

	it.each([
		['zh', 'Word 审阅', '接受修订', '批注 3', '已接受修订。', '公式警告 1 · 循环引用 1', '请刷新文档'],
		['de', 'Word-Überprüfung', 'Änderung annehmen', 'Kommentare 3', 'Änderung angenommen.',
			'Formelwarnungen 1 · Zirkelbezüge 1', 'Laden Sie das Dokument neu']
	] as const)('updates controls, status and errors in %s without remounting', async (language, title, accept, comments, result, summary, error) => {
		const { rerender } = setup();
		const target = button('Accept change');
		target.focus();
		setLocale(language);
		await tick();
		expect(screen.getByRole('toolbar', { name: title })).toBeVisible();
		expect(button(accept)).toHaveFocus();
		expect(button(comments)).toBeVisible();
		await fireEvent.click(target);
		expect(status()).toHaveTextContent(result);
		await rerender({ family: 'sheet', auditWarnings: ['circular'] });
		expect(status()).toHaveTextContent(summary);
		await rerender({ error: true });
		expect(screen.getByRole('alert')).toHaveTextContent(error);
	});
});
