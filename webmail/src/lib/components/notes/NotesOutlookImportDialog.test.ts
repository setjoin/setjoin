import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { plainDocument } from '$lib/notes/types';
import NotesOutlookImportDialog, { type OutlookImportRequest } from './NotesOutlookImportDialog.svelte';

type Props = ComponentProps<typeof NotesOutlookImportDialog>;
const button = (name: string) => screen.getByRole('button', { name });
const batch = {
	batchId: 'batch-a', revision: 11, status: 'paused', totalItems: 10, pendingCount: 0,
	importedCount: 4, duplicateCount: 2, conflictCount: 2, invalidCount: 1, resolvedCount: 1, skippedCount: 0
};
const conflict = {
	itemId: 'first', ordinal: 3, state: 'conflict_diff', revision: 4, pageRevision: 7, reason: null,
	diffSummary: { temporalDirection: 'older', locallyModified: true, title: true, content: true,
		categories: false, color: false },
	rawPayload: { title: 'Budget', content: plainDocument('<strong>Draft</strong>'), sourceAccountKey: 'private-account' }
};
const second = {
	...conflict, itemId: 'second', ordinal: 8, revision: 6, pageRevision: 12,
	diffSummary: { temporalDirection: 'newer', locallyModified: false, title: false, content: false,
		categories: true, color: true },
	rawPayload: { title: 'Meeting', content: plainDocument('Agenda') }
};

function setup(overrides: Partial<Props> = {}) {
	const onSubmit = vi.fn<(request: OutlookImportRequest) => Promise<void | 'invalid'>>().mockResolvedValue(undefined);
	const onClose = vi.fn();
	const view = render(NotesOutlookImportDialog, {
		batch, items: [conflict, second], ...overrides, onSubmit, onClose
	});
	return { ...view, onSubmit, onClose };
}

const idempotencyKey = '00000000-0000-4000-8000-000000000001';
beforeEach(() => {
	vi.spyOn(crypto, 'randomUUID').mockReturnValue(idempotencyKey);
});
afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Outlook import batches', () => {
	it.each([
		{ batchId: ' ' }, { revision: 0 }, { totalItems: 11 }, { status: 'unverified-status' },
		{ skippedCount: 'unverified-count' as unknown as number },
		{ resolvedCount: { toString: null } as unknown as number },
		{ totalItems: 501, importedCount: 494 }, { pendingCount: 0.5, importedCount: 3.5 }
	])('withholds previews and writes for invalid batch metadata %o', patch => {
		setup({ batch: { ...batch, pendingCount: 1, importedCount: 3, ...patch } });
		expect(screen.getByRole('status')).toHaveTextContent('Unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.getByRole('dialog').innerHTML).not.toContain('unverified-');
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Budget|Draft/);
		expect(screen.queryByRole('button', { name: /import|existing|update|copy/i })).toBeNull();
	});

	it.each([
		['staged', 'Pending', 'Start import'],
		['running', 'Running', 'Continue import']
	])('runs a %s batch with its batch revision', async (status, label, action) => {
		const { onSubmit } = setup({
			batch: { ...batch, status, pendingCount: 10, conflictCount: 0, importedCount: 0,
				duplicateCount: 0, invalidCount: 0, resolvedCount: 0 }, items: []
		});
		expect(screen.getByRole('status')).toHaveTextContent(label);
		await fireEvent.click(button(action));
		expect(onSubmit).toHaveBeenCalledWith({
			kind: 'run', batchId: 'batch-a', body: { expectedRevision: 11 }, idempotencyKey
		});
		expect(button(action)).toBeDisabled();
	});

	it.each([
		['completed', 'Completed'], ['completed_with_errors', 'Completed with errors'],
		['cancelled', 'Cancelled'], ['unexpected', 'Unavailable']
	])('withholds mutations and outdated previews for %s', async (status, label) => {
		const { onSubmit, onClose } = setup({ batch: { ...batch, status } });
		expect(screen.getByRole('status')).toHaveTextContent(label);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Budget|Draft/);
		expect(screen.queryByRole('button', { name: /import|update|copy/i })).toBeNull();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledOnce();
		expect(onSubmit).not.toHaveBeenCalled();
	});

	it('shows the full summary, scopes Escape to confirmation and retries the same cancellation', async () => {
		const { onSubmit, onClose } = setup();
		onSubmit.mockRejectedValueOnce(new Error('private error'));
		const dialog = screen.getByRole('dialog', { name: 'Import Outlook notes' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Paused');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['10', '0', '4', '2', '2', '1', '1', '0']);
		expect(dialog).toHaveTextContent('Correct invalid notes');
		await fireEvent.click(button('Cancel import'));
		const confirm = screen.getByRole('dialog', { name: 'Cancel import?' });
		expect(confirm).toHaveFocus();
		expect(confirm).toHaveTextContent('Imported notes will stay');
		await fireEvent.keyDown(confirm, { key: 'Escape' });
		expect(onClose).not.toHaveBeenCalled();
		expect(onSubmit).not.toHaveBeenCalled();
		await fireEvent.click(button('Cancel import'));
		await fireEvent.click(button('Discard remaining notes'));
		expect(onSubmit).toHaveBeenCalledWith({
			kind: 'cancel', batchId: 'batch-a', body: { expectedRevision: 11 }, idempotencyKey
		});
		expect(screen.getByRole('alert')).toHaveTextContent('Retry');
		expect(dialog).not.toHaveTextContent('private error');
		expect(button('Keep existing')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit).toHaveBeenCalledTimes(2);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
		expect(onSubmit.mock.calls[1]).toStrictEqual(onSubmit.mock.calls[0]);
		expect(screen.getByRole('status')).toHaveTextContent('Request accepted');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('keeps a cancellation pending when a conflict page changes', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Cancel import'));
		await fireEvent.click(button('Discard remaining notes'));
		await rerender({ items: [{ ...conflict, pageRevision: 8 }, second] });
		expect(button('Cancel import')).toBeDisabled();
		expect(button('Apply update')).toBeDisabled();
		pending.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Request accepted'));
		expect(onSubmit).toHaveBeenCalledOnce();
	});

	it('keeps cancellation confirmation through an equivalent read after a rejected decision', async () => {
		const { onSubmit, rerender } = setup();
		onSubmit.mockResolvedValueOnce('invalid');
		await fireEvent.click(button('Keep existing'));
		await fireEvent.click(button('Cancel import'));
		await rerender({ items: [{ ...conflict }, { ...second }] });
		await fireEvent.click(button('Discard remaining notes'));
		expect(onSubmit).toHaveBeenLastCalledWith({
			kind: 'cancel', batchId: batch.batchId, body: { expectedRevision: batch.revision }, idempotencyKey
		});
	});

	it('drops cancellation confirmation when the batch changes', async () => {
		const { rerender, onSubmit } = setup();
		await fireEvent.click(button('Cancel import'));
		await rerender({ batch: { ...batch, revision: 12 } });
		expect(screen.queryByRole('button', { name: 'Discard remaining notes' })).toBeNull();
		expect(onSubmit).not.toHaveBeenCalled();
	});
});

describe('Outlook invalid note correction', () => {
	const paused = { ...batch, totalItems: 2, invalidCount: 2, conflictCount: 0,
		importedCount: 0, duplicateCount: 0, resolvedCount: 0 };
	const missing = {
		itemId: 'missing', ordinal: 1, revision: 2, state: 'missing_identity', reason: 'missing_identity',
		pageRevision: null, diffSummary: null, rawPayload: { title: 'Draft' }
	};
	const content = { type: 'doc', content: [{ type: 'paragraph', content: [
		{ type: 'text', text: 'Agenda', marks: [{ type: 'bold' }] }
	] }] };
	const invalid = {
		...missing, itemId: 'invalid', ordinal: 2, revision: 6, state: 'invalid_record', reason: 'invalid_timestamp',
		rawPayload: { sourceAccountKey: 'account', sourceItemId: 'meeting', title: 'Meeting', content,
			sourceModifiedAt: 'bad date', categories: ['Work'], color: 'blue' }
	};
	const field = (name: string) => screen.getByRole('textbox', { name });

	it('withholds a correction when an imported row claims the same item ID', () => {
		setup({ items: [invalid, { ...invalid, state: 'imported', ordinal: 4 }] });
		expect(screen.getByRole('dialog')).toHaveTextContent('incomplete or out of date');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save correction' })).toBeNull();
	});

	it.each([
		{ itemId: missing.itemId }, { ordinal: missing.ordinal }, { itemId: ' ' }, { ordinal: 3 },
		{ ordinal: { toString: null } as unknown as number }
	])('withholds corrections for ambiguous or invalid item coordinates %o', patch => {
		setup({ batch: paused, items: [missing, { ...invalid, ...patch }] });
		expect(screen.getByRole('dialog')).toHaveTextContent('incomplete or out of date');
		expect(screen.queryByRole('button', { name: 'Save correction' })).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('isolates drafts by item and retries only the selected correction with its original rich text', async () => {
		const { onSubmit } = setup({ batch: paused, items: [invalid, missing] });
		onSubmit.mockRejectedValueOnce(new Error('private failure'));
		const select = screen.getByRole('combobox', { name: 'Review invalid note' });
		expect(within(select).getAllByRole('option').map(option => option.textContent))
			.toEqual(['Note 1 · Draft', 'Note 2 · Meeting']);
		expect(screen.getByRole('dialog')).toHaveTextContent('source account or note ID is missing');
		expect(button('Save correction')).toBeDisabled();
		await fireEvent.input(field('Source account key'), { target: { value: 'other' } });
		await fireEvent.change(select, { target: { value: 'invalid' } });
		expect(field('Source account key')).toHaveValue('account');
		expect(field('Page text')).toHaveValue('Agenda');
		expect(screen.getByRole('dialog')).toHaveTextContent('date or time is invalid');
		await fireEvent.input(field('Modified (RFC 3339)'), { target: { value: '' } });
		await fireEvent.click(button('Save correction'));
		await screen.findByRole('alert');
		expect(onSubmit.mock.calls[0][0]).toStrictEqual({
			kind: 'correct', batchId: 'batch-a', itemId: 'invalid', idempotencyKey,
			body: { expectedRevision: 6, record: { sourceAccountKey: 'account', sourceItemId: 'meeting',
				title: 'Meeting', content, categories: ['Work'], color: 'blue' } }
		});
		expect(select).toBeDisabled();
		expect(button('Save correction')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit.mock.calls[1]).toStrictEqual(onSubmit.mock.calls[0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it('keeps the reviewed rich text on retry when the source document changes in place', async () => {
		const row = structuredClone(invalid);
		const { onSubmit } = setup({ items: [row] });
		onSubmit.mockRejectedValueOnce(new Error());
		await fireEvent.input(field('Modified (RFC 3339)'), { target: { value: '' } });
		await fireEvent.click(button('Save correction'));
		const retry = await screen.findByRole('button', { name: 'Retry' });
		row.rawPayload.content.content[0].content[0].text = 'Replacement';
		await fireEvent.click(retry);
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(onSubmit.mock.calls[1][0].body).toMatchObject({ record: { content } });
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it('preserves a correction and its retry key across unrelated conflict updates', async () => {
		const { onSubmit, rerender } = setup({ items: [missing, conflict, second] });
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.input(field('Source account key'), { target: { value: 'account' } });
		await fireEvent.input(field('Source note ID'), { target: { value: 'note' } });
		await fireEvent.click(button('Save correction'));
		await rerender({ items: [missing, { ...conflict, pageRevision: 8 }, second] });
		expect(button('Save correction')).toBeDisabled();
		await fireEvent.click(button('Save correction'));
		expect(onSubmit).toHaveBeenCalledOnce();
		pending.reject(new Error('failed'));
		await screen.findByRole('alert');
		await rerender({ items: [missing, { ...conflict, pageRevision: 9 }, second] });
		await fireEvent.click(button('Retry'));
		expect(onSubmit).toHaveBeenCalledTimes(2);
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it.each([
		{ items: [missing] },
		{ items: [{ ...missing, revision: 0 }, invalid] }
	])('suspends correction retry until the complete, revisioned item list returns %#', async ({ items }) => {
		const { onSubmit, rerender } = setup({ batch: paused, items: [missing, invalid] });
		onSubmit.mockRejectedValueOnce(new Error());
		await fireEvent.input(field('Source account key'), { target: { value: 'account' } });
		await fireEvent.input(field('Source note ID'), { target: { value: 'corrected' } });
		await fireEvent.click(button('Save correction'));
		await screen.findByRole('button', { name: 'Retry' });

		await rerender({ items });
		expect(button('Cancel import')).toBeDisabled();
		expect(button('Retry')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit).toHaveBeenCalledOnce();

		await rerender({ items: [missing, invalid] });
		expect(field('Source note ID')).toHaveValue('corrected');
		expect(button('Save correction')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it('reports a rejected conflict decision even when a correction form is present', async () => {
		const { onSubmit } = setup({ items: [missing, conflict, second] });
		onSubmit.mockResolvedValueOnce('invalid');
		await fireEvent.click(button('Keep existing'));
		expect(screen.getByRole('alert')).toHaveTextContent('Request rejected');
		expect(screen.getByRole('dialog')).not.toHaveTextContent('Correction rejected');
		expect(button('Keep existing')).toBeEnabled();
	});

	it('drops the draft and ignores a late failure when the item revision changes', async () => {
		const { onSubmit, rerender } = setup({ batch: paused, items: [missing, invalid] });
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.input(field('Source account key'), { target: { value: 'account' } });
		await fireEvent.input(field('Source note ID'), { target: { value: 'note' } });
		await fireEvent.click(button('Save correction'));
		await fireEvent.click(button('Save correction'));
		expect(onSubmit).toHaveBeenCalledOnce();
		await rerender({ items: [{ ...missing, revision: 3 }, invalid] });
		pending.reject(new Error('stale'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(field('Source note ID')).toHaveValue('');
		expect(button('Save correction')).toBeDisabled();
	});
});

describe('Outlook conflict review', () => {
	it('withholds conflict previews and decisions when rows exceed the batch count', () => {
		setup({ batch: { ...batch, conflictCount: 1, importedCount: 5 } });
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('Conflict details are unavailable');
		expect(dialog).not.toHaveTextContent(/Budget|Draft|Meeting|Agenda/);
		expect(screen.queryByRole('button', { name: /Keep existing|Save as copy|Apply update/ })).toBeNull();
	});

	it.each([
		{ itemId: conflict.itemId }, { ordinal: conflict.ordinal }, { itemId: '' }, { ordinal: 0 }
	])('withholds decisions for ambiguous or invalid conflict coordinates %o', patch => {
		setup({ items: [conflict, { ...second, ...patch }] });
		expect(screen.getByRole('dialog')).toHaveTextContent('Conflict details are unavailable');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button', { name: /Keep existing|Save as copy|Apply update/ })).toBeNull();
	});

	it('keeps marked columns on one line and repeated tasks on separate lines', async () => {
		const task = { type: 'taskItem', attrs: { checked: true }, content: [
			{ type: 'paragraph', content: [] },
			{ type: 'text', text: '茶    ' },
			{ type: 'text', text: '2' }
		] };
		const content = { type: 'doc', content: [
			{ type: 'orderedList', attrs: { start: 3 }, content: [{ type: 'listItem', content: [
				{ type: 'paragraph', content: [{ type: 'text', text: 'Order' }] },
				{ type: 'text', text: '品名    ', marks: [{ type: 'bold' }] },
				{ type: 'text', text: '数量', marks: [{ type: 'italic' }] },
				{ type: 'taskList', content: [task, task] }
			] }] }
		] };
		setup({ items: [{ ...conflict, rawPayload: { ...conflict.rawPayload, content } }, second] });
		const expected = 'Order\n品名    数量\n\n茶    2\n\n茶    2';
		expect(screen.getByText(/品名/).textContent).toBe(expected);
		const select = screen.getByRole('combobox', { name: 'Review conflict' });
		await fireEvent.change(select, { target: { value: 'second' } });
		expect(screen.getByText('Agenda')).toBeVisible();
		await fireEvent.change(select, { target: { value: 'first' } });
		expect(screen.getByText(/品名/).textContent).toBe(expected);
	});

	it.each([
		['Keep existing', 'keep_existing'], ['Save as copy', 'save_as_copy'], ['Apply update', 'apply_update']
	])('sends the exact V021 body for %s', async (label, resolution) => {
		const { onSubmit } = setup();
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('<strong>Draft</strong>');
		expect(dialog).not.toHaveTextContent('private-account');
		expect(dialog).toHaveTextContent('Title, Page text');
		expect(dialog).toHaveTextContent('Older than the last import');
		expect(dialog).toHaveTextContent('replace local edits');
		expect(dialog).toHaveTextContent('Revision 7');
		await fireEvent.click(button(label));
		const [request] = onSubmit.mock.calls[0];
		expect(request).toStrictEqual({
			kind: 'resolve', batchId: 'batch-a', itemId: 'first', idempotencyKey,
			body: resolution === 'apply_update'
				? { resolution, expectedRevision: 4, expectedPageRevision: 7 }
				: { resolution, expectedRevision: 4 }
		});
		expect(button(label)).toBeDisabled();
	});

	it.each([null, 0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'blocks only updates for page revision %s', async pageRevision => {
			const { onSubmit } = setup({ items: [{ ...conflict, pageRevision }] });
			expect(button('Apply update')).toBeDisabled();
			await fireEvent.click(button('Apply update'));
			expect(onSubmit).not.toHaveBeenCalled();
			expect(button('Keep existing')).toBeEnabled();
			await fireEvent.click(button('Save as copy'));
			expect(onSubmit.mock.calls[0][0].body).toStrictEqual({ resolution: 'save_as_copy', expectedRevision: 4 });
		}
	);

	it('excludes non-conflicts and preserves the selected item across live locale changes', async () => {
		const { onSubmit } = setup({ items: [{ ...conflict, itemId: 'ignored', state: 'duplicate' }, conflict, second] });
		const select = screen.getByRole('combobox', { name: 'Review conflict' });
		expect(within(select).getAllByRole('option')).toHaveLength(2);
		await fireEvent.change(select, { target: { value: 'second' } });
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('Agenda');
		expect(dialog).toHaveTextContent('Categories, Color');
		expect(dialog).not.toHaveTextContent(/Draft|replace local edits/);
		setLocale('zh');
		await tick();
		expect(dialog).toHaveAccessibleName('导入 Outlook 便笺');
		expect(dialog).toHaveTextContent('类别、颜色');
		expect(button('保留现有便笺')).toBeEnabled();
		setLocale('de');
		await tick();
		expect(dialog).toHaveAccessibleName('Outlook-Notizen importieren');
		expect(dialog).toHaveTextContent('Kategorien, Farbe');
		expect(select).toHaveValue('second');
		await fireEvent.click(button('Update anwenden'));
		expect(onSubmit).toHaveBeenCalledWith({
			kind: 'resolve', batchId: 'batch-a', itemId: 'second', idempotencyKey,
			body: { resolution: 'apply_update', expectedRevision: 6, expectedPageRevision: 12 }
		});
	});

	it('blocks duplicate writes and Escape while pending, then retries the exact reviewed decision', async () => {
		const { onSubmit, onClose, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender({ batch: { ...batch }, items: [{ ...conflict }, second] });
		expect(screen.getByRole('status')).toHaveTextContent('Sending request');
		expect(screen.getByRole('combobox')).toBeDisabled();
		expect(button('Cancel import')).toBeDisabled();
		await fireEvent.click(button('Save as copy'));
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).not.toHaveBeenCalled();
		expect(onSubmit).toHaveBeenCalledOnce();
		pending.reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Retry');
		await fireEvent.click(button('Retry'));
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
		expect(onSubmit.mock.calls[1]).toStrictEqual(onSubmit.mock.calls[0]);
	});

	it('suspends retry through an ambiguous refresh without losing the pending decision', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender({ items: [conflict, { ...second, itemId: conflict.itemId }] });
		expect(button('Cancel import')).toBeDisabled();
		pending.reject(new Error());
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(retry).toBeDisabled();
		await fireEvent.click(retry);
		expect(onSubmit).toHaveBeenCalledOnce();

		await rerender({ items: [conflict, second] });
		expect(button('Apply update')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it.each([
		{ batch: { ...batch, batchId: ' ' } },
		{ batch: { ...batch, revision: 0 } },
		{ batch: { ...batch, status: 'unexpected' } },
		{ items: [conflict, null] as unknown as Props['items'] },
		{ items: [conflict, second, { ...conflict, state: 'duplicate', ordinal: 5 }] },
		{ items: [{ ...conflict, revision: 0 }, second] },
		{ items: [{ ...conflict, pageRevision: null }, second] }
	])('preserves an in-flight update through an invalid refresh %#', async refresh => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender(refresh);
		expect(screen.getByRole('status')).toHaveTextContent('Sending request');
		pending.reject(new Error());
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(retry).toBeDisabled();
		await fireEvent.click(retry);
		expect(onSubmit).toHaveBeenCalledOnce();

		await rerender({ batch, items: [conflict, second] });
		expect(button('Keep existing')).toBeDisabled();
		await fireEvent.click(button('Retry'));
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it('keeps the original decision locked when a refresh only contains another conflict', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender({ items: [second] });
		expect(button('Cancel import')).toBeDisabled();
		expect(button('Save as copy')).toBeDisabled();
		pending.reject(new Error());
		expect(await screen.findByRole('button', { name: 'Retry' })).toBeDisabled();

		await rerender({ items: [second, conflict] });
		expect(screen.getByRole('combobox')).toHaveValue(conflict.itemId);
		await fireEvent.click(button('Retry'));
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it('retains the default conflict and its retry key when a refresh reorders items', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender({ items: [second, conflict] });
		expect(screen.getByRole('combobox')).toHaveValue(conflict.itemId);
		expect(button('Save as copy')).toBeDisabled();
		pending.reject(new Error());
		await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
	});

	it.each(['Keep existing', 'Save as copy'])('keeps %s pending and retryable across page edits', async label => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button(label));
		await rerender({ items: [{ ...conflict, pageRevision: 8 }, second] });
		expect(button(label)).toBeDisabled();
		expect(button('Apply update')).toBeDisabled();
		pending.reject(new Error());
		await screen.findByRole('button', { name: 'Retry' });
		await rerender({ items: [{ ...conflict, pageRevision: 9 }, second] });
		await fireEvent.click(button('Retry'));
		expect(onSubmit).toHaveBeenCalledTimes(2);
		expect(onSubmit.mock.calls[1][0]).toBe(onSubmit.mock.calls[0][0]);
		expect(crypto.randomUUID).toHaveBeenCalledOnce();
	});

	it.each(['resolve', 'reject'] as const)('ignores a late %s after the reviewed page changes', async outcome => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Apply update'));
		await rerender({ items: [{ ...conflict, pageRevision: 8 }] });
		pending[outcome]();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/^Paused$/);
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(button('Apply update'));
		expect(onSubmit.mock.calls[1][0].body).toStrictEqual({
			resolution: 'apply_update', expectedRevision: 4, expectedPageRevision: 8
		});
	});
});
