import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import OutlookImportPanel from './OutlookImportPanel.svelte';
import {
	captureSource, dispositionPlan, reviewBatch, verifySource,
	type Batch, type DispositionPlan, type Failures
} from './outlookImport';

const original = captureSource('batch-a', new TextEncoder().encode('{}'));
const batch = {
	batchId: 'batch-a', revision: 11, packageSha256: original.sha256, status: 'paused',
	totalItems: 10, pendingCount: 0, importedCount: 4, duplicateCount: 1,
	conflictCount: 2, invalidCount: 2, resolvedCount: 1, skippedCount: 0
} satisfies Batch;
const missing = {
	itemId: 'first', ordinal: 3, revision: 2, state: 'missing_identity', reason: 'missing_identity',
	rawPayload: { title: 'Unreviewed title', content: '<strong>Unreviewed content</strong>' }
};
const invalid = {
	itemId: 'second', ordinal: 8, revision: 4, state: 'invalid_record', reason: 'invalid_timestamp'
};
const failures = {
	batchId: batch.batchId, revision: batch.revision, items: [invalid, missing]
} satisfies Failures;

describe('Outlook package integrity', () => {
	it('captures the original bytes once and checks the entire digest and batch identity', () => {
		const bytes = new TextEncoder().encode('{}');
		const source = captureSource(batch.batchId, bytes);
		bytes.fill(0);
		expect(source.sha256).toBe('44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a');
		expect(Object.isFrozen(source)).toBe(true);
		expect(verifySource(batch, source)).toBe('verified');
		expect(verifySource({ ...batch, revision: 12 }, source)).toBe('verified');
		expect(verifySource({ ...batch, batchId: 'batch-b' }, source)).toBe('mismatch');
		expect(verifySource(batch, captureSource(batch.batchId, new TextEncoder().encode('{ }')))).toBe('mismatch');
		expect(verifySource({ ...batch, packageSha256: source.sha256.slice(0, -1) + 'b' }, source)).toBe('mismatch');
	});

	it.each(['', 'a'.repeat(63), 'a'.repeat(65), 'z'.repeat(64), original.sha256 + '\n'])(
		'rejects malformed digests even when both fields match %#', sha256 => {
			const review = reviewBatch({ ...batch, packageSha256: sha256 }, { ...original, sha256 }, failures);
			expect(review?.verification).toBe('unavailable');
			expect(dispositionPlan(review, { 3: 'retry' })).toBeNull();
		}
	);

	it.each([
		{ revision: 0 }, { totalItems: 11 }, { totalItems: 501, importedCount: 495 },
		{ importedCount: -1, pendingCount: 5 }, { importedCount: 3.5, pendingCount: 0.5 },
		{ status: 'unknown' }, { status: 'completed' }, { batchId: ' ' }
	])('rejects inconsistent batch metadata %#', patch => {
		expect(reviewBatch({ ...batch, ...patch }, original, failures)).toBeNull();
	});

	it.each([
		{ batchId: 'batch-b' }, { revision: 10 }, { items: [missing] },
		{ items: [missing, { ...invalid, itemId: missing.itemId }] },
		{ items: [missing, { ...invalid, ordinal: missing.ordinal }] },
		{ items: [missing, { ...invalid, ordinal: 11 }] },
		{ items: [missing, { ...invalid, revision: 0 }] },
		{ items: [missing, { ...invalid, state: 'imported' }] },
		{ items: [missing, { ...invalid, state: 'conflict_diff' }] }
	])('withholds decisions for stale, incomplete or ambiguous failures %#', patch => {
		const review = reviewBatch(batch, original, { ...failures, ...patch });
		expect(review?.rows).toBeNull();
		expect(dispositionPlan(review, { 3: 'skip' })).toBeNull();
	});

	it('only includes selected failures, without sorting or editing the source in place', () => {
		const review = reviewBatch(batch, original, failures);
		expect(dispositionPlan(review, { 1: 'retry' })).toBeNull();
		const plan = dispositionPlan(review, { 1: 'retry', 3: 'skip' });
		expect(plan?.items).toStrictEqual([{ itemId: 'first', ordinal: 3, expectedRevision: 2, disposition: 'skip' }]);
		expect(Object.isFrozen(plan)).toBe(true);
		expect(Object.isFrozen(plan?.items)).toBe(true);
		expect(Object.isFrozen(plan?.items[0])).toBe(true);
		expect(failures.items).toEqual([invalid, missing]);
	});
});

function setup() {
	const onSubmit = vi.fn<(plan: DispositionPlan) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(OutlookImportPanel, { batch, original, failures, onSubmit });
	return { ...view, onSubmit };
}

const note = (ordinal: number) => screen.getByRole('combobox', { name: 'Note ' + ordinal });
const submit = () => screen.getByRole('button', { name: 'Submit choices' });

afterEach(() => setLocale('en'));

describe('Outlook import review', () => {
	it('shows server counts and submits only the reviewed dispositions in ordinal order', async () => {
		const { onSubmit } = setup();
		const panel = screen.getByRole('region', { name: 'Outlook note import' });
		expect(panel).toHaveTextContent('Paused');
		expect(panel).toHaveTextContent('Matches the original package');
		expect(panel).toHaveTextContent(original.sha256);
		expect(panel).not.toHaveTextContent('Unreviewed');
		expect(note(3)).toHaveAccessibleDescription(/source account or note ID/);
		expect(note(8)).toHaveAccessibleDescription(/date or time/);
		expect(submit()).toBeDisabled();
		await fireEvent.change(note(8), { target: { value: 'skip' } });
		await fireEvent.change(note(3), { target: { value: 'retry' } });
		expect(panel).toHaveTextContent('Retry 1 · Skip 1');
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledWith({
			batchId: batch.batchId, expectedRevision: 11, packageSha256: original.sha256,
			items: [
				{ itemId: 'first', ordinal: 3, expectedRevision: 2, disposition: 'retry' },
				{ itemId: 'second', ordinal: 8, expectedRevision: 4, disposition: 'skip' }
			]
		});
		expect(panel).toHaveTextContent('Choices submitted');
		expect(screen.getAllByRole('definition').map(node => node.textContent))
			.toEqual(['10', '0', '4', '1', '2', '2', '1', '0']);
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledOnce();
	});

	it.each([
		['staged', 'Ready to import'], ['running', 'Importing']
	])('reports progress for a %s batch without failures', async (status, label) => {
		const { rerender } = setup();
		const pendingCount = status === 'staged' ? 10 : 6;
		await rerender({
			batch: {
				...batch, status, pendingCount, importedCount: 10 - pendingCount,
				duplicateCount: 0, conflictCount: 0, invalidCount: 0, resolvedCount: 0
			},
			failures: null
		});
		expect(screen.getByRole('status')).toHaveTextContent(label);
		expect(screen.getByText('Pending').nextElementSibling).toHaveTextContent(String(pendingCount));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['completed', 'Completed'], ['completed_with_errors', 'Completed with errors'], ['cancelled', 'Cancelled']
	])('does not offer decisions for a %s batch with old failure details', async (status, label) => {
		const { rerender } = setup();
		await rerender({ batch: { ...batch, status, invalidCount: 0, conflictCount: 0, skippedCount: 4 } });
		expect(screen.getByRole('status')).toHaveTextContent(label);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps deferred notes available without submitting an accepted choice again', async () => {
		const { onSubmit } = setup();
		await fireEvent.change(note(3), { target: { value: 'skip' } });
		await fireEvent.click(submit());
		expect(note(3)).toBeDisabled();
		expect(note(8)).toBeEnabled();
		expect(submit()).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.change(note(8), { target: { value: 'retry' } });
		await fireEvent.click(submit());
		expect(onSubmit.mock.calls[1][0].items).toStrictEqual([
			{ itemId: 'second', ordinal: 8, expectedRevision: 4, disposition: 'retry' }
		]);
	});

	it('keeps pending and accepted choices locked through incomplete failure reads', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockReturnValueOnce(pending.promise);
		await fireEvent.change(note(3), { target: { value: 'skip' } });
		await fireEvent.click(submit());
		await rerender({ failures: null });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ failures });
		expect(note(3)).toBeDisabled();
		expect(note(8)).toBeDisabled();
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledOnce();

		pending.resolve();
		await tick();
		await rerender({ failures: { ...failures, items: [missing] } });
		expect(screen.getByRole('alert')).toHaveTextContent('incomplete');
		await rerender({ failures });
		expect(note(3)).toBeDisabled();
		expect(note(3)).toHaveValue('skip');
		expect(note(8)).toBeEnabled();
		await fireEvent.change(note(8), { target: { value: 'retry' } });
		await fireEvent.click(submit());
		expect(onSubmit.mock.calls[1][0].items).toStrictEqual([
			{ itemId: 'second', ordinal: 8, expectedRevision: 4, disposition: 'retry' }
		]);
	});

	it('drops choices on loss of verification and restores focus before hiding actions', async () => {
		const { rerender, onSubmit } = setup();
		await fireEvent.change(note(3), { target: { value: 'skip' } });
		note(3).focus();
		await rerender({ batch: { ...batch, packageSha256: '0'.repeat(64) } });
		expect(screen.getByRole('alert')).toHaveTextContent('does not match');
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ batch, original: null });
		expect(screen.getByRole('alert')).toHaveTextContent('could not be verified');
		await rerender({ original, failures: null });
		expect(screen.getByRole('alert')).toHaveTextContent('incomplete');
		await rerender({ failures });
		expect(note(3)).toHaveValue('');
		expect(submit()).toBeDisabled();
		expect(onSubmit).not.toHaveBeenCalled();
	});

	it('keeps choices through a live locale switch and supports clearing them', async () => {
		setup();
		const select = note(3);
		await fireEvent.change(select, { target: { value: 'retry' } });
		select.focus();
		setLocale('zh');
		await tick();
		expect(select).toHaveAccessibleName('便笺 3');
		expect(select).toHaveAccessibleDescription(/您/);
		expect(select).toHaveDisplayValue('重试');
		setLocale('de');
		await tick();
		expect(select).toHaveFocus();
		expect(select).toHaveAccessibleName('Notiz 3');
		expect(select).toHaveAccessibleDescription(/Wählen Sie/);
		expect(select).toHaveDisplayValue('Erneut versuchen');
		await fireEvent.change(select, { target: { value: '' } });
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('locks duplicate submissions, keeps choices on failure and ignores late results', async () => {
		const { onSubmit, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSubmit.mockRejectedValueOnce(new Error('internal detail')).mockReturnValueOnce(pending.promise);
		await fireEvent.change(note(3), { target: { value: 'retry' } });
		await fireEvent.click(submit());
		expect(screen.getByRole('alert')).toHaveTextContent('Try again');
		expect(screen.getByRole('region')).not.toHaveTextContent('internal detail');
		await fireEvent.click(submit());
		await rerender({ batch: { ...batch }, failures: { ...failures } });
		expect(note(3)).toBeDisabled();
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledTimes(2);
		expect(onSubmit.mock.calls[1]).toStrictEqual(onSubmit.mock.calls[0]);
		await rerender({ batch: { ...batch, revision: 12 }, failures: { ...failures, revision: 12 } });
		pending.reject(new Error('stale'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(note(3)).toHaveValue('');
		expect(note(3)).toBeEnabled();
		expect(submit()).toBeDisabled();
	});
});
