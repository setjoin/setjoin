import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import type { PstCounts, PstLedger } from './ledger';
import PstBatchLedger from './PstBatchLedger.svelte';

const pin = 'ab'.repeat(32);
const head = 'cd'.repeat(32);
const ledger: PstLedger = {
	tenantId: 2, mailboxId: 3, jobId: 4, sourceManifestSha256: pin, checkpointSha256: head,
	badItemLimit: 1, sourceTotal: 1010, settled: 10, pending: 1000,
	batches: [{
		previousSha256: pin, checkpointSha256: head,
		imported: 7, skippedDuplicate: 2, quarantinedCorrupt: 1
	}]
};
const props = { ledger, measuredManifestSha256: pin };
const preview = { imported: 35, skippedDuplicate: 4, quarantinedCorrupt: 0 };
const button = (name: string) => screen.getByRole('button', { name });
const en = copy.en;

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('PST import batch ledger', () => {
	it('keeps saved results separate from an explicit preview and submits the exact reviewed head once', async () => {
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise);
		render(PstBatchLedger, { ...props, onBatch });
		expect(screen.getByText(pin)).toBeVisible();
		expect(screen.getByText(head)).toBeVisible();
		const history = screen.getByRole('region', { name: en.history });
		expect(history).toHaveAttribute('tabindex', '0');
		expect(within(history).getAllByRole('row')).toHaveLength(2);
		expect(within(history).getAllByRole('cell').map(cell => cell.textContent?.trim())).toEqual(['1', '7', '2', '1']);
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
		expect(onBatch).not.toHaveBeenCalled();

		await fireEvent.click(button(en.preview));
		const expected = {
			tenantId: 2, mailboxId: 3, jobId: 4, sourceManifestSha256: pin,
			checkpointSha256: head, badItemLimit: 1, settled: 10, batchSize: 50
		};
		expect(onBatch).toHaveBeenNthCalledWith(1, { ...expected, dryRun: true });
		expect(await screen.findByText(en.review)).toBeVisible();
		expect(screen.getByText('35')).toBeVisible();
		expect(screen.getByText('1,000')).toBeVisible();
		await fireEvent.click(button(en.resume));
		expect(onBatch).toHaveBeenNthCalledWith(2, { ...expected, dryRun: false });
		expect(button(en.preview)).toBeDisabled();
		await fireEvent.click(button(en.preview));
		await act(pending.resolve);
		expect(screen.getByText(en.requested)).toBeVisible();
		expect(button(en.preview)).toBeDisabled();
		expect(screen.getByText('1,000')).toBeVisible();
		expect(onBatch).toHaveBeenCalledTimes(2);
	});

	it('blocks a projected excess without recording it and retains the offending saved batch', async () => {
		const onBatch = vi.fn().mockResolvedValue({ ...preview, quarantinedCorrupt: 1 });
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		expect(await screen.findByRole('alert')).toHaveTextContent(en.wouldExceed);
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
		await rerender({ ledger: { ...ledger, badItemLimit: 0 } });
		expect(screen.getByRole('alert')).toHaveTextContent(en.limitExceeded);
		expect(screen.getByRole('table')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onBatch).toHaveBeenCalledOnce();
	});

	it('discards stale replies and invalidates a review if the source or access changes', async () => {
		const first = Promise.withResolvers<PstCounts>();
		const onBatch = vi.fn().mockReturnValueOnce(first.promise).mockResolvedValue(preview);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		expect(button(en.preview)).toHaveAttribute('aria-busy', 'true');
		await rerender({ ledger: { ...ledger, jobId: 6 } });
		await act(() => first.resolve(preview));
		expect(screen.queryByText(en.review)).toBeNull();
		await fireEvent.click(button(en.preview));
		expect(await screen.findByText(en.review)).toBeVisible();
		await rerender({ measuredManifestSha256: head });
		expect(screen.getByRole('alert')).toHaveTextContent(en.mismatch);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ measuredManifestSha256: pin });
		expect(screen.queryByText(en.review)).toBeNull();
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent(en.revoked);
		expect(screen.queryByText(pin)).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('recovers from a failed preview but waits for refresh on uncertain writes', async () => {
		const failure = new Error('untrusted detail');
		const onBatch = vi.fn().mockRejectedValueOnce(failure)
			.mockResolvedValueOnce(preview).mockRejectedValueOnce(failure);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		expect(await screen.findByRole('alert')).toHaveTextContent(en.previewFailed);
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		expect(await screen.findByRole('alert')).toHaveTextContent(en.uncertain);
		expect(screen.queryByText(/untrusted detail/)).toBeNull();
		expect(button(en.preview)).toBeDisabled();
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeEnabled();
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
	});

	it.each(['requested', 'uncertain'] as const)('keeps a %s write locked across access and callback changes', async phase => {
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise);
		const replacement = vi.fn().mockResolvedValue(preview);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		await rerender({ onBatch: replacement });
		expect(screen.getByText(en.applying)).toBeVisible();
		expect(button(en.preview)).toBeDisabled();

		await rerender({ readOnly: true });
		expect(screen.queryByRole('button')).toBeNull();
		await act(() => {
			if (phase === 'requested') pending.resolve();
			else pending.reject(new Error('unconfirmed'));
		});
		await rerender({ readOnly: false });
		expect(screen.getByText(en[phase])).toBeVisible();
		expect(button(en.preview)).toBeDisabled();
		await fireEvent.click(button(en.preview));
		expect(replacement).not.toHaveBeenCalled();
		expect(onBatch).toHaveBeenCalledTimes(2);

		await rerender({ ledger: { ...ledger } });
		expect(screen.queryByText(en[phase])).toBeNull();
		expect(button(en.preview)).toBeEnabled();
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
	});

	it.each(['loading', 'readOnly'] as const)('keeps a pending checkpoint locked across job switches and %s', async state => {
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise)
			.mockResolvedValue(preview);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		await rerender({ ledger: { ...ledger } });
		expect(screen.getByText(en.applying)).toBeVisible();
		expect(button(en.preview)).toBeDisabled();

		await rerender({ ledger: { ...ledger, jobId: 6 } });
		await fireEvent.click(button(en.preview));
		expect(await screen.findByText(en.review)).toBeVisible();
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeDisabled();
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
		await rerender({ [state]: true });
		await act(() => pending.reject(new Error('unconfirmed')));
		await rerender({ [state]: false });
		expect(screen.getByRole('alert')).toHaveTextContent(en.uncertain);
		expect(button(en.preview)).toBeDisabled();
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeEnabled();
		expect(onBatch).toHaveBeenCalledTimes(3);
	});

	it.each([
		['requested', 'raw'], ['uncertain', 'raw'],
		['requested', 'proxied'], ['uncertain', 'proxied']
	] as const)('keeps a %s write locked when a cached %s snapshot returns after a job switch', async (phase, kind) => {
		const original = kind === 'proxied' ? { ...ledger } : Object.assign(Object.create(null) as object, ledger);
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(preview);
		const { rerender } = render(PstBatchLedger, { ...props, ledger: original, onBatch });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		if (phase === 'requested') await act(pending.resolve);

		await rerender({ ledger: { ...ledger, jobId: 6 } });
		await fireEvent.click(button(en.preview));
		expect(await screen.findByText(en.review)).toBeVisible();
		if (phase === 'uncertain') await act(() => pending.reject(new Error('unconfirmed')));
		expect(button(en.resume)).toBeEnabled();

		await rerender({ ledger: original });
		expect(screen.getByText(en[phase])).toBeVisible();
		expect(button(en.preview)).toBeDisabled();
		await fireEvent.click(button(en.preview));
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeEnabled();
		expect(onBatch).toHaveBeenCalledTimes(3);
	});

	it.each(['requested', 'uncertain'] as const)('rejects a cached pre-write snapshot as confirmation of a %s batch', async phase => {
		const cached = Object.assign(Object.create(null) as object, ledger);
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise);
		const { rerender } = render(PstBatchLedger, { ...props, ledger: cached, onBatch });
		await rerender({ ledger: { ...ledger } });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		if (phase === 'requested') await act(pending.resolve);
		else await act(() => pending.reject(new Error('unconfirmed')));

		await rerender({ ledger: cached });
		expect(screen.getByText(en[phase])).toBeVisible();
		expect(button(en.preview)).toBeDisabled();
		await fireEvent.click(button(en.preview));
		expect(onBatch).toHaveBeenCalledTimes(2);
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeEnabled();
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
	});

	it.each(['requested', 'uncertain'] as const)('keeps a cached mid-write refresh locked when the result is %s on another job', async phase => {
		const cached = Object.assign(Object.create(null) as object, ledger);
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		await rerender({ ledger: cached });
		expect(screen.getByText(en.applying)).toBeVisible();
		await rerender({ ledger: { ...ledger, jobId: 6 } });
		if (phase === 'requested') await act(pending.resolve);
		else await act(() => pending.reject(new Error('unconfirmed')));
		expect(button(en.preview)).toBeEnabled();

		await rerender({ ledger: cached });
		expect(screen.getByText(en[phase])).toBeVisible();
		expect(button(en.preview)).toBeDisabled();
		await fireEvent.click(button(en.preview));
		expect(onBatch).toHaveBeenCalledTimes(2);
		await rerender({ ledger: { ...ledger } });
		expect(button(en.preview)).toBeEnabled();
		expect(screen.queryByRole('button', { name: en.resume })).toBeNull();
	});

	it('ignores a late write failure after another job has been previewed', async () => {
		const pending = Promise.withResolvers<void>();
		const onBatch = vi.fn().mockResolvedValueOnce(preview).mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(preview);
		const { rerender } = render(PstBatchLedger, { ...props, onBatch });
		await fireEvent.click(button(en.preview));
		await fireEvent.click(await screen.findByRole('button', { name: en.resume }));
		await rerender({ ledger: { ...ledger, jobId: 6 } });
		await fireEvent.click(button(en.preview));
		expect(await screen.findByText(en.review)).toBeVisible();
		await act(() => pending.reject(new Error('old job')));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button(en.resume)).toBeEnabled();
		expect(onBatch).toHaveBeenCalledTimes(3);
	});

	it('distinguishes loading, failed, missing, invalid and read-only snapshots', async () => {
		const { rerender } = render(PstBatchLedger, { ...props, loading: true });
		expect(screen.getByRole('status', { name: en.loading })).toHaveAttribute('aria-busy', 'true');
		await rerender({ loading: false, unavailable: true });
		expect(screen.getByRole('alert')).toHaveTextContent(en.unavailable);
		await rerender({ unavailable: false, ledger: null });
		expect(screen.getByRole('status')).toHaveTextContent(en.empty);
		await rerender({ ledger: { ...ledger, pending: -1 } });
		expect(screen.getByRole('alert')).toHaveTextContent(en.invalidCounts);
		await rerender({ ledger });
		expect(screen.getByText(en.readOnly)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates formal copy and numbers live without sharing section IDs', async () => {
		render(PstBatchLedger, props);
		render(PstBatchLedger, props);
		const headings = screen.getAllByRole('heading', { name: en.title });
		expect(headings[0].id).toBeTruthy();
		expect(headings[1].id).not.toBe(headings[0].id);
		setLocale('de');
		await tick();
		expect(screen.getAllByText('1.000')).toHaveLength(2);
		expect(screen.getAllByText(/Sie haben nur Lesezugriff/)).toHaveLength(2);
		setLocale('zh');
		await tick();
		expect(screen.getAllByText(/您只能查看/)).toHaveLength(2);
		expect(screen.getAllByRole('region', { name: copy.zh.title })).toHaveLength(2);
	});
});
