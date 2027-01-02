import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import CnAttendanceBatchPanel from './CnAttendanceBatchPanel.svelte';
import { context, exception, order, snapshot } from './fixtures';
import type { PreviewIntent, Snapshot } from './validator';

const props = { enabled: true, context, snapshot };
const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function status() {
	return screen.getByRole('status');
}

function previewButton() {
	return screen.getByRole('button', { name: 'Preview draft' });
}

async function select(label: string, value: string) {
	await fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function reviewDraft() {
	await select('Attendance exception', exception.id);
	await select('Review decision', 'approve');
	await fireEvent.input(screen.getByLabelText('Reason for decision'), { target: { value: ' Checked ' } });
}

async function openOrder() {
	await fireEvent.click(screen.getByRole('tab', { name: /Batch distribution/ }));
	await select('Distribution order', order.id);
}

describe('CN attendance and distribution preview', () => {
	it('renders nothing by default, even with a complete projection', () => {
		const { container } = render(CnAttendanceBatchPanel, { props: { context, snapshot } });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('clears the review draft when disabled and distinguishes empty queues from no access', async () => {
		const view = render(CnAttendanceBatchPanel, { props });
		await reviewDraft();
		await view.rerender({ enabled: false });
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		expect(screen.getByLabelText('Attendance exception')).toHaveValue('');
		await view.rerender({ snapshot: { ...snapshot, exceptions: [], orders: [] } });
		expect(status()).toHaveTextContent('No attendance exceptions');
		await fireEvent.click(screen.getByRole('tab', { name: /Batch distribution/ }));
		expect(status()).toHaveTextContent('No orders');
		await view.rerender({ context: { ...context, canReviewAttendance: false, canDistribute: false } });
		expect(view.container.textContent?.trim()).toBe('This information is unavailable.');
	});

	it('announces validation and captures the selected exception before clearing the draft', async () => {
		const onPreview = vi.fn<(intent: PreviewIntent) => void>();
		render(CnAttendanceBatchPanel, { props: { ...props, onPreview } });
		const region = screen.getByRole('region', { name: 'Attendance and distribution in China' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toContainElement(screen.getByRole('heading'));
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(previewButton()).toBeDisabled();
		await select('Attendance exception', exception.id);
		expect(screen.getByText(exception.orgPath)).toBeInTheDocument();
		expect(screen.getByText(exception.proposedCorrection)).toBeInTheDocument();
		expect(status()).toHaveTextContent('Please select a review decision.');
		await select('Review decision', 'approve');
		expect(status()).toHaveTextContent('Please enter a reason');
		expect(previewButton()).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Reason for decision'), { target: { value: ' Checked ' } });
		expect(status()).toHaveTextContent('Your draft is ready');
		await fireEvent.click(previewButton());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'review', exceptionId: exception.id, decision: 'approve', note: 'Checked'
		});
		expect(screen.getByLabelText('Attendance exception')).toHaveValue('');
		expect(status()).toHaveTextContent('No changes were saved.');
	});

	it('shows rejected batches and emits only the FEFO plan after the shortage is resolved', async () => {
		const onPreview = vi.fn();
		render(CnAttendanceBatchPanel, { props: { ...props, onPreview } });
		await openOrder();
		expect(screen.getByText('On hold')).toBeInTheDocument();
		expect(screen.getByText('Expired at dispatch')).toBeInTheDocument();
		expect(screen.getByText('Shelf life too short')).toBeInTheDocument();
		const units = screen.getByLabelText('Units to allocate');
		await fireEvent.input(units, { target: { value: '10' } });
		expect(status()).toHaveTextContent('Eligible stock is insufficient');
		expect(previewButton()).toBeDisabled();
		await fireEvent.input(units, { target: { value: '7' } });
		await fireEvent.click(previewButton());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'distribution', orderId: order.id,
			allocations: [{ batchId: 'first', units: 3 }, { batchId: 'later', units: 4 }]
		});
		expect(screen.getByLabelText('Distribution order')).toHaveValue('');
		expect(screen.queryByText('On hold')).toBeNull();
	});

	it('updates headings, dates and live copy in place across all three languages', async () => {
		render(CnAttendanceBatchPanel, { props });
		await openOrder();
		await fireEvent.input(screen.getByLabelText('Units to allocate'), { target: { value: '7' } });
		for (const [language, dispatch, title, label, ready] of [
			['zh', '发货日期（UTC）', '中国区考勤与批次配送', '分配数量', '您的草稿可以预览了。'],
			['de', 'Versanddatum (UTC)', 'Zeiterfassung und Verteilung in China', 'Zuzuteilende Menge', 'Sie können den Entwurf jetzt prüfen.'],
			['en', 'Dispatch date (UTC)', 'Attendance and distribution in China', 'Units to allocate', 'Your draft is ready to preview.']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
			expect(screen.getByRole('textbox', { name: label })).toHaveValue('7');
			expect(status()).toHaveTextContent(ready);
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(screen.getByText(dispatch).nextElementSibling).toHaveTextContent(day.format(Date.parse(order.dispatchOn)));
		}
	});

	it('replaces revoked data with an opaque tombstone and forgets the draft on restoration', async () => {
		const view = render(CnAttendanceBatchPanel, { props });
		await reviewDraft();
		const revoked: Snapshot = { state: 'revoked' };
		await view.rerender({ snapshot: revoked });
		expect(view.container.textContent?.trim()).toBe('This information is unavailable.');
		expect(status()).toHaveAttribute('lang', 'en');
		expect(view.container.innerHTML).not.toContain(exception.id);
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ snapshot });
		expect(screen.getByLabelText('Attendance exception')).toHaveValue('');
		await select('Attendance exception', exception.id);
		expect(screen.getByLabelText('Reason for decision')).toHaveValue('');
		expect(screen.getByLabelText('Review decision')).toHaveValue('');
	});

	it('clears drafts on a capability change even when the selected record remains visible', async () => {
		const view = render(CnAttendanceBatchPanel, { props });
		await reviewDraft();
		await view.rerender({ context: { ...context, canDistribute: false } });
		expect(screen.queryByRole('tab')).toBeNull();
		expect(screen.getByLabelText('Attendance exception')).toHaveValue('');
		await view.rerender({ context: { ...context, canReviewAttendance: false } });
		expect(screen.queryByText(/Chen Lin/)).toBeNull();
		expect(screen.getByLabelText('Distribution order')).toHaveValue('');
	});

	it('does not reuse a draft across identities or expose a stale snapshot', async () => {
		const view = render(CnAttendanceBatchPanel, { props });
		await openOrder();
		await fireEvent.input(screen.getByLabelText('Units to allocate'), { target: { value: '7' } });
		const identityId = 'reviewer-b';
		await view.rerender({ context: { ...context, identityId } });
		expect(view.container.textContent?.trim()).toBe('This information is unavailable.');
		await view.rerender({ snapshot: { ...snapshot, identityId } });
		await openOrder();
		expect(screen.getByLabelText('Units to allocate')).toHaveValue('');
	});

	it('ignores a late callback after a company switch with overlapping record IDs', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onPreview = vi.fn(() => pending);
		const view = render(CnAttendanceBatchPanel, { props: { ...props, onPreview } });
		await reviewDraft();
		await fireEvent.click(previewButton());
		expect(status()).toHaveTextContent('Preparing preview');
		expect(previewButton()).toBeDisabled();
		const companyId = 'company-b';
		await view.rerender({
			context: { ...context, companyId },
			snapshot: { ...snapshot, companyId, exceptions: [{ ...exception, companyId }], orders: [] }
		});
		expect(screen.getByLabelText('Attendance exception')).toHaveValue('');
		await reviewDraft();
		finish();
		await pending;
		await tick();
		expect(screen.getByLabelText('Reason for decision')).toHaveValue(' Checked ');
		expect(status()).toHaveTextContent('Your draft is ready');
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('retries the original allocation even if a failed observer changed its copy', async () => {
		const onPreview = vi.fn<(intent: PreviewIntent) => void>().mockImplementationOnce((intent) => {
			if (intent.kind === 'distribution') intent.allocations[0].units = 99;
			throw new Error('Preview failed');
		});
		render(CnAttendanceBatchPanel, { props: { ...props, onPreview } });
		await openOrder();
		await fireEvent.input(screen.getByLabelText('Units to allocate'), { target: { value: '7' } });
		await fireEvent.click(previewButton());
		expect(status()).toHaveTextContent('Please try again.');
		await fireEvent.click(previewButton());
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith({
			kind: 'distribution', orderId: order.id,
			allocations: [{ batchId: 'first', units: 3 }, { batchId: 'later', units: 4 }]
		});
		expect(status()).toHaveTextContent('No changes were saved.');
	});

	it('keeps a failed draft for retry without rendering callback errors', async () => {
		const onPreview = vi.fn().mockRejectedValueOnce(new Error('untrusted detail'));
		const view = render(CnAttendanceBatchPanel, { props: { ...props, onPreview } });
		await reviewDraft();
		await fireEvent.click(previewButton());
		expect(status()).toHaveTextContent('Please try again.');
		expect(view.container.textContent).not.toContain('untrusted detail');
		expect(previewButton()).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear draft' }));
		expect(previewButton()).toBeDisabled();
		expect(screen.queryByLabelText('Reason for decision')).toBeNull();
	});
});
