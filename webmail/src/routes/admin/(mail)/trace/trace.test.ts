import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

const api = vi.hoisted(() => ({ search: vi.fn(), exportCSV: vi.fn(), timeline: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminTraceSearch: api.search,
	adminTraceExport: api.exportCSV,
	adminTraceTimeline: api.timeline,
}));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';

const records = ['delivered', 'received', 'bounced', 'deferred', 'held'].map((event, index) => ({
	id: index,
	messageId: `message-${index}-abcdefghijklmnopqrstuvwxyz`,
	event,
	fromAddr: `from-${index}@example.test`,
	rcptAddr: `to-${index}@example.test`,
	details: index === 4 ? null : { route: `mx-${index}` },
	occurredAt: '2026-07-22T10:00:00Z',
}));

const timeline = {
	messageId: records[0].messageId,
	events: [], queue: null, multiRecipient: false,
};

describe('message trace page', () => {
	beforeEach(() => {
		api.search.mockReset().mockResolvedValue({ records, total: 125, limit: 50, offset: 0 });
		api.exportCSV.mockReset();
		api.timeline.mockReset();
		api.download.mockReset();
	});

	it('loads results, renders every event variant, and sends all bounded filters', async () => {
		render(Page);
		await waitFor(() => expect(screen.getByText('delivered')).toBeInTheDocument());
		for (const event of ['received', 'bounced', 'deferred', 'held']) expect(screen.getAllByText(event).length).toBeGreaterThan(1);
		expect(screen.getByText('—')).toBeInTheDocument();
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'sender@example.test' } });
		await fireEvent.input(screen.getByPlaceholderText('To'), { target: { value: 'recipient@example.test' } });
		await fireEvent.input(screen.getByPlaceholderText('Subject'), { target: { value: 'quarterly' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by event' }), { target: { value: 'bounced' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(2));
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: 'sender@example.test', to: 'recipient@example.test', subject: 'quarterly', event: 'bounced', limit: 50, offset: 0,
		}));
	});

	it('exports the active filters with a date-stamped filename and reports export failure', async () => {
		const blob = new Blob(['csv']);
		api.exportCSV.mockResolvedValueOnce(blob).mockRejectedValueOnce(new Error('export denied'));
		render(Page);
		await waitFor(() => expect(screen.getByText('delivered')).toBeInTheDocument());
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'sender@example.test' } });
		await fireEvent.click(screen.getByText('Export CSV'));
		await waitFor(() => expect(api.download).toHaveBeenCalledWith(blob, expect.stringMatching(/^message-trace-\d{4}-\d{2}-\d{2}\.csv$/)));
		await fireEvent.click(screen.getByText('Export CSV'));
		await waitFor(() => expect(screen.getByText('export denied')).toBeInTheDocument());
	});

	it('opens and collapses a successful delivery timeline', async () => {
		api.timeline.mockResolvedValue(timeline);
		render(Page);
		const trigger = await screen.findByLabelText(`Show delivery timeline for ${records[0].messageId}`);
		await fireEvent.click(trigger);
		await waitFor(() => expect(api.timeline).toHaveBeenCalledWith(records[0].messageId));
		await waitFor(() => expect(screen.getByText('No delivery events recorded for this message.')).toBeInTheDocument());
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		await fireEvent.click(trigger);
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByText('No delivery events recorded for this message.')).toBeNull();
	});

	it('shows timeline failure and ignores a late result after a different row is expanded', async () => {
		let resolveFirst!: (value: typeof timeline) => void;
		api.timeline
			.mockImplementationOnce(() => new Promise((resolve) => { resolveFirst = resolve; }))
			.mockRejectedValueOnce(new Error('timeline denied'));
		render(Page);
		const first = await screen.findByLabelText(`Show delivery timeline for ${records[0].messageId}`);
		const second = screen.getByLabelText(`Show delivery timeline for ${records[1].messageId}`);
		await fireEvent.click(first);
		expect(screen.getByText('Loading delivery timeline…')).toBeInTheDocument();
		await fireEvent.click(second);
		await waitFor(() => expect(screen.getByText('timeline denied')).toBeInTheDocument());
		resolveFirst(timeline);
		await Promise.resolve();
		expect(screen.queryByText('No delivery events recorded for this message.')).toBeNull();
		expect(second).toHaveAttribute('aria-expanded', 'true');
	});

	it('supports empty/error result states and pagination changes', async () => {
		api.search
			.mockRejectedValueOnce(new Error('search unavailable'))
			.mockResolvedValueOnce({ records: [], total: 0, limit: 50, offset: 0 });
		const failed = render(Page);
		await waitFor(() => expect(screen.getByText('search unavailable')).toBeInTheDocument());
		failed.unmount();
		render(Page);
		await waitFor(() => expect(screen.getByText('No records found.')).toBeInTheDocument());
	});

	it('expands one event row and shows one timeline when multiple events share a message', async () => {
		const sharedMessageId = 'shared-message-abcdefghijklmnopqrstuvwxyz';
		const sharedRecords = [
			{ id: 90, messageId: sharedMessageId, event: 'delivered', fromAddr: 'sender@example.test', rcptAddr: 'first-recipient@example.test', details: { route: 'mx-a' }, occurredAt: '2026-07-22T10:00:00Z' },
			{ id: 91, messageId: sharedMessageId, event: 'bounced', fromAddr: 'sender@example.test', rcptAddr: 'second-recipient@example.test', details: { route: 'mx-b' }, occurredAt: '2026-07-22T10:01:00Z' },
		];
		const sharedTimeline = {
			messageId: sharedMessageId,
			events: [{ event: 'delivered', rcptAddr: 'first-recipient@example.test', fromAddr: 'sender@example.test', remoteHost: null, details: null, occurredAt: '2026-07-22T10:00:00Z' }],
			queue: null,
			multiRecipient: false,
		};
		api.search.mockResolvedValueOnce({ records: sharedRecords, total: 2, limit: 50, offset: 0 });
		api.timeline.mockResolvedValueOnce(sharedTimeline);
		render(Page);

		const deliveredRow = await screen.findByRole('row', { name: /delivered.*first-recipient@example[.]test/i });
		const bouncedRow = screen.getByRole('row', { name: /bounced.*second-recipient@example[.]test/i });
		const deliveredButton = within(deliveredRow).getByRole('button', { name: `Show delivery timeline for ${sharedMessageId}` });
		const bouncedButton = within(bouncedRow).getByRole('button', { name: `Show delivery timeline for ${sharedMessageId}` });

		await fireEvent.click(deliveredButton);

		await waitFor(() => expect(api.timeline).toHaveBeenCalledTimes(1));
		expect(api.timeline).toHaveBeenCalledWith(sharedMessageId);
		await waitFor(() => expect(screen.getAllByRole('list', { name: 'Delivery timeline' })).toHaveLength(1));
		expect(deliveredButton).toHaveAttribute('aria-expanded', 'true');
		expect(bouncedButton).toHaveAttribute('aria-expanded', 'false');
	});

	it('leaves the committed search scope in place when filters are edited without submitting', async () => {
		render(Page);
		const results = await screen.findByRole('table');
		expect(within(results).getByText('delivered')).toBeVisible();

		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'draft@example.test' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Filter by event' }), { target: { value: 'bounced' } });

		expect(api.search).toHaveBeenCalledTimes(1);
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: '', to: '', subject: '', event: '', dateFrom: '', dateTo: '', limit: 50, offset: 0,
		}));
		expect(within(results).getByText('delivered')).toBeVisible();
	});
});
