import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

const api = vi.hoisted(() => ({ search: vi.fn(), exportCSV: vi.fn(), timeline: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminTraceSearch: api.search,
	adminTraceExport: api.exportCSV,
	adminTraceTimeline: api.timeline,
}));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';
import { get } from 'svelte/store';
import { jmapSession } from '$lib/stores/session';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';

const initialSession = get(jmapSession);

function setAdminAccess(consoles: string[], permissions: string[]): void {
	jmapSession.set({
		username: 'operator@example.test',
		apiUrl: '/jmap', downloadUrl: '/download', uploadUrl: '/upload',
		eventSourceUrl: '/events', state: 'fixture', accounts: {}, primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles, permissions },
			},
		},
	});
}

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

	beforeEach(() => {
		setAdminAccess(['mail'], ['mail.export']);
	});

	afterEach(() => {
		setLocale('en');
		jmapSession.set(initialSession);
	});

	it('loads results, renders every event variant, and sends all bounded filters', async () => {
		render(Page);
		await waitFor(() => expect(screen.getByText(/^delivered$/i)).toBeInTheDocument());
		for (const event of ['received', 'bounced', 'deferred', 'held']) expect(screen.getAllByText(new RegExp('^' + event + '$', 'i')).length).toBeGreaterThan(1);
		expect(screen.getByText('—')).toBeInTheDocument();
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'sender@example.test' } });
		await fireEvent.input(screen.getByPlaceholderText('To'), { target: { value: 'recipient@example.test' } });
		await fireEvent.input(screen.getByPlaceholderText('Subject'), { target: { value: 'quarterly' } });
		await fireEvent.change(screen.getByRole('combobox', { name: /^event$/i }), { target: { value: 'bounced' } });
		const start = screen.getByLabelText('Start date and time');
		const end = screen.getByLabelText('End date and time');
		await fireEvent.input(start, { target: { value: '2026-04-05T07:30' } });
		await fireEvent.input(end, { target: { value: '2026-04-06T11:00' } });
		expect(start).toHaveAccessibleName('Start date and time');
		expect(end).toHaveAccessibleName('End date and time');
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(2));
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: 'sender@example.test', to: 'recipient@example.test', subject: 'quarterly', event: 'bounced', limit: 50, offset: 0,
			dateFrom: '2026-04-05T07:30', dateTo: '2026-04-06T11:00',
		}));
	});

	it('blocks export while the draft is dirty, then exports committed filters with a date-stamped filename and reports export failure', async () => {
		const blob = new Blob(['csv']);
		api.exportCSV.mockResolvedValueOnce(blob).mockRejectedValueOnce(new Error('export denied'));
		render(Page);
		await waitFor(() => expect(screen.getByText(/^delivered$/i)).toBeInTheDocument());
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'sender@example.test' } });

		const dirtyExport = screen.getByRole('button', { name: /export csv/i });
		expect(dirtyExport).toBeDisabled();
		await fireEvent.click(dirtyExport);
		expect(api.exportCSV).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(2));
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: 'sender@example.test', to: '', subject: '', event: '', dateFrom: '', dateTo: '', limit: 50, offset: 0,
		}));

		const committedExport = screen.getByRole('button', { name: /export csv/i });
		await waitFor(() => expect(committedExport).toBeEnabled());
		await fireEvent.click(committedExport);
		await waitFor(() => expect(api.download).toHaveBeenCalledWith(blob, expect.stringMatching(/^message-trace-\d{4}-\d{2}-\d{2}\.csv$/)));
		expect(api.exportCSV).toHaveBeenCalledWith({
			from: 'sender@example.test', to: '', subject: '', event: '', dateFrom: '', dateTo: '',
		});
		await waitFor(() => expect(committedExport).toBeEnabled());
		await fireEvent.click(committedExport);
		await waitFor(() => expect(screen.getByText('export denied')).toBeInTheDocument());
	});

	it('opens and collapses a successful delivery timeline', async () => {
		api.timeline.mockResolvedValue(timeline);
		render(Page);
		const trigger = await screen.findByRole('button', { name: new RegExp(records[0].messageId) });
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
		const first = await screen.findByRole('button', { name: new RegExp(records[0].messageId) });
		const second = screen.getByRole('button', { name: new RegExp(records[1].messageId) });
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

	it('renders second-level trace times and localizes live', async () => {
		const localIso = (second: number) => new Date(2026, 6, 22, 10, 0, second).toISOString();
		const timedRecords = [
			{ ...records[0], id: 201, occurredAt: localIso(0) },
			{ ...records[0], id: 202, occurredAt: localIso(1) },
		];
		api.search.mockResolvedValueOnce({ records: timedRecords, total: 2, limit: 50, offset: 0 });
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/10:00:00/)).toBeInTheDocument();
		expect(within(table).getByText(/10:00:01/)).toBeInTheDocument();
		setLocale('de');
		await tick();
		expect((await screen.findAllByText(/Juli/)).length).toBeGreaterThanOrEqual(2);
	});

	it('localizes the trace controls, columns, event options and row actions in Chinese', async () => {
		setLocale('zh');
		render(Page);
		const table = await screen.findByRole('table');
		expect(screen.getByRole('heading', { name: '邮件跟踪' })).toBeInTheDocument();
		expect(within(table).getByRole('columnheader', { name: '时间' })).toBeInTheDocument();
		expect(within(table).getByRole('columnheader', { name: '邮件 ID' })).toBeInTheDocument();
		expect(screen.getByRole('combobox', { name: '事件' })).toBeInTheDocument();
		expect(within(table).getAllByRole('button', { name: /打开投递时间线/ }).length).toBeGreaterThan(0);
		expect(screen.getByPlaceholderText('发件人')).toBeInTheDocument();
		expect(screen.getByText('第 1–50 条，共 125 条')).toBeInTheDocument();
		expect(screen.getByLabelText('每页行数')).toBeInTheDocument();
		expect(screen.getByLabelText('上一页')).toBeInTheDocument();
		expect(screen.getByLabelText('下一页')).toBeInTheDocument();
		expect(screen.queryByText('Message trace')).toBeNull();
		expect(screen.queryByRole('button', { name: /Show delivery timeline/ })).toBeNull();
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
		const deliveredButton = within(deliveredRow).getByRole('button', { name: new RegExp(sharedMessageId) });
		const bouncedButton = within(bouncedRow).getByRole('button', { name: new RegExp(sharedMessageId) });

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
		expect(within(results).getByText(/^delivered$/i)).toBeVisible();

		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'draft@example.test' } });
		await fireEvent.change(screen.getByRole('combobox', { name: /^event$/i }), { target: { value: 'bounced' } });

		expect(api.search).toHaveBeenCalledTimes(1);
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: '', to: '', subject: '', event: '', dateFrom: '', dateTo: '', limit: 50, offset: 0,
		}));
		expect(within(results).getByText(/^delivered$/i)).toBeVisible();
	});
	it('blocks an inverted local date range with feedback and preserves the last successful result', async () => {
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();

		const fromDate = screen.getByLabelText(/from|start|earliest|begin|after/i, { selector: 'input[type="datetime-local"]' });
		const toDate = screen.getByLabelText(/to|end|latest|before/i, { selector: 'input[type="datetime-local"]' });
		await fireEvent.input(fromDate, { target: { value: '2026-07-22T12:00' } });
		await fireEvent.input(toDate, { target: { value: '2026-07-22T11:00' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));

		expect(api.search).toHaveBeenCalledTimes(1);
		expect(await screen.findByText(/invalid|chronolog|revers|(must|should|can(?:not|'t)|may not|need).*(before|after|earlier|later|precede|follow)|(from|start).*(before|after|earlier|later).*(to|end)|(to|end).*(before|after|earlier|later).*(from|start)/i)).toBeInTheDocument();
		expect(within(screen.getByRole('table')).getByText(/^delivered$/i)).toBeVisible();
		expect(screen.queryByText('Loading…')).toBeNull();
	});

	it('disables export while filters are dirty or pending and exports only committed filters without page coordinates', async () => {
		const committed = { records, total: 125, limit: 50, offset: 0 };
		const replacement = {
			records: [{ id: 207, messageId: 'replacement-message-abcdefghijklmnopqrstuvwxyz', event: 'bounced', fromAddr: 'changed@example.test', rcptAddr: 'other@example.test', details: null, occurredAt: '2026-07-23T09:30:00Z' }],
			total: 1, limit: 50, offset: 0,
		};
		let resolveReplacement!: (value: typeof committed) => void;
		api.search
			.mockResolvedValueOnce(committed)
			.mockImplementationOnce(() => new Promise((resolve) => { resolveReplacement = resolve; }));
		const blob = new Blob(['csv']);
		api.exportCSV.mockResolvedValueOnce(blob);
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();

		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'changed@example.test' } });
		await fireEvent.change(screen.getByRole('combobox', { name: /^event$/i }), { target: { value: 'bounced' } });
		expect(screen.getByRole('button', { name: /export csv/i })).toBeDisabled();

		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(api.search).toHaveBeenCalledTimes(2);
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: 'changed@example.test', to: '', subject: '', event: 'bounced', dateFrom: '', dateTo: '', limit: 50, offset: 0,
		}));
		expect(screen.getByRole('button', { name: /export csv/i })).toBeDisabled();

		resolveReplacement(replacement);
		await waitFor(() => expect(within(screen.getByRole('table')).getByText('changed@example.test')).toBeInTheDocument());
		expect(screen.getByRole('button', { name: /export csv/i })).toBeEnabled();

		await fireEvent.click(screen.getByRole('button', { name: /export csv/i }));
		await waitFor(() => expect(api.download).toHaveBeenCalledWith(blob, expect.stringMatching(/^message-trace-\d{4}-\d{2}-\d{2}\.csv$/)));
		const exported = api.exportCSV.mock.calls[0]?.[0] as Record<string, unknown>;
		expect(exported).toEqual(expect.objectContaining({
			from: 'changed@example.test', to: '', subject: '', event: 'bounced', dateFrom: '', dateTo: '',
		}));
		expect(exported).not.toHaveProperty('limit');
		expect(exported).not.toHaveProperty('offset');
	});

	it('keeps an in-flight applied search when the draft is edited before it resolves', async () => {
		const committed = { records, total: 125, limit: 50, offset: 0 };
		const applied = {
			records: [{ id: 207, messageId: 'applied-message-abcdefghijklmnopqrstuvwxyz', event: 'bounced', fromAddr: 'applied@example.test', rcptAddr: 'other@example.test', details: null, occurredAt: '2026-07-23T09:30:00Z' }],
			total: 1, limit: 50, offset: 0,
		};
		let resolveApplied!: (value: typeof committed) => void;
		api.search
			.mockResolvedValueOnce(committed)
			.mockImplementationOnce(() => new Promise((resolve) => { resolveApplied = resolve; }));
		render(Page);
		await screen.findByRole('table');

		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'applied@example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(2));
		expect(screen.getByText('Updating results…')).toBeVisible();

		await fireEvent.input(screen.getByPlaceholderText('Subject'), { target: { value: 'edited while pending' } });
		expect(screen.getByText('Updating results…')).toBeVisible();

		resolveApplied(applied);
		await waitFor(() => expect(within(screen.getByRole('table')).getByText('applied@example.test')).toBeInTheDocument());
		const scope = screen.getByText(/Last successful query/i).parentElement;
		expect(scope).toHaveTextContent(/applied@example.test/);
		expect(screen.getByText(/Select Search to apply the edited filters/i)).toBeVisible();
		expect(screen.getByRole('button', { name: /export csv/i })).toBeDisabled();
	});

	it('paginates with the committed search snapshot and keeps that result when a replacement search fails', async () => {
		const pageOne = { records, total: 125, limit: 50, offset: 0 };
		const pageTwoRecords = [{ id: 211, messageId: 'page-two-message-abcdefghijklmnopqrstuvwxyz', event: 'deferred', fromAddr: 'page-two@example.test', rcptAddr: 'page-two-rcpt@example.test', details: null, occurredAt: '2026-07-21T08:00:00Z' }];
		api.search
			.mockResolvedValueOnce(pageOne)
			.mockResolvedValueOnce({ records: pageTwoRecords, total: 125, limit: 50, offset: 50 })
			.mockRejectedValueOnce(new Error('replacement failed'));
		render(Page);
		const firstTable = await screen.findByRole('table');
		expect(within(firstTable).getByText(/^delivered$/i)).toBeVisible();

		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'changed@example.test' } });
		await fireEvent.change(screen.getByRole('combobox', { name: /^event$/i }), { target: { value: 'bounced' } });
		await fireEvent.click(screen.getByRole('button', { name: /next/i }));

		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(2));
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: '', to: '', subject: '', event: '', dateFrom: '', dateTo: '', limit: 50, offset: 50,
		}));
		await waitFor(() => expect(within(screen.getByRole('table')).getByText('page-two@example.test')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.search).toHaveBeenCalledTimes(3));
		expect(api.search).toHaveBeenLastCalledWith(expect.objectContaining({
			from: 'changed@example.test', to: '', subject: '', event: 'bounced', dateFrom: '', dateTo: '', limit: 50, offset: 0,
		}));
		await waitFor(() => expect(screen.getByText('replacement failed')).toBeInTheDocument());
		expect(within(screen.getByRole('table')).getByText('page-two@example.test')).toBeVisible();
		expect(screen.queryByText(/search (complete|completed|succeeded)|results updated successfully|updated successfully/i)).toBeNull();
	});

	it('reads trace results and a message timeline without mail.export while blocking export requests and downloads', async () => {
		setAdminAccess(['mail'], []);
		api.timeline.mockResolvedValue(timeline);
		render(Page);

		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();

		const trigger = await screen.findByRole('button', { name: new RegExp(records[0].messageId) });
		await fireEvent.click(trigger);
		await waitFor(() => expect(api.timeline).toHaveBeenCalledWith(records[0].messageId));
		expect(await screen.findByText('No delivery events recorded for this message.')).toBeInTheDocument();

		const exportButton = screen.queryByRole('button', { name: /export csv/i });
		if (exportButton) {
			expect(exportButton).toBeDisabled();
			await fireEvent.click(exportButton);
		}
		expect(api.exportCSV).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
	});

	it('suppresses a late export response after mail.export is revoked', async () => {
		let resolveExport!: (value: Blob) => void;
		api.exportCSV.mockImplementationOnce(() => new Promise<Blob>((resolve) => { resolveExport = resolve; }));
		render(Page);
		await waitFor(() => expect(screen.getByText(/^delivered$/i)).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: /export csv/i }));
		await waitFor(() => expect(api.exportCSV).toHaveBeenCalledTimes(1));

		setAdminAccess(['mail'], []);
		await waitFor(() => {
			const exportButton = screen.queryByRole('button', { name: /export csv/i });
			expect(exportButton === null || exportButton.hasAttribute('disabled')).toBe(true);
		});

		resolveExport(new Blob(['csv']));
		await tick();

		expect(api.download).not.toHaveBeenCalled();
	});

	it('prevents row display and export when the mail console is lost', async () => {
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();
		expect(within(table).getByText(records[0].fromAddr)).toBeVisible();
		expect(within(table).getByText(records[1].rcptAddr)).toBeVisible();
		expect(within(table).getByText(records[0].messageId)).toBeVisible();
		expect(screen.getByRole('table')).toBeInTheDocument();

		setAdminAccess([], ['mail.export']);
		await waitFor(() => {
			expect(screen.queryByText(records[0].fromAddr)).toBeNull();
			expect(screen.queryByText(records[1].rcptAddr)).toBeNull();
			expect(screen.queryByText(records[0].messageId)).toBeNull();
		});
		expect(screen.queryByRole('table')).toBeNull();

		const exportButton = screen.queryByRole('button', { name: /export csv/i });
		if (exportButton) {
			expect(exportButton).toBeDisabled();
			await fireEvent.click(exportButton);
		}
		expect(api.search).toHaveBeenCalledTimes(1);
		expect(api.exportCSV).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
	});
	it('ignores an older timeline completion after A-B-A reselection', async () => {
		const staleTimeline = {
			messageId: records[0].messageId,
			events: [{ event: 'bounced', rcptAddr: 'stale-recipient@example.test', fromAddr: 'stale-sender@example.test', remoteHost: null, details: null, occurredAt: '2026-07-22T09:00:00Z' }],
			queue: null,
			multiRecipient: false,
		};
		const freshTimeline = {
			messageId: records[0].messageId,
			events: [{ event: 'delivered', rcptAddr: 'fresh-recipient@example.test', fromAddr: 'fresh-sender@example.test', remoteHost: null, details: null, occurredAt: '2026-07-22T10:05:00Z' }],
			queue: null,
			multiRecipient: false,
		};
		let resolveOldTimeline!: (value: typeof staleTimeline) => void;
		api.timeline
			.mockImplementationOnce(() => new Promise((resolve) => { resolveOldTimeline = resolve; }))
			.mockResolvedValueOnce({ messageId: records[1].messageId, events: [], queue: null, multiRecipient: false })
			.mockResolvedValueOnce(freshTimeline);
		render(Page);
		const first = await screen.findByRole('button', { name: new RegExp(records[0].messageId) });
		const second = screen.getByRole('button', { name: new RegExp(records[1].messageId) });

		await fireEvent.click(first);
		await fireEvent.click(second);
		await waitFor(() => expect(screen.getByText('No delivery events recorded for this message.')).toBeInTheDocument());
		await fireEvent.click(first);
		await waitFor(() => expect(api.timeline).toHaveBeenCalledTimes(3));
		expect(api.timeline).toHaveBeenNthCalledWith(1, records[0].messageId);
		expect(api.timeline).toHaveBeenNthCalledWith(2, records[1].messageId);
		expect(api.timeline).toHaveBeenNthCalledWith(3, records[0].messageId);
		expect(await screen.findByText('fresh-recipient@example.test')).toBeInTheDocument();
		expect(screen.getAllByRole('list', { name: 'Delivery timeline' })).toHaveLength(1);

		resolveOldTimeline(staleTimeline);
		await Promise.resolve();
		await tick();

		expect(screen.queryByText('stale-recipient@example.test')).toBeNull();
		expect(screen.queryByText('stale-sender@example.test')).toBeNull();
		expect(screen.getByText('fresh-recipient@example.test')).toBeVisible();
		expect(screen.getAllByRole('list', { name: 'Delivery timeline' })).toHaveLength(1);
		expect(first).toHaveAttribute('aria-expanded', 'true');
		expect(second).toHaveAttribute('aria-expanded', 'false');
	});

	it('rejects a mismatched timeline message ID without displaying unrelated content', async () => {
		const mismatchedMessageId = 'mismatched-message-abcdefghijklmnopqrstuvwxyz';
		api.timeline.mockResolvedValueOnce({
			messageId: mismatchedMessageId,
			events: [{ event: 'delivered', rcptAddr: 'unrelated-recipient@example.test', fromAddr: 'unrelated-sender@example.test', remoteHost: null, details: null, occurredAt: '2026-07-22T10:00:00Z' }],
			queue: null,
			multiRecipient: false,
		});
		render(Page);
		const trigger = await screen.findByRole('button', { name: new RegExp(records[0].messageId) });
		await fireEvent.click(trigger);
		await waitFor(() => expect(api.timeline).toHaveBeenCalledWith(records[0].messageId));
		await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());

		expect(screen.queryByText('unrelated-recipient@example.test')).toBeNull();
		expect(screen.queryByText('unrelated-sender@example.test')).toBeNull();
		expect(screen.queryByText(mismatchedMessageId)).toBeNull();
		expect(screen.queryByRole('list', { name: 'Delivery timeline' })).toBeNull();
		expect(screen.queryByText('Loading delivery timeline…')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
	});

	it('does not download a stale CSV preparation after the draft changes', async () => {
		let resolveExport!: (value: Blob) => void;
		api.exportCSV.mockImplementationOnce(() => new Promise<Blob>((resolve) => { resolveExport = resolve; }));
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();

		const exportButton = screen.getByRole('button', { name: /export csv/i });
		await fireEvent.click(exportButton);
		await waitFor(() => expect(api.exportCSV).toHaveBeenCalledTimes(1));
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'draft-filter@example.test' } });
		expect(exportButton).toBeDisabled();

		resolveExport(new Blob(['stale csv']));
		await Promise.resolve();
		await tick();

		expect(api.download).not.toHaveBeenCalled();
		expect(within(screen.getByRole('table')).getByText(/^delivered$/i)).toBeVisible();
		expect(exportButton).toBeDisabled();
	});

	it('keeps the committed table and ignores a stale export rejection after the draft changes', async () => {
		let rejectExport!: (reason: Error) => void;
		api.exportCSV.mockImplementationOnce(() => new Promise<Blob>((_resolve, reject) => { rejectExport = reject; }));
		render(Page);
		const table = await screen.findByRole('table');
		expect(within(table).getByText(/^delivered$/i)).toBeVisible();

		const exportButton = screen.getByRole('button', { name: /export csv/i });
		await fireEvent.click(exportButton);
		await waitFor(() => expect(api.exportCSV).toHaveBeenCalledTimes(1));
		await fireEvent.input(screen.getByPlaceholderText('From'), { target: { value: 'draft-filter@example.test' } });
		expect(exportButton).toBeDisabled();

		rejectExport(new Error('stale export failed'));
		await Promise.resolve();
		await tick();

		expect(screen.queryByText('stale export failed')).toBeNull();
		expect(api.download).not.toHaveBeenCalled();
		expect(within(screen.getByRole('table')).getByText(/^delivered$/i)).toBeVisible();
		expect(exportButton).toBeDisabled();
	});

	it('names the results table as a keyboard-scrollable region', async () => {
		render(Page);
		await screen.findByRole('table');
		const region = screen.getByRole('region', { name: 'Message trace results' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByText('Message ID')).toBeInTheDocument();
	});

	it('localizes the trace region and date filter labels in de', async () => {
		setLocale('de');
		render(Page);
		await waitFor(() => expect(screen.getByText('Zugestellt')).toBeInTheDocument());
		const region = screen.getByRole('region', { name: 'Ergebnisse der Nachrichtenverfolgung' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByText('Nachrichten-ID')).toBeInTheDocument();
		expect(screen.getByLabelText('Beginn mit Datum und Uhrzeit')).toBeInTheDocument();
		expect(screen.getByLabelText('Ende mit Datum und Uhrzeit')).toBeInTheDocument();
	});
});
