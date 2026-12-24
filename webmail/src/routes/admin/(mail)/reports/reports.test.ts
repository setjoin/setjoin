import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

const api = vi.hoisted(() => ({ summary: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminReportsSummary: api.summary }));

import Page from './+page.svelte';

const full = {
	period: '7',
	totalSent: 1234,
	totalReceived: 2345,
	totalBounced: 12,
	spamCount: 34,
	daily: [
		{ date: '2026-07-21', sent: 4, received: 6, bounced: 1, spam: 2 },
		{ date: '2026-07-22', sent: 0, received: 0, bounced: 0, spam: 0 },
	],
	topSenders: [{ email: 'sender@example.test', count: 8 }],
	topRecipients: [{ email: 'recipient@example.test', count: 7 }],
	ruleTriggers: [{ ruleName: 'Block executable', count: 3 }],
};

const thirty = {
	period: '30',
	totalSent: 3030,
	totalReceived: 4040,
	totalBounced: 3,
	spamCount: 5,
	daily: [],
	topSenders: [],
	topRecipients: [],
	ruleTriggers: [],
};

const fourteen = {
	period: '14',
	totalSent: 1414,
	totalReceived: 2424,
	totalBounced: 14,
	spamCount: 4,
	daily: [{ date: '2026-08-01', sent: 14, received: 24, bounced: 14, spam: 4 }],
	topSenders: [{ email: 'fourteen@example.test', count: 14 }],
	topRecipients: [],
	ruleTriggers: [],
};

const singleDayTen = {
	period: '7',
	totalSent: 0,
	totalReceived: 10,
	totalBounced: 0,
	spamCount: 0,
	daily: [{ date: '2026-07-21', sent: 0, received: 10, bounced: 0, spam: 0 }],
	topSenders: [],
	topRecipients: [],
	ruleTriggers: [],
};

type Deferred = {
	promise: Promise<unknown>;
	resolve: (value: unknown) => void;
	reject: (reason?: unknown) => void;
	signal?: AbortSignal;
};

function deferred(): Deferred {
	let resolve!: (value: unknown) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<unknown>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

const select = () => screen.getByRole('combobox', { name: 'Report period' });

// Range labels rendered with the report, excluding the <option> texts that
// permanently list all selectable periods in the select control.
function rangeLabels(container: HTMLElement): string[] {
	return [...container.querySelectorAll('.report-range-label, .range-label')].map(
		(el) => el.textContent?.trim() ?? '',
	);
}

describe('mail-flow reports', () => {
	beforeEach(() => api.summary.mockReset());

	it('renders totals, volume bars, leaders and a category-mapped legend from the API', async () => {
		api.summary.mockResolvedValue(full);
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		expect(api.summary).toHaveBeenCalledWith(7, expect.any(AbortSignal));
		expect(screen.getByText('sender@example.test')).toBeInTheDocument();
		expect(screen.getByText('recipient@example.test')).toBeInTheDocument();
		expect(screen.getByText('Block executable')).toBeInTheDocument();

		// data.period is the actual range; it is labelled on the chart, the
		// daily list and every leaderboard, not only in the selector.
		expect(screen.getAllByText('Last 7 days').length).toBeGreaterThanOrEqual(5);
		for (const sectionName of ['daily-volume', 'top-senders', 'top-recipients', 'rule-triggers']) {
			const section = container.querySelector(`[data-section="${sectionName}"]`);
			expect(section, `missing ${sectionName}`).not.toBeNull();
			expect(within(section as HTMLElement).getByText('Last 7 days')).toBeInTheDocument();
		}

		// Two days x three categories, each with a semantic category class.
		expect(container.querySelectorAll('.bar')).toHaveLength(6);
		expect(container.querySelectorAll('.bar.received')).toHaveLength(2);
		expect(container.querySelectorAll('.bar.sent')).toHaveLength(2);
		expect(container.querySelectorAll('.bar.bounced')).toHaveLength(2);
		expect(container.querySelector('.bar')?.getAttribute('style')).toContain('height:');

		// The legend maps each label to its own coloured dot. Leaving the old
		// undefined `.dot.received` classes would leave every dot grey.
		const legend = container.querySelector('.legend') as HTMLElement;
		expect(within(legend).getByText('Received')).toBeInTheDocument();
		expect(within(legend).getByText('Sent')).toBeInTheDocument();
		expect(within(legend).getByText('Bounced')).toBeInTheDocument();
		expect(legend.querySelectorAll('.dot.received')).toHaveLength(1);
		expect(legend.querySelectorAll('.dot.sent')).toHaveLength(1);
		expect(legend.querySelectorAll('.dot.bounced')).toHaveLength(1);
		expect(legend.querySelectorAll('.dot:not(.received):not(.sent):not(.bounced)')).toHaveLength(0);
	});

	it('uses the server-reported period as the actual range label', async () => {
		// The request asked for seven days; the response says it actually covers
		// fourteen. The label must reflect the response, not the selector alone.
		api.summary.mockResolvedValue({ ...full, period: '14', totalSent: 1414 });
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,414')).toBeInTheDocument());

		const range = container.querySelector('[data-testid="report-range"]');
		expect(range).toHaveAttribute('data-range', '14');
		expect(rangeLabels(container)).toHaveLength(5);
		expect(new Set(rangeLabels(container))).toEqual(new Set(['Last 14 days']));
	});

	it('reloads for a changed period and replaces the prior report with the new actual range', async () => {
		api.summary.mockResolvedValueOnce(full).mockResolvedValueOnce(thirty);
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		await fireEvent.change(select(), { target: { value: '30' } });
		await waitFor(() => expect(screen.getByText('3,030')).toBeInTheDocument());

		expect(api.summary).toHaveBeenLastCalledWith(30, expect.any(AbortSignal));
		expect(screen.queryByText('1,234')).toBeNull();
		expect(screen.queryByText('sender@example.test')).toBeNull();
		expect(screen.queryByText('Block executable')).toBeNull();
		expect(new Set(rangeLabels(container))).toEqual(new Set(['Last 30 days']));
		const range = container.querySelector('[data-testid="report-range"]');
		expect(range).toHaveAttribute('data-range', '30');
		expect(within(range as HTMLElement).getByText('Last 30 days')).toBeInTheDocument();

		// A successful report with an empty daily list is not the same thing as
		// a missing report: the card states there is no daily data for the range.
		expect(screen.getByText('No daily data for this range.')).toBeInTheDocument();
		expect(container.querySelector('.chart')).toBeNull();
		expect(container.querySelector('[data-section="top-senders"]')).toBeNull();
		expect(screen.queryByText('No data yet.')).not.toBeInTheDocument();
	});

	it('shows a retryable error instead of claiming the report is empty when the first read fails', async () => {
		api.summary.mockRejectedValueOnce(new Error('reports unavailable')).mockResolvedValueOnce(full);
		const { container } = render(Page);

		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('reports unavailable'));
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Could not load the last 7 days');
		expect(screen.queryByText('No data yet.')).not.toBeInTheDocument();
		expect(container.querySelector('.chart')).toBeNull();

		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		expect(api.summary).toHaveBeenCalledTimes(2);
		expect(api.summary).toHaveBeenLastCalledWith(7, expect.any(AbortSignal));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('shows the empty state only after a successful empty response', async () => {
		api.summary.mockResolvedValueOnce(null);
		render(Page);
		await waitFor(() => expect(screen.getByText('No data yet.')).toBeInTheDocument());
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByText('No daily data for this range.')).not.toBeInTheDocument();
	});

	it('keeps previous data labelled with its own range when a new range fails, then retries the failed range', async () => {
		api.summary
			.mockResolvedValueOnce(full)
			.mockRejectedValueOnce(new Error('reports unavailable'))
			.mockResolvedValueOnce(thirty);
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		await fireEvent.change(select(), { target: { value: '30' } });
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('reports unavailable'));

		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Could not load the last 30 days');
		expect(alert).toHaveTextContent('reports unavailable');

		// The old 7-day report is still visible, but every label and the page
		// meta say 7 days. It is never presented as 30-day data.
		expect(screen.getByText('1,234')).toBeInTheDocument();
		const range = container.querySelector('[data-testid="report-range"]');
		expect(range).toHaveAttribute('data-range', '7');
		expect(range).toHaveTextContent('Last 7 days');
		expect(range).toHaveTextContent(/Last successful read/);
		expect(range).toHaveTextContent('Showing the last successful report.');
		for (const sectionName of ['daily-volume', 'top-senders', 'top-recipients', 'rule-triggers']) {
			const section = container.querySelector(`[data-section="${sectionName}"]`) as HTMLElement;
			expect(within(section).getByText('Last 7 days')).toBeInTheDocument();
			expect(within(section).queryByText('Last 30 days')).toBeNull();
		}

		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('3,030')).toBeInTheDocument());

		expect(api.summary).toHaveBeenLastCalledWith(30, expect.any(AbortSignal));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByText('1,234')).not.toBeInTheDocument();
		expect(new Set(rangeLabels(container))).toEqual(new Set(['Last 30 days']));
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '30');
	});

	it('keeps the old report labelled while the newly selected range is loading', async () => {
		const pending = deferred();
		api.summary.mockResolvedValueOnce(full).mockImplementationOnce(() => pending.promise);
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		await fireEvent.change(select(), { target: { value: '30' } });
		await waitFor(() => expect(screen.getByText('Loading the last 30 days…')).toBeInTheDocument());
		expect(screen.getByText('1,234')).toBeInTheDocument();
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '7');
		expect(screen.queryByText('No data yet.')).not.toBeInTheDocument();

		pending.resolve(thirty);
		await waitFor(() => expect(screen.getByText('3,030')).toBeInTheDocument());
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '30');
		expect(new Set(rangeLabels(container))).toEqual(new Set(['Last 30 days']));
	});

	it('ignores a late response from a superseded period', async () => {
		const pending = new Map<number, Deferred>();
		const queuePending = () => {
			api.summary.mockImplementationOnce((days: number, signal?: AbortSignal) => {
				const entry = deferred();
				entry.signal = signal;
				pending.set(days, entry);
				return entry.promise;
			});
		};
		api.summary.mockResolvedValueOnce(full);
		queuePending();
		queuePending();
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		await fireEvent.change(select(), { target: { value: '14' } });
		await waitFor(() => expect(pending.has(14)).toBe(true));
		await fireEvent.change(select(), { target: { value: '30' } });
		await waitFor(() => expect(pending.has(30)).toBe(true));

		// The newer selection aborts the older request.
		expect(pending.get(14)?.signal?.aborted).toBe(true);
		expect(pending.get(30)?.signal?.aborted).toBe(false);

		// The 30-day request returns first; the 14-day response arrives last.
		pending.get(30)?.resolve(thirty);
		await waitFor(() => expect(screen.getByText('3,030')).toBeInTheDocument());
		pending.get(14)?.resolve(fourteen);
		await Promise.resolve();
		await Promise.resolve();

		expect(screen.getByText('3,030')).toBeInTheDocument();
		expect(screen.queryByText('1,414')).not.toBeInTheDocument();
		expect(screen.queryByText('fourteen@example.test')).not.toBeInTheDocument();
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '30');
		expect(new Set(rangeLabels(container))).toEqual(new Set(['Last 30 days']));
	});

	it('keeps the new range error when an older request resolves late, and retries the selected range', async () => {
		const pending = new Map<number, Deferred>();
		const queuePending = () => {
			api.summary.mockImplementationOnce((days: number, signal?: AbortSignal) => {
				const entry = deferred();
				entry.signal = signal;
				pending.set(days, entry);
				return entry.promise;
			});
		};
		api.summary.mockResolvedValueOnce(full);
		queuePending();
		queuePending();
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		await fireEvent.change(select(), { target: { value: '14' } });
		await waitFor(() => expect(pending.has(14)).toBe(true));
		await fireEvent.change(select(), { target: { value: '30' } });
		await waitFor(() => expect(pending.has(30)).toBe(true));

		pending.get(30)?.reject(new Error('30-day report unavailable'));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('30-day report unavailable'));
		pending.get(14)?.resolve(fourteen);
		await Promise.resolve();
		await Promise.resolve();

		expect(screen.getByText('1,234')).toBeInTheDocument();
		expect(screen.queryByText('1,414')).not.toBeInTheDocument();
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '7');
		expect(screen.getByRole('alert')).toHaveTextContent('Could not load the last 30 days');

		api.summary.mockResolvedValue(thirty);
		await fireEvent.click(within(screen.getByRole('alert')).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('3,030')).toBeInTheDocument());
		expect(api.summary).toHaveBeenLastCalledWith(30, expect.any(AbortSignal));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(container.querySelector('[data-testid="report-range"]')).toHaveAttribute('data-range', '30');
	});

	it('renders a single-day, ten-received sample as three category bars, a mapped legend and a matching table row', async () => {
		api.summary.mockResolvedValue(singleDayTen);
		const { container } = render(Page);
		// "10" appears in both the summary counter and the daily table row.
		await waitFor(() => expect(screen.getAllByText('10').length).toBeGreaterThan(0));

		expect(container.querySelectorAll('.chart .bar-group')).toHaveLength(1);
		expect(container.querySelectorAll('.chart .bar')).toHaveLength(3);
		const received = container.querySelector('.chart .bar.received') as HTMLElement;
		const sent = container.querySelector('.chart .bar.sent') as HTMLElement;
		const bounced = container.querySelector('.chart .bar.bounced') as HTMLElement;
		expect(received.getAttribute('style')).toContain('height: 100%');
		expect(sent.getAttribute('style')).toContain('height: 0%');
		expect(bounced.getAttribute('style')).toContain('height: 0%');
		// Category colour comes from CSS classes, not an inline full-width block.
		expect(received.getAttribute('style')).not.toContain('background');
		expect(sent).toHaveClass('bar--zero');
		expect(bounced).toHaveClass('bar--zero');

		const legend = container.querySelector('.legend') as HTMLElement;
		expect(within(legend).getByText('Received')).toBeInTheDocument();
		expect(within(legend).getByText('Sent')).toBeInTheDocument();
		expect(within(legend).getByText('Bounced')).toBeInTheDocument();
		expect(legend.querySelectorAll('.dot.received')).toHaveLength(1);
		expect(legend.querySelectorAll('.dot.sent')).toHaveLength(1);
		expect(legend.querySelectorAll('.dot.bounced')).toHaveLength(1);

		const row = screen.getAllByRole('row').find((candidate) => candidate.textContent?.includes('07-21'));
		expect(row).toBeDefined();
		const values = within(row as HTMLElement)
			.getAllByRole('cell')
			.map((cell) => cell.textContent?.trim());
		expect(values).toEqual(['2026-07-21', '10', '0', '0', '0']);
	});

	it('shows each day\'s zeros in the table and keeps a zero day distinct from a range with no daily rows', async () => {
		api.summary.mockResolvedValueOnce(full);
		const first = render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		const zeroRow = screen.getAllByRole('row').find((row) => row.textContent?.includes('07-22'));
		expect(zeroRow).toBeDefined();
		expect(within(zeroRow as HTMLElement).getAllByRole('cell').map((cell) => cell.textContent?.trim())).toEqual([
			'2026-07-22',
			'0',
			'0',
			'0',
			'0',
		]);
		const zeroGroup = first.container.querySelectorAll('.chart .bar-group')[1] as HTMLElement;
		expect(zeroGroup.querySelectorAll('.bar--zero')).toHaveLength(3);
		expect(screen.queryByText('No daily data for this range.')).not.toBeInTheDocument();
		first.unmount();

		api.summary.mockResolvedValueOnce({ ...full, daily: [], topSenders: [], topRecipients: [], ruleTriggers: [] });
		const second = render(Page);
		await waitFor(() => expect(screen.getByText('No daily data for this range.')).toBeInTheDocument());
		expect(second.container.querySelector('.chart')).toBeNull();
		expect(screen.queryByText('No data yet.')).not.toBeInTheDocument();
	});

	it('lists each day\'s received, sent, bounced and spam values in an accessible table', async () => {
		api.summary.mockResolvedValue(full);
		render(Page);
		await waitFor(() => expect(screen.getByText('1,234')).toBeInTheDocument());

		const receivedHeader = screen.getByRole('columnheader', { name: /received/i });
		expect(screen.getByRole('columnheader', { name: /sent/i })).toBeInTheDocument();
		expect(screen.getByRole('columnheader', { name: /bounced/i })).toBeInTheDocument();
		expect(screen.getByRole('columnheader', { name: /spam filtered/i })).toBeInTheDocument();
		expect(receivedHeader.closest('table')).not.toBeNull();

		const dayRow = screen.getAllByRole('row').find((row) => row.textContent?.includes('07-21'));
		expect(dayRow).toBeDefined();
		const values = screen
			.getAllByRole('cell')
			.filter((cell) => dayRow?.contains(cell))
			.map((cell) => cell.textContent?.trim());

		expect(values).toEqual(expect.arrayContaining(['6', '4', '1', '2']));
	});

	it('defines chart, legend, category and forced-colors styles for the report visualisation', () => {
		const source = readFileSync('src/routes/admin/(mail)/reports/+page.svelte', 'utf8');
		for (const selector of [
			'.chart',
			'.bar-group',
			'.bar',
			'.chart-label',
			'.legend',
			'.dot.received',
			'.dot.sent',
			'.dot.bounced',
			'.bar.received',
			'.bar.sent',
			'.bar.bounced',
			'.bar--zero',
		]) {
			expect(source, `missing selector ${selector}`).toContain(selector);
		}
		expect(source).toMatch(/\.bar--zero\s*\{[^}]*\}/);
		expect(source).toMatch(/@media \(forced-colors: active\) \{[\s\S]*?\.bar\.received[\s\S]*?\.bar\.sent[\s\S]*?\.bar\.bounced/);
	});
});
