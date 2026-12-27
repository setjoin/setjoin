import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

const api = vi.hoisted(() => ({ adminFetch: vi.fn() }));
vi.mock('$lib/admin/client', () => api);

import DmarcPage from './+page.svelte';

function res(body: unknown, ok = true, status?: number) {
	return { ok, status, json: async () => body } as Response;
}

const statsPayload = {
	pass: 12,
	fail: 4,
	none: 3,
	temperror: 1,
	byDomain: [
		{ domain: 'example.com', pass: 8, fail: 1, policy: 'reject' },
		{ domain: 'mail.example.org', pass: 2, fail: 2, policy: 'quarantine' },
		{ domain: 'legacy.example', pass: 1, fail: 0, policy: 'none' },
		// Unrecognized policy still renders, with the neutral variant.
		{ domain: 'odd.example', pass: 0, fail: 0, policy: 'mystery' },
	],
};

const trendPayload = {
	days: [
		{ date: '2026-09-14', pass: 5, fail: 2, none: 1 },
		{ date: '2026-09-15', pass: 1, fail: 0, none: 0 },
	],
};

const failuresPayload = {
	failures: [
		{ time: '2026-09-15T10:30:00Z', from: 'spoof@bad.example', spf: 'fail', dkim: 'none', dmarc: 'fail', details: '' },
		{ time: '2026-09-15T11:00:00Z', from: 'phish@worse.example', spf: 'softfail', dkim: 'pass', dmarc: 'fail', details: '' },
	],
};

// A second refresh batch: all three sections receive new data together.
const secondStats = {
	pass: 21,
	fail: 5,
	none: 2,
	temperror: 0,
	// Distinct per-domain counts keep the aggregate 21 unique in the summary scope.
	byDomain: [{ domain: 'second.example', pass: 17, fail: 1, policy: 'reject' }],
};
const secondTrend = { days: [{ date: '2026-09-20', pass: 9, fail: 3, none: 1 }] };
const secondFailures = {
	failures: [
		{ time: '2026-09-20T12:00:00Z', from: 'second@bad.example', spf: 'fail', dkim: 'fail', dmarc: 'fail', details: '' },
	],
};

// Dispatch the page's three parallel loads by endpoint path.
function dispatcher(live = res(statsPayload), failures = res(failuresPayload), trend = res(trendPayload)) {
	return vi.fn(async (path: string) => {
		if (path.includes('/live')) return live;
		if (path.includes('/failures')) return failures;
		if (path.includes('/trend')) return trend;
		throw new Error(`unexpected adminFetch path: ${path}`);
	});
}

type Deferred = {
	promise: Promise<Response>;
	resolve: (value: Response) => void;
	reject: (reason?: unknown) => void;
};

function deferred(): Deferred {
	let resolve!: (value: Response) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<Response>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function section(container: HTMLElement, name: 'live' | 'trend' | 'failures'): HTMLElement {
	const el = container.querySelector<HTMLElement>(`[data-section="${name}"]`);
	if (!el) throw new Error(`missing section ${name}`);
	return el;
}

describe('admin DMARC monitor page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		api.adminFetch.mockReset();
		api.adminFetch.mockImplementation(dispatcher());
	});
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('renders live counters, per-domain policy badges, trend bars and failure rows', async () => {
		const { container } = render(DmarcPage);
		await screen.findByText('example.com');

		for (const name of ['DMARC summary', 'recent failures']) {
			const region = await screen.findByRole('region', { name });
			expect(region).toHaveAttribute('tabindex', '0');
			expect(within(region).getByRole('table')).toBeInTheDocument();
		}

		// Live aggregate counters.
		expect(screen.getByText('12')).toBeInTheDocument();
		expect(screen.getByText('4')).toBeInTheDocument();
		expect(screen.getByText('3')).toBeInTheDocument();

		// Every domain row renders, including an unknown policy with the neutral variant.
		expect(screen.getByText('mail.example.org')).toBeInTheDocument();
		expect(screen.getByText('legacy.example')).toBeInTheDocument();
		expect(screen.getByText('odd.example')).toBeInTheDocument();
		expect(screen.getByText('reject')).toBeInTheDocument();
		expect(screen.getByText('quarantine')).toBeInTheDocument();
		// The explicit 'none' policy badge and the first failure row's dkim: 'none'.
		expect(screen.getAllByText('none')).toHaveLength(2);
		expect(screen.getByText('mystery')).toBeInTheDocument();

		// Trend chart: max day total is 8, so bar heights scale to (value/8*80)px.
		expect(screen.getByTitle('2026-09-14: Pass 5, Fail 2, None 1')).toBeInTheDocument();
		expect(screen.getByTitle('2026-09-15: Pass 1, Fail 0, None 0')).toBeInTheDocument();
		const passBars = document.querySelectorAll('.sj-bar--pass');
		expect(passBars).toHaveLength(2);
		expect(passBars[0].getAttribute('style')).toBe('height: 50px;');
		expect(passBars[1].getAttribute('style')).toBe('height: 10px;');
		expect(document.querySelector('.sj-bar--fail')?.getAttribute('style')).toBe('height: 20px;');
		expect(document.querySelector('.sj-bar--none')?.getAttribute('style')).toBe('height: 10px;');
		// The trend categories are also named in a legend whose dots map to the
		// same three category classes as the chart bars.
		const legend = container.querySelector('.sj-trend-legend') as HTMLElement;
		expect(within(legend).getByText('Pass')).toBeInTheDocument();
		expect(within(legend).getByText('Fail')).toBeInTheDocument();
		expect(within(legend).getByText('None')).toBeInTheDocument();
		expect(legend.querySelectorAll('.sj-dot--pass')).toHaveLength(1);
		expect(legend.querySelectorAll('.sj-dot--fail')).toHaveLength(1);
		expect(legend.querySelectorAll('.sj-dot--none')).toHaveLength(1);

		// Failure table rows render parsed fields; times are locale-rendered.
		expect(screen.getByText('spoof@bad.example')).toBeInTheDocument();
		expect(screen.getByText('phish@worse.example')).toBeInTheDocument();
		expect(screen.getByText('softfail')).toBeInTheDocument();

		// Each successful section records when its data was last read.
		for (const name of ['live', 'trend', 'failures'] as const) {
			expect(within(section(container, name)).getByText(/Last successful read/)).toBeInTheDocument();
		}
	});

	it('shows per-section loading states on first load instead of zeroes or empty states', async () => {
		const pending = deferred();
		api.adminFetch.mockImplementation(() => pending.promise);
		const { container } = render(DmarcPage);
		await waitFor(() => expect(api.adminFetch).toHaveBeenCalledTimes(3));

		expect(within(section(container, 'live')).getByRole('status')).toHaveTextContent('Loading DMARC summary…');
		expect(within(section(container, 'trend')).getByRole('status')).toHaveTextContent('Loading 30-day trend…');
		expect(within(section(container, 'failures')).getByRole('status')).toHaveTextContent(
			'Loading recent failures…',
		);

		// Nothing has been confirmed yet: no zero counters and no empty-state copy.
		expect(container.querySelectorAll('.sj-stat-count')).toHaveLength(0);
		expect(screen.queryByText('No data today')).not.toBeInTheDocument();
		expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(screen.queryByText('No recent failures')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('shows a retryable error in each failed section and never falls back to zeroes or empty states', async () => {
		// Real adminFetch THROWS on non-OK (httpRequest's error path) — it never
		// resolves an `ok: false` response, so the loaders face rejections.
		api.adminFetch.mockImplementation(async () => {
			throw new Error('Request failed (503)');
		});
		const { container } = render(DmarcPage);

		await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));
		for (const [name, label] of [
			['live', 'DMARC summary'],
			['trend', '30-day trend'],
			['failures', 'recent failures'],
		] as const) {
			const scope = within(section(container, name));
			const alert = scope.getByRole('alert');
			expect(alert).toHaveTextContent(`Could not load ${label}`);
			expect(alert).toHaveTextContent('Request failed (503)');
			expect(scope.getByRole('button', { name: `Retry ${label}` })).toBeEnabled();
		}

		// Failures are not confirmed empty values and never render the old
		// zeroed defaults or empty-state copy.
		expect(container.querySelectorAll('.sj-stat-count')).toHaveLength(0);
		expect(screen.queryByText('No data today')).not.toBeInTheDocument();
		expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(screen.queryByText('No recent failures')).not.toBeInTheDocument();
		expect(api.adminFetch).toHaveBeenCalledTimes(3);
		expect(api.adminFetch).toHaveBeenCalledWith('/admin/dmarc/live', expect.anything());
		expect(api.adminFetch).toHaveBeenCalledWith('/admin/dmarc/failures?limit=100', expect.anything());
		expect(api.adminFetch).toHaveBeenCalledWith('/admin/dmarc/trend', expect.anything());
	});

	it('treats a non-OK response as a section failure rather than confirmed empty data', async () => {
		api.adminFetch.mockImplementation(async () => res({}, false));
		const { container } = render(DmarcPage);

		await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));
		for (const name of ['live', 'trend', 'failures'] as const) {
			const scope = within(section(container, name));
			expect(scope.getByRole('alert')).toHaveTextContent('Request failed');
			expect(scope.getByRole('button', { name: /^Retry / })).toBeEnabled();
		}
		expect(container.querySelectorAll('.sj-stat-count')).toHaveLength(0);
		expect(screen.queryByText('No data today')).not.toBeInTheDocument();
		expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(screen.queryByText('No recent failures')).not.toBeInTheDocument();
	});

	function mixedDispatcher(failing: '/live' | '/failures' | '/trend', message: string) {
		return vi.fn(async (path: string) => {
			if (path.includes(failing)) throw new Error(message);
			if (path.includes('/live')) return res(statsPayload);
			if (path.includes('/failures')) return res(failuresPayload);
			if (path.includes('/trend')) return res(trendPayload);
			throw new Error(`unexpected adminFetch path: ${path}`);
		});
	}

	it('keeps successful siblings visible while only the failed section shows its error and retry', async () => {
		// Failures rejects; live + trend succeed. The failed section has its own
		// alert, and its successful siblings still render.
		api.adminFetch.mockImplementation(mixedDispatcher('/failures', 'Request failed (503)'));
		const { container } = render(DmarcPage);

		await waitFor(() => expect(within(section(container, 'failures')).getByRole('alert')).toBeInTheDocument());
		expect(within(section(container, 'failures')).getByRole('alert')).toHaveTextContent('Request failed (503)');
		// A failed section is not a confirmed empty list.
		expect(within(section(container, 'failures')).queryByText('No recent failures')).not.toBeInTheDocument();
		expect(within(section(container, 'live')).getByText('12')).toBeInTheDocument();
		expect(
			within(section(container, 'trend')).getByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
		).toBeInTheDocument();
		expect(screen.getAllByRole('alert')).toHaveLength(1);
	});

	it('retries only the failed section and shows its loading state until the retry succeeds', async () => {
		api.adminFetch.mockImplementation(mixedDispatcher('/failures', 'Request failed (503)'));
		const { container } = render(DmarcPage);
		const failuresScope = within(section(container, 'failures'));
		await waitFor(() => expect(failuresScope.getByRole('alert')).toBeInTheDocument());

		const retryPending = deferred();
		api.adminFetch.mockImplementation((path: string) => {
			if (path.includes('/failures')) return retryPending.promise;
			if (path.includes('/live')) return Promise.resolve(res(statsPayload));
			if (path.includes('/trend')) return Promise.resolve(res(trendPayload));
			throw new Error(`unexpected adminFetch path: ${path}`);
		});

		await fireEvent.click(failuresScope.getByRole('button', { name: 'Retry recent failures' }));
		await waitFor(() =>
			expect(within(section(container, 'failures')).getByText('Loading recent failures…')).toBeInTheDocument(),
		);
		expect(within(section(container, 'failures')).queryByText('No recent failures')).not.toBeInTheDocument();
		// Only failures is fetched again; live and trend keep their successful data
		// and are not re-requested by a section retry.
		const calls = api.adminFetch.mock.calls.map((call) => call[0] as string);
		expect(calls.filter((path) => path.includes('/failures'))).toHaveLength(2);
		expect(calls.filter((path) => path.includes('/live'))).toHaveLength(1);
		expect(calls.filter((path) => path.includes('/trend'))).toHaveLength(1);

		retryPending.resolve(res(failuresPayload));
		await waitFor(() =>
			expect(within(section(container, 'failures')).getByText('spoof@bad.example')).toBeInTheDocument(),
		);
		expect(within(section(container, 'failures')).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(section(container, 'failures')).getByText(/Last successful read/)).toBeInTheDocument();
	});

	it('polls all three sections on auto-refresh, renders the second batch in all three, and stops when switched off', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(17 as never);
		const clearInt = vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		const { container } = render(DmarcPage);
		await screen.findByText('example.com');
		const callsAfterMount = api.adminFetch.mock.calls.length;

		api.adminFetch.mockImplementation(async (path: string) => {
			if (path.includes('/live')) return res(secondStats);
			if (path.includes('/failures')) return res(secondFailures);
			if (path.includes('/trend')) return res(secondTrend);
			throw new Error(`unexpected adminFetch path: ${path}`);
		});

		const toggle = screen.getByRole('checkbox', { name: 'Auto-refresh' });
		await fireEvent.click(toggle);
		expect(setInt).toHaveBeenCalledWith(expect.any(Function), 30000);

		// The registered interval fires one refresh of all three sections.
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();
		await waitFor(() => expect(within(section(container, 'live')).getByText('21')).toBeInTheDocument());
		expect(within(section(container, 'live')).getByText('second.example')).toBeInTheDocument();
		expect(within(section(container, 'live')).queryByText('12')).not.toBeInTheDocument();
		expect(within(section(container, 'trend')).getByTitle('2026-09-20: Pass 9, Fail 3, None 1')).toBeInTheDocument();
		expect(
			within(section(container, 'trend')).queryByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
		).not.toBeInTheDocument();
		expect(within(section(container, 'failures')).getByText('second@bad.example')).toBeInTheDocument();
		expect(within(section(container, 'failures')).queryByText('spoof@bad.example')).not.toBeInTheDocument();

		const polled = api.adminFetch.mock.calls.slice(callsAfterMount).map((call) => call[0] as string);
		expect(polled).toHaveLength(3);
		expect(polled).toEqual(
			expect.arrayContaining(['/admin/dmarc/live', '/admin/dmarc/failures?limit=100', '/admin/dmarc/trend']),
		);

		await fireEvent.click(toggle);
		expect(clearInt).toHaveBeenCalledWith(17);
		expect(setInt.mock.calls.filter((c) => c[1] === 30000)).toHaveLength(1);
	});

	it('auto-refresh retries every section after failures and clears each section error when its data arrives', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(23 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		api.adminFetch.mockImplementation(async () => {
			throw new Error('Request failed (500)');
		});
		const { container } = render(DmarcPage);
		await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));

		api.adminFetch.mockImplementation(dispatcher());
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() => expect(screen.queryAllByRole('alert')).toHaveLength(0));
		await waitFor(() => expect(within(section(container, 'live')).getByText('12')).toBeInTheDocument());
		expect(
			within(section(container, 'trend')).getByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
		).toBeInTheDocument();
		expect(within(section(container, 'failures')).getByText('spoof@bad.example')).toBeInTheDocument();
		for (const name of ['live', 'trend', 'failures'] as const) {
			expect(within(section(container, name)).getByText(/Last successful read/)).toBeInTheDocument();
		}
		expect(api.adminFetch).toHaveBeenCalledTimes(6);
	});

	it('keeps last successful data with its timestamp when a refresh fails and retries only that section', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(25 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		const { container } = render(DmarcPage);
		await waitFor(() =>
			expect(
				within(section(container, 'trend')).getByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
			).toBeInTheDocument(),
		);
		for (const name of ['live', 'trend', 'failures'] as const) {
			expect(within(section(container, name)).getByText(/Last successful read/)).toBeInTheDocument();
		}
		const lastSuccessBeforeFailure = within(section(container, 'trend')).getByText(
			/Last successful read/,
		).textContent;

		// The next poll: live and failures advance to the second batch; trend fails.
		api.adminFetch.mockImplementation(async (path: string) => {
			if (path.includes('/trend')) throw new Error('trend unavailable');
			if (path.includes('/live')) return res(secondStats);
			if (path.includes('/failures')) return res(secondFailures);
			throw new Error(`unexpected adminFetch path: ${path}`);
		});
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() =>
			expect(within(section(container, 'trend')).getByRole('alert')).toHaveTextContent('trend unavailable'),
		);

		// The failed trend section keeps its last successful chart and timestamp
		// instead of being mistaken for a confirmed empty trend.
		const trendScope = within(section(container, 'trend'));
		expect(trendScope.getByTitle('2026-09-14: Pass 5, Fail 2, None 1')).toBeInTheDocument();
		expect(trendScope.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(trendScope.getByText(/Last successful read/)).toBeInTheDocument();
		// A failed refresh does not rewrite the last-success timestamp.
		expect(trendScope.getByText(/Last successful read/).textContent).toBe(lastSuccessBeforeFailure);

		// Successful siblings did advance to the second batch.
		expect(within(section(container, 'live')).getByText('second.example')).toBeInTheDocument();
		expect(within(section(container, 'failures')).getByText('second@bad.example')).toBeInTheDocument();

		// Retrying the trend only calls the trend endpoint and replaces the stale chart.
		api.adminFetch.mockImplementation(async (path: string) => {
			if (path.includes('/trend')) return res(secondTrend);
			throw new Error(`unexpected retry path: ${path}`);
		});
		await fireEvent.click(trendScope.getByRole('button', { name: 'Retry 30-day trend' }));
		await waitFor(() =>
			expect(
				within(section(container, 'trend')).getByTitle('2026-09-20: Pass 9, Fail 3, None 1'),
			).toBeInTheDocument(),
		);
		expect(within(section(container, 'trend')).queryByRole('alert')).not.toBeInTheDocument();
		expect(
			within(section(container, 'trend')).queryByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
		).not.toBeInTheDocument();
		const calls = api.adminFetch.mock.calls.map((call) => call[0] as string);
		expect(calls.filter((path) => path.includes('/trend'))).toHaveLength(3);
		expect(calls.filter((path) => path.includes('/live'))).toHaveLength(2);
		expect(calls.filter((path) => path.includes('/failures'))).toHaveLength(2);
	});

	it.each(['live', 'failures', 'trend'] as const)(
		'keeps a slow in-flight %s request alive across a 30s auto-refresh tick and completes it when it resolves',
		async (slowKey) => {
			const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(31 as never);
			vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
			const slow = deferred();
			const slowSignals: Array<AbortSignal | undefined> = [];
			const calls: string[] = [];
			const endpointFor = { live: '/live', failures: '/failures', trend: '/trend' } as const;
			api.adminFetch.mockImplementation((path: string, opts?: { signal?: AbortSignal }) => {
				calls.push(path);
				if (path.includes('/live')) {
					if (slowKey === 'live') {
						slowSignals.push(opts?.signal);
						return slow.promise;
					}
					return Promise.resolve(res(statsPayload));
				}
				if (path.includes('/failures')) {
					if (slowKey === 'failures') {
						slowSignals.push(opts?.signal);
						return slow.promise;
					}
					return Promise.resolve(res(failuresPayload));
				}
				if (path.includes('/trend')) {
					if (slowKey === 'trend') {
						slowSignals.push(opts?.signal);
						return slow.promise;
					}
					return Promise.resolve(res(trendPayload));
				}
				throw new Error(`unexpected adminFetch path: ${path}`);
			});
			const { container } = render(DmarcPage);
			await waitFor(() => expect(slowSignals).toHaveLength(1));

			await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
			const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
			tick();

			// The poll refreshes the idle sibling sections but skips the slow one.
			await waitFor(() => {
				for (const key of ['live', 'failures', 'trend'] as const) {
					const count = calls.filter((path) => path.includes(endpointFor[key])).length;
					expect(count, key).toBe(key === slowKey ? 1 : 2);
				}
			});
			expect(slowSignals).toHaveLength(1);
			expect(slowSignals[0]?.aborted).toBe(false);

			// The slow request is still allowed to complete normally.
			const payload =
				slowKey === 'live' ? statsPayload : slowKey === 'failures' ? failuresPayload : trendPayload;
			slow.resolve(res(payload));
			const slowScope = within(section(container, slowKey));
			if (slowKey === 'live') {
				await waitFor(() => expect(slowScope.getByText('example.com')).toBeInTheDocument());
			} else if (slowKey === 'failures') {
				await waitFor(() => expect(slowScope.getByText('spoof@bad.example')).toBeInTheDocument());
			} else {
				await waitFor(() =>
					expect(slowScope.getByTitle('2026-09-14: Pass 5, Fail 2, None 1')).toBeInTheDocument(),
				);
			}
			expect(slowScope.queryByRole('alert')).not.toBeInTheDocument();
			expect(slowScope.queryByText(/Loading /)).not.toBeInTheDocument();
			expect(slowScope.getByText(/Last successful read/)).toBeInTheDocument();
		},
	);

	it('clears the poll timer and aborts in-flight requests on unmount', async () => {
		const clearInt = vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		const pending = deferred();
		api.adminFetch.mockImplementation(() => pending.promise);
		const instance = render(DmarcPage);
		await waitFor(() => expect(api.adminFetch).toHaveBeenCalledTimes(3));
		const signals = api.adminFetch.mock.calls.map(
			(call) => (call[1] as { signal?: AbortSignal } | undefined)?.signal,
		);
		expect(signals.every((signal) => signal && !signal.aborted)).toBe(true);

		vi.spyOn(globalThis, 'setInterval').mockReturnValue(42 as never);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		instance.unmount();

		expect(clearInt).toHaveBeenCalledWith(42);
		expect(signals.every((signal) => signal?.aborted)).toBe(true);
	});

	it.each([
		{ byDomain: [], failures: null, days: null },
		{ byDomain: null, failures: [], days: [] },
	])(
		'shows confirmed empty states and last-success times after successful responses (byDomain: $byDomain, failures: $failures, days: $days)',
		async ({ byDomain, failures, days }) => {
			api.adminFetch.mockImplementation(
				dispatcher(
					res({ pass: 0, fail: 0, none: 0, temperror: 2, byDomain }),
					res({ failures }),
					res({ days }),
				),
			);
			const { container } = render(DmarcPage);

			await waitFor(() => expect(within(section(container, 'live')).getByText('2')).toBeInTheDocument());
			expect(within(section(container, 'live')).getByText('No data today')).toBeInTheDocument();
			expect(within(section(container, 'trend')).getByText('No trend data available')).toBeInTheDocument();
			expect(within(section(container, 'failures')).getByText('No recent failures')).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
			for (const name of ['live', 'trend', 'failures'] as const) {
				expect(within(section(container, name)).getByText(/Last successful read/)).toBeInTheDocument();
			}
		},
	);

	it('rejects missing required fields in 200 payloads instead of showing confirmed empty data', async () => {
		api.adminFetch.mockImplementation(dispatcher(res({}), res({}), res({})));
		const { container } = render(DmarcPage);

		await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));
		expect(container.querySelectorAll('.sj-stat-count')).toHaveLength(0);
		expect(screen.queryByText('No data today')).not.toBeInTheDocument();
		expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(screen.queryByText('No recent failures')).not.toBeInTheDocument();
		for (const name of ['live', 'trend', 'failures'] as const) {
			expect(within(section(container, name)).getByRole('alert')).toHaveTextContent(
				'Unexpected DMARC response from the server.',
			);
		}
	});

	it('fails closed on malformed refresh payloads without erasing confirmed data or advancing lastSuccessAt', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(37 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		let now = 1_700_000_000_000;
		vi.spyOn(Date, 'now').mockImplementation(() => now);
		const { container } = render(DmarcPage);
		await screen.findByText('example.com');
		await screen.findByTitle('2026-09-14: Pass 5, Fail 2, None 1');
		await screen.findByText('spoof@bad.example');
		const before = Object.fromEntries(
			(['live', 'trend', 'failures'] as const).map((name) => [
				name,
				within(section(container, name)).getByText(/Last successful read/).textContent,
			]),
		) as Record<'live' | 'trend' | 'failures', string | null>;

		now += 60_000;
		api.adminFetch.mockImplementation(async (path: string) => {
			if (path.includes('/live')) {
				return res({ pass: '12', fail: 4, none: 3, temperror: 1, byDomain: [] });
			}
			if (path.includes('/failures')) return res({ failures: 'not-a-list' });
			if (path.includes('/trend')) {
				return res({ days: [{ date: '2026-09-20', pass: null, fail: 3, none: 1 }] });
			}
			throw new Error(`unexpected adminFetch path: ${path}`);
		});
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));
		for (const name of ['live', 'trend', 'failures'] as const) {
			const scope = within(section(container, name));
			expect(scope.getByRole('alert')).toHaveTextContent('Unexpected DMARC response from the server.');
			// A malformed 200 refresh neither replaces confirmed data nor moves the
			// last-success timestamp forward.
			expect(scope.getByText(/Last successful read/).textContent).toBe(before[name]);
		}
		expect(within(section(container, 'live')).getByText('12')).toBeInTheDocument();
		expect(within(section(container, 'live')).getByText('example.com')).toBeInTheDocument();
		expect(
			within(section(container, 'trend')).getByTitle('2026-09-14: Pass 5, Fail 2, None 1'),
		).toBeInTheDocument();
		expect(within(section(container, 'failures')).getByText('spoof@bad.example')).toBeInTheDocument();
		expect(screen.queryByText('No data today')).not.toBeInTheDocument();
		expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
		expect(screen.queryByText('No recent failures')).not.toBeInTheDocument();
	});

	it('rejects a fractional count in a live refresh while preserving confirmed data and lastSuccessAt', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(41 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		let now = 1_700_000_000_000;
		vi.spyOn(Date, 'now').mockImplementation(() => now);
		const { container } = render(DmarcPage);
		await screen.findByText('example.com');
		const liveScope = () => within(section(container, 'live'));
		const before = liveScope().getByText(/Last successful read/).textContent;

		now += 60_000;
		api.adminFetch.mockImplementation(
			dispatcher(res({ ...statsPayload, pass: 1.5 }), res(failuresPayload), res(trendPayload)),
		);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() =>
			expect(within(section(container, 'live')).getByRole('alert')).toHaveTextContent(
				'Unexpected DMARC response from the server.',
			),
		);
		expect(liveScope().getByText('12')).toBeInTheDocument();
		expect(liveScope().getByText('example.com')).toBeInTheDocument();
		expect(liveScope().getByText(/Last successful read/).textContent).toBe(before);
		expect(liveScope().queryByText('1.5')).not.toBeInTheDocument();
	});

	it('rejects a live refresh domain missing policy while preserving confirmed data and lastSuccessAt', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(43 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		let now = 1_700_000_000_000;
		vi.spyOn(Date, 'now').mockImplementation(() => now);
		const { container } = render(DmarcPage);
		await screen.findByText('example.com');
		const liveScope = () => within(section(container, 'live'));
		const before = liveScope().getByText(/Last successful read/).textContent;

		now += 60_000;
		api.adminFetch.mockImplementation(
			dispatcher(
				res({
					...statsPayload,
					byDomain: [{ domain: 'missing-policy.example', pass: 1, fail: 1 }],
				}),
				res(failuresPayload),
				res(trendPayload),
			),
		);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() =>
			expect(within(section(container, 'live')).getByRole('alert')).toHaveTextContent(
				'Unexpected DMARC response from the server.',
			),
		);
		expect(liveScope().getByText('example.com')).toBeInTheDocument();
		expect(liveScope().queryByText('missing-policy.example')).not.toBeInTheDocument();
		expect(liveScope().getByText(/Last successful read/).textContent).toBe(before);
	});

	it('accepts an empty string policy emitted when a report outlives its domain row', async () => {
		// Mirrors server/crates/domains/mail-security/src/sql.rs DMARC_LIVE_BY_DOMAIN:
		// COALESCE((SELECT d.dmarc_policy FROM domains d WHERE d.name = q.domain LIMIT 1), '')
		api.adminFetch.mockImplementation(
			dispatcher(
				res({
					...statsPayload,
					byDomain: [{ domain: 'retired.example', pass: 3, fail: 1, policy: '' }],
				}),
				res(failuresPayload),
				res(trendPayload),
			),
		);
		const { container } = render(DmarcPage);
		const liveScope = within(section(container, 'live'));
		expect(await liveScope.findByText('retired.example')).toBeInTheDocument();
		expect(liveScope.queryByRole('alert')).not.toBeInTheDocument();
		expect(liveScope.getByText('—')).toBeInTheDocument();
	});

	it('rejects a failures refresh missing details while preserving confirmed data and lastSuccessAt', async () => {
		const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(47 as never);
		vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		let now = 1_700_000_000_000;
		vi.spyOn(Date, 'now').mockImplementation(() => now);
		const { container } = render(DmarcPage);
		await screen.findByText('spoof@bad.example');
		const failuresScope = () => within(section(container, 'failures'));
		const before = failuresScope().getByText(/Last successful read/).textContent;

		now += 60_000;
		api.adminFetch.mockImplementation(
			dispatcher(
				res(statsPayload),
				res({
					failures: [
						{
							time: '2026-09-20T12:00:00Z',
							from: 'missing-details@bad.example',
							spf: 'fail',
							dkim: 'fail',
							dmarc: 'fail',
						},
					],
				}),
				res(trendPayload),
			),
		);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
		const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
		tick();

		await waitFor(() =>
			expect(within(section(container, 'failures')).getByRole('alert')).toHaveTextContent(
				'Unexpected DMARC response from the server.',
			),
		);
		expect(failuresScope().getByText('spoof@bad.example')).toBeInTheDocument();
		expect(failuresScope().queryByText('missing-details@bad.example')).not.toBeInTheDocument();
		expect(failuresScope().getByText(/Last successful read/).textContent).toBe(before);
	});

	it.each(['not-a-date', '2026-02-30T10:30:00Z'])(
		'rejects a failures refresh with invalid timestamp %s while preserving confirmed data',
		async (time) => {
			const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(53 as never);
			vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
			let now = 1_700_000_000_000;
			vi.spyOn(Date, 'now').mockImplementation(() => now);
			const { container } = render(DmarcPage);
			await screen.findByText('spoof@bad.example');
			const failuresScope = () => within(section(container, 'failures'));
			const before = failuresScope().getByText(/Last successful read/).textContent;

			now += 60_000;
			api.adminFetch.mockImplementation(
				dispatcher(
					res(statsPayload),
					res({
						failures: [
							{ time, from: 'invalid-time@bad.example', spf: 'fail', dkim: 'fail', dmarc: 'fail', details: '' },
						],
					}),
					res(trendPayload),
				),
			);
			await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
			const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
			tick();

			await waitFor(() =>
				expect(within(section(container, 'failures')).getByRole('alert')).toHaveTextContent(
					'Unexpected DMARC response from the server.',
				),
			);
			expect(failuresScope().getByText('spoof@bad.example')).toBeInTheDocument();
			expect(failuresScope().queryByText('invalid-time@bad.example')).not.toBeInTheDocument();
			expect(failuresScope().getByText(/Last successful read/).textContent).toBe(before);
			expect(screen.queryByText(/Invalid Date/)).not.toBeInTheDocument();
		},
	);

	it.each(['bogus', '2026-99-99'])(
		'rejects a trend refresh with invalid date %s while preserving confirmed data',
		async (date) => {
			const setInt = vi.spyOn(globalThis, 'setInterval').mockReturnValue(59 as never);
			vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
			let now = 1_700_000_000_000;
			vi.spyOn(Date, 'now').mockImplementation(() => now);
			const { container } = render(DmarcPage);
			await screen.findByTitle('2026-09-14: Pass 5, Fail 2, None 1');
			const trendScope = () => within(section(container, 'trend'));
			const before = trendScope().getByText(/Last successful read/).textContent;

			now += 60_000;
			api.adminFetch.mockImplementation(
				dispatcher(res(statsPayload), res(failuresPayload), res({ days: [{ date, pass: 9, fail: 3, none: 1 }] })),
			);
			await fireEvent.click(screen.getByRole('checkbox', { name: 'Auto-refresh' }));
			const tick = setInt.mock.calls.find((c) => c[1] === 30000)![0] as () => void;
			tick();

			await waitFor(() =>
				expect(within(section(container, 'trend')).getByRole('alert')).toHaveTextContent(
					'Unexpected DMARC response from the server.',
				),
			);
			expect(trendScope().getByTitle('2026-09-14: Pass 5, Fail 2, None 1')).toBeInTheDocument();
			expect(trendScope().getByText(/Last successful read/).textContent).toBe(before);
			expect(screen.queryByText(date)).not.toBeInTheDocument();
		},
	);

	it('exposes trend dates and per-day counts in an accessible data list', async () => {
		render(DmarcPage);
		await screen.findByTitle('2026-09-14: Pass 5, Fail 2, None 1');

		// A trend point must be readable as text, not only through the bar's
		// hover title, so touch and keyboard users can read the exact values.
		expect(screen.getAllByText('2026-09-14').length).toBeGreaterThan(0);
		expect(screen.getAllByText('2026-09-15').length).toBeGreaterThan(0);

		// The dates and counts must be exposed through a table/list role, not
		// only through a title attribute on the colored bars.
		const trendData = [...screen.queryAllByRole('table'), ...screen.queryAllByRole('list')].filter(
			(node) =>
				node.textContent?.includes('2026-09-14') && node.textContent?.includes('2026-09-15'),
		);
		expect(trendData.length).toBeGreaterThan(0);
		for (const dataList of trendData) {
			const rows = [...dataList.querySelectorAll('tr')].map((row) =>
				[...row.querySelectorAll('th, td')].map((cell) => cell.textContent?.trim()),
			);
			expect(rows).toContainEqual(['2026-09-14', '5', '2', '1']);
			expect(rows).toContainEqual(['2026-09-15', '1', '0', '0']);
		}
	});

	it('defines category legend styles and distinct forced-colors patterns for the trend visualisation', () => {
		const source = readFileSync('src/routes/admin/(mail)/dmarc/+page.svelte', 'utf8');
		for (const selector of ['.sj-trend-legend', '.sj-dot', '.sj-dot--pass', '.sj-dot--fail', '.sj-dot--none']) {
			expect(source, `missing selector ${selector}`).toContain(selector);
		}
		const mediaMarker = '@media (forced-colors: active)';
		const blocks: string[] = [];
		let searchFrom = 0;
		while (true) {
			const mediaStart = source.indexOf(mediaMarker, searchFrom);
			if (mediaStart < 0) break;
			const blockStart = source.indexOf('{', mediaStart);
			let depth = 0;
			let blockEnd = -1;
			for (let i = blockStart; i < source.length; i++) {
				if (source[i] === '{') depth++;
				else if (source[i] === '}' && --depth === 0) {
					blockEnd = i;
					break;
				}
			}
			expect(blockEnd, 'unterminated @media (forced-colors: active) block').toBeGreaterThan(blockStart);
			blocks.push(source.slice(blockStart + 1, blockEnd));
			searchFrom = blockEnd + 1;
		}
		expect(blocks.length, 'missing @media (forced-colors: active) block').toBeGreaterThan(0);
		const forcedColorsBlock = blocks.join('\n');
		const passBg = forcedColorsBlock.match(/\.sj-bar--pass,\s*\.sj-dot--pass\s*\{\s*background:\s*([^;]+);/)?.[1]?.trim();
		const failBg = forcedColorsBlock.match(/\.sj-bar--fail,\s*\.sj-dot--fail\s*\{\s*background:\s*([^;]+);/)?.[1]?.trim();
		const noneBg = forcedColorsBlock.match(/\.sj-bar--none,\s*\.sj-dot--none\s*\{\s*background:\s*([^;]+);/)?.[1]?.trim();
		expect(passBg).toMatch(/repeating-linear-gradient\(45deg,/);
		expect(failBg).toMatch(/repeating-linear-gradient\(135deg,/);
		expect(noneBg).toBe('CanvasText');
		expect(new Set([passBg, failBg, noneBg]).size).toBe(3);
	});
});
