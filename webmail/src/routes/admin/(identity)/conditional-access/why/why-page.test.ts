import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

// The page deep-links off `$page.url.searchParams` inside onMount, so the
// mocked store exposes a mutable search string each render can vary
// (scope-sets.test.ts precedent).
const pageMock = vi.hoisted(() => ({ search: '' }));
vi.mock('$app/stores', () => ({
	page: {
		subscribe: (run: (value: unknown) => void) => {
			run({ url: new URL(`https://setjoin.test/admin/conditional-access/why${pageMock.search}`) });
			return () => {};
		}
	}
}));

const api = vi.hoisted(() => ({ adminFetch: vi.fn() }));
vi.mock('$lib/admin/client', () => api);

// ImpactCard self-fetches policy impact when mounted with fetchData — stub it
// and record the props so the trace wiring stays asserted without dragging in
// the card's own fetch fan-out.
const impact = vi.hoisted(() => ({ calls: [] as Array<{ policyId: number; fetchData: boolean }> }));
vi.mock('$lib/components/ca/ImpactCard.svelte', () => ({
	default: (...args: unknown[]) => {
		impact.calls.push((args[1] ?? args[0]) as { policyId: number; fetchData: boolean });
		return null;
	}
}));

import WhyPage from './+page.svelte';

function res(body: unknown, ok = true, status = ok ? 200 : 500) {
	return { ok, status, json: async () => body } as Response;
}

const traceRow = {
	policy_id: 5,
	priority: 1,
	policy_name: 'Geo block',
	outcome: 'would_block',
	first_failed_key: 'country_in',
	first_failed_detail: 'RU ∉ {US, CA}',
	matched: true
};

const records = [
	{
		id: 's1',
		correlation_id: 'c-1',
		outcome: 'blocked',
		policy_name: 'Geo block',
		policy_id: 5,
		timestamp: '2026-09-15T10:30:00Z',
		trace: [traceRow]
	},
	{
		id: 's2',
		correlation_id: 'c-2',
		outcome: 'allowed',
		timestamp: '2026-09-15T11:00:00Z'
	}
];

// jsdom has no smooth scrolling; the page's el?.scrollIntoView would throw.
beforeEach(() => {
	Element.prototype.scrollIntoView = vi.fn();
});

afterEach(() => {
	// @ts-expect-error test-global teardown
	delete Element.prototype.scrollIntoView;
	vi.unstubAllGlobals();
});

describe('/admin/conditional-access/why page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		impact.calls.length = 0;
		pageMock.search = '';
		api.adminFetch.mockResolvedValue(res(records));
	});

	it('renders the idle teach state and keeps lookup disabled until a query is typed', async () => {
		render(WhyPage);

		expect(screen.getByTestId('why-page')).toBeInTheDocument();
		expect(screen.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Look up' })).toBeDisabled();

		await fireEvent.input(screen.getByLabelText('User (email or ID)'), {
			target: { value: 'alice@example.com' }
		});
		// The optional correlation input is independently typable.
		await fireEvent.input(screen.getByLabelText('Correlation ID (optional)'), {
			target: { value: 'c-9' }
		});
		expect(screen.getByRole('button', { name: 'Look up' })).toBeEnabled();
		// No lookup fired by typing alone.
		expect(api.adminFetch).not.toHaveBeenCalled();
	});

	it('looks up by user + window, renders result rows, and expands the policy trace', async () => {
		let resolveLookup!: (value: unknown) => void;
		api.adminFetch.mockImplementationOnce(() => new Promise((r) => { resolveLookup = r; }));
		render(WhyPage);

		await fireEvent.input(screen.getByLabelText('User (email or ID)'), {
			target: { value: 'alice@example.com' }
		});
		await fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '24h' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		// In-flight: skeletons render and the controls are disabled.
		expect(screen.getByTestId('loading-state')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Look up' })).toBeDisabled();

		resolveLookup(res(records));
		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
		expect(api.adminFetch).toHaveBeenCalledWith(
			'/admin/conditional-access/why-lookup?user=alice%40example.com&since=24h',
			{ allowStatuses: [404], signal: expect.any(AbortSignal) }
		);
		const rows = screen.getAllByTestId('signin-record');
		expect(rows).toHaveLength(2);
		expect(screen.getByText('Geo block')).toBeInTheDocument();

		// Expand the first record: its trace rows render and the F1 ImpactCard
		// mounts for the matched policy. The trace-less record has nothing to expand.
		await fireEvent.click(within(rows[0]).getByTestId('expand-btn'));
		expect(within(rows[0]).getByTestId('trace-list')).toBeInTheDocument();
		expect(impact.calls).toEqual([{ policyId: 5, fetchData: true }]);

		// Clicking again collapses (toggle).
		await fireEvent.click(within(rows[0]).getByTestId('expand-btn'));
		expect(within(rows[0]).queryByTestId('trace-list')).not.toBeInTheDocument();
	});

	it('renders the distinct not-found state on 404 (warning tone, not error)', async () => {
		// Real transport semantics: httpRequest throws on non-OK unless the
		// caller admits the status via allowStatuses — the page admits 404 for
		// the server's unresolvable-user verdict. Exercise the seam by mocking
		// global fetch (NOT adminFetch) and delegating to the real client.
		const actual = await vi.importActual<typeof import('$lib/admin/client')>('$lib/admin/client');
		api.adminFetch.mockImplementationOnce((path: string, opts?: RequestInit) =>
			actual.adminFetch(path, opts)
		);
		vi.stubGlobal(
			'fetch',
			vi.fn(async () =>
				new Response(JSON.stringify({ found: false }), {
					status: 404,
					headers: { 'Content-Type': 'application/json' }
				})
			)
		);
		render(WhyPage);

		await fireEvent.input(screen.getByLabelText('User (email or ID)'), {
			target: { value: 'ghost@example.com' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		expect(await screen.findByTestId('not-found-state')).toHaveTextContent(
			'No user matches "ghost@example.com"'
		);
		expect(screen.queryByTestId('error-state')).not.toBeInTheDocument();
		// The lookup explicitly admits the 404 through the transport seam.
		expect(api.adminFetch).toHaveBeenCalledWith(
			'/admin/conditional-access/why-lookup?user=ghost%40example.com&since=7d',
			{ allowStatuses: [404], signal: expect.any(AbortSignal) }
		);
	});

	it('renders the zero-signins state and widen cycles the time window', async () => {
		api.adminFetch.mockResolvedValue(res([]));
		render(WhyPage);

		await fireEvent.input(screen.getByLabelText('User (email or ID)'), {
			target: { value: 'alice@example.com' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		expect(await screen.findByTestId('zero-signins-state')).toHaveTextContent(
			'No sign-ins for alice@example.com in the last 7d.'
		);

		// At the 30-day maximum, report the limit and never issue another widening request.
		await fireEvent.click(within(screen.getByTestId('zero-signins-state')).getByRole('button'));
		await waitFor(() =>
			expect(api.adminFetch).toHaveBeenLastCalledWith(
				'/admin/conditional-access/why-lookup?user=alice%40example.com&since=30d',
				{ allowStatuses: [404], signal: expect.any(AbortSignal) }
			)
		);
		const limit = await screen.findByTestId('zero-signins-state');
		expect(screen.getByTestId('window-limit')).toHaveTextContent(/30.day limit/i);
		expect(within(limit).queryByRole('button', { name: 'Widen the window' })).toBeNull();
		expect(api.adminFetch).toHaveBeenCalledTimes(2);
		expect(api.adminFetch).toHaveBeenLastCalledWith(
			'/admin/conditional-access/why-lookup?user=alice%40example.com&since=30d',
			{ allowStatuses: [404], signal: expect.any(AbortSignal) }
		);
	});

	it('reads the service rows and keeps the applied user, correlation and time together', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 13, user_id: 71, occurred_at: '2026-09-15T11:00:00Z', correlation_id: 'example-13',
				decision: 'block', report_only: false, matched_policy_id: null, evaluated: []
			}]
		}));
		render(WhyPage);
		const person = screen.getByLabelText('User (email or ID)');
		const since = screen.getByLabelText('Time window');
		const correlation = screen.getByLabelText('Correlation ID (optional)');
		await fireEvent.input(person, { target: { value: '71' } });
		await fireEvent.input(correlation, { target: { value: 'example-13' } });
		await fireEvent.change(since, { target: { value: '24h' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		const row = await screen.findByTestId('signin-record');
		expect(row).toHaveTextContent('2026-09-15T11:00:00Z');
		expect(row).toHaveAttribute('data-signin-id', '13');
		expect(api.adminFetch).toHaveBeenCalledExactlyOnceWith(
			'/admin/conditional-access/why-lookup?user=71&since=24h&correlation_id=example-13',
			{ allowStatuses: [404], signal: expect.any(AbortSignal) }
		);
		await fireEvent.input(person, { target: { value: '72' } });
		await fireEvent.input(correlation, { target: { value: 'changed' } });
		await fireEvent.change(since, { target: { value: '30d' } });
		const applied = screen.getByTestId('lookup-scope');
		expect(applied).toHaveTextContent('71');
		expect(applied).toHaveTextContent('example-13');
		expect(applied).toHaveTextContent('Last 24 hours');
		expect(applied).not.toHaveTextContent('changed');
		expect(api.adminFetch).toHaveBeenCalledTimes(1);
	});

	it('preserves a manual correlation window across retry and explains the upper bound', async () => {
		api.adminFetch.mockRejectedValueOnce(new Error('Temporary failure'))
			.mockResolvedValueOnce(res({ found: true, rows: [], user_id: 0 }));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('Correlation ID (optional)'), { target: { value: 'link 2' } });
		const since = screen.getByLabelText('Time window');
		await fireEvent.change(since, { target: { value: '30d' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		const failure = await screen.findByTestId('error-state');
		await fireEvent.change(since, { target: { value: '24h' } });
		await fireEvent.click(within(failure).getByRole('button', { name: 'Retry' }));
		const empty = await screen.findByTestId('zero-signins-state');
		expect(api.adminFetch.mock.calls).toEqual([
			[
				'/admin/conditional-access/why-lookup?correlation_id=link%202&since=30d',
				{ signal: expect.any(AbortSignal) }
			],
			[
				'/admin/conditional-access/why-lookup?correlation_id=link%202&since=30d',
				{ signal: expect.any(AbortSignal) }
			]
		]);
		expect(empty).toHaveTextContent('link 2');
		expect(screen.getByTestId('window-limit')).toHaveTextContent(/30.day limit/i);
		expect(within(empty).queryByRole('button', { name: 'Widen the window' })).toBeNull();
	});

	it.each([72, undefined, 0, '71'])('rejects unverified resolved user %s for numeric lookups', async (user_id) => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id, rows: [{
				id: 13, user_id, occurred_at: '2026-09-15T11:00:00Z', decision: 'block', evaluated: []
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		expect(await screen.findByTestId('error-state')).toBeVisible();
		expect(screen.queryByTestId('signin-record')).toBeNull();
	});

	it.each([{}, { found: true, rows: null }, { found: true, rows: [{}] }])(
		'keeps malformed evidence distinct from an empty trace',
		async (payload) => {
			api.adminFetch.mockResolvedValueOnce(res(payload));
			render(WhyPage);
			await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
			expect(await screen.findByTestId('error-state')).toBeVisible();
			expect(screen.queryByTestId('zero-signins-state')).toBeNull();
		}
	);

	it('renders the error state with the transport message and recovers on Retry', async () => {
		api.adminFetch.mockRejectedValueOnce(new Error('Request failed (503)'));
		render(WhyPage);

		await fireEvent.input(screen.getByLabelText('User (email or ID)'), {
			target: { value: 'alice@example.com' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const errorState = await screen.findByTestId('error-state');
		expect(errorState).toHaveTextContent("Couldn't load the sign-in trace. Retry.");
		expect(errorState).toHaveTextContent('Request failed (503)');

		// Retry re-runs the lookup against the still-installed happy mock.
		await fireEvent.click(within(errorState).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
	});

	it('deep-links ?correlation_id: auto-lookup, highlight, announce and focus the match', async () => {
		pageMock.search = '?correlation_id=c-2';
		render(WhyPage);

		// The correlation input is pre-filled before the auto-lookup.
		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
		expect(screen.getByLabelText('Correlation ID (optional)')).toHaveValue('c-2');
		expect(api.adminFetch).toHaveBeenCalledWith(
			'/admin/conditional-access/why-lookup?correlation_id=c-2',
			{ signal: expect.any(AbortSignal) }
		);

		// The matching record (by correlation_id) is highlighted, expanded and
		// scrolled into view; the sr-only status announces it.
		const rows = screen.getAllByTestId('signin-record');
		const matched = rows.find((row) => row.getAttribute('data-signin-id') === 's2');
		expect(matched).toHaveClass('why-record--highlight');
		expect(screen.getByTestId('why-announce')).toHaveTextContent('Showing sign-in c-2.');
		expect(Element.prototype.scrollIntoView).toHaveBeenCalled();

		// Records without a trace expand to no trace section (record 2 has none).
		expect(within(matched!).queryByTestId('trace-list')).not.toBeInTheDocument();
	});

	it('deep-link with no matching record still resolves the list without a highlight', async () => {
		pageMock.search = '?correlation_id=c-missing';
		render(WhyPage);

		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
		expect(screen.getAllByTestId('signin-record')).toHaveLength(2);
		expect(screen.queryByTestId('why-announce')).toHaveTextContent('');
		expect(document.querySelector('.why-record--highlight')).toBeNull();
	});

	it('rejects service evidence for another correlation instead of showing an unrelated sign-in', async () => {
		pageMock.search = '?correlation_id=expected';
		api.adminFetch.mockResolvedValue(res({ found: true, user_id: 0, rows: [{
			id: 14, occurred_at: '2026-09-15T11:05:00Z', user_id: 71,
			correlation_id: 'unrelated', decision: 'allow', evaluated: []
		}] }));
		render(WhyPage);
		expect(await screen.findByTestId('error-state')).toBeVisible();
		expect(screen.queryByTestId('signin-record')).toBeNull();
	});

	it('deep-link resolving to zero records shows the zero-signins state', async () => {
		pageMock.search = '?correlation_id=c-quiet';
		api.adminFetch.mockResolvedValue(res([]));
		render(WhyPage);

		expect(await screen.findByTestId('zero-signins-state')).toBeInTheDocument();
		expect(api.adminFetch).toHaveBeenCalledWith(
			'/admin/conditional-access/why-lookup?correlation_id=c-quiet',
			{ signal: expect.any(AbortSignal) }
		);
	});

	it('deep-link lookup failure surfaces the error state', async () => {
		pageMock.search = '?correlation_id=c-boom';
		api.adminFetch.mockRejectedValue(new Error('Request failed (500)'));
		render(WhyPage);

		const errorState = await screen.findByTestId('error-state');
		expect(errorState).toHaveTextContent('Request failed (500)');
	});

	it('retries a failed deep-link correlation lookup without a user query', async () => {
		pageMock.search = '?correlation_id=c-boom';
		api.adminFetch.mockRejectedValueOnce(new Error('Request failed (500)'));
		render(WhyPage);

		const errorState = await screen.findByTestId('error-state');
		expect(errorState).toHaveTextContent('Request failed (500)');
		expect(screen.getByLabelText('User (email or ID)')).toHaveValue('');

		await fireEvent.click(within(errorState).getByRole('button', { name: 'Retry' }));

		expect(api.adminFetch).toHaveBeenCalledTimes(2);
		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
		expect(api.adminFetch).toHaveBeenLastCalledWith(
			'/admin/conditional-access/why-lookup?correlation_id=c-boom',
			{ signal: expect.any(AbortSignal) }
		);
	});

	it('keeps a manually entered correlation scope through a failed lookup, filter switch and retry', async () => {
		api.adminFetch.mockRejectedValueOnce(new Error('Request failed (500)'))
			.mockResolvedValueOnce(res([records[1]]));
		render(WhyPage);

		await fireEvent.input(screen.getByLabelText('Correlation ID (optional)'), {
			target: { value: 'c-2' }
		});
		const lookupBtn = screen.getByRole('button', { name: 'Look up' });
		expect(lookupBtn).toBeEnabled();
		await fireEvent.click(lookupBtn);

		const errorState = await screen.findByTestId('error-state');
		expect(api.adminFetch).toHaveBeenCalledWith(
			'/admin/conditional-access/why-lookup?correlation_id=c-2',
			{ signal: expect.any(AbortSignal) }
		);
		expect(errorState).toHaveTextContent('Request failed (500)');

		await fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '30d' } });
		await fireEvent.click(within(errorState).getByRole('button', { name: 'Retry' }));

		await waitFor(() => expect(api.adminFetch).toHaveBeenCalledTimes(2));
		expect(api.adminFetch).toHaveBeenLastCalledWith(
			'/admin/conditional-access/why-lookup?correlation_id=c-2',
			{ signal: expect.any(AbortSignal) }
		);
		expect(await screen.findByTestId('result-state')).toBeInTheDocument();
		expect(screen.getAllByTestId('signin-record')).toHaveLength(1);
		expect(screen.getByTestId('why-announce')).toHaveTextContent('Showing sign-in c-2.');
	});

	it('maps service evaluated rows: name, scope, first_failed, matched policy and ordered ImpactCard', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 13, occurred_at: '2026-09-15T11:00:00Z', user_id: 71,
				protocol: 'imap', client_type: 'imap', country: 'US', source_ip: '203.0.113.7',
				matched_policy_id: 9402, decision: 'block', would_decision: null, report_only: false,
				correlation_id: 'CA-abc',
				evaluated: [
					{
						policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
						outcome: 'skipped', first_failed: 'scope:group'
					},
					{
						policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global',
						outcome: 'applied'
					}
				]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Blocked');
		expect(within(row).getByTestId('decision-badge')).toHaveAttribute('data-decision', 'block');
		expect(within(row).queryByTestId('unknown-decision')).not.toBeInTheDocument();
		// The matched policy name comes from the evaluated row, not row.policy_name.
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Block legacy IMAP');
		// A matched policy with evaluated rows is the only place ImpactCard mounts.
		expect(impact.calls).toEqual([]);
		const expand = within(row).getByTestId('expand-btn');
		expect(expand).toBeEnabled();
		await fireEvent.click(expand);
		expect(expand).toHaveAttribute('aria-expanded', 'true');
		expect(impact.calls).toEqual([{ policyId: 9402, fetchData: true }]);

		const trace = within(row).getByTestId('trace-list');
		const traceRows = within(trace).getAllByTestId('trace-row');
		expect(traceRows).toHaveLength(2);
		expect(traceRows.map((item) => item.querySelector('.ptr__name')?.textContent))
			.toEqual(['Skip beta', 'Block legacy IMAP']);
		expect(traceRows[0]).toHaveAttribute('data-outcome', 'skipped');
		expect(traceRows[0].querySelector('.ptr__scope')?.textContent).toContain('global');
		const reason = traceRows[0].querySelector('[data-testid="trace-row-reason"]');
		expect(reason).toHaveTextContent('first failed: Scope');
		expect(reason).toHaveTextContent('scope: group');
		expect(reason?.textContent).not.toContain('trace.condition');
		expect(traceRows[1]).toHaveAttribute('data-outcome', 'applied');
		expect(traceRows[1].classList.contains('ptr--matched')).toBe(true);
		expect(traceRows[1].querySelector('.ptr__scope')?.textContent).toContain('global');

		await fireEvent.click(expand);
		expect(within(row).queryByTestId('trace-list')).not.toBeInTheDocument();
	});

	it('renders report-only rows with would_* outcome, report-only badge and would-hit policy name', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 14, occurred_at: '2026-09-15T11:05:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', would_decision: 'block', report_only: true,
				evaluated: [{
					policy_id: 9400, name: 'Report block', priority: 20, scope: 'global',
					outcome: 'would_block'
				}]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByText('Would block')).toBeInTheDocument();
		expect(within(row).getByTestId('report-only-badge')).toHaveTextContent('Report-only');
		expect(within(row).queryByTestId('decision-badge')).not.toBeInTheDocument();
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Report block');
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		const traceRow = within(row).getByTestId('trace-row');
		expect(traceRow).toHaveAttribute('data-outcome', 'would_block');
		// Without an enforced matched policy, the would-hit row is the deciding row.
		expect(traceRow.classList.contains('ptr--matched')).toBe(true);
		// No matched policy → no ImpactCard, even though the would-hit policy is named.
		expect(impact.calls).toEqual([]);
	});

	it('renders an enforced allow decision with its matched policy name and applied trace', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 15, occurred_at: '2026-09-15T11:10:00Z', user_id: 71,
				matched_policy_id: 7, decision: 'allow', report_only: false,
				evaluated: [{
					policy_id: 7, name: 'Allow staff', priority: 5, scope: 'role',
					outcome: 'applied'
				}]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Allowed');
		expect(within(row).getByTestId('decision-badge')).toHaveAttribute('data-decision', 'allow');
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Allow staff');
		expect(within(row).queryByTestId('default-allow')).not.toBeInTheDocument();
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		expect(within(row).getByTestId('trace-row')).toHaveAttribute('data-outcome', 'applied');
		expect(within(row).getByTestId('trace-row').classList.contains('ptr--matched')).toBe(true);
		expect(impact.calls).toEqual([{ policyId: 7, fetchData: true }]);
	});

	it('shows default allow without a trace but does not let the row expand to nothing', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 16, occurred_at: '2026-09-15T11:15:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', report_only: false, evaluated: []
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Allowed');
		expect(within(row).getByTestId('default-allow'))
			.toHaveTextContent('No policy matched — access allowed by default.');
		expect(within(row).getByTestId('expand-btn')).toBeDisabled();
		expect(within(row).queryByTestId('trace-list')).not.toBeInTheDocument();
		expect(screen.queryByTestId('zero-signins-state')).not.toBeInTheDocument();
	});

	it('keeps a matched record with empty evaluated: policy fallback, ImpactCard and explicit no-trace copy', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 17, occurred_at: '2026-09-15T11:20:00Z', user_id: 71,
				matched_policy_id: 9402, decision: 'block', report_only: false, evaluated: []
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Blocked');
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Policy #9402');
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		expect(impact.calls).toEqual([{ policyId: 9402, fetchData: true }]);
		expect(within(row).getByTestId('trace-empty'))
			.toHaveTextContent('No evaluation steps were recorded for this sign-in.');
		expect(within(row).queryByTestId('trace-list')).not.toBeInTheDocument();
	});

	it('maps other real first_failed keys and scope:user to readable labels', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 18, occurred_at: '2026-09-15T11:25:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', report_only: false,
				evaluated: [
					{
						policy_id: 9001, name: 'Platform gate', priority: 3, scope: 'global',
						outcome: 'skipped', first_failed: 'device_platform'
					},
					{
						policy_id: 9002, name: 'User scope gate', priority: 2, scope: 'global',
						outcome: 'skipped', first_failed: 'scope:user'
					},
					{
						policy_id: 9003, name: 'Time gate', priority: 1, scope: 'global',
						outcome: 'skipped', first_failed: 'time_of_day'
					}
				]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		const reasons = within(row).getAllByTestId('trace-row-reason');
		expect(reasons).toHaveLength(3);
		expect(reasons[0]).toHaveTextContent('first failed: Device platform');
		expect(reasons[1]).toHaveTextContent('first failed: Scope');
		expect(reasons[1]).toHaveTextContent('scope: user');
		expect(reasons[2]).toHaveTextContent('first failed: Time of day');
		for (const reason of reasons) {
			expect(reason.textContent).not.toContain('admin.conditional_access.trace.condition');
		}
	});

	it('keeps an unknown server decision raw with an explicit explanation', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 19, occurred_at: '2026-09-15T11:30:00Z', user_id: 71,
				matched_policy_id: null, decision: 'throttle', report_only: false, evaluated: []
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('throttle');
		expect(within(row).getByTestId('decision-badge')).toHaveAttribute('data-decision', 'throttle');
		expect(within(row).getByTestId('unknown-decision'))
			.toHaveTextContent('Unrecognised decision value from a newer server.');
	});

	it('states the 30-day limit for non-empty results and clears all search conditions', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 20, occurred_at: '2026-09-15T11:35:00Z', user_id: 71, correlation_id: 'c-20',
				matched_policy_id: null, decision: 'allow', report_only: false, evaluated: []
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.input(screen.getByLabelText('Correlation ID (optional)'), { target: { value: 'c-20' } });
		expect(screen.getByTestId('clear-btn')).toBeEnabled();
		await fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '30d' } });
		// The upper bound is explained as soon as it is selected, before any result.
		expect(screen.getByTestId('window-limit')).toHaveTextContent(/30.day limit/i);
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		await screen.findByTestId('result-state');
		expect(screen.getByTestId('window-limit')).toBeVisible();
		expect(api.adminFetch).toHaveBeenLastCalledWith(
			'/admin/conditional-access/why-lookup?user=71&since=30d&correlation_id=c-20',
			{ allowStatuses: [404], signal: expect.any(AbortSignal) }
		);

		await fireEvent.click(screen.getByTestId('clear-btn'));

		expect(screen.getByLabelText('User (email or ID)')).toHaveValue('');
		expect(screen.getByLabelText('Correlation ID (optional)')).toHaveValue('');
		expect(screen.getByLabelText('Time window')).toHaveValue('7d');
		expect(screen.queryByTestId('lookup-scope')).toBeNull();
		expect(screen.queryByTestId('window-limit')).toBeNull();
		expect(screen.queryByTestId('result-state')).toBeNull();
		expect(screen.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeInTheDocument();
		expect(screen.getByTestId('clear-btn')).toBeDisabled();
	});

	it('allows clearing an in-flight lookup so its late response cannot restore old results', async () => {
		let resolveLookup!: (value: unknown) => void;
		api.adminFetch.mockImplementationOnce(() => new Promise((r) => { resolveLookup = r; }));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		expect(screen.getByTestId('loading-state')).toBeInTheDocument();
		// Clear stays available while loading so an admin can abandon the lookup.
		const clear = screen.getByTestId('clear-btn');
		expect(clear).toBeEnabled();
		await fireEvent.click(clear);
		expect(screen.queryByTestId('loading-state')).toBeNull();
		expect(screen.getByTestId('clear-btn')).toBeDisabled();

		resolveLookup(res({
			found: true, user_id: 71,
			rows: [{
				id: 31, occurred_at: '2026-09-15T11:40:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', report_only: false, evaluated: []
			}]
		}));
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.queryByTestId('result-state')).toBeNull();
		expect(screen.queryByTestId('signin-record')).toBeNull();
		expect(screen.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeInTheDocument();
	});

	it('aborts the in-flight lookup on Clear, stays quiet on AbortError, and starts a fresh signal', async () => {
		api.adminFetch.mockImplementationOnce(
			(_path: string, opts?: RequestInit) =>
				new Promise((_resolve, reject) => {
					opts?.signal?.addEventListener('abort', () =>
						reject(new DOMException('Aborted', 'AbortError'))
					);
				})
		);
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		expect(screen.getByTestId('loading-state')).toBeInTheDocument();
		const firstSignal = (api.adminFetch.mock.calls[0][1] as { signal?: AbortSignal }).signal;
		expect(firstSignal?.aborted).toBe(false);

		await fireEvent.click(screen.getByTestId('clear-btn'));
		expect(firstSignal?.aborted).toBe(true);
		expect(screen.queryByTestId('loading-state')).toBeNull();
		expect(screen.queryByTestId('error-state')).toBeNull();
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.queryByTestId('error-state')).toBeNull();
		expect(screen.getByText('Enter a user to see why their sign-ins were evaluated.')).toBeInTheDocument();

		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 72, rows: records.map((row) => ({ ...row, user_id: 72 }))
		}));
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '72' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		await screen.findByTestId('result-state');
		const secondSignal = (api.adminFetch.mock.calls[1][1] as { signal?: AbortSignal }).signal;
		expect(secondSignal).toBeDefined();
		expect(secondSignal).not.toBe(firstSignal);
		expect(secondSignal?.aborted).toBe(false);
	});

	it('aborts the in-flight lookup on unmount', async () => {
		api.adminFetch.mockImplementationOnce(() => new Promise(() => {}));
		const view = render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		expect(screen.getByTestId('loading-state')).toBeInTheDocument();
		const signal = (api.adminFetch.mock.calls[0][1] as { signal?: AbortSignal }).signal;
		expect(signal?.aborted).toBe(false);
		view.unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('renders the older report-only shape whose evaluated rows predate name/priority/outcome', async () => {
		// Shape seeded by ca_remaining_oracle's history(): report_only=true with
		// matched_policy_id set and evaluated=[{policy_id, matched:true}] only.
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 941101, occurred_at: '2026-09-15T11:45:00Z', user_id: 71,
				protocol: 'imap', client_type: 'imap', country: 'US', source_ip: '203.0.113.7',
				matched_policy_id: 941402, decision: 'allow', would_decision: 'block', report_only: true,
				correlation_id: 'ca2-corr-1', evaluated: [{ policy_id: 941402, matched: true }]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByText('Would block')).toBeInTheDocument();
		expect(within(row).getByTestId('report-only-badge')).toBeInTheDocument();
		expect(within(row).queryByTestId('decision-badge')).not.toBeInTheDocument();
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Policy #941402');
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		expect(impact.calls).toEqual([{ policyId: 941402, fetchData: true }]);
		expect(within(row).getByTestId('trace-empty'))
			.toHaveTextContent('No evaluation steps were recorded for this sign-in.');
	});

	it('expands a default-allow record with its real skipped trace and no ImpactCard', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 32, occurred_at: '2026-09-15T11:50:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', report_only: false,
				evaluated: [
					{
						policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'group',
						outcome: 'skipped', first_failed: 'scope:group'
					},
					{
						policy_id: 9401, name: 'Geo gate', priority: 10, scope: 'global',
						outcome: 'skipped', first_failed: 'country_in'
					}
				]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Allowed');
		expect(within(row).getByTestId('default-allow')).toBeInTheDocument();
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		const traceRows = within(row).getAllByTestId('trace-row');
		expect(traceRows.map((item) => item.querySelector('.ptr__name')?.textContent))
			.toEqual(['Skip beta', 'Geo gate']);
		expect(traceRows[0]).toHaveAttribute('data-outcome', 'skipped');
		expect(traceRows[0].querySelector('.ptr__scope')?.textContent).toContain('group');
		expect(traceRows[0].querySelector('[data-testid="trace-row-reason"]')).toHaveTextContent('scope: group');
		expect(traceRows[0].classList.contains('ptr--matched')).toBe(false);
		expect(impact.calls).toEqual([]);
	});

	it('shows Allowed for a report-only would_allow row and names its deciding policy', async () => {
		api.adminFetch.mockResolvedValueOnce(res({
			found: true, user_id: 71,
			rows: [{
				id: 33, occurred_at: '2026-09-15T11:55:00Z', user_id: 71,
				matched_policy_id: null, decision: 'allow', would_decision: 'allow', report_only: true,
				evaluated: [{
					policy_id: 9403, name: 'Report allow', priority: 30, scope: 'global',
					outcome: 'would_allow'
				}]
			}]
		}));
		render(WhyPage);
		await fireEvent.input(screen.getByLabelText('User (email or ID)'), { target: { value: '71' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));

		const row = await screen.findByTestId('signin-record');
		expect(within(row).getByTestId('decision-badge')).toHaveTextContent('Allowed');
		expect(within(row).getByTestId('report-only-badge')).toBeInTheDocument();
		expect(within(row).getByTestId('record-policy-name')).toHaveTextContent('Report allow');
		await fireEvent.click(within(row).getByTestId('expand-btn'));
		const traceRow = within(row).getByTestId('trace-row');
		expect(traceRow).toHaveAttribute('data-outcome', 'would_allow');
		expect(traceRow.classList.contains('ptr--matched')).toBe(true);
		expect(impact.calls).toEqual([]);
	});
});
