import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { finishReport, startReport } from '$lib/acceptance/webmail21DeliveryStats';
import { canonicalDomainName, domainNameProblem, normalizePolicyDomain } from '$lib/admin/domainInput';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import Dmarc from './(mail)/dmarc/+page.svelte';
import Reports from './(mail)/reports/+page.svelte';
import System from './(system)/system/+page.svelte';

afterEach(() => {
	cleanup();
	resetStores();
	vi.unstubAllGlobals();
});

describe('delivery domains and reports (#911)', () => {
	it('strips root dots only for policy identity', () => {
		const raw = '  MX-1.Example.COM.  ';
		expect(canonicalDomainName(raw)).toBe('mx-1.example.com.');
		expect(domainNameProblem(raw)).toBe('invalid');
		expect(normalizePolicyDomain(raw + ' . .. ')).toBe('mx-1.example.com');
		expect(domainNameProblem('  MX-1.Example.COM  ')).toBe('');
		expect(domainNameProblem('   ')).toBe('required');
	});

	it.each(['example', 'mx..example', '-mx.example', 'mx-.example', 'a_b.example', '192.0.2.1'])(
		'rejects invalid domain %s even after policy normalization',
		(raw) => expect(domainNameProblem(normalizePolicyDomain(raw))).toBe('invalid')
	);

	it('enforces label and whole-name limits independently', () => {
		const label = 'a'.repeat(63);
		const longest = [label, label, label, 'b'.repeat(53), 'example'].join('.');
		expect(domainNameProblem(longest)).toBe('');
		expect(domainNameProblem(longest.replace('.b', '.bb'))).toBe('invalid');
		expect(domainNameProblem(label + 'a.example')).toBe('invalid');
	});

	it('keeps a restricted report closed even if a late result arrives for the same period', () => {
		const ticket = startReport(7);
		const refused = finishReport(ticket, ticket, { state: 'restricted' });
		expect(refused).toMatchObject({ state: 'restricted', retry: false, data: null });
		expect(finishReport(refused, ticket, {
			state: 'verified',
			data: { period: '7', daily: [], topSenders: [], topRecipients: [], ruleTriggers: [] }
		})).toBe(refused);
	});

	it('shows no DMARC totals or empty results on refusal and retries only the requested section', async () => {
		const live = { pass: 0, fail: 0, none: 0, temperror: 0, byDomain: [] };
		const fetches = stubFetchRoutes([
			['/api/admin/dmarc/live', Response.json(live, { status: 403 })],
			['/api/admin/dmarc/failures?limit=100', Response.json({ failures: [] }, { status: 403 })],
			['/api/admin/dmarc/trend', Response.json({ days: [] }, { status: 403 })]
		]);
		const { container } = render(Dmarc);
		await vi.waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(3));
		expect(container.querySelector('table, .sj-stat-count')).toBeNull();
		expect(screen.queryByText('No trend data available')).toBeNull();
		expect(fetches).toHaveBeenCalledTimes(3);
		expect(fetches.mock.calls.map(([url]) => url).sort()).toEqual([
			'/api/admin/dmarc/failures?limit=100',
			'/api/admin/dmarc/live',
			'/api/admin/dmarc/trend'
		]);

		fetches.mockResolvedValueOnce(Response.json(live));
		const section = container.querySelector<HTMLElement>('[data-section="live"]')!;
		await fireEvent.click(within(section).getByRole('button'));
		expect(await within(section).findByText('No data today')).toBeInTheDocument();
		expect(within(section).getAllByText('0')).toHaveLength(4);
		expect(fetches).toHaveBeenCalledTimes(4);
		expect(screen.getAllByRole('alert')).toHaveLength(2);
	});

	it('does not relabel a confirmed report when the next period is forbidden', async () => {
		const report = {
			period: '7', totalSent: 42, totalReceived: 0, totalBounced: 0, spamCount: 0,
			daily: [], topSenders: [], topRecipients: [], ruleTriggers: []
		};
		const fetches = stubFetchRoutes([
			['/api/admin/reports/summary?days=7', Response.json(report)],
			['/api/admin/reports/summary?days=30', Response.json(
				{ ...report, period: '30', totalSent: 999 }, { status: 403 }
			)]
		]);
		render(Reports);
		await screen.findByText('42');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '30' } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the last 30 days');
		expect(fetches).toHaveBeenLastCalledWith('/api/admin/reports/summary?days=30', expect.anything());
		const range = screen.getByTestId('report-range');
		expect(range).toHaveAttribute('data-range', '7');
		expect(range).toHaveTextContent('Showing the last successful report');
		expect(screen.getByText('42')).toBeInTheDocument();
		expect(screen.queryByText('999')).toBeNull();
	});
});

describe('system evidence (#912)', () => {
	it('rejects optimistic outage bodies and accepts a confirmed error verdict on retry', async () => {
		const fetches = stubFetchRoutes([
			['/api/admin/health', Response.json({ status: 'ok', checks: [] }, { status: 503 })],
			['/api/admin/system/backup/list', Response.json([], { status: 503 })],
			['/api/admin/system/version', Response.json({
				version: '1.2.3', advisory: { status: 'current' }
			}, { status: 503 })],
			['/api/admin/system/config?prefix=', () => Response.json([])],
			['/api/admin/branding', Response.json({})]
		]);
		const { container } = await renderAsUser(System, {}, { isAdmin: true, email: 'admin@example.com' });
		const health = (await screen.findByText('Could not load health checks.')).closest<HTMLElement>('[role="alert"]')!;
		expect(health).toHaveAttribute('data-health-state', 'error');
		expect(await screen.findByText('Could not load backups.')).toBeInTheDocument();
		expect(await screen.findByText('Server version unavailable')).toHaveAttribute('role', 'alert');
		for (const path of ['/api/admin/health', '/api/admin/system/backup/list', '/api/admin/system/version']) {
			expect(fetches).toHaveBeenCalledWith(path, expect.anything());
		}
		expect(container.querySelector('[data-health-overall], [data-health-loaded-at], [data-release-data-at]')).toBeNull();
		expect(screen.queryByText('No backups yet')).toBeNull();
		expect(screen.queryByText('Up to date')).toBeNull();
		expect(screen.queryByText('1.2.3')).toBeNull();

		fetches.mockResolvedValueOnce(Response.json({
			status: 'error',
			checks: [{
				check_name: 'outbound_queue_depth', status: 'error',
				details: 'Queue over threshold', checked_at: '2026-12-23T10:00:00Z'
			}]
		}, { status: 503 }));
		await fireEvent.click(within(health).getByRole('button'));
		expect(await screen.findByText('Queue over threshold')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'error');
		expect(screen.queryByText('Could not load health checks.')).toBeNull();
		expect(screen.getByText('Could not load backups.')).toBeInTheDocument();
		expect(screen.getByText('Server version unavailable')).toBeInTheDocument();
	});
});
