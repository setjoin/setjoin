import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';

const api = vi.hoisted(() => ({ health: vi.fn() }));
vi.mock('$lib/admin/health', () => ({ adminHealth: api.health }));
import Page from './+page.svelte';

const checks = [
	{ check_name: 'database_primary', status: 'ok', value: '12ms', details: 'healthy', checked_at: '2026-01-01T00:00:00Z' },
	{ check_name: 'queue_depth', status: 'warn', value: null, details: '', checked_at: '' },
	{ check_name: 'storage', status: 'error', value: 'offline', details: 'disk unavailable', checked_at: '2026-01-01T00:00:00Z' },
	{ check_name: undefined, status: 'unknown', value: null, details: undefined, checked_at: undefined },
];

function res(body: unknown, ok = true) { return { ok, json: async () => body } as Response; }

describe('admin dashboard', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		api.health.mockResolvedValue({ checks });
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(res({ volume: { received24h: 10, sent24h: 8 }, system: { goroutines: 44 }, threats: { rblBlocks: 2, authFailures: 3 } })));
	});
	afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

	it('summarizes all health variants and live operational counters', async () => {
		render(Page);
		expect(await screen.findByText('database primary')).toBeInTheDocument();
		expect(screen.getByText('queue depth')).toBeInTheDocument();
		expect(screen.getByText('disk unavailable')).toBeInTheDocument();
		expect(await screen.findByText('10')).toBeInTheDocument();
		expect(screen.getByText('44')).toBeInTheDocument();
		expect(screen.getAllByText('-').length).toBeGreaterThan(0);
	});

	it('refreshes health and starts/stops bounded live auto-refresh', async () => {
		render(Page);
		await screen.findByText('database primary');
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(api.health).toHaveBeenCalledTimes(2));

		const timer = vi.spyOn(globalThis, 'setInterval').mockReturnValue(17 as never);
		const clear = vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		const toggle = screen.getByRole('switch', { name: 'Auto-refresh 30s' });
		await fireEvent.click(toggle);
		expect(timer).toHaveBeenCalledWith(expect.any(Function), 30000);
		await fireEvent.click(toggle);
		expect(clear).toHaveBeenCalledWith(17);
	});

	it('keeps true zero readings distinct from unknown metrics when live data is partial', async () => {
		api.health.mockResolvedValue({ checks: [] });
		vi.mocked(fetch).mockResolvedValue(res({ volume: { received24h: 0, sent24h: 0 } }));
		render(Page);
		expect(await screen.findByText('No health checks recorded yet')).toBeInTheDocument();
		await waitFor(() => {
			expect(Array.from(document.querySelectorAll('.sj-live-count'), (node) => node.textContent)).toEqual(['0', '0', 'Unknown', 'Unknown', 'Unknown']);
		});
	});

	it('surfaces health, non-ok live, and thrown live failures', async () => {
		api.health.mockRejectedValueOnce(new Error('health offline'));
		const first = render(Page);
		expect(await screen.findByText('health offline')).toBeInTheDocument();
		first.unmount();

		api.health.mockResolvedValue({ checks: [] });
		vi.mocked(fetch).mockResolvedValueOnce(res({}, false));
		const second = render(Page);
		expect(await screen.findByText('An error occurred')).toBeInTheDocument();
		second.unmount();

		vi.mocked(fetch).mockRejectedValueOnce(new Error('monitor offline'));
		render(Page);
		expect(await screen.findByText('monitor offline')).toBeInTheDocument();
	});

	it('shows the final check when there are 32 checks including a late failure', async () => {
		const manyChecks = Array.from({ length: 32 }, (_, index) => ({
			check_name: index === 31 ? 'late_failure_check' : `synthetic_health_check_${index + 1}`,
			status: index === 31 ? 'error' : 'ok',
			value: index === 31 ? 0 : 1,
			details: index === 31 ? 'synthetic late failure detail' : '',
			checked_at: '2026-02-01T00:00:00Z',
		}));
		api.health.mockResolvedValue({ status: 'error', checks: manyChecks });
		render(Page);
		expect(await screen.findByText('late failure check')).toBeInTheDocument();
		expect(screen.getByText('synthetic late failure detail')).toBeInTheDocument();
	});

	it('keeps the last successful health receipt unchanged after a transient refresh failure', async () => {
		api.health.mockResolvedValueOnce({
			status: 'ok',
			checks: [{
				check_name: 'synthetic_receipt_check',
				status: 'ok',
				value: 1,
				details: 'synthetic receipt detail',
				checked_at: '2026-02-02T01:02:03Z',
			}],
		});
		render(Page);
		expect(await screen.findByText('synthetic receipt check')).toBeInTheDocument();
		const receiptText = () => screen.getByText(/(?:last success(?:ful)?.*health|health.*last success(?:ful)?)/i).textContent ?? '';
		const receiptBefore = receiptText();
		expect(receiptBefore).not.toBe('');

		api.health.mockRejectedValueOnce(new Error('transient health refresh failure'));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		expect(await screen.findByText('transient health refresh failure')).toBeInTheDocument();
		expect(screen.getByText('synthetic receipt check')).toBeInTheDocument();
		expect(receiptText()).toBe(receiptBefore);
	});

	it('renders explicit zero live readings without substituting unknown state', async () => {
		api.health.mockResolvedValue({ checks: [] });
		vi.mocked(fetch).mockResolvedValue(res({
			volume: { received24h: 0, sent24h: 0 },
			system: { goroutines: 0 },
			threats: { rblBlocks: 0, authFailures: 0 },
		}));
		render(Page);
		await screen.findByText(/received/i);
		const metricText = (label: RegExp) => {
			const labelNode = screen.getByText(label);
			return (labelNode.closest('div') ?? labelNode.parentElement ?? labelNode).textContent ?? '';
		};
		for (const label of [/received/i, /sent/i, /active tasks/i, /rbl/i, /auth.*failures/i]) {
			expect(metricText(label)).toContain('0');
			expect(metricText(label)).not.toMatch(/unknown|not available|unavailable|no data|n\/a|—|–/i);
		}
	});

	it('accepts the backend topVirusNames [{name,count}] shape without invalidating live metrics', async () => {
		api.health.mockResolvedValue({ checks: [] });
		vi.mocked(fetch).mockResolvedValue(res({
			volume: { received24h: 0, sent24h: 0 },
			system: { goroutines: 0 },
			threats: {
				rblBlocks: 0,
				authFailures: 0,
				topVirusNames: [
					{ name: 'EICAR', count: 2 },
					{ name: 'Worm.A', count: 1 },
				],
			},
		}));
		render(Page);
		await screen.findByText(/received/i);
		await waitFor(() => {
			expect(Array.from(document.querySelectorAll('.sj-live-count'), (node) => node.textContent)).toEqual(['0', '0', '0', '0', '0']);
		});
		expect(screen.queryByText('Invalid live metrics response')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('accepts null or empty topVirusNames while keeping live counters', async () => {
		api.health.mockResolvedValue({ checks: [] });
		for (const topVirusNames of [null, []]) {
			vi.mocked(fetch).mockResolvedValue(res({
				volume: { received24h: 7, sent24h: 5 },
				system: { goroutines: 3 },
				threats: { rblBlocks: 2, authFailures: 1, topVirusNames },
			}));
			const rendered = render(Page);
			await waitFor(() => {
				expect(Array.from(document.querySelectorAll('.sj-live-count'), (node) => node.textContent)).toEqual(['7', '5', '3', '2', '1']);
			});
			expect(screen.queryByText('Invalid live metrics response')).toBeNull();
			rendered.unmount();
		}
	});

	it('still rejects malformed topVirusNames entries instead of rendering live metrics', async () => {
		api.health.mockResolvedValue({ checks: [] });
		const invalidShapes: unknown[] = [
			['EICAR'],
			[{ name: 'EICAR' }],
			[{ name: 1, count: 2 }],
			[{ name: 'EICAR', count: -1 }],
			[{ name: 'EICAR', count: '2' }],
			[{ name: 'EICAR', count: 2, extra: true }],
			{ name: 'EICAR', count: 2 },
		];
		for (const topVirusNames of invalidShapes) {
			vi.mocked(fetch).mockResolvedValue(res({
				threats: { rblBlocks: 1, authFailures: 1, topVirusNames },
			}));
			const rendered = render(Page);
			expect(await screen.findByText('Invalid live metrics response')).toBeInTheDocument();
			expect(document.querySelectorAll('.sj-live-count')).toHaveLength(0);
			rendered.unmount();
		}
	});

	it('shows unknown state for missing live metrics instead of zero fallbacks', async () => {
		api.health.mockResolvedValue({ checks: [] });
		vi.mocked(fetch).mockResolvedValue(res({
			volume: { received24h: 0 },
			system: {},
			threats: { authFailures: 0 },
		}));
		render(Page);
		await screen.findByText(/received/i);
		const metricText = (label: RegExp) => {
			const labelNode = screen.getByText(label);
			return (labelNode.closest('div') ?? labelNode.parentElement ?? labelNode).textContent ?? '';
		};
		const unknown = /unknown|not available|unavailable|no data|n\/a|—|–/i;
		expect(metricText(/received/i)).toContain('0');
		expect(metricText(/received/i)).not.toMatch(unknown);
		expect(metricText(/auth.*failures/i)).toContain('0');
		expect(metricText(/auth.*failures/i)).not.toMatch(unknown);
		expect(metricText(/sent/i)).toMatch(unknown);
		expect(metricText(/sent/i)).not.toContain('0');
		expect(metricText(/active tasks/i)).toMatch(unknown);
		expect(metricText(/active tasks/i)).not.toContain('0');
		expect(metricText(/rbl/i)).toMatch(unknown);
		expect(metricText(/rbl/i)).not.toContain('0');
	});

	it('accepts a valid 503 health snapshot and refuses a malformed health body in the real adapter', async () => {
		const { adminHealth: actualAdminHealth } = await vi.importActual<typeof import('$lib/admin/health')>('$lib/admin/health');
		const validSnapshot = {
			status: 'error',
			checks: [{
				check_name: 'synthetic_503_check',
				status: 'error',
				value: 503,
				threshold: 500,
				details: 'synthetic 503 snapshot detail',
				checked_at: '2026-02-03T04:05:06Z',
			}],
		};
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(validSnapshot, { status: 503 }));
		await expect(actualAdminHealth()).resolves.toEqual(validSnapshot);

		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ status: 'error', checks: 'not-an-array' }, { status: 503 }));
		await expect(actualAdminHealth()).rejects.toThrow();
	});
});
