import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { formatDateTime, setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));

import Page from './+page.svelte';

function response(data: unknown) {
	return { ok: true, json: vi.fn().mockResolvedValue(data) };
}

function device(index: number) {
	return {
		id: index,
		name: `Device ${index}`,
		platform: index % 2 === 0 ? 'iOS' : 'Android',
		os_version: '18',
		app_version: '3.0',
		last_seen: '2026-07-23T01:00:00Z',
		status: 'up_to_date',
	};
}

function summaryOnly(total: number, extra: Record<string, unknown> = {}) {
	return { total_devices: total, up_to_date: total, outdated: 0, critical: 0, by_version: [], by_platform: [], ...extra };
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (error: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

describe('client updates page', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		setLocale('en');
	});
	afterEach(() => {
		setLocale('en');
		resetStores();
		vi.useRealTimers();
	});

	it('renders summaries, distributions, and all device badge variants', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response({ total_devices: 5, up_to_date: 1, outdated: 2, critical: 2, by_version: [{ version: '2.0', count: 3 }], by_platform: [
				{ platform: 'iOS', count: 1 }, { platform: 'Android', count: 1 }, { platform: 'macOS', count: 1 },
				{ platform: 'Windows', count: 1 }, { platform: 'Linux', count: 1 },
			] })
			: response({ devices: [
				{ id: 1, name: 'Phone', platform: 'iOS', os_version: '18', app_version: '2.0', last_seen: '2026-07-23T01:00:00Z', status: 'up_to_date' },
				{ id: 2, name: '', platform: 'Android', os_version: '15', app_version: '', last_seen: '', status: 'outdated' },
				{ id: 3, name: 'Mac', platform: 'macOS', os_version: '15', app_version: '1.0', last_seen: '', status: 'critical' },
				{ id: 4, name: 'Linux', platform: 'Linux', os_version: '1', app_version: '1.0', last_seen: '', status: 'unknown' },
			] }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Phone')).toBeInTheDocument();
		expect(screen.getByText('Device #2')).toBeInTheDocument();
		expect(screen.getAllByText('2.0')).not.toHaveLength(0);
		expect(screen.getByText('Version Distribution')).toBeInTheDocument();
		expect(screen.getByText('Platform Distribution')).toBeInTheDocument();
		expect(screen.getByText('up_to_date').getAttribute('style') ?? '').not.toContain('success-bg');
	});

	it('renders an empty device state', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response({ total_devices: 0, up_to_date: 0, outdated: 0, critical: 0, by_version: [], by_platform: [] })
			: response({ devices: [], limit: 50, offset: 0 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('No devices registered.')).toBeInTheDocument();
	});

	it('renders the empty client summary when both API distributions are null', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response({ total_devices: 0, up_to_date: 0, outdated: 0, critical: 0, by_version: null, by_platform: null })
			: response({ devices: [], offset: 0, limit: 50 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('No devices registered.')).toBeInTheDocument();
		expect(screen.getByText('Total devices')).toBeInTheDocument();
		expect(screen.queryByText('Version Distribution')).not.toBeInTheDocument();
		expect(screen.queryByText('Platform Distribution')).not.toBeInTheDocument();
	});

	it('shows separate summary and device failures and retries each block independently', async () => {
		let failSummary = true;
		let summaryCalls = 0;
		let deviceCalls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				summaryCalls += 1;
				if (failSummary) throw new Error('offline');
				return response(summaryOnly(1));
			}
			deviceCalls += 1;
			return response({ devices: [device(1)], limit: 50, offset: 0 });
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		const alerts = await screen.findAllByRole('alert');
		expect(alerts.some((alert) => alert.textContent?.includes('Could not load version data.'))).toBe(true);
		// The device list still renders even though the summary failed.
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.queryByText('Total devices')).not.toBeInTheDocument();

		failSummary = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry summary' }));
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(summaryCalls).toBe(2);
		expect(deviceCalls).toBe(1);
	});

	it('marks preserved summary values as stale with the last successful read time after a failed refresh', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		const t1 = new Date('2026-12-23T10:00:00Z').getTime();
		const t2 = new Date('2026-12-23T12:15:00Z').getTime();
		vi.setSystemTime(t1);
		let failSummary = false;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				if (failSummary) throw new Error('summary offline');
				return response(summaryOnly(7, { by_platform: [{ platform: 'iOS', count: 7 }] }));
			}
			return response({ devices: [device(1)], limit: 50, offset: 0 });
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-loaded-at]')?.textContent).toContain(
			formatDateTime(t1)
		);
		expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('7');
		expect(screen.getByText('Platform Distribution')).toBeInTheDocument();

		failSummary = true;
		vi.setSystemTime(t2);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh summary' }));
		const alert = await waitFor(() => {
			const node = container.querySelector('[data-updates-summary-error]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		const t1Text = formatDateTime(t1);
		const t2Text = formatDateTime(t2);
		expect(alert).toHaveTextContent(/stale/i);
		expect(alert).toHaveTextContent(t1Text);
		expect(alert).not.toHaveTextContent(t2Text);
		expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('7');
		expect(screen.getByText('Platform Distribution')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-loaded-at]')?.textContent).toContain(t1Text);
		expect(container.querySelector('[data-updates-loaded-at]')?.textContent).not.toContain(t2Text);
	});

	it('shows the summary while the device list fails and retries only the device list', async () => {
		let failDevices = true;
		let summaryCalls = 0;
		let deviceCalls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				summaryCalls += 1;
				return response(summaryOnly(2, {
					by_platform: [{ platform: 'iOS', count: 1 }, { platform: 'Android', count: 1 }],
				}));
			}
			deviceCalls += 1;
			if (failDevices) throw new Error('devices offline');
			return response({ devices: [device(1), device(2)], limit: 50, offset: 0 });
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(screen.getByText('Platform Distribution')).toBeInTheDocument();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load the device list.');
		expect(screen.queryByText('No devices registered.')).not.toBeInTheDocument();

		failDevices = false;
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry device list' }));
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(deviceCalls).toBe(2);
		expect(summaryCalls).toBe(1);
	});

	it('keeps Load more available when a device-only retry returns a full page equal to the cached summary total', async () => {
		let failDevices = true;
		let summaryCalls = 0;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				summaryCalls += 1;
				return response(summaryOnly(50));
			}
			deviceRequests.push(path);
			if (failDevices) throw new Error('devices offline');
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			if (offset === 0) {
				return response({
					devices: Array.from({ length: 50 }, (_, index) => device(index + 1)),
					limit: 50,
					offset: 0,
				});
			}
			return response({ devices: [device(51)], limit: 50, offset });
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('50');
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load the device list.');
		expect(summaryCalls).toBe(1);

		failDevices = false;
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry device list' }));
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.getByText('Device 50')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–50 of 50')).not.toBeInTheDocument();
		expect(summaryCalls).toBe(1);
		const loadMore = screen.getByRole('button', { name: 'Load more' });
		expect(loadMore).toBeEnabled();
		await fireEvent.click(loadMore);
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–51')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
		expect(deviceRequests).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
		]);
	});

	it('keeps Load more available past a stale cached summary total above 50 after a device-only retry', async () => {
		let failDevices = true;
		let summaryCalls = 0;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				summaryCalls += 1;
				return response(summaryOnly(100));
			}
			deviceRequests.push(path);
			if (failDevices) throw new Error('devices offline');
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = Math.max(0, Math.min(50, 101 - offset));
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('100');
		const alert = await screen.findByRole('alert');
		expect(summaryCalls).toBe(1);

		failDevices = false;
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry device list' }));
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.getByText('Device 50')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–50 of 100')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 100')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–100')).toBeInTheDocument();
		const loadMorePage3 = screen.getByRole('button', { name: 'Load more' });
		expect(loadMorePage3).toBeEnabled();

		await fireEvent.click(loadMorePage3);
		expect(await screen.findByText('Device 101')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–101')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
		expect(summaryCalls).toBe(1);
		expect(deviceRequests).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
			'/admin/updates/devices?limit=50&offset=100',
		]);
	});

	it('keeps Load more enabled when paired summary reports 100 but the live device list has 101', async () => {
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(100));
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = Math.max(0, Math.min(50, 101 - offset));
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 100')).toBeInTheDocument();
		const loadMore = screen.getByRole('button', { name: 'Load more' });
		expect(loadMore).toBeEnabled();
		await fireEvent.click(loadMore);
		expect(await screen.findByText('Device 101')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
	});

	it('keeps unsafe integer device IDs instead of rejecting the page or deduplicating collisions', async () => {
		const bigA = Number.MAX_SAFE_INTEGER + 1;
		const bigB = Number.MAX_SAFE_INTEGER + 2;
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(2))
			: response({
				devices: [
					{ ...device(1), id: bigA, name: 'Big Device A' },
					{ ...device(2), id: bigB, name: 'Big Device B' },
				],
				limit: 50,
				offset: 0,
			}));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Big Device A')).toBeInTheDocument();
		expect(screen.getByText('Big Device B')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('drops the stale summary total from the range label once pagination ends short of it', async () => {
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(101));
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = offset < 100 ? 50 : 0;
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 100')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument());
		expect(screen.getByText('Showing 1–100')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–100 of 101')).not.toBeInTheDocument();
	});

	it('treats a malformed devices response as an error rather than an empty fleet', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(2))
			: response({ devices: 'not-an-array' }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('The server returned an unreadable device list.');
		expect(screen.queryByText('No devices registered.')).not.toBeInTheDocument();
	});

	it('rejects missing or non-string device fields and shows the independent device error with Retry', async () => {
		const malformedDevices = [
			{ id: 1, name: 'Phone', platform: 'iOS', os_version: '18', app_version: '3.0', last_seen: '' },
			{ id: 1, name: 'Phone', platform: 'iOS', os_version: '18', app_version: '3.0', last_seen: '', status: 7 },
			{ id: 1, name: 'Phone', platform: null, os_version: '18', app_version: '3.0', last_seen: '', status: 'up_to_date' },
		];
		let deviceCalls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path.endsWith('/summary')) return response(summaryOnly(1));
			const index = deviceCalls;
			deviceCalls += 1;
			if (index < malformedDevices.length) return response({ devices: [malformedDevices[index]] });
			return response({ devices: [device(1)], limit: 50, offset: 0 });
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		for (let index = 0; index < malformedDevices.length; index += 1) {
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent('The server returned an unreadable device list.');
			expect(screen.queryByText('Phone')).not.toBeInTheDocument();
			expect(screen.queryByText('Device 1')).not.toBeInTheDocument();
			await fireEvent.click(within(alert).getByRole('button', { name: 'Retry device list' }));
			await waitFor(() => expect(deviceCalls).toBe(index + 2));
		}
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(deviceCalls).toBe(malformedDevices.length + 1);
	});

	it('renders each platform device count in the platform distribution', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response({
				total_devices: 7,
				up_to_date: 3,
				outdated: 2,
				critical: 2,
				by_version: [{ version: '3.0', count: 7 }],
				by_platform: [
					{ platform: 'iOS', count: 6 },
					{ platform: 'Android', count: 1 },
					{ platform: 'Windows', count: 0 },
				],
			})
			: response({
				devices: Array.from({ length: 7 }, (_, index) => ({
					id: index + 1,
					name: `Device ${String.fromCharCode(65 + index)}`,
					platform: index < 6 ? 'iOS' : 'Android',
					os_version: '18',
					app_version: '3.0',
					last_seen: '',
					status: index < 3 ? 'up_to_date' : index < 5 ? 'outdated' : 'critical',
				})),
			}));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Platform Distribution')).toBeInTheDocument();
		for (const [name, count] of [['iOS', 6], ['Android', 1], ['Windows', 0]] as const) {
			const row = screen.getByRole('row', { name: new RegExp('^' + name + '(?: |$)') });
			expect(within(row).getByRole('cell', { name: String(count) })).toBeInTheDocument();
		}
	});

	it('shows missing summary counts as unreported instead of zero, with scope and summary time', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response({
				total_devices: 7,
				up_to_date: 3,
				by_version: [{ version: '3.0', count: 7 }],
				by_platform: [
					{ platform: 'iOS', count: 6 },
					{ platform: 'Android', count: 1 },
					{ platform: 'Windows' },
				],
			})
			: response({ devices: [device(1)], limit: 50, offset: 0 }));
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('7');
		expect(container.querySelector('[data-updates-stat="up_to_date"]')?.textContent).toBe('3');
		expect(container.querySelector('[data-updates-stat="outdated"]')?.textContent).toBe('—');
		expect(container.querySelector('[data-updates-stat="critical"]')?.textContent).toBe('—');
		expect(screen.getByText(/Organization-wide/)).toBeInTheDocument();
		expect(container.querySelector('[data-updates-scope]')).toBeTruthy();
		const loadedAt = container.querySelector('[data-updates-loaded-at]');
		expect(loadedAt?.textContent).toMatch(/Summary as of/);
		const windowsRow = screen.getByRole('row', { name: /^Windows(?: |$)/ });
		expect(within(windowsRow).getByRole('cell', { name: '—' })).toBeInTheDocument();
	});

	it('paginates beyond 50 devices with offset, shows the visible range, and stops at the total', async () => {
		const requested: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(120));
			requested.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = Math.min(50, 120 - offset);
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(requested[0]).toBe('/admin/updates/devices?limit=50&offset=0');
		expect(screen.queryByText('Device 51')).not.toBeInTheDocument();
		expect(screen.getByText('Showing 1–50 of 120')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(requested[1]).toBe('/admin/updates/devices?limit=50&offset=50');
		expect(screen.getByText('Showing 1–100 of 120')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 120')).toBeInTheDocument();
		expect(requested[2]).toBe('/admin/updates/devices?limit=50&offset=100');
		expect(screen.getByText('Showing 1–120 of 120')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
	});

	it('keeps loaded devices when loading more fails and retries the same offset', async () => {
		let failMore = true;
		const offsets: number[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(120));
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			offsets.push(offset);
			if (offset === 50 && failMore) throw new Error('more offline');
			const count = Math.min(50, 120 - offset);
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load more devices. The devices already shown are unchanged.');
		expect(screen.getByText('Device 1')).toBeInTheDocument();
		expect(screen.getByText('Device 50')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–50 of 120')).toBeInTheDocument();

		failMore = false;
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(offsets).toEqual([0, 50, 50]);
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('deduplicates overlapping device pages, reports unique coverage, and advances the server offset by rows fetched', async () => {
		const requested: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(120));
			requested.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			if (offset === 0) {
				return response({
					devices: Array.from({ length: 50 }, (_, index) => device(index + 1)),
					limit: 50,
					offset: 0,
				});
			}
			if (offset === 50) {
				return response({
					devices: Array.from({ length: 50 }, (_, index) => device(index + 26)),
					limit: 50,
					offset: 50,
				});
			}
			return response({
				devices: Array.from({ length: 20 }, (_, index) => device(index + 101)),
				limit: 50,
				offset: 100,
			});
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(requested[1]).toBe('/admin/updates/devices?limit=50&offset=50');
		expect(screen.getAllByText('Device 26')).toHaveLength(1);
		expect(screen.getAllByText('Device 1')).toHaveLength(1);
		expect(container.querySelectorAll('tbody tr')).toHaveLength(75);
		expect(screen.getByText('Showing 1–75 of 120')).toBeInTheDocument();
		const overlap = container.querySelector('[data-updates-overlap]');
		expect(overlap).toHaveTextContent(/25/);
		expect(overlap).toHaveTextContent(/duplicate/i);

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 120')).toBeInTheDocument();
		expect(requested[2]).toBe('/admin/updates/devices?limit=50&offset=100');
		expect(container.querySelectorAll('tbody tr')).toHaveLength(95);
		expect(screen.getByText('Showing 1–95')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
	});

	it('keeps loading more single-flight while a page is in flight', async () => {
		const firstMore = deferred<unknown>();
		let moreCalls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(120));
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			if (offset === 50) {
				moreCalls += 1;
				return firstMore.promise;
			}
			const count = Math.min(50, 120 - offset);
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		const button = screen.getByRole('button', { name: 'Load more' });
		await fireEvent.click(button);
		const busy = await screen.findByRole('button', { name: 'Loading more…' });
		expect(busy).toBeDisabled();
		await fireEvent.click(busy);
		firstMore.resolve(response({
			devices: Array.from({ length: 50 }, (_, index) => device(51 + index)),
			limit: 50,
			offset: 50,
		}));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(moreCalls).toBe(1);
	});

	it('hides Load more after an empty subsequent page even when the summary total is stale', async () => {
		const requested: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(120));
			requested.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			if (offset === 0) {
				return response({
					devices: Array.from({ length: 50 }, (_, index) => device(index + 1)),
					limit: 50,
					offset: 0,
				});
			}
			return response({ devices: [], limit: 50, offset });
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–50 of 120')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await waitFor(() =>
			expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument()
		);
		expect(screen.queryByRole('button', { name: 'Loading more…' })).not.toBeInTheDocument();
		expect(requested).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
		]);
		expect(screen.getByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–50 of 120')).not.toBeInTheDocument();
	});

	it('keeps the device range on its loaded snapshot when the summary total shrinks and refreshes the list from scratch', async () => {
		let total = 51;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(total));
			deviceRequests.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = Math.max(0, Math.min(50, total - offset));
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(await screen.findByText('Showing 1–50 of 51')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–51 of 51')).toBeInTheDocument();

		total = 40;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh summary' }));
		await waitFor(() =>
			expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('40')
		);
		expect(screen.getByText('Showing 1–51')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–51 of 51')).not.toBeInTheDocument();
		expect(screen.queryByText('Showing 1–51 of 40')).not.toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toHaveTextContent('40');

		await fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
		expect(await screen.findByText('Showing 1–40 of 40')).toBeInTheDocument();
		expect(screen.queryByText('Device 51')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
		expect(deviceRequests).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
			'/admin/updates/devices?limit=50&offset=0',
		]);
	});

	it('keeps Refresh devices usable after a short page and exposes newly reported devices after the summary grows', async () => {
		let total = 51;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(total));
			deviceRequests.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const count = Math.max(0, Math.min(50, total - offset));
			return response({
				devices: Array.from({ length: count }, (_, index) => device(offset + index + 1)),
				limit: 50,
				offset,
			});
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(await screen.findByText('Showing 1–50 of 51')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 51')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–51 of 51')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();

		total = 60;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh summary' }));
		await waitFor(() =>
			expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('60')
		);
		const refreshDevices = screen.getByRole('button', { name: 'Refresh devices' });
		expect(refreshDevices).toBeEnabled();
		await fireEvent.click(refreshDevices);
		expect(await screen.findByText('Showing 1–50 of 60')).toBeInTheDocument();
		expect(screen.queryByText('Device 51')).not.toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByText('Device 60')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–60 of 60')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
		expect(deviceRequests).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
		]);
	});

	it('does not adopt a later summary retry into an already-loaded device list snapshot', async () => {
		const firstSummary = deferred<unknown>();
		let summaryCalls = 0;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') {
				summaryCalls += 1;
				if (summaryCalls === 1) return firstSummary.promise;
				return response(summaryOnly(30));
			}
			deviceRequests.push(path);
			const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset'));
			const rows = offset === 0
				? Array.from({ length: 50 }, (_, index) => device(index + 1))
				: Array.from({ length: 10 }, (_, index) => device(offset + index + 1));
			return response({ devices: rows, limit: 50, offset });
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Device 1')).toBeInTheDocument();
		expect(screen.getByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument();

		firstSummary.reject(new Error('summary offline'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load version data.');
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry summary' }));
		expect(await screen.findByText('Total devices')).toBeInTheDocument();
		await waitFor(() =>
			expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('30')
		);
		expect(screen.getByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.queryByText('Showing 1–50 of 30')).not.toBeInTheDocument();
		expect(screen.queryByText('Showing 1–50 of 50')).not.toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toBeNull();
		const loadMore = screen.getByRole('button', { name: 'Load more' });
		expect(loadMore).toBeEnabled();
		await fireEvent.click(loadMore);
		expect(await screen.findByText('Device 60')).toBeInTheDocument();
		expect(deviceRequests).toEqual([
			'/admin/updates/devices?limit=50&offset=0',
			'/admin/updates/devices?limit=50&offset=50',
		]);
	});

	it('replaces the empty device claim with a mismatch notice when a later summary reports devices', async () => {
		let total = 0;
		const deviceRequests: string[] = [];
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/updates/summary') return response(summaryOnly(total));
			deviceRequests.push(path);
			return response({ devices: [], limit: 50, offset: 0 });
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('No devices registered.')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toBeNull();

		total = 5;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh summary' }));
		await waitFor(() =>
			expect(container.querySelector('[data-updates-stat="total"]')?.textContent).toBe('5')
		);
		expect(screen.queryByText('No devices registered.')).not.toBeInTheDocument();
		const notice = container.querySelector('[data-updates-summary-total]');
		expect(notice).toBeTruthy();
		expect(notice).toHaveTextContent('Total devices: 5');
		const refresh = screen.getByRole('button', { name: 'Refresh devices' });
		expect(refresh).toBeEnabled();

		total = 0;
		await fireEvent.click(refresh);
		expect(await screen.findByText('No devices registered.')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toBeNull();
		expect(deviceRequests).toHaveLength(2);
	});

	it('localizes the page controls and read-only scope in Chinese', async () => {
		setLocale('zh');
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(120))
			: response({ devices: Array.from({ length: 50 }, (_, i) => device(i + 1)), limit: 50, offset: 0 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('客户端版本')).toBeInTheDocument();
		expect(await screen.findByRole('button', { name: '加载更多' })).toBeInTheDocument();
		expect(screen.getByText(/只读/)).toBeInTheDocument();
		expect(screen.getByText('显示第 1–50 项，共 120 项')).toBeInTheDocument();
	});

	it('marks page 1 exhausted when short and omits stale summary total', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(120))
			: response({ devices: Array.from({ length: 12 }, (_, i) => device(i + 1)), limit: 50, offset: 0 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Showing 1–12')).toBeInTheDocument();
		expect(screen.queryByText(/of 120/)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
	});

	it('disables Load more while a device refresh is in flight', async () => {
		let resolveRefresh!: (value: ReturnType<typeof response>) => void;
		let deviceCall = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path.endsWith('/summary')) return response(summaryOnly(120));
			deviceCall += 1;
			if (deviceCall === 1) {
				return response({ devices: Array.from({ length: 50 }, (_, i) => device(i + 1)), limit: 50, offset: 0 });
			}
			return new Promise<ReturnType<typeof response>>((resolve) => {
				resolveRefresh = resolve;
			});
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		const loadMore = await screen.findByRole('button', { name: 'Load more' });
		expect(loadMore).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Load more' })).toBeDisabled());
		resolveRefresh(response({ devices: Array.from({ length: 50 }, (_, i) => device(i + 1)), limit: 50, offset: 0 }));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Load more' })).toBeEnabled());
	});

	it('does not invent an exact total when the summary undercounts loaded devices', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(49))
			: response({ devices: Array.from({ length: 50 }, (_, i) => device(i + 1)), limit: 50, offset: 0 }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Showing 1–50')).toBeInTheDocument();
		expect(screen.queryByText(/of 50/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Load more' })).toBeEnabled();
	});

	it('shows the 0–0 range alongside a positive summary total when devices are empty', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/summary')
			? response(summaryOnly(5))
			: response({ devices: [], limit: 50, offset: 0 }));
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('Showing 0–0')).toBeInTheDocument();
		expect(container.querySelector('[data-updates-summary-total]')).toHaveTextContent('Total devices: 5');
	});
});
