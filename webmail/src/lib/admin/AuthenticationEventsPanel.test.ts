import { cleanup, fireEvent, render } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { adminFetch } from './client';
import AuthenticationEventsPanel from './AuthenticationEventsPanel.svelte';

vi.mock('$lib/admin/client', () => ({ adminFetch: vi.fn() }));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return {
		adminConsoles: readable(['logs']),
		adminPermissions: readable(['audit.read']),
		authGeneration: readable(1),
		hasPermission: (grants: string[], permission: string) => grants.includes(permission),
	};
});

const send = vi.mocked(adminFetch);
const entry = {
	id: 12, email: 'member@example.test', event: 'login', provider: 'ldap',
	ipAddress: '', occurredAt: '2026-01-01T12:00:00Z',
};

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	send.mockReset();
});

describe('authentication event reads', () => {
	it('rejects ambiguous event identities before rendering keyed rows', async () => {
		send.mockResolvedValueOnce(Response.json([entry, { ...entry, email: 'other@example.test' }]));
		const page = render(AuthenticationEventsPanel);
		expect(await page.findByRole('alert')).toBeTruthy();
		expect(page.queryByRole('table')).toBeNull();
	});

	it.each([401, 403])('clears previous rows and stops polling on HTTP %i', async (status) => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		send.mockResolvedValueOnce(Response.json([entry]))
			.mockRejectedValueOnce(Object.assign(new Error('Access denied'), { status }));
		const page = render(AuthenticationEventsPanel);
		expect(await page.findByText(entry.email)).toBeTruthy();
		await fireEvent.click(page.getByRole('checkbox'));
		await vi.advanceTimersByTimeAsync(5000);
		expect(page.getByRole('alert')).toBeTruthy();
		expect(page.queryByText(entry.email)).toBeNull();
		await vi.advanceTimersByTimeAsync(10000);
		expect(send).toHaveBeenCalledTimes(2);
	});

	it('retires the transport guard when the panel is removed', async () => {
		send.mockResolvedValueOnce(Response.json([entry]));
		const page = render(AuthenticationEventsPanel);
		expect(await page.findByText(entry.email)).toBeTruthy();
		const current = send.mock.calls[0]?.[1]?.stillCurrent;
		expect(current?.()).toBe(true);
		page.unmount();
		expect(current?.()).toBe(false);
	});
});
