import { render } from '@testing-library/svelte';
import { expect, it, vi } from 'vitest';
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

it('displays unknown authentication labels verbatim even when they name inherited properties', async () => {
	vi.mocked(adminFetch).mockResolvedValueOnce(Response.json([{
		id: 12, email: 'member@example.test', event: 'toString', provider: 'constructor',
		ipAddress: '', occurredAt: '2026-01-01T12:00:00Z',
	}]));
	const page = render(AuthenticationEventsPanel);
	expect(await page.findByText('constructor')).toBeTruthy();
	expect(page.getByText('toString')).toBeTruthy();
});
