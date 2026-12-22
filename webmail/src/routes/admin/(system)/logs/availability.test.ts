import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';

const SYSTEM_UNSUPPORTED = /(?:unavailable|unsupported|not\s+(?:available|supported|registered|enabled|configured|provided)|(?:isn't|aren't)\s+(?:available|supported)|disabled|does\s+not\s+(?:expose|provide|support|offer)|cannot\s+(?:be\s+)?(?:loaded|viewed|shown))/i;

const KNOWN_ENTRY = {
	id: 1,
	userId: 42,
	email: 'known@example.test',
	event: 'mfa_failure',
	provider: 'password',
	ipAddress: '203.0.113.4',
	occurredAt: '2026-01-02T03:04:05Z',
};

function response(data: unknown, ok = true, status = ok ? 200 : 500) {
	return { ok, status, json: vi.fn().mockResolvedValue(data) } as unknown as Response;
}

function calledUrls(): string[] {
	return api.fetch.mock.calls.map((call) => String(call[0]));
}

function setAdminSession(consoles: string[], permissions: string[]): void {
	jmapSession.set({
		accounts: {},
		primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } },
		},
	} as never);
}

async function renderWithCapabilities(consoles: string[], permissions: string[]) {
	setAdminSession(consoles, permissions);
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	setAdminSession(consoles, permissions);
	await tick();
	return rendered;
}


describe('Log availability', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/auth-log')) return response([KNOWN_ENTRY]);
			return response([], false, 404);
		});
	});
	afterEach(() => {
		setLocale('en');
		resetStores();
	});

	it('keeps the system log tab inert and the unavailable state distinct from empty', async () => {
		const { container } = await renderWithCapabilities(['system'], ['system.config']);
		expect(api.fetch).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button', { name: /export/i })).toBeNull();
		expect(container).toHaveTextContent(SYSTEM_UNSUPPORTED);
		expect(screen.getByRole('tab', { name: /system/i })).toHaveAttribute('aria-selected', 'true');
		setLocale('zh');
		await tick();
		expect(container).toHaveTextContent(/不可用|无法提供|暂不支持/);
		expect(api.fetch).not.toHaveBeenCalled();
	});

	it('checks the read permission before switching to real authentication events', async () => {
		await renderWithCapabilities(['system'], ['system.config']);
		const unauthorised = screen.queryByRole('tab', { name: /auth/i });
		expect(unauthorised === null || unauthorised.hasAttribute('disabled')
			|| unauthorised.getAttribute('aria-disabled') === 'true').toBe(true);
		expect(calledUrls()).toEqual([]);
		setAdminSession(['system', 'logs'], ['audit.read']);
		await tick();
		const authTab = await screen.findByRole('tab', { name: /auth/i });
		expect(authTab).toBeEnabled();
		await fireEvent.click(authTab);
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(screen.getByText(KNOWN_ENTRY.ipAddress)).toBeVisible();
		expect(calledUrls()).toEqual([expect.stringMatching(/^\/admin\/auth-log(?:\?|$)/)]);
		expect(api.download).not.toHaveBeenCalled();
	});
});
