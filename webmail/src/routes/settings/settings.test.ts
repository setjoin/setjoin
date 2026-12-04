import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeNavigate, goto } from '$app/navigation';
import { jmapSession } from '$lib/stores/session';
import { agentPendingStore } from '$lib/stores/agentPending.svelte';

describe('Settings Page — Task 6 four-card layout', () => {
	let SettingsPage: any;

	beforeEach(async () => {
		// Mock fetch with a flexible implementation
		const mockFetch = vi.fn(() =>
			Promise.resolve({
				ok: true,
				status: 200,
				json: async () => ({}),
				text: async () => ''
			})
		);
		vi.stubGlobal('fetch', mockFetch);

		Object.defineProperty(window, 'location', {
			value: { hostname: 'mail.acme.com' },
			writable: true
		});
		vi.stubGlobal('localStorage', {
			getItem: vi.fn().mockReturnValue(null),
			setItem: vi.fn(),
			removeItem: vi.fn()
		});

		// Dynamic import once mocks are in place (cached after first test; warm-up can exceed default 10s)
		if (!SettingsPage) {
			SettingsPage = (await import('./+page.svelte')).default;
		}
	}, 30_000);

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('renders a page title heading', () => {
		render(SettingsPage);
		expect(screen.getByRole('heading', { level: 1 })).toBeTruthy();
	});

	it('renders subtitle text', () => {
		render(SettingsPage);
		expect(screen.getByText(/Your preferences/)).toBeTruthy();
	});

	it('page root has sj-settings-page class', () => {
		const { container } = render(SettingsPage);
		expect(container.querySelector('.sj-settings-page')).toBeTruthy();
	});

	it('renders Profile card title', () => {
		render(SettingsPage);
		expect(screen.getAllByText(/Profile/).length).toBeGreaterThanOrEqual(1);
	});

	it('renders Appearance & language card title', () => {
		render(SettingsPage);
		expect(screen.getAllByText(/Appearance/).length).toBeGreaterThanOrEqual(1);
	});

	it('renders Mail card title', () => {
		render(SettingsPage);
		expect(screen.getAllByText(/Mail/).length).toBeGreaterThanOrEqual(1);
	});

	it('renders Security card title', () => {
		render(SettingsPage);
		const matches = screen.getAllByText(/Security/);
		expect(matches.length).toBeGreaterThanOrEqual(1);
	});

	it('has no glass-pane class', () => {
		const { container } = render(SettingsPage);
		expect(container.querySelectorAll('.glass-pane').length).toBe(0);
	});

	it('has no glass-modal class', () => {
		const { container } = render(SettingsPage);
		expect(container.querySelectorAll('.glass-modal').length).toBe(0);
	});
});

// ── Parity-audit remediation: saveProfile must surface server failures ──
describe('Settings Page — profile save error handling', () => {
	let SettingsPage: any;

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('surfaces an error alert when POST /user/profile fails (does not falsely confirm)', async () => {
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input :
				input instanceof URL ? input.href : (input as Request).url;
			if (String(url).includes('/user/profile') && init?.method === 'POST') {
				return {
					ok: false,
					status: 500,
					json: async () => ({ error: 'Server is unavailable' }),
					text: async () => ''
				};
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));
		Object.defineProperty(window, 'location', { value: { hostname: 'mail.acme.com' }, writable: true });
		vi.stubGlobal('localStorage', {
			getItem: vi.fn().mockReturnValue(null),
			setItem: vi.fn(),
			removeItem: vi.fn()
		});

		SettingsPage = (await import('./+page.svelte')).default;
		render(SettingsPage);

		const saveBtn = screen.getByRole('button', { name: /Save changes/ });
		await fireEvent.click(saveBtn);

		await waitFor(() => {
			const alert = screen.getByRole('alert');
			expect(alert.textContent).toContain('Server is unavailable');
		});
	});

	it('guards dirty profile display name edits with useUnsavedGuard Dialog', async () => {
		vi.clearAllMocks();
		vi.stubGlobal('fetch', vi.fn(async () => ({
			ok: true,
			status: 200,
			json: async () => ({}),
			text: async () => '',
		})));
		Object.defineProperty(window, 'location', { value: { hostname: 'mail.acme.com', origin: 'http://localhost' }, writable: true });
		vi.stubGlobal('localStorage', {
			getItem: vi.fn().mockReturnValue(null),
			setItem: vi.fn(),
			removeItem: vi.fn(),
		});

		SettingsPage = (await import('./+page.svelte')).default;
		render(SettingsPage);

		const nameInput = screen.getByLabelText('Display name');
		await fireEvent.input(nameInput, { target: { value: 'Edited Name' } });

		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');

		const cancel = vi.fn();
		navCb!({ cancel, to: { url: new URL('/inbox', window.location.origin) }, type: 'link' });
		expect(cancel).toHaveBeenCalledTimes(1);

		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
	});
});

describe('Settings Page — Connected Agents link & live badge gating', () => {
	let SettingsPage: any;

	beforeEach(async () => {
		jmapSession.set(null);
		agentPendingStore.reset();
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => ({ ok: true, status: 200, json: async () => ({}), text: async () => '' }))
		);
		Object.defineProperty(window, 'location', { value: { hostname: 'mail.acme.com', origin: 'http://localhost' }, writable: true });
		vi.stubGlobal('localStorage', {
			getItem: vi.fn().mockReturnValue(null),
			setItem: vi.fn(),
			removeItem: vi.fn(),
		});
		if (!SettingsPage) {
			SettingsPage = (await import('./+page.svelte')).default;
		}
	}, 30_000);

	afterEach(() => {
		jmapSession.set(null);
		agentPendingStore.reset();
		vi.unstubAllGlobals();
	});

	it('hides Connected Agents link and badge when agentAccess is false or guest', () => {
		render(SettingsPage);
		expect(screen.queryByTestId('settings-connected-agents-link')).toBeNull();
		expect(screen.queryByTestId('settings-connected-agents-badge')).toBeNull();

		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, agent_access: true },
			},
		} as never);
		expect(screen.queryByTestId('settings-connected-agents-link')).toBeNull();
	});

	it('shows Connected Agents link and live pending count badge when agentAccess is enabled', async () => {
		jmapSession.set({
			effectiveCapabilities: {
				apps: {},
				features: { assist: false, bundles: false, agent_access: true },
			},
		} as never);
		agentPendingStore.pendingCount = 3;

		render(SettingsPage);
		const linkBtn = screen.getByTestId('settings-connected-agents-link');
		expect(linkBtn).toBeTruthy();
		expect(screen.getByTestId('settings-connected-agents-badge').textContent).toContain('3');

		await fireEvent.click(linkBtn);
		expect(goto).toHaveBeenCalledWith('/settings/connected-agents');
	});
});
