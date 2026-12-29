import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import PrivacyPage from './+page.svelte';
import { clearToasts, toasts } from '$lib/components/ui';
import { imageTrust } from '$lib/stores/imageTrust.svelte';
import { jmapSession } from '$lib/stores/session';

function jsonResponse(body: unknown, ok = true): Response {
	return {
		ok,
		status: ok ? 200 : 500,
		json: async () => body,
		text: async () => JSON.stringify(body),
	} as unknown as Response;
}

function stubPrivacyFetch(userEnabled: boolean, putOK = true) {
	const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = input instanceof Request ? input.url : String(input);
		const method = init?.method ?? (input instanceof Request ? input.method : 'GET');

		if (url.includes('/api/user/notification-preferences')) {
			return jsonResponse({ preferences: [] });
		}
		if (url.includes('/api/settings/external-sender') && method === 'PUT') {
			return jsonResponse(putOK ? { status: 'ok' } : { error: 'save failed' }, putOK);
		}
		if (url.includes('/api/settings/external-sender')) {
			return jsonResponse({ userEnabled, globalEnabled: true });
		}
		if (url.includes('/.well-known/jmap')) {
			return jsonResponse({
				effectiveCapabilities: {
					apps: {},
					features: { assist: false, bundles: false, external_labels: false },
				},
			});
		}
		throw new Error(`Unstubbed fetch: ${method} ${url}`);
	});
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

beforeEach(() => {
	imageTrust.loaded = true;
	imageTrust.senders = [];
	jmapSession.set(null);
});

afterEach(() => {
	vi.unstubAllGlobals();
	jmapSession.set(null);
});

describe('Privacy external identity labels', () => {
	it('loads the existing per-user preference defaulted on', async () => {
		stubPrivacyFetch(true);
		render(PrivacyPage);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Privacy settings');

		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings',
		});
		expect(toggle).toBeChecked();
		expect(toggle).toBeEnabled();
	});

	it('saves a toggle change and refreshes the effective session capability', async () => {
		const fetchMock = stubPrivacyFetch(true);
		render(PrivacyPage);

		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings',
		});
		await fireEvent.click(toggle);

		await waitFor(() => {
			const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
			expect(put).toBeTruthy();
			expect(JSON.parse(String(put?.[1]?.body))).toEqual({ enabled: false });
		});
		expect(toggle).not.toBeChecked();
	});

	it('rolls back the switch when saving fails', async () => {
		stubPrivacyFetch(true, false);
		render(PrivacyPage);

		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings',
		});
		await fireEvent.click(toggle);

		await waitFor(() => expect(toggle).toBeChecked());
		expect(screen.getByRole('alert')).toHaveTextContent(
			'Could not save your External label preference.',
		);
	});
});

// ── WP5: both settings loads/saves run through the composable + $lib/http seam ──

describe('Privacy load failures through the seam (WP5)', () => {
	beforeEach(() => {
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		jmapSession.set(null);
	});

	function failingPrivacyFetch(): void {
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = input instanceof Request ? input.url : String(input);
				// The authedBootstrap probe succeeds (any JSON body proves a fresh
				// session document); the two protected reads fail.
				if (url.includes('/.well-known/jmap')) {
					return jsonResponse({ capabilities: {} });
				}
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({}, false); // 500
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({}, false); // 500
				}
				throw new Error(`Unstubbed fetch: ${url}`);
			})
		);
	}

	it('surfaces the notification-preferences typed failure display-safely', async () => {
		failingPrivacyFetch();
		render(PrivacyPage);
		// The seam's display-safe message, not a raw server body.
		await screen.findByText('Request failed (500)');
	});

	it('surfaces the authored External-label load failure', async () => {
		failingPrivacyFetch();
		render(PrivacyPage);
		await screen.findByText('Could not load your External label preference. Refresh to try again.');
	});
});

// ── WP5 follow-up: the read-receipt policy save (savePolicy) through the seam ──

describe('Privacy read-receipt policy save (WP5)', () => {
	const globalPrefsRow = {
		push_enabled: false,
		push_sound: 'custom',
		stop_push_when_desktop_online: true,
		dnd_start: '22:00',
		dnd_end: '07:00',
		dnd_days: 31,
		mail_notifications: 'mentions',
		calendar_reminders: false,
		task_reminders: false,
		read_receipt_policy: 'ask',
	};

	interface CapturedCall {
		method: string;
		url: string;
		body: unknown;
	}

	/**
	 * Stub the two GETs the page fires on mount plus the notification-preferences
	 * PUT that savePolicy issues. `withGlobalRow: false` loads with no global row
	 * so savePolicy falls back to its authored defaults object.
	 */
	function stubPolicyFetch(
		put: { status: number; body: unknown },
		withGlobalRow = true,
		failFirstRead = false,
		firstData?: Record<string, unknown>,
	): CapturedCall[] {
		const calls: CapturedCall[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : null });
				if (url.includes('/api/user/notification-preferences')) {
					if (method === 'PUT') {
						return jsonResponse(put.body, put.status >= 200 && put.status < 300);
					}
					if (firstData) {
						const snapshot = firstData;
						firstData = undefined;
						return jsonResponse(snapshot);
					}
					if (failFirstRead) {
						failFirstRead = false;
						return jsonResponse({}, false);
					}
					return jsonResponse({ preferences: withGlobalRow ? [globalPrefsRow] : [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				// The authedBootstrap probe (WP5 completion).
				if (url.includes('/.well-known/jmap')) {
					return jsonResponse({ capabilities: {} });
				}
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		return calls;
	}

	async function changePolicy(value: string): Promise<HTMLSelectElement> {
		const select = (await screen.findByLabelText('Read receipts')) as HTMLSelectElement;
		await fireEvent.change(select, { target: { value } });
		return select;
	}

	function putCall(calls: CapturedCall[]): CapturedCall {
		const put = calls.find((call) => call.method === 'PUT');
		expect(put).toBeTruthy();
		return put as CapturedCall;
	}

	beforeEach(() => {
		// The toast store is module-global with a 6s real-time dismissal timer;
		// drops from earlier tests in this file would otherwise match our queries.
		clearToasts();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		vi.unstubAllGlobals();
		jmapSession.set(null);
	});

	it('saves the policy with the existing global prefs sent back unchanged', async () => {
		const calls = stubPolicyFetch({ status: 200, body: { status: 'ok' } });
		render(PrivacyPage);

		const select = await changePolicy('always');

		await waitFor(() => expect(calls.some((call) => call.method === 'PUT')).toBe(true));
		expect(putCall(calls).url).toContain('/api/user/notification-preferences');
		expect(putCall(calls).body).toEqual({
			preferences: {
				push_enabled: false,
				push_sound: 'custom',
				stop_push_when_desktop_online: true,
				dnd_start: '22:00',
				dnd_end: '07:00',
				dnd_days: 31,
				mail_notifications: 'mentions',
				calendar_reminders: false,
				task_reminders: false,
				read_receipt_policy: 'always',
			},
		});
		expect(select).toHaveValue('always');
		await waitFor(() => expect(toasts.some((toast) => toast.message === 'Saved')).toBe(true));
	});

	it('preserves agreed device-only notification settings when creating the global receipt policy', async () => {
		const prefs = { ...globalPrefsRow, mail_notifications: 'off', dnd_start: '22:15:30' };
		const calls = stubPolicyFetch({ status: 200, body: { status: 'ok' } }, false, false, {
			preferences: ['first', 'second'].map(device_fingerprint => ({ ...prefs, device_fingerprint }))
		});
		render(PrivacyPage);
		await changePolicy('never');
		await waitFor(() => expect(putCall(calls).body).toEqual({
			preferences: { ...prefs, read_receipt_policy: 'never' }
		}));
	});

	it('rolls back the policy and surfaces the authored error when the save fails', async () => {
		stubPolicyFetch({ status: 500, body: { error: 'quota exceeded' } });
		render(PrivacyPage);

		const select = await changePolicy('never');

		await screen.findByText('quota exceeded');
		expect(select).toHaveValue('ask');
		expect(select).toBeEnabled();
		expect(select).toHaveAttribute('aria-invalid', 'true');
		expect(select).toHaveAccessibleDescription('quota exceeded');
		expect(toasts.some((toast) => toast.message === 'Saved')).toBe(false);
	});

	it('uses the display-safe fallback message when the failure body has no authored error', async () => {
		const calls = stubPolicyFetch({ status: 500, body: {} }, false);
		render(PrivacyPage);

		const select = await changePolicy('always');

		await screen.findByText('Could not save your privacy preference. Try again.');
		expect(select).toHaveValue('ask');
		expect(putCall(calls).body).toMatchObject({
			preferences: expect.objectContaining({ read_receipt_policy: 'always' }),
		});
	});

	it('prefers the RFC 9457 detail over the legacy error field', async () => {
		stubPolicyFetch({ status: 500, body: { detail: 'problem detail', error: 'legacy error' } });
		render(PrivacyPage);

		const select = await changePolicy('always');

		await screen.findByText('problem detail');
		expect(select).toHaveValue('ask');
		expect(screen.queryByText('legacy error')).toBeNull();
	});

	it('blocks fabricated defaults and retries the failed read before saving with verified preferences', async () => {
		const calls = stubPolicyFetch({ status: 200, body: { status: 'ok' } }, true, true);
		const reads = () => calls.filter((c) =>
			c.method === 'GET' && c.url.includes('/api/user/notification-preferences')
		).length;
		render(PrivacyPage);

		await screen.findByText('Request failed (500)');
		expect(
			await screen.findByRole('switch', { name: 'Show External labels and warnings' })
		).toBeEnabled();

		const receipts = await screen.findByLabelText('Read receipts');
		expect(receipts).toBeDisabled();
		expect(reads()).toBe(1);
		expect(calls.some((call) => call.method === 'PUT')).toBe(false);
		await fireEvent.click(await screen.findByRole('button', { name: /retry|try again/i }));
		await waitFor(() => expect(reads()).toBe(2));
		await waitFor(() => expect(screen.queryByText('Request failed (500)')).toBeNull());

		const select = (await screen.findByLabelText('Read receipts')) as HTMLSelectElement;
		await fireEvent.change(select, { target: { value: 'always' } });

		await waitFor(() => expect(calls.some((call) => call.method === 'PUT')).toBe(true));
		expect(putCall(calls).body).toEqual({
			preferences: {
				...globalPrefsRow,
				read_receipt_policy: 'always',
			},
		});
		expect(select).toHaveValue('always');
		await waitFor(() => expect(toasts.some((toast) => toast.message === 'Saved')).toBe(true));
	});

	it.each([
		{ label: 'missing list', data: {} },
		{ label: 'incomplete row', data: { preferences: [{ push_enabled: false }] } },
		{ label: 'duplicate defaults', data: { preferences: [globalPrefsRow, globalPrefsRow] } },
		{ label: 'invalid global weekday mask', data: { preferences: [{ ...globalPrefsRow, dnd_days: 128 }] } },
		{ label: 'invalid global quiet hours', data: { preferences: [{ ...globalPrefsRow, dnd_end: '07:60' }] } },
		{ label: 'conflicting device preferences', data: { preferences: [
			{ ...globalPrefsRow, device_fingerprint: 'first', mail_notifications: 'off' },
			{ ...globalPrefsRow, device_fingerprint: 'second', mail_notifications: 'all' }
		] } },
		{ label: 'unknown policy', data: { preferences: [{ ...globalPrefsRow, read_receipt_policy: 'sometimes' }] } },
	])('never posts an unverified policy after a $label reply', async ({ data }) => {
		const calls = stubPolicyFetch({ status: 200, body: { status: 'ok' } }, true, false, data);
		render(PrivacyPage);
		const select = await screen.findByLabelText('Read receipts');
		expect(select).toBeDisabled();
		await fireEvent.change(select, { target: { value: 'always' } });
		expect(calls.filter((call) => call.method === 'PUT')).toHaveLength(0);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByLabelText('Read receipts')).toBeEnabled());
		expect(calls.filter((call) => call.url.includes('/api/settings/external-sender'))).toHaveLength(1);
	});
});

// ── T33-5: trusted senders read failure offers an in-place retry ──

describe('Privacy trusted-senders retry (T33-5)', () => {
	beforeEach(() => {
		clearToasts();
		imageTrust.loaded = false;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		vi.unstubAllGlobals();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	function trustedSender(sender: string) {
		return { sender, createdAt: '2026-07-01T00:00:00Z' };
	}

	it('retries a failed trusted-senders read in place without losing other edits', async () => {
		let trustedReads = 0;
		const putBodies: Array<{ url: string; body: unknown }> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/settings/trusted-senders')) {
					trustedReads += 1;
					if (trustedReads === 1) return jsonResponse({ error: 'temporary' }, false);
					return jsonResponse({ senders: [trustedSender('alice@example.test')] });
				}
				if (url.includes('/api/user/notification-preferences')) {
					if (method === 'PUT') {
						putBodies.push({ url, body: JSON.parse(String(init?.body)) });
						return jsonResponse({ status: 'ok' });
					}
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					if (method === 'PUT') {
						putBodies.push({ url, body: JSON.parse(String(init?.body)) });
						return jsonResponse({ status: 'ok' });
					}
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);

		render(PrivacyPage);
		expect(
			await screen.findByText('Could not load your trusted senders. Refresh to try again.')
		).toBeInTheDocument();
		expect(imageTrust.loaded).toBe(false);

		// Make unrelated edits while the trusted list is still in its failed state.
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings',
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() =>
			expect(putBodies.some((p) => p.url.includes('/api/settings/external-sender'))).toBe(true)
		);
		const receipts = (await screen.findByLabelText('Read receipts')) as HTMLSelectElement;
		await waitFor(() => expect(receipts).toBeEnabled());
		await fireEvent.change(receipts, { target: { value: 'always' } });
		await waitFor(() =>
			expect(putBodies.some((p) => p.url.includes('/api/user/notification-preferences'))).toBe(
				true
			)
		);
		expect(toggle).not.toBeChecked();
		expect(receipts).toHaveValue('always');

		await fireEvent.click(screen.getByTestId('trust-retry'));
		await waitFor(() => expect(trustedReads).toBe(2));
		expect(await screen.findByText('alice@example.test')).toBeInTheDocument();
		await waitFor(() => expect(document.querySelector('.sj-trusted-body')).toHaveFocus());
		expect(
			screen.getByRole('button', { name: 'Remove alice@example.test' })
		).toBeInTheDocument();
		expect(
			screen.queryByText('Could not load your trusted senders. Refresh to try again.')
		).toBeNull();

		// The retry only reloads the trusted list: other edits and their single saves stay intact.
		expect(toggle).not.toBeChecked();
		expect(receipts).toHaveValue('always');
		expect(putBodies.filter((p) => p.url.includes('/api/settings/external-sender'))).toHaveLength(
			1
		);
		expect(
			putBodies.filter((p) => p.url.includes('/api/user/notification-preferences'))
		).toHaveLength(1);
	});

	it('keeps the retry action available when the trusted-senders read fails again', async () => {
		let trustedReads = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = input instanceof Request ? input.url : String(input);
				if (url.includes('/api/settings/trusted-senders')) {
					trustedReads += 1;
					if (trustedReads <= 2) return jsonResponse({ error: 'still failing' }, false);
					return jsonResponse({ senders: [trustedSender('bob@example.test')] });
				}
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${url}`);
			})
		);

		render(PrivacyPage);
		await screen.findByText('Could not load your trusted senders. Refresh to try again.');
		expect(screen.getByTestId('trust-retry')).toHaveAttribute('id', 'trust-retry');
		await fireEvent.click(screen.getByTestId('trust-retry'));
		await waitFor(() => expect(trustedReads).toBe(2));
		await waitFor(() => expect(screen.getByTestId('trust-retry')).toBeEnabled());
		await waitFor(() => expect(document.getElementById('trust-retry')).toHaveFocus());
		expect(
			screen.getByText('Could not load your trusted senders. Refresh to try again.')
		).toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('trust-retry'));
		expect(await screen.findByText('bob@example.test')).toBeInTheDocument();
		await waitFor(() => expect(document.querySelector('.sj-trusted-body')).toHaveFocus());
		expect(trustedReads).toBe(3);
	});
});

describe('Privacy external-label failure recovery', () => {
	beforeEach(() => {
		clearToasts();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		vi.unstubAllGlobals();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	const prefsRow = {
		push_enabled: true,
		push_sound: 'default',
		stop_push_when_desktop_online: false,
		dnd_start: null,
		dnd_end: null,
		dnd_days: 127,
		mail_notifications: 'all',
		calendar_reminders: true,
		task_reminders: true,
		read_receipt_policy: 'ask'
	};

	function stubExternalFetch(responses: Array<{ body: unknown; ok?: boolean }>) {
		let externalReads = 0;
		const puts: Array<{ url: string; body: unknown }> = [];
		const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = input instanceof Request ? input.url : String(input);
			const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
			if (url.includes('/api/user/notification-preferences')) {
				if (method === 'PUT') {
					puts.push({ url, body: JSON.parse(String(init?.body)) });
					return jsonResponse({ status: 'ok' });
				}
				return jsonResponse({ preferences: [prefsRow] });
			}
			if (url.includes('/api/settings/external-sender')) {
				if (method === 'PUT') {
					puts.push({ url, body: JSON.parse(String(init?.body)) });
					return jsonResponse({ status: 'ok' });
				}
				externalReads += 1;
				const next = responses[Math.min(externalReads - 1, responses.length - 1)];
				return jsonResponse(next.body, next.ok ?? true);
			}
			if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
			throw new Error(`Unstubbed fetch: ${method} ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		return { fetchMock, puts, externalReads: () => externalReads };
	}

	it('retries a failed external-label read without losing the verified receipt draft', async () => {
		const stub = stubExternalFetch([
			{ body: { error: 'temporary' }, ok: false },
			{ body: { error: 'still temporary' }, ok: false },
			{ body: { userEnabled: false, globalEnabled: true } }
		]);
		render(PrivacyPage);

		expect(
			await screen.findByText(
				'Could not load your External label preference. Refresh to try again.'
			)
		).toBeInTheDocument();
		const toggle = screen.getByRole('switch', {
			name: 'Show External labels and warnings'
		});
		expect(toggle).toBeDisabled();
		const receipts = (await screen.findByLabelText('Read receipts')) as HTMLSelectElement;
		await waitFor(() => expect(receipts).toBeEnabled());
		await fireEvent.change(receipts, { target: { value: 'always' } });
		await waitFor(() =>
			expect(stub.puts.some((put) => put.url.includes('/api/user/notification-preferences'))).toBe(
				true
			)
		);
		expect(receipts).toHaveValue('always');

		await fireEvent.click(screen.getByTestId('external-labels-retry'));
		await waitFor(() => expect(stub.externalReads()).toBe(2));
		await waitFor(() =>
			expect(screen.getByTestId('external-labels-retry')).not.toBeDisabled()
		);
		expect(toggle).toBeDisabled();
		expect(screen.getByTestId('external-labels-retry')).toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('external-labels-retry'));
		await waitFor(() => expect(stub.externalReads()).toBe(3));
		await waitFor(() => expect(toggle).toBeEnabled());
		expect(toggle).not.toBeChecked();
		expect(receipts).toHaveValue('always');
		expect(
			stub.puts.filter((put) => put.url.includes('/api/user/notification-preferences'))
		).toHaveLength(1);
		expect(stub.puts.filter((put) => put.url.includes('/api/settings/external-sender'))).toHaveLength(
			0
		);
	});

	it.each([
		{ label: 'empty object', data: {} },
		{ label: 'wrongly typed flag', data: { userEnabled: 'false' } },
		{ label: 'null payload', data: null }
	])('treats a $label as an external-label load failure and recovers through retry', async ({ data }) => {
		const stub = stubExternalFetch([
			{ body: data },
			{ body: { userEnabled: false, globalEnabled: true } }
		]);
		render(PrivacyPage);
		expect(
			await screen.findByText(
				'Could not load your External label preference. Refresh to try again.'
			)
		).toBeInTheDocument();
		const toggle = screen.getByRole('switch', {
			name: 'Show External labels and warnings'
		});
		expect(toggle).toBeDisabled();

		await fireEvent.click(screen.getByTestId('external-labels-retry'));
		await waitFor(() => expect(stub.externalReads()).toBe(2));
		await waitFor(() => expect(toggle).toBeEnabled());
		expect(toggle).not.toBeChecked();
	});
});

describe('Privacy bootstrap and trusted-sender cleanup', () => {
	beforeEach(() => {
		clearToasts();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		vi.unstubAllGlobals();
		imageTrust.loaded = true;
		imageTrust.senders = [];
		jmapSession.set(null);
	});

	function trustedRow(sender: string) {
		return { sender, createdAt: '2026-07-01T00:00:00Z' };
	}

	it('surfaces trusted-senders retry instead of an endless spinner when the bootstrap probe is unproven', async () => {
		imageTrust.loaded = false;
		const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
			const url = input instanceof Request ? input.url : String(input);
			if (url.includes('/.well-known/jmap')) return jsonResponse({ error: 'unauthorized' }, false);
			throw new Error(`protected read must not run without a proven session: ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		render(PrivacyPage);

		expect(
			await screen.findByText('Could not load your trusted senders. Refresh to try again.')
		).toBeInTheDocument();
		expect(screen.getByTestId('trust-retry')).toHaveAttribute('id', 'trust-retry');
		expect(screen.getByTestId('trust-retry')).toBeInTheDocument();
		expect(
			fetchMock.mock.calls.some((call) => String(call[0]).includes('/api/settings/trusted-senders'))
		).toBe(false);

		// Retrying without a proven session must stay fail-closed: it may not
		// fall through to the protected trusted-senders GET.
		await fireEvent.click(screen.getByTestId('trust-retry'));
		await Promise.resolve();
		expect(
			fetchMock.mock.calls.some((call) => String(call[0]).includes('/api/settings/trusted-senders'))
		).toBe(false);
		expect(screen.getByTestId('trust-retry')).toBeInTheDocument();
	});

	it('serializes trusted-sender removal and moves focus to the next remaining remove action', async () => {
		imageTrust.loaded = true;
		imageTrust.senders = [trustedRow('alice@example.test'), trustedRow('bob@example.test')];
		const deletePending = Promise.withResolvers<Response>();
		const deletes: string[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/api/settings/trusted-senders') && method === 'DELETE') {
					deletes.push(url);
					if (url.includes('alice%40example.test')) return deletePending.promise;
					return jsonResponse({ status: 'ok' });
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await screen.findByText('alice@example.test');
		const removeAlice = screen.getByRole('button', { name: 'Remove alice@example.test' });
		const removeBob = screen.getByRole('button', { name: 'Remove bob@example.test' });
		await fireEvent.click(removeAlice);
		await waitFor(() => expect(deletes).toHaveLength(1));
		expect(removeBob).toBeDisabled();
		await fireEvent.click(removeBob);
		expect(deletes).toHaveLength(1);

		deletePending.resolve(jsonResponse({ status: 'ok' }));
		await waitFor(() => expect(screen.queryByText('alice@example.test')).toBeNull());
		const nextRemove = screen.getByRole('button', { name: 'Remove bob@example.test' });
		await waitFor(() => expect(nextRemove).toHaveFocus());
	});

	it('restores a failed trusted-sender removal, shows the error, and retries in place', async () => {
		imageTrust.loaded = true;
		imageTrust.senders = [trustedRow('alice@example.test')];
		let attempts = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/api/settings/trusted-senders') && method === 'DELETE') {
					attempts += 1;
					if (attempts === 1) {
						return {
							ok: false,
							status: 400,
							json: async () => ({}),
							text: async () => '{}'
						} as Response;
					}
					return jsonResponse({ status: 'ok' });
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await screen.findByText('alice@example.test');
		await fireEvent.click(screen.getByRole('button', { name: 'Remove alice@example.test' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Request failed (400)');
		expect(screen.getByText('alice@example.test')).toBeInTheDocument();
		const remove = screen.getByRole('button', { name: 'Remove alice@example.test' });
		expect(remove).toBeEnabled();
		await waitFor(() => expect(remove).toHaveFocus());

		await fireEvent.click(remove);
		await waitFor(() => expect(screen.queryByText('alice@example.test')).toBeNull());
		expect(attempts).toBe(2);
	});

	it('aborts an in-flight external-label save on unmount without a stale toast or error', async () => {
		const pending = Promise.withResolvers<Response>();
		let putSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					if (method === 'PUT') {
						putSignal = init?.signal;
						return pending.promise;
					}
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		const { unmount } = render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() => expect(putSignal).toBeTruthy());
		unmount();
		expect(putSignal?.aborted).toBe(true);
		pending.resolve(jsonResponse({ status: 'ok' }));
		await Promise.resolve();
		await Promise.resolve();
		expect(toasts.some((toast) => toast.message === 'Saved')).toBe(false);
	});

	it('does not toast after unmount during the post-save session refresh', async () => {
		let jmapCalls = 0;
		const refresh = Promise.withResolvers<Response>();
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					if (method === 'PUT') return jsonResponse({ status: 'ok' });
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/.well-known/jmap')) {
					jmapCalls += 1;
					if (jmapCalls >= 2) return refresh.promise;
					return jsonResponse({ capabilities: {} });
				}
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		const { unmount } = render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() => expect(jmapCalls).toBe(2));
		unmount();
		refresh.resolve(jsonResponse({ capabilities: {} }));
		await Promise.resolve();
		await Promise.resolve();
		expect(toasts.some((toast) => toast.message === 'Saved')).toBe(false);
	});

	it('aborts an in-flight trusted-sender removal on unmount without a stale toast', async () => {
		imageTrust.loaded = true;
		imageTrust.senders = [trustedRow('alice@example.test')];
		const pending = Promise.withResolvers<Response>();
		let deleteSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/api/settings/trusted-senders') && method === 'DELETE') {
					deleteSignal = init?.signal;
					return pending.promise;
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		const { unmount } = render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await screen.findByText('alice@example.test');
		await fireEvent.click(screen.getByRole('button', { name: 'Remove alice@example.test' }));
		await waitFor(() => expect(deleteSignal).toBeTruthy());
		unmount();
		expect(deleteSignal?.aborted).toBe(true);
		pending.resolve(jsonResponse({ status: 'ok' }));
		await Promise.resolve();
		await Promise.resolve();
		expect(
			toasts.some((toast) => toast.message === 'Sender removed. Images from them are blocked again.')
		).toBe(false);
	});

	it('ignores a trusted-sender removal failure after unmount', async () => {
		imageTrust.loaded = true;
		imageTrust.senders = [trustedRow('alice@example.test')];
		const pending = Promise.withResolvers<Response>();
		let deleteSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = input instanceof Request ? input.url : String(input);
				const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
				if (url.includes('/api/user/notification-preferences')) {
					return jsonResponse({ preferences: [] });
				}
				if (url.includes('/api/settings/external-sender')) {
					return jsonResponse({ userEnabled: true, globalEnabled: true });
				}
				if (url.includes('/api/settings/trusted-senders') && method === 'DELETE') {
					deleteSignal = init?.signal;
					return pending.promise;
				}
				if (url.includes('/.well-known/jmap')) return jsonResponse({ capabilities: {} });
				throw new Error(`Unstubbed fetch: ${method} ${url}`);
			})
		);
		const { unmount } = render(PrivacyPage);
		const toggle = await screen.findByRole('switch', {
			name: 'Show External labels and warnings'
		});
		await waitFor(() => expect(toggle).toBeEnabled());
		await screen.findByText('alice@example.test');
		await fireEvent.click(screen.getByRole('button', { name: 'Remove alice@example.test' }));
		await waitFor(() => expect(deleteSignal).toBeTruthy());
		unmount();
		expect(deleteSignal?.aborted).toBe(true);
		pending.resolve(jsonResponse({ error: 'failed' }, false));
		await Promise.resolve();
		await Promise.resolve();
		await waitFor(() => {
			expect(imageTrust.senders.map((row) => row.sender)).toEqual([]);
			expect(imageTrust.loaded).toBe(false);
		});
		expect(toasts.some((toast) => toast.message.startsWith('Sender removed'))).toBe(false);
	});
});
