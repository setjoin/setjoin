import { get } from 'svelte/store';
import { touRemediation } from '$lib/stores/touRemediation';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, waitFor } from '@testing-library/svelte/svelte5';
import { page } from '$app/state';
import { authenticated, user, authInitializing, authResolution } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { approvalsCount } from '$lib/stores/approvals.svelte';
import { chatStore } from '$lib/chat/store.svelte';
import { clearToasts, toasts } from '$lib/components/ui/toasts.svelte';
import { setLocale } from '$lib/i18n';
import Layout from './+layout.svelte';

const mockPage = page as { url: { pathname: string; searchParams: URLSearchParams; hash: string } };

function makeSession(apps: Record<string, boolean>, isGuest = false) {
	return {
		apiUrl: '/jmap',
		downloadUrl: '/blobs/{blobId}',
		uploadUrl: '/upload',
		eventSourceUrl: '/events',
		state: 's1',
		accounts: {},
		primaryAccounts: {},
		username: 'alice@test.local',
		capabilities: {},
		isGuest,
		effectiveCapabilities: {
			apps,
			features: { assist: false, bundles: false },
		},
	} as never;
}

describe('Layout lazy rail badge hydration (#700)', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		vi.stubGlobal('requestIdleCallback', undefined);
		clearToasts();
		setLocale('en');
		mockPage.url.pathname = '/inbox';
		mockPage.url.searchParams = new URLSearchParams();
		mockPage.url.hash = '';
		approvalsCount.reset();
		chatStore.reset();
		jmapSession.set(null);
		sessionResolved.set(false);
		authenticated.set(false);
		user.set(null);
		authInitializing.set(false);
		authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });
	});

	afterEach(() => {
		touRemediation.set({ pending: false });
		vi.unstubAllGlobals();
		vi.useRealTimers();
		clearToasts();
		approvalsCount.reset();
		chatStore.reset();
	});

	it('hydrates Approvals and Chat rail badges after idle when enabled', async () => {
		const mockFetch = vi.fn(async (input: string) => {
			if (input === '/api/me/approvals') {
				return new Response(
					JSON.stringify({
						pendingForMe: [
							{ id: 1, consumerType: 'mail.external_send', requesterEmail: 'bob@test.local', status: 'pending' },
							{ id: 2, consumerType: 'guest.invite', requesterEmail: 'alice@test.local', status: 'pending' },
							{ id: 3, consumerType: 'drive.access', requesterEmail: 'carol@test.local', status: 'pending' },
							{ id: 4, consumerType: 'system_upgrade', status: 'pending' },
						],
						myRequests: [],
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				);
			}
			if (input === '/api/chat/conversations') {
				return new Response(
					JSON.stringify({
						conversations: [
							{ channelId: 1, unreadCount: 4, notifLevel: 'all', hasMention: false },
							{ channelId: 2, unreadCount: 9, notifLevel: 'none', hasMention: false },
							{ channelId: 3, unreadCount: 2, notifLevel: 'mentions', hasMention: true },
						],
						attachmentsEnabled: true,
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				);
			}
			return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: true }));
		sessionResolved.set(true);

		const { container } = render(Layout);

		// Not fetched eagerly during synchronous initial render
		expect(mockFetch.mock.calls.filter(([u]) => u === '/api/me/approvals' || u === '/api/chat/conversations')).toHaveLength(0);

		await vi.advanceTimersByTimeAsync(250);

		await waitFor(() => {
			const badges = Array.from(container.querySelectorAll('.sj-rail-badge')).map((el) => el.textContent?.trim());
			expect(badges).toContain('2');
			expect(badges).toContain('6');
		});
	});

	it('makes zero probe requests when approvals and chat are disabled for the tenant', async () => {
		const mockFetch = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: false, chat: false }));
		sessionResolved.set(true);

		render(Layout);
		await vi.advanceTimersByTimeAsync(500);

		const probed = mockFetch.mock.calls.filter(
			([u]) => u === '/api/me/approvals' || u === '/api/chat/conversations'
		);
		expect(probed).toHaveLength(0);
	});

	it('makes zero approvals requests in Guest mode and zero chat requests if chat is disabled for guest', async () => {
		const mockFetch = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
		vi.stubGlobal('fetch', mockFetch);

		const guestUser = { email: 'pat@partner.example', isAdmin: false, hasMailbox: false, accountType: 'guest' as const };
		authenticated.set(true);
		user.set(guestUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: guestUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: false, meet: true }, true));
		sessionResolved.set(true);
		mockPage.url.pathname = '/meet';

		render(Layout);
		await vi.advanceTimersByTimeAsync(500);

		const probed = mockFetch.mock.calls.filter(
			([u]) => u === '/api/me/approvals' || u === '/api/chat/conversations'
		);
		expect(probed).toHaveLength(0);
	});

	it('silently swallows background probe failures without toasts or redirects', async () => {
		const mockFetch = vi.fn(async (input: string) => {
			if (input === '/api/me/approvals') {
				return new Response('unavailable', { status: 503 });
			}
			if (input === '/api/chat/conversations') {
				throw new Error('network error');
			}
			return new Response('{}', { status: 200 });
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: true }));
		sessionResolved.set(true);

		const { container } = render(Layout);
		await vi.advanceTimersByTimeAsync(250);

		expect(toasts).toHaveLength(0);
		expect(container.querySelector('.sj-rail-badge')).toBeNull();
	});

	it('cancels scheduled idle hydration on unmount', async () => {
		const mockFetch = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'alice@test.local', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: true }));
		sessionResolved.set(true);

		const { unmount } = render(Layout);
		unmount();
		await vi.advanceTimersByTimeAsync(500);

		const probed = mockFetch.mock.calls.filter(
			([u]) => u === '/api/me/approvals' || u === '/api/chat/conversations'
		);
		expect(probed).toHaveLength(0);
	});

	it('filters self by requesterUserId or normalized email for the idle approvals badge', async () => {
		const mockFetch = vi.fn(async (input: string) => {
			if (input === '/api/me/approvals') {
				return new Response(
					JSON.stringify({
						pendingForMe: [
							{ id: 11, consumerType: 'mail.external_send', requesterUserId: 42, status: 'pending' },
							{ id: 12, consumerType: 'mail.external_send', requesterEmail: ' Operator@Example.TEST ', status: 'pending' },
							{ id: 13, consumerType: 'mail.external_send', status: 'pending' },
							{ id: 14, consumerType: 'mail.external_send', requesterUserId: 7, requesterEmail: 'other@example.test', status: 'pending' },
							{ id: 15, consumerType: 'mail.group_moderation', status: 'pending' },
							{ id: 16, consumerType: 'system_upgrade', status: 'pending' },
						],
						myRequests: [],
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				);
			}
			return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'operator@example.test', userId: 42, isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: false }));
		sessionResolved.set(true);

		const { container } = render(Layout);

		expect(mockFetch.mock.calls.filter(([u]) => u === '/api/me/approvals')).toHaveLength(0);

		await vi.advanceTimersByTimeAsync(250);

		await waitFor(() => {
			expect(approvalsCount.count).toBe(3);
			const badges = Array.from(container.querySelectorAll('.sj-rail-badge')).map((el) => el.textContent?.trim());
			expect(badges).toContain('3');
		});
	});

	it('counts only approvals with valid request IDs for the idle approvals badge', async () => {
		const mockFetch = vi.fn(async (input: string) => {
			if (input === '/api/me/approvals') {
				return new Response(
					JSON.stringify({
						pendingForMe: [
							{ id: 31, consumerType: 'mail.external_send', status: 'pending' },
							{ id: 0, consumerType: 'mail.external_send', status: 'pending' },
							{ id: -1, consumerType: 'mail.external_send', status: 'pending' },
							{ id: 1.5, consumerType: 'mail.external_send', status: 'pending' },
							{ id: 9007199254740992, consumerType: 'mail.external_send', status: 'pending' },
							{ id: '32', consumerType: 'mail.external_send', status: 'pending' },
						],
						myRequests: [],
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				);
			}
			return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'sample@example.test', isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: false }));
		sessionResolved.set(true);

		const { container } = render(Layout);
		await vi.advanceTimersByTimeAsync(250);

		await waitFor(() => {
			expect(approvalsCount.count).toBe(1);
			const badges = Array.from(container.querySelectorAll('.sj-rail-badge')).map((el) => el.textContent?.trim());
			expect(badges).toContain('1');
		});
	});
	it('keeps a newer queue publication over a delayed idle approvals read', async () => {
		let resolveApprovals!: (value: Response) => void;
		const delayed = new Promise<Response>((resolve) => {
			resolveApprovals = resolve;
		});
		const mockFetch = vi.fn((input: string) => {
			if (input === '/api/me/approvals') return delayed;
			return Promise.resolve(new Response('{}', { status: 200 }));
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'operator@example.test', userId: 42, isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: false }));
		sessionResolved.set(true);

		render(Layout);
		await vi.advanceTimersByTimeAsync(200);
		expect(mockFetch.mock.calls.filter(([u]) => u === '/api/me/approvals')).toHaveLength(1);

		approvalsCount.setForGeneration(approvalsCount.generation, 5);
		resolveApprovals(new Response(JSON.stringify({
			pendingForMe: [
				{ id: 21, consumerType: 'mail.external_send', status: 'pending' },
				{ id: 22, consumerType: 'mail.external_send', status: 'pending' },
			],
			myRequests: [],
		}), { status: 200, headers: { 'Content-Type': 'application/json' } }));
		await vi.advanceTimersByTimeAsync(0);

		expect(approvalsCount.count).toBe(5);
	});

	it.each([200, 403])('retires late %i replies from idle badge hydration after generation loss', async (status) => {
		let resolveApprovals!: (value: Response) => void;
		const delayed = new Promise<Response>((resolve) => {
			resolveApprovals = resolve;
		});
		const mockFetch = vi.fn((input: string) => {
			if (input === '/api/me/approvals') return delayed;
			return Promise.resolve(new Response('{}', { status: 200 }));
		});
		vi.stubGlobal('fetch', mockFetch);

		const nextUser = { email: 'sample@example.test', userId: 42, isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: false }));
		sessionResolved.set(true);

		const { container } = render(Layout);
		await vi.advanceTimersByTimeAsync(200);
		expect(mockFetch.mock.calls.filter(([u]) => u === '/api/me/approvals')).toHaveLength(1);

		approvalsCount.reset();
		expect(get(touRemediation).pending).toBe(false);
		resolveApprovals(status === 403
			? Response.json({ remediation: 'terms', remediation_tou_id: 37 }, { status: 403 })
			: new Response(JSON.stringify({
			pendingForMe: [
				{ id: 41, consumerType: 'mail.external_send', status: 'pending' },
				{ id: 42, consumerType: 'mail.external_send', status: 'pending' },
			],
			myRequests: [],
		}), { status: 200, headers: { 'Content-Type': 'application/json' } }));
		await vi.advanceTimersByTimeAsync(0);

		expect(approvalsCount.count).toBe(0);
		expect(container.querySelector('.sj-rail-badge')).toBeNull();
		expect(get(touRemediation).pending).toBe(false);
	});
	it('keeps the guest no-approvals-probe control when approvals and chat are enabled', async () => {
		const mockFetch = vi.fn(async (input: string) => {
			if (input === '/api/chat/conversations') {
				return new Response(
					JSON.stringify({ conversations: [], attachmentsEnabled: true }),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				);
			}
			return new Response('{}', { status: 200 });
		});
		vi.stubGlobal('fetch', mockFetch);

		const guestUser = { email: 'operator@example.test', userId: 42, isAdmin: false, hasMailbox: false, accountType: 'guest' as const };
		authenticated.set(true);
		user.set(guestUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: guestUser });
		jmapSession.set(makeSession({ mail: true, approvals: true, chat: true }, true));
		sessionResolved.set(true);
		mockPage.url.pathname = '/meet';

		render(Layout);
		await vi.advanceTimersByTimeAsync(500);

		const approvalsCalls = mockFetch.mock.calls.filter(([u]) => u === '/api/me/approvals');
		expect(approvalsCalls).toHaveLength(0);
	});
});
