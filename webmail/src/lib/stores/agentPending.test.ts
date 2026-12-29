import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SyncCoordinator } from '$lib/sync/core/coordinator';
import type { SyncWakeup, WakeupTransport } from '$lib/sync/core/types';
import { createAgentPendingSyncAdapter } from '$lib/sync/webmail/adapters/agentPending';
import { agentPendingStore } from './agentPending.svelte';

vi.mock('$lib/http', () => ({
	httpRequest: vi.fn(),
}));

import { httpRequest } from '$lib/http';

function makeAction(actionId: string, status = 'pending') {
	return {
		actionId,
		agentGrantId: '91000100-0000-4000-8000-00000000a001',
		grantName: 'Claude Mail Agent',
		grantRevoked: false,
		clientId: 'personal_token',
		toolName: 'mail_send',
		requiredScope: 'mail:act',
		summary: 'Send email',
		status,
		payload: {},
		payloadSha256: 'a'.repeat(64),
		expiresAt: '2026-12-04T06:00:00Z',
		createdAt: '2026-12-04T05:00:00Z',
		decidedAt: null,
		resultSummary: null,
		errorDetail: null,
		agentAccessEnabled: true,
	};
}

describe('agentPendingStore & SyncCoordinator adapter', () => {
	beforeEach(() => {
		agentPendingStore.reset();
		vi.mocked(httpRequest).mockReset();
	});

	afterEach(() => {
		agentPendingStore.reset();
		vi.restoreAllMocks();
	});

	it('refreshes pendingCount and actions from GET /api/v1/agent/actions and resets cleanly on 403 disabled', async () => {
		vi.mocked(httpRequest).mockResolvedValueOnce(
			new Response(
				JSON.stringify({
					actions: [makeAction('act-1'), makeAction('act-2')],
					pendingCount: 2,
				}),
				{ status: 200, headers: { 'content-type': 'application/json' } },
			),
		);

		await agentPendingStore.refresh();
		expect(agentPendingStore.pendingCount).toBe(2);
		expect(agentPendingStore.actions.map((a) => a.actionId)).toEqual(['act-1', 'act-2']);
		expect(agentPendingStore.disabled).toBe(false);

		vi.mocked(httpRequest).mockResolvedValueOnce(
			new Response(
				JSON.stringify({
					type: 'agent_access_disabled',
					status: 403,
					detail: 'Agent access is disabled',
				}),
				{ status: 403, headers: { 'content-type': 'application/problem+json' } },
			),
		);

		await agentPendingStore.refresh();
		expect(agentPendingStore.pendingCount).toBe(0);
		expect(agentPendingStore.actions).toEqual([]);
		expect(agentPendingStore.disabled).toBe(true);
	});

	it.each([
		{ actions: [null] },
		{ actions: [null], pendingCount: 2 },
		{ actions: [makeAction('')], pendingCount: 1 },
		{ actions: [], pendingCount: -1 },
	])('keeps the last confirmed actions and badge together on malformed refresh %#', async (invalid) => {
		const actions = [makeAction('current'), makeAction('done', 'executed')];
		vi.mocked(httpRequest)
			.mockResolvedValueOnce(Response.json({ actions }))
			.mockResolvedValueOnce(Response.json(invalid));
		await agentPendingStore.refresh();
		await agentPendingStore.refresh();
		expect(agentPendingStore.error).toMatch(/Invalid pending/);
		expect(agentPendingStore.actions).toEqual(actions);
		expect(agentPendingStore.pendingCount).toBe(1);
		expect(agentPendingStore.loading).toBe(false);
	});

	it('keeps access disabled when a previous badge refresh resolves after a 403', async () => {
		const badge = Promise.withResolvers<Response>();
		vi.mocked(httpRequest)
			.mockReturnValueOnce(badge.promise)
			.mockResolvedValueOnce(Response.json({
				type: 'agent_access_disabled', status: 403, detail: 'Agent access is disabled'
			}, { status: 403 }));

		const stale = agentPendingStore.refresh();
		await agentPendingStore.refresh({ limit: 1 });
		expect(agentPendingStore.disabled).toBe(true);
		badge.resolve(Response.json({ actions: [makeAction('stale')], pendingCount: 1 }));
		await stale;
		expect(agentPendingStore.disabled).toBe(true);
		expect(agentPendingStore.pendingCount).toBe(0);
		expect(agentPendingStore.actions).toEqual([]);
		expect(agentPendingStore.loading).toBe(false);
	});

	it('ignores an older failure while a newer refresh owns the loading state', async () => {
		const older = Promise.withResolvers<Response>();
		const newer = Promise.withResolvers<Response>();
		vi.mocked(httpRequest)
			.mockReturnValueOnce(older.promise)
			.mockReturnValueOnce(newer.promise);

		const first = agentPendingStore.refresh({ limit: 1 });
		const second = agentPendingStore.refresh();
		const cancelled = new AbortController();
		cancelled.abort();
		await agentPendingStore.refresh({ signal: cancelled.signal });
		expect(httpRequest).toHaveBeenCalledTimes(2);
		older.reject(new Error('obsolete request failed'));
		await first;
		expect(agentPendingStore.error).toBeNull();
		expect(agentPendingStore.loading).toBe(true);
		const shared = agentPendingStore.refresh();
		expect(httpRequest).toHaveBeenCalledTimes(2);
		newer.resolve(Response.json({ actions: [makeAction('current')], pendingCount: 1 }));
		await Promise.all([second, shared]);
		expect(agentPendingStore.loading).toBe(false);
		expect(agentPendingStore.actions.map((action) => action.actionId)).toEqual(['current']);
	});

	it('drops stale in-flight refresh results after reset() / auth teardown', async () => {
		let resolveFetch!: (res: Response) => void;
		vi.mocked(httpRequest).mockImplementationOnce(
			() =>
				new Promise<Response>((resolve) => {
					resolveFetch = resolve;
				}),
		);

		const inflight = agentPendingStore.refresh();
		agentPendingStore.reset();

		resolveFetch(
			new Response(JSON.stringify({ actions: [makeAction('stale-1')], pendingCount: 1 }), {
				status: 200,
				headers: { 'content-type': 'application/json' },
			}),
		);
		await inflight;

		expect(agentPendingStore.pendingCount).toBe(0);
		expect(agentPendingStore.actions).toEqual([]);
	});

	it('SyncCoordinator adapter refreshes ONLY on AgentPending wakeups and reconnects', async () => {
		let wakeupHandler: ((w: SyncWakeup) => void) | undefined;
		let reconnectHandler: (() => void) | undefined;

		const transport: WakeupTransport = {
			onWakeup(h) {
				wakeupHandler = h;
				return () => {};
			},
			onScopeRevoked() {
				return () => {};
			},
			onReconnect(h) {
				reconnectHandler = h;
				return () => {};
			},
			setAttachedScopes() {},
		};

		const refresh = vi.fn().mockResolvedValue(undefined);
		const coord = new SyncCoordinator({ transport });
		const unsub = coord.register(
			createAgentPendingSyncAdapter({
				debounceMs: 0,
				refresh,
			}),
		);

		// Unrelated Email wakeup must NOT trigger agent pending refresh.
		wakeupHandler?.({
			scopeKind: 'mailbox',
			scopeId: 'primary',
			seq: 0,
			dataTypes: ['Email'],
		});
		await coord.flush();
		expect(refresh).not.toHaveBeenCalled();

		// AgentPending wakeup triggers refresh.
		wakeupHandler?.({
			scopeKind: 'mailbox',
			scopeId: 'primary',
			seq: 0,
			dataTypes: ['AgentPending'],
		});
		await coord.flush();
		expect(refresh).toHaveBeenCalledTimes(1);

		// Reconnect triggers catch-up refresh.
		reconnectHandler?.();
		await coord.flush();
		expect(refresh).toHaveBeenCalledTimes(2);

		unsub();
		coord.dispose();
	});
});
