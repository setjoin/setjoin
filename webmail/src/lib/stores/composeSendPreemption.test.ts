import { SvelteMap } from 'svelte/reactivity';
import { expect, it, vi } from 'vitest';
import * as http from '$lib/http';
import { resetJmapAuthContext } from '$lib/jmap/client';
import { __handleRawMessage } from '$lib/jmap/websocket';
import { getSharedCriticalActivity, resetSharedCriticalActivityForTests } from '$lib/offline/criticalScope';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import * as ranking from '$lib/utils/contactRanking';
import { ComposeStore, SubmissionMarkerError } from './composeStore.svelte';

const scope = { kind: 'mailbox', id: '42' } as const;
const sender = 'sender@example.test';

// Keep both the offline-aware writer and the JMAP client on the real Send path.
function mailServer(outcome: 'success' | 'overQuota') {
	const submitted = Promise.withResolvers<void>();
	const response = Promise.withResolvers<void>();
	const submissions: unknown[] = [];
	const cleanup: string[][] = [];
	const activity: number[] = [];
	vi.spyOn(http, 'httpRequest').mockImplementation(async (path, options) => {
		activity.push(getSharedCriticalActivity().count());
		if (path === '/.well-known/jmap') {
			return Response.json({
				username: sender, accounts: { '42': { name: sender, isPersonal: true } },
				primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' },
			});
		}
		const { methodCalls } = JSON.parse(String(options?.body));
		if (path !== '/jmap' || methodCalls.length !== 1) throw new Error('Unexpected mail request');
		const [[method, args, id]] = methodCalls;
		const reply = (result: object) => Response.json({
			methodResponses: [[method, { accountId: '42', ...result }, id]],
		});
		if (method === 'Email/set' && args.create?.['email-1']) {
			return reply({ created: { 'email-1': { id: 'stage' } } });
		}
		if (method === 'Email/set' && args.destroy) {
			cleanup.push(args.destroy);
			return reply({ destroyed: args.destroy });
		}
		if (method !== 'EmailSubmission/set') throw new Error('Unexpected mail write');
		submissions.push(args.create);
		submitted.resolve();
		await response.promise;
		return outcome === 'success'
			? reply({ created: { 'sub-1': { id: 'sent', emailId: 'stage' } } })
			: reply({ notCreated: { 'sub-1': { type: 'overQuota', description: '' } } });
	});
	return { submitted: submitted.promise, settle: response.resolve, submissions, cleanup, activity };
}

// #772-18, ARCH-032. A send must interrupt optional I/O before the page deadline.
it.each(['success', 'overQuota'] as const)(
	'interactive send preempts the native mail page and releases it on settlement (%s)',
	async outcome => {
		vi.useFakeTimers();
		vi.stubGlobal('WebSocket', undefined);
		resetWebmailSyncRuntimeForTests();
		resetSharedCriticalActivityForTests();
		resetJmapAuthContext();
		const coordinator = getWebmailSyncCoordinator('member');
		const compose = new ComposeStore();
		const server = mailServer(outcome);
		const recordSend = vi.spyOn(ranking, 'recordSend').mockImplementation(() => {});
		const page = Promise.withResolvers<void>();
		const started = Promise.withResolvers<AbortSignal>();
		const rows = new SvelteMap<string, number>([['sentinel', 10]]);
		let checkpoint = 10;
		const steps: number[] = [];
		const commits: string[] = [];
		let send: ReturnType<ComposeStore['createAndSubmit']> | undefined;
		try {
			coordinator.register({
				scope, consumerId: 'native', lane: 'offline-native',
				async runDeltaStep(ctx) {
					const seq = ctx.wakeup?.seq ?? -1;
					steps.push(seq);
					const row = steps.length === 1 ? 'provisional' : 'replayed';
					if (row === 'provisional') {
						started.resolve(ctx.signal);
						// An uncancellable read can still deliver data after its abort.
						await page.promise;
					}
					ctx.fence.assertCommitAllowed();
					rows.set(row, seq);
					checkpoint = seq;
					commits.push(row);
					return { kind: 'complete', appliedSeq: seq };
				},
			});
			const start = Date.now();
			__handleRawMessage(JSON.stringify({
				'@type': 'SyncWakeup', event: { scopeKind: scope.kind, scopeId: scope.id, seq: 11 },
			}));
			const signal = await started.promise;
			expect(signal.aborted).toBe(false);

			compose.primaryId = scope.id;
			compose.mailboxes = [{ id: 'drafts', name: 'Drafts', role: 'drafts', accountId: scope.id }];
			compose.editingDraftId = 'prior';
			compose.fromEmail = sender;
			compose.to = 'recipient@example.test';
			compose.subject = 'Interactive send';
			send = compose.createAndSubmit(null, sender, 'now', 5);
			await Promise.race([server.submitted, send]);
			expect(signal.aborted).toBe(true);
			expect(Date.now()).toBe(start);
			expect(getSharedCriticalActivity().count()).toBe(1);
			expect(server.submissions).toEqual([{ 'sub-1': expect.objectContaining({ emailId: 'stage' }) }]);

			page.resolve();
			const foreground = vi.fn(async () => ({ kind: 'complete' as const }));
			coordinator.register({ scope, consumerId: 'inbox', lane: 'foreground', runDeltaStep: foreground });
			coordinator.trigger(scope, { consumerId: 'inbox' });
			await coordinator.flush();
			expect(foreground).toHaveBeenCalledTimes(1);
			expect([...rows]).toEqual([['sentinel', 10]]);
			expect(checkpoint).toBe(10);
			expect(commits).toEqual([]);
			expect(steps).toEqual([11]);
			expect(coordinator.getState('native', scope)).toMatchObject({ lastAppliedSeq: 0, deferredByCritical: true });

			server.settle();
			if (outcome === 'success') {
				await expect(send).resolves.toEqual({ emailId: 'stage', held: false });
				expect(compose.editingDraftId).toBeNull();
				expect(server.cleanup).toEqual([['prior']]);
				expect(recordSend).toHaveBeenCalledTimes(1);
			} else {
				await expect(send).rejects.toBeInstanceOf(SubmissionMarkerError);
				await expect(send).rejects.toMatchObject({ code: 'overQuota' });
				expect(compose.editingDraftId).toBe('prior');
				expect(server.cleanup).toEqual([['stage'], ['stage']]);
				expect(recordSend).not.toHaveBeenCalled();
			}
			await coordinator.flush();
			expect(server.submissions).toHaveLength(1);
			expect(compose.pendingDelivery).toBeNull();
			expect(compose.pendingStageId).toBeNull();
			// Discovery, staging, submission and every cleanup write share one scope.
			for (const count of server.activity) expect(count).toBe(1);
			expect(getSharedCriticalActivity().count()).toBe(0);
			expect(steps).toEqual([11, 11]);
			expect(commits).toEqual(['replayed']);
			expect([...rows]).toEqual([['sentinel', 10], ['replayed', 11]]);
			expect(checkpoint).toBe(11);
			expect(coordinator.getState('native', scope)?.lastAppliedSeq).toBe(11);
		} finally {
			page.resolve();
			server.settle();
			await Promise.allSettled([send]);
			compose.teardown();
			resetWebmailSyncRuntimeForTests();
			resetSharedCriticalActivityForTests();
			resetJmapAuthContext();
			vi.restoreAllMocks();
			vi.unstubAllGlobals();
			vi.useRealTimers();
		}
	},
);
