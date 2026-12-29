import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
	countPendingApprovals,
	scheduleIdle,
	scheduleRailBadgeHydration,
} from './railBadges';
import type { ApprovalRequest } from '$lib/types/approvals';

function makeApproval(overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
	return {
		id: 1,
		consumerType: 'mail.external_send',
		requesterEmail: 'bob@example.com',
		subject: 'External mail request',
		status: 'pending',
		approverKind: 'user',
		approverRef: 1,
		createdAt: '2026-12-01T00:00:00Z',
		expiresAt: '2026-12-10T00:00:00Z',
		...overrides,
	};
}

describe('countPendingApprovals', () => {
	it('excludes requests initiated by the signed-in user', () => {
		const items = [
			makeApproval({ id: 1, requesterEmail: 'alice@example.com' }),
			makeApproval({ id: 2, requesterEmail: 'bob@example.com' }),
			makeApproval({ id: 3, requesterEmail: undefined }),
		];
		expect(countPendingApprovals(items, 'alice@example.com')).toBe(2);
	});

	it('excludes numeric ID and normalized email self matches while keeping eligible external senders', () => {
		const items: ApprovalRequest[] = [
			makeApproval({ id: 1, requesterUserId: 42, requesterEmail: undefined }),
			makeApproval({ id: 2, requesterUserId: undefined, requesterEmail: ' Operator@Example.TEST ' }),
			makeApproval({ id: 3, requesterUserId: undefined, requesterEmail: undefined }),
			makeApproval({ id: 4, requesterUserId: 7, requesterEmail: 'other@example.test' }),
			makeApproval({ id: 5, consumerType: 'mail.group_moderation', requesterUserId: undefined, requesterEmail: undefined }),
			makeApproval({ id: 6, requesterUserId: 42, requesterEmail: 'other@example.test' }),
			makeApproval({ id: 7, requesterUserId: 7, requesterEmail: 'operator@example.test' }),
		];
		expect(countPendingApprovals(items, 'operator@example.test', 42)).toBe(3);
	});

	it('counts only approvals with positive safe integer IDs', () => {
		const invalid = [0, -1, 0.2, Number.NaN, Number.MAX_SAFE_INTEGER + 1].map((id) => makeApproval({ id }));
		expect(countPendingApprovals(invalid, '', 42)).toBe(0);
		expect(countPendingApprovals([...invalid, makeApproval({ id: 18 })], '', 42)).toBe(1);
	});

	it('does not treat missing requester identity values as an identity match', () => {
		const items = [
			makeApproval({ id: 1, requesterUserId: undefined, requesterEmail: undefined }),
			makeApproval({ id: 2, requesterUserId: undefined, requesterEmail: '' }),
		];
		expect(countPendingApprovals(items, '', undefined)).toBe(2);
	});
});

describe('scheduleIdle', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	it('uses requestIdleCallback when available and cancels with cancelIdleCallback', () => {
		const cancelIdle = vi.fn();
		const reqIdle = vi.fn().mockReturnValue(42);
		vi.stubGlobal('requestIdleCallback', reqIdle);
		vi.stubGlobal('cancelIdleCallback', cancelIdle);

		const cb = vi.fn();
		const cancel = scheduleIdle(cb);
		expect(reqIdle).toHaveBeenCalledTimes(1);
		expect(cb).not.toHaveBeenCalled();

		const scheduledFn = reqIdle.mock.calls[0][0] as () => void;
		scheduledFn();
		expect(cb).toHaveBeenCalledTimes(1);

		cancel();
		cancel();
		expect(cancelIdle).toHaveBeenCalledExactlyOnceWith(42);
	});

	it('suppresses a cancelled idle callback even without native cancellation', () => {
		const requestIdle = vi.fn().mockReturnValue(42);
		vi.stubGlobal('requestIdleCallback', requestIdle);
		vi.stubGlobal('cancelIdleCallback', undefined);
		const work = vi.fn();
		const cancel = scheduleIdle(work);
		expect(requestIdle).toHaveBeenCalledTimes(1);
		const scheduled = requestIdle.mock.calls[0][0] as () => void;

		cancel();
		scheduled();
		expect(work).not.toHaveBeenCalled();
	});

	it('falls back to setTimeout when requestIdleCallback is unavailable and clears on cancel', () => {
		vi.useFakeTimers();
		vi.stubGlobal('requestIdleCallback', undefined);

		const cb = vi.fn();
		const cancel = scheduleIdle(cb, 150);
		expect(cb).not.toHaveBeenCalled();

		vi.advanceTimersByTime(149);
		expect(cb).not.toHaveBeenCalled();
		cancel();
		vi.advanceTimersByTime(50);
		expect(cb).not.toHaveBeenCalled();

		const cb2 = vi.fn();
		scheduleIdle(cb2, 150);
		vi.advanceTimersByTime(150);
		expect(cb2).toHaveBeenCalledTimes(1);
	});
});

describe('scheduleRailBadgeHydration', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		vi.stubGlobal('requestIdleCallback', undefined);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	it('does not schedule anything when neither approvals nor chat is enabled', () => {
		const fetchApprovals = vi.fn();
		const fetchChat = vi.fn();
		const cleanup = scheduleRailBadgeHydration({
			approvalsEnabled: false,
			chatEnabled: false,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchApprovals,
			fetchChat,
		});
		vi.runAllTimers();
		expect(fetchApprovals).not.toHaveBeenCalled();
		expect(fetchChat).not.toHaveBeenCalled();
		cleanup();
	});

	it('never probes approvals in guest mode even if approvalsEnabled is passed true', async () => {
		const fetchApprovals = vi.fn();
		const fetchChat = vi.fn().mockResolvedValue(undefined);
		scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: true,
			guestSession: true,
			userEmail: 'guest@partner.example',
			fetchApprovals,
			fetchChat,
		});
		await vi.runAllTimersAsync();
		expect(fetchApprovals).not.toHaveBeenCalled();
		expect(fetchChat).toHaveBeenCalledTimes(1);
	});

	it('counts only personal approvals the user can open from the rail', async () => {
		const onApprovalsCount = vi.fn();
		scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: false,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchApprovals: vi.fn().mockResolvedValue({
				pendingForMe: [makeApproval(), { ...makeApproval({ id: 2 }), consumerType: 'identity.transition' }],
				myRequests: [],
			}),
			onApprovalsCount,
		});
		await vi.runAllTimersAsync();
		expect(onApprovalsCount).toHaveBeenCalledExactlyOnceWith(1);
	});

	it('hydrates only enabled apps after idle and silently swallows errors', async () => {
		const onApprovalsCount = vi.fn();
		const fetchApprovals = vi.fn().mockRejectedValue(new Error('503 service unavailable'));
		const fetchChat = vi.fn().mockRejectedValue(new Error('network down'));

		scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: true,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchApprovals,
			fetchChat,
			onApprovalsCount,
		});

		expect(fetchApprovals).not.toHaveBeenCalled();
		expect(fetchChat).not.toHaveBeenCalled();

		await vi.runAllTimersAsync();
		expect(fetchApprovals).toHaveBeenCalledTimes(1);
		expect(fetchChat).toHaveBeenCalledTimes(1);
		expect(onApprovalsCount).not.toHaveBeenCalled();
	});

	it('continues with other badges when a probe throws before returning a promise', async () => {
		const fetchApprovals = vi.fn(() => {
			throw new Error('approvals unavailable');
		});
		const onApprovalsCount = vi.fn();
		const fetchChat = vi.fn().mockResolvedValue(undefined);
		const fetchAgentPending = vi.fn().mockResolvedValue(undefined);
		scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: true,
			agentPendingEnabled: true,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchApprovals,
			onApprovalsCount,
			fetchChat,
			fetchAgentPending,
		});

		await vi.runAllTimersAsync();
		expect(fetchApprovals).toHaveBeenCalledTimes(1);
		expect(onApprovalsCount).not.toHaveBeenCalled();
		expect(fetchChat).toHaveBeenCalledTimes(1);
		expect(fetchAgentPending).toHaveBeenCalledTimes(1);
	});

	it('stops before fetching or starting later badges if a start callback cleans up', async () => {
		const fetchApprovals = vi.fn();
		const onChatStarted = vi.fn();
		const fetchChat = vi.fn();
		const onApprovalsStarted = vi.fn();
		const cleanup = scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: true,
			guestSession: false,
			userEmail: 'alice@example.com',
			onApprovalsStarted,
			fetchApprovals,
			onChatStarted,
			fetchChat,
		});
		onApprovalsStarted.mockImplementation(cleanup);

		await vi.runAllTimersAsync();
		expect(onApprovalsStarted).toHaveBeenCalledTimes(1);
		expect(fetchApprovals).not.toHaveBeenCalled();
		expect(onChatStarted).not.toHaveBeenCalled();
		expect(fetchChat).not.toHaveBeenCalled();
	});

	it('cancels pending idle schedule and aborts in-flight probes on cleanup', async () => {
		let capturedSignal: AbortSignal | undefined;
		let resolveApprovals!: (value: { pendingForMe: ApprovalRequest[]; myRequests: ApprovalRequest[] }) => void;
		const fetchApprovals = vi.fn((signal: AbortSignal) => {
			capturedSignal = signal;
			return new Promise<{ pendingForMe: ApprovalRequest[]; myRequests: ApprovalRequest[] }>((resolve) => {
				resolveApprovals = resolve;
			});
		});
		const onApprovalsCount = vi.fn();

		const cleanup = scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: false,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchApprovals,
			onApprovalsCount,
		});

		await vi.advanceTimersByTimeAsync(200);
		expect(fetchApprovals).toHaveBeenCalledTimes(1);
		expect(capturedSignal?.aborted).toBe(false);

		cleanup();
		expect(capturedSignal?.aborted).toBe(true);

		resolveApprovals({
			pendingForMe: [makeApproval({ id: 9, requesterEmail: 'bob@example.com' })],
			myRequests: [],
		});
		await Promise.resolve();
		expect(onApprovalsCount).not.toHaveBeenCalled();
	});

	it('probes agentPending only for non-guest sessions when agentPendingEnabled is true', async () => {
		const fetchAgentPending = vi.fn().mockResolvedValue(undefined);
		scheduleRailBadgeHydration({
			approvalsEnabled: false,
			chatEnabled: false,
			agentPendingEnabled: true,
			guestSession: true,
			userEmail: 'guest@partner.example',
			fetchAgentPending,
		});
		await vi.runAllTimersAsync();
		expect(fetchAgentPending).not.toHaveBeenCalled();

		scheduleRailBadgeHydration({
			approvalsEnabled: false,
			chatEnabled: false,
			agentPendingEnabled: false,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchAgentPending,
		});
		await vi.runAllTimersAsync();
		expect(fetchAgentPending).not.toHaveBeenCalled();

		scheduleRailBadgeHydration({
			approvalsEnabled: false,
			chatEnabled: false,
			agentPendingEnabled: true,
			guestSession: false,
			userEmail: 'alice@example.com',
			fetchAgentPending,
		});
		await vi.runAllTimersAsync();
		expect(fetchAgentPending).toHaveBeenCalledTimes(1);
	});

	it('filters self by ID or normalized email and keeps external senders and group moderation', async () => {
		const onApprovalsCount = vi.fn();
		scheduleRailBadgeHydration({
			approvalsEnabled: true,
			chatEnabled: false,
			guestSession: false,
			userEmail: 'operator@example.test',
			userId: 42,
			fetchApprovals: vi.fn().mockResolvedValue({
				pendingForMe: [
					makeApproval({ id: 1, requesterUserId: 42, requesterEmail: undefined }),
					makeApproval({ id: 2, requesterUserId: undefined, requesterEmail: ' Operator@Example.TEST ' }),
					makeApproval({ id: 3, requesterUserId: undefined, requesterEmail: undefined }),
					makeApproval({ id: 4, requesterUserId: 7, requesterEmail: 'other@example.test' }),
					makeApproval({ id: 5, consumerType: 'mail.group_moderation', requesterUserId: undefined, requesterEmail: undefined }),
					{ ...makeApproval({ id: 6, requesterUserId: undefined, requesterEmail: undefined }), consumerType: 'identity.transition' },
				],
				myRequests: [],
			}),
			onApprovalsCount,
		});
		await vi.runAllTimersAsync();
		expect(onApprovalsCount).toHaveBeenCalledExactlyOnceWith(3);
	});
});
