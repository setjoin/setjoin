import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { resetStores } from '$lib/test-utils';
import { impersonating, type AuthUser } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { authenticated, user, authInitializing, authResolution } from '$lib/stores/auth';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import ApprovalsPage from './approvals/+page.svelte';
import { t } from '$lib/i18n';
import { get } from 'svelte/store';
import { touRemediation } from '$lib/stores/touRemediation';
import { approvalsCount } from '$lib/stores/approvals.svelte';
import en from '$lib/i18n/en';
import de from '$lib/i18n/de';
import zh from '$lib/i18n/zh';

// Approval keys every locale must define
const APPROVAL_KEYS = [
	'app.approvals',
	'approvals.tab.pending',
	'approvals.tab.my_requests',
	'approvals.empty.pending_title',
	'approvals.empty.my_requests_title',
	'approvals.btn.approve',
	'approvals.btn.deny',
	'approvals.decision.approved',
	'approvals.decision.race',
	'approvals.status.pending',
	'approvals.status.approved',
];

const SELF_EMAIL = 'alice@test.local';

const PENDING_ROW = {
	id: 1,
	consumerType: 'rbac.jit_activation' as const,
	requesterUserId: 99,
	requesterName: 'Bob Smith',
	requesterEmail: 'bob@test.local',
	subject: 'Admin: Helpdesk role',
	payload: { role_name: 'Helpdesk', justification: 'Need to reset a password', duration_minutes: 60 },
	status: 'pending' as const,
	approverKind: 'user' as const,
	approverRef: 42,
	approverName: 'Alice',
	createdAt: new Date(Date.now() - 5 * 60_000).toISOString(),
	expiresAt: new Date(Date.now() + 4 * 3600_000).toISOString(),
};

// Self-row: requester is the current user — should be filtered in Pending tab
const SELF_ROW = {
	...PENDING_ROW,
	id: 2,
	requesterUserId: 1,
	requesterName: 'Alice',
	requesterEmail: SELF_EMAIL,
	subject: 'Self-request should not appear',
};

function mockFetch(opts: {
	pendingForMe?: (Omit<typeof PENDING_ROW, 'consumerType' | 'payload'> & { consumerType: string; payload?: Record<string, unknown> })[];
	myRequests?: typeof PENDING_ROW[];
	onDecision?: (url: string, init: RequestInit) => Promise<Response>;
	decideStatus?: string;
	decideError?: string;
} = {}) {
	const { pendingForMe = [PENDING_ROW], myRequests = [], decideStatus = 'applied', decideError } = opts;

	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input.toString();
		const method = init?.method?.toUpperCase() ?? 'GET';

		// Session
		if (url.includes('/.well-known/jmap') || url.includes('/jmap/session')) {
			return {
				ok: true, status: 200,
				json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: SELF_EMAIL, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: SELF_EMAIL } } }),
				text: async () => '',
			};
		}

		// GET /me/approvals
		if (url.includes('/me/approvals') && method === 'GET') {
			return { ok: true, status: 200, json: async () => ({ pendingForMe, myRequests }), text: async () => '' };
		}

		// POST /me/approvals/{id}/decide
		if (url.includes('/me/approvals/') && method === 'POST') {
			if (opts.onDecision) return opts.onDecision(url, init ?? {});
			if (decideError) {
				const code = decideError;
				return { ok: false, status: 409, json: async () => ({ code }), text: async () => code };
			}
			return { ok: true, status: 200, json: async () => ({ status: decideStatus }), text: async () => '' };
		}

		return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
	}));
}

type ApprovalsRenderOptions = { grant?: boolean };

function setApprovalsGrant(enabled: boolean) {
	jmapSession.update((session) => {
		if (!session?.effectiveCapabilities) return session;
		return {
			...session,
			effectiveCapabilities: {
				...session.effectiveCapabilities,
				apps: { ...(session.effectiveCapabilities.apps ?? {}), approvals: enabled },
			},
		};
	});
}

function setGuestSession(guest: boolean) {
	user.update((current) => current ? { ...current, accountType: guest ? 'guest' : 'member' } : current);
	jmapSession.update((session) => session ? { ...session, isGuest: guest } : session);
}

function establishApprovalsSession(grant: boolean, guest = false) {
	jmapSession.set({
		apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload',
		eventSourceUrl: '/events', state: 's1', accounts: {}, primaryAccounts: {},
		username: SELF_EMAIL, capabilities: {}, isGuest: guest,
		effectiveCapabilities: { apps: { mail: true, approvals: grant }, features: {} },
	});
	sessionResolved.set(true);
}

function renderApprovalsPage(overrides: Partial<AuthUser> = {}, { grant = true }: ApprovalsRenderOptions = {}) {
	const member: AuthUser = { email: SELF_EMAIL, hasMailbox: true, isAdmin: false, ...overrides };
	authenticated.set(true);
	user.set(member);
	authInitializing.set(false);
	establishApprovalsSession(grant, member.accountType === 'guest');
	return render(ApprovalsPage);
}

describe('Approvals App', () => {
	beforeEach(() => {
		resetStores();
		vi.useFakeTimers({ shouldAdvanceTime: false });
	});

	afterEach(() => {
		touRemediation.set({ pending: false });
		sessionResolved.set(false);
		impersonating.set(false);
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	it('renders pending rows after load', async () => {
		mockFetch();
		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText('Bob Smith')).toBeInTheDocument());
		expect(screen.getByText('Admin: Helpdesk role')).toBeInTheDocument();
	});

	// ARCH-042 §3 and #779 restrict this queue to personal governance.
	it('lists only supported governance requests, without a new-request form', async () => {
		const labels = [
			['rbac.jit_activation', 'JIT Activation'],
			['mail.external_send', 'External Mail'],
			['mail.group_moderation', 'Group Mail'],
			['guest.invite', 'Guest invitation'],
			['drive.access', 'Drive access'],
			['drive.share', 'Drive sharing'],
			['drive.export', 'Drive export'],
		];
		const consumers = [...labels.map(([type]) => type), 'hr.leave', 'hr.expense', 'identity.transition', 'mailbox.purge', 'system_upgrade'];
		mockFetch({
			pendingForMe: consumers.map((consumerType, id) => ({ ...PENDING_ROW, id: id + 1, consumerType, subject: consumerType })),
		});
		renderApprovalsPage();
		const options = await screen.findAllByRole('option');
		expect(screen.queryByRole('button', { name: 'New request' })).not.toBeInTheDocument();
		expect(options).toHaveLength(labels.length);
		for (const [index, [consumer, label]] of labels.entries()) {
			expect(options[index]).toHaveTextContent(consumer);
			expect(options[index]).toHaveTextContent(label);
		}
	});

	it('SoD self-row never appears in Pending tab', async () => {
		mockFetch({ pendingForMe: [PENDING_ROW, SELF_ROW] });
		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText('Bob Smith')).toBeInTheDocument());
		// The self-row subject must not be visible
		expect(screen.queryByText('Self-request should not appear')).toBeNull();
	});

	it('renders empty state "caught up" when Pending is empty', async () => {
		mockFetch({ pendingForMe: [] });
		renderApprovalsPage();
		await waitFor(() => {
			expect(screen.getByText(t('approvals.empty.pending_title'))).toBeInTheDocument();
		});
	});

	it('selecting a row shows the detail panel evidence', async () => {
		mockFetch();
		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText('Bob Smith')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Bob Smith'));
		await waitFor(() => {
			expect(screen.getByText('Helpdesk')).toBeInTheDocument(); // role name from payload
		});
	});

	it('Approve button disables on click and fires POST', async () => {
		let postCalled = false;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/me/approvals') && method === 'GET') {
				return { ok: true, status: 200, json: async () => ({ pendingForMe: [PENDING_ROW], myRequests: [] }), text: async () => '' };
			}
			if (url.includes('/me/approvals/') && method === 'POST') {
				postCalled = true;
				return new Promise(() => {}); // never resolves — keeps button disabled
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText('Bob Smith')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Bob Smith'));
		await waitFor(() => expect(screen.getByRole('button', { name: /Approve/ })).toBeInTheDocument());

		const approveBtn = screen.getByRole('button', { name: /Approve/ });
		await fireEvent.click(approveBtn);

		await waitFor(() => expect(postCalled).toBe(true));
		// Button should be disabled after click
		expect(approveBtn).toBeDisabled();
	});

	it('applies a delayed decision to the original row and preserves the next selection', async () => {
		vi.useRealTimers();
		let finish!: (value: Response) => void;
		const pending = new Promise<Response>((resolve) => { finish = resolve; });
		const onDecision = vi.fn(async (_url: string, _init: RequestInit) => pending);
		const next = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		mockFetch({ pendingForMe: [PENDING_ROW, next], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.click(screen.getByRole('button', { name: /^Approve:/ }));
		await waitFor(() => expect(onDecision).toHaveBeenCalledOnce());
		await fireEvent.click(screen.getByText(next.subject));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'For billing' } });
		finish(Response.json({ status: 'applied' }));
		await waitFor(() => expect(screen.queryByRole('option', { name: new RegExp(PENDING_ROW.subject) })).not.toBeInTheDocument());
		const receipt = await screen.findByRole('status');
		expect(receipt).toHaveTextContent(PENDING_ROW.subject);
		expect(receipt).toHaveTextContent('Request approved');
		expect(approvalsCount.count).toBe(1);
		const detail = screen.getByRole('button', { name: 'Approve: Review billing' }).closest('.ad-root');
		expect(detail).not.toBeNull();
		expect(within(detail as HTMLElement).queryByText(/Request approved/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Approve: Review billing' })).toBeEnabled();
		expect(screen.getByLabelText('Comment')).toHaveValue('For billing');
		expect(onDecision).toHaveBeenCalledOnce();
		expect(onDecision.mock.calls[0][0]).toMatch(/\/api\/me\/approvals\/1\/decide$/);
		expect(JSON.parse(String(onDecision.mock.calls[0][1].body))).toEqual({ decision: 'approve', comment: '' });
	});

	it.each([
		['mail.external_send', 'BZ005', 403, 'The current mail policy blocked this message.'],
		['mail.external_send', 'BZ107', 403, 'You are not authorized to decide this request'],
		['mail.group_moderation', '', 503, 'Delivery reference 0123456789abcdef0123456789abcdef'],
		['mail.external_send', '', 503, 'Delivery reference 0123456789abcdef0123456789abcdef'],
		['rbac.jit_activation', '', 503, 'Refresh the queue before trying again.'],
		['drive.export', '', 200, 'Refresh the queue before trying again.'],
	] as const)('displays only confirmed decisions and eligible mail receipts for %s %s (%s)', async (consumerType, code, status, message) => {
		vi.useRealTimers();
		const reference = '0123456789abcdef0123456789abcdef';
		const onDecision = vi.fn(async () => Response.json(
			{ status: 'denied', code, detail: 'Internal implementation detail' },
			{ status, headers: { 'x-operation-id': reference } },
		));
		mockFetch({ pendingForMe: [{ ...PENDING_ROW, consumerType }], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.click(screen.getByRole('button', { name: /^Approve:/ }));
		const error = await screen.findByRole('alert');
		expect(error).toHaveTextContent(message);
		if (!message.includes(reference)) expect(error).not.toHaveTextContent(reference);
		expect(error).not.toHaveTextContent('Internal implementation detail');
		expect(screen.queryByText('Request approved')).not.toBeInTheDocument();
		expect(screen.getByRole('option')).toHaveTextContent(PENDING_ROW.subject);
		expect(approvalsCount.count).toBe(1);
		expect(onDecision).toHaveBeenCalledOnce();
	});

	it('sends only narrowed Drive access with the exact string epoch', async () => {
		const requestedExpiresAt = new Date(Math.floor(Date.now() / 60_000) * 60_000 + 3_600_000).toISOString();
		const payload = {
			nodeId: '12', spaceId: '7', requestedCapabilities: ['preview', 'download'],
			requestedPropagation: 'subtree', requestedExpiresAt, requestedMaxUses: 10,
			reason: 'Audit evidence', emergency: false, expectedEpoch: '9007199254740993',
		};
		const onDecision = vi.fn(async (_url: string, _init: RequestInit) => Response.json({ status: 'applied' }));
		mockFetch({ pendingForMe: [{ ...PENDING_ROW, consumerType: 'drive.access', payload }], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.click(screen.getByLabelText('Preview'));
		await fireEvent.change(screen.getByLabelText('Scope'), { target: { value: 'self' } });
		const uses = screen.getByLabelText('Maximum uses');
		const submit = screen.getByRole('button', { name: /^Approve:/ });
		for (const value of ['0', '-1', '2.5', '11', '']) {
			await fireEvent.input(uses, { target: { value } });
			expect(submit).toBeDisabled();
		}
		await fireEvent.input(uses, { target: { value: '3' } });
		const expires = screen.getByLabelText('Access expires') as HTMLInputElement;
		const initial = expires.value;
		for (const value of ['1999-12-31T10:00', '2099-12-31T10:00', '']) {
			await fireEvent.input(expires, { target: { value } });
			expect(submit).toBeDisabled();
		}
		expect(onDecision).not.toHaveBeenCalled();
		await fireEvent.input(expires, { target: { value: initial } });
		await fireEvent.click(submit);
		const receipt = await screen.findByRole('status', { name: `Request approved: ${PENDING_ROW.subject}` });
		expect(receipt).toHaveTextContent('Request approved');
		expect(receipt).toHaveTextContent(PENDING_ROW.subject);
		expect(onDecision).toHaveBeenCalledOnce();
		expect(JSON.parse(String(onDecision.mock.calls[0][1].body))).toEqual({
			decision: 'approve', capabilities: ['download'], propagation: 'self',
			maxUses: 3, expiresAt: requestedExpiresAt, expectedEpoch: '9007199254740993', comment: '',
		});
	});

	it('keeps denial available when Drive has no valid epoch', async () => {
		const payload = {
			nodeId: '12', spaceId: '7', requestedCapabilities: ['preview'],
			requestedPropagation: 'self', requestedExpiresAt: PENDING_ROW.expiresAt,
			reason: 'Audit evidence', emergency: false, expectedEpoch: '01',
		};
		const onDecision = vi.fn(async (_url: string, _init: RequestInit) => Response.json({ status: 'denied' }));
		mockFetch({ pendingForMe: [{ ...PENDING_ROW, consumerType: 'drive.access', payload }], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		expect(screen.getByRole('button', { name: /^Approve:/ })).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'No access' } });
		await fireEvent.click(screen.getByRole('button', { name: /^Deny:/ }));
		const receipt = await screen.findByRole('status', { name: `Request denied: ${PENDING_ROW.subject}` });
		expect(receipt).toHaveTextContent('Request denied');
		expect(receipt).toHaveTextContent(PENDING_ROW.subject);
		expect(onDecision).toHaveBeenCalledOnce();
		expect(JSON.parse(String(onDecision.mock.calls[0][1].body))).toEqual({ decision: 'deny', comment: 'No access' });
	});

	it('ignores an older poll after a decision changed the queue', async () => {
		const rows = { pendingForMe: [PENDING_ROW], myRequests: [] };
		let reply!: (value: Response) => void;
		let reads = 0;
		const late = new Promise<Response>(resolve => { reply = resolve; });
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			if (String(input).endsWith('/api/me/approvals')) {
				reads++;
				return reads === 1 ? Response.json(rows) : late;
			}
			if (init?.method === 'POST' && String(input).endsWith('/api/me/approvals/1/decide')) {
				return Response.json({ status: 'applied' });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await vi.advanceTimersByTimeAsync(60_000);
		expect(reads).toBe(2);
		await fireEvent.click(screen.getByRole('button', { name: /^Approve:/ }));
		const receipt = await screen.findByRole('status', { name: `Request approved: ${PENDING_ROW.subject}` });
		expect(receipt).toHaveTextContent('Request approved');
		expect(receipt).toHaveTextContent(PENDING_ROW.subject);
		reply(Response.json(rows));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);
	});

	it('withdraws pending actions at expiry without waiting for another poll', async () => {
		const expiresAt = new Date(Date.now() + 1_500).toISOString();
		const onDecision = vi.fn();
		mockFetch({
			pendingForMe: [{ ...PENDING_ROW, expiresAt }],
			myRequests: [{ ...SELF_ROW, expiresAt }],
			onDecision,
		});
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Too late' } });
		expect(screen.getByRole('button', { name: /^Approve:/ })).toBeEnabled();
		expect(screen.getByRole('button', { name: /^Deny:/ })).toBeEnabled();
		await vi.advanceTimersByTimeAsync(2_000);
		const pendingDetail = screen.getByRole('button', { name: /^Approve:/ }).closest('.ad-root');
		expect(pendingDetail).not.toBeNull();
		expect(within(pendingDetail as HTMLElement).getByText('Expired')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /^Approve:/ })).toBeDisabled();
		expect(screen.getByRole('button', { name: /^Deny:/ })).toBeDisabled();
		await fireEvent.click(screen.getByText(t('approvals.tab.my_requests')));
		await fireEvent.click(within(screen.getByRole('listbox')).getByText(SELF_ROW.subject));
		expect(screen.getByRole('button', { name: 'Cancel request' })).toBeDisabled();
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('BZ108 race shows calm inline message and removes row', async () => {
		mockFetch({ decideError: 'BZ108' });
		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText('Bob Smith')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Bob Smith'));
		await waitFor(() => expect(screen.getByRole('button', { name: /Approve/ })).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: /Approve/ }));
		await waitFor(() => expect(screen.queryByRole('option', { name: /Bob Smith/ })).not.toBeInTheDocument());
		const receipt = await screen.findByRole('status');
		expect(receipt).toHaveTextContent(t('approvals.decision.race'));
		expect(receipt).toHaveTextContent(PENDING_ROW.subject);
		expect(approvalsCount.count).toBe(0);
	});

	it('keeps a cancellation race visible and makes the stale request non-actionable', async () => {
		const cancel = vi.fn(async (_url: string, _init: RequestInit) =>
			Response.json({ status: 404, code: 'BZ125' }, { status: 404 }));
		mockFetch({ myRequests: [SELF_ROW], onDecision: cancel });
		renderApprovalsPage();
		await fireEvent.click(screen.getByText(t('approvals.tab.my_requests')));
		await fireEvent.click(await screen.findByText(SELF_ROW.subject));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel request' }));
		await waitFor(() => expect(cancel).toHaveBeenCalledOnce());
		expect(cancel.mock.calls[0][0]).toMatch(/\/api\/me\/approvals\/2\/cancel$/);
		expect(cancel.mock.calls[0][1].body).toBeUndefined();
		const receipt = await screen.findByRole('status', { name: `${t('approvals.decision.race')}: ${SELF_ROW.subject}` });
		expect(receipt).toHaveTextContent(t('approvals.decision.race'));
		expect(receipt).toHaveTextContent(SELF_ROW.subject);
		expect(screen.queryByRole('button', { name: 'Cancel request' })).not.toBeInTheDocument();
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(1);
	});

	it('Cancel button on My requests POSTs /cancel (not /decide) and succeeds', async () => {
		// Regression: onCancel used to POST decision:'cancel' to /decide, which
		// only accepts approve/deny and always 400ed — the Cancel button never
		// actually worked. approval_request_cancel is its own endpoint now.
		const myPendingRow = { ...PENDING_ROW, id: 3, requesterUserId: 1, requesterName: 'Alice', requesterEmail: SELF_EMAIL };
		let calledUrl = '';
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/.well-known/jmap') || url.includes('/jmap/session')) {
				return {
					ok: true, status: 200,
					json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: SELF_EMAIL, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: SELF_EMAIL } } }),
					text: async () => '',
				};
			}
			if (url.includes('/me/approvals') && method === 'GET') {
				return { ok: true, status: 200, json: async () => ({ pendingForMe: [], myRequests: [myPendingRow] }), text: async () => '' };
			}
			if (url.includes('/me/approvals/') && method === 'POST') {
				calledUrl = url;
				return { ok: true, status: 200, json: async () => ({ status: 'cancelled' }), text: async () => '' };
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		renderApprovalsPage();
		await fireEvent.click(screen.getByText(t('approvals.tab.my_requests')));
		await waitFor(() => expect(screen.getByText(myPendingRow.subject)).toBeInTheDocument());
		await fireEvent.click(screen.getByText(myPendingRow.subject));
		await waitFor(() => expect(screen.getByRole('button', { name: t('approvals.btn.cancel_request') })).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('approvals.btn.cancel_request') }));

		await waitFor(() => expect(calledUrl).toContain('/cancel'));
		expect(calledUrl).not.toContain('/decide');
		const receipt = await screen.findByRole('status');
		expect(receipt).toHaveTextContent('Request cancelled');
		expect(receipt).toHaveTextContent(myPendingRow.subject);
		expect(screen.getByRole('option')).toHaveTextContent('Cancelled');
	});

	it('retains each request comment draft when switching without submitting', async () => {
		vi.useRealTimers();
		const first = PENDING_ROW;
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		const onDecision = vi.fn(async () => Response.json({ status: 'applied' }));
		mockFetch({ pendingForMe: [first, second], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(first.subject));
		const firstComment = screen.getByLabelText('Comment');
		await fireEvent.input(firstComment, { target: { value: 'Confirm role duration before approval' } });
		expect(firstComment).toHaveValue('Confirm role duration before approval');
		await fireEvent.click(screen.getByText(second.subject));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		await fireEvent.click(screen.getByText(first.subject));
		expect(screen.getByLabelText('Comment')).toHaveValue('Confirm role duration before approval');
		expect(screen.getByRole('button', { name: `Approve: ${first.subject}` })).toBeEnabled();
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('keeps drafts per request when reselecting, changing queue, and after a normal poll', async () => {
		const first = { ...PENDING_ROW, requesterEmail: 'requester@example.test' };
		const second = { ...PENDING_ROW, id: 4, requesterEmail: 'requester@example.test', subject: 'Review billing' };
		const own = { ...PENDING_ROW, id: 5, requesterUserId: 1, requesterEmail: SELF_EMAIL, subject: 'My own request' };
		const onDecision = vi.fn(async () => Response.json({ status: 'applied' }));
		mockFetch({ pendingForMe: [first, second], myRequests: [own], onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'First draft' } });

		// Reselecting the current row keeps its draft.
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('First draft');

		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Second draft' } });
		await fireEvent.click(screen.getByRole('tab', { name: /My requests/ }));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(own.subject) }));
		expect(screen.getByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: /Pending/ }));

		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('First draft');
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('Second draft');
		expect(approvalsCount.count).toBe(2);

		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(screen.getByLabelText('Comment')).toHaveValue('Second draft'));
		expect(approvalsCount.count).toBe(2);
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('First draft');
		await fireEvent.click(screen.getByRole('tab', { name: /My requests/ }));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(own.subject) }));
		expect(screen.getByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: /Pending/ }));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('First draft');
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('submits a double-clicked approval once and clears only that request draft after success', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const first = { ...PENDING_ROW, requesterEmail: 'requester@example.test', subject: 'Approve once request' };
		const second = { ...PENDING_ROW, id: 4, requesterEmail: 'requester@example.test', subject: 'Keep second draft' };
		const pending = [first, second];
		const decision = Promise.withResolvers<Response>();
		const onDecision = vi.fn(() => decision.promise);
		mockFetch({ pendingForMe: pending, onDecision });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Approve first' } });
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Keep second' } });
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(first.subject) }));

		const approve = screen.getByRole('button', { name: `Approve: ${first.subject}` });
		await Promise.all([fireEvent.click(approve), fireEvent.click(approve)]);
		expect(onDecision).toHaveBeenCalledTimes(1);
		expect(approve).toBeDisabled();
		expect(approve).toHaveTextContent(/Approving/);
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep second');
		expect(screen.getByRole('button', { name: `Approve: ${second.subject}` })).toBeEnabled();

		decision.resolve(Response.json({ status: 'applied' }));
		await waitFor(() => expect(screen.queryByRole('option', { name: new RegExp(first.subject) })).not.toBeInTheDocument());
		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(t('approvals.decision.approved'));
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep second');
		expect(approvalsCount.count).toBe(1);

		// A later poll can re-show the same request identity; success must have
		// cleared only its own draft, not the unrelated one.
		pending.splice(0, 1);
		pending.unshift(first);
		await vi.advanceTimersByTimeAsync(60_000);
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep second');
		expect(onDecision).toHaveBeenCalledTimes(1);
	});

	it('i18n keys resolve in en, de, zh — no missing-key fallback', () => {
		for (const key of APPROVAL_KEYS) {
			// en
			expect(en[key], `en missing key: ${key}`).toBeDefined();
			expect(en[key], `en key falls back: ${key}`).not.toBe(key);
			// de
			expect(de[key], `de missing key: ${key}`).toBeDefined();
			expect(de[key], `de key falls back: ${key}`).not.toBe(key);
			// zh
			expect(zh[key], `zh missing key: ${key}`).toBeDefined();
			expect(zh[key], `zh key falls back: ${key}`).not.toBe(key);
		}
	});

	it('filters ID-only, email-only, conflicting, and unsupported rows from the approval queue and badge count', async () => {
		const baseRow = {
			consumerType: 'mail.external_send',
			status: 'pending',
			approverKind: 'user',
			approverRef: 42,
			createdAt: new Date().toISOString(),
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		};
		const pendingForMe = [
			{ ...baseRow, id: 801, subject: 'ID-only self', requesterUserId: 42 },
			{ ...baseRow, id: 802, subject: 'Email-only self', requesterEmail: ' ALICE@Test.Local ' },
			{ ...baseRow, id: 803, subject: 'External sender' },
			{ ...baseRow, id: 804, subject: 'Another requester', requesterUserId: 7, requesterEmail: 'other@example.test' },
			{ ...baseRow, id: 805, subject: 'Group moderation', consumerType: 'mail.group_moderation' },
			{ ...baseRow, id: 806, subject: 'Unsupported consumer', consumerType: 'identity.transition' },
			{ ...baseRow, id: 807, subject: 'Conflicting ID self', requesterUserId: 42, requesterEmail: 'other@example.test' },
			{ ...baseRow, id: 808, subject: 'Conflicting email self', requesterUserId: 7, requesterEmail: SELF_EMAIL },
		];
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/me/approvals') && method === 'GET') {
				return { ok: true, status: 200, json: async () => ({ pendingForMe, myRequests: [] }), text: async () => '' };
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));
		const signedInUser = { email: SELF_EMAIL, userId: 42, isAdmin: false, hasMailbox: true };
		authenticated.set(true);
		user.set(signedInUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: signedInUser });
		establishApprovalsSession(true);

		render(ApprovalsPage);

		await waitFor(() => expect(screen.getByText('External sender')).toBeInTheDocument());
		expect(screen.getAllByRole('option')).toHaveLength(3);
		expect(screen.queryByText('ID-only self')).not.toBeInTheDocument();
		expect(screen.queryByText('Email-only self')).not.toBeInTheDocument();
		expect(screen.queryByText('Conflicting ID self')).not.toBeInTheDocument();
		expect(screen.queryByText('Conflicting email self')).not.toBeInTheDocument();
		expect(screen.queryByText('Unsupported consumer')).not.toBeInTheDocument();
		expect(screen.getByText('Another requester')).toBeInTheDocument();
		expect(screen.getByText('Group moderation')).toBeInTheDocument();
		expect(approvalsCount.count).toBe(3);
	});
	it('clears private approvals, badge, drafts and operation results after a foreground 403 revocation', async () => {
		const secondPending = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		const myRequest = { ...SELF_ROW };
		let revoked = false;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/.well-known/jmap') || url.includes('/jmap/session')) {
				return {
					ok: true, status: 200,
					json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: SELF_EMAIL, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: SELF_EMAIL } } }),
					text: async () => '',
				};
			}
			if (url.includes('/api/me/approvals') && method === 'GET') {
				if (revoked) return Response.json({ title: 'Forbidden', status: 403 }, { status: 403 });
				return Response.json({ pendingForMe: [PENDING_ROW, secondPending], myRequests: [myRequest] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				return Response.json({ code: 'BZ107' }, { status: 403 });
			}
			if (url.endsWith('/api/me/approvals/4/decide') && method === 'POST') {
				return Response.json({ status: 'applied' });
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Private draft before revocation' } });
		await fireEvent.click(screen.getByRole('button', { name: /^Deny:/ }));
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		await fireEvent.click(screen.getByText(secondPending.subject));
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${secondPending.subject}` }));
		expect(await screen.findByRole('status', { name: `Request approved: ${secondPending.subject}` })).toBeInTheDocument();
		expect(approvalsCount.count).toBe(1);
		await fireEvent.click(screen.getByText(PENDING_ROW.subject));
		expect(screen.getByLabelText('Comment')).toHaveValue('Private draft before revocation');
		expect(screen.getByRole('alert')).toBeInTheDocument();

		revoked = true;
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(screen.queryByRole('option')).not.toBeInTheDocument());
		expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);

		await fireEvent.click(screen.getByText(t('approvals.tab.my_requests')));
		expect(screen.queryByText(myRequest.subject)).not.toBeInTheDocument();
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByText(t('approvals.tab.pending')));

		revoked = false;
		await vi.advanceTimersByTimeAsync(60_000);
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(screen.getByText(secondPending.subject)).toBeInTheDocument();
		expect(approvalsCount.count).toBe(2);
	});

	it('keeps the verified draft after a temporary read failure for a read-only retry', async () => {
		let failReads = false;
		let postCalls = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/.well-known/jmap') || url.includes('/jmap/session')) {
				return {
					ok: true, status: 200,
					json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: SELF_EMAIL, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: SELF_EMAIL } } }),
					text: async () => '',
				};
			}
			if (url.includes('/api/me/approvals') && method === 'GET') {
				if (failReads) return Response.json({ title: 'Temporarily unavailable', status: 503 }, { status: 503 });
				return Response.json({ pendingForMe: [PENDING_ROW], myRequests: [] });
			}
			if (url.includes('/api/me/approvals/') && method === 'POST') {
				postCalls++;
				return Response.json({ status: 'applied' });
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Keep this verified draft' } });
		expect(approvalsCount.count).toBe(1);

		failReads = true;
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(screen.getByRole('button', { name: t('approvals.retry') })).toBeInTheDocument());
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep this verified draft');
		expect(approvalsCount.count).toBe(1);
		expect(postCalls).toBe(0);

		failReads = false;
		await fireEvent.click(screen.getByRole('button', { name: t('approvals.retry') }));
		await waitFor(() => expect(screen.getByRole('option', { name: new RegExp(PENDING_ROW.subject) })).toBeInTheDocument());
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep this verified draft');
		expect(approvalsCount.count).toBe(1);
		expect(postCalls).toBe(0);
	});

	it.each(['accepted', 'terms'])('ignores a late %s decision completion after a foreground 403 revocation', async (outcome) => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let revoked = false;
		let decisionCalls = 0;
		let finishDecision!: (value: Response) => void;
		const decision = new Promise<Response>((resolve) => { finishDecision = resolve; });
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/.well-known/jmap') || url.includes('/jmap/session')) {
				return {
					ok: true, status: 200,
					json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: SELF_EMAIL, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: SELF_EMAIL } } }),
					text: async () => '',
				};
			}
			if (url.includes('/api/me/approvals') && method === 'GET') {
				if (revoked) return Response.json({ title: 'Forbidden', status: 403 }, { status: 403 });
				return Response.json({ pendingForMe: [PENDING_ROW], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				decisionCalls++;
				return decision;
			}
			return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'In flight draft' } });
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${PENDING_ROW.subject}` }));
		await waitFor(() => expect(decisionCalls).toBe(1));
		expect(approvalsCount.count).toBe(1);

		revoked = true;
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(approvalsCount.count).toBe(0));
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument();

		expect(get(touRemediation).pending).toBe(false);
		finishDecision(outcome === 'accepted'
			? Response.json({ status: 'applied' })
			: Response.json({ remediation: 'terms', remediation_tou_id: 73 }, { status: 403 }));
		revoked = false;
		await vi.advanceTimersByTimeAsync(60_000);
		await fireEvent.click(await screen.findByText(PENDING_ROW.subject));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(1);
		expect(get(touRemediation).pending).toBe(false);
	});

	it('keeps a replacement row isolated when a poll reuses its numeric id during an in-flight decision', async () => {
		const replacement = {
			...PENDING_ROW,
			consumerType: 'drive.export' as const,
			requesterUserId: 77,
			requesterName: 'Dana Example',
			requesterEmail: 'dana@example.test',
			subject: 'Export customer audit log',
			createdAt: new Date(Date.now() + 60_000).toISOString(),
		};
		let reads = 0;
		let postCalls = 0;
		let finish!: (value: Response) => void;
		const pending = new Promise<Response>((resolve) => { finish = resolve; });
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({
					pendingForMe: reads === 1 ? [PENDING_ROW] : [replacement],
					myRequests: [],
				});
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				return pending;
			}
			return Response.json({});
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(PENDING_ROW.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Old request draft' } });
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${PENDING_ROW.subject}` }));
		await waitFor(() => expect(postCalls).toBe(1));
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));

		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(replacement.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		expect(screen.getByRole('button', { name: `Approve: ${replacement.subject}` })).toBeEnabled();

		finish(Response.json({ status: 'applied' }));
		await vi.advanceTimersByTimeAsync(0);
		await waitFor(() => expect(screen.getByRole('option', { name: new RegExp(replacement.subject) })).toBeInTheDocument());
		expect(postCalls).toBe(1);
	});

	it('shows one task-specific H1 while personal approvals load', async () => {
		vi.useRealTimers();
		vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(() => {})));
		renderApprovalsPage();
		await waitFor(() => expect(fetch).toHaveBeenCalled());
		expect(screen.getByRole('heading', { level: 1, name: t('app.approvals') })).toBeInTheDocument();
	});

	it('shows one task-specific H1 for empty personal approvals', async () => {
		mockFetch({ pendingForMe: [] });
		renderApprovalsPage();
		await waitFor(() => expect(screen.getByText(t('approvals.empty.pending_title'))).toBeInTheDocument());
		expect(screen.getByRole('heading', { level: 1, name: t('app.approvals') })).toBeInTheDocument();
	});

	it('reports an uncertain decision outside its detail, preserves the draft, and reconciles only through Check queue', async () => {
		vi.useRealTimers();
		const first = { ...PENDING_ROW, subject: 'Release external customer mail' };
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		let reads = 0;
		let postCalls = 0;
		let settled = false;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({
					pendingForMe: settled ? [second] : [first, second],
					myRequests: [],
				});
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				return Response.json({ title: 'Service unavailable', status: 503 }, { status: 503 });
			}
			return Response.json({});
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Keep draft across uncertainty' } });
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${first.subject}` }));
		await waitFor(() => expect(postCalls).toBe(1));

		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(first.subject);
		expect(notice).toHaveTextContent(t('approvals.decision.unconfirmed'));

		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		const switchedNotice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(switchedNotice).toHaveTextContent(first.subject);
		expect(switchedNotice).toHaveTextContent(t('approvals.decision.unconfirmed'));

		await fireEvent.click(screen.getByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('Keep draft across uncertainty');
		expect(postCalls).toBe(1);

		const readsBeforeCheck = reads;
		settled = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Check queue' }));
		await waitFor(() => expect(reads).toBe(readsBeforeCheck + 1));
		await waitFor(() => expect(screen.queryByRole('option', { name: new RegExp(first.subject) })).not.toBeInTheDocument());
		expect(postCalls).toBe(1);
	});

	it('keeps a BZ107 refusal notice after changing selection without exposing a reference', async () => {
		vi.useRealTimers();
		const first = {
			...PENDING_ROW,
			consumerType: 'mail.external_send' as const,
			subject: 'Release external customer mail',
		};
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		const reference = '0123456789abcdef0123456789abcdef';
		let postCalls = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				return Response.json({ pendingForMe: [first, second], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				return Response.json(
					{ code: 'BZ107' },
					{ status: 403, headers: { 'x-operation-id': reference } },
				);
			}
			return Response.json({});
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${first.subject}` }));
		await waitFor(() => expect(postCalls).toBe(1));

		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(t('approvals.decision.not_yours'));
		expect(notice).not.toHaveTextContent(reference);
		expect(screen.getByRole('option', { name: new RegExp(first.subject) })).toBeInTheDocument();
	});
	it('re-translates a successful notice across locale switches while preserving an unrelated draft', async () => {
		vi.useRealTimers();
		const { switchLocale } = await import('$lib/i18n');
		try {
			const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
			mockFetch({ pendingForMe: [PENDING_ROW, second] });
			renderApprovalsPage();
			await fireEvent.click(await screen.findByRole('option', { name: new RegExp(PENDING_ROW.subject) }));
			await fireEvent.click(screen.getByRole('button', { name: `Approve: ${PENDING_ROW.subject}` }));
			expect(await screen.findByRole('status', { name: new RegExp(PENDING_ROW.subject) })).toHaveTextContent(en['approvals.decision.approved']);
			await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
			await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Unrelated draft' } });
			for (const [locale, messages] of [['zh', zh], ['de', de], ['en', en]] as const) {
				await switchLocale(locale);
				await waitFor(() => expect(screen.getByRole('status', { name: new RegExp(PENDING_ROW.subject) })).toHaveTextContent(messages['approvals.decision.approved']));
				expect(screen.getByLabelText(messages['approvals.comment.label'])).toHaveValue('Unrelated draft');
			}
		} finally {
			await switchLocale('en');
		}
	});

	it('keeps a held-mail delivery reference on the original notice and does not replay across selections until Check queue', async () => {
		vi.useRealTimers();
		const first = { ...PENDING_ROW, consumerType: 'mail.group_moderation' as const, subject: 'Release held customer mail' };
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		const reference = '0123456789abcdef0123456789abcdef';
		let reads = 0; let postCalls = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++; return Response.json({ pendingForMe: [first, second], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				return Response.json({ title: 'Service unavailable' }, { status: 503, headers: { 'x-operation-id': reference } });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${first.subject}` }));
		await waitFor(() => expect(postCalls).toBe(1));
		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(reference);
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(second.subject) }));
		const detail = screen.getByRole('button', { name: `Approve: ${second.subject}` }).closest('.ad-root');
		expect(detail).not.toBeNull();
		expect(detail).not.toHaveTextContent(reference);
		await fireEvent.click(screen.getByRole('option', { name: new RegExp(first.subject) }));
		for (const label of ['Approve', 'Deny']) expect(screen.getByRole('button', { name: `${label}: ${first.subject}` })).toBeDisabled();
		expect(postCalls).toBe(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Check queue' }));
		await waitFor(() => {
			expect(reads).toBe(2);
			expect(screen.getByRole('button', { name: `Approve: ${first.subject}` })).toBeEnabled();
		});
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByText(new RegExp(reference))).not.toBeInTheDocument();
		expect(postCalls).toBe(1);
	});

	it.each([['missing', undefined], ['changed', '2']] as const)('does not inherit Drive narrowing or a stale comment when expectedEpoch is %s', async (_label, nextEpoch) => {
		const requestedExpiresAt = new Date(Math.floor(Date.now() / 60_000) * 60_000 + 3_600_000).toISOString();
		const base = { nodeId: '12', spaceId: '7', requestedCapabilities: ['preview', 'download'], requestedPropagation: 'subtree',
			requestedExpiresAt, requestedMaxUses: 10, reason: 'Audit evidence', emergency: false };
		const first = { ...PENDING_ROW, consumerType: 'drive.access' as const, payload: { ...base, expectedEpoch: '1' } };
		const updated = { ...first, payload: { ...base, ...(nextEpoch === undefined ? {} : { expectedEpoch: nextEpoch }) } };
		let reads = 0; let posted: RequestInit | undefined;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++; return Response.json({ pendingForMe: reads === 1 ? [first] : [updated], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				posted = init; return Response.json({ status: 'applied' });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		await fireEvent.click(screen.getByLabelText('Preview'));
		await fireEvent.change(screen.getByLabelText('Scope'), { target: { value: 'self' } });
		await fireEvent.input(screen.getByLabelText('Maximum uses'), { target: { value: '3' } });
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Stale comment' } });
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(updated.subject) }));
		expect(screen.getByLabelText('Comment')).toHaveValue('');
		expect(screen.getByLabelText('Preview')).toBeChecked();
		expect(screen.getByLabelText('Scope')).toHaveValue('subtree');
		expect((screen.getByLabelText('Maximum uses') as HTMLInputElement).value).toBe('10');
		const approve = screen.getByRole('button', { name: `Approve: ${first.subject}` });
		if (nextEpoch === undefined) {
			expect(approve).toBeDisabled();
		} else {
			expect(approve).toBeEnabled();
			await fireEvent.click(approve);
			await waitFor(() => expect(posted).toBeDefined());
			expect(JSON.parse(String(posted?.body))).toEqual({
				decision: 'approve', capabilities: ['preview', 'download'], propagation: 'subtree',
				maxUses: 10, expiresAt: requestedExpiresAt, expectedEpoch: nextEpoch, comment: '',
			});
		}
	});

	it('cancels a queue read at sign-out and ignores a late snapshot after same-user sign-in', async () => {
		vi.useRealTimers();
		const { reset: logout } = await import('$lib/stores/auth');
		const pending = Promise.withResolvers<Response>();
		const reads: RequestInit[] = [];
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			if (String(input).endsWith('/api/me/approvals')) {
				reads.push(init ?? {});
				return pending.promise;
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await waitFor(() => expect(reads).toHaveLength(1));
		logout();
		user.set({ email: SELF_EMAIL, isAdmin: false, hasMailbox: true });
		pending.resolve(Response.json({ pendingForMe: [PENDING_ROW], myRequests: [] }));
		await pending.promise;
		expect(reads[0].signal?.aborted).toBe(true);
		expect(screen.queryByText(PENDING_ROW.subject)).toBeNull();
		expect(approvalsCount.count).toBe(0);
	});

	it.each([
		[
			'a revoked app authorization',
			async () => {
				await renderApprovalsPage(undefined, { grant: false });
			},
		],
		[
			'impersonation on the current actor',
			async () => {
				impersonating.set(true);
				await renderApprovalsPage();
			},
		],
		[
			'a guest session',
			async () => {
				await renderApprovalsPage({ accountType: 'guest' });
			},
		],
	] as const)('does not read or expose approvals under %s', async (_label, mount) => {
		let reads = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			if (String(input).endsWith('/api/me/approvals')) reads++;
			return Response.json({ pendingForMe: [PENDING_ROW], myRequests: [SELF_ROW] });
		}));
		await mount();
		await vi.advanceTimersByTimeAsync(0);
		expect(reads).toBe(0);
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);
	});

	it.each([
		['app authorization is revoked', () => setApprovalsGrant(false)],
		['impersonation starts on the current actor', () => impersonating.set(true)],
		['the session becomes a guest', () => setGuestSession(true)],
	] as const)('clears old rows, badge and drafts when %s without another call', async (_label, block) => {
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		let reads = 0;
		let posts = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: [PENDING_ROW, second], myRequests: [SELF_ROW] });
			}
			if (url.includes('/api/me/approvals/') && method === 'POST') {
				posts++;
				return Response.json({ status: 'applied' });
			}
			return Response.json({});
		}));
		await renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(PENDING_ROW.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Private draft' } });
		expect(approvalsCount.count).toBe(2);
		expect(reads).toBe(1);
		block();
		await waitFor(() => expect(screen.queryByRole('option')).not.toBeInTheDocument());
		expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);
		expect(reads).toBe(1);
		expect(posts).toBe(0);
		await fireEvent.click(screen.getByText(t('approvals.tab.my_requests')));
		expect(screen.queryByText(SELF_ROW.subject)).not.toBeInTheDocument();
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
	});

	it.each([
		['app authorization is revoked', () => setApprovalsGrant(false), () => setApprovalsGrant(true)],
		['impersonation starts on the current actor', () => impersonating.set(true), () => impersonating.set(false)],
		['the session becomes a guest', () => setGuestSession(true), () => setGuestSession(false)],
	] as const)('clears the queue and ignores a decision when %s in the dispatch turn, without resending', async (_label, block, restore) => {
		const second = { ...PENDING_ROW, id: 4, subject: 'Review billing' };
		let reads = 0;
		let posts = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: [PENDING_ROW, second], myRequests: [SELF_ROW] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				posts++;
				block();
				return Response.json({ status: 'applied' });
			}
			return Response.json({});
		}));
		await renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(PENDING_ROW.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'In-flight draft' } });
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${PENDING_ROW.subject}` }));
		await waitFor(() => expect(posts).toBe(1));
		await waitFor(() => expect(screen.queryByRole('option')).not.toBeInTheDocument());
		expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);
		expect(reads).toBe(1);
		restore();
		await vi.advanceTimersByTimeAsync(0);
		expect(posts).toBe(1);
		await waitFor(() => expect(reads).toBe(2));
		expect(await screen.findByRole('option', { name: new RegExp(second.subject) })).toBeInTheDocument();
		expect(approvalsCount.count).toBe(2);
	});
	it('marks an HTTP 200 decision with an unexpected status as uncertain', async () => {
		vi.useRealTimers();
		const pending = { ...PENDING_ROW, requesterEmail: 'requester@example.test' };
		mockFetch({ pendingForMe: [pending], decideStatus: 'approved' });
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(pending.subject) }));
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${pending.subject}` }));
		const notice = await screen.findByRole('status', { name: new RegExp(pending.subject) });
		expect(notice).toHaveTextContent(t('approvals.decision.unconfirmed'));
		expect(within(notice).getByRole('button', { name: t('approvals.checkQueue') })).toBeInTheDocument();
		expect(screen.getByRole('option', { name: new RegExp(pending.subject) })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: `Approve: ${pending.subject}` })).toBeDisabled();
		expect(screen.getByRole('button', { name: `Deny: ${pending.subject}` })).toBeDisabled();
	});

	it('announces selection_lost and restores focus when a later poll removes the selected request', async () => {
		const first = { ...PENDING_ROW, requesterEmail: 'requester@example.test', subject: 'Release selected request' };
		const second = { ...PENDING_ROW, id: 4, requesterEmail: 'requester@example.test', subject: 'Review remaining request' };
		let reads = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: reads === 1 ? [first, second] : [second], myRequests: [] });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByLabelText('Comment')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));
		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(t('approvals.detail.selection_lost'));
		expect(screen.queryByRole('option', { name: new RegExp(first.subject) })).not.toBeInTheDocument();
		await waitFor(() => expect(screen.getByRole('option', { name: new RegExp(second.subject) })).toHaveFocus());
	});

	it('returns focus to the active Pending tab when a poll removes the last request', async () => {
		const only = { ...PENDING_ROW, requesterEmail: 'requester@example.test', subject: 'Last pending request' };
		let reads = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: reads === 1 ? [only] : [], myRequests: [] });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(only.subject) }));
		expect(screen.getByLabelText('Comment')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));
		const notice = await screen.findByRole('status', { name: new RegExp(only.subject) });
		expect(notice).toHaveTextContent(t('approvals.detail.selection_lost'));
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		await waitFor(() => expect(screen.getByRole('tab', { name: /Pending/ })).toHaveFocus());
	});

	it('returns focus to the active My requests tab when a poll removes its last request', async () => {
		const own = { ...PENDING_ROW, id: 5, requesterUserId: 1, requesterEmail: SELF_EMAIL, subject: 'Last own request' };
		let reads = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: [], myRequests: reads === 1 ? [own] : [] });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /My requests/ }));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(own.subject) }));
		expect(screen.getByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));
		const notice = await screen.findByRole('status', { name: new RegExp(own.subject) });
		expect(notice).toHaveTextContent(t('approvals.detail.selection_lost'));
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		await waitFor(() => expect(screen.getByRole('tab', { name: /My requests/ })).toHaveFocus());
	});

	it('returns focus to the next surviving My requests row when a poll removes the selected one', async () => {
		const first = { ...PENDING_ROW, id: 5, requesterUserId: 1, requesterEmail: SELF_EMAIL, subject: 'Release own request' };
		const second = { ...PENDING_ROW, id: 6, requesterUserId: 1, requesterEmail: SELF_EMAIL, subject: 'Remaining own request' };
		let reads = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				return Response.json({ pendingForMe: [], myRequests: reads === 1 ? [first, second] : [second] });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /My requests/ }));
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(first.subject) }));
		expect(screen.getByRole('button', { name: 'Cancel request' })).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(60_000);
		await waitFor(() => expect(reads).toBe(2));
		const notice = await screen.findByRole('status', { name: new RegExp(first.subject) });
		expect(notice).toHaveTextContent(t('approvals.detail.selection_lost'));
		expect(screen.queryByRole('option', { name: new RegExp(first.subject) })).not.toBeInTheDocument();
		await waitFor(() => expect(screen.getByRole('option', { name: new RegExp(second.subject) })).toHaveFocus());
	});

	it('ignores a delayed success after same-user teardown and relogin', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const { logout } = await import('$lib/stores/auth');
		const request = { ...PENDING_ROW, requesterEmail: 'requester@example.test' };
		let resolveDecision!: (response: Response) => void;
		const decision = new Promise<Response>((resolve) => { resolveDecision = resolve; });
		let postCalls = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				return Response.json({ pendingForMe: [request], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				return decision;
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(request.subject) }));
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${request.subject}` }));
		await waitFor(() => expect(postCalls).toBe(1));
		await logout();
		authenticated.set(true);
		establishApprovalsSession(true);
		user.set({ email: SELF_EMAIL, isAdmin: false, hasMailbox: true });
		await waitFor(() => expect(screen.queryByRole('option')).not.toBeInTheDocument());
		expect(approvalsCount.count).toBe(0);
		resolveDecision(Response.json({ status: 'applied' }));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(screen.queryByRole('option')).not.toBeInTheDocument();
		expect(approvalsCount.count).toBe(0);
	});

	it('retains both comments after a decision is refused but the current reviewer can still read', async () => {
		vi.useRealTimers();
		const other = { ...PENDING_ROW, id: 8, subject: 'Unrelated request' };
		let reads = 0;
		let posts = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url.endsWith('/api/me/approvals') && (init?.method ?? 'GET') === 'GET') {
				reads++;
				return Response.json({ pendingForMe: [PENDING_ROW, other], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && init?.method === 'POST') {
				posts++;
				return Response.json({ title: 'Forbidden', status: 403 }, { status: 403 });
			}
			return Response.json({});
		}));
		renderApprovalsPage();
		const select = async (subject: string) =>
			fireEvent.click(await screen.findByRole('option', { name: new RegExp(subject) }));
		await select(other.subject);
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Other text' } });
		await select(PENDING_ROW.subject);
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Current text' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Approve: ' + PENDING_ROW.subject }));
		await waitFor(() => expect(reads).toBe(2));
		const banner = await screen.findByRole('status', { name: new RegExp(PENDING_ROW.subject) });
		expect(banner).toHaveTextContent(/refused/i);
		expect(screen.getByLabelText('Comment')).toHaveValue('Current text');
		await select(other.subject);
		expect(screen.getByLabelText('Comment')).toHaveValue('Other text');
		expect(approvalsCount.count).toBe(2);
		expect(posts).toBe(1);
	});

	it('purges the queue and badge after a plain 403 denial whose guarded reread is forbidden', async () => {
		vi.useRealTimers();
		let forbidden = false;
		let reads = 0;
		let postCalls = 0;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.endsWith('/api/me/approvals') && method === 'GET') {
				reads++;
				if (forbidden) return Response.json({ title: 'Forbidden', status: 403 }, { status: 403 });
				return Response.json({ pendingForMe: [PENDING_ROW], myRequests: [] });
			}
			if (url.endsWith('/api/me/approvals/1/decide') && method === 'POST') {
				postCalls++;
				forbidden = true;
				return Response.json({ title: 'Forbidden', status: 403 }, { status: 403 });
			}
			return Response.json({});
		}));

		renderApprovalsPage();
		await fireEvent.click(await screen.findByRole('option', { name: new RegExp(PENDING_ROW.subject) }));
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Private draft' } });
		await fireEvent.click(screen.getByRole('button', { name: `Approve: ${PENDING_ROW.subject}` }));

		await waitFor(() => expect(reads).toBe(2));
		await waitFor(() => expect(screen.queryByRole('option')).not.toBeInTheDocument());
		expect(postCalls).toBe(1);
		expect(approvalsCount.count).toBe(0);
		expect(screen.queryByLabelText('Comment')).not.toBeInTheDocument();
		expect(await screen.findByRole('button', { name: t('approvals.retry') })).toBeInTheDocument();
	});


	it('keeps one task-specific H1 when personal approvals fail to load', async () => {
		vi.useRealTimers();
		vi.stubGlobal('fetch', vi.fn(async () =>
			Response.json({ code: 'BZ500', detail: 'Synthetic approvals service failure' }, { status: 500 })
		));
		renderApprovalsPage();
		expect(await screen.findByText(t('approvals.error.load'))).toBeInTheDocument();
		expect(screen.getByRole('heading', { level: 1, name: t('app.approvals') })).toBeInTheDocument();
	});
});
