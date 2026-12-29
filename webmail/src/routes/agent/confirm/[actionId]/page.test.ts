import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import type { AuthUser } from '$lib/stores/auth';

const mocks = await vi.hoisted(async () => {
	const { fromStore, writable } = await import('svelte/store');
	const actionId = '11111111-1111-4111-8111-111111111111';
	const params = fromStore(writable({ actionId }));
	const alice: AuthUser = {
		userId: 101,
		email: 'alice@example.test',
		isAdmin: false,
		hasMailbox: true,
		totp_enabled: false,
	};
	const bob: AuthUser = {
		userId: 202,
		email: 'bob@example.test',
		isAdmin: false,
		hasMailbox: true,
		totp_enabled: false,
	};
	return {
		actionId,
		alice,
		bob,
		httpRequest: vi.fn(),
		goto: vi.fn(),
		clearLocalAuthSession: vi.fn(),
		page: {
			get params() { return params.current; },
			set params(value: { actionId: string }) { params.current = value; },
			url: new URL(`https://mail.example/agent/confirm/${actionId}`),
		},
		user: writable<AuthUser | null>(alice),
		authenticated: writable(true),
		firstEnabledApp: writable('/inbox'),
		authInitializing: writable(false),
		authGeneration: writable(1),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`,
	};
});

vi.mock('$app/state', () => ({
	page: mocks.page,
}));

vi.mock('$lib/stores/session', async (original) => ({
	...await original<typeof import('$lib/stores/session')>(),
	firstEnabledApp: mocks.firstEnabledApp,
}));

vi.mock('$app/navigation', () => ({
	goto: mocks.goto,
}));

vi.mock('$lib/http', () => ({
	httpRequest: mocks.httpRequest,
}));

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		user: mocks.user,
		authenticated: mocks.authenticated,
		authInitializing: mocks.authInitializing,
		authGeneration: mocks.authGeneration,
		authIdentity: mocks.authIdentity,
		clearLocalAuthSession: mocks.clearLocalAuthSession,
	};
});

import ConfirmPage from './+page.svelte';

type RequestOptions = {
	method?: string;
	signal?: AbortSignal;
	allowStatuses?: number[];
	body?: string;
};
type HttpRequestMock = (path: string, opts?: RequestOptions) => Promise<Response>;

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function problem(status: number, detail: string, headers: Record<string, string> = {}): Response {
	return new Response(
		JSON.stringify({ type: 'about:blank', title: 'Request failed', status, detail }),
		{
			status,
			headers: { 'Content-Type': 'application/problem+json', ...headers },
		},
	);
}

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

/**
 * Mirrors `httpRequest`: a 401 is only returned as data when the caller allows
 * it; otherwise it is thrown as an auth failure.
 */
function edgeResponse(opts: RequestOptions | undefined, status: number, response: Response): Response {
	const allowed = opts?.allowStatuses ?? [];
	if (status === 401 && !allowed.includes(401)) {
		throw new Error('Unauthorized');
	}
	return response;
}

function pendingAction(overrides: Record<string, unknown> = {}) {
	return {
		actionId: mocks.actionId,
		agentGrantId: '91000100-0000-4000-8000-00000000a001',
		grantName: 'Claude Mail Agent',
		grantRevoked: false,
		clientId: 'personal_token',
		toolName: 'mail_send',
		requiredScope: 'mail:act',
		summary: 'Send email "Quarterly Budget" to bob@example.test',
		status: 'pending',
		payload: {
			fromAddr: 'alice@example.test',
			to: [{ email: 'bob@example.test', name: 'Bob' }],
			cc: [],
			bcc: [],
			subject: 'Quarterly Budget',
			bodyText: 'Immutable draft snapshot body 724.',
		},
		payloadSha256: 'a'.repeat(64),
		expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
		createdAt: new Date().toISOString(),
		decidedAt: null,
		resultSummary: null,
		errorDetail: null,
		agentAccessEnabled: true,
		...overrides,
	};
}

function isGet(opts: RequestOptions | undefined): boolean {
	return !opts?.method || opts.method.toUpperCase() === 'GET';
}

describe('/agent/confirm/[actionId] safety and receipts', () => {
	let assignSpy: ReturnType<typeof vi.fn>;

	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		mocks.goto.mockReset();
		mocks.firstEnabledApp.set('/inbox');
		mocks.clearLocalAuthSession.mockReset();
		mocks.httpRequest.mockReset();
		mocks.page.params = { actionId: mocks.actionId };
		mocks.page.url = new URL(`https://mail.example/agent/confirm/${mocks.actionId}`);
		mocks.user.set(mocks.alice);
		mocks.authenticated.set(true);
		mocks.authInitializing.set(false);
		mocks.authGeneration.set(1);
		assignSpy = vi.fn();
		vi.stubGlobal('location', { ...window.location, assign: assignSpy });
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('retries only the preview from the load-error state without navigating away', async () => {
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (!isGet(opts)) throw new Error('unexpected POST');
			getCount += 1;
			if (getCount === 1) return problem(503, 'temporary preview failure');
			return json(pendingAction());
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-error')).toBeInTheDocument();
		});
		expect(mocks.goto).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-payload')).toBeInTheDocument();
		});
		expect(getCount).toBe(2);
		expect(mocks.goto).not.toHaveBeenCalled();
	});

	it('gives Back to Inbox a real navigation from the error state instead of reloading the preview', async () => {
		let getCount = 0;
		const http: HttpRequestMock = async () => {
			getCount += 1;
			return problem(503, 'temporary preview failure');
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-error')).toBeInTheDocument();
		});
		expect(getCount).toBe(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Back to Inbox' }));

		expect(mocks.goto).toHaveBeenCalledWith('/inbox');
		expect(getCount).toBe(1);
	});

	it('shows the sign-in requirement for an unauthorized preview instead of a generic load failure', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-auth-required')).toBeInTheDocument();
		});
		expect(screen.queryByTestId('agent-confirm-error')).not.toBeInTheDocument();
	});

	it('offers a sign-in action that preserves the exact confirmation task', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-auth-required')).toBeInTheDocument();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-sign-in-btn'));

		expect(mocks.clearLocalAuthSession).toHaveBeenCalledTimes(1);
		expect(mocks.clearLocalAuthSession.mock.invocationCallOrder[0]).toBeLessThan(
			mocks.goto.mock.invocationCallOrder[0],
		);
		expect(mocks.goto).toHaveBeenCalledWith(
			'/?returnTo=' + encodeURIComponent(`/agent/confirm/${mocks.actionId}`),
		);
	});

	it('aborts the old preview request on identity change and ignores its late response', async () => {
		const first = deferred<Response>();
		const second = deferred<Response>();
		const signals: Array<AbortSignal | undefined> = [];
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (!isGet(opts)) throw new Error('unexpected POST');
			getCount += 1;
			signals.push(opts?.signal);
			return getCount === 1 ? first.promise : second.promise;
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(getCount).toBe(1);
		});

		mocks.user.set(mocks.bob);
		mocks.authGeneration.set(2);

		await waitFor(() => {
			expect(getCount).toBe(2);
		});
		expect(signals[0]?.aborted).toBe(true);

		second.resolve(json(pendingAction({ summary: 'Bob approval for synthetic client' })));
		await waitFor(() => {
			expect(screen.getAllByText('Bob approval for synthetic client')[0]).toBeVisible();
		});

		first.resolve(json(pendingAction({ summary: 'Alice stale approval for synthetic client' })));
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(screen.getAllByText('Bob approval for synthetic client')[0]).toBeVisible();
		expect(screen.queryByText('Alice stale approval for synthetic client')).not.toBeInTheDocument();
	});

	it('ignores an approval response that resolves after the signed-in identity changed', async () => {
		const post = deferred<Response>();
		const getSignals: Array<AbortSignal | undefined> = [];
		let getCount = 0;
		let postCount = 0;
		let postSignal: AbortSignal | undefined;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) {
				getCount += 1;
				getSignals.push(opts?.signal);
				return json(
					pendingAction({
						summary: getCount === 1 ? 'Alice action' : 'Bob action',
					}),
				);
			}
			postCount += 1;
			postSignal = opts?.signal;
			return post.promise;
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getAllByText('Alice action')[0]).toBeVisible();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));
		await waitFor(() => {
			expect(postCount).toBe(1);
		});

		mocks.user.set(mocks.bob);
		mocks.authGeneration.set(2);

		await waitFor(() => {
			expect(getCount).toBe(2);
		});
		await waitFor(() => {
			expect(screen.getAllByText('Bob action')[0]).toBeVisible();
		});
		expect(postSignal?.aborted).toBe(true);

		post.resolve(
			json({
				actionId: mocks.actionId,
				status: 'executed',
				decidedAt: new Date().toISOString(),
				resultSummary: { sentMessageId: 'old-identity-message' },
				errorDetail: null,
			}),
		);
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(screen.getAllByText('Bob action')[0]).toBeVisible();
		expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Pending confirmation');
		expect(screen.queryByText('old-identity-message')).not.toBeInTheDocument();
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
	});

	it('shows an unknown-outcome receipt on 503, blocks blind resubmission, and reconciles on refresh', async () => {
		let getCount = 0;
		let postCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) {
				getCount += 1;
				if (getCount === 1) return json(pendingAction());
				return json(
					pendingAction({
						status: 'executed',
						decidedAt: new Date().toISOString(),
						resultSummary: { sentMessageId: '900123' },
					}),
				);
			}
			postCount += 1;
			return problem(503, 'operation outcome unknown', { 'x-operation-id': 'op-896' });
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-outcome-unknown')).toBeInTheDocument();
		});
		const receipt = screen.getByTestId('agent-confirm-outcome-unknown');
		expect(receipt).toHaveTextContent('Result unknown');
		expect(receipt).toHaveTextContent(/could not confirm whether this action was executed/i);
		expect(receipt).toHaveTextContent(/refresh the status before trying again/i);
		expect(screen.getByTestId('agent-confirm-outcome-unknown-detail')).toHaveTextContent(
			'operation outcome unknown',
		);
		expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Result unknown');
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();

		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));
		expect(postCount).toBe(1);

		await fireEvent.click(screen.getByTestId('agent-confirm-refresh-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Executed');
		});
		expect(getCount).toBe(2);
		expect(screen.queryByTestId('agent-confirm-outcome-unknown')).not.toBeInTheDocument();
		expect(screen.getByTestId('agent-confirm-result-summary')).toHaveTextContent('900123');
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
	});

	it.each(['offline', 'timeout', 502, 504])('locks both decisions on %s during approval', async (reason) => {
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) {
				getCount += 1;
				return json(pendingAction());
			}
			if (typeof reason === 'number') return problem(reason, 'Gateway failure');
			throw reason === 'timeout' ? new DOMException('timeout', 'AbortError') : new TypeError('offline');
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-outcome-unknown')).toBeInTheDocument();
		});
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
		expect(screen.queryByTestId('agent-confirm-submit-error')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('agent-confirm-refresh-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		expect(getCount).toBe(2);
		expect(screen.queryByTestId('agent-confirm-outcome-unknown')).not.toBeInTheDocument();
		expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Pending confirmation');
	});

	it.each<[string, string, number | Record<string, unknown>]>([
		['approve', 'empty 200', 200],
		['reject', 'empty 204', 204],
		['approve', 'another action', { actionId: 'abcdef01-2345-4678-9abc-def012345678' }],
		['approve', 'pending status', { status: 'pending' }],
		['approve', 'unknown status', { status: 'unexpected' }],
		['approve', 'rejection receipt', { status: 'rejected' }],
		['reject', 'execution receipt', { status: 'executed' }],
		['approve', 'malformed summary', { resultSummary: [] }],
	])('locks both decisions after %s returns %s until a fresh preview', async (decision, _label, reply) => {
		let posts = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(pendingAction());
			posts += 1;
			if (typeof reply === 'number') return new Response(null, { status: reply });
			return json({
				actionId: mocks.actionId,
				status: 'executed',
				decidedAt: '2026-12-24T09:00:00Z',
				resultSummary: { sentMessageId: 'unverified-message-896' },
				errorDetail: 'unverified-error-896',
				...reply,
			});
		};
		mocks.httpRequest.mockImplementation(http);
		render(ConfirmPage);

		await fireEvent.click(await screen.findByTestId(`agent-confirm-${decision}-btn`));
		await screen.findByTestId('agent-confirm-outcome-unknown');
		expect(document.body).not.toHaveTextContent(/unverified-message-896|unverified-error-896/);
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
		expect(screen.queryByTestId('agent-confirm-submit-error')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('agent-confirm-refresh-btn'));
		await waitFor(() => expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled());
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeEnabled();
		expect(posts).toBe(1);
	});

	it('reloads the current server status after a 409 conflict instead of keeping the stale decision', async () => {
		let getCount = 0;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) {
				getCount += 1;
				if (getCount === 1) return json(pendingAction());
				return json(
					pendingAction({
						status: 'cancelled',
						decidedAt: new Date().toISOString(),
					}),
				);
			}
			return problem(409, 'conflict: request was already decided');
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Cancelled');
		});
		expect(getCount).toBe(2);
		expect(screen.queryByTestId('agent-confirm-outcome-unknown')).not.toBeInTheDocument();
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
	});

	it.each(['lowercase', 'uppercase'])('approves once with %s UUID casing and shows the executed receipt', async (format) => {
		const actionId = 'abcdef01-2345-4678-9abc-def012345678';
		const routeId = format === 'uppercase' ? actionId.toUpperCase() : actionId;
		mocks.page.params = { actionId: routeId };
		mocks.page.url = new URL(`https://mail.example/agent/confirm/${routeId}`);
		let postCount = 0;
		let submitted: { decision?: string; reason?: string } | null = null;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(pendingAction({ actionId }));
			postCount += 1;
			submitted = JSON.parse(opts?.body ?? '{}') as { decision?: string; reason?: string };
			return json({
				actionId,
				status: 'executed',
				decidedAt: new Date().toISOString(),
				resultSummary: { sentMessageId: '900456' },
				errorDetail: null,
			});
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		const approve = screen.getByTestId('agent-confirm-approve-btn');
		await Promise.all([fireEvent.click(approve), fireEvent.click(approve)]);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Executed');
		});
		expect(postCount).toBe(1);
		expect(submitted).toEqual({ decision: 'approve' });
		expect(screen.getByTestId('agent-confirm-result-summary')).toHaveTextContent('900456');
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-refresh-btn')).toBeEnabled();
	});

	it('passes an optional rejection reason and renders the rejected receipt', async () => {
		let submitted: { decision?: string; reason?: string } | null = null;
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(pendingAction());
			submitted = JSON.parse(opts?.body ?? '{}') as { decision?: string; reason?: string };
			return json({
				actionId: mocks.actionId,
				status: 'rejected',
				decidedAt: new Date().toISOString(),
				resultSummary: null,
				errorDetail: null,
			});
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-reject-btn')).toBeEnabled();
		});
		await fireEvent.input(screen.getByTestId('agent-confirm-reason-input'), {
			target: { value: '  Not appropriate for this mailbox  ' },
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-reject-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Rejected');
		});
		expect(submitted).toEqual({
			decision: 'reject',
			reason: 'Not appropriate for this mailbox',
		});
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
	});

	it('keeps the rejection draft on refresh but never sends it for a different action', async () => {
		const nextId = '22222222-2222-4222-8222-222222222222';
		mocks.httpRequest
			.mockResolvedValueOnce(json(pendingAction()))
			.mockResolvedValueOnce(json(pendingAction({ summary: 'Refreshed action' })))
			.mockResolvedValueOnce(json(pendingAction({ actionId: nextId, summary: 'Next action' })))
			.mockResolvedValueOnce(json({
				actionId: nextId, status: 'rejected', decidedAt: '2026-12-24T09:00:00Z',
				resultSummary: null, errorDetail: null,
			}));
		render(ConfirmPage);
		await fireEvent.input(await screen.findByTestId('agent-confirm-reason-input'), {
			target: { value: 'First action only' },
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-refresh-btn'));
		await screen.findAllByText('Refreshed action');
		expect(screen.getByTestId('agent-confirm-reason-input')).toHaveValue('First action only');

		mocks.page.params = { actionId: nextId };
		await screen.findAllByText('Next action');
		expect(screen.getByTestId('agent-confirm-reason-input')).toHaveValue('');
		await fireEvent.click(screen.getByTestId('agent-confirm-reject-btn'));
		await waitFor(() => expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent('Rejected'));
		expect(mocks.httpRequest).toHaveBeenCalledTimes(4);
		expect(mocks.httpRequest).toHaveBeenLastCalledWith(
			`/api/v1/agent/confirm/${nextId}`,
			expect.objectContaining({ method: 'POST', body: JSON.stringify({ decision: 'reject' }) }),
		);
	});

	it.each([{ payload: null }, { payload: 'missing' }, { payload: [] }])(
		'refuses a non-object payload ($payload) before rendering decisions', async ({ payload }) => {
			mocks.httpRequest.mockResolvedValueOnce(json(pendingAction({ payload })));
			render(ConfirmPage);
			expect(await screen.findByTestId('agent-confirm-error')).toBeVisible();
			expect(screen.queryByTestId('agent-confirm-approve-btn')).toBeNull();
			expect(screen.queryByTestId('agent-confirm-reject-btn')).toBeNull();
			expect(mocks.httpRequest).toHaveBeenCalledTimes(1);
		},
	);

	it('shows recipients before technical identifiers and excludes unreviewed fields', async () => {
		mocks.httpRequest.mockResolvedValue(json(pendingAction({
			payload: { to: ['recipient@example.test'], privateNote: 'hidden-test-value' },
		})));
		render(ConfirmPage);
		const payload = await screen.findByTestId('agent-confirm-payload');
		expect(payload).toHaveTextContent('recipient@example.test');
		expect(payload.compareDocumentPosition(screen.getByTestId('agent-confirm-meta')))
			.toBe(Node.DOCUMENT_POSITION_FOLLOWING);
		expect(document.body).not.toHaveTextContent('hidden-test-value');
	});

	it('refuses a mismatched preview and offers the enabled application when mail is unavailable', async () => {
		mocks.firstEnabledApp.set('/calendar');
		mocks.httpRequest.mockResolvedValue(json(pendingAction({ actionId: 'other' })));
		render(ConfirmPage);
		await fireEvent.click(await screen.findByRole('button', { name: /calendar/i }));
		expect(mocks.goto).toHaveBeenCalledWith('/calendar');
		expect(screen.queryByTestId('agent-confirm-approve-btn')).toBeNull();
	});

	it('keeps a pending action available through the last millisecond before expiry', async () => {
		const expiry = Date.parse('2026-12-24T09:00:00Z');
		vi.spyOn(Date, 'now').mockReturnValue(expiry - 1);
		mocks.httpRequest.mockResolvedValueOnce(json(pendingAction({ expiresAt: '2026-12-24T09:00:00Z' })));
		render(ConfirmPage);
		expect(await screen.findByTestId('agent-confirm-approve-btn')).toBeEnabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeEnabled();
		expect(screen.getByTestId('agent-confirm-countdown')).toHaveTextContent('00:01');
	});

	it('checks expiry at click time even before the countdown ticks', async () => {
		const expiry = Date.now() + 60000;
		mocks.httpRequest.mockResolvedValue(json(pendingAction({ expiresAt: new Date(expiry).toISOString() })));
		render(ConfirmPage);
		const approve = await screen.findByTestId('agent-confirm-approve-btn');
		const clock = vi.spyOn(Date, 'now').mockReturnValue(expiry);
		try {
			await fireEvent.click(approve);
			expect(approve).toBeDisabled();
			expect(mocks.httpRequest).toHaveBeenCalledTimes(1);
		} finally {
			clock.mockRestore();
		}
	});

	it('renders calendar_propose_mutate with its action, event target, time, location and attendees', async () => {
		const http: HttpRequestMock = async () =>
			json(
				pendingAction({
					toolName: 'calendar_propose_mutate',
					requiredScope: 'calendar:write_local',
					summary: 'Update synthetic planning event',
					payload: {
						action: 'update',
						eventId: 'evt-synthetic-896',
						title: 'Planning review 896',
						start: '2026-12-24T09:00:00Z',
						end: '2026-12-24T10:00:00Z',
						location: 'Room 896',
						attendees: [{ email: 'bob@example.test', name: 'Bob' }],
					},
				}),
			);
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-payload')).toBeInTheDocument();
		});
		const payload = screen.getByTestId('agent-confirm-payload');
		expect(payload).toHaveTextContent('update');
		expect(payload).toHaveTextContent('evt-synthetic-896');
		expect(payload).toHaveTextContent('Planning review 896');
		expect(payload).toHaveTextContent('2026-12-24T09:00:00Z');
		expect(payload).toHaveTextContent('Room 896');
		expect(payload).toHaveTextContent('Bob <bob@example.test>');
		expect(screen.getByTestId('agent-confirm-digest')).toHaveTextContent('a'.repeat(64));
	});

	it('withholds unrecognized payloads and prevents approving an unverifiable action', async () => {
		const http: HttpRequestMock = async () =>
			json(
				pendingAction({
					toolName: 'synthetic_unknown_tool',
					requiredScope: 'drive:read',
					resultSummary: { sentMessageId: 'hidden-message-896' },
					errorDetail: 'hidden-error-896',
					payload: {
						targetId: 'unknown-target-896',
						note: 'raw-payload-only',
					},
				}),
			);
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-payload')).toBeInTheDocument();
		});
		const text = screen.getByTestId('agent-confirm-payload').textContent ?? '';
		expect(text).toContain('cannot be previewed safely');
		expect(text).not.toContain('unknown-target-896');
		expect(text).not.toContain('raw-payload-only');
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeEnabled();
		expect(document.body).not.toHaveTextContent('hidden-message-896');
		expect(document.body).not.toHaveTextContent('hidden-error-896');
	});

	it.each([
		['executing', 'Executing'],
		['awaiting_org_approval', 'Awaiting org approval'],
		['expired', 'Expired'],
		['failed', 'Failed'],
		['cancelled', 'Cancelled'],
	])('renders a readable %s receipt with decision actions disabled', async (status, label) => {
		mocks.httpRequest.mockImplementation(async () =>
			json(
				pendingAction({
					status,
					decidedAt: status === 'executing' ? null : new Date().toISOString(),
				}),
			),
		);

		render(ConfirmPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-status-badge')).toHaveTextContent(label);
		});
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
		expect(screen.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
	});

	it('keeps a non-unknown 503 as a retryable submit error rather than an unknown outcome', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(pendingAction());
			return problem(503, 'temporary decision service failure');
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-submit-error')).toHaveTextContent(
				'temporary decision service failure',
			);
		});
		expect(screen.queryByTestId('agent-confirm-outcome-unknown')).not.toBeInTheDocument();
		expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
	});

	it('requires sign-in again when the session expires during a decision', async () => {
		const http: HttpRequestMock = async (_path, opts) => {
			if (isGet(opts)) return json(pendingAction());
			return edgeResponse(opts, 401, problem(401, 'sign in required'));
		};
		mocks.httpRequest.mockImplementation(http);

		render(ConfirmPage);
		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-approve-btn')).toBeEnabled();
		});
		await fireEvent.click(screen.getByTestId('agent-confirm-approve-btn'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-confirm-auth-required')).toBeInTheDocument();
		});
		expect(screen.queryByTestId('agent-confirm-outcome-unknown')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByTestId('agent-confirm-sign-in-btn'));
		expect(mocks.goto).toHaveBeenCalledWith(
			'/?returnTo=' + encodeURIComponent(`/agent/confirm/${mocks.actionId}`),
		);
	});
});
