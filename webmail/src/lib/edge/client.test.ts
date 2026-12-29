import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const dpopMock = vi.hoisted(() => ({
	peekDpopKey: vi.fn(),
	peekDpopKeySync: vi.fn(),
	accessTokenForProofs: vi.fn(),
	recoverAccessTokenForProofs: vi.fn()
}));

vi.mock('$lib/auth/dpop', () => dpopMock);

import {
	adminEdgeClient,
	createEdgeClient,
	createDpopEdgeFetch,
	EdgeProblemError,
	isProblemDetails,
	toEdgeProblemError
} from './client';
import {
	listRules,
	createRule,
	updateRule,
	deleteRule,
	applyRuleRetro,
	getApplyStatus
} from '$lib/api/rules';
import { ProblemError } from '$lib/http';
import { notesApi } from '$lib/notes/api';
import { saveOfflineWindow } from '$lib/api/offline';

describe('edge openapi-fetch client over DPoP httpRequest seam', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
		dpopMock.peekDpopKey.mockReset();
		dpopMock.peekDpopKeySync.mockReset();
		dpopMock.accessTokenForProofs.mockReset();
		dpopMock.recoverAccessTokenForProofs.mockReset();
		dpopMock.peekDpopKeySync.mockReturnValue(null);
		dpopMock.peekDpopKey.mockResolvedValue(null);
		dpopMock.accessTokenForProofs.mockReturnValue(null);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('passes strong Notes preconditions and a stable retry key through the transport', async () => {
		const send = vi.mocked(fetch);
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const key = crypto.randomUUID();
		const api = notesApi(new AbortController().signal, key);
		await api.revoke('book', '12', '"acl-0"');
		await api.remove('page', 'file', '"page-7"');
		expect(send.mock.calls[0][1]?.headers).toMatchObject({
			'If-Match': '"acl-0"', 'Idempotency-Key': key
		});
		expect(send.mock.calls[1][1]?.headers).toMatchObject({
			'If-Match': '"page-7"', 'Idempotency-Key': key
		});
	});

	it('attaches DPoP proof header with method, htu, and ath via httpRequest', async () => {
		const sign = vi.fn().mockResolvedValue('proof-jwt-1');
		dpopMock.peekDpopKeySync.mockReturnValue({ sign });
		dpopMock.accessTokenForProofs.mockReturnValue('session-token-abc');

		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ usedBytes: 100, quotaBytes: 1000 }), {
				status: 200,
				headers: { 'content-type': 'application/json' }
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient();
		const { data, error, response } = await client.GET('/api/user/quota');

		expect(error).toBeUndefined();
		expect(response.status).toBe(200);
		expect(data).toEqual({ usedBytes: 100, quotaBytes: 1000 });
		expect(sign).toHaveBeenCalledWith(
			'GET',
			`https://${location.host}/api/user/quota`,
			'session-token-abc'
		);
		const [, init] = fetchMock.mock.calls[0];
		expect(new Headers(init.headers).get('DPoP')).toBe('proof-jwt-1');
	});

	it('rejects foreign and ambiguous Edge targets before signing or sending', async () => {
		const sign = vi.fn().mockResolvedValue('proof');
		dpopMock.peekDpopKeySync.mockReturnValue({ sign });
		const send = createDpopEdgeFetch();
		for (const target of [
			'//other.invalid/api/user/quota',
			'/\\other.invalid/api/user/quota',
			'/api/..//other.invalid/path',
			new URL('https://other.invalid/api/user/quota'),
			new Request('https://other.invalid/api/user/quota')
		]) {
			await expect(send(target)).rejects.toThrow('same-origin');
		}
		const client = createEdgeClient({ baseUrl: 'https://other.invalid' });
		await expect(client.GET('/api/user/quota')).rejects.toThrow('same-origin');
		expect(sign).not.toHaveBeenCalled();
		expect(fetch).not.toHaveBeenCalled();
	});

	it('keeps the local path and query and drops the fragment for absolute Edge URLs', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status: 204 }));
		const url = new URL('/api/settings/rules/apply/a%2Fb?x=1&x=2#section', location.origin);
		await createDpopEdgeFetch()(url);
		expect(fetch).toHaveBeenCalledWith('/api/settings/rules/apply/a%2Fb?x=1&x=2', expect.anything());
	});

	it('preserves the native problem and wire metadata after a DPoP replay', async () => {
		dpopMock.peekDpopKeySync.mockReturnValue({ sign: vi.fn().mockResolvedValue('proof') });
		dpopMock.recoverAccessTokenForProofs.mockResolvedValue('fresh-token');
		const problem = new ProblemError({ status: 423, code: 'locked', detail: 'Locked', extensions: { holderId: 7 } });
		const client = createEdgeClient({ allowStatuses: [], onError: () => problem });
		const send = vi.mocked(fetch);
		send.mockResolvedValueOnce(Response.json({ code: 'dpop_admission' }, { status: 401 }));
		send.mockResolvedValueOnce(Response.json({}, { status: 423, headers: { 'x-request-id': 'replay-id' } }));

		await expect(client.GET('/api/user/quota')).rejects.toBe(problem);
		expect(problem.requestId).toBe('replay-id');
		expect(send).toHaveBeenCalledTimes(2);
		expect(dpopMock.recoverAccessTokenForProofs).toHaveBeenCalledTimes(1);
	});

	it('recovers and replays once on 401 dpop_admission refusal', async () => {
		let currentToken: string | null = 'stale-token';
		const sign = vi.fn(async (_method: string, _htu: string, tok?: string) => `proof:${tok ?? 'none'}`);
		dpopMock.peekDpopKeySync.mockReturnValue({ sign });
		dpopMock.accessTokenForProofs.mockImplementation(() => currentToken);
		dpopMock.recoverAccessTokenForProofs.mockImplementation(async () => {
			currentToken = 'fresh-token';
			return 'fresh-token';
		});

		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						type: 'about:blank',
						title: 'token_binding_failed',
						status: 401,
						detail: 'Token binding verification failed.',
						code: 'dpop_admission'
					}),
					{
						status: 401,
						headers: { 'content-type': 'application/problem+json' }
					}
				)
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify([]), {
					status: 200,
					headers: { 'content-type': 'application/json' }
				})
			);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient({ loginRedirect: null });
		const { data, error } = await client.GET('/api/settings/rules-list');

		expect(error).toBeUndefined();
		expect(data).toEqual([]);
		expect(dpopMock.recoverAccessTokenForProofs).toHaveBeenCalledTimes(1);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(new Headers(fetchMock.mock.calls[0][1].headers).get('DPoP')).toBe('proof:stale-token');
		expect(new Headers(fetchMock.mock.calls[1][1].headers).get('DPoP')).toBe('proof:fresh-token');
	});

	it('supports parseAs: stream and parseAs: blob without consuming raw Response bodies', async () => {
		const streamBody = new ReadableStream({
			start(controller) {
				controller.enqueue(new TextEncoder().encode('stream-chunk'));
				controller.close();
			}
		});
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(streamBody, {
					status: 200,
					headers: { 'content-type': 'text/plain' }
				})
			)
			.mockResolvedValueOnce(
				new Response('blob-bytes', {
					status: 200,
					headers: { 'content-type': 'application/octet-stream' }
				})
			);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient();

		const streamRes = await client.GET('/healthz', { parseAs: 'stream' });
		expect(streamRes.error).toBeUndefined();
		expect(streamRes.data).toBeInstanceOf(ReadableStream);
		const reader = (streamRes.data as ReadableStream<Uint8Array>).getReader();
		const chunk = await reader.read();
		expect(new TextDecoder().decode(chunk.value)).toBe('stream-chunk');

		const blobRes = await client.GET('/healthz', { parseAs: 'blob' });
		expect(blobRes.error).toBeUndefined();
		expect(blobRes.data).toBeInstanceOf(Blob);
		expect(await (blobRes.data as Blob).text()).toBe('blob-bytes');
	});

	it('passes FormData uploads cleanly without clobbering Content-Type boundary', async () => {
		const sign = vi.fn().mockResolvedValue('proof-upload');
		dpopMock.peekDpopKeySync.mockReturnValue({ sign });
		dpopMock.accessTokenForProofs.mockReturnValue('tok-1');

		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ status: 'ok' }), {
				status: 200,
				headers: { 'content-type': 'application/json' }
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const dpopFetch = createDpopEdgeFetch({ loginRedirect: null });
		const form = new FormData();
		form.append('file', new Blob(['hello'], { type: 'text/plain' }), 'hello.txt');

		const res = await dpopFetch('/api/upload', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'X-Custom': 'yes' },
			body: form
		});

		expect(res.status).toBe(200);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/upload');
		expect(init.body).toBe(form);
		const headers = new Headers(init.headers);
		// Content-Type must be stripped so the browser/fetch runtime sets multipart/form-data + boundary.
		expect(headers.get('content-type')).toBeNull();
		expect(headers.get('x-custom')).toBe('yes');
		expect(headers.get('DPoP')).toBe('proof-upload');
	});

	it('extracts RFC 9457 application/problem+json into typed EdgeProblemError', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({
					type: 'https://setjoin.com/errors/rate-limited',
					title: 'Too many active rule sweeps',
					status: 429,
					detail: 'this mailbox already has the maximum number of rule sweeps in progress',
					code: 'BZ_SWEEP_CAP',
					instance: '/settings/rules/7/apply'
				}),
				{
					status: 429,
					headers: { 'content-type': 'application/problem+json' }
				}
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient();
		const { data, error, response } = await client.POST('/api/settings/rules/{id}/apply', {
			params: { path: { id: 7 } },
			body: { window: '90d' }
		});

		expect(data).toBeUndefined();
		expect(response.status).toBe(429);
		const problemErr = toEdgeProblemError(error, response);
		expect(problemErr).toBeInstanceOf(EdgeProblemError);
		expect(problemErr.status).toBe(429);
		expect(problemErr.code).toBe('BZ_SWEEP_CAP');
		expect(problemErr.title).toBe('Too many active rule sweeps');
		expect(problemErr.detail).toContain('maximum number of rule sweeps');
		expect(problemErr.instance).toBe('/settings/rules/7/apply');
	});

	it('only narrows complete, correctly typed Edge problem details', () => {
		expect(isProblemDetails({ status: 423, holderId: 7, retryable: false })).toBe(true);
		for (const invalid of [
			{ detail: 'partial' },
			{ status: 99 },
			{ status: 600 },
			{ status: 423.5 },
			{ status: 423, detail: [] },
			{ status: 423, retryable: 'false' },
			{ status: 423, holderId: Number.MAX_SAFE_INTEGER + 1 },
			{ status: 403, remediation_tou_id: 1.5 }
		]) {
			expect(isProblemDetails(invalid)).toBe(false);
		}
	});

	it('uses the HTTP status while retaining valid fields from partial or inconsistent problems', () => {
		const response = new Response(null, { status: 423 });
		const partial = toEdgeProblemError({ detail: 'Locked' }, response);
		expect(partial.status).toBe(423);
		expect(partial.message).toBe('Locked');
		const unrelated = toEdgeProblemError({ retryable: true }, response, 'Lock failed');
		expect(unrelated.problem.detail).toBe('Lock failed');
		expect(unrelated.problem.retryable).toBeUndefined();
		const err = toEdgeProblemError(
			{ status: 200, code: 'locked', retryable: false, holderId: 1.5, remediation_tou_id: 1e20 },
			response
		);
		expect(err.status).toBe(423);
		expect(err.problem).toMatchObject({ status: 423, code: 'locked', retryable: false });
		expect(err.problem.holderId).toBeUndefined();
		expect(err.problem.remediation_tou_id).toBeUndefined();
	});

	it('supports allowStatuses pass-through for 401 when explicitly configured', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({
					type: 'about:blank',
					title: 'Unauthorized',
					status: 401,
					detail: 'missing session'
				}),
				{
					status: 401,
					headers: { 'content-type': 'application/problem+json' }
				}
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient({
			loginRedirect: null,
			allowStatuses: [400, 401, 404, 500]
		});
		const { data, error, response } = await client.GET('/api/settings/rules-list');
		expect(data).toBeUndefined();
		expect(response.status).toBe(401);
		expect(error).toMatchObject({ status: 401, detail: 'missing session' });
	});

	it('preserves full rules API CRUD + retro-apply behavior over edgeClient', async () => {
		const sampleRule = {
			id: 11,
			mailboxId: 1,
			name: 'Archive alerts',
			enabled: true,
			priority: 5,
			runOn: 'server' as const,
			isTransportRule: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'alert' }],
			actions: [{ type: 'mark_read' }],
			stopProcessing: false,
			createdAt: '2026-11-27T00:00:00Z',
			updatedAt: '2026-11-27T00:00:00Z'
		};
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify([sampleRule]), {
					status: 200,
					headers: { 'content-type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ id: 12 }), {
					status: 201,
					headers: { 'content-type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ actionId: 'act-1/2', status: 'queued' }), {
					status: 202,
					headers: { 'content-type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ status: 'done', processed: 42, truncated: false }), {
					status: 200,
					headers: { 'content-type': 'application/json' }
				})
			);
		vi.stubGlobal('fetch', fetchMock);

		const rules = await listRules();
		expect(rules).toHaveLength(1);
		expect(rules[0].name).toBe('Archive alerts');

		const createdId = await createRule({
			name: 'New rule',
			enabled: true,
			priority: 1,
			runOn: 'server',
			conditions: [],
			actions: [],
			stopProcessing: false
		});
		expect(createdId).toBe(12);

		await updateRule(12, {
			name: 'Updated rule',
			enabled: false,
			priority: 2,
			runOn: 'both',
			conditions: [],
			actions: [],
			stopProcessing: true
		});

		await deleteRule(12);

		const retro = await applyRuleRetro(11, '90d');
		expect(retro).toEqual({ actionId: 'act-1/2', status: 'queued' });

		const status = await getApplyStatus('act-1/2');
		expect(status).toEqual({ status: 'done', processed: 42, truncated: false });
		expect(fetchMock.mock.calls[5][0]).toBe('/api/settings/rules/apply/act-1%2F2');
	});

	it('throws on empty-body non-2xx responses with Content-Length: 0 across rules and offline mutations', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(null, { status: 500, headers: { 'Content-Length': '0' } })
			)
			.mockResolvedValueOnce(
				new Response(null, { status: 503, headers: { 'Content-Length': '0' } })
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ defaultView: 'conversation' }), {
					status: 200,
					headers: { 'content-type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(null, { status: 503, headers: { 'Content-Length': '0' } })
			);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			updateRule(12, {
				name: 'Updated rule',
				enabled: true,
				priority: 1,
				runOn: 'server',
				conditions: [],
				actions: [],
				stopProcessing: false
			})
		).rejects.toThrow('Rule request failed (500)');

		await expect(deleteRule(12)).rejects.toThrow('Rule request failed (503)');

		await expect(saveOfflineWindow('90d', () => true)).rejects.toThrow('Failed to save offline window');
	});

	it('signs and sends middleware fetch overrides instead of the original Edge method and body', async () => {
		const sign = vi.fn().mockResolvedValue('proof');
		dpopMock.peekDpopKeySync.mockReturnValue({ sign });
		dpopMock.accessTokenForProofs.mockReturnValue('tok-1');
		vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = createEdgeClient();
		const send = createDpopEdgeFetch();
		const body = JSON.stringify({ enabled: false });
		client.use({
			onRequest({ request }) {
				return send(request, { method: 'put', headers: { 'Content-Type': 'application/json' }, body });
			}
		});

		await client.DELETE('/api/settings/rules/{id}', { params: { path: { id: 7 } } });
		expect(sign).toHaveBeenCalledWith('PUT', `https://${location.host}/api/settings/rules/7`, 'tok-1');
		expect(fetch).toHaveBeenCalledTimes(1);
		expect(fetch).toHaveBeenCalledWith(
			'/api/settings/rules/7',
			expect.objectContaining({ method: 'PUT', body })
		);
	});

	it('preserves openapi-fetch onRequest middleware header mutations', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ usedBytes: 0, quotaBytes: 100 }), {
				status: 200,
				headers: { 'content-type': 'application/json' }
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const client = createEdgeClient();
		client.use({
			onRequest({ request }) {
				request.headers.set('X-Middleware-Trace', 'trace-561');
				return request;
			}
		});

		const { data, response } = await client.GET('/api/user/quota');
		expect(response.status).toBe(200);
		expect(data).toEqual({ usedBytes: 0, quotaBytes: 100 });
		const [, init] = fetchMock.mock.calls[0];
		expect(new Headers(init.headers).get('X-Middleware-Trace')).toBe('trace-561');
	});

	it('preserves caller-specific problemDetail message on plain non-remediation 403 responses', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({
					type: 'about:blank',
					title: 'Forbidden',
					status: 403,
					detail: 'personal rule edits disabled by policy'
				}),
				{
					status: 403,
					headers: { 'content-type': 'application/problem+json' }
				}
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listRules()).rejects.toThrow('personal rule edits disabled by policy');
	});

	it('preserves x-request-id on EdgeProblemError from toEdgeProblemError', async () => {
		const response = new Response(
			JSON.stringify({
				type: 'about:blank',
				title: 'Service Unavailable',
				status: 503,
				detail: 'backend unavailable',
				code: 'BZ100'
			}),
			{
				status: 503,
				headers: {
					'content-type': 'application/problem+json',
					'x-request-id': 'req-edge-503'
				}
			}
		);
		const err = toEdgeProblemError(
			{
				type: 'about:blank',
				title: 'Service Unavailable',
				status: 503,
				detail: 'backend unavailable',
				code: 'BZ100'
			},
			response
		);
		expect(err).toBeInstanceOf(EdgeProblemError);
		expect(err.status).toBe(503);
		expect(err.requestId).toBe('req-edge-503');
	});
	it('adminEdgeClient enforces no-store cache, /login redirect on 401, and Admin access required on plain 403', async () => {
		const redirects: string[] = [];
		const original = window.location;
		Object.defineProperty(window, 'location', {
			value: {
				host: 'localhost:5173',
				get href() {
					return 'http://localhost:5173/';
				},
				set href(v: string) {
					redirects.push(v);
				}
			},
			configurable: true
		});

		try {
			const fetchMock = vi
				.fn()
				.mockResolvedValueOnce(
					new Response(JSON.stringify([]), {
						status: 200,
						headers: { 'content-type': 'application/json' }
					})
				)
				.mockResolvedValueOnce(
					new Response(JSON.stringify({ detail: 'forbidden' }), {
						status: 403,
						headers: { 'content-type': 'application/problem+json' }
					})
				)
				.mockResolvedValueOnce(
					new Response(JSON.stringify({ detail: 'unauthorized' }), {
						status: 401,
						headers: { 'content-type': 'application/problem+json' }
					})
				);
			vi.stubGlobal('fetch', fetchMock);

			const okRes = await adminEdgeClient.GET('/api/admin/roles');
			expect(okRes.response.status).toBe(200);
			expect(fetchMock).toHaveBeenCalledWith(
				'/api/admin/roles',
				expect.objectContaining({ method: 'GET', cache: 'no-store' })
			);

			await expect(adminEdgeClient.GET('/api/admin/roles')).rejects.toThrow('Admin access required');
			await expect(adminEdgeClient.GET('/api/admin/roles')).rejects.toThrow('Session expired');
			expect(redirects).toEqual(['/login']);
		} finally {
			Object.defineProperty(window, 'location', { value: original, configurable: true });
		}
	});
});
