import { get } from 'svelte/store';
import { touRemediation } from '$lib/stores/touRemediation';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	browseChannels,
	createChannel,
	joinChannel,
	listMessages,
	listMembers,
	openDM,
	openFederatedDM,
	readChatPage,
	sinceMessages,
	type ChatMessage,
} from './api';

function message(seq: number): ChatMessage {
	return {
		messageId: seq,
		channelId: 10,
		seq,
		authorId: 1,
		authorExternal: false,
		authorRemoved: false,
		parentMessageId: null,
		msgType: 'text',
		broadcast: null,
		body: `message ${seq}`,
		editedAt: null,
		deletedAt: null,
		createdAt: '2026-07-20T00:00:00Z',
		reactions: [],
		mentionsMe: false,
		replyCount: 0,
		lastReplyAt: null,
	};
}

describe('chat replay cursor', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('keeps the message-array HTTP body internal while lifting the cursor header into the client envelope', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify([]), {
				status: 200,
				headers: { 'Content-Type': 'application/json', 'X-Setjoin-Chat-Cursor': '6' },
			}),
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(sinceMessages(10, 5)).resolves.toEqual({ messages: [], cursor: 6 });
		expect(fetchMock).toHaveBeenCalledWith('/api/chat/channels/10/messages/since?seq=5', expect.any(Object));
	});

	it('requests a bounded prefix and rejects a partial response that skips an unapplied row', async () => {
		const body = JSON.stringify([message(7)]);
		const response = (cursor: string) => new Response(body, { headers: {
			'X-Setjoin-Chat-More': '1', 'X-Setjoin-Chat-Cursor': cursor,
		} });
		const fetchMock = vi.fn().mockResolvedValueOnce(response('7')).mockResolvedValueOnce(response('8'));
		vi.stubGlobal('fetch', fetchMock);
		const budget = { maxRecords: 1, maxBytes: 4096 };
		const page = await sinceMessages(10, 5, undefined, budget);
		expect(page).toMatchObject({ messages: [message(7)], cursor: 7, hasMore: true, bytes: body.length });
		expect(fetchMock).toHaveBeenCalledWith('/api/chat/channels/10/messages/since?seq=5&limit=1&maxBytes=4096', expect.any(Object));
		await expect(sinceMessages(10, 5, undefined, budget)).rejects.toThrow('cursor');
	});

	it('recognizes the changes conflict without treating unrelated conflicts as a reset', async () => {
		const request = () => sinceMessages(10, 90, undefined, { maxRecords: 1, maxBytes: 4096 });
		vi.stubGlobal('fetch', vi.fn()
			.mockResolvedValueOnce(Response.json({ type: 'cannotCalculateChanges' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ type: 'other', code: 'busy' }, { status: 409 }))
			.mockResolvedValueOnce(new Response('bad', { status: 409 })));
		await expect(request()).rejects.toMatchObject({ status: 409, code: 'cannotCalculateChanges' });
		await expect(request()).rejects.toMatchObject({ status: 409, code: 'busy' });
		await expect(request()).rejects.toMatchObject({ status: 409, code: '' });
	});

	it.each([
		{ channelId: 11 }, { messageId: 6 }, { messageId: -1 }, { messageId: 0.5 },
		{ seq: 0 }, { seq: Number.MAX_SAFE_INTEGER },
	])('rejects an entire channel page with a mismatched or invalid row %j', async (overrides) => {
		const rows = [message(6), { ...message(7), ...overrides }];
		vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => Response.json(rows, { headers: {
			'X-Setjoin-Chat-More': '0', 'X-Setjoin-Chat-Cursor': '7',
		} })));
		await expect(listMessages(10)).rejects.toThrow('Invalid chat message page');
		await expect(sinceMessages(10, 5)).rejects.toThrow('Invalid chat message page');
		await expect(readChatPage(10, 5, { maxRecords: 2, maxBytes: 4096 })).rejects.toThrow('Invalid chat message page');
	});

	it.each(['', '1e3', '0x10', String(Number.MAX_SAFE_INTEGER)])('rejects malformed bounded cursors (%s)', async (cursor) => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json([], { headers: {
			'X-Setjoin-Chat-More': '0', 'X-Setjoin-Chat-Cursor': cursor,
		} })));
		await expect(readChatPage(10, null, { maxRecords: 1, maxBytes: 4096 })).rejects.toThrow();
	});

	it('rejects an empty continuation that asks for the same page again', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json([], { headers: {
			'X-Setjoin-Chat-More': '1', 'X-Setjoin-Chat-Cursor': '5',
		} })));
		await expect(sinceMessages(10, 5, undefined, { maxRecords: 1, maxBytes: 4096 })).rejects.toThrow('cursor');
	});

	it('falls back monotonically to the largest safe row cursor when an older gateway omits the header', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify([message(7)]), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				}),
			),
		);

		await expect(sinceMessages(10, 5)).resolves.toEqual({ messages: [message(7)], cursor: 7 });
	});
});

const JSON_HEADERS = { 'Content-Type': 'application/json' };
const RECEIPT_BODIES = [
	'{',
	'[]',
	'{}',
	JSON.stringify({ channelId: '42' }),
	JSON.stringify({ channelId: 0 }),
	JSON.stringify({ channelId: -1 }),
	JSON.stringify({ channelId: 1.5 }),
	JSON.stringify({ channelId: 9007199254740992 }),
];

describe('chat command receipts', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('accepts a positive safe boundary channelId', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ channelId: Number.MAX_SAFE_INTEGER }), {
					status: 201,
					headers: JSON_HEADERS,
				}),
			),
		);
		await expect(createChannel({ name: 'Ops' })).resolves.toEqual({ channelId: Number.MAX_SAFE_INTEGER });
	});

	it('rejects malformed and out-of-range channel receipts for every JSON write', async () => {
		const writes = [
			[() => createChannel({ name: 'Ops' }), 201],
			[() => openDM([7, 8]), 200],
			[() => openFederatedDM('sample@example.test'), 200],
		] as const;
		for (const [invoke, status] of writes) {
			for (const body of RECEIPT_BODIES) {
				vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { status, headers: JSON_HEADERS })));
				await expect(invoke()).rejects.toThrow();
			}
		}
	});

	it('surfaces a refused write without retrying it', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({ type: 'about:blank', title: 'Forbidden', status: 403, detail: 'not allowed' }),
				{ status: 403, headers: { 'Content-Type': 'application/problem+json' } },
			),
		);
		vi.stubGlobal('fetch', fetchMock);
		await expect(openDM([7, 8])).rejects.toMatchObject({ status: 403 });
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('rejects an ambiguous 2xx instead of confirming a write', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(JSON.stringify({ channelId: 42 }), { status: 202, headers: JSON_HEADERS }))
			.mockResolvedValueOnce(new Response(JSON.stringify({ channelId: 42 }), { status: 201, headers: JSON_HEADERS }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(createChannel({ name: 'Ops' })).rejects.toThrow();
		await expect(openFederatedDM('sample@example.test')).rejects.toThrow();
	});

	it('confirms a join only on a 204 and returns void', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 200 }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(joinChannel(3)).resolves.toBeUndefined();
		await expect(joinChannel(3)).rejects.toThrow();
	});
});

describe('browseChannels read options', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('keeps the no-argument read working', async () => {
		const fetchMock = vi.fn().mockResolvedValue(new Response('[]', { status: 200, headers: JSON_HEADERS }));
		vi.stubGlobal('fetch', fetchMock);
		await expect(browseChannels()).resolves.toEqual([]);
		expect(fetchMock).toHaveBeenCalledWith('/api/chat/channels/browse', expect.any(Object));
	});

	it('honours a cancelled browse without publishing the old response', async () => {
		const controller = new AbortController();
		let release: (value: Response) => void = () => {};
		const delayed = new Promise<Response>((resolve) => { release = resolve; });
		const fetchMock = vi.fn().mockReturnValueOnce(delayed);
		vi.stubGlobal('fetch', fetchMock);
		const response = browseChannels({ signal: controller.signal });
		await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		controller.abort();
		release(new Response('[]', { status: 200, headers: JSON_HEADERS }));
		await expect(response).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards a decoded response from the previous browser context', async () => {
		const response = new Response('[]', { status: 200, headers: JSON_HEADERS });
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
		let current = true;
		vi.spyOn(response, 'json').mockImplementation(async () => {
			current = false;
			return [];
		});
		await expect(browseChannels({ stillCurrent: () => current })).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('keeps a current timeout visible', async () => {
		vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new DOMException('timed out', 'TimeoutError')));
		await expect(browseChannels({ signal: new AbortController().signal })).rejects.toThrow();
	});
});

type GuardedWriteCase = [
	name: string,
	invoke: (stillCurrent: () => boolean) => Promise<unknown>,
	path: string,
	method: string,
	body: string | undefined,
	response: () => Response,
	expected: unknown,
];

const GUARDED_WRITES: GuardedWriteCase[] = [
	[
		'createChannel',
		(stillCurrent) => createChannel({ name: 'Ops', visibility: 'private' }, stillCurrent),
		'/api/chat/channels',
		'POST',
		JSON.stringify({ name: 'Ops', visibility: 'private' }),
		() => new Response(JSON.stringify({ channelId: 42 }), { status: 201, headers: JSON_HEADERS }),
		{ channelId: 42 },
	],
	[
		'openDM',
		(stillCurrent) => openDM([7, 8], stillCurrent),
		'/api/chat/dm',
		'POST',
		JSON.stringify({ userIds: [7, 8] }),
		() => new Response(JSON.stringify({ channelId: 42 }), { status: 200, headers: JSON_HEADERS }),
		{ channelId: 42 },
	],
	[
		'openFederatedDM',
		(stillCurrent) => openFederatedDM('sample@example.test', stillCurrent),
		'/api/chat/dm/federated',
		'POST',
		JSON.stringify({ remoteAddr: 'sample@example.test' }),
		() => new Response(JSON.stringify({ channelId: 42 }), { status: 200, headers: JSON_HEADERS }),
		{ channelId: 42 },
	],
	[
		'joinChannel',
		(stillCurrent) => joinChannel(3, stillCurrent),
		'/api/chat/channels/3/join',
		'POST',
		undefined,
		() => new Response(null, { status: 204 }),
		undefined,
	],
];

describe('chat guarded writes', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		touRemediation.set({ pending: false });
	});

	it.each(GUARDED_WRITES)(
		'%s keeps its granted positive receipt and exact public request',
		async (_name, invoke, path, method, body, response, expected) => {
			const fetchMock = vi.fn().mockResolvedValue(response());
			vi.stubGlobal('fetch', fetchMock);
			const stillCurrent = vi.fn(() => true);
			await expect(invoke(stillCurrent)).resolves.toEqual(expected);
			expect(stillCurrent).toHaveBeenCalled();
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [actualPath, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			expect(actualPath).toBe(path);
			expect(options.method).toBe(method);
			expect(options.body).toBe(body);
			expect(options.signal?.aborted).toBe(false);
		},
	);

	it.each(GUARDED_WRITES)(
		'%s ignores a delayed 403 terms response after replacement without aborting the write',
		async (_name, invoke, path, method, body) => {
			let release: (value: Response) => void = () => {};
			const delayed = new Promise<Response>((resolve) => { release = resolve; });
			const fetchMock = vi.fn().mockReturnValueOnce(delayed);
			vi.stubGlobal('fetch', fetchMock);
			let current = true;
			const pending = invoke(() => current);
			await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
			const [actualPath, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			expect(actualPath).toBe(path);
			expect(options.method).toBe(method);
			expect(options.body).toBe(body);
			current = false;
			expect(options.signal?.aborted).toBe(false);
			release(new Response(
				JSON.stringify({ type: 'about:blank', title: 'Forbidden', status: 403, remediation: 'terms' }),
				{ status: 403, headers: { 'Content-Type': 'application/problem+json' } },
			));
			await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
			expect(get(touRemediation).pending).toBe(false);
			expect(fetchMock).toHaveBeenCalledTimes(1);
		},
	);
});

describe('chat stale decode guards', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('rejects a late 204 join after the browse context is replaced without aborting the write', async () => {
		let release: (value: Response) => void = () => {};
		const delayed = new Promise<Response>((resolve) => { release = resolve; });
		const fetchMock = vi.fn().mockReturnValueOnce(delayed);
		vi.stubGlobal('fetch', fetchMock);
		let current = true;
		const pending = joinChannel(3, () => current);
		await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		const [actualPath, options] = fetchMock.mock.calls[0] as [string, RequestInit];
		expect(actualPath).toBe('/api/chat/channels/3/join');
		expect(options.method).toBe('POST');
		current = false;
		expect(options.signal?.aborted).toBe(false);
		release(new Response(null, { status: 204 }));
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(options.signal?.aborted).toBe(false);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each(GUARDED_WRITES.filter(([name]) => name !== 'joinChannel'))(
		'%s rejects a stale positive receipt after decoding begins without aborting the write',
		async (_name, invoke, _path, _method, _body, response) => {
			const reply = response();
			let release: (value: unknown) => void = () => {};
			const decoded = new Promise<unknown>((resolve) => { release = resolve; });
			const json = vi.spyOn(reply, 'json').mockReturnValue(decoded);
			const fetchMock = vi.fn().mockResolvedValue(reply);
			vi.stubGlobal('fetch', fetchMock);
			let current = true;
			const pending = invoke(() => current);
			await vi.waitFor(() => expect(json).toHaveBeenCalled());
			const [, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			current = false;
			expect(options.signal?.aborted).toBe(false);
			release({ channelId: 42 });
			await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
			expect(options.signal?.aborted).toBe(false);
			expect(fetchMock).toHaveBeenCalledTimes(1);
		},
	);

	it.each(GUARDED_WRITES.filter(([name]) => name !== 'joinChannel'))(
		'%s rejects a delayed bad receipt body as stale without aborting the write',
		async (_name, invoke, _path, _method, _body, response) => {
			const reply = response();
			let rejectBody: (reason?: unknown) => void = () => {};
			const decoded = new Promise<unknown>((_resolve, reject) => { rejectBody = reject; });
			const json = vi.spyOn(reply, 'json').mockReturnValue(decoded);
			const fetchMock = vi.fn().mockResolvedValue(reply);
			vi.stubGlobal('fetch', fetchMock);
			let current = true;
			const pending = invoke(() => current);
			await vi.waitFor(() => expect(json).toHaveBeenCalled());
			const [, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			current = false;
			expect(options.signal?.aborted).toBe(false);
			rejectBody(new SyntaxError('malformed receipt'));
			await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
			expect(options.signal?.aborted).toBe(false);
			expect(fetchMock).toHaveBeenCalledTimes(1);
		},
	);

	it.each(['signal', 'stillCurrent'] as const)(
		'listMembers rejects a decoded roster after %s becomes stale',
		async (trigger) => {
			const response = new Response('[]', { status: 200, headers: JSON_HEADERS });
			let release: (value: unknown) => void = () => {};
			const decoded = new Promise<unknown>((resolve) => { release = resolve; });
			const json = vi.spyOn(response, 'json').mockReturnValue(decoded);
			const fetchMock = vi.fn().mockResolvedValue(response);
			vi.stubGlobal('fetch', fetchMock);
			const controller = new AbortController();
			let current = true;
			const pending = listMembers(10, {
				signal: controller.signal,
				stillCurrent: () => current,
			});
			await vi.waitFor(() => expect(json).toHaveBeenCalled());
			if (trigger === 'signal') controller.abort();
			else current = false;
			release([]);
			await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
			expect(fetchMock).toHaveBeenCalledTimes(1);
		},
	);
});

const PROBLEM_STATUSES = [400, 404, 500] as const;

function problemBody(status: (typeof PROBLEM_STATUSES)[number]) {
	return {
		type: 'about:blank',
		title: 'Chat request failed',
		status,
		detail: `Chat request failed (${status})`,
	};
}

function problemResponse(status: (typeof PROBLEM_STATUSES)[number]): Response {
	return new Response(JSON.stringify(problemBody(status)), {
		status,
		headers: { 'Content-Type': 'application/problem+json' },
	});
}

describe.each(PROBLEM_STATUSES)('chat guarded write %s problem errors', (status) => {
	afterEach(() => vi.unstubAllGlobals());

	it.each(GUARDED_WRITES)(
		'%s rejects a stale problem body after decoding begins without aborting the write',
		async (_name, invoke, path, method, body) => {
			const reply = problemResponse(status);
			let startDecoding: () => void = () => {};
			const decoding = new Promise<void>((resolve) => { startDecoding = resolve; });
			let release: (value: unknown) => void = () => {};
			const decoded = new Promise<unknown>((resolve) => { release = resolve; });
			const json = vi.spyOn(reply, 'json').mockImplementation(() => {
				startDecoding();
				return decoded;
			});
			const fetchMock = vi.fn().mockResolvedValue(reply);
			vi.stubGlobal('fetch', fetchMock);
			let current = true;
			const pending = invoke(() => current);
			await decoding;
			expect(json).toHaveBeenCalledTimes(1);
			const [actualPath, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			expect(actualPath).toBe(path);
			expect(options.method).toBe(method);
			expect(options.body).toBe(body);
			current = false;
			expect(options.signal?.aborted).toBe(false);
			release(problemBody(status));
			await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
			expect(options.signal?.aborted).toBe(false);
			expect(fetchMock).toHaveBeenCalledTimes(1);
		},
	);

	it.each(GUARDED_WRITES)(
		'%s keeps a current problem body as ProblemError with its response status',
		async (_name, invoke, path, method, body) => {
			const fetchMock = vi.fn().mockResolvedValue(problemResponse(status));
			vi.stubGlobal('fetch', fetchMock);
			const pending = invoke(() => true);
			await expect(pending).rejects.toMatchObject({ name: 'ProblemError', status });
			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [actualPath, options] = fetchMock.mock.calls[0] as [string, RequestInit];
			expect(actualPath).toBe(path);
			expect(options.method).toBe(method);
			expect(options.body).toBe(body);
			expect(options.signal?.aborted).toBe(false);
		},
	);
});
