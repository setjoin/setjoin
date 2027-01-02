import { describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { notesApi } from './api';
import { NotesStore } from './store.svelte';
import { plainDocument, type Attachment } from './types';

vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));
vi.mock('$lib/i18n', () => ({ t: (key: string) => key }));

describe('Quick note writes', () => {
	it.each([
		{ status: 429, body: { status: 429 } },
		{ status: 408, body: { status: 408 } },
		{ status: 503, body: { status: 503 } },
		{ status: 400, body: { status: 400, retryable: true } },
		{ status: 201, body: undefined },
		{ status: 201, body: {} },
		{ status: 201, body: { pageId: 'one' } },
		{ status: 201, body: { outcome: 'created', pageId: '' } },
		{ status: 201, body: { outcome: 'created', pageId: '  ' } },
		{ status: 201, body: { outcome: 'created', pageId: 42 } }
	])('keeps the draft and retries the same write after HTTP $status with $body', async ({ status, body }) => {
		const request = vi.mocked(httpRequest).mockClear()
			.mockResolvedValueOnce(body === undefined ? new Response(null, { status }) : Response.json(body, { status }))
			.mockResolvedValueOnce(Response.json({ outcome: 'created', pageId: 'one' }, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockResolvedValueOnce(Response.json({ id: 'one', mailRefs: [], permissions: {} }));
		const store = new NotesStore(() => true);
		store.newQuick();
		store.dirty = true;
		store.write(api => api.createQuick({ title: 'Plan' }));
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		expect(store.draftQuick).toBe(true);
		expect(store.dirty).toBe(true);
		expect(request).toHaveBeenCalledTimes(1);
		const first = request.mock.calls[0][1];
		const key = new Headers(first?.headers).get('Idempotency-Key');
		expect(key).toBeTruthy();

		store.retry?.();
		await vi.waitFor(() => expect(store.page?.id).toBe('one'));
		const retry = request.mock.calls[1][1];
		expect(new Headers(retry?.headers).get('Idempotency-Key')).toBe(key);
		expect(retry?.body).toEqual(first?.body);
		expect(store.dirty).toBe(false);
	});
});

describe('Note save conflict receipts', () => {
	const pageId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	const copyId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	const draft = {
		baseRevision: 7, title: 'Plan', content: plainDocument('Offline edit'), categories: ['Work'], color: null
	};
	const conflict = {
		status: 409, code: 'notes_revision_conflict', instance: `/notes/${pageId}`,
		currentRevision: 9, conflictCopyId: copyId, conflictCopyRevision: 1
	};

	it.each([
		{ status: 400 }, { code: undefined }, { instance: `/notes/${copyId}` },
		{ conflictCopyId: undefined }, { conflictCopyId: ' ' }, { conflictCopyId: 'bad/id' },
		{ conflictCopyId: '00000000-0000-0000-0000-000000000000' },
		{ conflictCopyId: pageId.toUpperCase() }, { conflictCopyRevision: 2 },
		{ currentRevision: 7 }, { currentRevision: 8.5 }, { currentRevision: Number.MAX_SAFE_INTEGER + 1 }
	])('rejects a mismatched copy receipt %o', async fields => {
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({ ...conflict, ...fields }, { status: 409 }));
		await expect(notesApi(new AbortController().signal).save(pageId, draft))
			.rejects.toThrow('Invalid note conflict receipt');
	});

	it('does not treat unrelated conflicts or a success with the wrong outcome as a copy', async () => {
		const api = notesApi(new AbortController().signal);
		vi.mocked(httpRequest)
			.mockResolvedValueOnce(Response.json(conflict, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ ...conflict, code: 'notes_tree_conflict' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ code: 'notes_idempotency_conflict' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ outcome: 'conflict_copy', pageId: copyId }));
		await expect(api.createBook('Plan', false)).rejects.toMatchObject({ status: 409 });
		await expect(api.save(pageId, draft)).rejects.toMatchObject({ status: 409, code: 'notes_tree_conflict' });
		await expect(api.save(pageId, draft)).rejects.toMatchObject({ status: 409, code: 'notes_idempotency_conflict' });
		await expect(api.save(pageId, draft)).rejects.toThrow('Invalid note save receipt');
	});

	it('retires a disconnected save callback when the Notes session is invalidated', async () => {
		const request = vi.mocked(httpRequest).mockClear().mockRejectedValueOnce(new TypeError('Disconnected'));
		const store = new NotesStore(() => true);
		store.write(api => api.save(pageId, draft));
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		const retry = store.retry;
		store.invalidate(false);
		retry?.();
		expect(store.busy).toBe(false);
		expect(store.retry).toBeUndefined();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('prevents an old access retry from discarding a pending save retry', async () => {
		const request = vi.mocked(httpRequest).mockClear()
			.mockResolvedValueOnce(Response.json({ status: 403 }, { status: 403 }))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockRejectedValueOnce(new TypeError('Disconnected'));
		const store = new NotesStore(() => true);
		store.load();
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		const retryAccess = store.retry;
		retryAccess?.();
		await vi.waitFor(() => expect(store.blocked).toBe(false));
		store.dirty = true;
		store.write(api => api.save(pageId, draft));
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		const retrySave = store.retry;
		retryAccess?.();
		expect(store.retry).toBe(retrySave);
		expect(store.dirty).toBe(true);
		expect(request).toHaveBeenCalledTimes(3);
	});

	it('retries an uncertain save with one key, then retries only the read of the confirmed copy', async () => {
		const request = vi.mocked(httpRequest).mockClear()
			.mockResolvedValueOnce(Response.json({ ...conflict, conflictCopyId: '' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json(conflict, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockRejectedValueOnce(new TypeError('Disconnected'))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockResolvedValueOnce(Response.json({ id: pageId, mailRefs: [], permissions: { canDownloadAttachments: true } }))
			.mockResolvedValueOnce(Response.json({ notebooks: [] }))
			.mockResolvedValueOnce(Response.json({ id: copyId, mailRefs: [], permissions: {} }));
		const store = new NotesStore(() => true);
		store.dirty = true;
		store.write(api => api.save(pageId, draft));
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		expect(store.dirty).toBe(true);
		expect(store.notice).toBe('');
		const retrySave = store.retry;
		retrySave?.();
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		expect(store.notice).toBe('notes.conflict');
		expect(store.dirty).toBe(false);
		const retryRead = store.retry;
		retrySave?.();
		expect(store.retry).toBe(retryRead);
		retryRead?.();
		await vi.waitFor(() => expect(store.retry).toBeDefined());
		expect(store.page).toBeUndefined();
		expect(store.notice).toBe('notes.conflict');
		store.retry?.();
		await vi.waitFor(() => expect(store.page?.id).toBe(copyId));
		retrySave?.();
		expect(store.busy).toBe(false);
		expect(request.mock.calls.map(([url, options]) => [options?.method, url])).toEqual([
			['PATCH', `/api/notes/${pageId}`], ['PATCH', `/api/notes/${pageId}`],
			['GET', '/api/notes/notebooks'], ['GET', `/api/notes/${copyId}`],
			['GET', '/api/notes/notebooks'], ['GET', `/api/notes/${copyId}`],
			['GET', '/api/notes/notebooks'], ['GET', `/api/notes/${copyId}`]
		]);
		const [first, second] = request.mock.calls.map(([, options]) => options);
		const key = new Headers(first?.headers).get('Idempotency-Key');
		expect(key).toBeTruthy();
		expect(new Headers(second?.headers).get('Idempotency-Key')).toBe(key);
		expect(JSON.parse(String(first?.body))).toStrictEqual(draft);
		expect(second?.body).toBe(first?.body);
	});
});

const file: Attachment = {
	id: 'file#1', generation: 'a/b+%', filename: 'note.bin',
	contentType: 'application/octet-stream', sizeBytes: 3, uploadedBy: null, canRemove: false
};

describe('Notes attachment download', () => {
	it('encodes each path segment once and returns the original binary content', async () => {
		const { signal } = new AbortController();
		const bytes = new Uint8Array([0, 128, 255]);
		vi.mocked(httpRequest).mockResolvedValueOnce(new Response(bytes, {
			headers: { 'Content-Type': file.contentType }
		}));

		const blob = await notesApi(signal).download('page 1', file);
		expect(httpRequest).toHaveBeenCalledWith(
			'/api/notes/page%201/attachments/file%231/content/a%2Fb%2B%25',
			expect.objectContaining({
				method: 'GET', cache: 'no-store', signal, allowStatuses: expect.arrayContaining([403, 404])
			})
		);
		expect(blob.type).toBe(file.contentType);
		expect(new Uint8Array(await blob.arrayBuffer())).toEqual(bytes);
	});

	it.each([403, 404])('reports HTTP %i as an edge problem', async status => {
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json({ status }, { status }));
		await expect(notesApi(new AbortController().signal).download('page', file))
			.rejects.toMatchObject({ name: 'EdgeProblemError', status });
	});

	it('rejects incomplete content', async () => {
		vi.mocked(httpRequest).mockResolvedValueOnce(new Response('ab'));
		await expect(notesApi(new AbortController().signal).download('page', file))
			.rejects.toThrow('Incomplete attachment');
	});

	it('discards bytes when access is revoked during the body read', async () => {
		const controller = new AbortController();
		const response = new Response('abc');
		vi.spyOn(response, 'blob').mockImplementation(async () => {
			controller.abort();
			return new Blob(['abc']);
		});
		vi.mocked(httpRequest).mockResolvedValueOnce(response);
		await expect(notesApi(controller.signal).download('page', file))
			.rejects.toMatchObject({ name: 'AbortError' });
	});
});
