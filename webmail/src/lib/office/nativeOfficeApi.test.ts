import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ProblemError, problemFromResponse } from '$lib/http';
import { EDGE_DEFAULT_ALLOW_STATUSES, type EdgeClientOptions } from '$lib/edge/client';
import {
	OfficeApiError, exportOfficePdf, getOfficeChoices, openOfficeDocument, recalculateWorkbook,
	releaseOfficeLock, saveOfficeVersion, type OfficeFamily, type OfficeRefusal,
	type OpenVersion, type Platform, type Workbook,
} from './nativeOfficeApi';

type Call = (path: string, options: { signal: AbortSignal; body?: unknown }) =>
	Promise<{ response: Response; data?: unknown; error?: unknown }>;

const mock = vi.hoisted(() => {
	const edge = { GET: vi.fn<Call>(), POST: vi.fn<Call>(), DELETE: vi.fn<Call>() };
	return { edge, create: vi.fn((_options: EdgeClientOptions) => edge), login: new AbortController() };
});

vi.mock('$lib/edge/client', async importOriginal => ({
	...await importOriginal<typeof import('$lib/edge/client')>(),
	createEdgeClient: mock.create,
}));
vi.mock('$lib/offline/mailLogin', async importOriginal => ({
	...await importOriginal<typeof import('$lib/offline/mailLogin')>(),
	mailLoginSignal: () => mock.login.signal,
}));

const { GET, POST, DELETE } = mock.edge;
const file = { nodeId: 7, family: 'docx' as const };
const source: OpenVersion = { ...file, versionId: 23 };
const version = { ...source, versionToken: 'v23' };
const workbook: Workbook = { ...version, family: 'xlsx' };
const contentBase64 = 'UEsDBBQAAAA=';
const pdfBase64 = 'JVBERi0xLjc=';
const opened = { ...version, contentBase64 };
const save = { ...file, baseVersionId: 23, versionToken: 'v23', contentBase64 };
const saved = { ...file, baseVersionId: 23, versionId: 27, versionToken: 'v27' };
const choice = { providerId: 'editor', mode: 'edit_online', fileFamily: 'word', available: true, buildId: null };
const choices = { fileFamily: 'word', platform: 'web', localOpenAllowed: false, choices: [choice] };
const params = { path: { id: 7 } };
let controller: AbortController;
let signal: AbortSignal;

function success(data: unknown, status = 200) {
	return { data, response: new Response(null, { status }) };
}

async function refused(call: Promise<unknown>, code: OfficeRefusal) {
	await expect(call).rejects.toBeInstanceOf(OfficeApiError);
	await expect(call).rejects.toMatchObject({ code });
}

beforeEach(() => {
	GET.mockReset();
	POST.mockReset();
	DELETE.mockReset();
	mock.login = new AbortController();
	controller = new AbortController();
	signal = controller.signal;
});

describe('Office edge requests', () => {
	it('keeps the shared authentication and remediation hooks enabled', () => {
		expect(mock.create).toHaveBeenCalledWith({
			cache: 'no-store', onError: problemFromResponse, allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 423],
		});
	});

	it.each(['docx', 'xlsx', 'pptx'] as const)('opens exactly the requested %s version', async family => {
		const document = { ...opened, family };
		POST.mockResolvedValue(success({ ...document, extra: 'ignored' }));
		await expect(openOfficeDocument({ ...source, family }, signal)).resolves.toEqual(document);
		const [path, options] = POST.mock.calls[0];
		expect(path).toBe('/api/drive/files/{id}/office/native/open');
		expect(options).toEqual({ params, signal: options.signal, body: { family, versionId: 23 } });
		expect(options.signal).toBeInstanceOf(AbortSignal);
	});

	it.each([200, 201])('accepts HTTP %i for a new version with the original base and no overwrite switches', async status => {
		const input = { ...save, overwrite: true, versionId: 99 };
		POST.mockResolvedValue(success(saved, status));
		const call = saveOfficeVersion(input, signal);
		input.baseVersionId = 99;
		input.nodeId = 44;
		await expect(call).resolves.toEqual(saved);
		expect(POST).toHaveBeenCalledTimes(1);
		const [path, options] = POST.mock.calls[0];
		expect(path).toBe('/api/drive/files/{id}/office/native/versions');
		expect(options).toEqual({ params, signal: options.signal,
			body: { family: 'docx', baseVersionId: 23, versionToken: 'v23', contentBase64 } });
	});

	it('recalculates a pinned spreadsheet and exports its PDF without putting tokens in URLs', async () => {
		POST.mockResolvedValueOnce(success({ ...workbook, contentBase64 }))
			.mockResolvedValueOnce(success({ ...workbook, pdfBase64 }));
		await expect(recalculateWorkbook(workbook, signal)).resolves.toEqual({ ...workbook, contentBase64 });
		await expect(exportOfficePdf(workbook, signal)).resolves.toEqual({ ...source, family: 'xlsx', pdfBase64 });
		expect(POST.mock.calls.map(([path]) => path)).toEqual([
			'/api/drive/files/{id}/office/native/recalculate', '/api/drive/files/{id}/office/native/export/pdf',
		]);
		for (const [, options] of POST.mock.calls) {
			expect(options.body).toEqual({ family: 'xlsx', versionId: 23, versionToken: 'v23' });
		}
	});

	it.each([
		['docx', 'word'], ['xlsx', 'sheet'], ['pptx', 'presentation'],
	] as const)('checks %s against the Drive provider family', async (family, fileFamily) => {
		const payload = { ...choices, fileFamily, choices: [{ ...choice, fileFamily }] };
		GET.mockResolvedValue(success(payload));
		await expect(getOfficeChoices({ ...file, family }, 'web', signal)).resolves.toEqual(payload);
		expect(GET).toHaveBeenCalledWith('/api/drive/files/{id}/office/choices', {
			params: { ...params, query: { platform: 'web' } }, signal: GET.mock.calls[0][1].signal,
		});
	});

	it('only releases the caller checkout on a confirmed empty response', async () => {
		DELETE.mockResolvedValueOnce(success(undefined, 204))
			.mockResolvedValueOnce(success({ ok: true }))
			.mockResolvedValueOnce(success({ ok: true }, 204));
		await expect(releaseOfficeLock(file, signal)).resolves.toBeUndefined();
		expect(DELETE).toHaveBeenCalledWith('/api/drive/files/{id}/lock', {
			params, signal: DELETE.mock.calls[0][1].signal,
		});
		await refused(releaseOfficeLock(file, signal), 'invalid-response');
		await refused(releaseOfficeLock(file, signal), 'invalid-response');
	});
});

describe('input admission', () => {
	it('rejects an unsupported platform before requesting Office choices', async () => {
		await refused(getOfficeChoices(file, 'mobile' as Platform, signal), 'invalid-input');
		expect(GET).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '7' as unknown as number])(
		'refuses invalid ID %s before dispatch', async id => {
			await refused(openOfficeDocument({ ...source, nodeId: id }, signal), 'invalid-input');
			await refused(openOfficeDocument({ ...source, versionId: id }, signal), 'invalid-input');
			await refused(saveOfficeVersion({ ...save, baseVersionId: id }, signal), 'invalid-input');
			await refused(recalculateWorkbook({ ...workbook, versionId: id }, signal), 'invalid-input');
			await refused(exportOfficePdf({ ...version, versionId: id }, signal), 'invalid-input');
			await refused(getOfficeChoices({ ...file, nodeId: id }, 'web', signal), 'invalid-input');
			await refused(releaseOfficeLock({ ...file, nodeId: id }, signal), 'invalid-input');
			expect(POST).not.toHaveBeenCalled();
			expect(GET).not.toHaveBeenCalled();
			expect(DELETE).not.toHaveBeenCalled();
		},
	);

	it.each(['', '  ', 'token\n', 'v\u000023'])('refuses invalid version token case %#', async versionToken => {
		await refused(saveOfficeVersion({ ...save, versionToken }, signal), 'invalid-input');
		await refused(recalculateWorkbook({ ...workbook, versionToken }, signal), 'invalid-input');
		await refused(exportOfficePdf({ ...version, versionToken }, signal), 'invalid-input');
		expect(POST).not.toHaveBeenCalled();
	});

	it('rejects missing bases, unknown formats, non-workbooks and malformed content', async () => {
		await refused(saveOfficeVersion({ ...save, baseVersionId: undefined as unknown as number }, signal), 'invalid-input');
		await refused(openOfficeDocument({ ...source, family: 'doc' as OfficeFamily }, signal), 'invalid-input');
		await refused(recalculateWorkbook({ ...version, family: 'docx' as 'xlsx' }, signal), 'invalid-input');
		await refused(saveOfficeVersion({ ...save, contentBase64: pdfBase64 }, signal), 'invalid-input');
		await refused(saveOfficeVersion({ ...save, contentBase64: 'UEsDB???' }, signal), 'invalid-input');
		expect(POST).not.toHaveBeenCalled();
	});

	it.each(['UEsDBRQAAAA=', 'UEsDBhQAAAA=', 'UEsDBxQAAAA='])(
		'requires all four ZIP signature bytes on save, open and recalculation (%s)', async contentBase64 => {
			await refused(saveOfficeVersion({ ...save, contentBase64 }, signal), 'invalid-input');
			expect(POST).not.toHaveBeenCalled();
			POST.mockResolvedValueOnce(success({ ...version, contentBase64 }))
				.mockResolvedValueOnce(success({ ...workbook, contentBase64 }));
			await refused(openOfficeDocument(source, signal), 'invalid-response');
			await refused(recalculateWorkbook(workbook, signal), 'invalid-response');
			expect(POST).toHaveBeenCalledTimes(2);
		},
	);

	it('requires a real cancellation signal', async () => {
		await refused(openOfficeDocument(source, { aborted: false } as AbortSignal), 'invalid-input');
		await refused(saveOfficeVersion(save, null as unknown as AbortSignal), 'invalid-input');
		expect(POST).not.toHaveBeenCalled();
	});
});

describe('receipt validation', () => {
	it.each([
		{ versionId: undefined }, { versionId: 0 }, { versionId: -1 }, { versionId: 3.5 },
		{ versionId: '27' }, { versionId: Number.MAX_SAFE_INTEGER + 1 }, { family: 'pptx' },
		{ nodeId: 8 }, { versionToken: ' ' }, { ok: false }, { error: 'failed' },
	])('refuses malformed open and save receipts %j', async fields => {
		POST.mockResolvedValueOnce(success({ ...opened, ...fields })).mockResolvedValueOnce(success({ ...saved, ...fields }));
		await refused(openOfficeDocument(source, signal), 'invalid-response');
		await refused(saveOfficeVersion(save, signal), 'invalid-response');
	});

	it.each([
		{ versionId: 23 }, { baseVersionId: 21 }, { baseVersionId: undefined }, { versionToken: 'v23' },
		{ overwritten: true }, { conflict: 'false' },
	])(
		'requires a distinct version from the exact save base %j', async fields => {
			POST.mockResolvedValue(success({ ...saved, ...fields }));
			await refused(saveOfficeVersion(save, signal), 'invalid-response');
			expect(POST).toHaveBeenCalledTimes(1);
		},
	);

	it.each([202, 204, 206])('refuses HTTP %i even with a valid save receipt', async status => {
		POST.mockResolvedValue(success(saved, status));
		await refused(saveOfficeVersion(save, signal), 'invalid-response');
		expect(POST).toHaveBeenCalledTimes(1);
	});

	it.each([200, 201])('refuses a conflicting save on HTTP %i without retrying', async status => {
		POST.mockResolvedValue(success({ ...saved, conflict: true }, status));
		await refused(saveOfficeVersion(save, signal), 'conflict');
		expect(POST).toHaveBeenCalledTimes(1);
	});

	it('rejects 201 Created for opens', async () => {
		POST.mockResolvedValue(success(opened, 201));
		await refused(openOfficeDocument(source, signal), 'invalid-response');
	});

	it('rejects a redirected response even with a valid receipt', async () => {
		const result = success(saved);
		Object.defineProperty(result.response, 'redirected', { value: true });
		POST.mockResolvedValue(result);
		await refused(saveOfficeVersion(save, signal), 'invalid-response');
	});

	it('classifies a JSON body parse failure as an invalid response without replay', async () => {
		const error = new SyntaxError('Unexpected end of JSON input');
		POST.mockRejectedValue(error);
		const call = saveOfficeVersion(save, signal);
		await refused(call, 'invalid-response');
		await expect(call).rejects.toMatchObject({ cause: error });
		expect(POST).toHaveBeenCalledTimes(1);
	});

	it('rejects missing data, stale reads, mismatched tokens and wrong output formats', async () => {
		POST.mockResolvedValueOnce(success(undefined))
			.mockResolvedValueOnce(success({ ...opened, versionId: 25 }))
			.mockResolvedValueOnce(success({ ...workbook, versionToken: 'other', contentBase64 }))
			.mockResolvedValueOnce(success({ ...version, pdfBase64: contentBase64 }))
			.mockResolvedValueOnce(success({ ...version, family: 'xlsx', pdfBase64 }));
		await refused(openOfficeDocument(source, signal), 'invalid-response');
		await refused(openOfficeDocument(source, signal), 'invalid-response');
		await refused(recalculateWorkbook(workbook, signal), 'invalid-response');
		await refused(exportOfficePdf(version, signal), 'invalid-response');
		await refused(exportOfficePdf(version, signal), 'invalid-response');
	});

	it.each([
		{ platform: 'electron' }, { localOpenAllowed: true }, { fileFamily: 'presentation' }, { nodeId: 8 },
		{ choices: null }, { choices: [{ ...choice, available: 'true' }] },
		{ choices: [{ ...choice, fileFamily: 'sheet' }] }, { choices: [{ ...choice, providerId: '' }] },
	])('rejects inconsistent provider data %j', async fields => {
		GET.mockResolvedValue(success({ ...choices, ...fields }));
		await refused(getOfficeChoices(file, 'web', signal), 'invalid-response');
	});
});

describe('cancellation and loss of authority', () => {
	it('never dispatches after cancellation', async () => {
		controller.abort();
		await refused(saveOfficeVersion(save, signal), 'aborted');
		expect(POST).not.toHaveBeenCalled();
	});

	it('forwards cancellation and discards a late success even with a custom abort reason', async () => {
		POST.mockResolvedValue(success(opened));
		const call = openOfficeDocument(source, signal);
		controller.abort('closed');
		expect(POST.mock.calls[0][1].signal.aborted).toBe(true);
		await refused(call, 'aborted');
		await expect(call).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('classifies a transport AbortError even when the caller is still active', async () => {
		POST.mockRejectedValue(new DOMException('cancelled', 'AbortError'));
		await refused(openOfficeDocument(source, signal), 'aborted');
	});

	it('fences late receipts when the login ends', async () => {
		POST.mockResolvedValue(success(saved));
		const call = saveOfficeVersion(save, signal);
		mock.login.abort();
		expect(POST.mock.calls[0][1].signal.aborted).toBe(true);
		await refused(call, 'revoked');
		await refused(getOfficeChoices(file, 'web', signal), 'revoked');
		expect(GET).not.toHaveBeenCalled();
	});

	it('distinguishes a missing route from revoked access without trying another endpoint', async () => {
		POST.mockResolvedValue({ response: new Response(null, { status: 404 }) });
		await refused(openOfficeDocument(source, signal), 'problem');
		expect(POST).toHaveBeenCalledTimes(1);
		expect(GET).not.toHaveBeenCalled();
	});

	it('discards a provider list that reports revocation', async () => {
		GET.mockResolvedValue(success({ ...choices, revoked: true }));
		await refused(getOfficeChoices(file, 'web', signal), 'revoked');
	});

	it.each([[401, ''], [403, 'BZ323'], [404, 'BZ139'], [409, 'BZ324'], [410, ''], [409, 'lock_revoked']] as const)(
		'uses the wire status %i and problem code %s for revocation', async (status, code) => {
			POST.mockResolvedValue({
				response: new Response(null, { status, headers: { 'x-request-id': 'office-test' } }),
				error: { status: 500, code, detail: 'refused' }, data: saved,
			});
			const call = saveOfficeVersion(save, signal);
			await refused(call, 'revoked');
			await expect(call).rejects.toMatchObject({ problem: { status, code, requestId: 'office-test' } });
			expect(POST).toHaveBeenCalledTimes(1);
		},
	);

	it('preserves a thrown ProblemError and distinguishes lock conflict from revocation', async () => {
		const problem = new ProblemError({ status: 423, code: 'BZ149', detail: 'locked', extensions: { holderId: 8 } });
		POST.mockRejectedValue(problem);
		const call = saveOfficeVersion(save, signal);
		await refused(call, 'conflict');
		await expect(call).rejects.toMatchObject({ cause: problem, problem });
		expect(POST).toHaveBeenCalledTimes(1);
	});

	it('handles plain login errors, revoked success payloads and unknown outcomes without replay', async () => {
		POST.mockRejectedValueOnce(Object.assign(new Error('expired'), { status: 401 }))
			.mockResolvedValueOnce(success({ ...saved, revoked: true }))
			.mockResolvedValueOnce({ response: new Response(null, { status: 503 }), error: {} })
			.mockRejectedValueOnce(new TypeError('offline'));
		for (const code of ['revoked', 'revoked', 'problem', 'transport'] as const) {
			await refused(saveOfficeVersion(save, signal), code);
		}
		expect(POST).toHaveBeenCalledTimes(4);
	});
});
