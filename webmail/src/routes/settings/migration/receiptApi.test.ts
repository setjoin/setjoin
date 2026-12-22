import { beforeEach, describe, expect, it, vi } from 'vitest';
import { controlReceipt, postNewJob, readReceipt, uploadFiles } from './receiptApi';

const { httpRequest } = vi.hoisted(() => ({ httpRequest: vi.fn() }));
vi.mock('$lib/http', () => ({ httpRequest }));

const signal = () => new AbortController().signal;
const json = (body: unknown, status = 200) =>
	new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const raw = (body: string, status = 200) =>
	new Response(body, { status, headers: { 'content-type': 'application/json' } });
const icsFile = () => new File(['ics'], 'private-calendar.ics', { type: 'text/calendar' });
const vcfFile = () => new File(['vcf'], 'private-contacts.vcf', { type: 'text/vcard' });
const base = {
	projection: 'latest', status: 'fetching', id: '9007199254740993',
	sources: ['imap', 'ics', 'vcf'],
	progress: {
		connector: { items_done: 1, items_failed: 0, imported: 1 },
		ics: { imported: 2, skipped: 0 }, vcf: { imported: 1, skipped: 0 }
	},
};

beforeEach(() => httpRequest.mockReset());

describe('readReceipt', () => {
	it('reads the exact opt-in projection and keeps the int64 id string', async () => {
		const s = signal();
		httpRequest.mockResolvedValueOnce(json(base));
		await expect(readReceipt(s)).resolves.toEqual(base);
		expect(httpRequest).toHaveBeenCalledTimes(1);
		expect(httpRequest.mock.calls[0]?.[0]).toBe('/auth/me/migration?projection=latest');
		expect(httpRequest.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ signal: s }));
	});

	it('accepts the exact opt-in none response', async () => {
		httpRequest.mockResolvedValueOnce(json({ projection: 'latest', status: 'none' }));
		await expect(readReceipt(signal())).resolves.toEqual({ projection: 'latest', status: 'none' });
	});

	it.each<[string, () => Response]>([
		['legacy jobs response', () => json({ jobs: [] })],
		['missing projection', () => json({ status: 'none' })],
		['extra top-level field', () => json({ ...base, extra: true })],
		['numeric id', () => json({ ...base, id: 7 })],
		['leading-zero id', () => json({ ...base, id: '01' })],
		['out-of-range id', () => json({ ...base, id: '9223372036854775808' })],
		['unsupported status', () => json({ ...base, status: 'running' })],
		['duplicate sources', () => json({ ...base, sources: ['imap', 'imap'] })],
		['unordered sources', () => json({ ...base, sources: ['ics', 'imap'] })],
		['unknown source', () => json({ ...base, sources: ['imap', 'exchange'] })],
		['flat counter key', () => json({ ...base, progress: { 'connector.items_done': 1 } })],
		['unknown progress key', () => json({ ...base, progress: { percent: 50 } })],
		['negative count', () => json({ ...base, progress: { connector: { items_done: -1 } } })],
		['fractional count', () => json({ ...base, progress: { connector: { items_done: 0.5 } } })],
		['unsafe count', () => json({ ...base, progress: { connector: { items_done: 9007199254740992 } } })],
		['malformed JSON', () => raw('not-json')],
		['non-200 reply', () => json(base, 201)],
	])('rejects malformed projection %s without replay', async (_name, make) => {
		httpRequest.mockResolvedValueOnce(make());
		await expect(readReceipt(signal())).rejects.toThrow();
		expect(httpRequest).toHaveBeenCalledTimes(1);
	});
});

describe('controlReceipt', () => {
	it.each<['pause' | 'resume' | 'cancel', string, number]>([
		['pause', '/auth/me/migration/pause', 202],
		['resume', '/auth/me/migration/resume', 202],
		['cancel', '/auth/me/migration/cancel', 204],
	])('posts %s at its path with the exact acknowledgement', async (action, path, status) => {
		const s = signal();
		httpRequest.mockResolvedValueOnce(new Response(null, { status }));
		await expect(controlReceipt(action, s)).resolves.toBeUndefined();
		expect(httpRequest).toHaveBeenCalledTimes(1);
		expect(httpRequest.mock.calls[0]?.[0]).toBe(path);
		expect(httpRequest.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ method: 'POST', signal: s }));
	});

	it.each<['pause' | 'resume' | 'cancel', number]>([
		['pause', 204], ['resume', 200], ['cancel', 202],
	])('rejects a non-exact acknowledgement for %s without replay', async (action, status) => {
		httpRequest.mockResolvedValueOnce(new Response(null, { status }));
		await expect(controlReceipt(action, signal())).rejects.toThrow();
		expect(httpRequest).toHaveBeenCalledTimes(1);
	});
});

describe('postNewJob', () => {
	it('posts once and returns the exact safe id as a decimal string', async () => {
		const s = signal();
		const body = { source_type: 'imap' };
		httpRequest.mockResolvedValueOnce(json({ id: 9007199254740991, status: 'pending' }, 201));
		await expect(postNewJob(body, s)).resolves.toBe('9007199254740991');
		expect(httpRequest).toHaveBeenCalledTimes(1);
		const [path, init] = httpRequest.mock.calls[0] as [string, RequestInit];
		expect(path).toBe('/auth/me/migration');
		expect(init).toEqual(expect.objectContaining({ method: 'POST', signal: s }));
		expect(init.body).toBe(JSON.stringify(body));
	});

	it.each<[string, number, string]>([
		['wrong status', 200, '{"id":1,"status":"pending"}'],
		['non-pending status', 201, '{"id":1,"status":"fetching"}'],
		['zero id', 201, '{"id":0,"status":"pending"}'],
		['missing id', 201, '{"status":"pending"}'],
		['string id', 201, '{"id":"1","status":"pending"}'],
		['unsafe id', 201, '{"id":9007199254740992,"status":"pending"}'],
		['malformed JSON', 201, 'not-json'],
	])('rejects %s without replay', async (_name, status, body) => {
		httpRequest.mockResolvedValueOnce(raw(body, status));
		await expect(postNewJob({ source_type: 'ews' }, signal())).rejects.toThrow();
		expect(httpRequest).toHaveBeenCalledTimes(1);
	});
});

describe('uploadFiles', () => {
	it('posts bounded synthetic files once with fixed names and exact sizes', async () => {
		const s = signal();
		const ics = icsFile();
		const vcf = vcfFile();
		httpRequest.mockResolvedValueOnce(json({ ics_size: ics.size, vcf_size: vcf.size }));
		await expect(uploadFiles('9007199254740993', ics, vcf, s)).resolves.toBeUndefined();
		expect(httpRequest).toHaveBeenCalledTimes(1);
		const [path, init] = httpRequest.mock.calls[0] as [string, RequestInit];
		expect(path).toBe('/auth/me/migration/upload?job_id=9007199254740993');
		expect(init).toEqual(expect.objectContaining({ method: 'POST', signal: s }));
		const form = init.body as FormData;
		const sent = ['ics', 'vcf'].map((name) => form.get(name) as File);
		expect(sent.map((file) => file.name)).toEqual(['calendar.ics', 'contacts.vcf']);
		expect(sent.map((file) => file.size)).toEqual([ics.size, vcf.size]);
	});

	it('sends only selected files and enforces zero for an absent file', async () => {
		const ics = icsFile();
		httpRequest.mockResolvedValueOnce(json({ ics_size: ics.size, vcf_size: 0 }));
		await uploadFiles('7', ics, null, signal());
		const form = (httpRequest.mock.calls[0]?.[1] as RequestInit).body as FormData;
		expect(form.has('ics')).toBe(true);
		expect(form.has('vcf')).toBe(false);
		httpRequest.mockReset();
		httpRequest.mockResolvedValueOnce(json({ ics_size: ics.size, vcf_size: 1 }));
		await expect(uploadFiles('7', ics, null, signal())).rejects.toThrow();
		expect(httpRequest).toHaveBeenCalledTimes(1);
	});

	it.each<[string, number, string]>([
		['wrong ics count', 200, '{"ics_size":2,"vcf_size":3}'],
		['wrong vcf count', 200, '{"ics_size":3,"vcf_size":4}'],
		['missing vcf count', 200, '{"ics_size":3}'],
		['negative count', 200, '{"ics_size":-1,"vcf_size":3}'],
		['fractional count', 200, '{"ics_size":3.5,"vcf_size":3}'],
		['unsafe count', 200, '{"ics_size":9007199254740992,"vcf_size":3}'],
		['non-200 reply', 201, '{"ics_size":3,"vcf_size":3}'],
		['malformed JSON', 200, 'not-json'],
	])('rejects %s without replay', async (_name, status, body) => {
		httpRequest.mockResolvedValueOnce(raw(body, status));
		await expect(uploadFiles('7', icsFile(), vcfFile(), signal())).rejects.toThrow();
		expect(httpRequest).toHaveBeenCalledTimes(1);
	});
});

it('propagates transport rejections unchanged without replay', async () => {
	const failure = Object.assign(new Error('synthetic denial'), { status: 403 });
	const calls: Array<() => Promise<unknown>> = [
		() => readReceipt(signal()),
		() => controlReceipt('resume', signal()),
		() => postNewJob({ source_type: 'imap' }, signal()),
		() => uploadFiles('7', icsFile(), null, signal()),
	];
	for (const call of calls) {
		httpRequest.mockReset();
		httpRequest.mockRejectedValueOnce(failure);
		await expect(call()).rejects.toBe(failure);
		expect(httpRequest).toHaveBeenCalledTimes(1);
	}
	expect(failure.status).toBe(403);
});
