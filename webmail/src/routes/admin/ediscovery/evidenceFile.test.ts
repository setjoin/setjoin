import { waitFor } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { deliverEvidenceFile } from './evidenceFile';

const encoder = new TextEncoder();
const CASE_ID = 7;
const SELECTION = [4, 5] as const;
const MAX_CONTENT_LENGTH = 64 * 1024 * 1024;

type CustodyOptions = { caseId?: number; count?: number; ids?: string };

function concatBytes(...parts: Uint8Array[]) {
	const total = parts.reduce((sum, part) => sum + part.length, 0);
	const combined = new Uint8Array(total);
	let offset = 0;
	for (const part of parts) {
		combined.set(part, offset);
		offset += part.length;
	}
	return combined;
}

function custodyHeader(options: CustodyOptions = {}) {
	const { caseId = CASE_ID, count = SELECTION.length, ids = SELECTION.join(',') } = options;
	return [
		'From custody-chain@mailserver Fri Jan 02 00:00:00 2026',
		`X-Custody-Case-ID: ${caseId}`,
		`X-Custody-Message-Count: ${count}`,
		`X-Custody-Checksum: sha256:${'0'.repeat(64)}`,
		'X-Custody-Requested-At: 2026-01-02T00:00:00Z',
		`X-Custody-Message-IDs: ${ids}`,
		'',
		'',
	].join('\r\n');
}

const payload = concatBytes(
	encoder.encode(
		'From alice@example.test Fri Jan 02 00:00:00 2026\r\nSubject: Evidence\r\nX-Custody-Message-ID: 4\r\n\r\nEvidence body\r\n',
	),
	new Uint8Array([0x00, 0x80, 0xff, 0xfe, 0x0d, 0x0a]),
	encoder.encode(
		'From bob@example.test Fri Jan 02 00:00:00 2026\r\nSubject: Later evidence\r\nX-Custody-Message-ID: 5\r\n\r\nSecond body\r\n',
	),
);
const fixture = (options: CustodyOptions = {}) => concatBytes(encoder.encode(custodyHeader(options)), payload);
const fixtureBytes = fixture();
const headerLength = encoder.encode(custodyHeader()).length;

function headers(overrides: Record<string, string> = {}) {
	return {
		'content-type': 'application/mbox',
		'content-disposition': 'attachment; filename=ediscovery-20260102-000000.mbox',
		...overrides,
	};
}

function ok(bytes = fixtureBytes, headerOverrides: Record<string, string> = {}) {
	return new Response(bytes, { status: 200, headers: headers(headerOverrides) });
}

const createObjectURLMock = vi.fn((_blob: Blob | MediaSource) => 'blob:evidence-handoff');
const revokeObjectURLMock = vi.fn<(url: string) => void>();
const originalCreateObjectURL = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
const originalRevokeObjectURL = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
let clickedAnchors: HTMLAnchorElement[] = [];
let restoreAnchorClick: (() => void) | undefined;

beforeEach(() => {
	clickedAnchors = [];
	createObjectURLMock.mockClear();
	revokeObjectURLMock.mockClear();
	Object.defineProperty(URL, 'createObjectURL', { configurable: true, writable: true, value: createObjectURLMock });
	Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, writable: true, value: revokeObjectURLMock });
	const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
		clickedAnchors.push(this);
	});
	restoreAnchorClick = () => click.mockRestore();
});

afterEach(() => {
	restoreAnchorClick?.();
	restoreAnchorClick = undefined;
	clickedAnchors.forEach((anchor) => anchor.remove());
	if (originalCreateObjectURL) Object.defineProperty(URL, 'createObjectURL', originalCreateObjectURL);
	else Reflect.deleteProperty(URL, 'createObjectURL');
	if (originalRevokeObjectURL) Object.defineProperty(URL, 'revokeObjectURL', originalRevokeObjectURL);
	else Reflect.deleteProperty(URL, 'revokeObjectURL');
});

function readBlob(blob: Blob) {
	return new Promise<Uint8Array>((resolve, reject) => {
		const reader = new FileReader();
		reader.onload = () => {
			if (reader.result !== null && typeof reader.result !== 'string') resolve(new Uint8Array(reader.result));
			else reject(new Error('Expected an ArrayBuffer'));
		};
		reader.onerror = () => reject(reader.error ?? new Error('Failed to read blob'));
		reader.readAsArrayBuffer(blob);
	});
}

async function expectNoDownload() {
	expect(clickedAnchors).toHaveLength(0);
	await waitFor(() => expect(revokeObjectURLMock).toHaveBeenCalledTimes(createObjectURLMock.mock.calls.length));
	expect(document.querySelectorAll('a[download]')).toHaveLength(0);
}

describe('deliverEvidenceFile', () => {
	it('hands off the exact binary MBOX for the requested case and selection', async () => {
		await deliverEvidenceFile(ok(), CASE_ID, SELECTION, new AbortController().signal, () => true);

		expect(createObjectURLMock).toHaveBeenCalledTimes(1);
		const handed = createObjectURLMock.mock.calls[0]?.[0];
		expect(handed).toBeInstanceOf(Blob);
		if (!(handed instanceof Blob)) throw new Error('deliverEvidenceFile did not create a Blob');
		expect(handed.type).toBe('application/mbox');
		expect(Array.from(await readBlob(handed))).toEqual(Array.from(fixtureBytes));

		expect(clickedAnchors).toHaveLength(1);
		const anchor = clickedAnchors[0];
		if (!anchor) throw new Error('deliverEvidenceFile did not click an anchor');
		expect(anchor.href).toBe('blob:evidence-handoff');
		expect(anchor.download).toMatch(/^ediscovery-\d{8}-\d{6}\.mbox$/);
		expect(anchor.isConnected).toBe(false);
		await waitFor(() => expect(revokeObjectURLMock).toHaveBeenCalledWith('blob:evidence-handoff'));
		expect(document.querySelectorAll('a[download]')).toHaveLength(0);
	});

	it.each([
		['case', { caseId: 8 }],
		['message count', { count: 1 }],
		['message IDs', { ids: '4,9' }],
	] as const)('rejects a custody header with mismatched %s', async (_field, options) => {
		await expect(
			deliverEvidenceFile(ok(fixture(options)), CASE_ID, SELECTION, new AbortController().signal, () => true),
		).rejects.toThrow();
		await expectNoDownload();
	});

	it('accepts a leap day in the custody timestamp and export filename', async () => {
		const bytes = concatBytes(encoder.encode(custodyHeader().replace('2026-01-02', '2028-02-29')), payload);
		const response = ok(bytes, { 'content-disposition': 'attachment; filename=ediscovery-20280229-000000.mbox' });
		await deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true);
		expect(clickedAnchors).toHaveLength(1);
		await waitFor(() => expect(revokeObjectURLMock).toHaveBeenCalledTimes(1));
	});

	it('rejects a non-MBOX media type without a download', async () => {
		await expect(
			deliverEvidenceFile(ok(fixtureBytes, { 'content-type': 'text/html' }), CASE_ID, SELECTION, new AbortController().signal, () => true),
		).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects an HTTP error response without a download', async () => {
		const response = new Response(fixtureBytes, { status: 403, headers: headers() });
		await expect(deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true)).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects a declared Content-Length above 64 MiB', async () => {
		const response = ok(fixtureBytes, { 'content-length': String(MAX_CONTENT_LENGTH + 1) });
		await expect(deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true)).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects an interrupted stream after the custody header', async () => {
		const partial = fixtureBytes.subarray(0, headerLength + 8);
		let reads = 0;
		const body = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (reads === 0) {
					reads += 1;
					controller.enqueue(partial);
					return;
				}
				controller.error(new Error('synthetic stream failure'));
			},
		}, { highWaterMark: 0 });
		const response = new Response(body, { status: 200, headers: headers() });
		await expect(deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true)).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects an already-aborted signal without a download', async () => {
		const controller = new AbortController();
		controller.abort();
		await expect(deliverEvidenceFile(ok(), CASE_ID, SELECTION, controller.signal, () => true)).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects when the current context becomes false before handoff', async () => {
		let current = true;
		const body = new ReadableStream<Uint8Array>({
			pull(controller) {
				controller.enqueue(fixtureBytes);
				controller.close();
				current = false;
			},
		}, { highWaterMark: 0 });
		const response = new Response(body, { status: 200, headers: headers() });
		await expect(deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => current)).rejects.toThrow();
		await expectNoDownload();
	});

	it('keeps bytes intact across a split custody header', async () => {
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(fixtureBytes.slice(0, headerLength - 2));
				controller.enqueue(fixtureBytes.slice(headerLength - 2));
				controller.close();
			}
		});
		await deliverEvidenceFile(new Response(stream, { headers: headers() }), CASE_ID, SELECTION, new AbortController().signal, () => true);
		const handed = createObjectURLMock.mock.calls[0]?.[0];
		expect(handed).toBeInstanceOf(Blob);
		expect(Array.from(await readBlob(handed as Blob))).toEqual(Array.from(fixtureBytes));
		expect(clickedAnchors).toHaveLength(1);
	});

	it('rejects an empty success body without a download', async () => {
		const response = new Response(new Uint8Array(), { status: 200, headers: headers() });
		await expect(deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true)).rejects.toThrow();
		await expectNoDownload();
	});

	it('rejects an undeclared-length stream whose late chunks exceed 64 MiB', async () => {
		const chunk = new Uint8Array(1024 * 1024);
		chunk.fill(0x41);
		const header = encoder.encode(custodyHeader());
		let cancelled = false;
		let pulls = 0;
		const body = new ReadableStream<Uint8Array>({
			pull(controller) {
				if (pulls === 0) controller.enqueue(header);
				else if (pulls <= 65) controller.enqueue(chunk);
				else controller.close();
				pulls += 1;
			},
			cancel() { cancelled = true; },
		}, { highWaterMark: 0 });
		const response = new Response(body, { status: 200, headers: headers() });
		await expect(
			deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true),
		).rejects.toThrow();
		expect(cancelled).toBe(true);
		expect(pulls).toBe(65);
		expect(response.body?.locked).toBe(false);
		await expectNoDownload();
	});

	it('cancels an in-flight stream and cleans up when aborted after the first bytes', async () => {
		const controller = new AbortController();
		const firstChunk = fixtureBytes.slice(0, headerLength + 10);
		let pulls = 0;
		let cancelCalls = 0;
		const body = new ReadableStream<Uint8Array>({
			pull(streamController) {
				pulls += 1;
				if (pulls === 1) streamController.enqueue(firstChunk);
				else controller.abort();
			},
			cancel() {
				cancelCalls += 1;
			},
		}, { highWaterMark: 0 });
		const response = new Response(body, { status: 200, headers: headers() });
		await expect(
			deliverEvidenceFile(response, CASE_ID, SELECTION, controller.signal, () => true),
		).rejects.toThrow();
		expect(pulls).toBeGreaterThanOrEqual(2);
		expect(cancelCalls).toBe(1);
		expect(response.body?.locked).toBe(false);
		await expectNoDownload();
	});

	it.each([
		['a byte-order mark before the MBOX separator', () => ok(concatBytes(new Uint8Array([0xef, 0xbb, 0xbf]), fixtureBytes))],
		['a custody manifest with no message bytes', () => ok(fixtureBytes.subarray(0, headerLength))],
		['an empty response body', () => ok(new Uint8Array())],
		['a body truncated below its declared length', () => {
			const partial = fixtureBytes.subarray(0, headerLength + 8);
			return ok(partial, { 'content-length': String(partial.length + 16) });
		}],
		['an absent Content-Disposition', () => new Response(fixtureBytes, { status: 200, headers: { 'content-type': 'application/mbox' } })],
		['a malformed Content-Disposition', () => ok(fixtureBytes, { 'content-disposition': 'attachment; filename' })],
		['an impossible custody date', () => ok(concatBytes(encoder.encode(custodyHeader().replace('2026-01-02', '2026-02-29')), payload))],
		['an impossible filename date', () => ok(fixtureBytes, { 'content-disposition': 'attachment; filename=ediscovery-20260431-000000.mbox' })],
		['a non-accepted filename', () => ok(fixtureBytes, { 'content-disposition': 'attachment; filename=evidence-20260102-000000.mbox' })],
	] as const)('rejects %s before handoff', async (_name, makeResponse) => {
		const response = makeResponse();
		await expect(
			deliverEvidenceFile(response, CASE_ID, SELECTION, new AbortController().signal, () => true)
		).rejects.toThrow();
		await expectNoDownload();
	});
});
