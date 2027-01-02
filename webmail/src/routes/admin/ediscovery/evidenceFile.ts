import { t } from '$lib/i18n';
import { validCalendarDay } from '../adminTimestamp';

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_HEADER_BYTES = 16 * 1024;
const MAX_IDS = 500;
const MBOX_TYPE = 'application/mbox';
const HEADER_END = [13, 10, 13, 10] as const;
const HEADER_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

type ExportErrorKey =
	| 'admin.ediscovery.export.errors.aborted'
	| 'admin.ediscovery.export.errors.incomplete'
	| 'admin.ediscovery.export.errors.invalidManifest'
	| 'admin.ediscovery.export.errors.invalidRequest'
	| 'admin.ediscovery.export.errors.invalidResponse'
	| 'admin.ediscovery.export.errors.scopeChanged'
	| 'admin.ediscovery.export.errors.tooLarge';

export class EvidenceFileError extends Error {}

function fail(key: ExportErrorKey): never {
	throw new EvidenceFileError(t(key));
}

function throwIfInactive(signal: AbortSignal, current: () => boolean): void {
	if (signal.aborted) throw new DOMException(t('admin.ediscovery.export.errors.aborted'), 'AbortError');
	if (!current()) fail('admin.ediscovery.export.errors.scopeChanged');
}

function validateRequest(caseId: number, ids: readonly number[]): void {
	if (!Number.isSafeInteger(caseId) || caseId <= 0) {
		fail('admin.ediscovery.export.errors.invalidRequest');
	}
	if (!Array.isArray(ids) || ids.length < 1 || ids.length > MAX_IDS) {
		fail('admin.ediscovery.export.errors.invalidRequest');
	}
	const seen = new Set<number>();
	for (const id of ids) {
		if (!Number.isSafeInteger(id) || id <= 0 || seen.has(id)) {
			fail('admin.ediscovery.export.errors.invalidRequest');
		}
		seen.add(id);
	}
}

function decodeHeader(bytes: Uint8Array): string {
	try {
		return HEADER_DECODER.decode(bytes);
	} catch {
		return fail('admin.ediscovery.export.errors.invalidManifest');
	}
}

function validateCustodyHeader(bytes: Uint8Array, caseId: number, ids: readonly number[]): void {
	const lines = decodeHeader(bytes).split('\r\n');
	if (lines.length !== 6) fail('admin.ediscovery.export.errors.invalidManifest');
	const [
		fromLine = '',
		caseLine = '',
		countLine = '',
		checksumLine = '',
		requestedLine = '',
		idsLine = ''
	] = lines;
	if (!/^From custody-chain@mailserver [\x20-\x7e]+$/.test(fromLine)) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
	if (caseLine !== `X-Custody-Case-ID: ${caseId}`) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
	if (countLine !== `X-Custody-Message-Count: ${ids.length}`) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
	if (!/^X-Custody-Checksum: sha256:[0-9a-f]{64}$/.test(checksumLine)) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
	const requested = /^X-Custody-Requested-At: (\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/.exec(requestedLine);
	if (!requested || !validCalendarDay(requested[1])) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
	if (idsLine !== `X-Custody-Message-IDs: ${ids.join(',')}`) {
		fail('admin.ediscovery.export.errors.invalidManifest');
	}
}

function validateHeaders(response: Response): {
	filename: string;
	declaredLength: number | null;
	uncompressed: boolean;
} {
	if (response.redirected || response.status !== 200) fail('admin.ediscovery.export.errors.invalidResponse');
	const contentType = response.headers.get('content-type');
	const mediaType = (contentType ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
	if (mediaType !== MBOX_TYPE) fail('admin.ediscovery.export.errors.invalidResponse');
	const disposition = response.headers.get('content-disposition');
	const dispositionMatch = disposition
		? /^attachment\s*;\s*filename\s*=\s*(?:\x22([^\x22]+)\x22|([^;\s]+))$/i.exec(disposition.trim())
		: null;
	if (!dispositionMatch) fail('admin.ediscovery.export.errors.invalidResponse');
	const filename = dispositionMatch[1] ?? dispositionMatch[2] ?? '';
	const stamp = /^ediscovery-(\d{4})(\d{2})(\d{2})-(?:[01]\d|2[0-3])(?:[0-5]\d)(?:[0-5]\d)\.mbox$/.exec(filename);
	if (!stamp || !validCalendarDay([stamp[1], stamp[2], stamp[3]].join('-'))) {
		fail('admin.ediscovery.export.errors.invalidResponse');
	}
	const encoding = (response.headers.get('content-encoding') ?? '').trim().toLowerCase();
	const uncompressed = encoding === '' || encoding === 'identity';
	const lengthHeader = response.headers.get('content-length');
	let declaredLength: number | null = null;
	if (lengthHeader !== null) {
		const trimmedLength = lengthHeader.trim();
		if (!/^\d+$/.test(trimmedLength)) fail('admin.ediscovery.export.errors.invalidResponse');
		const parsedLength = Number(trimmedLength);
		if (!Number.isSafeInteger(parsedLength)) fail('admin.ediscovery.export.errors.invalidResponse');
		if (parsedLength > MAX_BYTES) fail('admin.ediscovery.export.errors.tooLarge');
		if (parsedLength === 0) fail('admin.ediscovery.export.errors.incomplete');
		declaredLength = parsedLength;
	}
	return { filename, declaredLength, uncompressed };
}

export async function deliverEvidenceFile(
	response: Response,
	caseId: number,
	ids: readonly number[],
	signal: AbortSignal,
	current: () => boolean
): Promise<void> {
	throwIfInactive(signal, current);
	validateRequest(caseId, ids);
	const selection = [...ids];

	const { filename, declaredLength, uncompressed } = validateHeaders(response);

	const body = response.body;
	if (response.bodyUsed || body === null || body.locked) {
		fail('admin.ediscovery.export.errors.invalidResponse');
	}
	const reader = body.getReader();
	const chunks: ArrayBuffer[] = [];
	const headerBytes = new Uint8Array(MAX_HEADER_BYTES);
	let total = 0;
	let headerLength = 0;
	let terminatorMatch = 0;
	let headerOffset = 0;
	let headerValidated = false;
	let completed = false;
	let objectUrl: string | undefined;
	let anchor: HTMLAnchorElement | undefined;

	const cancelReader = (): void => {
		void reader.cancel().catch(() => undefined);
	};
	const onAbort = cancelReader;
	signal.addEventListener('abort', onAbort, { once: true });

	try {
		if (signal.aborted) cancelReader();
		while (true) {
			throwIfInactive(signal, current);
			const result = await reader.read().catch(() => {
				throwIfInactive(signal, current);
				return fail('admin.ediscovery.export.errors.incomplete');
			});
			throwIfInactive(signal, current);
			if (result.done) {
				completed = true;
				break;
			}
			const value = result.value;
			if (!ArrayBuffer.isView(value) || value.BYTES_PER_ELEMENT !== 1) {
				fail('admin.ediscovery.export.errors.invalidResponse');
			}
			if (value.byteLength === 0) continue;
			const nextTotal = total + value.byteLength;
			if (!Number.isSafeInteger(nextTotal) || nextTotal > MAX_BYTES) {
				fail('admin.ediscovery.export.errors.tooLarge');
			}
			const copy = new Uint8Array(value.byteLength);
			copy.set(value);
			chunks.push(copy.buffer);
			total = nextTotal;

			if (!headerValidated) {
				for (let index = 0; index < copy.byteLength; index += 1) {
					if (headerLength >= MAX_HEADER_BYTES) {
						fail('admin.ediscovery.export.errors.invalidManifest');
					}
					const byte = copy[index] ?? 0;
					headerBytes[headerLength] = byte;
					headerLength += 1;
					const expected = HEADER_END[terminatorMatch] ?? -1;
					if (byte === expected) {
						terminatorMatch += 1;
						if (terminatorMatch === HEADER_END.length) {
							headerOffset = headerLength;
							validateCustodyHeader(
								headerBytes.subarray(0, headerOffset - HEADER_END.length),
								caseId,
								selection
							);
							headerValidated = true;
							break;
						}
					} else {
						terminatorMatch = byte === 13 ? 1 : 0;
					}
				}
				if (!headerValidated && headerLength >= MAX_HEADER_BYTES) {
					fail('admin.ediscovery.export.errors.invalidManifest');
				}
			}
		}

		throwIfInactive(signal, current);
		if (total === 0) fail('admin.ediscovery.export.errors.incomplete');
		if (!headerValidated) fail('admin.ediscovery.export.errors.invalidManifest');
		if (total <= headerOffset) fail('admin.ediscovery.export.errors.incomplete');
		if (uncompressed && declaredLength !== null && total !== declaredLength) {
			fail('admin.ediscovery.export.errors.incomplete');
		}

		const blob = new Blob(chunks, { type: MBOX_TYPE });
		if (blob.size !== total) fail('admin.ediscovery.export.errors.incomplete');
		throwIfInactive(signal, current);

		objectUrl = URL.createObjectURL(blob);
		anchor = document.createElement('a');
		anchor.href = objectUrl;
		anchor.download = filename;
		anchor.style.display = 'none';
		document.body.append(anchor);
		throwIfInactive(signal, current);
		anchor.click();
	} finally {
		signal.removeEventListener('abort', onAbort);
		try {
			if (!completed) cancelReader();
			reader.releaseLock();
		} finally {
			anchor?.remove();
			if (objectUrl !== undefined) {
				const completedUrl = objectUrl;
				// Allow the browser to consume the navigation before releasing the URL.
				setTimeout(() => URL.revokeObjectURL(completedUrl), 0);
			}
		}
	}
}
