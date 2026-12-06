import { buildAttachmentTransferUrl } from './transferDestination.js';

export const attachmentMintPath = '/api/mail/attachment-transfer-token';

export interface AttachmentRange {
	accountId: string;
	sha: string;
	size: number;
	start: number;
	length: number;
}

interface MintReply {
	token: string;
	path: string;
	sha256: string;
	size: string;
	etag: string;
}

export async function downloadAttachmentRange(
	origin: string, { accountId, sha, size, start, length }: AttachmentRange, signal: AbortSignal,
	mint: (url: string, init: RequestInit) => Promise<Response>,
	sendRange: (url: string, init: RequestInit) => Promise<Response>,
): Promise<Uint8Array> {
	const destination = buildAttachmentTransferUrl({ approvedOrigin: origin, blobSha256: sha });
	if (destination.kind !== 'ok') throw new Error('invalid native attachment destination');
	if (typeof accountId !== 'string' || !/^[1-9][0-9]*$/.test(accountId) ||
		!Number.isSafeInteger(size) || size <= 0 || size > 8 * 1024 ** 3 ||
		!Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(length) ||
		length <= 0 || length > 256 * 1024 || length > size - start) throw new Error('invalid attachment range request');

	const issued = await mint(destination.origin + attachmentMintPath, {
		method: 'POST', signal, redirect: 'error', cache: 'no-store', credentials: 'include',
		headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ accountId, sha256: sha }),
	});
	if (!issued.ok) {
		await issued.body?.cancel();
		throw new Error('attachment token request failed (' + issued.status + ')');
	}
	const minted = await issued.json() as MintReply;
	if (typeof minted?.token !== 'string' || !minted.token || minted.sha256 !== sha || minted.size !== String(size) ||
		minted.etag !== '"' + sha + '"' || minted.path !== destination.pathname) throw new Error('attachment binding mismatch');
	signal.throwIfAborted();
	const end = start + length - 1;
	const response = await sendRange(destination.url, { signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
		headers: { Authorization: 'Bearer ' + minted.token, Range: 'bytes=' + start + '-' + end, 'If-Range': minted.etag } });
	if (response.status !== 206 || response.headers.get('Content-Range') !== 'bytes ' + start + '-' + end + '/' + size ||
		response.headers.get('ETag') !== minted.etag || ![null, 'identity'].includes(response.headers.get('Content-Encoding'))) {
		await response.body?.cancel();
		throw new Error('invalid attachment range');
	}
	const reader = response.body?.getReader();
	if (!reader) throw new Error('missing attachment range');
	const bytes = new Uint8Array(length);
	let offset = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (offset + value.byteLength > length) {
				await reader.cancel();
				throw new Error('attachment exceeded its range');
			}
			bytes.set(value, offset);
			offset += value.byteLength;
		}
	} finally { reader.releaseLock(); }
	if (offset !== length) throw new Error('incomplete attachment range');
	return bytes;
}
