import { createHash } from 'node:crypto';
import type { Session } from 'electron';
import { attachmentMintPath, downloadAttachmentRange, type AttachmentRange } from '../../../../../webmail/src/lib/offline/attachmentRange.js';
import { enrolledGatewayOrigin } from '../mam';
import type { NativeBinding } from '../native';
import { readNativeMail } from './mailRead';
import type { NativeMailRead } from '../../../../../webmail/src/lib/native/mailRead.js';
import type { HandlerMap } from './db';

export function makeAttachmentTransferHandlers(
	native: NativeBinding, session: Session, senderSignal: () => AbortSignal,
): HandlerMap {
	const active = new Map<string, AbortController>();
	// SyncCoordinator serializes native work. Keep at most one bounded range
	// while the renderer rechecks its revocation fence and device policy.
	let staging: AbortSignal | undefined;
	let staged: { id: string; range: AttachmentRange; bytes: Uint8Array; origin: string; ath: string; signal: AbortSignal } | undefined;

	async function context() {
		const origin = enrolledGatewayOrigin(native);
		const cookies = await session.cookies.get({ name: 'access_token', url: origin + attachmentMintPath });
		if (cookies.length !== 1 || !cookies[0].value) throw new Error('native attachment session unavailable');
		// The renderer signs the DPoP proof without receiving the session cookie.
		return { origin, ath: createHash('sha256').update(cookies[0].value).digest('base64url') };
	}

	async function run<T>(id: unknown, origin: unknown, work: (origin: () => string, signal: AbortSignal) => Promise<T>): Promise<T> {
		if (typeof id !== 'string' || !/^[a-z0-9-]{36}$/.test(id) || active.has(id) || staged?.id === id) throw new Error('invalid mail request id');
		const controller = new AbortController();
		const signal = AbortSignal.any([senderSignal(), controller.signal, AbortSignal.timeout(30_000)]);
		active.set(id, controller);
		const requireOrigin = () => {
			signal.throwIfAborted();
			const approved = enrolledGatewayOrigin(native);
			if (approved !== origin) throw new Error('native attachment server changed');
			return approved;
		};
		try {
			return await work(requireOrigin, signal);
		} finally {
			active.delete(id);
		}
	}

	async function download(requireOrigin: () => string, signal: AbortSignal, range: unknown, proof: unknown) {
		if (!range || typeof range !== 'object' || (proof !== undefined && typeof proof !== 'string')) {
			throw new Error('invalid attachment transfer');
		}
		return downloadAttachmentRange(requireOrigin(), range as AttachmentRange, signal,
			(url, init) => {
				const headers = new Headers(init.headers);
				if (proof) headers.set('DPoP', proof);
				return session.fetch(url, { ...init, headers });
			},
			(url, init) => {
				requireOrigin();
				return session.fetch(url, init);
			});
	}

	return {
		attachment_transfer_context: context,
		native_mail_read: (id, origin, request) =>
			run(id, origin, (approved, signal) => readNativeMail(session, approved(), request as NativeMailRead, signal)),
		attachment_transfer_read: (id, origin, range, proof) =>
			run(id, origin, (approved, signal) => download(approved, signal, range, proof)),
		attachment_cache_offset: (sha, size) => {
			if (typeof sha !== 'string' || !/^[a-f0-9]{64}$/.test(sha) || typeof size !== 'number' ||
				!Number.isSafeInteger(size) || size <= 0 || size > 8 * 1024 ** 3) throw new Error('invalid attachment');

			return native.attachmentCacheOffset(sha, size);
		},
		attachment_cache_stage: (id, origin, range, proof) => run(id, origin, async (approved, signal) => {
			if (staged || (staging && !staging.aborted)) throw new Error('attachment cache busy');
			staging = signal;
			try {
				const before = await context();
				const bytes = await download(approved, signal, range, proof);
				const after = await context();
				if (after.ath !== before.ath || before.origin !== approved()) throw new Error('attachment session changed');
				staged = { id: id as string, range: range as AttachmentRange, bytes, signal, ...before };
				signal.addEventListener('abort', () => {
					if (staged?.signal === signal) staged = undefined;
				}, { once: true });
			} finally {
				if (staging === signal) staging = undefined;
			}
		}),
		attachment_cache_commit: async id => {
			const item = staged;
			if (!item || item.id !== id) throw new Error('no staged attachment range');
			try {
				const current = await context();
				item.signal.throwIfAborted();
				if (item !== staged || current.origin !== item.origin || current.ath !== item.ath ||
					enrolledGatewayOrigin(native) !== item.origin) throw new Error('attachment session changed');

				const { sha, size, start } = item.range;
				return native.attachmentCacheAppend(sha, size, start, Buffer.from(item.bytes));
			} finally {
				if (staged === item) staged = undefined;
			}
		},
		attachment_transfer_cancel: id => {
			if (typeof id === 'string') {
				active.get(id)?.abort();
				if (staged?.id === id) staged = undefined;
			}
		},
	};
}
