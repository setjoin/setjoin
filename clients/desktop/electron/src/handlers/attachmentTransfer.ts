import { createHash } from 'node:crypto';
import type { Session } from 'electron';
import { attachmentMintPath, downloadAttachmentRange, type AttachmentRange } from '../../../../../webmail/src/lib/offline/attachmentRange.js';
import { enrolledGatewayOrigin } from '../mam';
import type { NativeBinding } from '../native';
import { readNativeMail } from './mailRead';
import type { NativeMailRead } from '../../../../../webmail/src/lib/native/mailRead.js';
import type { HandlerMap } from './db';

export function makeAttachmentTransferHandlers(native: NativeBinding, session: Session): HandlerMap {
	const active = new Map<string, AbortController>();

	async function context() {
		const origin = enrolledGatewayOrigin(native);
		const cookies = await session.cookies.get({ name: 'access_token', url: origin + attachmentMintPath });
		if (cookies.length !== 1 || !cookies[0].value) throw new Error('native attachment session unavailable');
		// The renderer signs the DPoP proof without receiving the session cookie.
		return { origin, ath: createHash('sha256').update(cookies[0].value).digest('base64url') };
	}

	async function run<T>(id: unknown, origin: unknown, work: (origin: () => string, signal: AbortSignal) => Promise<T>): Promise<T> {
		if (typeof id !== 'string' || !/^[a-z0-9-]{36}$/.test(id) || active.has(id)) throw new Error('invalid mail request id');
		const controller = new AbortController();
		active.set(id, controller);
		const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(30_000)]);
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

	return {
		attachment_transfer_context: context,
		native_mail_read: (id, origin, request) =>
			run(id, origin, (approved, signal) => readNativeMail(session, approved(), request as NativeMailRead, signal)),
		attachment_transfer_read: (id, origin, range, proof) => {
			if (!range || typeof range !== 'object' || (proof !== undefined && typeof proof !== 'string')) {
				throw new Error('invalid attachment transfer');
			}
			return run(id, origin, (requireOrigin, signal) =>
				downloadAttachmentRange(requireOrigin(), range as AttachmentRange, signal,
					(url, init) => {
						const headers = new Headers(init.headers);
						if (proof) headers.set('DPoP', proof);
						return session.fetch(url, { ...init, headers });
					},
					(url, init) => {
						requireOrigin();
						return session.fetch(url, init);
					}));
		},
		attachment_transfer_cancel: id => {
			if (typeof id === 'string') active.get(id)?.abort();
		},
	};
}
