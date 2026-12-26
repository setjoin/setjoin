import { createSubscriber } from 'svelte/reactivity';
import { mailLoginSignal } from '$lib/offline/mailLogin';
import type { Email } from '$lib/types/jmap';

export type EncryptionMode = 'standard' | 'smime' | 'pgp' | 'ome' | 'purview';
export type Certificate = { issuedAt: string; expiresAt: string; isDefault: boolean };
type Operation = 'send' | 'preview' | 'attachment' | 'export';
type Failure = 'unsupported' | 'missing' | 'expired' | 'invalid' | 'unauthorized' | 'decrypt';

export class ProtectionError extends Error {
	constructor(readonly operation: Operation, readonly code: Failure) {
		super(`${operation}: ${code}`);
	}
}

// The identity endpoint returns UTC timestamps. Reject malformed dates that
// Date.parse would otherwise normalize into a different calendar day.
function certificateTime(value: string) {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)?$/.test(value)) return NaN;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().startsWith(value.slice(0, 10)) ? time : NaN;
}

// The certificate list is a negative preflight only. The gateway must still
// verify the sender, every recipient and any required journal certificate.
export function encryptionFailure(mode: EncryptionMode, certs: readonly Certificate[], now = Date.now()) {
	if (mode === 'standard') return null;
	if (mode !== 'smime') return new ProtectionError('send', 'unsupported');
	if (!certs.length) return new ProtectionError('send', 'missing');
	let expired = false;
	for (const cert of certs) {
		const start = certificateTime(cert?.issuedAt);
		const end = certificateTime(cert?.expiresAt);
		if (!(start < end && start <= now)) continue;
		if (end > now) return null;
		expired = true;
	}
	return new ProtectionError('send', expired ? 'expired' : 'invalid');
}

export function isCiphertext(mail: Email) {
	return mail.decryptState !== undefined || (mail.cryptoType != null &&
		!['none', 'smime-signed', 'pgp-signed'].includes(mail.cryptoType));
}

// No plaintext in list rows, snippets, offline projections or serialized
// messages. Only the scoped full Email/get response can supply the reader.
const unlock = Symbol('hosted S/MIME read');
type Sealed = Email & { [unlock]?: (id: string, account: string) => Partial<Email> | null };

function envelope(mail: Email): Sealed {
	const { id, threadId, mailboxIds, keywords, receivedAt, from, cryptoType, decryptState,
		sensitivity, sensitivityPolicy, isExternal } = mail;
	return { id, threadId, mailboxIds, keywords, receivedAt, from, cryptoType, decryptState,
		sensitivity, sensitivityPolicy, isExternal };
}

export function protectRead(mail: Email, account: string | null, workspace?: AbortSignal): Email {
	if (!isCiphertext(mail)) return mail;
	const sealed = envelope(mail);
	// Partial reads can report a decryption error solely because they omit blobId.
	if (account === null && mail.cryptoType != null) sealed.decryptState = undefined;
	if (!account?.trim() || !workspace || workspace.aborted || mail.cryptoType !== 'smime-encrypted' ||
		mail.decryptState !== 'decrypted' || typeof mail.bodyText !== 'string') return sealed;
	const login = mailLoginSignal();
	const lifetime = AbortSignal.any([login, workspace]);
	// Hosted decrypt injects text only. Never prefer residual HTML or inline images.
	const { id, subject, bodyText, attachments, smimeStatus, smimeSignerCn, smimeSignerEmail } = mail;
	let content: Partial<Email> | null = { subject, bodyText, attachments, smimeStatus, smimeSignerCn, smimeSignerEmail };
	lifetime.addEventListener('abort', () => { content = null; }, { once: true });
	const observe = createSubscriber(update => {
		lifetime.addEventListener('abort', update);
		return () => lifetime.removeEventListener('abort', update);
	});
	sealed[unlock] = (messageId, active) => {
		if (lifetime.aborted || login !== mailLoginSignal()) content = null;
		if (!content || active !== account || messageId !== id) return null;
		observe();
		return content;
	};
	return sealed;
}

export function readMail(mail: Sealed, account: string, operation: Exclude<Operation, 'send'>) {
	if (!isCiphertext(mail)) return { email: mail, error: null };
	const email = envelope(mail);
	const denied = (code: Failure) => ({ email, error: new ProtectionError(operation, code) });
	if (mail.cryptoType !== 'smime-encrypted') return denied('unsupported');
	switch (mail.decryptState) {
		case undefined: return denied('unauthorized');
		case 'no_key': return denied('missing');
		case 'wrong_key': return denied('invalid');
		case 'decrypted': {
			const content = mail[unlock]?.(mail.id, account);
			return content ? { email: { ...email, ...content }, error: null } : denied('unauthorized');
		}
		default: return denied('decrypt');
	}
}

// A narrower projection may omit encryption. It can never inherit an
// unlock from another projection or undo a known decryption failure.
export function withKnownEncryption(mail: Email, other: Email): Email {
	if (!isCiphertext(other)) return mail;
	if (!isCiphertext(mail) || other.cryptoType !== 'smime-encrypted' ||
		(other.decryptState && other.decryptState !== 'decrypted')) {
		return envelope({ ...mail, cryptoType: other.cryptoType, decryptState: other.decryptState });
	}
	return mail;
}
