import { describe, expect, it } from 'vitest';
import { rotateLoginActivity } from '$lib/offline/mailLogin';
import type { Email } from '$lib/types/jmap';
import { encryptionFailure, isCiphertext, protectRead, ProtectionError, readMail } from './protectedMail';
import { withKnownSensitivity } from './sensitivity';

const cert = { issuedAt: '2024-06-14', expiresAt: '2024-06-16', isDefault: true };
const now = Date.parse('2024-06-15');
const message: Email = {
	id: '1', mailboxIds: {}, cryptoType: 'smime-encrypted', decryptState: 'decrypted',
	subject: 'secret subject', bodyText: 'secret text', bodyHTML: '<p>ignored html</p>',
	attachments: [{ blobId: 'secret', name: 'secret.pdf' }], preview: 'secret preview',
	smimeSignerCn: 'secret signer', to: [{ email: 'reader@example.test' }],
};

describe('encryption capabilities', () => {
	it('standard delivery needs no key and S/MIME needs a current certificate', () => {
		expect(encryptionFailure('standard', [], now)).toBeNull();
		expect(encryptionFailure('smime', [cert], now)).toBeNull();
		expect(encryptionFailure('smime', [], now)?.code).toBe('missing');
		expect(encryptionFailure('smime', [cert], Date.parse(cert.expiresAt))?.code).toBe('expired');
		expect(encryptionFailure('smime', [{ ...cert, expiresAt: 'invalid' }], now)?.code).toBe('invalid');
		expect(encryptionFailure('smime', [{ ...cert, issuedAt: '2024-02-30' }], now)?.code).toBe('invalid');
		expect(encryptionFailure('smime', [{ ...cert, issuedAt: '2024-06-16' }], now)?.code).toBe('invalid');
	});

	it.each(['pgp', 'ome', 'purview'] as const)('a valid S/MIME certificate never enables %s', mode => {
		expect(encryptionFailure(mode, [cert], now)).toMatchObject({ code: 'unsupported', operation: 'send' });
	});

	it.each(['none', 'smime-signed', 'pgp-signed', undefined])('does not label %s encrypted', cryptoType => {
		expect(isCiphertext({ id: '1', mailboxIds: {}, cryptoType })).toBe(false);
	});
});

describe.each(['preview', 'attachment', 'export'] as const)('%s authorization', operation => {
	it('requires live mailbox and login evidence even with matching recipient headers', () => {
		const workspace = new AbortController();
		const sealed = protectRead(message, '42', workspace.signal);
		expect(JSON.stringify(sealed)).not.toContain('secret');
		const result = readMail(sealed, '42', operation);
		expect(result.error).toBeNull();
		expect(result.email).toMatchObject({ bodyText: message.bodyText, attachments: message.attachments });
		expect(result.email.bodyHTML).toBeUndefined();
		for (const stale of [message, { ...sealed, id: '2' }, JSON.parse(JSON.stringify(sealed))]) {
			expect(readMail(stale, '42', operation).error?.code).toBe('unauthorized');
		}
		const denied = readMail(sealed, '43', operation);
		expect(denied.error).toBeInstanceOf(ProtectionError);
		expect(denied.error).toMatchObject({ operation, code: 'unauthorized' });
		expect(JSON.stringify(denied.email)).not.toContain('secret');
		workspace.abort();
		expect(readMail(sealed, '42', operation).error?.code).toBe('unauthorized');
		const next = protectRead(message, '42', new AbortController().signal);
		rotateLoginActivity()(1);
		expect(readMail(next, '42', operation).error?.code).toBe('unauthorized');
	});

	it.each(['no_key', 'wrong_key', 'error', undefined] as const)('withholds all content on %s', decryptState => {
		const sealed = protectRead({ ...message, decryptState }, '42', new AbortController().signal);
		const result = readMail(sealed, '42', operation);
		expect(result.error).toBeInstanceOf(ProtectionError);
		expect(JSON.stringify(result.email)).not.toContain('secret');
	});

	it.each(['pgp-encrypted', 'ome', 'purview', 'unknown'])('rejects %s and conflicting projections', cryptoType => {
		const sealed = protectRead(message, '42', new AbortController().signal);
		const merged = withKnownSensitivity(sealed, { ...message, cryptoType });
		expect(readMail(merged, '42', operation).error?.code).toBe('unsupported');
		const partial = withKnownSensitivity({ id: '1', mailboxIds: {}, bodyText: 'secret' }, sealed);
		expect(readMail(partial, '42', operation).error?.code).toBe('unauthorized');
	});
});
