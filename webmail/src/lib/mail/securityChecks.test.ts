import { describe, expect, it } from 'vitest';
import { MAX_ATTACH_BYTES } from './attachmentLimits';
import {
	evaluateMailSecurity, type AttachmentEvidence, type MailSecurityEvidence,
	type ReceiptEvidence, type SenderEvidence, type VerificationEvidence,
} from './securityChecks';

const pdf: AttachmentEvidence = {
	name: '六月报表.PDF', size: 1024, disposition: 'attachment',
	type: 'Application/PDF; name=report.pdf', detectedType: 'application/pdf',
	access: 'granted', scan: 'clean', integrity: 'intact',
};
const image: AttachmentEvidence = {
	...pdf, name: '图.png', type: 'image/png', detectedType: 'image/png', disposition: 'inline', cid: 'chart',
};
const sender: SenderEvidence = {
	from: { email: 'lin@example.test', name: '林' },
	isNameSpoof: false, isExternal: false, isFirstTime: false,
};
const verification: VerificationEvidence = {
	smimeStatus: 'valid', dkim: 'pass', dmarc: 'pass', arc: 'none',
};
const receipt: ReceiptEvidence = {
	readReceiptRequested: true, deliveryReceiptRequested: true,
	policy: 'always', mode: 'policy', consent: 'pending',
};
const mail: MailSecurityEvidence = {
	access: 'granted', scan: 'clean', attachments: [], sender, verification, receipt,
};

function check(changes: Partial<MailSecurityEvidence> = {}) {
	return evaluateMailSecurity({ ...mail, ...changes });
}

describe('attachment evidence and body visibility', () => {
	it('retains part order and distinguishes forwarded, large and inline parts', () => {
		const result = check({ attachments: [
			{ ...pdf, forwarded: true, size: MAX_ATTACH_BYTES + 1 },
			{ ...pdf, size: MAX_ATTACH_BYTES }, image,
		] });
		expect(result.canShowBody).toBe(true);
		expect(result.attachments).toEqual([
			{ forwarded: true, large: true, inline: false, problems: [] },
			{ forwarded: false, large: false, inline: false, problems: [] },
			{ forwarded: false, large: false, inline: true, problems: [] },
		]);
	});

	it('checks the name, declared MIME and detected MIME independently', () => {
		const result = check({ attachments: [
			{ ...pdf, name: 'report.pdf.EXE', detectedType: 'application/x-msdownload' },
			{ ...pdf, name: 'report.png' }, { ...pdf, type: 'image/jpeg' },
			{ ...pdf, detectedType: 'text/html' }, { ...pdf, detectedType: undefined },
			{ ...pdf, name: 'file.unknown' }, { ...pdf, name: 'picture\u202efdp.pdf' },
			{ ...pdf, name: '../report.pdf' },
		] });
		expect(result.attachments.map(part => part.problems)).toEqual([
			['dangerous-type', 'unknown-type', 'mime-mismatch'],
			['mime-mismatch'], ['mime-mismatch'], ['dangerous-type', 'mime-mismatch'],
			['unknown-type'], ['unknown-type'], ['unsafe-name'], ['unsafe-name'],
		]);
		expect(result.canShowBody).toBe(false);
	});

	it('rejects active, unreferenced and oversized inline content', () => {
		const result = check({ attachments: [
			{ ...image, name: 'logo.svg', type: 'image/svg+xml', detectedType: 'image/svg+xml' },
			{ ...image, cid: null }, { ...image, size: MAX_ATTACH_BYTES + 1 },
		] });
		for (const part of result.attachments) expect(part.problems).toContain('unsafe-inline');
		expect(result.canShowBody).toBe(false);
	});

	it('withholds the entire body and receipt on one inaccessible, blocked or damaged part', () => {
		for (const [change, problem] of [
			[{ access: 'denied' }, 'access-denied'], [{ scan: 'blocked' }, 'blocked'],
			[{ integrity: 'corrupt' }, 'corrupt'], [{ integrity: 'unknown' }, 'integrity-unknown'],
			[{ scan: 'unknown' }, 'scan-unknown'], [{ access: 'unknown' }, 'access-unknown'],
			[{ size: NaN }, 'invalid-size'], [{ size: -1 }, 'invalid-size'],
			[{ size: 2 ** 54 }, 'invalid-size'], [{ disposition: undefined }, 'unknown-disposition'],
		] as const) {
			const part = { ...pdf, ...change, forwarded: true, blobId: 'secret-blob' };
			const input = { ...mail, attachments: [image, part], bodyText: 'secret-text', bodyHTML: 'secret-html' };
			const result = evaluateMailSecurity(input);
			expect(result.attachments[1].problems).toContain(problem);
			expect(result.canShowBody).toBe(false);
			expect(result.receipt.action).toBe('withheld');
			expect(JSON.stringify(result)).not.toMatch(/secret|六月报表|lin@/);
		}
	});

	it('requires message clearance and a complete projection even without attachments', () => {
		expect(check().canShowBody).toBe(true);
		expect(check({ attachments: undefined })).toMatchObject({ canShowBody: false, attachmentsComplete: false });
		expect(check({ attachments: new Array<AttachmentEvidence>(1) }).canShowBody).toBe(false);
		expect(check({ access: 'denied' })).toMatchObject({ canShowBody: false, problems: ['access-denied'] });
		expect(check({ scan: 'blocked' })).toMatchObject({ canShowBody: false, problems: ['blocked'] });
		expect(check({ scan: 'unknown' }).canShowBody).toBe(false);
	});

	it('freezes every returned layer without freezing the caller’s data', () => {
		const result = check({ attachments: [pdf] });
		const part = result.attachments[0];
		for (const value of [result, result.problems, result.attachments, part, part.problems,
			result.verification, result.warnings, result.receipt]) expect(Object.isFrozen(value)).toBe(true);
		expect(Object.isFrozen(pdf)).toBe(false);
	});
});

describe('verification precedence', () => {
	it('keeps each verdict even when failure overrides a pass or missing evidence', () => {
		expect(check().verification.summary).toBe('passed');
		for (const failure of [
			{ smimeStatus: 'invalid' }, { dkim: 'fail' }, { dmarc: 'fail', arc: 'pass' },
			{ arc: 'fail', smimeStatus: 'untrusted' }, { arc: 'fail', dkim: undefined },
		] as const) {
			const result = check({ verification: { ...verification, ...failure } });
			expect(result.verification.summary).toBe('failed');
			expect(result.receipt.action).toBe('prompt');
		}
		expect(check({ verification: { ...verification, dmarc: 'fail' } }).verification)
			.toMatchObject({ smime: 'valid', dmarc: 'fail', summary: 'failed' });
		expect(check({ verification: { smimeStatus: 'untrusted' } }).verification.summary).toBe('untrusted');
	});

	it('never invents S/MIME validity or promotes an ARC or DKIM pass to From authentication', () => {
		const unsigned = { smimeStatus: 'none', dkim: 'none', dmarc: 'none', arc: 'none' } as const;
		expect(check({ verification: unsigned }).verification.summary).toBe('none');
		for (const pass of [{ dkim: 'pass' }, { arc: 'pass' }] as const) {
			expect(check({ verification: { ...unsigned, ...pass } }).verification)
				.toMatchObject({ smime: 'none', summary: 'partial' });
		}
		expect(check({ verification: { ...unsigned, dmarc: 'pass' } }).verification)
			.toMatchObject({ smime: 'none', summary: 'passed' });
		expect(check({ verification: undefined }).verification).toEqual({
			smime: 'unknown', dkim: 'unknown', dmarc: 'unknown', arc: 'unknown', summary: 'unknown',
		});
	});

	it('treats missing, error and unsupported verdicts as inconclusive', () => {
		for (const dkim of [undefined, 'temperror', 'permerror', 'unknown'] as const) {
			const result = check({ verification: { ...verification, dkim } });
			expect(result.verification.summary).toBe('unknown');
			expect(result.receipt.action).toBe('prompt');
		}
		const unexpected = { ...verification, smimeStatus: 'pass', arc: 'valid' } as unknown as VerificationEvidence;
		expect(check({ verification: unexpected }).verification)
			.toMatchObject({ smime: 'unknown', arc: 'unknown', summary: 'unknown' });
	});
});

describe('receipt privacy', () => {
	it('respects explicit refusal, manual consent and policy even when they conflict', () => {
		for (const [changes, action] of [
			[{}, 'send-automatically'], [{ readReceiptRequested: false }, 'none'],
			[{ policy: 'ask' }, 'prompt'], [{ policy: 'ask', consent: 'granted' }, 'send-manually'],
			[{ mode: 'manual' }, 'prompt'], [{ mode: 'manual', consent: 'granted' }, 'send-manually'],
			[{ consent: 'denied' }, 'declined'], [{ policy: 'never', consent: 'granted' }, 'withheld'],
			[{ policy: 'unknown', consent: 'granted' }, 'withheld'],
		] as const) {
			expect(check({ receipt: { ...receipt, ...changes } }).receipt.action).toBe(action);
		}
		expect(check({ receipt: undefined }).receipt.action).toBe('none');
	});

	it('keeps requests, local decisions, delivery and reported disposition independent', () => {
		expect(check().receipt).toMatchObject({
			readRequested: true, deliveryRequested: true, deliveryReport: 'unknown', readReport: 'unknown',
		});
		expect(check({ receipt: { ...receipt, deliveryReport: 'delivered', consent: 'denied' } }).receipt)
			.toMatchObject({ action: 'declined', deliveryReport: 'delivered', readReport: 'unknown' });
		expect(check({ receipt: { ...receipt, readReceiptRequested: false, readReport: 'displayed' } }).receipt)
			.toMatchObject({ action: 'none', readReport: 'displayed', deliveryReport: 'unknown' });
		expect(check({ receipt: { ...receipt, deliveryReport: 'failed', readReport: 'declined' } }).receipt)
			.toMatchObject({ deliveryReport: 'failed', readReport: 'declined' });
	});
});

describe('sender review', () => {
	it('retains concurrent warnings even on authenticated mail', () => {
		expect(check().warnings).toEqual([]);
		const result = check({ sender: {
			from: { email: 'lin@example.test', name: 'finance@example.test' },
			replyTo: { email: 'lin@elsewhere.test' },
			isExternal: true, isNameSpoof: true, isFirstTime: true,
		} });
		expect(result.warnings).toEqual(['name-spoof', 'external', 'first-time', 'display-mismatch', 'reply-to-mismatch']);
		expect(result.receipt.action).toBe('prompt');
	});

	it('requires review for IDNs, mixed scripts and invisible formatting', () => {
		for (const from of [
			{ email: 'lin@xn--bcher-kva.test' }, { email: 'lin@ex\u0430mple.test' },
			{ email: 'lin@example.test', name: 'P\u0430ypal' },
		]) {
			const result = check({ sender: { ...sender, from } });
			expect(result.warnings).toContain('possible-homograph');
			expect(result.receipt.action).toBe('prompt');
		}
		expect(check({ sender: { ...sender, from: { ...sender.from, name: 'a\u202eb' } } }).warnings)
			.toContain('hidden-characters');
	});

	it('withholds receipts for an absent or ambiguous sender', () => {
		for (const source of [undefined, { ...sender, from: { email: 'missing-domain' } }]) {
			const result = check({ sender: source });
			expect(result.warnings).toContain('unknown-sender');
			expect(result.receipt.action).toBe('withheld');
		}
	});
});
