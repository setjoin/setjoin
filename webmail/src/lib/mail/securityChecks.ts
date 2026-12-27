import type { Attachment, Email, EmailAddress } from '$lib/types/jmap';
import { INLINE_IMAGE_TYPES, MAX_ATTACH_BYTES } from './attachmentLimits';
import { resolveReceiptAction, type ReceiptPolicy } from './readReceipt';

// Synthetic, already scoped evidence. No body, blob handle or raw authentication
// headers belong here. A positive presentation decision cannot grant access.
interface ContentEvidence {
	readonly access: 'granted' | 'denied' | 'unknown';
	readonly scan: 'clean' | 'blocked' | 'unknown';
}

export interface AttachmentEvidence extends ContentEvidence,
	Readonly<Pick<Attachment, 'name' | 'type' | 'size' | 'disposition' | 'cid'>> {
	readonly detectedType?: string;
	readonly integrity: 'intact' | 'corrupt' | 'unknown';
	readonly forwarded?: boolean;
}

type AuthResult = 'pass' | 'fail' | 'none' | 'unknown' | 'temperror' | 'permerror';
export interface VerificationEvidence {
	readonly smimeStatus?: Email['smimeStatus'] | 'none' | 'unknown';
	readonly dkim?: AuthResult;
	readonly dmarc?: AuthResult;
	readonly arc?: AuthResult;
}

export interface SenderEvidence extends Readonly<Pick<Email, 'isNameSpoof' | 'isExternal' | 'isFirstTime'>> {
	readonly from: Readonly<EmailAddress>;
	readonly replyTo?: Readonly<EmailAddress>;
}

export interface ReceiptEvidence extends Readonly<Pick<Email, 'readReceiptRequested' | 'deliveryReceiptRequested'>> {
	readonly policy: ReceiptPolicy | 'unknown';
	readonly mode: 'policy' | 'manual';
	readonly consent: 'pending' | 'granted' | 'denied';
	// Independent reports supplied by the server, never derived from a local decision.
	readonly deliveryReport?: 'delivered' | 'failed' | 'unknown';
	readonly readReport?: 'displayed' | 'declined' | 'unknown';
}

export interface MailSecurityEvidence extends ContentEvidence {
	/** An empty list confirms no parts. An absent projection is incomplete. */
	readonly attachments?: readonly AttachmentEvidence[];
	readonly verification?: VerificationEvidence;
	readonly sender?: SenderEvidence;
	readonly receipt?: ReceiptEvidence;
}

type ContentProblem = 'access-denied' | 'access-unknown' | 'blocked' | 'scan-unknown';
type AttachmentProblem = ContentProblem | 'corrupt' | 'integrity-unknown' | 'invalid-size'
	| 'unsafe-name' | 'dangerous-type' | 'unknown-type' | 'mime-mismatch' | 'unsafe-inline'
	| 'unknown-disposition';

function contentProblems(evidence?: ContentEvidence): ContentProblem[] {
	const problems: ContentProblem[] = [];
	if (evidence?.access !== 'granted') problems.push(evidence?.access === 'denied' ? 'access-denied' : 'access-unknown');
	if (evidence?.scan !== 'clean') problems.push(evidence?.scan === 'blocked' ? 'blocked' : 'scan-unknown');
	return problems;
}

const expectedTypes = new Map([
	['pdf', 'application/pdf'], ['txt', 'text/plain'], ['csv', 'text/csv'],
	['png', 'image/png'], ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'],
	['gif', 'image/gif'], ['webp', 'image/webp'], ['zip', 'application/zip'],
	['eml', 'message/rfc822'],
	['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
	['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
	['pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation'],
]);
const dangerousSuffix = /\.(?:exe|com|bat|cmd|msi|scr|dll|lnk|js|vbs|ps1|hta|html?|svg|jar|docm|xlsm|pptm)$/i;
const dangerousTypes = new Set([
	'application/x-msdownload', 'application/x-msdos-program', 'application/x-dosexec',
	'application/vnd.microsoft.portable-executable', 'application/x-executable',
	'application/javascript', 'text/javascript', 'text/html', 'image/svg+xml',
]);
const hiddenCharacters = /[\p{Cc}\p{Cf}]/u;

function mime(value?: string) {
	return typeof value === 'string' && !hiddenCharacters.test(value)
		? value.split(';', 1)[0].trim().toLowerCase() : '';
}

function checkAttachment(part?: AttachmentEvidence) {
	const problems: AttachmentProblem[] = contentProblems(part);
	if (part?.integrity !== 'intact') problems.push(part?.integrity === 'corrupt' ? 'corrupt' : 'integrity-unknown');
	const size = part?.size;
	const validSize = typeof size === 'number' && Number.isSafeInteger(size) && size > 0;
	if (!validSize) problems.push('invalid-size');
	const large = validSize && size > MAX_ATTACH_BYTES;
	const inline = part?.disposition === 'inline';
	if (!inline && part?.disposition !== 'attachment') problems.push('unknown-disposition');

	const name = typeof part?.name === 'string' ? part.name.normalize('NFKC') : '';
	if (!name || /[\\/:]|[. ]$/.test(name) || hiddenCharacters.test(name)) problems.push('unsafe-name');
	const extension = /\.([a-z0-9]+)$/i.exec(name)?.[1].toLowerCase();
	const expected = expectedTypes.get(extension ?? '');
	const declared = mime(part?.type);
	const detected = mime(part?.detectedType);
	if (dangerousSuffix.test(name.trimEnd()) || dangerousTypes.has(declared) || dangerousTypes.has(detected)) {
		problems.push('dangerous-type');
	}
	if (!expected || !declared || !detected) problems.push('unknown-type');
	const types = [expected, declared, detected].filter(Boolean);
	if (new Set(types).size > 1) {
		problems.push('mime-mismatch');
	}
	if (inline && (!INLINE_IMAGE_TYPES.includes(detected) || large ||
		typeof part?.cid !== 'string' || !part.cid.trim() || hiddenCharacters.test(part.cid))) {
		problems.push('unsafe-inline');
	}
	return Object.freeze({ inline, large, forwarded: part?.forwarded === true, problems: Object.freeze(problems) });
}

function authResult(value?: AuthResult) {
	switch (value) {
		case 'pass': case 'fail': case 'none': case 'temperror': case 'permerror': return value;
		default: return 'unknown';
	}
}

function checkVerification(evidence?: VerificationEvidence) {
	const status = evidence?.smimeStatus;
	const smime = status === 'valid' || status === 'invalid' || status === 'untrusted' || status === 'none'
		? status : 'unknown';
	const dkim = authResult(evidence?.dkim);
	const dmarc = authResult(evidence?.dmarc);
	const arc = authResult(evidence?.arc);
	const transport = [dkim, dmarc, arc];
	// A passing ARC chain or DKIM signature alone cannot authenticate From.
	function summary() {
		if (smime === 'invalid' || transport.includes('fail')) return 'failed';
		if (smime === 'untrusted') return 'untrusted';
		if (smime === 'unknown' || transport.some(result => result === 'unknown' ||
			result === 'temperror' || result === 'permerror')) return 'unknown';
		if (smime === 'valid' || dmarc === 'pass') return 'passed';
		return transport.includes('pass') ? 'partial' : 'none';
	}
	return Object.freeze({ smime, dkim, dmarc, arc, summary: summary() });
}

type SenderWarning = 'unknown-sender' | 'name-spoof' | 'external' | 'first-time'
	| 'display-mismatch' | 'reply-to-mismatch' | 'hidden-characters' | 'possible-homograph';

function senderWarnings(sender?: SenderEvidence) {
	const warnings: SenderWarning[] = [];
	const from = sender?.from;
	const address = typeof from?.email === 'string' ? from.email.toLowerCase() : '';
	const display = typeof from?.name === 'string' ? from.name.toLowerCase() : '';
	const reply = typeof sender?.replyTo?.email === 'string' ? sender.replyTo.email.toLowerCase() : '';
	if (!/^[^\s@<>,;]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+$/u.test(address) ||
		typeof sender?.isNameSpoof !== 'boolean' || typeof sender?.isExternal !== 'boolean' ||
		typeof sender?.isFirstTime !== 'boolean') {
		warnings.push('unknown-sender');
	}
	if (sender?.isNameSpoof === true) warnings.push('name-spoof');
	if (sender?.isExternal === true) warnings.push('external');
	if (sender?.isFirstTime === true) warnings.push('first-time');
	if (display.includes('@') && display.trim() !== address) warnings.push('display-mismatch');
	if (sender?.replyTo !== undefined && (!reply || reply !== address)) warnings.push('reply-to-mismatch');
	if ([address, display, reply].some(value => hiddenCharacters.test(value))) warnings.push('hidden-characters');
	// Conservative review cues, not a claim that an international domain is spoofed.
	const idn = [address, reply].some(value => /[^\p{ASCII}]|(?:^|\.)xn--/u.test(value.split('@').pop() ?? ''));
	const mixed = [address, display, reply].some(value => value.split(/[\s.@-]/).some(word =>
		/\p{Script=Latin}/u.test(word) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(word)));
	if (idn || mixed) warnings.push('possible-homograph');
	return Object.freeze(warnings);
}

function receiptAction(receipt: ReceiptEvidence | undefined, eligible: boolean, manual: boolean) {
	if (receipt?.readReceiptRequested !== true) return 'none';
	if (receipt.consent === 'denied') return 'declined';
	if (!eligible || (receipt.policy !== 'ask' && receipt.policy !== 'always') ||
		(receipt.mode !== 'manual' && receipt.mode !== 'policy')) return 'withheld';
	if (receipt.consent === 'granted') return 'send-manually';
	if (receipt.consent !== 'pending') return 'withheld';
	const policy = manual || receipt.mode === 'manual' ? 'ask' : receipt.policy;
	return resolveReceiptAction(policy, true).send ? 'send-automatically' : 'prompt';
}

export function evaluateMailSecurity(evidence: MailSecurityEvidence) {
	const problems = Object.freeze(contentProblems(evidence));
	const complete = Array.isArray(evidence?.attachments);
	// Array.from also checks holes in a partial list.
	const attachments = Object.freeze(complete ? Array.from(evidence.attachments ?? [], checkAttachment) : []);
	const canShowBody = complete && !problems.length && attachments.every(part => !part.problems.length);
	const verification = checkVerification(evidence?.verification);
	const warnings = senderWarnings(evidence?.sender);
	const eligible = canShowBody && !warnings.includes('unknown-sender');
	const manual = warnings.length > 0 || verification.summary !== 'passed';
	const receipt = evidence?.receipt;
	const delivery = receipt?.deliveryReport;
	const read = receipt?.readReport;
	return Object.freeze({
		canShowBody, problems, attachmentsComplete: complete, attachments, verification, warnings,
		receipt: Object.freeze({
			readRequested: receipt?.readReceiptRequested === true,
			deliveryRequested: receipt?.deliveryReceiptRequested === true,
			action: receiptAction(receipt, eligible, manual),
			deliveryReport: delivery === 'delivered' || delivery === 'failed' ? delivery : 'unknown',
			readReport: read === 'displayed' || read === 'declined' ? read : 'unknown',
		}),
	});
}
