import { describe, expect, it } from 'vitest';
import {
	checkStandardTransfer, reconcileStandardClients, standardClientAccess,
	standardClientOperations, standardClientVerification, standardMailHints,
	type MailboxSnapshot, type ReconnectedClient, type SyntheticMailAccess, type TransferSample
} from './standardClientMailExchange';

const access: SyntheticMailAccess = {
	mail: true,
	'feature.imap': true,
	'feature.smtp_submission': true,
	'urn:ietf:params:jmap:mail': true,
	'urn:ietf:params:jmap:submission': true
};
const sample = { accountId: 'fixture-a', sampleId: 'mail-1' } as const;
const file = { partId: 'part-1', bytes: 3, sha256: 'a'.repeat(64) } as const;
const empty = { partId: 'part-2', bytes: 0, sha256: 'b'.repeat(64) } as const;
const send: TransferSample = { ...sample, operation: 'send', attachments: [file, empty] };
const receive: TransferSample = { ...send, operation: 'receive' };
const accepted = { ...sample, outcome: 'accepted', count: 1, attachments: [empty, file] } as const;
const received = { ...accepted, outcome: 'received' } as const;

describe('A14 protocol boundaries', () => {
	it('keeps synthetic results separate from live and Classic evidence', () => {
		expect(standardClientVerification).toEqual({
			enabled: false, classicEquivalent: false, server: 'pending', ui: 'pending',
			liveClients: 'pending', secondDevice: 'pending', isolatedComparison: 'pending'
		});
		expect(Object.isFrozen(standardClientVerification)).toBe(true);
		expect(Object.isFrozen(standardClientOperations)).toBe(true);
		for (const operations of Object.values(standardClientOperations)) {
			expect(Object.isFrozen(operations)).toBe(true);
		}
	});

	it('separates mail access, listener switches and JMAP account capabilities', () => {
		expect(standardClientAccess('imap', 'receive')).toBe('pending');
		const noImap = { ...access, 'feature.imap': false };
		expect(standardClientAccess('imap', 'subscribe', noImap)).toBe('disabled');
		expect(standardClientAccess('smtp', 'send', noImap)).toBe('synthetic');
		const noMsa = { ...access, 'feature.smtp_submission': false };
		expect(checkStandardTransfer('smtp', noMsa, send, accepted)).toBe('disabled');
		expect(checkStandardTransfer('jmap', noMsa, send, accepted)).toBe('accepted');
		const noSubmit = { ...access, 'urn:ietf:params:jmap:submission': false };
		expect(standardClientAccess('jmap', 'send', noSubmit)).toBe('disabled');
		expect(standardClientAccess('jmap', 'receive', noSubmit)).toBe('synthetic');
		expect(standardClientAccess('jmap', 'send', { mail: true })).toBe('pending');
		expect(standardClientAccess('smtp', 'send', { ...access, mail: false })).toBe('disabled');
	});

	it('lists POP retrieval separately and excludes SMTP from mailbox work', () => {
		expect(standardClientOperations.pop).toEqual(['receive', 'attachment', 'delete', 'bounce']);
		expect(checkStandardTransfer('pop', access, receive, received)).toBe('unavailable');
		expect(standardClientAccess('pop', 'delete', access)).toBe('unavailable');
		for (const operation of ['subscribe', 'readFlags', 'writeFlags', 'folders', 'sentCopies'] as const) {
			expect(standardClientAccess('pop', operation, access)).toBe('unsupported');
			expect(standardClientAccess('smtp', operation, access)).toBe('unsupported');
			expect(standardClientAccess('imap', operation, access)).toBe('synthetic');
			expect(standardClientAccess('jmap', operation, access)).toBe('synthetic');
		}
		expect(checkStandardTransfer('imap', access, send, accepted)).toBe('unsupported');
		expect(checkStandardTransfer('smtp', access, receive, received)).toBe('unsupported');
	});
});

describe('synthetic transfer receipts', () => {
	it('requires separate, scoped evidence for submission, delivery and a return notice', () => {
		expect(checkStandardTransfer('smtp', access, send, accepted)).toBe('accepted');
		expect(checkStandardTransfer('imap', access, receive, accepted)).toBe('unexpected-outcome');
		expect(checkStandardTransfer('imap', access, receive, received)).toBe('received');
		expect(checkStandardTransfer('jmap', access, receive, null)).toBe('pending');
		for (const count of [0, 2]) {
			expect(checkStandardTransfer('jmap', access, receive, { ...received, count })).toBe('count-mismatch');
		}
		const bounce = { ...sample, operation: 'bounce', attachments: [] } as const;
		const notice = { ...sample, outcome: 'bounced', count: 1, attachments: [] } as const;
		expect(checkStandardTransfer('jmap', access, receive, notice)).toBe('bounced');
		expect(checkStandardTransfer('imap', access, bounce, notice)).toBe('notice-received');
		expect(checkStandardTransfer('smtp', access, bounce, notice)).toBe('unsupported');
		expect(checkStandardTransfer('imap', access, bounce, { ...notice, sampleId: 'mail-2' })).toBe('wrong-sample');
		expect(checkStandardTransfer('smtp', access, send, { ...accepted, accountId: 'b' })).toBe('wrong-sample');
	});

	it('matches parts by identity, size and SHA-256, including zero-byte parts', () => {
		for (const attachments of [
			[file], [file, empty, empty], [file, file], [empty, { ...file, bytes: 2 }],
			[empty, { ...file, sha256: 'c'.repeat(64) }], [empty, { ...file, partId: 'other' }]
		]) {
			expect(checkStandardTransfer('imap', access, receive, { ...received, attachments }))
				.toBe('attachmentMismatch');
		}
		for (const attachments of [[file, file], [{ ...file, bytes: -1 }], [{ ...file, sha256: 'bad' }]]) {
			expect(checkStandardTransfer('smtp', access, { ...send, attachments }, { ...accepted, attachments }))
				.toBe('attachmentMismatch');
		}
	});

	it('requires corrective action for denial and quota and reconciliation for an uncertain send', () => {
		const failures = [
			['authDenied', 'reauthenticate-before-retry'],
			['quotaExceeded', 'free-space-or-request-quota-before-retry'],
			['temporaryRejection', 'retry-with-backoff'],
			['unknownSubmission', 'reconcile-receipt-before-resubmitting'],
			['recipientRejected', 'correct-recipient-before-resubmitting'],
			['unknown', 'review-failure-without-automatic-retry']
		] as const;
		for (const [reason, hint] of failures) {
			expect(checkStandardTransfer('smtp', access, send, { ...sample, outcome: 'failure', reason }))
				.toBe(reason);
			expect(standardMailHints[reason]).toBe(hint);
		}
		expect(Object.isFrozen(standardMailHints)).toBe(true);
	});
});

const inbox = { id: 'inbox', count: 2, subscribed: true, containsSample: false } as const;
const saved = { id: 'saved', count: 1, subscribed: true, containsSample: true } as const;
const flags = { seen: true, flagged: true, deleted: false } as const;
const reference: MailboxSnapshot = { ...sample, folders: [inbox, saved], flags, sentCopies: 1 };
const first: ReconnectedClient = {
	clientId: 'one', protocol: 'imap', reconnected: true, snapshot: reference
};
const second: ReconnectedClient = {
	clientId: 'two', protocol: 'jmap', reconnected: true, snapshot: { ...reference, folders: [saved, inbox] }
};

function compare(patch: Partial<MailboxSnapshot>) {
	return reconcileStandardClients(access, reference, [first, { ...second, snapshot: { ...reference, ...patch } }]);
}

describe('post-reconnect mailbox comparison', () => {
	it('requires distinct reconnected sync clients on the same synthetic account and message', () => {
		const report = reconcileStandardClients(access, reference, [first, second]);
		expect(report).toEqual({ consistent: true, results: ['consistent', 'consistent'] });
		expect(Object.isFrozen(report)).toBe(true);
		expect(Object.isFrozen(report.results)).toBe(true);
		expect(reconcileStandardClients(access, reference, [first]).consistent).toBe(false);
		expect(reconcileStandardClients(access, reference, [first, first]).results).toContain('invalid-client');
		expect(reconcileStandardClients({ ...access, 'feature.imap': false }, reference, [first, second]))
			.toEqual({ consistent: false, results: ['disabled', 'consistent'] });
		for (const patch of [{ reconnected: false }, { snapshot: null }, { protocol: 'pop' },
			{ protocol: 'smtp' }] as const) {
			expect(reconcileStandardClients(access, reference, [first, { ...second, ...patch }]).consistent)
				.toBe(false);
		}
		expect(compare({ accountId: 'other' }).results).toContain('wrong-sample');
		expect(compare({ sampleId: 'other' }).results).toContain('wrong-sample');
	});

	it('rejects padded client and folder IDs even when the unpadded ID is unique', () => {
		for (const clientId of [' one', 'one ', ' two', 'two '] as const) {
			expect(reconcileStandardClients(access, reference, [first, { ...second, clientId }]))
				.toEqual({ consistent: false, results: ['consistent', 'invalid-client'] });
		}
		for (const id of [' inbox', 'inbox ', ' saved', 'saved '] as const) {
			const folders = [inbox, { ...saved, id }] as const;
			expect(compare({ folders }).results).toEqual(['consistent', 'invalid-snapshot']);
			expect(reconcileStandardClients(access, { ...reference, folders }, [first, second]).results)
				.toEqual(['invalid-reference', 'invalid-reference']);
		}
	});

	it('requires subscription readback and catches stale flags, moves, counts and Sent duplicates', () => {
		expect(compare({ folders: [inbox, { ...saved, subscribed: null }] }).results).toContain('pending');
		expect(compare({ folders: [inbox, { ...saved, subscribed: false }] }).results).toContain('subscription');
		expect(compare({ folders: [saved, saved] }).results).toContain('invalid-snapshot');
		expect(compare({ folders: [inbox, { ...saved, id: 'old' }] }).results).toContain('folders');
		expect(compare({ folders: [{ ...inbox, containsSample: true }, { ...saved, containsSample: false }] })
			.results).toContain('folders');
		expect(compare({ folders: [inbox, { ...saved, count: 2 }] }).results).toContain('count-mismatch');
		for (const change of [{ seen: false }, { flagged: false }, { deleted: true }]) {
			expect(compare({ flags: { ...flags, ...change } }).results).toContain('flags');
		}
		for (const sentCopies of [0, 2]) expect(compare({ sentCopies }).results).toContain('sent-copies');
	});

	it('distinguishes expunge from a deletion mark even when both clients agree', () => {
		const removed = { ...reference, folders: [inbox, { ...saved, count: 0, containsSample: false }], flags: null };
		const marked = { ...reference, flags: { ...flags, deleted: true } };
		const clients = [first, second].map(client => ({ ...client, snapshot: marked }));
		expect(reconcileStandardClients(access, removed, clients).consistent).toBe(false);
		expect(reconcileStandardClients(access, removed, clients.map(client => ({ ...client, snapshot: removed })))
			.consistent).toBe(true);
	});
});
