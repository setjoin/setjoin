import { describe, expect, it } from 'vitest';
import {
	assessmentStatus, batchStart, cancellationStatus, cancelReview, folderStatus,
	jobsStatus, mailboxTransfer, migrationCsv, personalMigration, sourceStatus,
	webmail16MailMigration
} from './webmail16MailMigration';

const scope = { source: 'imap', request: 2, revision: 3 } as const;
const secret = 'fixture-only-sensitive-marker';
const latest = {
	projection: 'latest', status: 'importing', id: '73', sources: ['imap'],
	progress: { connector: { imported: 2, items_done: 3, items_failed: 1 } }
} as const;
const empty = { projection: 'latest', status: 'none' } as const;

describe('W16 T32 personal migration', () => {
	it('keeps the contract inert and invalidates a successful test on edit, undo or supersession', () => {
		expect(webmail16MailMigration).toEqual({
			stage: 0, enabled: false, liveVerification: 'pending', automaticRetry: false
		});
		const reply = { ...scope, step: 'test', outcome: 'confirmed' } as const;
		expect(sourceStatus(scope, false, reply).testPassed).toBe(true);
		const revision = Number.MAX_SAFE_INTEGER + 1;
		expect(sourceStatus({ ...scope, revision }, false, { ...reply, revision }).testPassed).toBe(false);
		for (const change of [{ revision: 4 }, { revision: 5 }, { request: 3 }]) {
			expect(sourceStatus({ ...scope, ...change }, false, reply).testPassed).toBe(false);
		}
	});

	it('restores the same running or paused job without a create or synthetic percentage', () => {
		const view = personalMigration({ latest });
		expect(view).toMatchObject({
			jobId: '73', phase: 'importing', next: 'track', createOnRestore: false,
			actions: ['pause', 'cancel'], progress: { processed: 3, failed: 1, percent: null }
		});
		expect(personalMigration({ latest: { ...latest, status: 'paused' } }).actions).toEqual(['resume', 'cancel']);
		expect(personalMigration({ latest, total: { jobId: '73', items: 12 } }).progress?.percent).toBe(25);
		for (const total of [{ jobId: '73', items: 2 }, { jobId: '73', items: 0 }, { jobId: '74', items: 12 }]) {
			expect(personalMigration({ latest, total }).progress?.percent).toBeNull();
		}
	});

	it('distinguishes a verified empty history from disappearance, malformed reads and stale controls', () => {
		expect(personalMigration({ latest: empty }).next).toBe('setup');
		expect(personalMigration({ latest: empty, created: 'unconfirmed' }))
			.toMatchObject({ next: 'check-status', actions: [], createOnRestore: false });
		expect(personalMigration({ latest: null }).next).toBe('check-status');
		for (const read of [null, empty, { ...latest, id: '81' }, { ...latest, password: secret },
			{ ...latest, progress: { ics: { imported: -1 } } }]) {
			const view = personalMigration({ latest: read, lastVerified: latest });
			expect(view).toMatchObject({ stale: true, jobId: '73', next: 'check-status', actions: [] });
			expect(JSON.stringify(view)).not.toContain(secret);
		}
	});

	it('keeps checking after an unconfirmed creation if the prior terminal job is still latest', () => {
		for (const status of ['completed', 'failed', 'cancelled'] as const) {
			const lastVerified = { ...latest, status } as const;
			const input = { lastVerified, created: 'unconfirmed' } as const;
			expect(personalMigration({ ...input, latest: lastVerified }))
				.toMatchObject({ next: 'check-status', actions: [], createOnRestore: false });
			expect(personalMigration({ ...input, latest: { ...lastVerified, id: '74' } }).next).toBe('review-result');
			expect(personalMigration({ lastVerified, latest: lastVerified }).next).toBe('review-result');
		}
	});

	it('never reopens a terminal job when a late running receipt arrives', () => {
		for (const status of ['completed', 'failed', 'cancelled'] as const) {
			const lastVerified = { ...latest, status };
			for (const created of [undefined, 'unconfirmed'] as const) {
				expect(personalMigration({ lastVerified, latest, created })).toMatchObject({
					jobId: latest.id, phase: status, stale: true, next: 'check-status', actions: []
				});
			}
			expect(personalMigration({ lastVerified, latest: { ...latest, id: '74' } })).toMatchObject({
				jobId: '74', stale: false, next: 'track', actions: ['pause', 'cancel']
			});
		}
	});

	it('preserves creation after upload and refresh failures without replaying a multipart write', () => {
		const created = { id: '74', upload: 'failed' } as const;
		for (const read of [null, latest, empty]) {
			expect(personalMigration({ latest: read, created, lastVerified: latest })).toMatchObject({
				jobId: '74', upload: 'failed-review-files', retryUpload: false, next: 'check-status',
				actions: [], progress: null, createOnRestore: false
			});
		}
	});

	it('retains completed work and removes obsolete controls after failure or external cancellation', () => {
		for (const status of ['failed', 'cancelled']) {
			expect(personalMigration({ latest: { ...latest, status } })).toMatchObject({
				phase: status, next: 'review-result', actions: [],
				progress: { mail: { imported: 2, skipped: null }, failed: 1 }
			});
		}
	});

	it('keeps zeroes and unknowns distinct across mail, calendar, mixed and unsplit receipts', () => {
		const done = { ...latest, status: 'completed' };
		const ics = { imported: 8, skipped: 0 };
		const vcf = { skipped: 2 };
		const unknown = { imported: null, skipped: null };
		expect(personalMigration({ latest: done }).progress).toMatchObject({
			mail: { imported: 2, skipped: null }, calendar: unknown, contacts: unknown
		});
		expect(personalMigration({ latest: { ...done, sources: ['ics'], progress: { ics } } }).progress)
			.toMatchObject({ mail: unknown, calendar: ics, contacts: unknown });
		const mixed = personalMigration({ latest: {
			...done, sources: ['imap', 'ics', 'vcf'], progress: { ...done.progress, ics, vcf }
		} });
		expect(mixed.progress).toMatchObject({
			mail: { imported: 2, skipped: null }, calendar: ics, contacts: { imported: null, skipped: 2 }
		});
		expect(Object.isFrozen(mixed.progress?.contacts)).toBe(true);
		for (const source of ['ews', 'm365']) {
			expect(personalMigration({ latest: { ...done, sources: [source] } }).progress)
				.toMatchObject({ mail: unknown, calendar: unknown, contacts: unknown, connectorImported: 2 });
		}
	});
});

describe('W16 T52 assessment scope', () => {
	const run = { projectId: 5, runId: 21, generation: 2, request: 4 } as const;
	const review = { ...run, impact: 'mapping' } as const;
	const input = {
		selected: run, read: run, review, allowed: true, locale: 'de', documentLanguage: 'zh'
	} as const;

	it('clears historical evidence and decisions across projects, runs, generations and late replies', () => {
		const generation = Number.MAX_SAFE_INTEGER + 1;
		const selected = { ...run, generation };
		expect(assessmentStatus({ ...input, selected, read: selected, review: { ...review, generation } }))
			.toMatchObject({ evidenceRunId: null, confirmation: null });
		for (const change of [{ projectId: 6 }, { runId: 20 }, { generation: 3 }, { request: 5 }]) {
			const selected = { ...run, ...change };
			expect(assessmentStatus({ ...input, selected })).toMatchObject({
				status: 'loading', evidenceRunId: null, confirmation: null
			});
			expect(assessmentStatus({ ...input, selected, read: selected })).toMatchObject({
				status: 'ready', evidenceRunId: selected.runId, confirmation: null
			});
		}
		for (const read of ['loading', 'empty', 'failed'] as const) {
			expect(assessmentStatus({ ...input, read })).toMatchObject({ status: read, evidenceRunId: null, confirmation: null });
		}
		for (const read of ['ready', 'unexpected', null]) {
			expect(assessmentStatus({ ...input, read: read as unknown as typeof run }))
				.toMatchObject({ status: 'failed', evidenceRunId: null, confirmation: null });
		}
		expect(assessmentStatus({ ...input, allowed: false }).confirmation).toBeNull();
		expect(assessmentStatus({ ...input, allowed: 'false' as unknown as boolean }).confirmation).toBeNull();
		expect(assessmentStatus({ ...input, review: undefined }).confirmation).toBeNull();
	});

	it('requires a digest for artifact deletion but allows mapping without one', () => {
		const deletion = { ...run, impact: 'delete-artifact' } as const;
		expect(assessmentStatus({ ...input, review: deletion }))
			.toMatchObject({ invalidDigest: true, digestSource: null, confirmation: null });
		expect(assessmentStatus(input)).toMatchObject({ invalidDigest: false, confirmation: { impact: 'mapping' } });
	});

	it('separates document language, validates digest provenance and never publishes', () => {
		const digest = { from: 'verified-projection', value: 'ab'.repeat(32) } as const;
		const deletion = { ...review, impact: 'delete-artifact', digest } as const;
		expect(assessmentStatus({ ...input, review: deletion })).toMatchObject({
			locale: 'de', documentLanguage: 'zh', publish: false, digestSource: digest.from,
			confirmation: { projectId: 5, runId: 21, impact: 'delete-artifact' }
		});
		const unverified = { ...digest, from: 'unknown' } as unknown as typeof digest;
		expect(assessmentStatus({ ...input, review: { ...deletion, digest: unverified } }))
			.toMatchObject({ invalidDigest: true, digestSource: null, confirmation: null });
		for (const value of ['', 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), [digest.value] as unknown as string]) {
			expect(assessmentStatus({ ...input, review: { ...deletion, digest: { ...digest, value } } }))
				.toMatchObject({ invalidDigest: true, confirmation: null });
		}
	});
});

describe('W16 T53 mailbox transfers and folders', () => {
	const first = { id: 1, email: 'a@example.test', userId: 3, name: 'Alex' } as const;
	const second = { id: 2, email: 'alex.second@example.test', userId: 4, name: 'Alex' } as const;
	const choice = { kind: 'import', file: 'messages.zip', bytes: 128 } as const;
	const dialog = { selected: second, rows: [first, second], request: 8, allowed: true, choice } as const;
	const captured = { mailboxId: second.id, request: 8 } as const;
	const upload = { ...captured, kind: 'import' } as const;

	it('requires explicit, still-current selection for both directions, independent of row order', () => {
		for (const operation of [choice, { kind: 'export', format: 'mbox' }] as const) {
			const input = { ...dialog, choice: operation };
			expect(mailboxTransfer({ ...input, selected: null }).canSubmit).toBe(false);
			expect(mailboxTransfer({ ...input, allowed: false }).target).toBeNull();
			expect(mailboxTransfer({ ...input, allowed: 'false' as unknown as boolean }).target).toBeNull();
			expect(mailboxTransfer({ ...input, rows: [{ ...second, userId: 9 }] }).canSubmit).toBe(false);
			const selected = { ...second, userId: Number.MAX_SAFE_INTEGER + 1 };
			expect(mailboxTransfer({ ...input, selected, rows: [selected] }).canSubmit).toBe(false);
			const rows = [second];
			rows.length = 2;
			expect(mailboxTransfer({ ...input, rows }).canSubmit).toBe(false);
			expect(mailboxTransfer({ ...input, rows: [second, first] })).toMatchObject({
				canSubmit: true, target: { id: 2, email: 'alex.second@example.test', userId: 4 }
			});
		}
	});

	it('gates duplicate submissions and lost receipts, and never displays a prior mailbox result', () => {
		const reply = { ...upload, outcome: 'unconfirmed' } as const;
		expect(mailboxTransfer({ ...dialog, reply: { ...upload, outcome: 'pending' } }).canSubmit).toBe(false);
		expect(mailboxTransfer({ ...dialog, reply })).toMatchObject({
			file: choice.file, canSubmit: false, imported: null, failed: null
		});
		expect(mailboxTransfer({ ...dialog, reply, reviewedAfterLoss: true }).canSubmit).toBe(true);
		expect(mailboxTransfer({ ...dialog, reply: { ...upload, outcome: 'rejected' } }))
			.toMatchObject({ canSubmit: true, target: { id: 2 }, file: choice.file });
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, mailboxId: 1 } }).outcome).toBe('ready');
	});

	it('clears processed input, retaining sanitized item failures and honest partial counts', () => {
		const reply = {
			...upload, outcome: 'confirmed', imported: 2,
			failed: [{ index: 0, file: secret, error: secret }, { index: 3, error: secret }]
		} as const;
		const result = mailboxTransfer({ ...dialog, reply });
		expect(result).toMatchObject({
			outcome: 'partial', imported: 2, failed: 2, file: null, canSubmit: false,
			failures: [{ index: 0, reason: 'import-failed' }, { index: 3, reason: 'import-failed' }]
		});
		expect(JSON.stringify(result)).not.toContain(secret);
		expect(Object.isFrozen(result.failures)).toBe(true);
		expect(Object.isFrozen(result.failures?.[0])).toBe(true);
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, imported: 0 } }).outcome).toBe('failed');
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, failed: [] } }).failed).toBe(0);
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, imported: -1 } }).outcome).toBe('unconfirmed');
		const failed = new Array<typeof reply.failed[number]>(1);
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, failed } }))
			.toMatchObject({ outcome: 'unconfirmed', failed: null, canSubmit: false });
	});

	it('withholds malformed import failures without projecting raw data into the receipt', () => {
		const reply = { ...upload, outcome: 'confirmed', imported: 2 } as const;
		for (const failure of [
			{ index: -1, error: secret }, { index: 0.5, error: secret },
			{ index: Number.MAX_SAFE_INTEGER + 1, error: secret },
			{ index: secret as unknown as number, error: secret }, { error: null as unknown as string }
		]) {
			const result = mailboxTransfer({ ...dialog, reply: { ...reply, failed: [failure] } });
			expect(result).toMatchObject({
				outcome: 'unconfirmed', imported: null, failed: null, failures: null, file: choice.file, canSubmit: false
			});
			expect(JSON.stringify(result)).not.toContain(secret);
		}
		expect(mailboxTransfer({ ...dialog, reply: { ...reply, failed: [{ error: secret }] } }))
			.toMatchObject({ outcome: 'partial', failures: [{ index: null, reason: 'import-failed' }] });
	});

	it('checks whole-mailbox export samples without inferring completeness from a download', () => {
		const input = { ...dialog, choice: { kind: 'export', format: 'eml' } } as const;
		const reply = { ...captured, kind: 'export', outcome: 'confirmed' } as const;
		expect(mailboxTransfer({ ...input, reply })).toMatchObject({
			exportFormat: 'eml', exportScope: 'whole-mailbox', sampleOwnership: 'unknown', completeExportVerified: false
		});
		expect(mailboxTransfer({ ...input, reply: { ...reply, sampleMailboxIds: [2, 2] } }).sampleOwnership).toBe('matched');
		const scalar = '2' as unknown as readonly number[];
		expect(mailboxTransfer({ ...input, reply: { ...reply, sampleMailboxIds: scalar } }).sampleOwnership).toBe('unknown');
		const incomplete = [2];
		incomplete.length = 2;
		expect(mailboxTransfer({ ...input, reply: { ...reply, sampleMailboxIds: incomplete } }))
			.toMatchObject({ sampleOwnership: 'unknown', completeExportVerified: false });
		expect(mailboxTransfer({ ...input, reply: { ...reply, sampleMailboxIds: [2, 1] } }))
			.toMatchObject({ sampleOwnership: 'mismatch', outcome: 'wrong-mailbox' });
		expect(mailboxTransfer({ ...input, reply: { ...reply, outcome: 'rejected' } }))
			.toMatchObject({ canSubmit: true, target: { id: 2 }, outcome: 'rejected' });
	});

	it('clears late folders, retries the current mailbox and scopes deletion to the full path', () => {
		const folder = { id: 9, mailboxId: 2, path: 'Projects/Archive' } as const;
		const reply = { ...captured, folders: [folder] } as const;
		const review = { ...captured, folderId: 9, path: folder.path };
		expect(folderStatus(captured, { ...reply, mailboxId: 1 }, review))
			.toMatchObject({ folders: [], deleteReview: null });
		expect(folderStatus(captured, { ...captured, folders: null }, review))
			.toMatchObject({ status: 'failed', folders: [], retryMailboxId: 2, deleteReview: null });
		const conflicting = [folder, { ...folder, path: 'Archive' }];
		const incomplete = [folder];
		incomplete.length = 2;
		expect(folderStatus(captured, { ...reply, folders: incomplete }, review))
			.toMatchObject({ status: 'failed', folders: [], retryMailboxId: 2, deleteReview: null });
		expect(folderStatus(captured, { ...reply, folders: conflicting }, review))
			.toMatchObject({ status: 'failed', folders: [], retryMailboxId: 2, deleteReview: null });
		const path = '   ';
		expect(folderStatus(captured, { ...reply, folders: [{ ...folder, path }] }, { ...review, path }))
			.toMatchObject({ status: 'failed', folders: [], retryMailboxId: 2, deleteReview: null });
		expect(folderStatus(captured, reply, review).deleteReview).toMatchObject({
			folder: { path: folder.path }, descendants: 'removed', messages: 'retained'
		});
		expect(folderStatus(captured, reply, { ...review, path: 'Archive' }).deleteReview).toBeNull();
		expect(folderStatus(captured, reply)).toMatchObject({ folders: [{ id: 9, path: folder.path }], deleteReview: null });
	});
});

const jobs = [
	{ id: 1, userId: 21, source: 'imap', status: 'pending' },
	{ id: 2, userId: 22, source: 'ews', status: 'paused' },
	{ id: 3, userId: 23, source: 'm365', status: 'importing' },
	{ id: 4, userId: 24, source: 'imap', status: 'completed' }
] as const;
const read = { sequence: 1, at: '2024-06-15T12:00:00Z', rows: jobs } as const;

describe('W16 T54 source configuration and batch start', () => {
	it('distinguishes unread, empty and interrupted refreshes, including stale empty lists', () => {
		expect(jobsStatus(1, null)).toMatchObject({ status: 'unread', updatedAt: null, retry: true, showSetup: false });
		const none = { ...read, rows: [] };
		expect(jobsStatus(1, none)).toMatchObject({ status: 'empty', showSetup: true });
		expect(jobsStatus(2, null, none)).toMatchObject({ status: 'stale', showSetup: false, retry: true });
		expect(jobsStatus(2, read, read)).toMatchObject({ status: 'stale', rows: jobs, updatedAt: read.at });
		expect(jobsStatus(1, { ...read, rows: [jobs[0], jobs[0]] }).status).toBe('unread');
		const rows = [jobs[0]];
		rows.length = 2;
		expect(jobsStatus(1, { ...read, rows })).toMatchObject({ status: 'unread', retry: true, rows: [] });
		expect(jobsStatus(2, null, { ...read, rows }).status).toBe('unread');
		for (const at of ['2024-02-30T12:00:00Z', '2024-06-15T12:00:00']) {
			expect(jobsStatus(1, { ...read, at }).status).toBe('unread');
			expect(jobsStatus(2, null, { ...read, at }).status).toBe('unread');
		}
	});

	it('requires positive safe sequences for both the request and the stale snapshot', () => {
		const unread = { status: 'unread', rows: [], updatedAt: null, showSetup: false, retry: true } as const;
		for (const sequence of [0, -1, 0.5]) {
			expect(jobsStatus(2, null, { ...read, sequence })).toMatchObject(unread);
		}
		for (const sequence of [1.5, Number.MAX_SAFE_INTEGER + 1, Infinity]) {
			expect(jobsStatus(sequence, null, read)).toMatchObject(unread);
		}
	});

	it('only accepts matching source receipts, retaining the last confirmed connection on failure', () => {
		for (const source of ['imap', 'ews', 'm365'] as const) {
			const current = { ...scope, source };
			for (const outcome of ['confirmed', 'rejected', 'unconfirmed'] as const) {
				const reply = { ...current, step: 'save', outcome, clientSecret: secret, error: secret } as const;
				const status = sourceStatus(current, false, reply);
				expect(status).toMatchObject({ outcome, saved: outcome === 'confirmed', retry: outcome !== 'confirmed' });
				expect(JSON.stringify(status)).not.toContain(secret);
			}
		}
		const current = { ...scope, source: 'm365' } as const;
		const reply = { ...current, step: 'disconnect', outcome: 'unconfirmed' } as const;
		expect(sourceStatus(current, true, reply)).toMatchObject({ connected: true, recheck: true, retry: true });
		const done = { ...reply, outcome: 'confirmed' } as const;
		expect(sourceStatus(current, true, done).connected).toBe(false);
		expect(sourceStatus(scope, true, done)).toMatchObject({ connected: true, outcome: 'idle' });
	});

	it('counts accepted IDs only and blocks replay of in-flight, partial, ambiguous and stale starts', () => {
		const current = { ...scope, expected: 2 };
		const reply = { ...scope, outcome: 'confirmed', status: 'pending', ids: ['73', 74] } as const;
		expect(batchStart({ ...current, expected: Number.MAX_SAFE_INTEGER + 1 }, reply))
			.toMatchObject({ status: 'unconfirmed', accepted: null });
		expect(batchStart(current, reply)).toMatchObject({
			status: 'accepted', accepted: ['73', '74'], count: 2, retainTargets: false
		});
		expect(batchStart(current, { ...reply, ids: [73] })).toMatchObject({
			status: 'partial', count: 1, retainTargets: true, checkJobs: true, canResubmit: false
		});
		const incomplete = [73];
		incomplete.length = 2;
		for (const ids of [[], incomplete, [73, '73'], [0], [secret], [73, 74, 75]]) {
			expect(batchStart(current, { ...reply, ids })).toMatchObject({
				status: 'unconfirmed', count: null, accepted: null, retainTargets: true, checkJobs: true, canResubmit: false
			});
		}
		expect(batchStart(current, { ...reply, outcome: 'pending' }).canResubmit).toBe(false);
		expect(batchStart(current, { ...reply, outcome: 'unconfirmed' })).toMatchObject({ checkJobs: true, canResubmit: false });
		expect(batchStart(current, { ...reply, outcome: 'rejected' })).toMatchObject({ retainTargets: true, canResubmit: true });
		expect(batchStart(current, { ...reply, revision: 2 })).toMatchObject({ status: 'superseded', accepted: null });
	});
});

describe('W16 T55 CSV preview and selective cancellation', () => {
	const context = { ...scope, authMode: 'per_user' } as const;
	const csv = [
		'source_email,target_email,password',
		'a@example.test,b@example.test,"fixture-only-sensitive-marker,quoted"',
		'c@example.test',
		'A@example.test,b@example.test,duplicate',
		'x@example.test,y@example.test,existing',
		',,'
	].join('\r\n');
	const existing = [{ sourceEmail: 'x@example.test', targetEmail: 'y@example.test' }] as const;

	it('reconciles every physical record without returning passwords or appending unreviewed pairs', () => {
		const result = migrationCsv(csv, context, existing, context);
		if (!result.ok) throw new Error(result.error);
		expect(result.counts).toEqual({ total: 5, valid: 1, needsCorrection: 2, duplicate: 1, skipped: 1 });
		expect(result.rows.map(({ line, reason }) => [line, reason])).toEqual([
			[2, null], [3, 'columns'], [4, 'duplicate'], [5, 'skipped'], [6, 'missing_source']
		]);
		expect(result.additions).toEqual([{ sourceEmail: 'a@example.test', targetEmail: 'b@example.test' }]);
		expect(JSON.stringify(result)).not.toContain(secret);
		expect(Object.isFrozen(result.additions[0])).toBe(true);
		expect(existing).toHaveLength(1);
		for (const confirmation of [undefined, { ...context, revision: 4 }, { ...context, request: 5 }]) {
			expect(migrationCsv(csv, context, existing, confirmation)).toMatchObject({ ok: true, additions: [] });
		}
	});

	it('refuses to append CSV pairs when the existing target list has a gap', () => {
		const targets = [...existing];
		targets.length += 1;
		expect(migrationCsv(csv, context, targets, context)).toEqual({ ok: false, error: 'incomplete_targets' });
	});

	it('requires passwords only for applicable sources and rejects malformed files without echoing input', () => {
		const text = 'source_email,target_email\na@example.test,b@example.test';
		for (const source of ['imap', 'ews'] as const) {
			expect(migrationCsv(text, { ...context, source }, [])).toEqual({ ok: false, error: 'missing_columns' });
		}
		expect(migrationCsv(text, { ...context, source: 'm365' }, [])).toMatchObject({ ok: true, counts: { valid: 1 } });
		expect(migrationCsv(csv + '\n"' + secret, context, [])).toEqual({ ok: false, error: 'unclosed_quote' });
	});

	const list = jobsStatus(1, read);
	const batch = cancelReview(list, 42, 'all', true);
	it('limits select-all to cancellable jobs and blocks dismissal, repeats, stale reads and lost permission', () => {
		expect(batch.count).toBe(3);
		expect(batch.rows.map(row => [row.id, row.source, row.selected])).toEqual([
			[1, 'imap', true], [2, 'ews', true], [3, 'm365', true], [4, 'imap', false]
		]);
		expect(cancellationStatus(batch, 'confirming', list, true).canConfirm).toBe(true);
		expect(cancellationStatus(batch, 'dismissed', list, true).canConfirm).toBe(false);
		expect(cancellationStatus(batch, 'pending', list, true).canConfirm).toBe(false);
		expect(cancellationStatus(batch, 'confirming', list, false).canConfirm).toBe(false);
		const malformed = 'false' as unknown as boolean;
		expect(cancelReview(list, 42, 'all', malformed).count).toBe(0);
		expect(cancellationStatus(batch, 'confirming', list, malformed).canConfirm).toBe(false);
		expect(cancelReview(jobsStatus(2, null, read), 43, 'all', true).count).toBe(0);
	});

	it('blocks cancellation with an incomplete selection or prior confirmation list', () => {
		const ids = [1];
		ids.length = 2;
		for (const review of [cancelReview(list, 42, ids, true), cancelReview(list, 42, 'all', true, ids)]) {
			expect(review.targets).toEqual([]);
			expect(cancellationStatus(review, 'confirming', list, true).canConfirm).toBe(false);
		}
	});

	it('does not reselect confirmed jobs or submit a subset when cancellation IDs are malformed', () => {
		for (const ids of ['1' as unknown as number[], ['1'] as unknown as number[], [1, 0]]) {
			expect(cancelReview(list, 42, 'all', true, ids).targets).toEqual([]);
			expect(cancelReview(list, 42, ids, true).targets).toEqual([]);
		}
	});

	it('keeps unknown cancellation outcomes pending for reconciliation', () => {
		const reply = { batchId: 42, id: 1, status: 'unknown' as unknown as 'unconfirmed' };
		const result = cancellationStatus(batch, 'finished', list, true, [reply]);
		expect(result.items[0]).toEqual({ id: 1, status: 'unconfirmed' });
		expect(result.remaining).toEqual([1, 2, 3]);
		const fresh = jobsStatus(2, { ...read, sequence: 2 });
		expect(cancellationStatus(batch, 'finished', fresh, true, [reply]).retry).toEqual([1, 2, 3]);
	});

	it('keeps conflicting cancellation replies unconfirmed in either order within one batch and job', () => {
		const confirmed = { batchId: 42, id: 1, status: 'confirmed' } as const;
		const rejected = { ...confirmed, status: 'rejected' } as const;
		const duplicate = { ...confirmed, id: 2 } as const;
		const incomplete = [confirmed];
		incomplete.length = 2;
		expect(cancellationStatus(batch, 'finished', list, true, incomplete))
			.toMatchObject({ confirmed: [1], remaining: [2, 3] });
		for (const replies of [[confirmed, rejected], [rejected, confirmed], [confirmed, rejected, confirmed]] as const) {
			const result = cancellationStatus(batch, 'finished', list, true, [
				...replies, duplicate, duplicate, { ...rejected, batchId: 41, id: 2 }
			]);
			expect(result.items).toEqual([
				{ id: 1, status: 'unconfirmed' }, { id: 2, status: 'confirmed' }, { id: 3, status: 'unconfirmed' }
			]);
			expect(result).toMatchObject({ confirmed: [2], remaining: [1, 3], retry: [] });
			expect(Object.isFrozen(result.items[0])).toBe(true);
		}
	});

	it('retains failures, ignores foreign results and requires a fresh read before retrying remaining jobs', () => {
		const replies = [
			{ batchId: 42, id: 1, status: 'confirmed' },
			{ batchId: 42, id: 2, status: 'rejected' },
			{ batchId: 41, id: 3, status: 'confirmed' }
		] as const;
		const stale = cancellationStatus(batch, 'finished', jobsStatus(2, null, read), true, replies);
		expect(stale).toMatchObject({ confirmed: [1], remaining: [2, 3], retry: [] });
		expect(stale.items).toEqual([
			{ id: 1, status: 'confirmed' }, { id: 2, status: 'rejected' }, { id: 3, status: 'unconfirmed' }
		]);
		const refreshed = jobsStatus(3, { ...read, sequence: 3, rows: [
			jobs[0], jobs[1], { ...jobs[2], status: 'completed' }
		] });
		const result = cancellationStatus(batch, 'finished', refreshed, true, replies);
		expect(result.retry).toEqual([2]);
		expect(cancelReview(refreshed, 43, 'all', true, result.confirmed).targets.map(row => row.id)).toEqual([2]);
		expect(cancellationStatus(batch, 'finished', refreshed, false, replies).retry).toEqual([]);
		expect(Object.isFrozen(result.items)).toBe(true);
	});
});
