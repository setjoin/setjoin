import { describe, expect, it } from 'vitest';
import { createOfficeJsHost, type OfficeJsCapabilities, type OfficeJsManifest } from '../extensions/officeJsHost';
import { createOfficeJsDocSheet, type OfficeJsDocumentEvent, type OfficeJsWrite } from '../extensions/officeJsDocSheet';
import { createOfficeJsOutlook, type OutlookContext, type OutlookProfile } from '../extensions/officeJsOutlook';

const identity = { tenantId: 'tenant', accountId: 'author' };
const build = '16.0.10';
const addin = {
	kind: 'office-js', id: 'example.review', source: 'https://example.org/review',
	version: '1.0', minHostVersion: '16.0', taskPanes: []
} as const;

// Synthetic build evidence is independent of what the add-in requests.
const excel: OfficeJsCapabilities = {
	requirements: { ExcelApi: '1.9' }, commands: ['edit'], taskPanes: [],
	permissions: ['ReadWriteDocument'], lifecycleHooks: []
};
const manifest: OfficeJsManifest = {
	...addin, host: 'Excel', requirements: { ExcelApi: '1.9' },
	commands: ['edit'], permissions: ['ReadWriteDocument'], lifecycleHooks: []
};
const target = {
	host: 'Excel', documentId: 'book', worksheetId: 'sheet',
	rowIndex: 0, columnIndex: 0, rowCount: 1, columnCount: 1
} as const;

function excelHost(version = build) {
	return createOfficeJsHost(manifest, {
		host: 'Excel', version, matrix: { Excel: { [build]: excel } }
	}, identity);
}

describe('Office.js host capability boundaries', () => {
	it('requires evidence for the exact build even when versions compare numerically equal', () => {
		const host = excelHost('16.0.10.0');
		const review = host.review!;
		expect(review.status).toBe('unsupported');
		expect(review.missing).toEqual([
			{ code: 'unverifiedVersion', name: 'Excel', available: '16.0.10.0' }
		]);
		expect(host.approve(identity, review, manifest.permissions)).toBeNull();
	});

	it('retires a working command when an upgrade has only partial support', () => {
		const host = excelHost();
		const original = host.review!;
		const session = host.approve(identity, original, manifest.permissions)!;
		const entry = session.open(identity, 'commands', 'edit')!;
		expect(entry.signal.aborted).toBe(false);

		const upgrade = host.replaceManifest({
			...manifest, version: '2.0', requirements: { ExcelApi: '1.10' }, taskPanes: ['review']
		});
		expect(upgrade.status).toBe('partial');
		expect(upgrade.missing).toEqual([
			{ code: 'requirementVersion', name: 'ExcelApi', required: '1.10', available: '1.9' },
			{ code: 'taskPanes', name: 'review' }
		]);
		expect(entry.signal.aborted).toBe(true);
		expect(session.open(identity, 'commands', 'edit')).toBeNull();
		expect(host.approve(identity, original, manifest.permissions)).toBeNull();
		expect(host.approve(identity, upgrade, manifest.permissions)).toBeNull();
	});

	it('rejects formulas before dispatch and never publishes an unacknowledged literal edit', async () => {
		const host = excelHost();
		const writes: OfficeJsWrite[] = [];
		const sheet = createOfficeJsDocSheet(host, {
			identity, review: host.review!, permission: 'ReadWriteDocument', target
		}, async write => {
			writes.push(write);
			throw new Error('Connection lost before acknowledgement');
		});
		const initial = { target, revision: 3, value: [[7]] };
		const entry = sheet.open('commands', 'edit', initial);
		const events: OfficeJsDocumentEvent[] = [];
		entry.subscribe(event => events.push(event));
		entry.select(target);
		const request = { target, baseRevision: 3, requestId: 'edit-1' };
		await expect(entry.write({ ...request, value: [[' =1+1']] })).rejects.toMatchObject({ code: 'unsupported' });
		expect(writes).toEqual([]);
		expect(entry.read()).toEqual(initial);

		const literal = { ...request, value: [[2]] };
		await expect(entry.write(literal)).rejects.toMatchObject({ code: 'uncertain' });
		expect(writes).toEqual([literal]);
		expect(events).toEqual([{ type: 'selected', target, revision: 3 }]);
		expect(() => entry.read()).toThrow('revoked');
	});
});

describe('Outlook operation evidence', () => {
	const draft: OutlookContext = {
		...identity, mailboxId: 'mailbox', mailboxKind: 'personal', itemId: 'draft',
		mode: 'compose', senderId: 'author', revision: 1
	};
	const outlook: OfficeJsManifest = {
		...addin, host: 'Outlook', requirements: { Mailbox: '1.3' },
		commands: ['MessageComposeCommandSurface'], permissions: ['ReadWriteItem'],
		lifecycleHooks: ['OnMessageSend']
	};
	const profile: OutlookProfile = {
		requirements: { Mailbox: '1.12' }, commands: ['MessageComposeCommandSurface'],
		taskPanes: [], permissions: ['ReadWriteItem'], lifecycleHooks: ['OnMessageSend'],
		mailboxService: true, mailboxKinds: ['personal'], verifiedApis: ['body.setAsync']
	};

	function approve(evidence: OutlookProfile) {
		const host = createOfficeJsOutlook(outlook, {
			host: 'Outlook', version: build, matrix: { Outlook: { [build]: evidence } }
		}, draft);
		expect(host.review.inspection.status).toBe('supported');
		return host.approve(draft, host.review, outlook.permissions, ['compose', 'sendEvent'])!;
	}

	it('returns no command or event handle without mailbox service', () => {
		const session = approve({ ...profile, mailboxService: false });
		const denial = { ok: false, reason: 'mailbox-service' };
		expect(session.begin(draft, 'body.setAsync')).toStrictEqual(denial);
		expect(session.reviewSend(draft)).toStrictEqual(denial);
	});

	it('seals pending edits even when the declared send hook lacks a verified completion API', () => {
		const session = approve(profile);
		const edit = session.begin(draft, 'body.setAsync');
		if (!edit.ok) throw new Error(edit.reason);
		expect(session.reviewSend(draft)).toStrictEqual({ ok: false, reason: 'unverified-api' });
		expect(edit.signal.aborted).toBe(true);
		expect(edit.finish(draft)).toStrictEqual({ ok: false, reason: 'stale' });
		expect(session.begin(draft, 'body.setAsync')).toStrictEqual({ ok: false, reason: 'send-review' });
	});
});
