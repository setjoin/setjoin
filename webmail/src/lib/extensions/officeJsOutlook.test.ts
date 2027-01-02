import { describe, expect, it, vi } from 'vitest';
import type { OfficeJsManifest } from './officeJsHost';
import {
	createOfficeJsOutlook, type OutlookCommand, type OutlookContext, type OutlookProfile,
	type OutlookScope, type OutlookTarget
} from './officeJsOutlook';

const read: OutlookContext = {
	tenantId: 'north', accountId: 'alice', mailboxId: 'personal-1', mailboxKind: 'personal',
	itemId: 'message-1', revision: 1, mode: 'read', senderId: null
};
const compose: OutlookContext = {
	...read, itemId: 'draft-1', mode: 'compose', senderId: 'alias-1'
};
const manifest: OfficeJsManifest = {
	kind: 'office-js', host: 'Outlook', id: 'example.review', version: '1.0',
	source: 'https://example.invalid/review', minHostVersion: '16.0',
	requirements: { Mailbox: '1.3' },
	commands: ['MessageReadCommandSurface', 'MessageComposeCommandSurface'],
	permissions: ['ReadWriteMailbox'], taskPanes: [], lifecycleHooks: ['OnMessageSend']
};
const profile: OutlookProfile = {
	requirements: { Mailbox: '1.13' }, commands: manifest.commands, taskPanes: [],
	permissions: ['ReadItem', 'ReadWriteItem', 'ReadWriteMailbox'], lifecycleHooks: ['OnMessageSend'],
	mailboxService: true, mailboxKinds: ['personal', 'delegate', 'shared'],
	verifiedApis: [
		'body.getAsync', 'body.setAsync', 'getAttachmentContentAsync',
		'addFileAttachmentFromBase64Async', 'event.completed'
	]
};
function target(overrides: Partial<OutlookProfile> = {}): OutlookTarget {
	return { host: 'Outlook', version: '16.1', matrix: { Outlook: { '16.1': { ...profile, ...overrides } } } };
}

function running(
	context: OutlookContext, scopes: readonly OutlookScope[],
	build: Partial<OutlookProfile> = {}, declaration: Partial<OfficeJsManifest> = {}
) {
	const input = { ...manifest, ...declaration };
	const host = createOfficeJsOutlook(input, target(build), context);
	const session = host.approve(context, host.review, input.permissions, scopes);
	if (!session) throw new Error('Synthetic approval failed');
	return { host, ...session };
}

type StartResult = ReturnType<ReturnType<typeof running>['begin' | 'reviewSend']>;

function started<T extends StartResult>(result: T): Extract<T, { readonly ok: true }>;
function started(result: StartResult) {
	if (!result.ok) throw new Error(result.reason);
	return result;
}

describe('Outlook build and item approval', () => {
	it('requires the exact inspection, original permissions and supported Outlook Mailbox profile', () => {
		const host = createOfficeJsOutlook(manifest, target(), read);
		const { review } = host;
		expect(Object.isFrozen(review.context)).toBe(true);
		expect(host.approve(read, { ...review }, manifest.permissions, ['read'])).toBeNull();
		expect(host.approve(read, review, ['ReadItem'], ['read'])).toBeNull();
		expect(host.approve(read, review, manifest.permissions, ['read', 'read'])).toBeNull();
		expect(host.approve(read, review, manifest.permissions, ['unknown' as OutlookScope])).toBeNull();
		expect(host.approve(read, review, manifest.permissions, ['read'])).not.toBeNull();

		for (const build of [{ ...target(), version: '16.2' }, target({ lifecycleHooks: [] })]) {
			const refused = createOfficeJsOutlook(manifest, build, read);
			expect(refused.review.inspection.missing.length).toBeGreaterThan(0);
			expect(refused.approve(read, refused.review, manifest.permissions, ['read'])).toBeNull();
		}
		for (const patch of [{ host: 'Word' }, { requirements: {} }]) {
			const refused = createOfficeJsOutlook({ ...manifest, ...patch }, target(), read);
			expect(refused.approve(read, refused.review, manifest.permissions, ['read'])).toBeNull();
		}
	});

	it('uses the selected permissions and scopes without invoking replacement iterators', () => {
		const host = createOfficeJsOutlook(manifest, target(), compose);
		const permissions = Object.defineProperty(['ReadItem'], Symbol.iterator, {
			value: () => manifest.permissions.values()
		});
		expect(host.approve(compose, host.review, permissions, ['compose'])).toBeNull();
		const allowed: OutlookScope[] = ['compose'];
		const iterator = vi.fn(() => ['sendEvent'].values());
		Object.defineProperty(allowed, Symbol.iterator, { value: iterator });
		const session = host.approve(compose, host.review, manifest.permissions, allowed)!;
		expect(session.begin(compose, 'body.setAsync').ok).toBe(true);
		expect(session.reviewSend(compose)).toEqual({ ok: false, reason: 'permission' });
		expect(iterator).not.toHaveBeenCalled();
	});

	it('rejects malformed contexts and snapshots the selected identity and API evidence', () => {
		for (const patch of [
			{ tenantId: '' }, { accountId: 'a\nb' }, { mailboxId: 'x\u007f' }, { itemId: 'x\u200b' },
			{ senderId: null }, { senderId: ' ' }, { revision: -1 }, { revision: 0.1 }
		]) {
			expect(() => createOfficeJsOutlook(manifest, target(), { ...compose, ...patch })).toThrow(TypeError);
		}
		const current = { ...read };
		const verifiedApis: OutlookCommand[] = ['body.getAsync'];
		const { host, begin } = running(current, ['read', 'attachment.read'], { verifiedApis });
		current.mailboxId = 'other';
		verifiedApis.push('getAttachmentContentAsync');
		expect(host.review.context).toEqual(read);
		expect(begin(read, 'getAttachmentContentAsync')).toEqual({ ok: false, reason: 'unverified-api' });
		expect(begin(read, 'body.getAsync').ok).toBe(true);
	});
});

describe('Outlook entry points and mailbox access', () => {
	it('separates read and compose surfaces, manifest rights and effective grants', () => {
		const reader = running(read, ['read'], {}, { permissions: ['ReadItem'] });
		const request = started(reader.begin(read, 'body.getAsync'));
		expect(Object.isFrozen(request)).toBe(true);
		expect(request.finish(read)).toEqual({ ok: true });
		expect(request.finish(read)).toEqual({ ok: false, reason: 'stale' });
		expect(reader.begin(read, 'body.setAsync')).toEqual({ ok: false, reason: 'wrong-mode' });
		expect(reader.reviewSend(read)).toEqual({ ok: false, reason: 'wrong-mode' });
		const writer = running(compose, ['compose'], {}, { permissions: ['ReadWriteItem'] });
		expect(writer.begin(compose, 'body.setAsync').ok).toBe(true);
		expect(writer.begin(compose, 'body.getAsync')).toEqual({ ok: false, reason: 'wrong-mode' });
		const limited = running(compose, ['compose', 'sendEvent'], {}, { permissions: ['ReadItem'] });
		expect(limited.begin(compose, 'body.setAsync')).toEqual({ ok: false, reason: 'permission' });
		expect(limited.reviewSend(compose)).toEqual({ ok: false, reason: 'permission' });
		expect(running(compose, ['read']).begin(compose, 'body.setAsync')).toEqual({ ok: false, reason: 'permission' });
		expect(running(read, ['read'], {}, { commands: [] }).begin(read, 'body.getAsync'))
			.toEqual({ ok: false, reason: 'missing-command' });
	});

	it('requires separate attachment grants in addition to the current surface', () => {
		const scopes: OutlookScope[] = ['read'];
		const reader = running(read, scopes);
		scopes.push('attachment.read');
		expect(reader.begin(read, 'getAttachmentContentAsync')).toEqual({ ok: false, reason: 'permission' });
		expect(running(read, scopes).begin(read, 'getAttachmentContentAsync').ok).toBe(true);
		const writer = running(compose, ['compose', 'attachment.add']);
		expect(writer.begin(compose, 'getAttachmentContentAsync')).toEqual({ ok: false, reason: 'permission' });
		expect(writer.begin(compose, 'addFileAttachmentFromBase64Async').ok).toBe(true);
		expect(running(compose, ['attachment.add']).begin(compose, 'addFileAttachmentFromBase64Async'))
			.toEqual({ ok: false, reason: 'permission' });
	});

	for (const mailboxKind of ['delegate', 'shared'] as const) {
		it('isolates the exact ' + mailboxKind + ' mailbox and requires host support and a matching grant', () => {
			const context = { ...compose, mailboxId: 'team', mailboxKind, senderId: 'on-behalf:team' };
			const wrong = mailboxKind === 'delegate' ? 'shared' : 'delegate';
			const scopes: OutlookScope[] = ['compose', mailboxKind, 'sendEvent'];
			for (const session of [
				running(context, ['compose', wrong, 'sendEvent']),
				running(context, scopes, { mailboxKinds: ['personal'] })
			]) {
				expect(session.begin(context, 'body.setAsync')).toEqual({ ok: false, reason: 'mailbox-access' });
				expect(session.reviewSend(context)).toEqual({ ok: false, reason: 'mailbox-access' });
			}
			const allowed = running(context, scopes);
			const pending = started(allowed.begin(context, 'body.setAsync'));
			expect(pending.finish({ ...context, mailboxId: 'team-2' })).toEqual({ ok: false, reason: 'stale' });
			expect(pending.signal.aborted).toBe(true);
			expect(allowed.begin(context, 'body.setAsync')).toEqual({ ok: false, reason: 'stale' });
		});
	}

	it('refuses missing services, unknown methods and unverified APIs without returning item data', () => {
		const missing = running(read, ['read'], { mailboxService: false });
		expect(missing.begin(read, 'body.getAsync')).toEqual({ ok: false, reason: 'mailbox-service' });
		const reader = running(read, ['read', 'attachment.read'], { requirements: { Mailbox: '1.7' } });
		for (const api of ['getAttachmentContentAsync', 'event.completed', 'constructor', 'unknown']) {
			expect(reader.begin(read, api as OutlookCommand)).toEqual({ ok: false, reason: 'unverified-api' });
		}
	});
});

describe('Outlook teardown and send review', () => {
	it('retires pending commands before synchronous listeners can reenter or reuse approval', () => {
		const { host, begin } = running(read, ['read', 'attachment.read']);
		const first = started(begin(read, 'body.getAsync'));
		const second = started(begin(read, 'getAttachmentContentAsync'));
		const reenter = vi.fn(() => begin(read, 'body.getAsync'));
		first.signal.addEventListener('abort', reenter);
		host.revoke();
		host.revoke();
		expect(reenter).toHaveBeenCalledTimes(1);
		expect(reenter).toHaveReturnedWith({ ok: false, reason: 'stale' });
		expect(second.signal.aborted).toBe(true);
		expect(second.finish(read)).toEqual({ ok: false, reason: 'stale' });
		expect(host.approve(read, host.review, manifest.permissions, ['read'])).toBeNull();
	});

	it('seals the draft before dispatch and accepts only one explicit verdict', () => {
		for (const verdict of ['allow', 'block'] as const) {
			const { begin, reviewSend } = running(compose, ['compose', 'sendEvent']);
			const pending = started(begin(compose, 'body.setAsync'));
			const nested = vi.fn(() => reviewSend(compose));
			pending.signal.addEventListener('abort', nested);
			const event = started(reviewSend(compose));
			expect(nested).toHaveReturnedWith({ ok: false, reason: 'send-review' });
			expect(pending.signal.aborted).toBe(true);
			expect(pending.finish(compose)).toEqual({ ok: false, reason: 'stale' });
			expect(begin(compose, 'body.setAsync')).toEqual({ ok: false, reason: 'send-review' });
			expect(event.finish(compose, verdict)).toEqual(
				verdict === 'allow' ? { ok: true } : { ok: false, reason: 'send-blocked' }
			);
			expect(event.finish(compose, 'allow')).toEqual({ ok: false, reason: 'stale' });
		}
	});

	it('blocks review without the grant, service, hook, API evidence or Mailbox 1.12', () => {
		const scopes: OutlookScope[] = ['compose', 'sendEvent'];
		for (const [session, reason] of [
			[running(compose, ['compose']), 'permission'],
			[running(compose, scopes, { mailboxService: false }), 'mailbox-service'],
			[running(compose, scopes, {}, { lifecycleHooks: [] }), 'missing-event'],
			[running(compose, scopes, { verifiedApis: ['body.setAsync'] }), 'unverified-api'],
			[running(compose, scopes, { requirements: { Mailbox: '1.11' } }), 'unverified-api']
		] as const) {
			const pending = session.begin(compose, 'body.setAsync');
			expect(session.reviewSend(compose)).toEqual({ ok: false, reason });
			if (reason === 'mailbox-service') expect(pending).toEqual({ ok: false, reason });
			else expect(started(pending).signal.aborted).toBe(true);
			expect(session.reviewSend(compose)).toEqual({ ok: false, reason: 'send-review' });
		}
	});

	it('rechecks revocation during synchronous send-event teardown', () => {
		const { host, reviewSend } = running(compose, ['sendEvent']);
		const event = started(reviewSend(compose));
		event.signal.addEventListener('abort', host.revoke);
		expect(event.finish(compose, 'allow')).toEqual({ ok: false, reason: 'stale' });
	});

	it('drops stale send verdicts after sender, draft, mailbox, login or permission changes', () => {
		for (const patch of [
			{ senderId: 'alias-2' }, { itemId: 'draft-2' }, { revision: 2 }, { mailboxId: 'other' },
			{ mailboxKind: 'shared' as const }, { tenantId: 'south' }, { accountId: 'bob' }, null
		]) {
			const { host, reviewSend } = running(compose, ['sendEvent']);
			const event = started(reviewSend(compose));
			expect(host.changeContext(patch && { ...compose, ...patch })).toBe(false);
			expect(event.signal.aborted).toBe(true);
			expect(host.changeContext(compose)).toBe(false);
			expect(event.finish(compose, 'allow')).toEqual({ ok: false, reason: 'stale' });
		}
		const session = running(compose, ['sendEvent']);
		const event = started(session.reviewSend(compose));
		session.host.revoke();
		expect(event.signal.aborted).toBe(true);
		expect(event.finish(compose, 'allow')).toEqual({ ok: false, reason: 'stale' });
	});
});
