import { describe, expect, it, vi } from 'vitest';
import { SvelteSet } from 'svelte/reactivity';
import {
	createOfficeJsHost, inspectOfficeJsManifest, officeJsReasonLabel, parseOfficeJsManifest,
	type OfficeJsCapabilities, type OfficeJsManifest, type OfficeJsTarget
} from './officeJsHost';

const owner = { tenantId: 'north', accountId: 'alice' };
const manifest: OfficeJsManifest = {
	kind: 'office-js',
	id: 'com.example.review',
	source: 'https://addin.example.org/original.html',
	version: '1.0.0.0',
	host: 'Outlook',
	minHostVersion: '16.0.9',
	requirements: { Mailbox: '1.9' },
	commands: ['MessageReadCommandSurface'],
	taskPanes: ['ShowTaskpane'],
	permissions: ['ReadItem'],
	lifecycleHooks: ['ItemChanged']
};

// Synthetic profiles for tests only. No global Office.js support is assumed.
const profile: OfficeJsCapabilities = {
	requirements: { Mailbox: '1.10' },
	commands: ['MessageReadCommandSurface', 'MessageComposeCommandSurface'],
	taskPanes: ['ShowTaskpane'],
	permissions: ['ReadItem', 'ReadWriteMailbox'],
	lifecycleHooks: ['ItemChanged', 'RecipientsChanged']
};
const target: OfficeJsTarget = {
	host: 'Outlook', version: '16.0.10.0',
	matrix: { Outlook: { '16.0.10.0': profile, '16.0.9.0': { ...profile, requirements: { Mailbox: '1.8' } } } }
};

describe('original Office.js manifest inspection', () => {
	it('keeps the original source and compares dotted host and API versions numerically', () => {
		const result = inspectOfficeJsManifest(manifest, target);
		expect(result).toEqual({ manifest, status: 'supported', missing: [] });
		expect(inspectOfficeJsManifest(manifest, { ...target, version: '16.0.9.0' }).missing).toEqual([
			{ code: 'requirementVersion', name: 'Mailbox', required: '1.9', available: '1.8' }
		]);
	});

	for (const host of ['Word', 'Excel', 'PowerPoint'] as const) {
		it(`uses only the ${host} profile for its own API set`, () => {
			const requirements = { [host + 'Api']: '1.1' };
			const capabilities = { requirements, commands: [], taskPanes: [], permissions: [], lifecycleHooks: [] };
			const input = { ...manifest, host, ...capabilities };
			const matrix = { ...target.matrix, [host]: { [target.version]: capabilities } };
			expect(inspectOfficeJsManifest(input, { ...target, host, matrix }).status).toBe('supported');
			expect(inspectOfficeJsManifest(input, { ...target, matrix }).missing).toEqual([
				{ code: 'host', name: host, available: 'Outlook' }
			]);
			const foreign = { ...input, requirements: { Mailbox: '1.1' } };
			const result = inspectOfficeJsManifest(foreign, { ...target, host, matrix });
			expect(result.status).toBe('unsupported');
			expect(result.missing).toEqual([{ code: 'requirement', name: 'Mailbox', required: '1.1' }]);
		});
	}

	it('refuses old builds and never extrapolates to a newer unverified build', () => {
		const old = inspectOfficeJsManifest(manifest, { ...target, version: '16.0.8.99' });
		expect(old.status).toBe('unsupported');
		expect(old.missing).toEqual([
			{ code: 'hostVersion', name: 'Outlook', required: '16.0.9', available: '16.0.8.99' }
		]);
		const unknown = inspectOfficeJsManifest(manifest, { ...target, version: '17.0' });
		expect(unknown.status).toBe('unsupported');
		expect(unknown.missing).toEqual([{ code: 'unverifiedVersion', name: 'Outlook', available: '17.0' }]);
	});

	it('reports every gap in a partial match and refuses even the matching command', () => {
		const input = {
			...manifest,
			requirements: { Mailbox: '1.11', IdentityAPI: '1.3' },
			commands: [...manifest.commands, 'AppointmentOrganizerCommandSurface'],
			taskPanes: ['PinnedPane'], permissions: ['ReadWriteItem'], lifecycleHooks: ['OnMessageSend']
		};
		const host = createOfficeJsHost(input, target, owner);
		const review = host.review!;
		expect(review.status).toBe('partial');
		expect(review.missing).toEqual([
			{ code: 'requirementVersion', name: 'Mailbox', required: '1.11', available: '1.10' },
			{ code: 'requirement', name: 'IdentityAPI', required: '1.3' },
			{ code: 'commands', name: 'AppointmentOrganizerCommandSurface' },
			{ code: 'taskPanes', name: 'PinnedPane' },
			{ code: 'permissions', name: 'ReadWriteItem' },
			{ code: 'lifecycleHooks', name: 'OnMessageSend' }
		]);
		expect(host.approve(owner, review, input.permissions)).toBeNull();
		for (const { code } of review.missing) {
			const translations = (['en', 'zh', 'de'] as const).map(locale => officeJsReasonLabel(code, locale));
			expect(new SvelteSet(translations).size).toBe(3);
			expect(translations[1]).toMatch(/\p{Script=Han}/u);
		}
		expect(officeJsReasonLabel('commands', 'en')).toBe('Unsupported command');
		expect(officeJsReasonLabel('taskPanes', 'zh')).toBe('不支持的任务窗格');
		expect(officeJsReasonLabel('permissions', 'de')).toBe('Nicht unterstützte Berechtigung');
	});

	it('rejects rewritten plugins, fallback fields and malformed declarations instead of dropping them', () => {
		for (const patch of [
			{ kind: 'rewritten-plugin' }, { fallbackPlugin: 'local-rewrite' }, { host: 'Access' },
			{ source: 'javascript:void(0)' }, { source: 'https://user:pass@example.org/' },
			{ source: 'https://example.org/pane\u0000' }, { source: 'https://example.org/\u202e' },
			{ version: '1.2beta' }, { minHostVersion: '16..1' }, { id: '' },
			{ requirements: { Mailbox: 1.1 } }, { requirements: ['Mailbox'] }, { commands: ['a', 'a'] },
			{ taskPanes: [null] }, { permissions: 'ReadItem' }, { lifecycleHooks: undefined }
		]) {
			expect(() => parseOfficeJsManifest({ ...manifest, ...patch })).toThrow(TypeError);
		}
		expect(() => parseOfficeJsManifest(null)).toThrow(TypeError);
		expect(() => parseOfficeJsManifest({ kind: 'office-js' })).toThrow(TypeError);
	});

	it('checks the declared commands even when an iterator omits an unsupported entry', () => {
		const iterator = vi.fn(() => manifest.commands.values());
		const commands = Object.defineProperty([...manifest.commands, 'Other'], Symbol.iterator, { value: iterator });
		const result = inspectOfficeJsManifest({ ...manifest, commands }, target);
		expect(result.status).toBe('partial');
		expect(result.missing).toEqual([{ code: 'commands', name: 'Other' }]);
		expect(iterator).not.toHaveBeenCalled();
	});

	it('does not count inherited object members as supported API sets', () => {
		const result = inspectOfficeJsManifest({ ...manifest, requirements: { constructor: '1.0' } }, target);
		expect(result.missing).toEqual([{ code: 'requirement', name: 'constructor', required: '1.0' }]);
	});
});

function running() {
	const host = createOfficeJsHost(manifest, target, owner);
	const review = host.review!;
	const session = host.approve(owner, review, manifest.permissions)!;
	const command = session.open(owner, 'commands', 'MessageReadCommandSurface')!;
	const pane = session.open(owner, 'taskPanes', 'ShowTaskpane')!;
	const cancelled = vi.fn();
	expect(session.dispatch(owner, 'ItemChanged', signal => signal.addEventListener('abort', cancelled))).toBe(true);
	expect(command.signal.aborted || pane.signal.aborted).toBe(false);
	expect(cancelled).not.toHaveBeenCalled();
	function expectStopped() {
		expect(command.signal.aborted).toBe(true);
		expect(pane.signal.aborted).toBe(true);
		expect(cancelled).toHaveBeenCalledTimes(1);
		expect(session.open(owner, 'taskPanes', 'ShowTaskpane')).toBeNull();
		expect(session.open(owner, 'commands', 'MessageReadCommandSurface')).toBeNull();
		const deliver = vi.fn();
		expect(session.dispatch(owner, 'ItemChanged', deliver)).toBe(false);
		expect(deliver).not.toHaveBeenCalled();
	}
	return { host, review, session, command, pane, expectStopped };
}

describe('Office.js approval and teardown', () => {
	it('requires the exact review and grants and limits use to the immutable declaration', () => {
		const commands = [...manifest.commands];
		const host = createOfficeJsHost({ ...manifest, commands }, target, owner);
		const review = host.review!;
		commands.push('MessageComposeCommandSurface');
		expect(host.approve(owner, { ...review }, manifest.permissions)).toBeNull();
		expect(host.approve(owner, review, [])).toBeNull();
		expect(host.approve(owner, review, ['ReadItem', 'ReadWriteMailbox'])).toBeNull();
		expect(host.approve(owner, review, ['ReadWriteMailbox'])).toBeNull();
		const session = host.approve(owner, review, manifest.permissions)!;
		expect(session.open(owner, 'commands', 'MessageComposeCommandSurface')).toBeNull();
		expect(session.open(owner, 'taskPanes', 'MessageReadCommandSurface')).toBeNull();
		expect(session.dispatch(owner, 'RecipientsChanged', vi.fn())).toBe(false);
	});

	it('requires real grant entries and a review that stays current throughout approval', () => {
		const host = createOfficeJsHost(manifest, target, owner);
		const review = host.review!;
		const wrong = Object.assign(['ReadWriteMailbox'], { includes: () => true });
		expect(host.approve(owner, review, wrong)).toBeNull();
		const grants = new Proxy(manifest.permissions, {
			get(list, key) {
				if (key === 'length') host.revokePermission('ReadItem');
				return Reflect.get(list, key);
			}
		});
		expect(host.approve(owner, review, grants)).toBeNull();
		expect(host.review).not.toBe(review);
		expect(host.approve(owner, host.review!, manifest.permissions)).not.toBeNull();
	});

	it('cannot open an entry if reading the identity revokes the session', () => {
		const { host, session, expectStopped } = running();
		const who = {
			...owner,
			get accountId() {
				host.revokePermission('ReadItem');
				return owner.accountId;
			}
		};
		expect(session.open(who, 'taskPanes', 'ShowTaskpane')).toBeNull();
		expectStopped();
	});

	it('keeps sign-out terminal during replacement inspection', () => {
		const { host, expectStopped } = running();
		const next = {
			...manifest,
			get version() {
				host.changeIdentity(null);
				return '2';
			}
		};
		expect(() => host.replaceManifest(next)).toThrow('uninstalled');
		expect(host.review).toBeNull();
		expectStopped();
	});

	it('allows an entry to close independently', () => {
		const { host, command, pane, expectStopped } = running();
		command.close();
		expect(command.signal.aborted).toBe(true);
		expect(pane.signal.aborted).toBe(false);
		host.uninstall();
		expectStopped();
	});

	it('revokes every entry before accepting new work, including during abort callbacks', () => {
		const { host, review, pane, session, expectStopped } = running();
		const reenter = vi.fn(() => session.dispatch(owner, 'ItemChanged', vi.fn()));
		pane.signal.addEventListener('abort', reenter);
		host.revokePermission('ReadItem');
		expect(reenter).toHaveReturnedWith(false);
		expectStopped();
		expect(host.approve(owner, review, manifest.permissions)).toBeNull();
		const fresh = host.approve(owner, host.review!, manifest.permissions)!;
		expect(fresh.dispatch(owner, 'ItemChanged', vi.fn())).toBe(true);
		expectStopped();
	});

	it('requires fresh approval for a version upgrade and never revives old handlers', () => {
		const { host, review, expectStopped } = running();
		const next = host.replaceManifest({ ...manifest, version: '1.0.0.1' });
		expectStopped();
		expect(host.approve(owner, review, manifest.permissions)).toBeNull();
		expect(host.approve(owner, next, [])).toBeNull();
		const renewed = host.approve(owner, next, manifest.permissions)!;
		expect(renewed.open(owner, 'taskPanes', 'ShowTaskpane')?.signal.aborted).toBe(false);
		expectStopped();
	});

	it('tears down even if the replacement cannot be inspected or approved', () => {
		const first = running();
		expect(() => first.host.replaceManifest({ ...manifest, kind: 'rewritten-plugin' })).toThrow(TypeError);
		first.expectStopped();
		expect(first.host.review).toBeNull();
		const second = running();
		const next = second.host.replaceManifest({ ...manifest, host: 'Excel' });
		second.expectStopped();
		expect(second.host.approve(owner, next, manifest.permissions)).toBeNull();
	});

	it('does not transfer approval to another source or add-in ID', () => {
		const { host, review, expectStopped } = running();
		const source = 'https://other.example.org/pane.html';
		const next = host.replaceManifest({ ...manifest, source });
		expectStopped();
		expect(next.manifest.source).toBe(source);
		expect(host.approve(owner, review, manifest.permissions)).toBeNull();
		expect(() => host.replaceManifest({ ...manifest, id: 'other' })).toThrow(TypeError);
		expect(host.review).toBeNull();
	});

	it('refuses cross-account approval, entry access and lifecycle delivery', () => {
		const other = { ...owner, accountId: 'bob' };
		const host = createOfficeJsHost(manifest, target, owner);
		expect(host.approve(other, host.review!, manifest.permissions)).toBeNull();
		const first = running();
		expect(first.session.open(other, 'taskPanes', 'ShowTaskpane')).toBeNull();
		first.expectStopped();
		const second = running();
		const deliver = vi.fn();
		expect(second.session.dispatch(other, 'ItemChanged', deliver)).toBe(false);
		expect(deliver).not.toHaveBeenCalled();
		second.expectStopped();
	});

	it('retires the installation on tenant switch or sign-out even before the next event', () => {
		for (const identity of [{ ...owner, tenantId: 'south' }, null]) {
			const { host, review, expectStopped } = running();
			expect(host.changeIdentity(identity)).toBe(false);
			expectStopped();
			expect(host.changeIdentity(owner)).toBe(false);
			expect(host.approve(owner, review, manifest.permissions)).toBeNull();
		}
	});

	it('makes uninstall immediate, idempotent and terminal', () => {
		const { host, review, expectStopped } = running();
		host.uninstall();
		expectStopped();
		host.uninstall();
		expectStopped();
		expect(host.review).toBeNull();
		expect(host.approve(owner, review, manifest.permissions)).toBeNull();
		expect(() => host.replaceManifest(manifest)).toThrow();
	});
});
