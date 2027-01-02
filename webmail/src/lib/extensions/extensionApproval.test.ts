import { describe, expect, it, vi } from 'vitest';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import {
	createExtensionApproval, extensionApprovalLabel,
	type ExtensionManifest, type ExtensionPermission
} from './extensionApproval';

const owner = { orgId: 'north', accountId: 'alice' };
const read = 'document.read';
const write = 'document.write';
const send = 'content.send';
const manifest: ExtensionManifest = {
	extensionId: 'org.example.review', host: 'documents',
	source: 'https://extensions.example.org/review', version: '1.0', permissions: [read, send]
};
const context = { ...owner, ...manifest };

function running() {
	const gate = createExtensionApproval(owner, manifest);
	const initial = gate.review!;
	expect(gate.approveAdmin(owner, initial, manifest.permissions)).toBe(true);
	const consent = gate.review!;
	const session = gate.approveUser(owner, consent, manifest.permissions)!;
	const signals = new SvelteMap<ExtensionPermission, AbortSignal>();
	for (const scope of manifest.permissions) {
		expect(session.run(context, scope, signal => signals.set(scope, signal))).toBe(true);
	}
	return { gate, initial, consent, session, reading: signals.get(read)!, sending: signals.get(send)! };
}

describe('self-hosted extension review', () => {
	it('requires both current decisions and bounds use by the declared, admin and user scopes', () => {
		const requested: ExtensionPermission[] = [read, write, send];
		const gate = createExtensionApproval(owner, { ...manifest, permissions: requested });
		requested.pop();
		const initial = gate.review!;
		expect(initial).toMatchObject({ ...context, permissions: [read, write, send], status: 'pendingAdmin' });
		expect(Object.isFrozen(initial)).toBe(true);
		expect(Object.isFrozen(initial.permissions)).toBe(true);
		expect(gate.approveUser(owner, initial, [read])).toBeNull();
		expect(gate.approveAdmin(owner, { ...initial }, [read])).toBe(false);
		expect(gate.approveAdmin(owner, initial, [])).toBe(false);
		expect(gate.approveAdmin(owner, initial, [read, read])).toBe(false);
		const admin: ExtensionPermission[] = [read, write];
		expect(gate.approveAdmin(owner, initial, admin)).toBe(true);
		admin.push(send);
		const consent = gate.review!;
		expect(consent.status).toBe('pendingUser');
		expect(consent.adminGrants).toEqual([read, write]);
		expect(Object.isFrozen(consent.adminGrants)).toBe(true);
		expect(gate.approveUser(owner, initial, [read])).toBeNull();
		expect(gate.approveUser(owner, { ...consent }, [read])).toBeNull();
		expect(gate.approveUser(owner, consent, [send])).toBeNull();
		expect(gate.approveUser(owner, consent, [write, write])).toBeNull();
		const chosen: ExtensionPermission[] = [write];
		const session = gate.approveUser(owner, consent, chosen)!;
		chosen.push(read);
		expect(gate.review?.userGrants).toEqual([write]);
		expect(Object.isFrozen(gate.review?.userGrants)).toBe(true);
		expect(gate.approveUser(owner, consent, [read])).toBeNull();
		const use = vi.fn();
		expect(session.run(context, read, use)).toBe(false);
		expect(session.run(context, send, use)).toBe(false);
		expect(use).not.toHaveBeenCalled();
		expect(session.run(context, write, use)).toBe(true);
		expect(use).toHaveBeenCalledTimes(1);
	});

	it('does not substitute iterator results for the scopes selected at either decision', () => {
		const gate = createExtensionApproval(owner, manifest);
		const selected: ExtensionPermission[] = [read];
		const iterator = vi.fn(() => [send].values());
		Object.defineProperty(selected, Symbol.iterator, { value: iterator });
		expect(gate.approveAdmin(owner, gate.review!, selected)).toBe(true);
		expect(gate.review?.adminGrants).toEqual([read]);
		const session = gate.approveUser(owner, gate.review!, selected)!;
		expect(session.run(context, send, vi.fn())).toBe(false);
		expect(session.run(context, read, vi.fn())).toBe(true);
		expect(iterator).not.toHaveBeenCalled();
	});

	it('rejects ambiguous identities, invalid sources and unrecognized scopes', () => {
		for (const patch of [{ orgId: '' }, { accountId: 'alice\n' }]) {
			expect(() => createExtensionApproval({ ...owner, ...patch }, manifest)).toThrow(TypeError);
		}
		for (const patch of [
			{ host: '*' }, { extensionId: 'a\u0000b' }, { version: '1..2' },
			{ source: 'http://example.org' }, { source: 'https://user:pass@example.org' },
			{ source: 'https://example.org/\u007f' }, { source: 'https://example.org/\u202e' },
			{ permissions: [] }, { permissions: [read, read] }, { permissions: ['*'] }
		]) {
			const invalid = { ...manifest, ...patch } as ExtensionManifest;
			expect(() => createExtensionApproval(owner, invalid)).toThrow(TypeError);
		}
		const gate = createExtensionApproval(owner, manifest);
		expect(gate.approveAdmin(owner, gate.review!, [write])).toBe(false);
	});

	it('keeps organization denial through replacement until a fresh admin decision and user consent', () => {
		const { gate, initial, consent, reading, sending } = running();
		gate.denyOrganization();
		expect(reading.aborted && sending.aborted).toBe(true);
		gate.revoke();
		const denied = gate.replaceManifest({ ...manifest, version: '2' })!;
		expect(denied).toMatchObject({ status: 'denied', adminGrants: [], userGrants: [] });
		expect(gate.approveAdmin(owner, initial, [read])).toBe(false);
		expect(gate.approveUser(owner, denied, [read])).toBeNull();
		expect(gate.approveAdmin(owner, denied, [read])).toBe(true);
		expect(gate.approveUser(owner, consent, [read])).toBeNull();
		expect(gate.approveUser(owner, gate.review!, [read])).not.toBeNull();
	});

	it('never dispatches under a different host, source, extension or version', () => {
		const { session } = running();
		const use = vi.fn();
		for (const patch of [
			{ host: 'mail' }, { source: 'https://other.example.org' }, { extensionId: 'other' }, { version: '2' }
		]) {
			expect(session.run({ ...context, ...patch }, read, use)).toBe(false);
		}
		expect(use).not.toHaveBeenCalled();
	});

	it('checks the target identity independently at both approval steps', () => {
		const admin = createExtensionApproval(owner, manifest);
		expect(admin.approveAdmin({ ...owner, orgId: 'south' }, admin.review!, [read])).toBe(false);
		expect(admin.status).toBe('closed');
		const user = createExtensionApproval(owner, manifest);
		expect(user.approveAdmin(owner, user.review!, [read])).toBe(true);
		expect(user.approveUser({ ...owner, accountId: 'bob' }, user.review!, [read])).toBeNull();
		expect(user.status).toBe('closed');
	});

	for (const patch of [
		{ version: '2.0' }, { version: '0.9' }, { permissions: [read, send, write] },
		{ permissions: [read] }, { host: 'mail' }, { source: 'https://other.example.org' }
	] as const) {
		it(`invalidates both decisions on replacement ${JSON.stringify(patch)}`, () => {
			const { gate, initial, consent, session, reading, sending } = running();
			const next = gate.replaceManifest({ ...manifest, ...patch })!;
			expect(reading.aborted && sending.aborted).toBe(true);
			expect(next).toMatchObject({ ...patch, status: 'pendingAdmin', adminGrants: [], userGrants: [] });
			expect(gate.approveAdmin(owner, initial, [read])).toBe(false);
			expect(gate.approveUser(owner, next, [read])).toBeNull();
			expect(gate.approveAdmin(owner, next, next.permissions)).toBe(true);
			expect(gate.approveUser(owner, consent, [read])).toBeNull();
			const renewed = gate.approveUser(owner, gate.review!, next.permissions)!;
			expect(renewed.run(next, read, vi.fn())).toBe(true);
			expect(session.run(context, read, vi.fn())).toBe(false);
		});
	}

	it('closes even if the replacement is malformed or changes extension ID', () => {
		for (const patch of [{ version: '' }, { extensionId: 'other' }]) {
			const { gate, reading, sending } = running();
			expect(() => gate.replaceManifest({ ...manifest, ...patch })).toThrow(TypeError);
			expect(gate.review).toBeNull();
			expect(reading.aborted && sending.aborted).toBe(true);
			expect(gate.replaceManifest(manifest)).toBeNull();
		}
	});
});

describe('synchronous extension teardown', () => {
	it('invalidates pending consent when an admin withdraws a scope', () => {
		const gate = createExtensionApproval(owner, manifest);
		expect(gate.approveAdmin(owner, gate.review!, manifest.permissions)).toBe(true);
		const stale = gate.review!;
		gate.revokePermission(send);
		expect(gate.approveUser(owner, stale, [read])).toBeNull();
		expect(gate.approveUser(owner, gate.review!, [send])).toBeNull();
		expect(gate.approveUser(owner, gate.review!, [read])).not.toBeNull();
	});

	it('prevents an old listener from consenting to the new admin decision', () => {
		const { gate, reading } = running();
		const consent = vi.fn(() => gate.approveUser(owner, gate.review!, [read]));
		reading.addEventListener('abort', consent);
		expect(gate.approveAdmin(owner, gate.review!, [read])).toBe(true);
		expect(consent).toHaveReturnedWith(null);
		expect(gate.status).toBe('pendingUser');
		expect(gate.approveUser(owner, gate.review!, [read])).not.toBeNull();
	});

	it('withdraws one scope immediately, preserving unrelated work until the last scope goes', () => {
		const { gate, session, reading, sending } = running();
		const use = vi.fn();
		const reenter = vi.fn(() => session.run(context, send, use));
		sending.addEventListener('abort', reenter);
		gate.revokePermission(send);
		gate.revokePermission(send);
		expect(reenter).toHaveReturnedWith(false);
		expect(reenter).toHaveBeenCalledTimes(1);
		expect(gate.review).toMatchObject({ adminGrants: [read], userGrants: [read] });
		expect(session.run(context, send, use)).toBe(false);
		expect(use).not.toHaveBeenCalled();
		expect(reading.aborted).toBe(false);
		expect(session.run(context, read, use)).toBe(true);
		gate.revokePermission(read);
		expect(reading.aborted).toBe(true);
		expect(gate.status).toBe('revoked');
	});

	it('drops all grants before the first abort listener and blocks reentrant revival', () => {
		const { gate, session, consent, reading, sending } = running();
		const use = vi.fn();
		const attempt = vi.fn(() => ({
			status: gate.status, grants: gate.review?.userGrants,
			sent: session.run(context, send, use),
			admin: gate.approveAdmin(owner, gate.review!, [send]),
			user: gate.approveUser(owner, consent, [send]),
			replace: gate.replaceManifest(manifest)
		}));
		reading.addEventListener('abort', attempt);
		gate.revoke();
		expect(attempt).toHaveReturnedWith({
			status: 'revoked', grants: [], sent: false, admin: false, user: null, replace: null
		});
		expect(sending.aborted).toBe(true);
		expect(gate.approveAdmin(owner, gate.review!, [send])).toBe(true);
		expect(gate.approveUser(owner, gate.review!, [send])).not.toBeNull();
		expect(session.run(context, send, use)).toBe(false);
		expect(use).not.toHaveBeenCalled();
	});

	it('does not overwrite a nested organization denial or sign-out', () => {
		const first = running();
		first.reading.addEventListener('abort', first.gate.denyOrganization);
		expect(first.gate.approveAdmin(owner, first.gate.review!, [read])).toBe(false);
		expect(first.gate.status).toBe('denied');
		expect(first.sending.aborted).toBe(true);
		const second = running();
		second.reading.addEventListener('abort', () => second.gate.changeIdentity(null));
		expect(second.gate.replaceManifest(manifest)).toBeNull();
		expect(second.gate.status).toBe('closed');
		expect(second.sending.aborted).toBe(true);
	});

	it('retires the instance on sign-out, account switch or organization mismatch', () => {
		for (const who of [null, { ...owner, accountId: 'bob' }, { ...owner, orgId: 'south' }]) {
			const { gate, initial, session, reading, sending } = running();
			const use = vi.fn();
			if (who) expect(session.run({ ...context, ...who }, read, use)).toBe(false);
			else expect(gate.changeIdentity(null)).toBe(false);
			expect(use).not.toHaveBeenCalled();
			expect(reading.aborted && sending.aborted).toBe(true);
			expect(gate.changeIdentity(owner)).toBe(false);
			expect(gate.approveAdmin(owner, initial, [read])).toBe(false);
			expect(gate.review).toBeNull();
		}
	});
});

it('labels each review state and permission in English, Chinese and German', () => {
	for (const code of [
		'pendingAdmin', 'pendingUser', 'approved', 'denied', 'revoked', 'closed', read, write, send
	] as const) {
		const labels = (['en', 'zh', 'de'] as const).map(locale => extensionApprovalLabel(code, locale));
		expect(new SvelteSet(labels).size).toBe(3);
		expect(labels[1]).toMatch(/\p{Script=Han}/u);
	}
	expect(extensionApprovalLabel('approved', 'en')).toBe('Approved for selected permissions');
	expect(extensionApprovalLabel('denied', 'zh')).toBe('组织已拒绝');
	expect(extensionApprovalLabel('revoked', 'de')).toBe('Freigabe widerrufen');
});
