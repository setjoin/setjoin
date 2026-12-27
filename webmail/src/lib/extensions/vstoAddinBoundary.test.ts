import { describe, expect, it, vi } from 'vitest';
import {
	createVstoAddinBoundary, inspectVstoAddin, parseVstoManifest,
	type VstoManifest, type VstoReview, type VstoTarget
} from './vstoAddinBoundary';

const owner = { orgId: 'north', accountId: 'alice' };
const approvedPackage = {
	kind: 'vsto', id: 'example.review', version: '1.0.0.0', packageSha256: 'a'.repeat(64)
} as const;
const manifest: VstoManifest = {
	...approvedPackage, host: 'Word', officeBuild: '16.0.1',
	clrVersion: '4.0.30319', vstoRuntimeVersion: '10.0.1',
	events: ['SelectionChange', 'SelectionChange', 'BeforeSave'],
	capabilities: ['document.read', 'document.write']
};
const target: VstoTarget = {
	platform: 'windows', managed: true, isolated: true, host: 'Word', officeBuild: '16.0.1',
	deploymentManifestValid: true, applicationManifestValid: true, approvedPackage,
	signatureValid: true, publisherTrusted: true, clrVersion: '4.0.30319', vstoRuntimeVersion: '10.0.1',
	supportedEvents: ['startup', 'document-open', 'SelectionChange', 'BeforeSave', 'document-close', 'shutdown'],
	allowedCapabilities: ['document.read', 'document.write']
};

describe('synthetic VSTO prerequisites', () => {
	it('rejects foreign hosts, substitutes and malformed declarations without calling accessors', () => {
		for (const patch of [
			{ kind: 'com' }, { kind: 'office-js' }, { kind: 'rewrite' }, { fallback: 'com' },
			{ host: 'browser' }, { id: ' ' }, { packageSha256: 'g'.repeat(64) }, { version: '1..0' },
			{ events: [] }, { events: ['shutdown'] }, { events: ['save\nnow'] },
			{ capabilities: ['read', 'read'] }, { clrVersion: null }, { vstoRuntimeVersion: '' }
		]) {
			expect(() => parseVstoManifest({ ...manifest, ...patch })).toThrow(TypeError);
		}
		const read = vi.fn();
		const input = Object.defineProperty({ ...manifest }, 'events', { get: read });
		expect(() => parseVstoManifest(input)).toThrow(TypeError);
		expect(read).not.toHaveBeenCalled();
	});

	const failures: readonly [Partial<VstoTarget>, VstoReview['blockers'][number]][] = [
		[{ platform: 'linux' }, 'windows'], [{ platform: 'macos' }, 'windows'],
		[{ platform: 'web' }, 'windows'], [{ managed: false }, 'managed'], [{ isolated: false }, 'isolated'],
		[{ host: 'Excel' }, 'office'], [{ officeBuild: '16.0.2' }, 'office'],
		[{ deploymentManifestValid: false }, 'deploymentManifest'],
		[{ applicationManifestValid: false }, 'applicationManifest'],
		[{ approvedPackage: null }, 'approval'],
		[{ approvedPackage: { ...approvedPackage, id: 'different' } }, 'approval'],
		[{ approvedPackage: { ...approvedPackage, version: '2.0' } }, 'approval'],
		[{ approvedPackage: { ...approvedPackage, packageSha256: 'b'.repeat(64) } }, 'approval'],
		[{ signatureValid: false }, 'signature'], [{ publisherTrusted: false }, 'publisher'],
		[{ clrVersion: null }, 'clr'], [{ clrVersion: '4.0.30320' }, 'clr'],
		[{ vstoRuntimeVersion: null }, 'vstoRuntime'], [{ vstoRuntimeVersion: '10.0.2' }, 'vstoRuntime'],
		[{ supportedEvents: null }, 'events'], [{ allowedCapabilities: null }, 'capabilities']
	];
	for (const [patch, reason] of failures) {
		it(`blocks ${reason} independently for ${JSON.stringify(patch)}`, () => {
			const boundary = createVstoAddinBoundary(manifest, { ...target, ...patch }, owner);
			expect(boundary.review).toMatchObject({ status: 'blocked', blockers: [reason] });
			expect(boundary.start(owner, boundary.review)).toBeNull();
			expect(boundary.receipt).toMatchObject({ delivered: [], originalOfficeParity: 'pending' });
		});
	}

	it('reports all gaps together and retains the actual dependency versions', () => {
		const review = inspectVstoAddin(manifest, {
			...target, signatureValid: false, clrVersion: null, vstoRuntimeVersion: '9.0',
			supportedEvents: ['startup', 'BeforeSave', 'document-close'], allowedCapabilities: ['document.read']
		});
		expect(review).toMatchObject({
			blockers: ['signature', 'clr', 'vstoRuntime', 'events', 'capabilities'],
			missingEvents: ['document-open', 'SelectionChange', 'shutdown'],
			restrictedCapabilities: ['document.write'],
			environment: { clrVersion: null, vstoRuntimeVersion: '9.0' },
			originalOfficeParity: 'pending'
		});
	});

	it('binds a single start to the exact frozen review and identity', () => {
		const events = ['BeforeSave'];
		const profile = { ...target };
		const identity = { ...owner };
		const boundary = createVstoAddinBoundary({ ...manifest, events }, profile, identity);
		const { review } = boundary;
		events.push('new');
		profile.officeBuild = 'changed';
		identity.accountId = 'changed';
		expect(review.manifest.events).toEqual(['BeforeSave']);
		expect(review.environment.officeBuild).toBe(target.officeBuild);
		for (const value of [review, review.manifest, review.manifest.events, review.manifest.capabilities,
			review.environment, review.sequence, review.blockers, review.missingEvents, review.restrictedCapabilities]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(boundary.start(owner, { ...review })).toBeNull();
		expect(boundary.start(owner, review)).not.toBeNull();
		expect(boundary.start(owner, review)).toBeNull();
	});
});

function running() {
	const boundary = createVstoAddinBoundary(manifest, target, owner);
	const session = boundary.start(owner, boundary.review)!;
	return { boundary, session };
}

describe('one VSTO document scenario', () => {
	it('orders initialization, open, repeated events, close and shutdown without granting parity', async () => {
		const { boundary, session } = running();
		const sequence = [
			'startup', 'document-open', 'SelectionChange', 'SelectionChange', 'BeforeSave', 'document-close', 'shutdown'
		];
		const signals: AbortSignal[] = [];
		const rejected = vi.fn();
		for (const [position, event] of sequence.entries()) {
			expect(await session.dispatch(owner, position, 'undeclared', rejected)).toBe(false);
			expect(await session.dispatch(owner, position + 1, event, rejected)).toBe(false);
			expect(await session.dispatch(owner, position, event, signal => {
				signals.push(signal);
			})).toBe(true);
			expect(await session.dispatch(owner, position, event, rejected)).toBe(false);
		}
		expect(rejected).not.toHaveBeenCalled();
		expect(signals).toHaveLength(sequence.length);
		expect(signals.every(signal => signal.aborted)).toBe(true);
		expect(boundary.receipt).toEqual({
			status: 'completed', delivered: sequence, recovery: 'not-requested', originalOfficeParity: 'pending'
		});
		expect(Object.isFrozen(boundary.receipt.delivered)).toBe(true);
	});

	for (const [action, status] of [
		['teardown', 'torn-down'], ['revoke', 'revoked'], ['uninstall', 'uninstalled'], ['crash', 'crashed']
	] as const) {
		it(`fences pending, reentrant and late events on ${action}`, async () => {
			const { boundary, session } = running();
			const stale = vi.fn();
			const aborted = vi.fn();
			const pending = session.dispatch(owner, 0, 'startup', signal => {
				signal.addEventListener('abort', () => {
					aborted(boundary.receipt.status);
					void session.dispatch(owner, 0, 'startup', stale);
				});
			});
			const duplicate = session.dispatch(owner, 0, 'startup', stale);
			boundary[action]();
			boundary[action]();
			expect(await pending).toBe(false);
			expect(await duplicate).toBe(false);
			expect(aborted).toHaveBeenCalledTimes(1);
			expect(aborted).toHaveBeenCalledWith(status);
			expect(boundary.receipt.delivered).toEqual([]);
			expect(boundary.start(owner, boundary.review)).toBeNull();
			const fresh = running();
			expect(await session.dispatch(owner, 0, 'startup', stale)).toBe(false);
			expect(stale).not.toHaveBeenCalled();
			expect(await fresh.session.dispatch(owner, 0, 'startup', () => {})).toBe(true);
		});
	}

	it('retires pending approval on revocation or sign-out and active work on an identity switch', async () => {
		for (const action of ['revoke', 'changeIdentity'] as const) {
			const boundary = createVstoAddinBoundary(manifest, target, owner);
			if (action === 'revoke') boundary.revoke();
			else boundary.changeIdentity(null);
			expect(boundary.start(owner, boundary.review)).toBeNull();
		}
		for (const other of [{ ...owner, orgId: 'west' }, { ...owner, accountId: 'bob' }]) {
			const { boundary, session } = running();
			const deliver = vi.fn();
			expect(await session.dispatch(other, 0, 'startup', deliver)).toBe(false);
			expect(await session.dispatch(owner, 0, 'startup', deliver)).toBe(false);
			expect(deliver).not.toHaveBeenCalled();
			expect(boundary.receipt.status).toBe('identity-changed');
		}
	});

	it('keeps revocation and successful recovery intact when a handler rejects late', async () => {
		const { boundary, session } = running();
		const pending = session.dispatch(owner, 0, 'startup', async () => {
			await Promise.resolve();
			throw new Error('late failure');
		});
		boundary.revoke();
		boundary.uninstall();
		expect(boundary.recordRecovery('recovered')).toBe(true);
		expect(await pending).toBe(false);
		expect(boundary.receipt).toEqual({
			status: 'revoked', delivered: [], recovery: 'recovered', originalOfficeParity: 'pending'
		});
	});

	it('isolates a failed handler and records uninstall recovery independently', async () => {
		const { boundary, session } = running();
		expect(boundary.recordRecovery('recovered')).toBe(false);
		expect(await session.dispatch(owner, 0, 'startup', () => {})).toBe(true);
		expect(await session.dispatch(owner, 1, 'document-open', async () => {
			throw new Error('synthetic failure');
		})).toBe(false);
		const failure = boundary.receipt;
		expect(failure).toMatchObject({ status: 'crashed', delivered: ['startup'], recovery: 'not-requested' });
		const late = vi.fn();
		expect(await session.dispatch(owner, 1, 'document-open', late)).toBe(false);
		expect(late).not.toHaveBeenCalled();
		boundary.uninstall();
		expect(boundary.receipt.recovery).toBe('pending');
		expect(boundary.recordRecovery('failed')).toBe(true);
		boundary.uninstall();
		expect(boundary.recordRecovery('recovered')).toBe(false);
		expect(boundary.receipt).toEqual({ ...failure, recovery: 'failed' });
	});
});
