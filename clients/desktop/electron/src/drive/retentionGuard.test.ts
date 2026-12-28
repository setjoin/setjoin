import { describe, expect, it } from 'vitest';
import {
	checkDriveCommand,
	type DriveCredential,
	type DriveSyncState,
	recordDriveResponse,
	type VersionRetention,
} from './retentionGuard.js';

const now = Date.UTC(2015, 9, 21, 7, 27, 50);
const target = { serverOrigin: 'https://drive.example.test', accountId: 7, spaceId: 11 };
const scopes = ['list', 'download', 'write'] as const;
const credential: DriveCredential = {
	...target,
	scopes,
	expiresAtMs: now + 60_000,
	revoked: false,
};
const ready: DriveSyncState = { kind: 'ready' };
const clear = { ...target, id: 31, deleteProtected: false, legalHold: false, wormLock: false };

function removeVersion(kind: 'delete' | 'purge', version: VersionRetention | null) {
	return checkDriveCommand(target, credential, ready, { kind, versionId: clear.id, version }, now);
}

function rateLimited(retryAfter: string | null) {
	const headers = new Headers();
	if (retryAfter !== null) headers.set('retry-after', retryAfter);
	return new Response(null, { status: 429, headers });
}

describe('V023 per-version retention', () => {
	for (const kind of ['delete', 'purge'] as const) {
		it(`allows ${kind} when all three protections are clear`, () => {
			expect(removeVersion(kind, clear)).toEqual({ kind: 'allow' });
		});

		it.each([
			[true, false, false],
			[false, true, false],
			[false, false, true],
			[true, true, false],
			[true, false, true],
			[false, true, true],
			[true, true, true],
		])(`blocks ${kind} for tag=%s, hold=%s, WORM=%s`, (deleteProtected, legalHold, wormLock) => {
			const version = {
				...clear, deleteProtected, legalHold, wormLock, effectiveDeleteProtected: false,
			};
			expect(removeVersion(kind, version)).toEqual({ kind: 'deny', reason: 'retained' });
		});

		it(`requires write scope for ${kind} even on a clear version`, () => {
			const command = { kind, versionId: clear.id, version: clear };
			const readOnly: DriveCredential = { ...credential, scopes: ['list', 'download'] };
			expect(checkDriveCommand(target, readOnly, ready, command, now)).toEqual({
				kind: 'deny', reason: 'missing-scope',
			});
			const writer: DriveCredential = { ...credential, scopes: ['write'] };
			expect(checkDriveCommand(target, writer, ready, command, now)).toEqual({ kind: 'allow' });
		});
	}

	it('accepts the version-list fields and preserves any positive evidence on disagreement', () => {
		const row = {
			...target, id: clear.id, deleteProtected: false, legalHoldActive: false, wormActive: false,
		};
		expect(removeVersion('delete', row)).toEqual({ kind: 'allow' });
		for (const flag of ['legalHoldActive', 'wormActive', 'effectiveDeleteProtected']) {
			expect(removeVersion('purge', { ...clear, [flag]: true })).toEqual({
				kind: 'deny', reason: 'retained',
			});
		}
	});

	it('refuses missing or malformed metadata and evidence for a different version', () => {
		for (const version of [
			null,
			{ ...clear, id: clear.id + 1 },
			{ ...clear, deleteProtected: undefined },
			{ ...clear, legalHold: undefined },
			{ ...clear, wormLock: undefined },
			{ ...clear, wormLock: 0 as unknown as boolean },
		]) {
			expect(removeVersion('delete', version)).toEqual({ kind: 'deny', reason: 'unknown-version' });
		}
	});
});

describe('Controlled API admission', () => {
	it('checks every single-scope grant independently', () => {
		for (const grant of scopes) {
			for (const kind of scopes) {
				const auth = { ...credential, scopes: [grant] };
				expect(checkDriveCommand(target, auth, ready, { kind }, now)).toEqual(
					grant === kind ? { kind: 'allow' } : { kind: 'deny', reason: 'missing-scope' },
				);
			}
		}
	});

	it('rejects credentials and versions from another origin, account or space', () => {
		for (const change of [
			{ serverOrigin: 'https://other.example.test' }, { accountId: 8 }, { spaceId: 12 },
		]) {
			const auth = { ...credential, ...change };
			expect(checkDriveCommand(target, auth, ready, { kind: 'list' }, now)).toEqual({
				kind: 'stop', reason: 'invalid-state',
			});
			expect(removeVersion('purge', { ...clear, ...change })).toEqual({
				kind: 'deny', reason: 'unknown-version',
			});
		}
	});

	it('stops on missing authorization, invalid clocks and incomplete state', () => {
		const list = { kind: 'list' } as const;
		const invalid = { kind: 'stop', reason: 'invalid-state' };
		for (const auth of [
			null,
			{ ...credential, expiresAtMs: Number.NaN },
			{ ...credential, revoked: undefined } as unknown as DriveCredential,
			{ ...credential, scopes: 'list' } as unknown as DriveCredential,
		]) {
			expect(checkDriveCommand(target, auth, ready, list, now)).toEqual(invalid);
		}
		expect(checkDriveCommand(target, credential, ready, list, Number.NaN)).toEqual(invalid);
		const badPause = { kind: 'pause', retryAtMs: Number.NaN } as const;
		expect(checkDriveCommand(target, credential, badPause, list, now)).toEqual(invalid);
		expect(recordDriveResponse(ready, Response.error(), now)).toEqual(invalid);
	});

	it('stops all operations at expiry or upon revocation, including during a pause', () => {
		const expires = credential.expiresAtMs;
		const revoked = { ...credential, revoked: true };
		const paused = recordDriveResponse(ready, rateLimited('90'), now);
		for (const kind of scopes) {
			expect(checkDriveCommand(target, credential, ready, { kind }, expires - 1)).toEqual({
				kind: 'allow',
			});
			for (const state of [ready, paused]) {
				expect(checkDriveCommand(target, credential, state, { kind }, expires)).toEqual({
					kind: 'stop', reason: 'expired',
				});
				expect(checkDriveCommand(target, revoked, state, { kind }, now)).toEqual({
					kind: 'stop', reason: 'revoked',
				});
			}
		}
	});

	it.each([401, 403])('keeps sync stopped after HTTP %i and a late success', (status) => {
		const stopped = recordDriveResponse(ready, new Response(null, { status }), now);
		expect(stopped).toEqual({ kind: 'stop', reason: 'auth-required' });
		const late = recordDriveResponse(stopped, new Response(), now + 1);
		expect(checkDriveCommand(target, credential, late, { kind: 'list' }, now + 2)).toEqual(stopped);
	});
});

describe('HTTP 429 Retry-After', () => {
	it.each([' 10 ', 'Wed, 21 Oct 2015 07:28:00 GMT'])('honors %s until due', (retryAfter) => {
		const paused = recordDriveResponse(ready, rateLimited(retryAfter), now);
		expect(paused).toEqual({ kind: 'pause', retryAtMs: now + 10_000 });
		for (const kind of scopes) {
			expect(checkDriveCommand(target, credential, paused, { kind }, now + 9_999)).toEqual(paused);
			expect(checkDriveCommand(target, credential, paused, { kind }, now + 10_000)).toEqual({
				kind: 'allow',
			});
		}
	});

	it('does not shorten the pause on a shorter delay or a late success', () => {
		const paused = recordDriveResponse(ready, rateLimited('30'), now);
		const shorter = recordDriveResponse(paused, rateLimited('1'), now + 100);
		expect(shorter).toEqual(paused);
		expect(recordDriveResponse(shorter, new Response(), now + 200)).toEqual(paused);
	});

	it('rechecks scope and retention before resuming a queued purge', () => {
		const paused = recordDriveResponse(ready, rateLimited('5'), now);
		const purge = { kind: 'purge', versionId: clear.id, version: clear } as const;
		expect(checkDriveCommand(target, credential, paused, purge, now)).toEqual(paused);
		const due = now + 5_000;
		const noGrants = { ...credential, scopes: [] };
		expect(checkDriveCommand(target, noGrants, paused, purge, due)).toEqual({
			kind: 'deny', reason: 'missing-scope',
		});
		const held = { ...purge, version: { ...clear, legalHold: true } };
		expect(checkDriveCommand(target, credential, paused, held, due)).toEqual({
			kind: 'deny', reason: 'retained',
		});
	});

	it('uses the Drive backoff floor for absent, malformed, zero or past delays', () => {
		for (const retryAfter of [null, '-1', '0', '1.5', 'bogus', 'Wed, 21 Oct 2015 07:27:00 GMT']) {
			expect(recordDriveResponse(ready, rateLimited(retryAfter), now)).toEqual({
				kind: 'pause', retryAtMs: now + 1_000,
			});
		}
	});

	it('stops when the server delay or absolute deadline cannot be represented safely', () => {
		for (const retryAfter of ['9007199254741', '9007199254740']) {
			expect(recordDriveResponse(ready, rateLimited(retryAfter), now)).toEqual({
				kind: 'stop', reason: 'invalid-state',
			});
		}
	});
});
