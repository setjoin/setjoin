import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$lib/auth/dpop', () => ({
	peekDpopKey: vi.fn(async () => null),
	peekDpopKeySync: vi.fn(() => null),
	accessTokenForProofs: vi.fn(() => null),
	recoverAccessTokenForProofs: vi.fn(async () => null)
}));

import { ProblemError } from '$lib/http';
import { DriveError, listSpaces, lockFile, unlockFile } from './api';

describe('Drive API native ProblemError propagation', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('throws native DriveError (ProblemError) on non-allowStatuses 403 for both reads and void mutations', async () => {
		const response403 = () =>
			new Response(
				JSON.stringify({
					type: 'https://setjoin.com/errors/forbidden',
					title: 'Forbidden',
					status: 403,
					detail: 'No folder access',
					code: 'BZ145',
					holderId: 7
				}),
				{ status: 403, headers: { 'content-type': 'application/problem+json' } }
			);
		vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => response403()));

		for (const call of [() => listSpaces(), () => unlockFile(5)]) {
			let caught: unknown;
			try {
				await call();
			} catch (err) {
				caught = err;
			}
			expect(caught).toBeInstanceOf(DriveError);
			expect(caught).toBeInstanceOf(ProblemError);
			const err = caught as DriveError;
			expect(err.name).toBe('ProblemError');
			expect(err.status).toBe(403);
			expect(err.code).toBe('BZ145');
			expect(err.detail).toBe('No folder access');
			expect(err.extensions).toEqual({ holderId: 7 });
		}
	});

	it('projects allowStatuses 423 responses into DriveError with extensions', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(
					JSON.stringify({
						status: 423,
						code: 'BZ149',
						detail: 'Locked by colleague',
						holderId: 9
					}),
					{ status: 423, headers: { 'content-type': 'application/problem+json' } }
				)
			)
		);

		let caught: unknown;
		try {
			await lockFile(5);
		} catch (err) {
			caught = err;
		}
		expect(caught).toBeInstanceOf(DriveError);
		const err = caught as DriveError;
		expect(err.name).toBe('ProblemError');
		expect(err.status).toBe(423);
		expect(err.code).toBe('BZ149');
		expect(err.detail).toBe('Locked by colleague');
		expect(err.extensions).toEqual({ holderId: 9 });
	});

	it('does not disguise network TypeErrors as DriveError', async () => {
		vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));

		let caught: unknown;
		try {
			await listSpaces();
		} catch (err) {
			caught = err;
		}
		expect(caught).toBeInstanceOf(Error);
		expect(caught).not.toBeInstanceOf(DriveError);
		expect((caught as Error).message).toContain('Network error');
	});
});
