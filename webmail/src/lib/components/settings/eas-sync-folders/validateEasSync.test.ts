import { describe, expect, it, vi } from 'vitest';
import { validateEasSync, type EasSyncSnapshot } from './validateEasSync';

const snapshot = {
	revoked: false,
	folderSync: { deviceToServer: 0, serverToDevice: '12' },
	mail: { deviceToServer: '18446744073709551615', serverToDevice: 3 },
	calendar: { deviceToServer: 41, serverToDevice: '0' },
	contacts: { deviceToServer: 7, serverToDevice: Number.MAX_SAFE_INTEGER }
} satisfies EasSyncSnapshot;

describe('validateEasSync', () => {
	it('keeps both directions independent, including zero and the largest unsigned watermark', () => {
		expect(validateEasSync(snapshot)).toEqual({
			state: 'reported',
			confirmed: 6,
			rows: [
				{ scope: 'folderSync', deviceToServer: 0n, serverToDevice: 12n },
				{ scope: 'mail', deviceToServer: 18446744073709551615n, serverToDevice: 3n },
				{ scope: 'calendar', deviceToServer: 41n, serverToDevice: 0n },
				{ scope: 'contacts', deviceToServer: 7n, serverToDevice: 9007199254740991n }
			]
		});
	});

	it('stops before reading stale data once revoked', () => {
		const read = vi.fn(() => snapshot.folderSync);
		expect(validateEasSync({ revoked: true, get folderSync() { return read(); } }))
			.toEqual({ state: 'revoked' });
		expect(read).not.toHaveBeenCalled();
	});

	it('stops at revocation before a later getter can restore access', () => {
		for (const [field, next] of [
			['mail', 'deviceToServer'],
			['deviceToServer', 'serverToDevice'],
			['serverToDevice', 'calendar']
		] as const) {
			const mail = { ...snapshot.mail };
			const report = { ...snapshot, revoked: false, mail };
			Object.defineProperty(field === 'mail' ? report : mail, field, {
				get() {
					report.revoked = true;
					return field === 'mail' ? mail : snapshot.mail[field];
				}
			});
			const restore = vi.fn(() => {
				report.revoked = false;
				return next === 'calendar' ? snapshot.calendar : snapshot.mail[next];
			});
			Object.defineProperty(next === 'calendar' ? report : mail, next, { get: restore });

			expect(validateEasSync(report)).toEqual({ state: 'revoked' });
			expect(restore).not.toHaveBeenCalled();
		}
	});

	it('withholds all checkpoints if revocation changes during the last read', () => {
		const report = {
			...snapshot,
			revoked: false,
			contacts: {
				deviceToServer: 7,
				get serverToDevice() {
					report.revoked = true;
					return 8;
				}
			}
		};

		expect(validateEasSync(report)).toEqual({ state: 'revoked' });
	});

	it('prioritizes revocation even when the same checkpoint read fails', () => {
		for (const throws of [false, true]) {
			const report = {
				...snapshot,
				revoked: false,
				mail: {
					deviceToServer: 1,
					get serverToDevice() {
						report.revoked = true;
						if (throws) throw new Error('Unavailable');
						return -1;
					}
				}
			};
			expect(validateEasSync(report)).toEqual({ state: 'revoked' });
		}
	});

	it('requires an explicit own revocation flag and complete own direction pairs', () => {
		for (const value of [
			null, undefined, false, {}, [], Object.assign([], snapshot),
			{ ...snapshot, revoked: undefined }, { ...snapshot, revoked: 'false' },
			{ ...snapshot, revoked: 0 }, { __proto__: snapshot },
			{ ...snapshot, folderSync: null }, { ...snapshot, calendar: [] },
			{ ...snapshot, contacts: { __proto__: snapshot.contacts } },
			{ ...snapshot, mail: { deviceToServer: 5 } },
			{ ...snapshot, get calendar() { throw new Error('Unavailable'); } }
		]) {
			expect(validateEasSync(value)).toEqual({ state: 'unavailable' });
		}
	});

	it('withdraws the entire report for invalid or imprecise watermarks', () => {
		for (const value of [
			-1, 2.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, null, undefined, true, {}, [],
			'', ' 1', '1\n', '+1', '01', '-1', '1.5', '1e3', '0x10', '18446744073709551616', '1'.repeat(21)
		]) {
			const contacts = { ...snapshot.contacts, serverToDevice: value };
			expect(validateEasSync({ ...snapshot, contacts })).toEqual({ state: 'unavailable' });
		}
	});

	it('reads each checkpoint once, drops unrelated fields and retains no input references', () => {
		const read = vi.fn(() => 32);
		const mail = {
			get deviceToServer() { return read(); },
			serverToDevice: 15,
			get metadata() { throw new Error('Unexpected read'); }
		};
		const result = validateEasSync({ ...snapshot, mail });
		mail.serverToDevice = 99;
		expect(read).toHaveBeenCalledTimes(1);
		expect(result.state).toBe('reported');
		if (result.state === 'reported') {
			expect(result.rows[1]).toEqual({ scope: 'mail', deviceToServer: 32n, serverToDevice: 15n });
		}
	});
});
