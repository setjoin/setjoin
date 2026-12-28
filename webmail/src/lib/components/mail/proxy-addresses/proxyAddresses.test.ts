import { describe, expect, it } from 'vitest';
import {
	maxAddresses, validateProxyAddresses, type Conflicts, type ProxyAddress, type ProxyScheme
} from './proxyAddresses';

const primary: ProxyAddress = { scheme: 'SMTP', value: 'Alex@example.org' };
const oldName = '/o=Example/ou=First Group/cn=Alex  A:Id=1';

function check(addresses: readonly ProxyAddress[], legacyExchangeDNs: readonly string[] = [],
	conflicts: Conflicts = []) {
	return validateProxyAddresses({ addresses, legacyExchangeDNs }, conflicts);
}

describe('EX13-06 proxy address preview', () => {
	it('keeps address spelling and resolves historical names to the new primary', () => {
		const addresses = Object.freeze([
			{ scheme: 'smtp', value: primary.value },
			{ scheme: 'SMTP', value: 'New@example.org' },
			{ scheme: 'SIP', value: 'new@EXAMPLE.org' },
			{ scheme: 'X500', value: '/o=Example/cn=New' }
		] as const);
		const history = Object.freeze(['  ' + oldName + '  ', '/o=Original/cn=Alex']);
		expect(check(addresses, history)).toEqual({
			ok: true, primarySmtp: 'New@example.org',
			addresses: [...addresses,
				{ scheme: 'X500', value: oldName },
				{ scheme: 'X500', value: '/o=Original/cn=Alex' }]
		});
	});

	it('requires exactly one uppercase SMTP and never promotes an alias', () => {
		expect(check([])).toEqual({ ok: false, code: 'missingPrimary', index: null });
		expect(check([{ scheme: 'smtp', value: primary.value }], [oldName]))
			.toMatchObject({ ok: false, code: 'missingPrimary' });
		expect(check([primary, { scheme: 'SMTP', value: 'other@example.org' }]))
			.toEqual({ ok: false, code: 'multiplePrimaries', index: 1 });
	});

	it('folds case across SMTP roles and within SIP, but keeps SIP separate from mail', () => {
		const sip: ProxyAddress = { scheme: 'SIP', value: primary.value };
		expect(check([primary, sip]).ok).toBe(true);
		for (const scheme of ['smtp', 'SIP'] as const) {
			expect(check([primary, sip, { scheme, value: primary.value.toUpperCase() }]))
				.toEqual({ ok: false, code: 'duplicate', index: 2 });
		}
	});

	it('compares bare LegacyExchangeDN and X500 in one namespace without folding internal spaces', () => {
		const x500: ProxyAddress = { scheme: 'X500', value: ' ' + oldName.toUpperCase() };
		expect(check([primary, x500], [oldName])).toEqual({ ok: false, code: 'duplicate', index: 1 });
		expect(check([primary, x500], [oldName.replace('  ', ' ')]).ok).toBe(true);
		expect(check([primary], [oldName, oldName])).toMatchObject({ ok: false, code: 'duplicate' });
	});

	it('rejects cross-tenant reservations for every scheme without returning owner data or a partial list', () => {
		const addresses: ProxyAddress[] = [
			primary, { scheme: 'smtp', value: 'sales@example.org' },
			{ scheme: 'SIP', value: 'call@example.org' }, { scheme: 'X500', value: '/o=Example/cn=Sales' }
		];
		for (const [index, address] of addresses.entries()) {
			const scheme = address.scheme === 'SMTP' ? 'smtp' : address.scheme;
			expect(check(addresses, [oldName], [{ scheme, value: address.value.toUpperCase() }]))
				.toEqual({ ok: false, code: 'collision', index });
		}
		expect(check(addresses, [oldName], [{ scheme: 'X500', value: oldName.toLowerCase() }]))
			.toEqual({ ok: false, code: 'collision', index: null });
		expect(check([primary], [], [{ scheme: 'SIP', value: primary.value }]).ok).toBe(true);
	});

	it('withholds a preview when conflict data is missing or malformed', () => {
		expect(check([primary], [], null)).toMatchObject({ ok: false, code: 'unavailable' });
		expect(check([primary], [], [{ scheme: 'smtp', value: '' }]))
			.toMatchObject({ ok: false, code: 'unavailable' });
	});

	it.each([
		'', 'alex', 'a..b@example.org', 'a@b', 'a@-example.org', 'a@example..org',
		'a@b@c.org', ' a@example.org', 'a@b.org\n', 'a\u202e@example.org',
		'a'.repeat(65) + '@example.org', 'a@' + 'b'.repeat(64) + '.org',
		'a@' + ('b'.repeat(63) + '.').repeat(3) + 'c'.repeat(61)
	])('rejects malformed SMTP and SIP mailboxes %#', value => {
		for (const scheme of ['SMTP', 'smtp', 'SIP'] as const) {
			expect(check([{ scheme, value }])).toEqual({ ok: false, code: 'invalidMailbox', index: 0 });
		}
	});

	it('accepts the mailbox length boundary and requires decoded Exchange names', () => {
		const value = 'a@' + ('b'.repeat(63) + '.').repeat(3) + 'c'.repeat(60);
		expect(check([{ scheme: 'SMTP', value }]).ok).toBe(true);
		expect(check([primary, { scheme: 'smtp', value: 'IMCEAEX-_o=Example_cn=Alex@example.org' }]).ok)
			.toBe(false);
		expect(check([primary, { scheme: 'SmTp' as ProxyScheme, value: 'other@example.org' }]).ok)
			.toBe(false);
	});

	it.each(['cn=Alex', '/noequals', '/=Alex', '/o=Example//cn=A', '/cn= /o=A',
		'/cn=Alex\r', '/cn=Aléx', '/cn=' + 'x'.repeat(1021)])('rejects malformed DNs %#', value => {
		expect(check([primary], [value])).toEqual({ ok: false, code: 'invalidDN', index: null });
		expect(check([primary, { scheme: 'X500', value }]))
			.toEqual({ ok: false, code: 'invalidDN', index: 1 });
	});

	it('counts retained names toward the directory limit', () => {
		const history = Array.from({ length: maxAddresses - 1 }, (_, index) => '/cn=' + index);
		expect(check([primary], history).ok).toBe(true);
		expect(check([primary], [...history, oldName])).toEqual({ ok: false, code: 'limit', index: null });
	});
});
