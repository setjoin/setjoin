import { describe, expect, it } from 'vitest';
import { previewRouting, type Draft, type PhaseInput } from './routing';

const local = { mode: 'Authoritative', host: '' };
const shared = { mode: 'InternalRelay', host: 'mx.example.net' };
const remote = { mode: 'ExternalRelay', host: 'mx.example.net' };
const base: Draft = { domains: 'example.org', before: local, after: local };

describe('accepted domain boundaries', () => {
	const label = 'a'.repeat(63);
	const longest = [label, label, label, 'b'.repeat(61)].join('.');

	it('normalizes exact names without mutating the plan or collapsing subdomains', () => {
		const domains = ` Example.ORG \r\nMail.Example.org\r\n${longest}\r\nxn--bcher-kva.test\r\n`;
		const draft = Object.freeze({ ...base, domains });
		const preview = previewRouting(draft);
		expect(preview.status).toBe('ready');
		if (preview.status !== 'ready') throw new Error('Valid plan rejected');
		expect(preview.domains).toStrictEqual([
			'example.org', 'mail.example.org', longest, 'xn--bcher-kva.test'
		]);
		expect(draft.domains).toBe(domains);
	});

	it.each([
		'', '   ', '*', '*.example.org', 'mail.*.org', 'a*b.org', '.example.org',
		'example.org.', 'example..org', 'localhost', 'a.c', 'example.123', 'example.xn--',
		'-mail.example', 'mail-.example', 'mail_test.example', 'ex ample.org', 'user@example.org',
		'https://example.org', 'example.org:25', 'example.org/path', 'example.org,example.net',
		'例子.example', 'K.example', 'mail\u200b.example', 'mail\u0000.example', 'mail.example\t',
		'192.0.2.1', 'xn--a.example', `${label}a.example`, `${longest}b`
	])('rejects the entire batch for invalid input %j even with confirmation', (raw) => {
		expect(previewRouting({ ...base, domains: `ok.test\n${raw}\nlast.test` }, true))
			.toStrictEqual({ status: 'invalid', field: 'domains', problem: 'invalidDomain', line: 2 });
	});

	it.each(['', '\n', '  ', '\nexample.org'])('requires a first domain for %j', (domains) => {
		expect(previewRouting({ ...base, domains }))
			.toStrictEqual({ status: 'invalid', field: 'domains', problem: 'invalidDomain', line: 1 });
	});

	it('rejects a duplicate even across intervening entries and casing changes', () => {
		expect(previewRouting({ ...base, domains: 'Example.org\nother.test\n EXAMPLE.ORG ' }, true))
			.toStrictEqual({ status: 'invalid', field: 'domains', problem: 'duplicateDomain', line: 3 });
	});
});

describe('phased coexistence', () => {
	it.each([
		[local, null, { local: 'deliver', nonLocal: 'reject', lookupFailed: 'block', outside: 'reject' }],
		[shared, shared.host, { local: 'deliver', nonLocal: 'relay', lookupFailed: 'block', outside: 'reject' }],
		[remote, remote.host, { local: 'relay', nonLocal: 'relay', lookupFailed: 'relay', outside: 'reject' }]
	] as const)('models an unchanged %j policy without a switch', (input, host, delivery) => {
		const expected = { mode: input.mode, host, delivery };
		expect(previewRouting({ ...base, before: input, after: input })).toStrictEqual({
			status: 'ready', domains: ['example.org'], changed: false, before: expected, after: expected
		});
	});

	it.each([
		[local, shared], [local, remote], [shared, local], [shared, remote],
		[remote, shared], [remote, local], [shared, { ...shared, host: 'new.example.net' }]
	])('requires confirmation from %j to %j', (before, after) => {
		const plan = { ...base, before, after };
		expect(previewRouting(plan)).toStrictEqual({ status: 'confirmationRequired' });
		expect(previewRouting(plan, false)).toStrictEqual({ status: 'confirmationRequired' });
		const result = previewRouting(plan, true);
		if (result.status !== 'ready') throw new Error('Confirmed change rejected');
		expect(result.changed).toBe(true);
		expect([result.before.mode, result.after.mode]).toStrictEqual([before.mode, after.mode]);
		expect([result.before.host, result.after.host]).toStrictEqual([before.host || null, after.host || null]);
	});

	it('compares relay targets by canonical name', () => {
		const after = { ...shared, host: ' MX.Example.Net ' };
		const result = previewRouting({ ...base, before: shared, after });
		if (result.status !== 'ready') throw new Error('Unchanged host rejected');
		expect(result.changed).toBe(false);
		expect(result.after.host).toBe(shared.host);
	});

	for (const field of ['before', 'after'] as const) {
		const invalid: [PhaseInput, string][] = [
			[{ mode: '', host: '' }, 'missingMode'],
			[{ mode: 'internalrelay', host: 'mx.test' }, 'missingMode'],
			[{ mode: 'constructor', host: '' }, 'missingMode'],
			[{ ...local, host: 'mx.test' }, 'unexpectedHost'],
			[{ ...shared, host: '' }, 'invalidHost'],
			[{ ...remote, host: '  ' }, 'invalidHost'],
			[{ ...shared, host: '*.example.org' }, 'invalidHost'],
			[{ ...remote, host: 'smtp://mx.test' }, 'invalidHost'],
			[{ ...remote, host: 'mx.test:25' }, 'invalidHost'],
			[{ ...shared, host: ' EXAMPLE.NET ' }, 'selfRelay']
		];
		it.each(invalid)(`refuses invalid ${field} policy %j with no fallback`, (input, problem) => {
			const plan = { ...base, domains: 'example.org\nexample.net', [field]: input };
			expect(previewRouting(plan, true)).toStrictEqual({ status: 'invalid', field, problem });
		});
	}
});
