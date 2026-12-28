import { describe, expect, it } from 'vitest';
import { validateRouting, type DomainRule, type RoutingProbe } from './routing';

const internal: DomainRule = {
	pattern: 'shared.example', kind: 'InternalRelay', connectorId: 7, enabled: true
};
const external: DomainRule = {
	pattern: 'partner.example', kind: 'ExternalRelay', connectorId: 8, enabled: true
};
const authoritative: DomainRule = {
	pattern: 'mail.example', kind: 'Authoritative', connectorId: null, enabled: true
};
const rules = [internal, external, authoritative];
const probe: RoutingProbe = {
	domain: 'shared.example', localRecipient: false,
	receivedHops: 0, relayHops: 0, maxHops: 5, history: []
};

describe('EX13-17 coexistence routing', () => {
	it.each([
		{ domain: 'mail.example', hit: 'local', miss: 'unknownRecipient' },
		{ domain: 'SHARED.Example.', hit: 'local', miss: 'internal' },
		{ domain: 'partner.example', hit: 'external', miss: 'external' },
		{ domain: 'other.example', hit: 'notAccepted', miss: 'notAccepted' }
	])('routes both directory outcomes for $domain', ({ domain, hit, miss }) => {
		expect(validateRouting(rules, { ...probe, domain, localRecipient: true }).decision).toBe(hit);
		expect(validateRouting(rules, { ...probe, domain, localRecipient: false }).decision).toBe(miss);
	});

	it('defers failed lookups without treating them as remote recipients', () => {
		for (const rule of rules) {
			expect(validateRouting(rules, { ...probe, domain: rule.pattern, localRecipient: null }))
				.toEqual({ decision: 'defer' });
		}
	});

	it('rejects missing, malformed and lookalike names even on a local hit', () => {
		expect(validateRouting([], probe)).toEqual({ decision: 'notAccepted' });
		for (const domain of [
			'', 'shared', ' shared.example', 'shared.example..', 'user@shared.example',
			'shared.example.other', 'sub.shared.example', 'shared.example\n', '*.shared.example',
			'shared..example', '-bad.example', 'bad-.example', 'bad_name.example', 'tést.example',
			'xn--test.example', 'mail.123', 'mail.0xFF', 'a'.repeat(64) + '.example'
		]) {
			expect(validateRouting(rules, { ...probe, domain, localRecipient: true }))
				.toEqual({ decision: 'notAccepted' });
		}
	});

	it('fails closed for malformed rules even when another rule matches', () => {
		for (const pattern of ['*', '*.example', 'mail..example', '-bad.example', 'xn--test.example', 'mail.123']) {
			expect(validateRouting([...rules, { ...internal, pattern }], probe)).toEqual({ decision: 'notAccepted' });
		}
	});

	it('uses the most specific match without falling back past a disabled or ambiguous winner', () => {
		const broad = { ...external, pattern: '*.shared.example' };
		const narrow = { ...internal, pattern: '*.team.shared.example' };
		const exact = { ...authoritative, pattern: 'mx.team.shared.example' };
		const target = { ...probe, domain: exact.pattern };
		expect(validateRouting([broad], probe).decision).toBe('notAccepted');
		expect(validateRouting([broad], { ...probe, domain: 'unshared.example' }).decision).toBe('notAccepted');
		expect(validateRouting([narrow, broad], target)).toEqual({
			decision: 'internal', connectorId: 7, nextHop: 1
		});
		expect(validateRouting([broad, exact, narrow], target).decision).toBe('unknownRecipient');
		expect(validateRouting([{ ...exact, enabled: false }, broad], target).decision).toBe('notAccepted');
		const duplicate = { ...internal, pattern: 'MX.TEAM.SHARED.EXAMPLE.' };
		expect(validateRouting([broad, duplicate, exact], target).decision).toBe('notAccepted');
	});

	it('requires an explicit connector for each relay attempt', () => {
		for (const connectorId of [null, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			for (const rule of [internal, external]) {
				expect(validateRouting([{ ...rule, connectorId }], { ...probe, domain: rule.pattern }))
					.toEqual({ decision: 'noConnector' });
			}
		}
	});
});

describe('Relay trace', () => {
	const previous = { domain: 'partner.example', connectorId: 8 };

	it('reserves one hop after the highest overlapping count, including the last allowed hop', () => {
		expect(validateRouting(rules, { ...probe, receivedHops: 127, relayHops: 127, maxHops: 128 }))
			.toEqual({ decision: 'internal', connectorId: 7, nextHop: 128 });
		expect(validateRouting(rules, { ...probe, history: [previous] }))
			.toEqual({ decision: 'internal', connectorId: 7, nextHop: 2 });
		expect(validateRouting(rules, { ...probe, maxHops: 1, domain: external.pattern }))
			.toEqual({ decision: 'external', connectorId: 8, nextHop: 1 });
	});

	it('blocks exhausted relays and leaves local delivery independent of the outbound budget', () => {
		for (const trace of [{ receivedHops: 1 }, { relayHops: 2 }, { history: [previous] }]) {
			const exhausted = { ...probe, ...trace, maxHops: 1 };
			expect(validateRouting(rules, exhausted)).toEqual({ decision: 'hopLimit' });
			expect(validateRouting(rules, { ...exhausted, domain: external.pattern, localRecipient: true }))
				.toEqual({ decision: 'hopLimit' });
			expect(validateRouting(rules, { ...exhausted, localRecipient: true })).toEqual({ decision: 'local' });
		}
	});

	it('rejects invalid limits, counters and prior hops', () => {
		for (const trace of [
			{ maxHops: 0 }, { maxHops: 129 }, { maxHops: 2.5 }, { maxHops: NaN },
			{ receivedHops: -1 }, { receivedHops: Infinity }, { relayHops: 0.5 }, { relayHops: NaN },
			{ history: [{ ...previous, connectorId: 0 }] }, { history: [{ ...previous, domain: '' }] }
		]) {
			expect(validateRouting(rules, { ...probe, ...trace })).toEqual({ decision: 'invalidTrace' });
		}
	});

	it('rejects cycles in history and on the proposed hop by canonical domain and connector', () => {
		const repeated = { domain: 'SHARED.EXAMPLE.', connectorId: 7 };
		expect(validateRouting(rules, { ...probe, history: [repeated, previous] })).toEqual({ decision: 'loop' });
		expect(validateRouting(rules, { ...probe, history: [previous, { ...previous, domain: 'PARTNER.EXAMPLE.' }] }))
			.toEqual({ decision: 'loop' });
		expect(validateRouting(rules, { ...probe, history: [{ ...repeated, connectorId: 8 }] }).decision)
			.toBe('internal');
	});
});
