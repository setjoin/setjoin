import { describe, expect, it } from 'vitest';
import {
	evaluateFederationBoundary,
	reconcileFederationCopies,
	type FederationPolicy,
	type FederationRequest,
} from './federationBoundary';

const sender = {
	domain: 'north.example', subjectId: 'n-17', displayName: 'Alex', policyRevision: 3,
} as const;
const recipient = {
	domain: 'south.example', subjectId: 's-42', displayName: 'Alex', policyRevision: 8,
} as const;
const channel = { hostDomain: sender.domain, channelId: 'design' } as const;
const message = {
	sender, recipient, route: { kind: 'external-chat' }, operation: 'message', outboundConsent: true,
} as const satisfies FederationRequest;

function partner(remote: FederationRequest['recipient']) {
	return {
		domain: remote.domain,
		messages: true,
		identities: [{ subjectId: remote.subjectId, externalChat: true, sharedChannels: [channel] }],
	} as const;
}

const south = partner(recipient);
const north = partner(sender);
const source = {
	domain: sender.domain, revision: sender.policyRevision, enabled: true, partners: [south],
} as const satisfies FederationPolicy;
const target = {
	domain: recipient.domain, revision: recipient.policyRevision, enabled: true, partners: [north],
} as const satisfies FederationPolicy;

describe('G18 synthetic federation boundary', () => {
	it('defaults off on either side even with preconfigured partners', () => {
		const off = { domain: source.domain, revision: source.revision, partners: source.partners };
		expect(evaluateFederationBoundary(message, off, target)).toEqual({
			allowed: false, reason: 'disabled', createLocalAccount: false,
		});
		expect(evaluateFederationBoundary(message, source, { ...target, enabled: false }).reason)
			.toBe('disabled');
	});

	it('matches both exact domains case-insensitively and never provisions accounts', () => {
		const result = evaluateFederationBoundary(message, {
			...source, partners: [{ ...south, domain: 'SOUTH.EXAMPLE' }],
		}, target);
		expect(result).toEqual({ allowed: true, reason: 'approved', createLocalAccount: false });
		expect(Object.isFrozen(result)).toBe(true);
		expect(evaluateFederationBoundary(message, source, { ...target, partners: [] }).reason)
			.toBe('partner-denied');
		expect(evaluateFederationBoundary(message, { ...source, partners: [south, south] }, target).reason)
			.toBe('partner-denied');
	});

	it.each(['*.example', 'example', 'sub.south.example', 'south.example.evil', 'south.example\n'])(
		'denies a nonmatching allowlist entry %j',
		(domain) => {
			const policy = { ...source, partners: [{ ...south, domain }] };
			expect(evaluateFederationBoundary(message, policy, target).reason).toBe('partner-denied');
		},
	);

	it('binds matching display names to distinct domains and subject IDs in both directions', () => {
		const impostor = { ...recipient, subjectId: sender.subjectId };
		expect(evaluateFederationBoundary({ ...message, recipient: impostor }, source, target).reason)
			.toBe('identity-denied');
		const missing = { ...sender, subjectId: '' };
		expect(evaluateFederationBoundary({ ...message, sender: missing }, source, target).reason)
			.toBe('identity-denied');
		expect(evaluateFederationBoundary({ ...message, recipient: sender }, source, target).reason)
			.toBe('invalid-domain');
		expect(evaluateFederationBoundary(message, source, source).reason).toBe('invalid-domain');
	});

	it('rejects malformed domains even when both allowlists agree', () => {
		for (const domain of [
			'*.south.example', 'south..example', '192.0.2.1', '0xC0.0.2.1', '192.0X201', 'south.example\n',
		]) {
			const request = { ...message, recipient: { ...recipient, domain } };
			const policy = { ...source, partners: [{ ...south, domain }] };
			expect(evaluateFederationBoundary(request, policy, { ...target, domain }).reason)
				.toBe('invalid-domain');
		}
	});

	it('keeps guests local and requires a separate bilateral protocol grant', () => {
		const guest = { ...message, route: { kind: 'guest' } } as const;
		expect(evaluateFederationBoundary(guest, source, target)).toEqual({
			allowed: false, reason: 'guest-local-only', createLocalAccount: false,
		});
		const protocol = { ...message, route: { kind: 'protocol-federation' } } as const;
		const sourceProtocol = {
			...source,
			partners: [{ ...south, identities: [{ subjectId: recipient.subjectId, protocolFederation: true }] }],
		};
		const targetProtocol = {
			...target,
			partners: [{ ...north, identities: [{ subjectId: sender.subjectId, protocolFederation: true }] }],
		};
		expect(evaluateFederationBoundary(protocol, sourceProtocol, target).reason).toBe('route-denied');
		expect(evaluateFederationBoundary(protocol, sourceProtocol, targetProtocol).allowed).toBe(true);
		expect(evaluateFederationBoundary(message, sourceProtocol, targetProtocol).allowed).toBe(false);
	});

	it('limits shared visibility to the exact host, channel and mutually admitted members', () => {
		const route = { kind: 'shared-channel', ...channel } as const;
		const view = { sender, recipient, route, operation: 'visibility' } as const;
		expect(evaluateFederationBoundary(view, source, target).allowed).toBe(true);
		for (const other of [
			{ ...route, hostDomain: recipient.domain },
			{ ...route, hostDomain: 'third.example' },
			{ ...route, channelId: 'private' },
		]) {
			expect(evaluateFederationBoundary({ ...view, route: other }, source, target).reason)
				.toBe('route-denied');
		}
		const dmOnly = { ...north, identities: [{ subjectId: sender.subjectId, externalChat: true }] };
		expect(evaluateFederationBoundary(view, source, { ...target, partners: [dmOnly] }).reason)
			.toBe('route-denied');
		expect(evaluateFederationBoundary({ ...view, operation: 'message' }, source, target).reason)
			.toBe('consent-required');
	});

	it('requires explicit consent and independent message and file permissions', () => {
		const file = { ...message, operation: 'file' } as const;
		const sourceFiles = { ...source, partners: [{ ...south, files: true, messages: false }] };
		const targetFiles = { ...target, partners: [{ ...north, files: true }] };
		expect(evaluateFederationBoundary(file, sourceFiles, target).reason).toBe('content-denied');
		expect(evaluateFederationBoundary(file, source, targetFiles).reason).toBe('content-denied');
		expect(evaluateFederationBoundary(message, sourceFiles, targetFiles).reason).toBe('content-denied');
		expect(evaluateFederationBoundary(file, sourceFiles, targetFiles).allowed).toBe(true);
		expect(evaluateFederationBoundary({ ...file, outboundConsent: false }, sourceFiles, targetFiles).reason)
			.toBe('consent-required');
	});

	it('withdraws channel access without disabling unrelated direct chat', () => {
		const route = { kind: 'shared-channel', ...channel } as const;
		const dmOnly = { ...south, identities: [{ subjectId: recipient.subjectId, externalChat: true }] };
		const updated = { ...source, revision: 4, partners: [dmOnly] };
		const fresh = { ...message, sender: { ...sender, policyRevision: updated.revision } };
		expect(evaluateFederationBoundary({ ...message, route }, source, target).allowed).toBe(true);
		expect(evaluateFederationBoundary({ ...message, route }, updated, target).reason).toBe('stale-policy');
		expect(evaluateFederationBoundary({ ...fresh, route }, updated, target).reason).toBe('route-denied');
		expect(evaluateFederationBoundary(fresh, updated, target).allowed).toBe(true);
	});

	it('cuts both directions immediately and fences queued sends across re-approval', () => {
		const reverse = { ...message, sender: recipient, recipient: sender };
		const stopped = { ...target, revision: 9, enabled: false };
		const resumed = { ...target, revision: 10 };
		expect(evaluateFederationBoundary(reverse, target, source).allowed).toBe(true);
		expect(evaluateFederationBoundary(message, source, stopped).allowed).toBe(false);
		expect(evaluateFederationBoundary(reverse, stopped, source).allowed).toBe(false);
		expect(evaluateFederationBoundary(message, source, resumed).reason).toBe('stale-policy');
		expect(evaluateFederationBoundary(reverse, resumed, source).reason).toBe('stale-policy');
		const fresh = { ...message, recipient: { ...recipient, policyRevision: resumed.revision } };
		expect(evaluateFederationBoundary(fresh, source, resumed).allowed).toBe(true);
	});
});

describe('G18 post-cutoff copy reports', () => {
	it('keeps deletion local and preserves unreported copies on either side', () => {
		const result = reconcileFederationCopies(
			{ domain: sender.domain, copies: [
				{ deliveryId: 'm1', state: 'deleted' }, { deliveryId: 'f1', state: 'retained' },
			] },
			{ domain: recipient.domain, copies: [
				{ deliveryId: 'm2', state: 'deleted' }, { deliveryId: 'm1', state: 'retained' },
			] },
		);
		expect(result).toEqual({
			localDomain: sender.domain, peerDomain: recipient.domain,
			copies: [
				{ deliveryId: 'f1', local: 'retained', peer: 'unreported' },
				{ deliveryId: 'm1', local: 'deleted', peer: 'retained' },
				{ deliveryId: 'm2', local: 'unreported', peer: 'deleted' },
			],
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.copies)).toBe(true);
		expect(result.copies.every((row) => Object.isFrozen(row))).toBe(true);
	});

	it('rejects duplicate delivery IDs within one organization and self-comparisons', () => {
		const copy = { deliveryId: 'm1', state: 'deleted' } as const;
		const local = { domain: sender.domain, copies: [copy] };
		expect(() => reconcileFederationCopies(local, local)).toThrow('distinct organization domains');
		expect(() => reconcileFederationCopies(local, { domain: recipient.domain, copies: [copy, copy] }))
			.toThrow('Ambiguous delivery ID');
	});
});
