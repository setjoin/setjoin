import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import {
	extension, macroAudit, policies, reviewPin, reviewStatus, revokeApproval, type Approval
} from './governance';

const now = Date.UTC(2028, 1, 29, 12, 29, 59, 999);
const expiry = '2028-02-29T12:30';
const digest = extension.sha256;

function approved(): Approval {
	const { approval } = reviewPin(digest, expiry, now);
	if (!approval) throw new Error('Expected an approval for the reviewed package');
	return approval;
}

describe('default-deny governance preview', () => {
	it.each(['macro', 'extension', 'script', 'connector'] as const)('denies an unapproved %s', kind => {
		expect(reviewStatus(kind, null, now)).toBe('denied');
	});

	it('never reuses an extension approval for a macro, script or connector', () => {
		const pin = approved();
		for (const kind of ['macro', 'script', 'connector'] as const) {
			expect(reviewStatus(kind, pin, now)).toBe('denied');
		}
	});

	it.each(['com', 'vsto'] as const)('never offers %s in a web or Electron host', kind => {
		expect(reviewStatus(kind, null, now)).toBe('unsupported');
		expect(reviewStatus(kind, approved(), now)).toBe('unsupported');
	});

	it('keeps automatic trigger and XLM4 line evidence without executing either sample', () => {
		expect(macroAudit.comparison).toBe('pending');
		expect(macroAudit.retainOriginalEnvironment).toBe(true);
		const [vba, xlm] = macroAudit.modules;
		expect(vba).toMatchObject({ name: 'ThisWorkbook', kind: 'vba', verdict: 'RewriteRequired' });
		expect(vba.findings).toContainEqual({
			category: 'event', line: 1, endLine: 1, text: 'Private Sub Workbook_Open()'
		});
		expect(xlm).toMatchObject({ name: 'LegacySheet', kind: 'xlm4', verdict: 'Blocked' });
		expect(xlm.findings).toContainEqual({
			category: 'xlm4', line: 1, endLine: 1, text: 'A1 =HALT()'
		});
	});

	it('separates workbook-only scripts from connector transfer approval and denies both', () => {
		expect(policies).toHaveLength(2);
		const [script, connector] = policies;
		expect(script.classification).toBe('local-equivalent');
		expect(script.sample).toMatchObject({ sandbox: 'workbook-only', egress: 'none', secrets: 'none' });
		expect(script.gates).toEqual(['sampleApproval', 'adminApproval', 'userConsent']);
		expect(connector.classification).toBe('cloud-required');
		expect(connector.sample).toMatchObject({ sandbox: 'isolated-service', egress: 'selected-inputs' });
		expect(connector.gates).toEqual([...script.gates, 'egressApproval']);
		for (const policy of policies) {
			expect(policy).toMatchObject({
				review: 'pending', canExecute: false, canTransfer: false, canAccessSystem: false
			});
			for (const gate of policy.gates) expect(policy.sample[gate]).toBe('pending');
		}
	});
});

describe('SHA-256 pin and UTC deadline', () => {
	it.each([
		'', 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), 'Ａ'.repeat(64),
		' ' + digest, digest + '\n', 'sha256:' + digest, digest.slice(0, 32) + ':' + digest.slice(32)
	])('rejects malformed input %j', value => {
		expect(reviewPin(value, expiry, now)).toEqual({
			digestError: 'invalidDigest', expiryError: null, approval: null
		});
	});

	it('reports a well-formed but different digest independently of expiry errors', () => {
		expect(reviewPin('f'.repeat(64), '', now)).toEqual({
			digestError: 'mismatch', expiryError: 'invalidExpiry', approval: null
		});
		expect(reviewPin('f'.repeat(64), expiry, now).approval).toBeNull();
	});

	it.each([
		'', '2028-02-29', '2028-02-29T12:29', '2029-02-29T12:30', '2028-04-31T12:30',
		'2028-02-30T12:30', '2028-13-01T00:00', '2028-03-01T24:00', '2028-03-01T12:60',
		expiry + 'Z', expiry + ':00', expiry + '+01:00', expiry + ' '
	])('rejects past, ambiguous or invalid UTC minutes %j', value => {
		expect(reviewPin(digest, value, now)).toEqual({
			digestError: null, expiryError: 'invalidExpiry', approval: null
		});
	});

	it('pins the exact read-only package and expires at the first millisecond of the UTC minute', () => {
		const pin = approved();
		expect(reviewPin(digest.toUpperCase(), expiry, now).approval).toEqual(pin);
		expect(pin).toEqual({ target: extension, sha256: digest, expiresAt: now + 1, state: 'approved' });
		expect(pin.target.permission).toBe('document.read');
		expect(Object.isFrozen(pin)).toBe(true);
		expect(Object.isFrozen(pin.target)).toBe(true);
		expect(reviewStatus('extension', pin, now)).toBe('approved');
		expect(reviewPin(digest, expiry, now + 1).approval).toBeNull();
		expect(reviewStatus('extension', pin, now + 1)).toBe('expired');
		expect(reviewStatus('extension', pin, now + 2)).toBe('expired');
	});

	it.each([NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER])('fails closed with an invalid clock or deadline %s', time => {
		expect(reviewPin(digest, expiry, time).approval).toBeNull();
		expect(reviewStatus('extension', approved(), time)).toBe('denied');
		expect(reviewStatus('extension', { ...approved(), expiresAt: time }, now)).toBe('denied');
	});

	it('rejects a replaced package snapshot or a changed pin', () => {
		const pin = approved();
		expect(reviewStatus('extension', { ...pin, target: { ...extension } }, now)).toBe('denied');
		expect(reviewStatus('extension', { ...pin, sha256: 'a'.repeat(64) }, now)).toBe('denied');
	});
});

describe('immediate revocation', () => {
	it('requires the exact current snapshot and leaves a cancellation or stale confirmation inert', () => {
		const current = approved();
		expect(revokeApproval(current, null, now)).toBe(current);
		expect(revokeApproval(current, approved(), now)).toBe(current);
		expect(revokeApproval(null, current, now)).toBeNull();
		expect(revokeApproval(current, current, now + 1)).toBe(current);
	});

	it('revokes synchronously and cannot replay the confirmation against a new decision', () => {
		const current = approved();
		const revoked = revokeApproval(current, current, now);
		expect(reviewStatus('extension', revoked, now)).toBe('revoked');
		expect(revoked).toEqual({ ...current, state: 'revoked' });
		expect(revokeApproval(revoked, revoked, now)).toBe(revoked);
		expect(current.state).toBe('approved');
		const replacement = approved();
		expect(revokeApproval(replacement, current, now)).toBe(replacement);
	});
});

describe('localized policy disclosures', () => {
	it.each(['en', 'zh', 'de'] as const)('keeps complete %s copy and both unsupported hosts visible', locale => {
		const labels = copy[locale];
		expect(Object.keys(labels).sort()).toEqual(Object.keys(copy.en).sort());
		for (const value of Object.values(labels)) expect(value.trim()).not.toBe('');
		expect(labels.boundary).toContain('COM');
		expect(labels.boundary).toContain('VSTO');
		expect(labels.boundary).toContain('Electron');
		expect(labels.boundary).toContain('Windows');
		expect(labels.expiry).toContain('UTC');
		expect(labels.pin).toContain('SHA-256');
	});

	it('uses formal address in review instructions', () => {
		expect(copy.zh.hint).toContain('您');
		expect(copy.de.hint).toContain('Sie');
	});
});
