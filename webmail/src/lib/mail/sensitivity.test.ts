import { describe, expect, it } from 'vitest';
import {
	actions, advisoryLabels, blocks, messagePolicy, requestedPolicy, submissionRefusal, threadContext, withKnownSensitivity,
	type RecipientAuthorization, type SensitivityPolicy,
} from './sensitivity';

describe('mail sensitivity', () => {
	it.each(advisoryLabels)('treats %s as a label only', (label) => {
		const policy = messagePolicy({ sensitivity: label.toUpperCase() });
		expect(policy).toEqual({ kind: 'advisory', label });
		expect(actions.some((action) => blocks(policy, action))).toBe(false);
		expect(submissionRefusal(policy, [{ email: 'unknown@example.test' }])).toBeNull();
	});

	it.each(actions)('only blocks the specified action (%s)', (action) => {
		const policy = messagePolicy({
			sensitivity: 'confidential',
			sensitivityPolicy: { kind: 'enforceable', blocked: [action] },
		});
		expect(actions.filter((candidate) => blocks(policy, candidate))).toEqual([action]);
	});

	it('distinguishes absent metadata from invalid or unsupported restrictions', () => {
		expect(messagePolicy({})).toEqual({ kind: 'advisory', label: 'normal' });
		for (const invalid of [null, {}, { kind: 'enforceable', blocked: [] },
			{ kind: 'advisory', label: 'normal', blocked: ['forward'] },
			{ kind: 'enforceable', blocked: ['forward', 'unsupported'] }]) {
			const policy = messagePolicy({ sensitivityPolicy: invalid as SensitivityPolicy });
			expect(actions.every((action) => blocks(policy, action))).toBe(true);
		}
	});

	it('unions same-ID restrictions across list, full and thread reads without carrying over another card', () => {
		const row = { id: 'a', mailboxIds: {} };
		const full = withKnownSensitivity({ ...row, bodyText: 'Body' }, {
			...row, sensitivityPolicy: { kind: 'enforceable', blocked: ['download'] },
		});
		const context = threadContext(full, [
			{ ...row, id: 'b', sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] } },
			{ ...row, sensitivityPolicy: { kind: 'enforceable', blocked: ['forward'] } },
		]);
		expect(context.bodyText).toBe('Body');
		expect(messagePolicy(context)).toEqual({ kind: 'enforceable', blocked: ['forward', 'download'] });
	});

	it('refuses unknown or unauthorized recipients and never falls back even with every grant', () => {
		const recipients = ['to', 'cc', 'bcc'].map((name) => ({ email: name + '@example.test' }));
		const policy = requestedPolicy('restricted');
		const grants = new Map<string, RecipientAuthorization>();
		for (const { email } of recipients) grants.set(email, 'authorized');
		expect(submissionRefusal(policy, recipients, grants)).toEqual({ reason: 'unavailable', authorization: 'authorized' });
		for (const { email } of recipients) {
			grants.delete(email);
			expect(submissionRefusal(policy, recipients, grants)?.authorization).toBe('unknown');
			grants.set(email, 'unauthorized');
			expect(submissionRefusal(policy, recipients, grants)?.authorization).toBe('unauthorized');
			grants.set(email, 'authorized');
		}
	});
});
