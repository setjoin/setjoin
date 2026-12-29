import { SvelteMap } from 'svelte/reactivity';
import { describe, expect, it } from 'vitest';
import { forwardPrefill, resendPrefill } from '$lib/stores/inboxModel';
import type { Email } from '$lib/types/jmap';
import {
	actions, advisoryLabels, blocks, messagePolicy, requestedPolicy, submissionRefusal, threadContext, withKnownSensitivity,
	threadWithListSensitivity, withReplySensitivity, type RecipientAuthorization, type SensitivityPolicy,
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

	it('combines all same-ID projections regardless of duplicate order', () => {
		const card: Email = { id: 'a', mailboxIds: {}, bodyText: 'Original' };
		const row: Email = { id: 'a', mailboxIds: {} };
		const first: Email = { ...row, sensitivityPolicy: { kind: 'enforceable', blocked: ['download'] } };
		const second: Email = { ...row, sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] } };
		const other: Email = { ...row, id: 'b', sensitivityPolicy: { kind: 'enforceable', blocked: ['forward'] } };
		for (const rows of [[first, other, second, row], [row, second, other, first]]) {
			const [merged] = threadWithListSensitivity([card], rows);
			for (const result of [merged, threadContext(card, rows)]) {
				expect(result.bodyText).toBe('Original');
				expect(messagePolicy(result)).toEqual({ kind: 'enforceable', blocked: ['download', 'print'] });
			}
		}
	});

	it('refuses unknown or unauthorized recipients and never falls back even with every grant', () => {
		const recipients = ['to', 'cc', 'bcc'].map((name) => ({ email: name + '@example.test' }));
		const policy = requestedPolicy('restricted');
		const grants = new SvelteMap<string, RecipientAuthorization>();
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

	it('normalizes grant lookups and keeps denial across differently cased duplicates', () => {
		const recipients = [{ email: '  Alice@EXAMPLE.test ' }];
		const policy = requestedPolicy('restricted');
		const grants = new SvelteMap<string, RecipientAuthorization>([['alice@example.test', 'authorized']]);
		expect(submissionRefusal(policy, recipients, grants)).toEqual({ reason: 'unavailable', authorization: 'authorized' });
		grants.set('ALICE@example.test ', 'unauthorized');
		grants.set('Alice@example.test', 'authorized');
		expect(submissionRefusal(policy, recipients, grants)?.authorization).toBe('unauthorized');
	});
});

describe('message reuse', () => {
	const row: Email = {
		id: 'source', mailboxIds: {}, subject: 'Report', preview: 'Private preview',
		bodyHTML: '<p>Private markup</p>', bodyText: 'Private body',
	};
	const reply = { replyTo: row.id, to: 'author@example.test' };
	const unrelated: Email = { ...row, id: 'other' };
	const partial = [
		{ blocked: ['download'] }, { blocked: ['print'] }, { blocked: ['download', 'print'] },
	] as const;

	it.each(partial)('refuses resend and forward prefills without leaking the body for $blocked', ({ blocked }) => {
		const source: Email = { ...row, sensitivityPolicy: { kind: 'enforceable', blocked } };
		expect(resendPrefill(source)).toMatchObject({ sensitivity: 'restricted', body: '' });
		expect(forwardPrefill(source)).toEqual({ subject: 'Fwd: Report', sensitivity: 'restricted', body: '' });
	});

	it.each(partial)('omits quotes from reply, reply all and non-selected nudges for $blocked', ({ blocked }) => {
		const source: Email = { ...row, sensitivityPolicy: { kind: 'enforceable', blocked } };
		const selected = { selectedEmail: source, threadEmails: [row], emails: [row] };
		const all = { ...reply, cc: 'others@example.test' };
		expect(withReplySensitivity(reply, selected)).toEqual({ ...reply, omitReplyQuote: true });
		expect(withReplySensitivity(all, selected)).toEqual({ ...all, omitReplyQuote: true });
		for (const inbox of [
			{ selectedEmail: row, threadEmails: [row, source], emails: [row] },
			{ selectedEmail: unrelated, threadEmails: [row], emails: [row, source] },
			{ selectedEmail: unrelated, threadEmails: [source], emails: [row] },
			{ selectedEmail: unrelated, threadEmails: [row], emails: [source] },
			{ selectedEmail: null, threadEmails: [], emails: [source] },
		]) {
			expect(withReplySensitivity(reply, inbox)).toEqual({ ...reply, omitReplyQuote: true });
		}
	});

	it('keeps advisory labels, content and recipients despite an unrelated restricted selection', () => {
		const source: Email = { ...row, sensitivity: 'Confidential' };
		const selectedEmail: Email = { ...unrelated, sensitivityPolicy: { kind: 'enforceable', blocked: ['print'] } };
		expect(resendPrefill(source)).toMatchObject({ sensitivity: 'confidential', body: row.bodyHTML });
		expect(forwardPrefill(source)).toMatchObject({ sensitivity: 'confidential', body: row.bodyHTML });
		expect(withReplySensitivity(reply, { selectedEmail, threadEmails: [], emails: [source] }))
			.toEqual({ ...reply, sensitivity: 'confidential' });
	});

	it('sanitizes forwarded HTML while preserving safe markup', () => {
		const bodyHTML = '<p onclick="bad()">Report</p><script>bad()</script>';
		expect(forwardPrefill({ ...row, bodyHTML }).body).toBe('<p>Report</p>');
	});

	it('escapes the plain-text body when sanitization removes all forwarded HTML', () => {
		const bodyHTML = '<script>bad()</script>';
		const bodyText = '<b>Report</b> & notes\r\nNext line';
		expect(forwardPrefill({ ...row, bodyHTML, bodyText }).body)
			.toBe('&lt;b&gt;Report&lt;/b&gt; &amp; notes<br>Next line');
	});

	it('escapes the forwarded preview when both bodies are absent', () => {
		const source: Email = { id: row.id, mailboxIds: {}, preview: '<img src="x">\nReport' };
		expect(forwardPrefill(source).body).toBe('&lt;img src=&quot;x&quot;&gt;<br>Report');
	});
});
