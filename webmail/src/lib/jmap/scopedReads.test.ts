import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { assistComplete, loadSession, reminderGet } from './client';
import { emailTemplateList } from './emailTemplates';
import { listQuickSteps } from './quicksteps';
import {
	mailCommentGet, mailWorkCollaboratorsGet, mailWorkGet, mailWorkMetricsGet,
	mailWorkNotificationPreferencesGet, mailWorkPolicyGet
} from '$lib/mail/mailWork';
import { readSenderControl } from '$lib/mail/senderControl';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import { deviceBlock } from '$lib/stores/deviceBlock';
import { riskRemediation } from '$lib/stores/riskRemediation';
import { touRemediation } from '$lib/stores/touRemediation';
import * as recovery from '$lib/stores/draftRecovery';
import { clearToasts, toasts } from '$lib/components/ui/toasts.svelte';

const day = '2024-06-15';
const reads = {
	'QuickStep/get': listQuickSteps,
	'EmailTemplate/list': emailTemplateList,
	'Reminder/get': () => reminderGet(),
	'MailWork/get': () => mailWorkGet('31', 'thread'),
	'MailComment/get': () => mailCommentGet('31', 'thread'),
	'MailWorkCollaborators/get': () => mailWorkCollaboratorsGet('31', 'test'),
	'MailWorkPolicy/get': () => mailWorkPolicyGet('31'),
	'MailWorkNotificationPreferences/get': () => mailWorkNotificationPreferencesGet('31'),
	'MailWorkMetrics/get': () => mailWorkMetricsGet('31', day, day),
	'/api/settings/sender-control': () => readSenderControl({ mailboxId: '31', messageId: '7', receivedAt: day }),
	'/api/assist/complete': () => assistComplete([{ role: 'user', content: 'Synthetic text' }])
};

afterEach(() => {
	endMailLogin();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	clearToasts();
	deviceBlock.set({ blocked: false });
	touRemediation.set({ pending: false });
	riskRemediation.set({ pending: false });
});

async function startLogin() {
	updateMailIdentity({ email: 'first@example.test', userId: 31, hasMailbox: true }, true, false);
	vi.stubGlobal('fetch', vi.fn(async () => Response.json({
		accounts: { '31': { isPersonal: true } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': '31' }
	})));
	await loadSession();
}

describe.each(['switch', 'sign-out'])('mail reads outliving a %s', boundary => {
	it.each([
		{ status: 401, body: { code: 'expired' } },
		{ status: 403, body: { code: 'BZ095' } },
		{ status: 403, body: { remediation: 'terms', remediation_tou_id: 7 } },
		{ status: 403, body: { remediation: 'risk', signals: ['test'] } }
	])('discards $status $body before any auth or toast side effect', async ({ status, body }) => {
		await startLogin();
		const before = window.location.href;
		const snapshot = vi.spyOn(recovery, 'captureDraftSnapshotBeforeRedirect');
		const release = Promise.withResolvers<void>();
		const requests = new Map<string, AbortSignal>();
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init: RequestInit) => {
			const path = String(input).split('?')[0];
			const key = path === '/jmap' ? JSON.parse(String(init.body)).methodCalls[0][0] : path;
			requests.set(key, init.signal!);
			// The transport deliberately delivers even after the signal fires.
			await release.promise;
			return Response.json(body, { status });
		}));
		const pending = Promise.allSettled(Object.values(reads).map(read => read()));
		await vi.waitFor(() => expect([...requests.keys()].sort()).toEqual(Object.keys(reads).sort()));
		if (boundary === 'switch') {
			updateMailIdentity({ email: 'second@example.test', userId: 42, hasMailbox: true }, true, false);
		} else endMailLogin();
		for (const [name, signal] of requests) expect(signal.aborted, name).toBe(true);
		release.resolve();
		for (const result of await pending) {
			expect(result).toMatchObject({ status: 'rejected', reason: { name: 'AbortError' } });
		}
		expect(snapshot).not.toHaveBeenCalled();
		expect(window.location.href).toBe(before);
		expect(get(deviceBlock)).toEqual({ blocked: false });
		expect(get(touRemediation)).toEqual({ pending: false });
		expect(get(riskRemediation)).toEqual({ pending: false });
		expect(toasts).toHaveLength(0);
	});
});

it('does not start the follow-up read if login ends while resolving the primary account', async () => {
	await startLogin();
	const fetch = vi.fn();
	vi.stubGlobal('fetch', fetch);
	const pending = [listQuickSteps(), emailTemplateList(), reminderGet()];
	endMailLogin();
	for (const result of await Promise.allSettled(pending)) {
		expect(result).toMatchObject({ status: 'rejected', reason: { name: 'AbortError' } });
	}
	expect(fetch).not.toHaveBeenCalled();
});
