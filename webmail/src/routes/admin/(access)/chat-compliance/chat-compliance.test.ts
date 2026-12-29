import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render } from '@testing-library/svelte/svelte5';
import { fireEvent, waitFor } from '@testing-library/svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { page } from '$app/state';
import { SvelteURLSearchParams } from 'svelte/reactivity';

import ChatCompliancePage from './+page.svelte';
import ConfirmDestructive from '$lib/components/ui/ConfirmDestructive.svelte';
import { computeChatVerdict } from './verdict';
import { channelDisplayName, retentionLabel } from './channels.svelte';
import type {
	ChatChannelRow,
	ChatRetentionPolicy,
	ChatAuditVerifyResult,
	ChatEDiscoveryCase,
	ChatCaseHold,
	ChatEDiscoveryHit,
	ChatEDiscoverySearchResult,
	ChatEDiscoveryReadResult,
} from '$lib/admin/client';
import en from '$lib/i18n/en';
import { formatDateTime, setLocale } from '$lib/i18n';

// ── fixtures ─────────────────────────────────────────────────────────────────

const POLICIES: ChatRetentionPolicy[] = [
	{
		id: 1,
		name: 'Org default',
		appliesTo: 'all',
		durationDays: 365,
		enabled: true,
		effectiveAt: '2026-01-01T00:00:00Z',
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-01-01T00:00:00Z',
	},
];

const DM_CHANNEL: ChatChannelRow = {
	id: 10,
	kind: 'dm',
	name: undefined,
	classification: 'regular',
	retentionDays: undefined,
	wormMode: undefined,
	legalHold: false,
	legalHoldReason: undefined,
	lastPurgedSeq: 0,
	effectiveRetentionDays: 90,
	memberCount: 2,
	participants: [
		{ userId: 1, displayName: 'Alice', email: 'alice@test.local' },
		{ userId: 2, displayName: 'Bob', email: 'bob@test.local' },
	],
};

const HELD_CHANNEL: ChatChannelRow = {
	id: 20,
	kind: 'channel',
	name: 'general',
	classification: 'regular',
	retentionDays: 30,
	wormMode: undefined,
	legalHold: true,
	legalHoldReason: 'case-42',
	lastPurgedSeq: 0,
	effectiveRetentionDays: 30,
	memberCount: 5,
	participants: [],
};

const CASES: ChatEDiscoveryCase[] = [
	{ id: 1, name: 'Case Alpha', status: 'active' },
	{ id: 2, name: 'Case Beta', status: 'closed' },
];

// ── generic fetch mock ────────────────────────────────────────────────────────

interface MockState {
	policies: ChatRetentionPolicy[];
	channels: ChatChannelRow[];
	deleteConflict: boolean;
	verifyResult: ChatAuditVerifyResult | null;
	holdCalls: Array<Record<string, unknown>>;
	updateBodies: Array<Record<string, unknown>>;
	deleteUrls: string[];
	cases: ChatEDiscoveryCase[];
	caseHolds: ChatCaseHold[];
	holdPosts: Array<Record<string, unknown>>;
	releasePosts: Array<{ id: number; body: Record<string, unknown> }>;
	searchResult: ChatEDiscoverySearchResult | null;
	searchPosts: Array<Record<string, unknown>>;
	readerResult: ChatEDiscoveryReadResult | null;
	readerCalls: string[];
}

function jsonRes(body: unknown, status = 200) {
	return { ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) };
}
const noContent = { ok: true, status: 204, json: async () => ({}), text: async () => '' };

function makeFetchMock(overrides: Partial<MockState> = {}) {
	const state: MockState = {
		policies: overrides.policies ?? [...POLICIES],
		channels: overrides.channels ?? [DM_CHANNEL],
		deleteConflict: overrides.deleteConflict ?? false,
		verifyResult: overrides.verifyResult ?? null,
		holdCalls: [],
		updateBodies: [],
		deleteUrls: [],
		cases: overrides.cases ?? [...CASES],
		caseHolds: overrides.caseHolds ?? [],
		holdPosts: [],
		releasePosts: [],
		searchResult: overrides.searchResult ?? { searchId: 1, hits: [], scheduledHits: [], resultCount: 0 },
		searchPosts: [],
		readerResult:
			overrides.readerResult ?? { channelId: 0, lastPurgedSeq: 0, purgeActs: [], scheduledRows: [], messages: [] },
		readerCalls: [],
	};

	const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = input instanceof Request ? input.url : String(input);
		const method = (init?.method ?? (input instanceof Request ? input.method : 'GET') ?? 'GET').toUpperCase();

		if (url.includes('/admin/chat-retention-policies')) {
			if (method === 'GET') return jsonRes(state.policies);
			if (method === 'POST') {
				const body = JSON.parse((init?.body as string) ?? '{}');
				const id = state.policies.length + 1;
				const effectiveAt = '2026-01-08T00:00:00Z';
				state.policies.push({ id, effectiveAt, createdAt: effectiveAt, updatedAt: effectiveAt, ...body });
				return jsonRes({ id, effectiveAt }, 201);
			}
			if (method === 'PUT') {
				const body = JSON.parse((init?.body as string) ?? '{}');
				state.updateBodies.push(body);
				const id = Number(url.split('/').pop());
				const existing = state.policies.find((p) => p.id === id);
				// Mirrors the server's N4 re-arm: shortening durationDays re-arms
				// effective_at 7 days out; a lengthening edit leaves it unchanged.
				const effectiveAt =
					existing && body.durationDays < existing.durationDays
						? '2026-01-08T00:00:00Z'
						: (existing?.effectiveAt ?? '2020-01-01T00:00:00Z');
				if (existing) Object.assign(existing, body, { effectiveAt });
				return jsonRes({ effectiveAt });
			}
			if (method === 'DELETE') {
				state.deleteUrls.push(url);
				if (state.deleteConflict && !url.includes('confirm=DESTROY')) {
					return jsonRes({ code: 'exposure', exposedChannels: 2 }, 409);
				}
				return noContent;
			}
		}
		if (/\/admin\/chat-channels\/\d+\/hold/.test(url)) {
			state.holdCalls.push(JSON.parse((init?.body as string) ?? '{}'));
			return noContent;
		}
		if (/\/admin\/chat-channels\/\d+\/classification/.test(url)) return noContent;
		if (/\/admin\/chat-channels\/\d+\/retention/.test(url)) return noContent;
		if (/\/admin\/chat-channels\/\d+\/audit\/verify/.test(url)) return jsonRes(state.verifyResult ?? {});
		if (/\/admin\/chat-channels\/\d+\/audit/.test(url)) return jsonRes([]);
		if (/\/admin\/chat-ediscovery\/holds\/\d+\/release/.test(url)) {
			const id = Number(url.match(/holds\/(\d+)\/release/)?.[1]);
			const body = JSON.parse((init?.body as string) ?? '{}');
			state.releasePosts.push({ id, body });
			const hold = state.caseHolds.find((h) => h.id === id);
			if (hold) {
				hold.releasedAt = '2026-01-09T00:00:00Z';
				hold.releasedBy = 1;
			}
			return noContent;
		}
		if (url.includes('/admin/chat-ediscovery/holds')) {
			if (method === 'POST') {
				const body = JSON.parse((init?.body as string) ?? '{}');
				state.holdPosts.push(body);
				const id = state.caseHolds.length + 1;
				state.caseHolds.push({
					id,
					caseId: body.caseId,
					custodianUserId: body.custodianUserId,
					channelId: body.channelId,
					reason: body.reason,
					createdBy: 1,
					createdAt: '2026-01-01T00:00:00Z',
					channels: 1,
				});
				return jsonRes({ holdId: id }, 201);
			}
			const caseId = Number(new URL(url, 'http://x').searchParams.get('caseId'));
			return jsonRes(state.caseHolds.filter((h) => h.caseId === caseId));
		}
		if (url.includes('/admin/chat-ediscovery/search') && method === 'POST') {
			state.searchPosts.push(JSON.parse((init?.body as string) ?? '{}'));
			return jsonRes(state.searchResult ?? { searchId: 1, hits: [], scheduledHits: [], resultCount: 0 });
		}
		if (/\/admin\/chat-ediscovery\/channels\/\d+\/messages/.test(url)) {
			state.readerCalls.push(url);
			return jsonRes(
				state.readerResult ?? { channelId: 0, lastPurgedSeq: 0, purgeActs: [], scheduledRows: [], messages: [] }
			);
		}
		if (url.includes('/admin/chat-ediscovery/cases')) return jsonRes(state.cases);
		if (url.includes('/admin/chat-channels')) return jsonRes(state.channels);
		if (url.includes('/admin/chat-purge/preview')) {
			return jsonRes({ channels: [], totalChannels: 3, totalMessages: 500 });
		}
		if (url.includes('/admin/chat-compliance/overview')) {
			return jsonRes({
				channelsUnderHold: [],
				gxpChannels: [],
				channelsWithOverrides: [],
				lastPurgeRun: null,
				nextRunAt: '2026-01-08T02:50:00Z',
			});
		}
		return jsonRes({});
	});

	return { fn, state };
}

function setPerms(manage: boolean, ediscovery = false) {
	const permissions = manage ? ['chat.compliance_view', 'chat.compliance_manage'] : ['chat.compliance_view'];
	// chat.ediscovery is a DISTINCT permission (D-A's SoD split) — never
	// implied by chat.compliance_manage/_view.
	if (ediscovery) permissions.push('chat.ediscovery');
	jmapSession.set({
		accounts: { a1: { name: 'admin@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: {
					consoles: ['access'],
					permissions,
				},
			},
		},
	} as any);
}

/**
 * renderAsUser({isAdmin:true}) itself sets a permission-less admin jmapSession
 * (mirrors approvals-admin.test.ts's "render first, then override" note) — so
 * the chat.compliance perms must be applied AFTER render, not before, or they
 * get clobbered.
 */
async function renderPage(manage: boolean, ediscovery = false) {
	const result = await renderAsUser(ChatCompliancePage, {}, { isAdmin: true });
	setPerms(manage, ediscovery);
	return result;
}

describe('chat compliance admin page', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('does not request or expose compliance data without a grant', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderAsUser(ChatCompliancePage, {}, { isAdmin: true });
		expect(view.queryByRole('tablist')).toBeNull();
		expect(view.getByText(/ask an administrator/i)).toBeTruthy();
		expect(fn).not.toHaveBeenCalled();
	});

	it('requires confirmation before even a non-exposing deletion', async () => {
		const { fn, state } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Retention policies'));
		await fireEvent.click(await view.findByLabelText('Delete'));
		expect(view.getByRole('dialog')).toHaveTextContent('Org default');
		await fireEvent.click(view.getByText('Cancel'));
		expect(state.deleteUrls).toEqual([]);
		await fireEvent.click(view.getByLabelText('Delete'));
		await fireEvent.click(view.getByText('Delete', { selector: 'button' }));
		await waitFor(() => expect(state.deleteUrls).toHaveLength(1));
		expect(state.deleteUrls[0]).not.toContain('confirm=');
	});

	it('renders policies from a mocked fetch', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText } = await renderPage(true);
		await fireEvent.click(getByText('Retention policies'));
		await waitFor(() => expect(getByText('Org default')).toBeTruthy());
	});

	it('manage-gated buttons are hidden for view-only caps', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText, queryByText, container } = await renderPage(false);
		await fireEvent.click(getByText('Retention policies'));
		await waitFor(() => expect(getByText('Org default')).toBeTruthy());
		expect(queryByText('Add policy')).toBeNull();
		expect(container.querySelector('[aria-label="Edit"]')).toBeNull();
	});

	it('offers retry instead of an empty policy list when the read fails', async () => {
		const { fn } = makeFetchMock({ policies: [] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		fn.mockResolvedValueOnce(jsonRes({ detail: 'read failed' }, 500));
		await fireEvent.click(view.getByText('Retention policies'));
		const retry = await view.findByText('Retry');
		expect(view.queryByText(en['admin.chatCompliance.policy.empty_title'])).toBeNull();
		await fireEvent.click(retry);
		expect(await view.findByText(en['admin.chatCompliance.policy.empty_title'])).toBeTruthy();
	});

	it.each(['broken', '9007199254740993', '1.5', ''])('never widens an invalid userId=%s into a channel listing', async (userId) => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const url = page.url as { searchParams: URLSearchParams };
		const previous = url.searchParams;
		url.searchParams = new SvelteURLSearchParams({ userId });
		try {
			const view = await renderPage(true);
			await fireEvent.click(view.getByText('Channels'));
			expect(await view.findByRole('alert')).toHaveTextContent('userId');
			await fireEvent.click(view.getByText('Retry'));
			expect(fn.mock.calls.some(([input]) =>
				(input instanceof Request ? input.url : String(input)).includes('/admin/chat-channels')
			)).toBe(false);
			expect(view.queryByText('Alice ↔ Bob')).toBeNull();
		} finally {
			url.searchParams = previous;
		}
	});

	it('a DM row renders participant names, not an empty cell', async () => {
		const { fn } = makeFetchMock({ channels: [DM_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const { getByText } = await renderPage(true);
		await fireEvent.click(getByText('Channels'));
		await waitFor(() => expect(getByText('Alice ↔ Bob')).toBeTruthy());
		const trigger = getByText('Alice ↔ Bob');
		expect(trigger.tagName).toBe('BUTTON');
		expect(trigger.closest('tr')).not.toHaveAttribute('role');
	});

	it('keeps Save locked after a late preview from a closed editor or a failed refresh', async () => {
		const { fn, state } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Retention policies'));
		await fireEvent.click(await view.findByLabelText('Edit'));
		const pending = Promise.withResolvers<ReturnType<typeof jsonRes>>();
		fn.mockReturnValueOnce(pending.promise);
		await fireEvent.click(view.getByText('Preview impact'));
		await fireEvent.click(view.getByText('Cancel'));
		await fireEvent.click(view.getByLabelText('Edit'));
		const save = view.getByRole('button', { name: 'Save' });
		const preview = view.getByRole('button', { name: 'Preview impact' });
		expect(preview).toBeEnabled();
		pending.resolve(jsonRes({ channels: [], totalMessages: 100, totalChannels: 2 }));
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(save).toBeDisabled();
		await fireEvent.click(preview);
		await waitFor(() => expect(save).toBeEnabled());
		fn.mockResolvedValueOnce(jsonRes({}, 500));
		await fireEvent.click(preview);
		await waitFor(() => expect(preview).toBeEnabled());
		expect(save).toBeDisabled();
		expect(view.queryByText(/500 messages across 3 channels/)).toBeNull();
		expect(state.updateBodies).toEqual([]);
	});

	it('a policy edit that shortens retention shows the re-arm warning and re-renders effectiveAt from the response', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true);
		await fireEvent.click(getByText('Retention policies'));
		await waitFor(() => expect(getByText('Org default')).toBeTruthy());

		await fireEvent.click(getByLabelText('Edit'));
		const durationInput = getByLabelText('Duration (days)') as HTMLInputElement;
		await fireEvent.input(durationInput, { target: { value: '30' } }); // shortens 365 -> 30

		expect(getByText(/shortens retention/i)).toBeTruthy();

		// Save is gated on the impact preview having been fetched.
		await fireEvent.click(getByText('Preview impact'));
		await waitFor(() => expect(getByText(/500 messages across 3 channels/)).toBeTruthy());
		await fireEvent.click(getByText('Save'));

		// The purge-impact ConfirmDestructive gate (typed DESTROY).
		const confirmInput = getByLabelText(/type DESTROY to confirm/i);
		await fireEvent.input(confirmInput, { target: { value: 'DESTROY' } });
		await fireEvent.click(getByText('Confirm & save'));

		await waitFor(() => expect(getByText(/Takes effect on 2026-01-08/)).toBeTruthy());
	});

	it.each([
		null, { code: 'other', exposedChannels: 2 }, { code: 'exposure' },
		...[0, -1, 1.5, '2', Number.MAX_SAFE_INTEGER + 1].map(exposedChannels => ({ code: 'exposure', exposedChannels })),
	])('rejects an unexpected policy deletion conflict %j', async (payload) => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Retention policies'));
		await fireEvent.click(await view.findByLabelText('Delete'));
		fn.mockResolvedValueOnce(jsonRes(payload, 409));
		await fireEvent.click(view.getByText('Delete', { selector: 'button' }));
		expect(await view.findByText(en['errors.generic'])).toBeTruthy();
		expect(view.queryByLabelText(/type DESTROY to confirm/i)).toBeNull();
		expect(view.getByText('Org default')).toBeTruthy();
	});

	it('a DELETE returning 409 exposedChannels opens the typed-DESTROY confirm and retries with ?confirm=DESTROY', async () => {
		const { fn, state } = makeFetchMock({ deleteConflict: true });
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true);
		await fireEvent.click(getByText('Retention policies'));
		await waitFor(() => expect(getByText('Org default')).toBeTruthy());

		await fireEvent.click(getByLabelText('Delete'));
		expect(state.deleteUrls).toEqual([]);
		await fireEvent.click(getByText('Delete', { selector: 'button' }));
		await waitFor(() => expect(getByText(/exposes 2 channels/)).toBeTruthy());

		const confirmInput = getByLabelText(/type DESTROY to confirm/i);
		await fireEvent.input(confirmInput, { target: { value: 'DESTROY' } });
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const fetchRequest = fn.getMockImplementation()!;
		fn.mockImplementationOnce(async (...args) => {
			await pending;
			state.policies = [];
			return fetchRequest(...args);
		});
		await fireEvent.click(getByText('Delete', { selector: 'button' }));
		await fireEvent.keyDown(document, { key: 'Escape' });
		finish();
		await waitFor(() => expect(state.deleteUrls.some((u) => u.includes('confirm=DESTROY'))).toBe(true));
		await waitFor(() => expect(getByText(en['admin.chatCompliance.policy.empty_title'])).toBeTruthy());
	});

	it('the purge confirm says destruction runs nightly until the backlog is cleared, never implying one night', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true);
		await fireEvent.click(getByText('Retention policies'));
		await waitFor(() => expect(getByText('Org default')).toBeTruthy());

		await fireEvent.click(getByLabelText('Edit'));
		await fireEvent.click(getByText('Preview impact'));
		await waitFor(() => expect(getByText(/500 messages across 3 channels/)).toBeTruthy());
		await fireEvent.click(getByText('Save'));

		expect(getByText(/runs nightly \(02:50\) until the backlog is cleared/)).toBeTruthy();
	});
});

describe('hold toggle posts the right body, including the matter on release', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('retires a typed release confirmation when only management access is lost', async () => {
		const { fn, state } = makeFetchMock({ channels: [HELD_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Channels'));
		await fireEvent.click(await view.findByText('general'));
		await fireEvent.click(await view.findByText('Release hold', { selector: 'button' }));
		await fireEvent.input(view.getByLabelText(/type DESTROY to confirm/i), { target: { value: 'DESTROY' } });
		const confirm = view.getAllByText('Release hold', { selector: 'button' }).at(-1)!;
		expect(confirm).toBeEnabled();
		setPerms(false);
		confirm.click();
		await waitFor(() => expect(view.queryByLabelText(/type DESTROY to confirm/i)).toBeNull());
		expect(state.holdCalls).toEqual([]);
		setPerms(true);
		await view.findByText('Release hold', { selector: 'button' });
		expect(view.queryByLabelText(/type DESTROY to confirm/i)).toBeNull();
	});

	it('does not reload the previous channel audit when view access returns', async () => {
		const { fn } = makeFetchMock({ channels: [HELD_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(false);
		await fireEvent.click(view.getByText('Channels'));
		await fireEvent.click(await view.findByText('general'));
		const auditCalls = () => fn.mock.calls.filter(([input]) =>
			/\/chat-channels\/\d+\/audit/.test(input instanceof Request ? input.url : String(input))
		);
		await waitFor(() => expect(auditCalls()).toHaveLength(1));
		jmapSession.set(null);
		await view.findByText(/ask an administrator/i);
		setPerms(false);
		await view.findByText('Channels');
		expect(auditCalls()).toHaveLength(1);
	});

	it('keeps a pending policy read alive when a channel hold release finishes late', async () => {
		const { fn } = makeFetchMock({ channels: [HELD_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Channels'));
		await fireEvent.click(await view.findByText('general'));
		await fireEvent.click(await view.findByText('Release hold', { selector: 'button' }));
		await fireEvent.input(view.getByLabelText(/type DESTROY to confirm/i), { target: { value: 'DESTROY' } });
		let release!: () => void;
		fn.mockImplementationOnce(() => new Promise(resolve => { release = () => resolve(noContent); }));
		await fireEvent.click(view.getAllByText('Release hold', { selector: 'button' }).at(-1)!);
		let finishRead!: () => void;
		fn.mockImplementationOnce(() => new Promise(resolve => { finishRead = () => resolve(jsonRes(POLICIES)); }));
		await fireEvent.click(view.getByText('Retention policies'));
		release();
		await waitFor(() => expect(view.queryByLabelText(/type DESTROY to confirm/i)).toBeNull());
		finishRead();
		expect(await view.findByText('Org default')).toBeTruthy();
	});

	it('release includes the matter (legalHoldReason) in the request body', async () => {
		const { fn, state } = makeFetchMock({ channels: [HELD_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText, getAllByText } = await renderPage(true);
		await fireEvent.click(getByText('Channels'));
		await waitFor(() => expect(getByText('general')).toBeTruthy());

		await fireEvent.click(getByText('general'));
		await waitFor(() => expect(getAllByText('Release hold', { selector: 'button' }).length).toBeGreaterThan(0));

		// First button = the sheet's own "release" action, opening the confirm.
		await fireEvent.click(getAllByText('Release hold', { selector: 'button' })[0]);
		const confirmInput = getByLabelText(/type DESTROY to confirm/i);
		await fireEvent.input(confirmInput, { target: { value: 'DESTROY' } });
		// The ConfirmDestructive dialog's own danger button — the LAST match
		// once the dialog has mounted (it renders after the sheet's controls).
		const buttons = getAllByText('Release hold', { selector: 'button' });
		await fireEvent.click(buttons[buttons.length - 1]);

		await waitFor(() =>
			expect(state.holdCalls.some((c) => c.on === false && c.reason === 'case-42')).toBe(true)
		);
	});
});

describe('Holds tab — case picker + durable case/custodian hold CRUD (A4b Task 9)', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders the case list, active selectable and closed disabled', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText } = await renderPage(true);
		await fireEvent.click(getByText('Holds'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		expect(getByText('Case Beta', { exact: false })).toBeTruthy();
	});

	it('drops participant names and pending confirmations on session replacement', async () => {
		const { fn, state } = makeFetchMock({ caseHolds: [{
			id: 9, caseId: 1, custodianUserId: 2, reason: 'active matter',
			createdBy: 1, createdAt: '2026-01-01T00:00:00Z', channels: 2,
		}] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Holds'));
		await view.findByText(/Bob \(#2\)/);
		await fireEvent.click(view.getByText('Release', { selector: 'button' }));
		expect(view.getByRole('dialog')).toBeInTheDocument();
		state.channels = [];
		setPerms(true);
		await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
		expect(await view.findByText(/: #2$/)).toBeTruthy();
		expect(view.queryByText(/Bob/)).toBeNull();
		expect(state.releasePosts).toEqual([]);
	});

	it('requires a positive exact custodian ID and keeps drafts with their case', async () => {
		const { fn, state } = makeFetchMock({ cases: [...CASES, { id: 3, name: 'Case Gamma', status: 'active' }] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Holds'));
		const custodian = await view.findByLabelText('Custodian user ID');
		const reason = view.getByLabelText('Reason');
		const submit = view.getByText('Place hold', { selector: 'button' });
		await fireEvent.input(reason, { target: { value: 'Case Alpha only' } });
		for (const value of ['0', '-1', '1.5', '1e2', '9007199254740993']) {
			await fireEvent.input(custodian, { target: { value } });
			expect(submit).toBeDisabled();
			await fireEvent.submit(submit.closest('form')!);
		}
		expect(state.holdPosts).toEqual([]);
		await fireEvent.input(custodian, { target: { value: '42' } });
		expect(submit).toBeEnabled();
		await fireEvent.change(view.getByLabelText('Case'), { target: { value: '3' } });
		expect(view.getByLabelText('Reason')).toHaveValue('');
		expect(view.getByLabelText('Custodian user ID')).toHaveValue('');
		expect(view.getByText('Place hold', { selector: 'button' })).toBeDisabled();
	});

	it('does not report a failed channel lookup as an empty result', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Holds'));
		await fireEvent.click(await view.findByLabelText('Channel'));
		fn.mockResolvedValueOnce(jsonRes({}, 500));
		await fireEvent.click(view.getByText('Search', { selector: 'button' }));
		expect(await view.findByRole('alert')).toBeTruthy();
		expect(view.queryByText(en['admin.chatCompliance.channels.empty'])).toBeNull();
		fn.mockResolvedValueOnce(jsonRes([]));
		await fireEvent.click(view.getByText('Search', { selector: 'button' }));
		expect(await view.findByText(en['admin.chatCompliance.channels.empty'])).toBeTruthy();
		expect(view.queryByRole('alert')).toBeNull();
	});

	it('ignores an older holds list after leaving and returning to the same case', async () => {
		const { fn } = makeFetchMock({ cases: [...CASES, { id: 3, name: 'Case Gamma', status: 'active' }] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Holds'));
		await view.findByText(en['admin.chatCompliance.holds.empty']);
		const picker = view.getByLabelText('Case');
		let finish!: () => void;
		fn.mockImplementationOnce(() => new Promise(resolve => {
			finish = () => resolve(jsonRes([], 500));
		}));
		await fireEvent.change(picker, { target: { value: '3' } });
		await fireEvent.change(picker, { target: { value: '1' } });
		await fireEvent.change(picker, { target: { value: '3' } });
		await view.findByText(en['admin.chatCompliance.holds.empty']);
		finish();
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(view.queryByRole('alert')).toBeNull();
		expect(view.getByText(en['admin.chatCompliance.holds.empty'])).toBeTruthy();
	});

	it('submitting a custodian hold twice in one tick posts {caseId, custodianUserId, reason} once', async () => {
		const { fn, state } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true);
		await fireEvent.click(getByText('Holds'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());

		await fireEvent.input(getByLabelText('Custodian user ID'), { target: { value: '42' } });
		await fireEvent.input(getByLabelText('Reason'), { target: { value: 'litigation hold' } });
		const submit = getByText('Place hold', { selector: 'button' });
		submit.click();
		submit.click();
		await waitFor(() => expect(state.holdPosts).toEqual([
			{ caseId: 1, custodianUserId: 42, reason: 'litigation hold' },
		]));
	});

	it('a channel-scoped hold posts {caseId, channelId, reason}', async () => {
		const { fn, state } = makeFetchMock({ channels: [HELD_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true);
		await fireEvent.click(getByText('Holds'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());

		await fireEvent.click(getByLabelText('Channel'));
		await fireEvent.input(getByLabelText('Search by channel or participant'), { target: { value: 'general' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText('general')).toBeTruthy());
		await fireEvent.click(getByText('general'));

		await fireEvent.input(getByLabelText('Reason'), { target: { value: 'matter-9' } });
		await fireEvent.click(getByText('Place hold', { selector: 'button' }));

		await waitFor(() =>
			expect(
				state.holdPosts.some((c) => c.caseId === 1 && c.channelId === HELD_CHANNEL.id && c.reason === 'matter-9')
			).toBe(true)
		);
	});

	it('release posts to …/{id}/release and a released hold row renders its releasedAt', async () => {
		const ACTIVE_HOLD: ChatCaseHold = {
			id: 9,
			caseId: 1,
			custodianUserId: 7,
			reason: 'active matter',
			createdBy: 1,
			createdAt: '2026-01-01T00:00:00Z',
			channels: 2,
		};
		const { fn, state } = makeFetchMock({ caseHolds: [ACTIVE_HOLD] });
		vi.stubGlobal('fetch', fn);
		const { getByText, getAllByText } = await renderPage(true);
		await fireEvent.click(getByText('Holds'));
		await waitFor(() => expect(getByText('active matter')).toBeTruthy());

		await fireEvent.click(getByText('Release', { selector: 'button' }));
		await waitFor(() => expect(getByText('Release hold')).toBeTruthy()); // plain confirm Dialog title
		const releaseButtons = getAllByText('Release', { selector: 'button' });
		await fireEvent.click(releaseButtons[releaseButtons.length - 1]);

		await waitFor(() => expect(state.releasePosts.some((p) => p.id === 9)).toBe(true));
		await waitFor(() =>
			expect(getByText(formatDateTime('2026-01-09T00:00:00Z'))).toBeTruthy()
		);
	});
});

describe('eDiscovery tab — search → reader → export (A4b Task 10)', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders ONLY when chat.ediscovery is granted (D-A SoD split, not implied by compliance_manage)', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { queryByText } = await renderPage(true, false);
		expect(queryByText('eDiscovery')).toBeNull();
	});

	it('returns to Overview when the selected eDiscovery tab loses its grant', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true, true);
		await fireEvent.click(view.getByText('eDiscovery'));
		await view.findByText('Case Alpha');
		setPerms(true);
		await view.findByText(en['admin.chatCompliance.overview.lastPurgeNone']);
		expect(view.queryByText('eDiscovery')).toBeNull();
		expect(view.queryByText('Case Alpha')).toBeNull();
		setPerms(true, true);
		await view.findByText('eDiscovery');
		expect(view.getByText(en['admin.chatCompliance.overview.lastPurgeNone'])).toBeTruthy();
		expect(fn.mock.calls.filter(([input]) =>
			/\/chat-ediscovery\/cases/.test(input instanceof Request ? input.url : String(input))
		)).toHaveLength(1);
	});

	it('shows the tab and case picker when chat.ediscovery is granted', async () => {
		const { fn } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
	});

	it('rejects a malformed filter as a whole and sends all corrected IDs', async () => {
		const { fn, state } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true, true);
		await fireEvent.click(view.getByText('eDiscovery'));
		await view.findByText('Case Alpha');
		await fireEvent.input(view.getByLabelText('Terms'), { target: { value: 'forecast' } });
		const channels = view.getByLabelText(en['admin.chatCompliance.ediscovery.channelIds_label']);
		const author = view.getByLabelText(en['admin.chatCompliance.ediscovery.authorId_label']);
		const search = view.getByText('Search', { selector: 'button' });
		for (const value of ['bad', '20,bad', '20,,10', '9007199254740993']) {
			await fireEvent.input(channels, { target: { value } });
			expect(search).toBeDisabled();
			await fireEvent.submit(search.closest('form')!);
		}
		await fireEvent.input(channels, { target: { value: '20, 10' } });
		await fireEvent.input(author, { target: { value: '1.5' } });
		expect(search).toBeDisabled();
		expect(state.searchPosts).toEqual([]);
		await fireEvent.input(author, { target: { value: '42' } });
		await fireEvent.click(search);
		await waitFor(() => expect(state.searchPosts).toEqual([
			expect.objectContaining({ caseId: 1, terms: 'forecast', channelIds: [20, 10], authorId: 42 }),
		]));
	});

	it('rejects the whole search before an unrequested channel can enter the export', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1, resultCount: 2,
				hits: [{
					messageId: 100, channelId: 20, authorId: 2, createdAt: '2026-01-01T00:00:00Z',
					deleted: false, matchedIn: ['body'], excerpt: 'requested forecast',
				}],
				scheduledHits: [{
					scheduledActionId: 'sa-1', channelId: 10, authorId: 2, status: 'failed',
					fireAt: '2026-01-03T00:00:00Z', excerpt: 'unrequested forecast',
				}],
			},
		});
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true, true);
		await fireEvent.click(view.getByText('eDiscovery'));
		await view.findByText('Case Alpha');
		await fireEvent.input(view.getByLabelText('Terms'), { target: { value: 'forecast' } });
		await fireEvent.input(view.getByLabelText(en['admin.chatCompliance.ediscovery.channelIds_label']), { target: { value: '20' } });
		await fireEvent.click(view.getByText('Search', { selector: 'button' }));
		expect(await view.findByRole('alert')).toBeTruthy();
		expect(view.queryByText(/requested forecast/)).toBeNull();
		expect(view.queryByText('Export', { selector: 'button' })).toBeNull();
	});

	it.each([[10, 20], [20, 10]])('rejects reader channel %i and message channel %i for a channel 20 hit', async (channelId, messageChannel) => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1, resultCount: 1, scheduledHits: [],
				hits: [{
					messageId: 100, channelId: 20, authorId: 2, createdAt: '2026-01-01T00:00:00Z',
					deleted: false, matchedIn: ['body'], excerpt: 'selected forecast',
				}],
			},
			readerResult: {
				channelId, lastPurgedSeq: 0, purgeActs: [], scheduledRows: [],
				messages: [{
					messageId: 100, channelId: messageChannel, authorId: 2, seq: 5, createdAt: '2026-01-01T00:00:00Z',
					msgType: 'text', body: 'other channel body', revisions: [], reactions: [], attachments: [], poll: null,
				}],
			},
		});
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true, true);
		await fireEvent.click(view.getByText('eDiscovery'));
		await view.findByText('Case Alpha');
		await fireEvent.input(view.getByLabelText('Terms'), { target: { value: 'forecast' } });
		await fireEvent.click(view.getByText('Search', { selector: 'button' }));
		await fireEvent.click(await view.findByText('selected forecast'));
		expect(await view.findByRole('alert')).toBeTruthy();
		expect(view.queryByText('other channel body')).toBeNull();
	});

	it('search posts the named fields {caseId, terms, ...}', async () => {
		const { fn, state } = makeFetchMock();
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());

		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'forecast' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));

		await waitFor(() =>
			expect(state.searchPosts.some((p) => p.caseId === 1 && p.terms === 'forecast')).toBe(true)
		);
	});

	it('a deleted/revision-matched hit renders its badges and a scheduled hit renders its status', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 5,
				hits: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: true,
						matchedIn: ['body'],
						excerpt: 'shred the memo',
					},
					{
						messageId: 101,
						channelId: 20,
						authorId: 3,
						createdAt: '2026-01-02T00:00:00Z',
						deleted: false,
						matchedIn: ['revision'],
						excerpt: 'insider price target',
					},
				],
				scheduledHits: [
					{
						scheduledActionId: 'sa-1',
						channelId: 20,
						authorId: 4,
						status: 'failed',
						fireAt: '2026-01-03T00:00:00Z',
						excerpt: 'delayed bombshell',
					},
				],
				resultCount: 3,
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));

		await waitFor(() => expect(getByText(/shred the memo/)).toBeTruthy());
		expect(getByText('Deleted')).toBeTruthy();
		expect(getByText('Revision')).toBeTruthy();
		expect(getByText(/delayed bombshell/)).toBeTruthy();
		expect(getByText(/Scheduled \(Failed\)/)).toBeTruthy();
	});

	it('keeps the latest hit in the same channel and retires its reader and export on query edits', async () => {
		const { fn, state } = makeFetchMock({
			searchResult: {
				searchId: 1,
				hits: [
					{
						messageId: 101,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-02T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'annual forecast',
					},
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'quarterly forecast',
					},
				],
				scheduledHits: [],
				resultCount: 2,
			},
			readerResult: {
				channelId: 20,
				lastPurgedSeq: 0,
				purgeActs: [],
				scheduledRows: [],
				messages: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						seq: 5,
						createdAt: '2026-01-01T00:00:00Z',
						msgType: 'text',
						body: 'quarterly forecast body',
						revisions: [],
						reactions: [],
						attachments: [],
						poll: null,
					},
				],
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'forecast' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText(/quarterly forecast/)).toBeTruthy());

		let finish!: () => void;
		fn.mockImplementationOnce(() => new Promise(resolve => {
			finish = () => resolve(jsonRes({}, 500));
		}));
		await fireEvent.click(getByText('annual forecast'));
		await fireEvent.click(getByText(/quarterly forecast$/));
		await waitFor(() => expect(state.readerCalls.length).toBeGreaterThan(0));
		await waitFor(() => expect(getByText('quarterly forecast body')).toBeTruthy());
		finish();
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(getByText('quarterly forecast body')).toBeTruthy();
		expect(getByText('Export', { selector: 'button' })).toBeEnabled();
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'another search' } });
		expect(document.body).not.toHaveTextContent('quarterly forecast');
		expect(document.body).not.toHaveTextContent(en['admin.chatCompliance.ediscovery.export']);
	});

	it('a reader response with purgeActs renders the record-floor banner verbatim from i18n', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1,
				hits: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'hit',
					},
				],
				scheduledHits: [],
				resultCount: 1,
			},
			readerResult: {
				channelId: 20,
				lastPurgedSeq: 7,
				purgeActs: [{ actId: 1, idFrom: 1, idTo: 3, purgedCount: 3 }],
				scheduledRows: [],
				messages: [],
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText('hit', { exact: false })).toBeTruthy());

		await fireEvent.click(getByText('hit', { exact: false }));
		await waitFor(() =>
			expect(getByText(en['admin.chatCompliance.ediscovery.recordFloorDisclaimer'])).toBeTruthy()
		);
	});

	// m2: the export control is an M1 Button (the ChannelComplianceSheet
	// downloadEvidence / chatChannelAuditCsvUrl genre — a plain window.open on
	// a cookie-authed same-origin URL), not an <a download> anymore.
	it('the export URL opened via window.open carries includeAttachments=1 only once the checkbox is toggled', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1,
				hits: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'hit',
					},
				],
				scheduledHits: [],
				resultCount: 1,
			},
		});
		vi.stubGlobal('fetch', fn);
		const openSpy = vi.spyOn(window, 'open').mockImplementation(() => null);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText('hit', { exact: false })).toBeTruthy());

		await fireEvent.click(getByText('Export', { selector: 'button' }));
		await waitFor(() => expect(openSpy).toHaveBeenCalledTimes(1));
		expect(openSpy.mock.calls[0][0]).not.toContain('includeAttachments=1');
		expect(openSpy.mock.calls[0][0]).toContain('caseId=1');
		expect(openSpy.mock.calls[0][0]).toContain('channels=20');

		await fireEvent.click(getByLabelText('Include attachments'));
		await fireEvent.click(getByText('Export', { selector: 'button' }));
		await waitFor(() => expect(openSpy).toHaveBeenCalledTimes(2));
		expect(openSpy.mock.calls[1][0]).toContain('includeAttachments=1');

		openSpy.mockRestore();
	});

	// C1: nothing reset selectedCaseId — a stale Case-A hit list + export
	// channel selection survived into Case B (cross-case export
	// contamination).
	it('C1 — switching cases clears the hit list, reader, and export selection', async () => {
		const CASE_B: ChatEDiscoveryCase = { id: 3, name: 'Case Gamma', status: 'active' };
		const { fn } = makeFetchMock({
			cases: [...CASES, CASE_B],
			searchResult: {
				searchId: 1,
				hits: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'case-a-only hit',
					},
				],
				scheduledHits: [],
				resultCount: 1,
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText, queryByText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText(/case-a-only hit/)).toBeTruthy());

		// Switch to Case Gamma — the Case Alpha hit must not survive.
		await fireEvent.change(getByLabelText('Case'), { target: { value: String(CASE_B.id) } });
		await waitFor(() => expect(queryByText(/case-a-only hit/)).toBeNull());
		// The export section (keyed off hits/reader) must be gone too — no
		// stale channel 20 selection to leak into a Case Gamma export.
		expect(queryByText('Export', { selector: 'button' })).toBeNull();
	});

	// C2 + I9: a hit click must land the reader ON that hit (anchored via
	// beforeId = messageId + 1), not just open the channel's latest window,
	// and highlight the anchor row.
	it('C2 — clicking a hit opens the reader anchored past that hit and highlights it', async () => {
		const HIT: ChatEDiscoveryHit = {
			messageId: 100,
			channelId: 20,
			authorId: 2,
			createdAt: '2026-01-01T00:00:00Z',
			deleted: false,
			matchedIn: ['body'],
			excerpt: 'anchor me',
		};
		const { fn, state } = makeFetchMock({
			searchResult: { searchId: 1, hits: [HIT], scheduledHits: [], resultCount: 1 },
			readerResult: {
				channelId: 20,
				lastPurgedSeq: 0,
				purgeActs: [],
				scheduledRows: [],
				messages: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						seq: 5,
						createdAt: '2026-01-01T00:00:00Z',
						msgType: 'text',
						body: 'anchored message body',
						revisions: [],
						reactions: [],
						attachments: [],
						poll: null,
					},
				],
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText, container } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));
		await waitFor(() => expect(getByText(/anchor me/)).toBeTruthy());

		await fireEvent.click(getByText(/anchor me$/));
		await waitFor(() => expect(state.readerCalls.length).toBeGreaterThan(0));
		// beforeId = messageId + 1 (101) — lands the reader page ON the hit,
		// not just the channel's unqualified latest window.
		expect(state.readerCalls[0]).toContain('beforeId=101');

		await waitFor(() => expect(getByText('anchored message body')).toBeTruthy());
		const hitRow = container.querySelector('.edp-message--hit');
		expect(hitRow).toBeTruthy();
		expect(hitRow?.textContent).toContain('anchored message body');
	});

	// I4: the zero-hit state has its own copy, not the reused channels.empty.
	it('I4 — a search with zero hits shows the noHits copy, not channels.empty', async () => {
		const { fn } = makeFetchMock({
			searchResult: { searchId: 1, hits: [], scheduledHits: [], resultCount: 0 },
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText, queryByText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'nothing' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));

		await waitFor(() => expect(getByText(en['admin.chatCompliance.ediscovery.noHits'])).toBeTruthy());
		expect(queryByText(en['admin.chatCompliance.channels.empty'])).toBeNull();
	});

	// I8: the raw scheduled_actions.status enum is mapped through copy.
	it('I8 — a scheduled hit renders its status through the mapped copy, not the raw enum', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1,
				hits: [],
				scheduledHits: [
					{
						scheduledActionId: 'sa-1',
						channelId: 20,
						authorId: 4,
						status: 'failed',
						fireAt: '2026-01-03T00:00:00Z',
						excerpt: 'delayed bombshell',
					},
				],
				resultCount: 1,
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));

		await waitFor(() => expect(getByText(/Scheduled \(Failed\)/)).toBeTruthy());
	});

	// m1: a page shorter than the server's page-size default means there is
	// no next page — the Load-more button hides and an end-of-results line
	// takes its place, instead of an always-on button that 404s past the end.
	it('m1 — a short hit page hides Load more and shows the end-of-results line', async () => {
		const { fn } = makeFetchMock({
			searchResult: {
				searchId: 1,
				hits: [
					{
						messageId: 100,
						channelId: 20,
						authorId: 2,
						createdAt: '2026-01-01T00:00:00Z',
						deleted: false,
						matchedIn: ['body'],
						excerpt: 'only one hit',
					},
				],
				scheduledHits: [],
				resultCount: 1,
			},
		});
		vi.stubGlobal('fetch', fn);
		const { getByText, getByLabelText, queryByText } = await renderPage(true, true);
		await fireEvent.click(getByText('eDiscovery'));
		await waitFor(() => expect(getByText('Case Alpha')).toBeTruthy());
		await fireEvent.input(getByLabelText('Terms'), { target: { value: 'x' } });
		await fireEvent.click(getByText('Search', { selector: 'button' }));

		await waitFor(() => expect(getByText(/only one hit/)).toBeTruthy());
		expect(queryByText(en['admin.chatCompliance.ediscovery.loadMore'])).toBeNull();
		expect(getByText(en['admin.chatCompliance.ediscovery.endOfResults'])).toBeTruthy();
	});
});

describe('ConfirmDestructive', () => {
	it('keeps the button disabled until the name is typed', async () => {
		const onConfirm = vi.fn();
		const { getByLabelText, getByText } = render(ConfirmDestructive, {
			props: {
				open: true,
				title: 'Destroy it',
				message: 'This destroys 5 things.',
				confirmWord: 'my-channel',
				confirmLabel: 'Destroy',
				onConfirm,
				onCancel: () => {},
			},
		});
		const confirmBtn = getByText('Destroy', { selector: 'button' }) as HTMLButtonElement;
		expect(confirmBtn.disabled).toBe(true);

		await fireEvent.input(getByLabelText(/type my-channel to confirm/i), { target: { value: 'wrong' } });
		expect(confirmBtn.disabled).toBe(true);

		await fireEvent.input(getByLabelText(/type my-channel to confirm/i), { target: { value: 'my-channel' } });
		expect(confirmBtn.disabled).toBe(false);

		await fireEvent.click(confirmBtn);
		expect(onConfirm).toHaveBeenCalled();
	});
});

describe('computeChatVerdict — the three verdict outcomes, no fourth ⚠ state', () => {
	const base: ChatAuditVerifyResult = {
		channelId: 1,
		checked: 10,
		fromId: 1,
		toId: 10,
		chainValid: true,
		firstInvalid: null,
		verifiedAt: '2026-01-01T00:00:00Z',
		keyVersion: 'v3',
		truncationDetected: false,
	};

	it('PASS — clean chain, no anchor problems, reconciled-from-purge is a neutral sub-line', () => {
		const result: ChatAuditVerifyResult = {
			...base,
			anchors: [{ anchorId: 1, idFrom: 1, idTo: 10, valid: true, reconciledFromPurge: 3, revisionsUnchained: 0 }],
		};
		const v = computeChatVerdict(result);
		expect(v.kind).toBe('pass');
	});

	it('CHAIN BROKEN — a mid-chain break', () => {
		const result: ChatAuditVerifyResult = { ...base, chainValid: false, firstInvalid: 5 };
		const v = computeChatVerdict(result);
		expect(v.kind).toBe('broken');
		expect(v.truncated).toBe(false);
	});

	it('CHAIN BROKEN / TRUNCATED — a tail-truncated chain (FIX 1), never a fourth state', () => {
		const result: ChatAuditVerifyResult = {
			...base,
			truncationDetected: true,
			liveHead: { id: 5, checksum: 'a' },
			notarizedHead: { id: 10, checksum: 'b' },
		};
		const v = computeChatVerdict(result);
		expect(v.kind).toBe('broken');
		expect(v.truncated).toBe(true);
	});

	it('RECORD ALTERED — chain intact but an anchor does not reconcile', () => {
		const result: ChatAuditVerifyResult = {
			...base,
			anchors: [{ anchorId: 1, idFrom: 1, idTo: 10, valid: false, reconciledFromPurge: 0, revisionsUnchained: 0 }],
		};
		const v = computeChatVerdict(result);
		expect(v.kind).toBe('altered');
	});

	it('RECORD ALTERED — chain intact but a revision rides no chained edit', () => {
		const result: ChatAuditVerifyResult = {
			...base,
			anchors: [{ anchorId: 1, idFrom: 1, idTo: 10, valid: true, reconciledFromPurge: 0, revisionsUnchained: 3 }],
		};
		const v = computeChatVerdict(result);
		expect(v.kind).toBe('altered');
	});
});

describe('the verdict card renders all three outcomes end to end', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => vi.unstubAllGlobals());

	async function openSheetAndVerify(verifyResult: ChatAuditVerifyResult) {
		const { fn } = makeFetchMock({ channels: [HELD_CHANNEL], verifyResult });
		vi.stubGlobal('fetch', fn);
		const { getByText } = await renderPage(true);
		await fireEvent.click(getByText('Channels'));
		await waitFor(() => expect(getByText('general')).toBeTruthy());
		await fireEvent.click(getByText('general'));
		await waitFor(() => expect(getByText('Verify chain')).toBeTruthy());
		await fireEvent.click(getByText('Verify chain'));
		return getByText;
	}

	const base: ChatAuditVerifyResult = {
		channelId: 20,
		checked: 4,
		fromId: 1,
		toId: 4,
		chainValid: true,
		firstInvalid: null,
		verifiedAt: '2026-01-01T00:00:00Z',
		keyVersion: 'v3',
		truncationDetected: false,
		anchors: [],
	};

	it.each(['Alice ↔ Bob', 'general'])('ignores a closed sheet’s late verification after opening %s', async (nextChannel) => {
		const { fn } = makeFetchMock({ channels: [HELD_CHANNEL, DM_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Channels'));
		await fireEvent.click(await view.findByText('general'));
		const verify = await view.findByText('Verify chain');
		let finish!: () => void;
		fn.mockImplementationOnce(() => new Promise(resolve => {
			finish = () => resolve(jsonRes(base));
		}));
		verify.click();
		verify.click();
		await waitFor(() => expect(fn.mock.calls.filter(([input]) =>
			/\/audit\/verify/.test(input instanceof Request ? input.url : String(input))
		)).toHaveLength(1));
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
		await fireEvent.click(view.getByText(nextChannel));
		await view.findByText('Verify chain');
		await waitFor(() => expect(fn.mock.calls.filter(([input]) =>
			/\/chat-channels\/\d+\/audit(?:\?|$)/.test(input instanceof Request ? input.url : String(input))
		)).toHaveLength(2));
		finish();
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(view.queryByText(/PASS/)).toBeNull();
		expect(view.queryByRole('alert')).toBeNull();
	});

	it('withdraws PASS when a retry returns a different channel', async () => {
		const { fn, state } = makeFetchMock({ channels: [HELD_CHANNEL], verifyResult: base });
		vi.stubGlobal('fetch', fn);
		const view = await renderPage(true);
		await fireEvent.click(view.getByText('Channels'));
		await fireEvent.click(await view.findByText('general'));
		await fireEvent.click(await view.findByText('Verify chain'));
		await view.findByText(/PASS/);
		state.verifyResult = { ...base, channelId: DM_CHANNEL.id };
		await fireEvent.click(view.getByText('Verify chain'));
		expect(await view.findByRole('alert')).toBeTruthy();
		expect(view.queryByText(/PASS/)).toBeNull();
	});

	it('PASS renders ✓ PASS and the reconciled neutral sub-line', async () => {
		const getByText = await openSheetAndVerify({
			...base,
			anchors: [{ anchorId: 1, idFrom: 1, idTo: 4, valid: true, reconciledFromPurge: 2, revisionsUnchained: 0 }],
		});
		await waitFor(() => expect(getByText(/PASS/)).toBeTruthy());
		expect(getByText(/reconciled from the purge record/)).toBeTruthy();
	});

	it('CHAIN BROKEN / TRUNCATED renders the live/notarized head ids', async () => {
		const getByText = await openSheetAndVerify({
			...base,
			truncationDetected: true,
			liveHead: { id: 900, checksum: 'x' },
			notarizedHead: { id: 1284, checksum: 'y' },
			anchors: undefined,
		});
		await waitFor(() => expect(getByText(/TRUNCATED/)).toBeTruthy());
		expect(getByText(/#900/)).toBeTruthy();
		expect(getByText(/#1284/)).toBeTruthy();
	});

	it('RECORD ALTERED renders the non-reconciling anchor', async () => {
		const getByText = await openSheetAndVerify({
			...base,
			anchors: [{ anchorId: 91, idFrom: 1, idTo: 640, valid: false, reconciledFromPurge: 0, revisionsUnchained: 0 }],
		});
		await waitFor(() => expect(getByText(/RECORD ALTERED/)).toBeTruthy());
		expect(getByText(/anchor #91/)).toBeTruthy();
	});

	it('there is no ⚠ warning glyph anywhere in the verdict card', async () => {
		const getByText = await openSheetAndVerify({
			...base,
			anchors: [{ anchorId: 1, idFrom: 1, idTo: 4, valid: true, reconciledFromPurge: 2, revisionsUnchained: 0 }],
		});
		await waitFor(() => expect(getByText(/PASS/)).toBeTruthy());
		expect(document.body.textContent).not.toContain('⚠');
	});
});

describe('a shortening per-channel retention override opens ConfirmDestructive; a lengthening one does not', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('shortening (below effectiveRetentionDays) requires the typed confirm', async () => {
		const { fn } = makeFetchMock({ channels: [DM_CHANNEL] }); // effectiveRetentionDays: 90
		vi.stubGlobal('fetch', fn);
		const { getByText, getAllByLabelText, queryByText } = await renderPage(true);
		await fireEvent.click(getByText('Channels'));
		await waitFor(() => expect(getByText('Alice ↔ Bob')).toBeTruthy());
		await fireEvent.click(getByText('Alice ↔ Bob'));
		await waitFor(() => expect(getAllByLabelText('Retention override (days)').length).toBeGreaterThan(0));

		const input = getAllByLabelText('Retention override (days)')[0] as HTMLInputElement;
		await fireEvent.input(input, { target: { value: '10' } }); // 10 < 90 -> shortening
		await fireEvent.click(getByText('Save override'));

		await waitFor(() => expect(queryByText(/no grace on a per-channel override/)).toBeTruthy());
	});

	it('saves a longer override directly and requires confirmation to shorten it again', async () => {
		const { fn, state } = makeFetchMock({ channels: [DM_CHANNEL] });
		vi.stubGlobal('fetch', fn);
		const { getByText, getAllByLabelText, queryByText } = await renderPage(true);
		await fireEvent.click(getByText('Channels'));
		await waitFor(() => expect(getByText('Alice ↔ Bob')).toBeTruthy());
		await fireEvent.click(getByText('Alice ↔ Bob'));
		await waitFor(() => expect(getAllByLabelText('Retention override (days)').length).toBeGreaterThan(0));

		const input = getAllByLabelText('Retention override (days)')[0] as HTMLInputElement;
		await fireEvent.input(input, { target: { value: '200' } }); // 200 > 90 -> lengthening
		state.channels = [{ ...DM_CHANNEL, retentionDays: 200, effectiveRetentionDays: 200 }];
		await fireEvent.click(getByText('Save override'));

		// No confirm dialog copy should appear.
		expect(queryByText(/no grace on a per-channel override/)).toBeNull();
		await waitFor(() => expect(queryByText('Save override')).toBeNull());
		await waitFor(() => expect(getByText('Alice ↔ Bob')).toBeTruthy());
		await fireEvent.click(getByText('Alice ↔ Bob'));
		const reopened = getAllByLabelText('Retention override (days)')[0] as HTMLInputElement;
		expect(reopened.value).toBe('200');
		await fireEvent.input(reopened, { target: { value: '120' } });
		await fireEvent.click(getByText('Save override'));
		await waitFor(() => expect(queryByText(/no grace on a per-channel override/)).toBeTruthy());
		expect(fn.mock.calls.filter(([input]) =>
			/\/chat-channels\/10\/retention/.test(input instanceof Request ? input.url : String(input))
		)).toHaveLength(1);
	});
});

describe('pure helpers', () => {
	it('channelDisplayName falls back to participants for a nameless DM', () => {
		expect(channelDisplayName(DM_CHANNEL)).toBe('Alice ↔ Bob');
	});

	it('retentionLabel uses the destroy-ceiling copy for a regular channel', () => {
		expect(retentionLabel(DM_CHANNEL)).toContain('Permanently delete');
	});

	it('retentionLabel uses the WORM-floor copy for a gxp channel', () => {
		expect(retentionLabel({ classification: 'gxp', effectiveRetentionDays: 3650 })).toContain('cannot be edited or deleted');
	});
});

describe('unavailable 404/503 handling', () => {
	beforeEach(() => {
		resetStores();
	});
	afterEach(() => {
		setLocale('en');
		vi.unstubAllGlobals();
	});

	it('renders Feature-OFF on 404 and Service-Unavailable on 503 with Retry (EN & ZH)', async () => {
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = input instanceof Request ? input.url : String(input);
			if (url.includes('/admin/chat-compliance/overview')) {
				return new Response(JSON.stringify({ detail: 'not found' }), {
					status: 404,
					headers: { 'content-type': 'application/problem+json', 'x-request-id': 'req-cc-404' }
				});
			}
			return jsonRes({});
		}));

		const { getByText, queryByText, unmount } = await renderPage(true);
		await waitFor(() => expect(getByText('Feature disabled')).toBeTruthy());
		expect(queryByText(/^not found$/i)).toBeNull();
		expect(queryByText(/Request failed \(404\)/)).toBeNull();
		unmount();

		setLocale('zh');
		let failOnce = true;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = input instanceof Request ? input.url : String(input);
			if (url.includes('/admin/chat-compliance/overview')) {
				if (failOnce) {
					failOnce = false;
					return new Response(JSON.stringify({ detail: 'unavailable' }), {
						status: 503,
						headers: { 'content-type': 'application/problem+json', 'x-request-id': 'req-cc-503' }
					});
				}
				return jsonRes({
					channelsUnderHold: [],
					gxpChannels: [],
					channelsWithOverrides: [],
					lastPurgeRun: null,
					nextRunAt: '2026-01-08T02:50:00Z',
				});
			}
			return jsonRes({});
		}));
		const zhRes = await renderPage(true);
		await waitFor(() => expect(zhRes.getByText('服务暂时不可用')).toBeTruthy());
		expect(zhRes.getByText('req-cc-503')).toBeTruthy();
		await fireEvent.click(zhRes.getByRole('button', { name: '重试' }));
		await waitFor(() => expect(zhRes.getByText(/尚未运行过清除任务/)).toBeTruthy());
	});
});
