import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, t } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import type { JmapResponse } from '$lib/types/jmap';
import ResourcesPage from './+page.svelte';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	type Account = { userId: number; accountType?: 'member' | 'guest' };
	type Discovery = Pick<import('$lib/types/jmap').JmapSession, 'primaryAccounts' | 'accounts' | 'effectiveCapabilities'>;
	return {
		user: writable<Account | null>(null),
		authenticated: writable(true),
		authInitializing: writable(false),
		impersonating: writable(false),
		authGeneration: writable(0),
		discoveryRevision: writable(0),
		jmapSession: writable<Discovery | null>(null),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['calendar'] }),
		jmapCall: vi.fn<typeof import('$lib/jmap/client').jmapCall>()
	};
});

vi.mock('$lib/stores/auth', () => mocks);
vi.mock('$lib/stores/session', () => mocks);
vi.mock('$lib/jmap/client', () => ({ jmapCall: mocks.jmapCall }));

const calendar = 'urn:ietf:params:jmap:calendars';
const account = { name: 'Personal', isPersonal: true, accountCapabilities: { [calendar]: {} } };
const discovery = {
	primaryAccounts: { [calendar]: '42' },
	accounts: { '42': account },
	effectiveCapabilities: { apps: { calendar: true }, features: {} }
};
const room = {
	id: '10', name: 'Cedar', resourceType: 'room', capacity: 8, bookingPolicy: 'manual',
	email: 'cedar@example.test'
};
const device = { id: '11', name: 'Projector', resourceType: 'equipment', capacity: null, bookingPolicy: 'auto-accept' };

function reply(list: unknown[], accountId = '42'): JmapResponse {
	return { methodResponses: [['CalendarEvent/resourceList', { accountId, list }, '0']] };
}

function withInheritedEntry(values: readonly unknown[], index: number): unknown[] {
	const sparse = values.slice();
	Reflect.deleteProperty(sparse, index);
	Object.setPrototypeOf(sparse, values);
	return sparse;
}

beforeEach(() => {
	mocks.user.set({ userId: 1, accountType: 'member' });
	mocks.authenticated.set(true);
	mocks.authInitializing.set(false);
	mocks.impersonating.set(false);
	mocks.sessionResolved.set(true);
	mocks.isGuestSession.set(false);
	mocks.effectiveCaps.set({ enabledApps: ['calendar'] });
	mocks.jmapSession.set(discovery);
	mocks.authGeneration.set(0);
	mocks.discoveryRevision.set(0);
	mocks.jmapCall.mockReset().mockImplementation(async () => {
		t('common.loading');
		return reply([room, device]);
	});
});

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('/calendar/resources', () => {
	it('does not start a read for an already ended login', () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		render(ResourcesPage);
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('aborts an in-flight read on login rotation and never offers retry for its failure', async () => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockReturnValueOnce(pending.promise);
		render(ResourcesPage);
		const [, , signal, current] = mocks.jmapCall.mock.calls[0];
		login.rotateLoginActivity()(1);
		expect(signal?.aborted).toBe(true);
		expect(current?.()).toBe(false);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		pending.reject(new Error('retired request'));
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledOnce();
	});

	it('withdraws a rendered directory when only the login signal changes', async () => {
		render(ResourcesPage);
		await screen.findByRole('region', { name: 'Cedar' });
		screen.getByRole('link').focus();
		login.rotateLoginActivity()(2);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledOnce();
	});

	it('does not let an already queued retry borrow the next login', async () => {
		mocks.jmapCall.mockRejectedValueOnce(new Error('unavailable'));
		render(ResourcesPage);
		const retry = await screen.findByRole('button', { name: 'Retry' });
		retry.click();
		login.rotateLoginActivity()(3);
		await tick();
		expect(mocks.jmapCall).toHaveBeenCalledOnce();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['identity', () => mocks.user.set({ userId: 2, accountType: 'member' })],
		['auth', () => mocks.authGeneration.set(1)],
		['discovery', () => mocks.discoveryRevision.set(1)]
	] as const)('remounts the directory for the same room ID after %s replacement', async (_, replace) => {
		render(ResourcesPage);
		const card = await screen.findByRole('region', { name: 'Cedar' });
		const back = screen.getByRole('link');
		back.focus();
		const finishOldLogin = login.rotateLoginActivity();
		replace();
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
		finishOldLogin(3);
		expect(await screen.findByRole('region', { name: 'Cedar' })).not.toBe(card);
		expect(screen.getByRole('link')).not.toBe(back);
		expect(mocks.jmapCall).toHaveBeenCalledTimes(2);
	});

	it('strips direction controls and trims the displayed and accessible resource name', async () => {
		mocks.jmapCall.mockResolvedValueOnce(reply([{ ...room, name: '\u202e  غرفة \u2066A\u2069  \u202c' }]));
		render(ResourcesPage);
		const region = await screen.findByRole('region', { name: 'غرفة A' });
		expect(region).toHaveAttribute('aria-label', 'غرفة A');
		expect(within(region).getByRole('heading').textContent).toBe('غرفة A');
	});

	it('preserves paired surrogates in a resource name', async () => {
		const name = 'Room \u{20000}';
		mocks.jmapCall.mockResolvedValueOnce(reply([{ ...room, name }]));
		render(ResourcesPage);
		expect(await screen.findByRole('region', { name })).toBeVisible();
	});

	it('preserves a braille blank between visible braille characters', async () => {
		const name = '\u2801\u2800\u2803';
		mocks.jmapCall.mockResolvedValueOnce(reply([{ ...room, name }]));
		render(ResourcesPage);
		expect(await screen.findByRole('region', { name })).toBeVisible();
	});

	it('waits for discovery and removes the directory immediately on revocation', async () => {
		mocks.sessionResolved.set(false);
		const { container } = render(ResourcesPage);
		const heading = screen.getByRole('heading', { level: 1, name: 'Calendar resources' });
		expect(heading).toHaveClass('sr-only');
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		mocks.sessionResolved.set(true);
		expect(await screen.findByRole('region', { name: 'Cedar' })).toBeVisible();
		const outside = container.appendChild(document.createElement('button'));
		outside.focus();
		mocks.effectiveCaps.set({ enabledApps: [] });
		await tick();
		expect(outside).toHaveFocus();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledTimes(1);
	});

	it('waits for authentication even when discovery is already available', async () => {
		mocks.authInitializing.set(true);
		render(ResourcesPage);
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		mocks.authInitializing.set(false);
		expect(await screen.findByRole('region', { name: 'Cedar' })).toBeVisible();
		expect(mocks.jmapCall).toHaveBeenCalledOnce();
	});

	it.each([
		['sign-out before user teardown', () => mocks.authenticated.set(false)],
		['reauthentication', () => mocks.authInitializing.set(true)],
		['impersonation', () => mocks.impersonating.set(true)],
		['array-shaped discovery', () => mocks.jmapSession.set(Object.assign([], discovery))],
		['calendar revocation in discovery', () => mocks.jmapSession.set({
			...discovery, effectiveCapabilities: { apps: { calendar: false }, features: {} }
		})]
	] as const)('retires a pending read on %s while the enabled-app list is unchanged', async (_, change) => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockReturnValueOnce(pending.promise);
		render(ResourcesPage);
		const [, , signal, current] = mocks.jmapCall.mock.calls[0];
		change();
		await tick();
		expect(signal?.aborted).toBe(true);
		expect(current?.()).toBe(false);
		pending.resolve(reply([room]));
		await pending.promise;
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledOnce();
	});

	it('does not read the directory with an inherited member type', () => {
		mocks.user.set(Object.assign(Object.create({ accountType: 'member' }), { userId: 1 }));
		render(ResourcesPage);
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
	});

	it('does not read the directory when an array carries its own valid discovery fields', () => {
		mocks.jmapSession.set(Object.assign([], discovery));
		render(ResourcesPage);
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('link')).toBeNull();
	});

	it.each(['primaryAccounts', 'accounts', 'effectiveCapabilities'] as const)('does not read the directory with inherited %s', field => {
		const { [field]: inherited, ...own } = discovery;
		mocks.jmapSession.set(Object.assign(Object.create({ [field]: inherited }), own));
		render(ResourcesPage);
		expect(mocks.jmapCall).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('link')).toBeNull();
	});

	it.each([
		['invalid guest flag', { isGuest: null }],
		['missing capabilities', { effectiveCapabilities: undefined }],
		['inherited apps', { effectiveCapabilities: Object.create(discovery.effectiveCapabilities) }],
		['inherited calendar app', { effectiveCapabilities: { apps: Object.create({ calendar: true }) } }],
		['non-boolean calendar app', { effectiveCapabilities: { apps: { calendar: 'true' } } }],
		['inherited primary', { primaryAccounts: Object.create(discovery.primaryAccounts) }],
		['inherited account', { accounts: Object.create(discovery.accounts) }],
		['array of accounts', { primaryAccounts: { [calendar]: '1' }, accounts: [null, account] }],
		['inherited account fields', { accounts: { '42': Object.create(account) } }],
		['null grant', { accounts: { '42': { ...account, accountCapabilities: { [calendar]: null } } } }],
		['array grant', { accounts: { '42': { ...account, accountCapabilities: { [calendar]: [] } } } }],
		['boolean grant', { accounts: { '42': { ...account, accountCapabilities: { [calendar]: true } } } }]
	] as const)('denies malformed discovery before reading the directory (%s)', (_, invalid) => {
		mocks.jmapSession.set({ ...discovery, ...invalid } as unknown as typeof discovery);
		render(ResourcesPage);
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).not.toHaveBeenCalled();
	});

	it.each(['signed out', 'unknown account type', 'guest account', 'guest session', 'calendar off', 'missing account', 'delegated', 'no grant'])(
		'does not request or display resources for %s', mode => {
			if (mode === 'signed out') mocks.user.set(null);
			if (mode === 'unknown account type') mocks.user.set({ userId: 1 });
			if (mode === 'guest account') mocks.user.set({ userId: 2, accountType: 'guest' });
			if (mode === 'guest session') mocks.isGuestSession.set(true);
			if (mode === 'calendar off') mocks.effectiveCaps.set({ enabledApps: [] });
			if (mode === 'missing account') mocks.jmapSession.set(null);
			if (mode === 'delegated' || mode === 'no grant') {
				const restricted = mode === 'delegated' ? { isPersonal: false } : { accountCapabilities: {} };
				mocks.jmapSession.set({ ...discovery, accounts: { '42': { ...account, ...restricted } } });
			}
			render(ResourcesPage);
			expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
			expect(screen.queryByRole('region')).toBeNull();
			expect(mocks.jmapCall).not.toHaveBeenCalled();
		}
	);

	it('previews only directory fields, with no invented availability, booking controls or writes', async () => {
		mocks.jmapCall.mockResolvedValueOnce(reply([{ ...room, slots: [{ id: 'unverified' }] }, device]));
		render(ResourcesPage);
		const card = within(await screen.findByRole('region', { name: 'Cedar' }));
		expect(card.getByRole('heading', { level: 2 })).toHaveTextContent('Cedar');
		expect(card.getByText('Delegate approval')).toBeVisible();
		expect(card.getByText('Capacity 8')).toBeVisible();
		expect(card.getByText('Working hours Unknown (Time zone unknown)')).toBeVisible();
		expect(card.getByRole('status')).toHaveTextContent('No time slots found.');
		expect(within(screen.getByRole('region', { name: 'Projector' })).getByText('Equipment')).toBeVisible();
		expect(screen.getByText(/Preview only.*live availability.*book resources/)).toHaveAttribute('role', 'status');
		expect(screen.getByRole('link', { name: 'Back to calendar' })).toHaveAttribute('href', '/calendar');
		expect(screen.queryByText(room.email)).toBeNull();
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledTimes(1);
		expect(mocks.jmapCall.mock.calls[0][0]).toEqual([['CalendarEvent/resourceList', { accountId: '42' }, '0']]);
	});

	it('switches the heading, preview and cards in place without fetching again', async () => {
		render(ResourcesPage);
		const card = await screen.findByRole('region', { name: 'Cedar' });
		const back = screen.getByRole('link');
		back.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('日历资源');
		expect(screen.getByText(/仅供预览/)).toBeVisible();
		expect(card).toHaveTextContent('工作时间 未知 (时区未知)');
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Kalenderressourcen');
		expect(screen.getByText(/Nur Vorschau/)).toBeVisible();
		expect(card).toHaveTextContent('Arbeitszeiten Unbekannt (Zeitzone unbekannt)');
		expect(back).toHaveFocus();
		expect(mocks.jmapCall).toHaveBeenCalledTimes(1);
	});

	it.each(['id', 'name', 'resourceType', 'bookingPolicy', 'capacity'] as const)(
		'rejects the entire directory when a resource inherits %s', async field => {
			const { [field]: inherited, ...own } = room;
			const invalid = Object.assign(Object.create({ [field]: inherited }), own);
			mocks.jmapCall.mockResolvedValueOnce(reply([device, invalid]));
			render(ResourcesPage);
			expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar resources.');
			expect(screen.queryByRole('region')).toBeNull();
		}
	);

	it.each([
		reply([room], '99'), reply([room, room]), reply([room, null]),
		reply(Object.assign([room], { length: 2 })),
		reply(withInheritedEntry([device, room], 1)),
		reply([device, { ...room, name: 'Room \ud800' }]),
		reply([device, { ...room, name: '\udc00' }]),
		reply([device, { ...room, name: '\ud840\u202e\udc00' }]),
		reply([{ ...room, name: ' \u2066 \u2069 ' }]),
		reply([device, { ...room, name: '\u200b \u200d' }]),
		reply([device, { ...room, name: '\u2800\u2800' }]),
		reply([device, { ...room, name: '\ufff9\ufffa\ufffb' }]),
		reply([{ ...room, bookingPolicy: 'unknown' }]), reply([{ ...room, capacity: -1 }]),
		{ methodResponses: [] },
		Object.create(reply([room])) as JmapResponse,
		{ methodResponses: [['CalendarEvent/resourceList', { accountId: '42' }, '0']] },
		{ methodResponses: [['CalendarEvent/resourceList', { accountId: '42', list: [room] }, '1']] }
	] satisfies JmapResponse[])('rejects an unverified reply %# without partial results', async response => {
		mocks.jmapCall.mockResolvedValueOnce(response);
		render(ResourcesPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar resources.');
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('rejects a top-level array even with its own valid methodResponses', async () => {
		mocks.jmapCall.mockResolvedValueOnce(Object.assign([], reply([room])));
		render(ResourcesPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar resources.');
		expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByText('No rooms or equipment listed.')).toBeNull();
	});

	it.each([
		['array-like object', { 0: reply([room]).methodResponses[0], length: 1 }],
		['inherited invocation', withInheritedEntry(reply([room]).methodResponses, 0)],
		['inherited method', [withInheritedEntry(reply([room]).methodResponses[0], 0)]],
		['inherited result', [withInheritedEntry(reply([room]).methodResponses[0], 1)]],
		['inherited call ID', [withInheritedEntry(reply([room]).methodResponses[0], 2)]],
		['inherited account ID', [['CalendarEvent/resourceList', Object.assign(Object.create({ accountId: '42' }), { list: [room] }), '0']]],
		['inherited list', [['CalendarEvent/resourceList', Object.assign(Object.create({ list: [room] }), { accountId: '42' }), '0']]],
		['array result', [['CalendarEvent/resourceList', Object.assign([], { accountId: '42', list: [room] }), '0']]],
		['oversized invocation', [[...reply([]).methodResponses[0], 'extra']]]
	] as const)('rejects a malformed response envelope (%s)', async (_, methodResponses) => {
		mocks.jmapCall.mockResolvedValueOnce({ methodResponses } as unknown as JmapResponse);
		render(ResourcesPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar resources.');
		expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByText('No rooms or equipment listed.')).toBeNull();
	});

	it('moves focus before removing Retry and leaves the return link focused when the read finishes', async () => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockRejectedValueOnce(new Error()).mockReturnValueOnce(pending.promise);
		render(ResourcesPage);
		const retry = await screen.findByRole('button', { name: 'Retry' });
		const connected: boolean[] = [];
		retry.addEventListener('blur', () => connected.push(retry.isConnected));
		retry.focus();
		await fireEvent.click(retry);
		expect(connected).toEqual([true]);
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
		const back = screen.getByRole('link');
		back.focus();
		pending.resolve(reply([room]));
		await screen.findByRole('region', { name: 'Cedar' });
		expect(back).toHaveFocus();
	});

	it('offers retry on failure and distinguishes a verified empty directory', async () => {
		mocks.jmapCall.mockRejectedValueOnce(new Error('private details')).mockResolvedValueOnce(reply([]));
		render(ResourcesPage);
		expect(await screen.findByRole('alert')).not.toHaveTextContent('private details');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('No rooms or equipment listed.')).toHaveAttribute('role', 'status');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledTimes(2);
	});

	it.each(['identity', 'auth', 'discovery'])('aborts and ignores an old reply after %s replacement', async mode => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(reply([device]));
		render(ResourcesPage);
		const [, , signal, current] = mocks.jmapCall.mock.calls[0];
		expect(current?.()).toBe(true);
		if (mode === 'identity') mocks.user.set({ userId: 2, accountType: 'member' });
		if (mode === 'auth') mocks.authGeneration.set(1);
		if (mode === 'discovery') mocks.discoveryRevision.set(1);
		expect(await screen.findByRole('region', { name: 'Projector' })).toBeVisible();
		expect(signal?.aborted).toBe(true);
		expect(current?.()).toBe(false);
		pending.resolve(reply([room]));
		await pending.promise;
		await tick();
		expect(screen.queryByText('Cedar')).toBeNull();
		expect(screen.getByRole('region', { name: 'Projector' })).toBeVisible();
	});

	it('discards a late failure after guest access replaces a pending member read', async () => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockReturnValueOnce(pending.promise);
		render(ResourcesPage);
		const [, , signal, current] = mocks.jmapCall.mock.calls[0];
		mocks.isGuestSession.set(true);
		await tick();
		expect(signal?.aborted).toBe(true);
		expect(current?.()).toBe(false);
		pending.reject(new Error('retired request'));
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar resources are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(mocks.jmapCall).toHaveBeenCalledTimes(1);
	});

	it('aborts an outstanding request on unmount', () => {
		const pending = Promise.withResolvers<JmapResponse>();
		mocks.jmapCall.mockReturnValueOnce(pending.promise);
		const { unmount } = render(ResourcesPage);
		const [, , signal, current] = mocks.jmapCall.mock.calls[0];
		unmount();
		expect(signal?.aborted).toBe(true);
		expect(current?.()).toBe(false);
		pending.resolve(reply([room]));
	});
});
