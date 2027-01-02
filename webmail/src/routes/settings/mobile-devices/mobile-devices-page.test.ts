import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';
import type { Partnership, PartnershipSnapshot } from './partnerships';

const member = { userId: 1, accountType: 'member' } as const;
const panel = () => screen.getByRole('region', { name: 'ActiveSync devices' });
const button = (name: string) => screen.getByRole('button', { name });
const phone: Partnership = {
	mailboxId: 'a1', deviceId: 'phone-A123', state: 'Active', policyKeyStatus: 'Current',
	wipeAck: 'None', lastSyncUtc: '2028-02-29T23:59:59.123456Z'
};

async function inventory(devices: readonly Partnership[] = [phone], overrides: Partial<PartnershipSnapshot> = {}) {
	const email = 'member@example.org';
	const view = await renderAsUser(Page, { data: {} }, { ...member, email }, {
		username: email, accounts: { a1: { name: email, isPersonal: true, isReadOnly: false } }
	});
	const wipe = vi.fn<NonNullable<PartnershipSnapshot['wipe']>>().mockResolvedValue(undefined);
	const revoke = vi.fn<NonNullable<PartnershipSnapshot['revoke']>>().mockResolvedValue(undefined);
	const snapshot: PartnershipSnapshot = {
		userId: member.userId, email, mailboxId: 'a1', authGeneration: get(authGeneration),
		discoveryRevision: get(discoveryRevision), devices, wipe, revoke, ...overrides
	};
	const publish = (next: Partial<PartnershipSnapshot>) =>
		view.rerender({ data: { eas: { ...snapshot, ...next } } });
	await publish({});
	return { wipe, revoke, publish };
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You can’t view mobile devices with this account.');
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	authGeneration.set(0);
	setLocale('en');
	expect(requests).toBe(0);
});

describe('/settings/mobile-devices', () => {
	it('shows the persistent state, PolicyKey and exact UTC instant of each partnership', async () => {
		await inventory([
			phone,
			{ ...phone, deviceId: 'tablet-B234', state: 'PolicyStale', policyKeyStatus: 'Mismatch', lastSyncUtc: null },
			{ ...phone, deviceId: 'watch-C345', state: 'WipePending' },
			{ ...phone, deviceId: 'old-D456', state: 'Wiped', wipeAck: 'Acknowledged' },
			{ ...phone, deviceId: 'old-E567', state: 'Revoked' }
		]);
		const [active, stale, pending, wiped, revoked] = within(panel()).getAllByRole('listitem');
		expect(active).toHaveTextContent('Active');
		expect(active).toHaveTextContent('PolicyKey');
		expect(active).toHaveTextContent('Current');
		expect(active).toHaveTextContent('Last sync (UTC)');
		expect(active.querySelector('time')).toHaveAttribute('datetime', phone.lastSyncUtc);
		expect(active.querySelector('time')?.textContent).toBe(phone.lastSyncUtc);
		expect(stale).toHaveTextContent('Policy stale');
		expect(stale).toHaveTextContent('Never');
		expect(stale.querySelector('time')).toBeNull();
		expect(within(stale).getByRole('alert')).toHaveTextContent('PolicyKey mismatch');
		expect(pending).toHaveTextContent('Wipe pending');
		expect(wiped).toHaveTextContent('Wiped');
		expect(revoked).toHaveTextContent('Revoked');
		for (const row of [stale, pending, wiped, revoked]) {
			expect(row).toHaveTextContent('Access blocked');
			expect(row).not.toHaveTextContent(/Active|Current|Healthy/i);
		}
		for (const row of [pending, wiped, revoked]) expect(within(row).queryByRole('button')).toBeNull();
	});

	it.each(['Mismatch', 'Missing'] as const)('blocks an Active record with a %s PolicyKey', async policyKeyStatus => {
		await inventory([{ ...phone, policyKeyStatus }]);
		const row = screen.getByRole('listitem');
		expect(within(row).getByRole('alert')).toHaveTextContent('PolicyKey ' + policyKeyStatus.toLowerCase());
		expect(row).toHaveTextContent('Policy stale');
		expect(row).toHaveTextContent('Access blocked');
		expect(row).not.toHaveTextContent('Active');
	});

	it.each([
		['Active', 'Pending', 'Waiting for the device to acknowledge'],
		['Active', 'Acknowledged', 'Completion is unconfirmed'],
		['Revoked', 'Pending', 'Waiting for the device to acknowledge']
	] as const)('keeps %s with wipe ACK %s blocked even with a current key', async (state, wipeAck, message) => {
		await inventory([{ ...phone, state, wipeAck }]);
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent(state === 'Revoked' ? 'Revoked' : 'Wipe pending');
		expect(row).toHaveTextContent(message);
		expect(row).toHaveTextContent('Access blocked');
		expect(row).not.toHaveTextContent(/Active|Current|Healthy|Wiped/i);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['Remote wipe', 'Wipe device', 'erase all data', 'wipe'],
		['Revoke', 'Revoke access', 'stops ActiveSync', 'revoke']
	] as const)('reviews the exact target and cancels or confirms %s once', async (name, confirmLabel, impact, action) => {
		const other = { ...phone, deviceId: 'other-A123' };
		const commands = await inventory([other, phone]);
		const [first, second] = screen.getAllByRole('listitem');
		const opener = within(second).getByRole('button', { name });
		const original = second.textContent;
		opener.focus();
		await fireEvent.click(opener);
		const dialog = screen.getByRole('dialog', { name });
		expect(dialog).toHaveTextContent(phone.deviceId);
		expect(dialog).not.toHaveTextContent(other.deviceId);
		expect(dialog).toHaveTextContent(impact);
		expect(dialog).toHaveTextContent('You cannot undo this action.');
		expect(commands[action]).not.toHaveBeenCalled();
		await fireEvent.click(button('Cancel'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(opener).toHaveFocus();
		expect(second.textContent).toBe(original);
		expect(commands.wipe).not.toHaveBeenCalled();
		expect(commands.revoke).not.toHaveBeenCalled();

		await fireEvent.click(opener);
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(second.textContent).toBe(original);
		expect(commands[action]).not.toHaveBeenCalled();

		const request = Promise.withResolvers<void>();
		commands[action].mockReturnValueOnce(request.promise);
		await fireEvent.click(opener);
		const submit = button(confirmLabel);
		submit.click();
		submit.click();
		await tick();
		expect(commands[action]).toHaveBeenCalledExactlyOnceWith(phone.deviceId, login.mailLoginSignal());
		expect(commands[action === 'wipe' ? 'revoke' : 'wipe']).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(second).toHaveTextContent('Sending request');
		expect(within(second).queryByRole('button')).toBeNull();
		expect(first).toHaveTextContent('Active');
		request.resolve();
		await request.promise;
		await tick();
		expect(second).toHaveTextContent('Waiting for updated device status');
		expect(second).not.toHaveTextContent(/Active|Wiped|Revoked/);
		await commands.publish({ devices: [other, { ...phone, state: action === 'wipe' ? 'WipePending' : 'Revoked' }] });
		expect(second).toHaveTextContent(action === 'wipe' ? 'Wipe pending' : 'Revoked');
		expect(second).toHaveTextContent('Access blocked');
		expect(within(second).queryByRole('button')).toBeNull();
	});

	it('keeps a wipe locked across same-account updates until a new inventory arrives', async () => {
		const { wipe, publish } = await inventory();
		const request = Promise.withResolvers<void>();
		wipe.mockReturnValueOnce(request.promise);
		await fireEvent.click(button('Remote wipe'));
		await fireEvent.click(button('Wipe device'));
		user.update(account => account && { ...account });
		await tick();
		expect(panel()).toHaveTextContent('Sending request');
		expect(screen.queryByRole('button')).toBeNull();
		request.resolve();
		await request.promise;
		await tick();
		user.update(account => account && { ...account });
		await tick();
		expect(panel()).toHaveTextContent('Waiting for updated device status');
		expect(screen.queryByRole('button')).toBeNull();
		await publish({ devices: [{ ...phone, state: 'WipePending' }] });
		expect(panel()).toHaveTextContent('Wipe pending');
		expect(wipe).toHaveBeenCalledOnce();
	});

	it('keeps a wipe locked when authentication is rechecked without a new inventory', async () => {
		const { wipe, publish } = await inventory();
		const request = Promise.withResolvers<void>();
		wipe.mockReturnValueOnce(request.promise);
		await fireEvent.click(button('Remote wipe'));
		await fireEvent.click(button('Wipe device'));
		authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		authInitializing.set(false);
		await tick();
		expect(panel()).toHaveTextContent('Sending request');
		expect(screen.queryByRole('button')).toBeNull();

		authInitializing.set(true);
		await tick();
		request.resolve();
		await request.promise;
		await tick();
		authInitializing.set(false);
		await tick();
		expect(panel()).toHaveTextContent('Waiting for updated device status');
		expect(screen.queryByRole('button')).toBeNull();
		await publish({ devices: [{ ...phone, state: 'WipePending' }] });
		expect(panel()).toHaveTextContent('Wipe pending');
		expect(wipe).toHaveBeenCalledOnce();
	});

	it('keeps a wipe locked across refreshes and gives a pending ACK priority over a late failure', async () => {
		const { wipe, publish } = await inventory();
		const request = Promise.withResolvers<void>();
		wipe.mockReturnValueOnce(request.promise);
		await fireEvent.click(button('Remote wipe'));
		await fireEvent.click(button('Wipe device'));
		await publish({ devices: [{ ...phone }] });
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent('Sending request');
		expect(row).not.toHaveTextContent('Active');
		expect(screen.queryByRole('button')).toBeNull();
		await publish({ devices: [{ ...phone, wipeAck: 'Pending' }] });
		request.reject(new Error('late failure'));
		await expect(request.promise).rejects.toThrow('late failure');
		await tick();
		expect(row).toHaveTextContent('Wipe pending');
		expect(row).toHaveTextContent('Access blocked');
		expect(row).not.toHaveTextContent(/Active|Current|Could not confirm|late failure/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(wipe).toHaveBeenCalledOnce();
	});

	it('withdraws a confirmation on a new snapshot or login generation', async () => {
		const { wipe, publish } = await inventory();
		await fireEvent.click(button('Remote wipe'));
		const stale = button('Wipe device');
		await publish({ devices: [{ ...phone, wipeAck: 'Pending' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(panel()).toHaveTextContent('Access blocked');
		stale.click();
		expect(wipe).not.toHaveBeenCalled();
		await publish({ devices: [{ ...phone, deviceId: 'new-B234' }] });
		await fireEvent.click(button('Remote wipe'));
		authGeneration.update(value => value + 1);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(panel()).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(wipe).not.toHaveBeenCalled();
	});

	it('keeps an uncertain outcome locked without exposing the error or claiming success', async () => {
		const { revoke } = await inventory();
		revoke.mockRejectedValueOnce(new Error('private diagnostic'));
		await fireEvent.click(button('Revoke'));
		await fireEvent.click(button('Revoke access'));
		const row = screen.getByRole('listitem');
		expect(within(row).getByRole('alert')).toHaveTextContent('Could not confirm the request');
		expect(row).not.toHaveTextContent(/private diagnostic|Active|Revoked|Request sent/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes a verified empty inventory from a read without command grants', async () => {
		const { publish } = await inventory([]);
		expect(panel()).toHaveTextContent('No ActiveSync devices.');
		await publish({ devices: [phone], wipe: undefined, revoke: undefined });
		expect(screen.getByRole('listitem')).toHaveTextContent('Active');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['foreign user', { userId: 2 }],
		['foreign domain', { email: 'member@example.net' }],
		['foreign mailbox', { mailboxId: 'a2' }],
		['stale discovery', { discoveryRevision: -1 }],
		['mixed mailboxes', { devices: [phone, { ...phone, deviceId: 'other', mailboxId: 'a2' }] }],
		['ambiguous target', { devices: [phone, phone] }],
		['unsafe identifier', { devices: [{ ...phone, deviceId: 'id\u202e123' }] }],
		['invalid date', { devices: [{ ...phone, lastSyncUtc: '2027-02-29T00:00:00Z' }] }],
		['local time', { devices: [{ ...phone, lastSyncUtc: '2028-01-01T00:00:00' }] }],
		['unknown state', { devices: [{ ...phone, state: 'Other' }] }],
		['unknown PolicyKey', { devices: [{ ...phone, policyKeyStatus: undefined }] }],
		['missing ACK state', { devices: [{ ...phone, wipeAck: undefined }] }]
	] as const)('rejects the entire snapshot for %s', async (_, malformed) => {
		await inventory([phone], malformed as unknown as Partial<PartnershipSnapshot>);
		expect(within(panel()).getByRole('alert')).toHaveTextContent('ActiveSync devices are unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('waits during authentication and stops waiting for discovery after sign-out', async () => {
		await inventory();
		expect(panel()).toBeVisible();
		authInitializing.set(true);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Loading...');
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		expect(screen.queryByRole('region')).toBeNull();
		authenticated.set(false);
		sessionResolved.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
	});

	it('keeps the heading and both live regions through discovery, display and Mail revocation', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1, name: 'Mobile devices' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Loading...');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const original = panel();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toBeEmptyDOMElement();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { mail: false }, features: {} }
		});
		await tick();
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing account type', {}, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', member, { isGuest: true }],
		['missing capabilities', member, { effectiveCapabilities: undefined }],
		['missing Mail grant', member, { effectiveCapabilities: { apps: { drive: true }, features: {} } }]
	] as const)('withholds devices and navigation for %s', async (_, account, session) => {
		await renderAsUser(Page, {}, account, session);
		expectDenied();
	});

	it('shows an unavailable inventory without claiming zero devices or offering commands', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		expect(within(panel()).getByRole('alert')).toHaveTextContent('ActiveSync devices are unavailable.');
		expect(container).not.toHaveTextContent('No ActiveSync devices.');
		expect(container.querySelector('ul, button, form, dialog')).toBeNull();
		const back = screen.getByRole('link', { name: 'Settings' });
		expect(back).toHaveAttribute('href', '/settings');
		back.focus();
		expect(back).toHaveFocus();
		user.set(null);
		await tick();
		expectDenied();
	});

	it('remounts for each owner and retires the abort listener on replacement and unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await renderAsUser(Page, {}, member);
		function listenerLifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const original = panel();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(original).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const lifetime = listenerLifetime();
		expect(lifetime?.aborted).toBe(false);
		unmount();
		expect(lifetime?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await renderAsUser(Page, {}, member);
		expectDenied();
	});

	it('ignores an old logout and withdraws the panel when the current login ends', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		authGeneration.update(value => value + 1);
		await tick();
		const replacement = panel();
		previous.abort();
		await tick();
		expect(panel()).toBe(replacement);
		current.abort();
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', '移动设备', 'ActiveSync 设备', '无法获取 ActiveSync 设备列表。', '设置', '您无法使用此账户查看移动设备。'],
		['de', 'Mobilgeräte', 'ActiveSync-Geräte', 'ActiveSync-Geräte sind nicht verfügbar.', 'Einstellungen',
			'Sie können mit diesem Konto keine Mobilgeräte anzeigen.']
	] as const)('switches to %s in place and localizes denial', async (language, title, name, message, link, denied) => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(within(original).getByRole('alert')).toHaveTextContent(message);
		expect(screen.getByRole('link')).toHaveAccessibleName(link);
		user.set(null);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
	});

	it('uses the danger token, a full touch target and visible focus in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		const style = (selector: string) => styles.find(rule => rule.selectorText === selector)?.style;
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('a:focus-visible')?.boxShadow).toBe('var(--focus-ring)');
		const forced = rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		expect(forced?.cssText).toMatch(/a:focus-visible\s*\{[^}]*solid Highlight/i);
	});
});
