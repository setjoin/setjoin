import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import type { AuthUser } from '$lib/stores/auth';
import Slides from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		user: writable<AuthUser | null>(null),
		authGeneration: writable(1),
		discoveryRevision: writable(1),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] })
	};
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);

const member: AuthUser = {
	userId: 1, email: 'member@example.test', accountType: 'member', hasMailbox: false, isAdmin: false
};
const panel = () => screen.getByRole('region', { name: 'Slide sorter' });

function expectClosed() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(screen.queryByText(member.email)).toBeNull();
}

beforeEach(() => {
	stores.user.set(member);
	stores.authGeneration.set(1);
	stores.discoveryRevision.set(1);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['drive'] });
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	setLocale('en');
});

describe('/office/powerpoint/slides', () => {
	it('keeps the heading and live regions mounted through discovery, access and revocation', async () => {
		stores.sessionResolved.set(false);
		const { container } = render(Slides);
		const heading = screen.getByRole('heading', { level: 1, name: 'PowerPoint slides' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(container.querySelector('.sj-skeleton')).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
		expectClosed();

		stores.sessionResolved.set(true);
		await tick();
		expect(status).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('Open a presentation in Drive');
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(alert).toBeEmptyDOMElement();
		const original = panel();

		stores.effectiveCaps.set({ enabledApps: ['mail'] });
		await tick();
		expectClosed();
		expect(original).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		expect(screen.getByRole('alert')).toBe(alert);
		expect(alert).toHaveTextContent('The slide sorter is unavailable for this account.');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it.each([
		['signed out', () => stores.user.set(null)],
		['missing account type', () => stores.user.set({ ...member, accountType: undefined })],
		['guest account', () => stores.user.set({ ...member, accountType: 'guest' })],
		['guest session', () => stores.isGuestSession.set(true)],
		['Drive disabled', () => stores.effectiveCaps.set({ enabledApps: ['mail'] })]
	] as const)('denies access before observing the login when %s', (_, deny) => {
		deny();
		const signal = vi.spyOn(login, 'mailLoginSignal');
		render(Slides);
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable for this account');
		expect(signal).not.toHaveBeenCalled();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('shows the unavailable sorter without inventing an empty deck or offering edits', () => {
		const { container } = render(Slides);
		expect(within(panel()).getByRole('status')).toHaveTextContent('Slides are unavailable.');
		expect(container).not.toHaveTextContent('No slides in this presentation.');
		expect(container).not.toHaveTextContent(member.email);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		const back = screen.getByRole('link', { name: 'Back to Drive' });
		expect(back).toHaveAttribute('href', '/drive');
		back.focus();
		expect(back).toHaveFocus();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('rejects a login that ended before mount', () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		render(Slides);
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable for this account');
	});

	it('remounts for each user, auth or discovery change and retires listeners on teardown', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { unmount } = render(Slides);
		function listenerSignal() {
			const options = listen.mock.calls.at(-1)?.[2];
			if (!options || typeof options === 'boolean' || !options.signal) throw new Error('Missing cleanup signal');
			expect(options.signal.aborted).toBe(false);
			return options.signal;
		}
		for (const change of [
			() => stores.user.set({ ...member, userId: 2 }),
			() => stores.authGeneration.set(2),
			() => stores.discoveryRevision.set(2)
		]) {
			const previous = panel();
			const signal = listenerSignal();
			change();
			await tick();
			expect(signal.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const signal = listenerSignal();
		unmount();
		expect(signal.aborted).toBe(true);
	});

	it('ignores a stale logout and closes immediately on current logout until a fresh login', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		render(Slides);
		const alert = screen.getByRole('alert');
		signal.mockReturnValue(current.signal);
		stores.authGeneration.set(2);
		await tick();
		previous.abort();
		await tick();
		expect(panel()).toBeVisible();
		current.abort();
		await tick();
		expectClosed();
		expect(alert).toHaveTextContent('unavailable for this account');
		stores.discoveryRevision.set(2);
		await tick();
		expectClosed();
		signal.mockReturnValue(new AbortController().signal);
		stores.authGeneration.set(3);
		await tick();
		expect(panel()).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
	});

	it.each([
		['zh', '正在检查访问权限…', 'PowerPoint 幻灯片', '幻灯片浏览', '幻灯片暂不可用。', '返回云盘', '此账户无法使用幻灯片浏览功能。'],
		['de', 'Zugriff wird geprüft…', 'PowerPoint-Folien', 'Foliensortierung', 'Folien sind nicht verfügbar.',
			'Zurück zu Drive', 'Die Foliensortierung ist für dieses Konto nicht verfügbar.']
	] as const)('switches to %s in place across access states', async (language, checking, title, name, message, back, denied) => {
		render(Slides);
		const original = panel();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1, name: title })).toBeVisible();
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(within(original).getByRole('status')).toHaveTextContent(message);
		expect(screen.getByRole('link', { name: back })).toHaveAttribute('href', '/drive');
		stores.isGuestSession.set(true);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
		stores.sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		expect(screen.getByRole('status')).toHaveTextContent(checking);
	});
});
