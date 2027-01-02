import { render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { setLocale, t } from '$lib/i18n';
import { mailLoginSignal, rotateLoginActivity } from '$lib/offline/mailLogin';
import GitPage from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	type Account = { userId: number; accountType?: 'member' | 'guest' };
	return {
		user: writable<Account | null>(null),
		authenticated: writable(true),
		authInitializing: writable(false),
		authIdentity: (account: Account) => String(account.userId),
		authGeneration: writable(0),
		discoveryRevision: writable(0),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] })
	};
});

vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://setjoin.test/drive/git') } };
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);

const request = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', request.mockClear());
	page.url.search = '?repoId=42';
	stores.user.set({ userId: 1, accountType: 'member' });
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.authGeneration.set(0);
	stores.discoveryRevision.set(0);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['drive'] });
});

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(request).not.toHaveBeenCalled();
});

describe('/drive/git', () => {
	it('withdraws the panel during authentication and denies a signed-out cached member', async () => {
		render(GitPage);
		expect(screen.getByRole('region')).toBeVisible();
		stores.authInitializing.set(true);
		await tick();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('region')).toBeNull();
		stores.authenticated.set(false);
		stores.authInitializing.set(false);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ140'));
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('waits for discovery and withdraws the panel and link when Drive is revoked', async () => {
		stores.sessionResolved.set(false);
		render(GitPage);
		const heading = screen.getByRole('heading', { level: 1 });
		expect(heading).toHaveClass('sr-only');
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		stores.sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('region', { name: 'Git remote' })).toBeVisible();
		stores.effectiveCaps.set({ enabledApps: [] });
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ140'));
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
	});

	it.each(['signed out', 'unknown account type', 'guest account', 'guest session', 'Drive disabled'])(
		'denies access before disclosing repository validation for %s', async mode => {
			if (mode === 'signed out') stores.user.set(null);
			if (mode === 'unknown account type') stores.user.set({ userId: 2 });
			if (mode === 'guest account') stores.user.set({ userId: 2, accountType: 'guest' });
			if (mode === 'guest session') stores.isGuestSession.set(true);
			if (mode === 'Drive disabled') stores.effectiveCaps.set({ enabledApps: [] });
			render(GitPage);
			expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ140'));
			expect(screen.queryByRole('region')).toBeNull();
			expect(screen.queryByRole('link')).toBeNull();
			page.url.search = '';
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ140'));
		}
	);

	it.each([
		'', '?repoId=', '?repoId=0', '?repoId=-1', '?repoId=%2B1', '?repoId=01',
		'?repoId=1.5', '?repoId=1e2', '?repoId=0x10', '?repoId=%2042', '?repoId=42%0A',
		'?repoId=9007199254740992', '?repoId=42&repoId=42', '?repoId=42&repoId=7', '?repoId=private-marker'
	])('rejects missing, ambiguous or invalid IDs (%s)', search => {
		page.url.search = search;
		const { container } = render(GitPage);
		expect(screen.getByRole('alert')).toHaveTextContent('This link is missing a valid repository ID.');
		expect(screen.getByRole('link')).toHaveAttribute('href', '/drive');
		expect(screen.queryByRole('region')).toBeNull();
		expect(container.innerHTML).not.toContain('private-marker');
	});

	it('ignores URL-supplied settings and keeps the real panel disabled across navigation', async () => {
		page.url.search = '?repoId=1&enabled=true&remoteUrl=https://git.example.org/a.git&token=private-marker';
		const { container } = render(GitPage);
		const panel = screen.getByRole('region', { name: 'Git remote' });
		expect(screen.getByRole('status')).toHaveTextContent('Git access is disabled.');
		expect(screen.getByRole('button', { name: 'Copy HTTPS URL' })).toBeDisabled();
		expect(screen.getByRole('link')).toHaveAttribute('href', '/drive');
		expect(container.innerHTML).not.toMatch(/private-marker|git\.example\.org|git clone/);
		page.url.search = '?repoId=9007199254740991';
		await tick();
		expect(screen.getByRole('region')).not.toBe(panel);
		expect(screen.getByRole('button')).toBeDisabled();
		page.url.search = '?repoId=0';
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.getByRole('alert')).toBeVisible();
	});

	it('aborts the previous listener and resets the panel on account, auth and discovery changes', async () => {
		const listen = vi.spyOn(mailLoginSignal(), 'addEventListener');
		const { unmount } = render(GitPage);
		function currentSignal() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => stores.user.set({ userId: 2, accountType: 'member' }),
			() => stores.authGeneration.set(1),
			() => stores.discoveryRevision.set(1)
		]) {
			const panel = screen.getByRole('region');
			const signal = currentSignal();
			expect(signal?.aborted).toBe(false);
			change();
			await tick();
			expect(signal?.aborted).toBe(true);
			expect(screen.getByRole('region')).not.toBe(panel);
			expect(screen.getByRole('button')).toBeDisabled();
		}
		const signal = currentSignal();
		unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('keeps the panel closed after login revocation even if the repository changes', async () => {
		render(GitPage);
		expect(screen.getByRole('region')).toBeVisible();
		rotateLoginActivity()(1);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		page.url.search = '?repoId=7';
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(t('drive.errors.BZ140'));
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('updates the heading, panel and validation feedback in place for all three locales', async () => {
		render(GitPage);
		const heading = screen.getByRole('heading', { level: 1 });
		const panel = screen.getByRole('region');
		expect(heading).toHaveTextContent('Git repository');
		setLocale('zh');
		await tick();
		expect(heading).toHaveTextContent('Git 仓库');
		expect(panel).toHaveAccessibleName('Git 远程仓库');
		expect(screen.getByRole('status')).toHaveTextContent('Git 访问已停用。');
		setLocale('de');
		await tick();
		expect(heading).toHaveTextContent('Git-Repository');
		expect(panel).toHaveAccessibleName('Git-Remote');
		expect(screen.getByRole('status')).toHaveTextContent('Der Git-Zugriff ist deaktiviert.');
		page.url.search = '';
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Dieser Link enthält keine gültige Repository-ID.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('此链接缺少有效的仓库 ID。');
	});
});
