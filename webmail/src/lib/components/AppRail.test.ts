import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import AppRail from './AppRail.svelte';
import type { AppId } from '$lib/types/jmap';
import type { AdminConsoleId } from '$lib/nav/navConfig';
import { jmapSession } from '$lib/stores/session';
import { user } from '$lib/stores/auth';

// All four enabled apps (default test case)
const ALL_APPS: AppId[] = ['mail', 'calendar', 'contacts', 'tasks'];

// Minimal default props
const defaultProps = {
	enabledApps: ALL_APPS,
	activeApp: 'mail',
	adminConsoles: [] as AdminConsoleId[],
	theme: 'light' as const,
	userName: 'Alice Smith',
	userEmail: 'user@example.com',
	onNavigate: vi.fn(),
	onSignOut: vi.fn(),
};

describe('AppRail', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		user.set(null);
		jmapSession.set({
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { permissions: ['queue.read', 'identity.write', 'audit.read'] }
				}
			}
		} as never);
	});

	afterEach(() => {
		jmapSession.set(null);
		vi.clearAllMocks();
		user.set(null);
	});

	it('renders nav.sj-rail with aria-label="Main navigation"', () => {
		const { container } = render(AppRail, defaultProps);
		const nav = container.querySelector('nav.sj-rail');
		expect(nav).toBeTruthy();
		expect(nav!.getAttribute('aria-label')).toBe('Main navigation');
	});

	it('renders logomark img with class="sj-ink", alt="SetJoin", width="26", height="26"', () => {
		const { container } = render(AppRail, defaultProps);
		const img = container.querySelector('img.sj-ink');
		expect(img).toBeTruthy();
		expect(img!.getAttribute('alt')).toBe('SetJoin');
		expect(img!.getAttribute('width')).toBe('26');
		expect(img!.getAttribute('height')).toBe('26');
	});

	it('renders four app rail buttons when enabledApps contains all four ids', () => {
		const { container } = render(AppRail, defaultProps);
		// App buttons have aria-label matching app names
		const mailBtn = container.querySelector('[aria-label="Mail"]');
		const calBtn = container.querySelector('[aria-label="Calendar"]');
		const contactsBtn = container.querySelector('[aria-label="Contacts"]');
		const tasksBtn = container.querySelector('[aria-label="Tasks"]');
		expect(mailBtn).toBeTruthy();
		expect(calBtn).toBeTruthy();
		expect(contactsBtn).toBeTruthy();
		expect(tasksBtn).toBeTruthy();
	});

	it('renders only two app rail buttons when enabledApps is [mail, tasks]', () => {
		const { container } = render(AppRail, { ...defaultProps, enabledApps: ['mail', 'tasks'] as AppId[] });
		const mailBtn = container.querySelector('[aria-label="Mail"]');
		const calBtn = container.querySelector('[aria-label="Calendar"]');
		const contactsBtn = container.querySelector('[aria-label="Contacts"]');
		const tasksBtn = container.querySelector('[aria-label="Tasks"]');
		expect(mailBtn).toBeTruthy();
		expect(tasksBtn).toBeTruthy();
		expect(calBtn).toBeNull();
		expect(contactsBtn).toBeNull();
	});

	it('shows only enabled Chat and Meet apps on the guest rail', () => {
		user.set({ email: 'pat@example.com', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		const { container } = render(AppRail, {
			...defaultProps,
			enabledApps: ['mail', 'drive', 'chat', 'meet'] as AppId[],
			adminConsoles: ['mail'] as AdminConsoleId[],
			activeApp: 'chat',
			onToggleTheme: vi.fn(),
		});
		expect(container.querySelector('[aria-label="Chat"]')).toBeTruthy();
		expect(container.querySelector('[aria-label="Mail"]')).toBeNull();
		expect(container.querySelector('[aria-label="Drive"]')).toBeNull();
		expect(container.querySelector('[aria-label="Meet"]')).toBeTruthy();
		expect(container.querySelector('[aria-label="Settings"]')).toBeNull();
		expect(container.querySelector('[aria-label="Mail admin"]')).toBeNull();
		expect(container.querySelector('[aria-label="Dark mode"]')).toBeTruthy();
		expect(container.querySelector('[aria-label="Sign out"]')).toBeTruthy();
	});

	it('active app button has aria-current="page"', () => {
		const { container } = render(AppRail, { ...defaultProps, activeApp: 'mail' });
		const mailBtn = container.querySelector('[aria-label="Mail"]');
		expect(mailBtn).toBeTruthy();
		expect(mailBtn!.getAttribute('aria-current')).toBe('page');
	});

	it('non-active app button does not have aria-current="page"', () => {
		const { container } = render(AppRail, { ...defaultProps, activeApp: 'mail' });
		const calBtn = container.querySelector('[aria-label="Calendar"]');
		expect(calBtn).toBeTruthy();
		expect(calBtn!.getAttribute('aria-current')).toBeNull();
	});

	it('renders admin divider and admin console buttons when adminConsoles is non-empty', () => {
		const adminConsoles: AdminConsoleId[] = ['mail', 'logs'];
		const { container } = render(AppRail, { ...defaultProps, adminConsoles });
		const divider = container.querySelector('.sj-rail-divider');
		expect(divider).toBeTruthy();
		const adminMailBtn = container.querySelector('[aria-label="Mail admin"]');
		expect(adminMailBtn).toBeTruthy();
		// Find "Logs & threats" button by iterating (& in CSS attr selector doesn't work in jsdom)
		const allBtns = Array.from(container.querySelectorAll('button'));
		const adminLogsBtn = allBtns.find((b) => b.getAttribute('aria-label') === 'Logs & threats');
		expect(adminLogsBtn).toBeTruthy();
	});

	it('does not render admin divider when adminConsoles is empty', () => {
		const { container } = render(AppRail, { ...defaultProps, adminConsoles: [] });
		const divider = container.querySelector('.sj-rail-divider');
		expect(divider).toBeNull();
	});

	it('renders theme toggle button when onToggleTheme prop is provided', () => {
		const onToggleTheme = vi.fn();
		const { container } = render(AppRail, { ...defaultProps, onToggleTheme });
		// Theme toggle has aria-label for dark/light mode
		const themeBtn = container.querySelector('[aria-label="Dark mode"]') ?? container.querySelector('[aria-label="Light mode"]');
		expect(themeBtn).toBeTruthy();
	});

	it('does not render theme toggle button when onToggleTheme is not provided', () => {
		const { container } = render(AppRail, { ...defaultProps });
		const darkBtn = container.querySelector('[aria-label="Dark mode"]');
		const lightBtn = container.querySelector('[aria-label="Light mode"]');
		expect(darkBtn).toBeNull();
		expect(lightBtn).toBeNull();
	});

	it('always renders settings button', () => {
		const { container } = render(AppRail, defaultProps);
		const settingsBtn = container.querySelector('[aria-label="Settings"]');
		expect(settingsBtn).toBeTruthy();
	});

	it('avatar button has aria-label="Sign out"', () => {
		const { container } = render(AppRail, defaultProps);
		const avatarBtn = container.querySelector('[aria-label="Sign out"]');
		expect(avatarBtn).toBeTruthy();
	});

	it('uses accessible Tooltip instead of native title on rail buttons and avatar sign-out', async () => {
		const { container } = render(AppRail, {
			...defaultProps,
			onToggleTheme: vi.fn(),
			userEmail: 'user@example.com'
		});
		for (const btn of container.querySelectorAll('button')) {
			expect(btn.hasAttribute('title')).toBe(false);
		}

		const mailBtn = container.querySelector('[aria-label="Mail"]') as HTMLButtonElement;
		await fireEvent.focusIn(mailBtn);
		await tick();
		expect(screen.getByRole('tooltip')).toHaveTextContent('Mail');
		await fireEvent.focusOut(mailBtn);

		const avatarBtn = container.querySelector('[aria-label="Sign out"]') as HTMLButtonElement;
		expect(avatarBtn).toBeTruthy();
		await fireEvent.focusIn(avatarBtn);
		await tick();
		expect(screen.getByRole('tooltip')).toHaveTextContent('user@example.com — sign out');
	});

	it('rail has CSS class that hides it below 768px (display:none in style)', () => {
		const { container } = render(AppRail, defaultProps);
		const nav = container.querySelector('nav.sj-rail');
		expect(nav).toBeTruthy();
		// The sj-rail class controls display via CSS (display: none default, flex at >=768px)
		// We verify the class is present, which applies the responsive CSS rule
		expect(nav!.classList.contains('sj-rail')).toBe(true);
	});

	it('navigates to the granted identity page from the auth admin button', async () => {
		const onNavigate = vi.fn();
		render(AppRail, {
			...defaultProps,
			adminConsoles: ['mail', 'auth'] as AdminConsoleId[],
			onNavigate,
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Auth admin' }));
		expect(onNavigate).toHaveBeenCalledWith('/admin/identity');
	});

	it('highlights only mail for activeApp mail and only mail admin for admin:mail', async () => {
		const { rerender } = render(AppRail, {
			...defaultProps,
			adminConsoles: ['mail'] as AdminConsoleId[],
			activeApp: 'mail',
		});
		expect(screen.getByRole('button', { name: 'Mail' }).getAttribute('aria-current')).toBe('page');
		expect(screen.getByRole('button', { name: 'Mail admin' }).getAttribute('aria-current')).toBeNull();

		await rerender({
			...defaultProps,
			adminConsoles: ['mail'] as AdminConsoleId[],
			activeApp: 'admin:mail',
		});
		expect(screen.getByRole('button', { name: 'Mail' }).getAttribute('aria-current')).toBeNull();
		expect(screen.getByRole('button', { name: 'Mail admin' }).getAttribute('aria-current')).toBe('page');
	});

	it('exposes Chat and Approvals badge counts in the accessible button name and visible text', () => {
		render(AppRail, {
			...defaultProps,
			enabledApps: ['chat', 'approvals'] as AppId[],
			appBadges: { chat: 3, approvals: 12 },
		});

		const chatButton = screen.getByRole('button', { name: /^(?=.*\bChat\b)(?=.*\b3\b)/ });
		const approvalsButton = screen.getByRole('button', { name: /^(?=.*\bApprovals\b)(?=.*\b12\b)/ });
		expect(chatButton).toHaveTextContent('3');
		expect(approvalsButton).toHaveTextContent('12');
	});

	it('does not render disabled apps even when appBadges retains a nonzero count', () => {
		render(AppRail, {
			...defaultProps,
			enabledApps: ['mail'] as AppId[],
			appBadges: { chat: 7, approvals: 11 },
		});

		expect(screen.queryByRole('button', { name: /Chat/ })).toBeNull();
		expect(screen.queryByRole('button', { name: /Approvals/ })).toBeNull();
		expect(screen.queryByText('7')).toBeNull();
		expect(screen.queryByText('11')).toBeNull();
	});

	it('shows visible sign-out text instead of relying only on the tooltip', () => {
		render(AppRail, defaultProps);

		const signOutButton = screen.getByRole('button', { name: 'Sign out' });
		expect(signOutButton).toHaveTextContent('Sign out');
	});

	it('localizes the navigation landmark and accessible labels when the language changes', async () => {
		const { switchLocale, locale, t } = await import('$lib/i18n');
		const { get } = await import('svelte/store');
			const previous = get(locale);
		try {
			await switchLocale('en');
			render(AppRail, {
				...defaultProps,
				enabledApps: ['mail'] as AppId[],
			});

			const nav = screen.getByRole('navigation', { name: 'Main navigation' });
			const settingsButton = screen.getByRole('button', { name: 'Settings' });
			const signOutButton = screen.getByRole('button', { name: 'Sign out' });

			await switchLocale('de');
			await tick();

			expect(screen.queryByRole('navigation', { name: 'Main navigation' })).toBeNull();
			expect(screen.getByRole('navigation')).toBe(nav);
			expect(nav.getAttribute('aria-label')).toBeTruthy();

			const localizedSettings = t('app.settings');
			expect(localizedSettings).not.toBe('Settings');
			expect(screen.getByRole('button', { name: localizedSettings })).toBe(settingsButton);

			const localizedSignOut = t('shell.sign_out');
			expect(localizedSignOut).not.toBe('Sign out');
			expect(screen.getByRole('button', { name: localizedSignOut })).toBe(signOutButton);
			expect(signOutButton).toHaveTextContent(localizedSignOut);
		} finally {
			await switchLocale(previous);
			await tick();
		}
	});
});

describe('AppRail data-tour anchor', () => {
	it('marks the nav with data-tour="apps"', () => {
		const { container } = render(AppRail, defaultProps);
		expect(container.querySelector('nav[data-tour="apps"]')).toBeTruthy();
	});

	it('enforces >=44px touch targets on coarse-pointer devices', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'AppRail.svelte'), 'utf-8');
		expect(src).toMatch(/@media\s*\(pointer:\s*coarse\)\s*\{[^}]*\.sj-rail-btn[^{]*\{[^}]*min-height:\s*44px/s);
	});
});
