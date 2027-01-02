import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { tick } from 'svelte';
import { page } from '$app/state';
import CommandPalette from './CommandPalette.svelte';
import * as tour from '$lib/onboarding/tour.svelte';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { composeStore } from '$lib/stores/compose';
import type { JmapSession } from '$lib/types/jmap';
import { loadLocale, setLocale } from '$lib/i18n';

const gotoMock = vi.fn();
vi.mock('$app/navigation', () => ({
	goto: (...args: unknown[]) => gotoMock(...args),
}));

const MEMBER_CAPS_SESSION: JmapSession = {
	apiUrl: '/jmap',
	downloadUrl: '/blobs/{blobId}',
	uploadUrl: '/upload',
	eventSourceUrl: '/events',
	state: 's1',
	accounts: {},
	primaryAccounts: {},
	username: 'alice@example.com',
	capabilities: {},
	effectiveCapabilities: {
		apps: {
			mail: true,
			calendar: true,
			contacts: true,
			tasks: true,
			approvals: true,
			drive: true,
			chat: true,
			meet: true,
		},
		features: {},
	},
};

function sharedSession(grant: string): JmapSession {
	return {
		...MEMBER_CAPS_SESSION,
		primaryAccounts: { 'urn:ietf:params:jmap:mail': '42' },
		accounts: {
			'42': { name: MEMBER_CAPS_SESSION.username, isPersonal: true, accountCapabilities: {} },
			'43': {
				name: 'team@example.test',
				isPersonal: false,
				isReadOnly: grant !== 'full_access',
				accountCapabilities: {
					'urn:setjoin:params:jmap:mail': { delegateGrants: [grant] },
				},
			},
		},
	};
}

describe('CommandPalette', () => {
	beforeEach(async () => {
		await Promise.all([loadLocale('en'), loadLocale('zh'), loadLocale('de')]);
		setLocale('en');
		user.set(null);
		jmapSession.set(MEMBER_CAPS_SESSION);
		composeStore.reset();
		gotoMock.mockClear();
	});

	afterEach(() => {
		page.url.searchParams.delete('mbx');
		setLocale('en');
		user.set(null);
		jmapSession.set(null);
		composeStore.reset();
		vi.restoreAllMocks();
	});

	it('exposes personal settings and waits for member discovery before offering migration', async () => {
		authenticated.set(true);
		authInitializing.set(false);
		user.set({ email: 'member@example.test', isAdmin: false, hasMailbox: true });
		try {
			render(CommandPalette, { open: true });
			expect(screen.getByText('Notification settings')).toBeVisible();
			expect(screen.getByText('About Setjoin')).toBeVisible();
			expect(screen.queryByText('Migration settings')).toBeNull();
			sessionResolved.set(true);
			await fireEvent.click(await screen.findByText('Migration settings'));
			expect(gotoMock).toHaveBeenCalledWith('/settings/migration');
		} finally {
			authenticated.set(false);
			authInitializing.set(true);
			sessionResolved.set(false);
		}
	});

	it('renders hidden by default (open=false)', () => {
		render(CommandPalette, { open: false });
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('shows dialog when open=true', () => {
		render(CommandPalette, { open: true });
		expect(screen.getByRole('dialog')).toBeTruthy();
	});

	it('filters actions by search query', async () => {
		render(CommandPalette, { open: true });

		const input = screen.getByPlaceholderText('Type a command…');
		await fireEvent.input(input, { target: { value: 'Comp' } });

		expect(screen.getByText('Compose')).toBeTruthy();
		expect(screen.queryByText('Inbox')).toBeNull();
	});

	it('localizes title, placeholder, headings, labels, and empty state across en, zh, and de', async () => {
		render(CommandPalette, { open: true });

		setLocale('zh');
		await tick();
		expect(screen.getByRole('dialog', { name: '命令面板' })).toBeInTheDocument();
		const zhInput = screen.getByPlaceholderText('输入命令…');
		expect(screen.getByText('写邮件')).toBeInTheDocument();
		expect(screen.getByText('流程')).toBeInTheDocument();
		expect(screen.getByText('云盘')).toBeInTheDocument();
		await fireEvent.input(zhInput, { target: { value: '审批' } });
		expect(screen.getByText('流程')).toBeInTheDocument();
		await fireEvent.input(zhInput, { target: { value: 'zzzz-nonexistent' } });
		expect(screen.getByText('没有匹配的命令')).toBeInTheDocument();

		setLocale('de');
		await tick();
		expect(screen.getByRole('dialog', { name: 'Befehlspalette' })).toBeInTheDocument();
		const deInput = screen.getByPlaceholderText('Befehl eingeben…');
		expect(screen.getByText('Keine passenden Befehle')).toBeInTheDocument();
		await fireEvent.input(deInput, { target: { value: '' } });
		expect(screen.getByText('Verfassen')).toBeInTheDocument();
		expect(screen.getByText('Genehmigungen')).toBeInTheDocument();
	});

	it('matches bilingual search queries across EN, ZH, and DE regardless of UI locale', async () => {
		render(CommandPalette, { open: true });
		const input = screen.getByRole('combobox');

		// Chinese query in English UI
		await fireEvent.input(input, { target: { value: '云盘' } });
		expect(screen.getByText('Drive')).toBeInTheDocument();
		expect(screen.queryByText('Compose')).toBeNull();

		// German query in English UI
		await fireEvent.input(input, { target: { value: 'Genehmigungen' } });
		expect(screen.getByText('Approvals')).toBeInTheDocument();

		// English query in Chinese UI
		setLocale('zh');
		await tick();
		await fireEvent.input(input, { target: { value: 'Calendar' } });
		expect(screen.getByText('日历')).toBeInTheDocument();
	});

	it('shows only explicitly enabled guest app commands and ignores caller-supplied member commands', () => {
		user.set({ email: 'pat@example.com', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		render(CommandPalette, {
			open: true,
			enabledApps: ['chat', 'meet'],
			adminConsoles: ['mail', 'system'],
			actions: [{ label: 'Injected settings', icon: 'Settings', shortcut: '', category: 'settings', action: vi.fn() }],
		});
		expect(screen.getByText('Chat')).toBeInTheDocument();
		expect(screen.getByText('Meet')).toBeInTheDocument();
		expect(screen.queryByText('Compose')).not.toBeInTheDocument();
		expect(screen.queryByText('Inbox')).not.toBeInTheDocument();
		expect(screen.queryByText('Settings')).not.toBeInTheDocument();
		expect(screen.queryByText('Show welcome tour')).not.toBeInTheDocument();
		expect(screen.queryByText('Mail admin')).not.toBeInTheDocument();
		expect(screen.queryByText('Injected settings')).not.toBeInTheDocument();
	});

	it('gates member commands strictly by effectiveCapabilities enabledApps and permitted adminConsoles', () => {
		user.set({ email: 'alice@example.com', isAdmin: true, hasMailbox: false });
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 's1',
			accounts: {},
			primaryAccounts: {},
			username: 'alice@example.com',
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['logs', 'access'], permissions: ['audit.read', 'roles.manage'] },
				},
			},
			effectiveCapabilities: {
				apps: {
					mail: false,
					calendar: true,
					contacts: false,
					tasks: false,
					approvals: true,
					drive: true,
					chat: true,
					meet: false,
				},
				features: {},
			},
		} as never);

		render(CommandPalette, { open: true });

		// Enabled capability apps
		expect(screen.getByText('Calendar')).toBeInTheDocument();
		expect(screen.getByText('Approvals')).toBeInTheDocument();
		expect(screen.getByText('Drive')).toBeInTheDocument();
		expect(screen.getByText('Chat')).toBeInTheDocument();
		// Disabled apps & mail-only actions absent
		expect(screen.queryByText('Compose')).toBeNull();
		expect(screen.queryByText('Inbox')).toBeNull();
		expect(screen.queryByText('Sent')).toBeNull();
		expect(screen.queryByText('Search mail')).toBeNull();
		expect(screen.queryByText('Contacts')).toBeNull();
		expect(screen.queryByText('Tasks')).toBeNull();
		expect(screen.queryByText('Meet')).toBeNull();
		// Permitted admin consoles only
		expect(screen.getByText('Logs & threats')).toBeInTheDocument();
		expect(screen.getByText('Access')).toBeInTheDocument();
		expect(screen.queryByText('Mail admin')).toBeNull();
		expect(screen.queryByText('System')).toBeNull();
		expect(screen.queryByText('Auth admin')).toBeNull();
		// General member actions remain
		expect(screen.getByText('Settings')).toBeInTheDocument();
		expect(screen.getByText('Keyboard shortcuts')).toBeInTheDocument();
	});

	it('hides admin consoles when user is not an admin even if capabilities list consoles', () => {
		user.set({ email: 'member@example.com', isAdmin: false, hasMailbox: true });
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 's1',
			accounts: {},
			primaryAccounts: {},
			username: 'member@example.com',
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['mail', 'system'], permissions: [] },
				},
			},
		} as never);

		render(CommandPalette, { open: true });
		expect(screen.queryByText('Mail admin')).toBeNull();
		expect(screen.queryByText('System')).toBeNull();
	});

	it('fails closed on app commands when session capabilities are absent', () => {
		jmapSession.set(null);
		render(CommandPalette, { open: true });
		expect(screen.queryByText('Compose')).toBeNull();
		expect(screen.queryByText('Inbox')).toBeNull();
		expect(screen.queryByText('Drive')).toBeNull();
		expect(screen.getByText('Keyboard shortcuts')).toBeInTheDocument();
		expect(screen.getByText('Settings')).toBeInTheDocument();
	});

	it('exposes combobox, listbox, option, and aria-activedescendant ARIA semantics', async () => {
		render(CommandPalette, { open: true });

		const input = screen.getByRole('combobox');
		const listbox = screen.getByRole('listbox');
		expect(input.getAttribute('aria-expanded')).toBe('true');
		expect(input.getAttribute('aria-controls')).toBe(listbox.id);

		const options = screen.getAllByRole('option');
		expect(options.length).toBeGreaterThan(2);
		expect(options[0].getAttribute('aria-selected')).toBe('true');
		expect(input.getAttribute('aria-activedescendant')).toBe(options[0].id);

		await fireEvent.keyDown(input, { key: 'ArrowDown' });
		expect(options[0].getAttribute('aria-selected')).toBe('false');
		expect(options[1].getAttribute('aria-selected')).toBe('true');
		expect(input.getAttribute('aria-activedescendant')).toBe(options[1].id);

		await fireEvent.keyDown(input, { key: 'ArrowUp' });
		expect(options[0].getAttribute('aria-selected')).toBe('true');
		expect(input.getAttribute('aria-activedescendant')).toBe(options[0].id);
	});

	it('leaves IME candidate arrows and canceled navigation to the input', async () => {
		render(CommandPalette, { open: true });
		const input = screen.getByRole('combobox');
		const [, second] = screen.getAllByRole('option');
		await fireEvent.keyDown(input, { key: 'ArrowDown' });
		expect(input).toHaveAttribute('aria-activedescendant', second.id);

		expect(await fireEvent.keyDown(input, { key: 'ArrowDown', isComposing: true })).toBe(true);
		expect(input).toHaveAttribute('aria-activedescendant', second.id);
		expect(await fireEvent.keyDown(input, { key: 'ArrowUp', keyCode: 229 })).toBe(true);
		expect(input).toHaveAttribute('aria-activedescendant', second.id);
		const canceled = new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true });
		canceled.preventDefault();
		await fireEvent(input, canceled);
		expect(second).toHaveAttribute('aria-selected', 'true');
	});

	it('keeps IME and canceled palette shortcuts out of the document toggle handler', async () => {
		const onClose = vi.fn();
		const toggle = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });
		const input = screen.getByRole('combobox');
		document.addEventListener('keydown', toggle);
		try {
			expect(await fireEvent.keyDown(input, { key: 'k', ctrlKey: true, isComposing: true })).toBe(true);
			expect(await fireEvent.keyDown(input, { key: 'k', metaKey: true, keyCode: 229 })).toBe(true);
			const canceled = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true });
			canceled.preventDefault();
			await fireEvent(input, canceled);
			expect(onClose).not.toHaveBeenCalled();
			expect(toggle).not.toHaveBeenCalled();
		} finally {
			document.removeEventListener('keydown', toggle);
		}
	});

	it('ignores IME and canceled Enter events, then runs the selected command once on plain Enter', async () => {
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });
		const input = screen.getByRole('combobox');
		input.focus();
		await fireEvent.input(input, { target: { value: '云盘' } });

		expect(await fireEvent.keyDown(input, { key: 'Enter', isComposing: true })).toBe(true);
		expect(await fireEvent.keyDown(input, { key: 'Enter', isComposing: false, keyCode: 229 })).toBe(true);
		const canceled = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
		canceled.preventDefault();
		await fireEvent(input, canceled);
		expect(gotoMock).not.toHaveBeenCalled();
		expect(onClose).not.toHaveBeenCalled();

		expect(await fireEvent.keyDown(input, { key: 'Enter' })).toBe(false);
		expect(gotoMock).toHaveBeenCalledTimes(1);
		expect(gotoMock).toHaveBeenCalledWith('/drive');
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('moves option focus with arrows and leaves Enter to the focused button', async () => {
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });
		await waitFor(() => expect(screen.getByRole('combobox')).toHaveFocus());
		const [first, second] = screen.getAllByRole('option');
		second.focus();
		await fireEvent.keyDown(second, { key: 'ArrowUp' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(second).toHaveFocus();
		expect(second).toHaveAttribute('aria-selected', 'true');

		expect(await fireEvent.keyDown(second, { key: 'Enter' })).toBe(true);
		expect(onClose).not.toHaveBeenCalled();
		await fireEvent.click(second);
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('resets selectedIndex to 0 on query edit and scrolls active option into view', async () => {
		const scrollSpy = vi.fn();
		Element.prototype.scrollIntoView = scrollSpy;

		render(CommandPalette, { open: true });
		const input = screen.getByRole('combobox');

		await fireEvent.keyDown(input, { key: 'ArrowDown' });
		await fireEvent.keyDown(input, { key: 'ArrowDown' });
		const optionsBefore = screen.getAllByRole('option');
		expect(optionsBefore[2].getAttribute('aria-selected')).toBe('true');
		expect(scrollSpy).toHaveBeenCalledWith({ block: 'nearest' });

		await fireEvent.input(input, { target: { value: 'Calendar' } });
		await tick();
		const optionsAfter = screen.getAllByRole('option');
		expect(optionsAfter[0].getAttribute('aria-selected')).toBe('true');
		expect(input.getAttribute('aria-activedescendant')).toBe(optionsAfter[0].id);
	});

	it('closes on Ctrl+K and Cmd+K even while its own search input is focused', async () => {
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });
		const input = screen.getByRole('combobox');
		input.focus();

		await fireEvent.keyDown(input, { key: 'k', ctrlKey: true });
		expect(onClose).toHaveBeenCalledTimes(1);

		await fireEvent.keyDown(input, { key: 'k', metaKey: true });
		expect(onClose).toHaveBeenCalledTimes(2);
	});

	it('renders OS-aware Cmd+K vs Ctrl+K shortcut hint', () => {
		const mac = render(CommandPalette, { open: true, apple: true });
		expect(mac.getByText('⌘K')).toBeInTheDocument();
		mac.unmount();

		const win = render(CommandPalette, { open: true, apple: false });
		expect(win.getByText('Ctrl+K')).toBeInTheDocument();
	});

	it.each(['send_as', 'send_on_behalf', 'full_access'])('composes in the selected shared mailbox with %s', async (grant) => {
		page.url.searchParams.set('mbx', '43');
		jmapSession.set(sharedSession(grant));
		render(CommandPalette, { open: true });

		await fireEvent.click(await screen.findByText('Compose'));
		expect(get(composeStore).sessions.map((session) => session.opts)).toEqual([
			{ accountId: '43', from: 'team@example.test' },
		]);
	});

	it.each(['43', 'missing', '42', ''])('never falls back to personal compose for an unavailable workspace "%s"', async (id) => {
		page.url.searchParams.set('mbx', id);
		jmapSession.set(sharedSession(id === '43' ? 'read' : 'send_as'));
		render(CommandPalette, { open: true });

		expect(screen.getByText('Inbox')).toBeInTheDocument();
		const input = screen.getByRole('combobox');
		await fireEvent.input(input, { target: { value: 'compose' } });
		expect(screen.queryByText('Compose')).toBeNull();
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(get(composeStore).sessions).toHaveLength(0);
	});

	it('rejects a personal Compose click after switching to a shared workspace', () => {
		jmapSession.set(sharedSession('send_as'));
		render(CommandPalette, { open: true });
		const compose = screen.getByText('Compose');

		page.url.searchParams.set('mbx', '43');
		compose.click();
		expect(get(composeStore).sessions).toHaveLength(0);
	});

	it('rejects a stale Compose click when the shared grant is withdrawn', async () => {
		page.url.searchParams.set('mbx', '43');
		jmapSession.set(sharedSession('send_as'));
		render(CommandPalette, { open: true });
		const compose = await screen.findByText('Compose');

		jmapSession.set(sharedSession('read'));
		compose.click();
		expect(get(composeStore).sessions).toHaveLength(0);
		await tick();
		expect(screen.queryByText('Compose')).toBeNull();
	});

	it('opens compose via composeStore and focuses real search input without dead shortcut events', async () => {
		const shortcutSpy = vi.fn();
		document.addEventListener('shortcut:reply', shortcutSpy);

		const searchInput = document.createElement('input');
		searchInput.setAttribute('data-mail-search', '');
		searchInput.setAttribute('aria-label', '邮件搜索');
		document.body.appendChild(searchInput);

		let isOpen = true;
		const onClose = vi.fn(() => {
			isOpen = false;
		});
		const { rerender } = render(CommandPalette, { open: isOpen, onclose: onClose });

		await fireEvent.click(screen.getByText('Compose'));
		expect(get(composeStore).sessions).toHaveLength(1);
		expect(get(composeStore).sessions[0].opts).toEqual({});
		expect(gotoMock).not.toHaveBeenCalledWith('/inbox?compose=1');
		expect(onClose).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByText('Search mail'));
		await rerender({ open: false, onclose: onClose });
		await waitFor(() => expect(document.activeElement).toBe(searchInput));
		expect(shortcutSpy).not.toHaveBeenCalled();

		searchInput.remove();
		document.removeEventListener('shortcut:reply', shortcutSpy);
	});

	it('omits Search mail in Scheduled and offers it again on the next regular open', async () => {
		const scheduled = document.createElement('div');
		scheduled.setAttribute('data-mail-scheduled', '');
		document.body.appendChild(scheduled);
		try {
			const view = render(CommandPalette, { open: true });
			expect(screen.queryByText('Search mail')).toBeNull();
			expect(screen.getByText('Inbox')).toBeVisible();
			await view.rerender({ open: false });
			scheduled.remove();
			await view.rerender({ open: true });
			expect(screen.getByText('Search mail')).toBeVisible();
		} finally {
			scheduled.remove();
		}
	});

	it('invokes onShowShortcuts when Keyboard shortcuts command is selected', async () => {
		const onShowShortcuts = vi.fn();
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose, onShowShortcuts });

		await fireEvent.click(screen.getByText('Keyboard shortcuts'));
		expect(onShowShortcuts).toHaveBeenCalledTimes(1);
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('closes on Escape key', async () => {
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });

		const dialog = screen.getByRole('dialog');
		await fireEvent.keyDown(dialog, { key: 'Escape' });

		expect(onClose).toHaveBeenCalled();
	});

	it('exposes modal a11y semantics (aria-modal + labelledby title)', () => {
		render(CommandPalette, { open: true });
		const dialog = screen.getByRole('dialog');
		expect(dialog.getAttribute('aria-modal')).toBe('true');
		const labelledBy = dialog.getAttribute('aria-labelledby');
		expect(labelledBy).toBeTruthy();
		const title = labelledBy ? document.getElementById(labelledBy) : null;
		expect(title?.textContent).toBe('Command palette');
	});

	it('navigates via goto (not window.location) for in-app routes', async () => {
		gotoMock.mockClear();
		const onClose = vi.fn();
		const path = page.url.pathname;
		try {
			page.url.pathname = '/drive';
			render(CommandPalette, { open: true, onclose: onClose });
			await fireEvent.click(screen.getByText('Inbox'));
			expect(gotoMock).toHaveBeenCalledWith('/inbox');
			expect(onClose).toHaveBeenCalled();
		} finally {
			page.url.pathname = path;
		}
	});

	it.each(['Inbox', 'Sent', 'Drafts'])('keeps the current shared mailbox for %s and omits personal Starred', async label => {
		page.url.searchParams.set('mbx', '43');
		page.url.searchParams.set('t', 'old-thread');
		page.url.searchParams.set('keep', '1');
		jmapSession.set(sharedSession('read'));
		try {
			render(CommandPalette, { open: true });
			expect(screen.queryByText('Starred')).toBeNull();
			await fireEvent.click(screen.getByText(label));
			expect(gotoMock).toHaveBeenCalledWith('/inbox?mbx=43&keep=1&folder=' + label.toLowerCase());
		} finally {
			page.url.searchParams.delete('t');
			page.url.searchParams.delete('keep');
		}
	});

	it('ignores a stale personal Starred action after a workspace change', () => {
		render(CommandPalette, { open: true });
		const starred = screen.getByText('Starred');
		page.url.searchParams.set('mbx', '43');
		starred.click();
		expect(gotoMock).not.toHaveBeenCalled();
	});

	it('selects the mounted personal Inbox explicitly, including on the same URL', async () => {
		render(CommandPalette, { open: true });
		await fireEvent.click(screen.getByText('Inbox'));
		expect(gotoMock).toHaveBeenCalledWith('/inbox?folder=inbox');
	});

	it('returns focus to the trigger when closed via shared focusTrap', async () => {
		const trigger = document.createElement('button');
		trigger.textContent = 'open palette';
		document.body.appendChild(trigger);
		trigger.focus();
		expect(document.activeElement).toBe(trigger);

		const { rerender } = render(CommandPalette, { open: true });
		await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('combobox')));
		await rerender({ open: false });
		expect(document.activeElement).toBe(trigger);

		trigger.remove();
	});

	it('traps Tab within the palette', async () => {
		render(CommandPalette, { open: true });
		const dialog = screen.getByRole('dialog');
		await fireEvent.keyDown(dialog, { key: 'Tab' });
		expect(screen.getByRole('dialog')).toBeTruthy();
	});
	it('uses defined --tracking-caps token without var() fallback literals in styles', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/CommandPalette.svelte'),
			'utf-8'
		);
		const css = src.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? '';
		expect(css).not.toContain('--tracking-label');
		expect(css).not.toMatch(/var\(--[a-z0-9-]+,\s*[^)]+\)/);
		expect(css).toContain('var(--tracking-caps)');
	});

	it('navigates to the granted identity page from the auth admin command', async () => {
		user.set({ email: 'operator@example.test', isAdmin: true, hasMailbox: false });
		jmapSession.set({
			apiUrl: '/jmap',
			downloadUrl: '/blobs/{blobId}',
			uploadUrl: '/upload',
			eventSourceUrl: '/events',
			state: 's1',
			accounts: {},
			primaryAccounts: {},
			username: 'operator@example.test',
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['mail', 'auth'], permissions: ['queue.read', 'identity.write'] },
				},
			},
			effectiveCapabilities: {
				apps: {
					mail: false,
					calendar: false,
					contacts: false,
					tasks: false,
					approvals: false,
					drive: false,
					chat: false,
					meet: false,
				},
				features: {},
			},
		} as never);
		const onClose = vi.fn();
		render(CommandPalette, { open: true, onclose: onClose });

		await fireEvent.click(screen.getByText('Auth admin'));
		expect(gotoMock).toHaveBeenCalledWith('/admin/identity');
		expect(onClose).toHaveBeenCalled();
	});
});

describe('CommandPalette welcome-tour command', () => {
	beforeEach(async () => {
		await loadLocale('en');
		setLocale('en');
		user.set(null);
		jmapSession.set(MEMBER_CAPS_SESSION);
	});

	afterEach(() => {
		tour.consumeRequest();
		jmapSession.set(null);
	});

	it('keeps explicit replay through the first Inbox auto-request', async () => {
		const navigation = Promise.withResolvers<void>();
		gotoMock.mockReturnValueOnce(navigation.promise);
		render(CommandPalette, { open: true, onclose: vi.fn() });
		await fireEvent.click(screen.getByText('Show welcome tour'));
		expect(tour.tourRequest.pending).toBe(true);
		tour.requestTour(false);
		navigation.resolve();
		await tick();
		expect(tour.tourRequest).toMatchObject({ pending: true, force: true });
	});

	it('runs requestTour(true) and navigates to /inbox', async () => {
		gotoMock.mockClear();
		tour.consumeRequest();
		render(CommandPalette, { open: true, onclose: () => {} });
		await fireEvent.click(screen.getByText('Show welcome tour'));
		expect(gotoMock).toHaveBeenCalledWith('/inbox');
		expect(tour.tourRequest.pending).toBe(true);
		expect(tour.tourRequest.force).toBe(true);
	});
});
