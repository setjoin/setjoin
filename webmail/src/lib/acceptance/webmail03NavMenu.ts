import { SvelteSet } from 'svelte/reactivity';
import { CONSOLES, type ConsoleId } from '../admin/consoles';
import { GUEST_APPS, RAIL_ADMIN, RAIL_APPS } from '../nav/navConfig';
import type { AppId } from '../types/jmap';
import { hasGrant, hasMissingEntry } from './evidenceBounds';

type Locale = 'en' | 'zh' | 'de';
type Capability = AppId | 'agentAccess' | 'assist';
type Badge = 'chat' | 'approvals';

/** Synthetic inputs for one discovery generation. The server owns effective access. */
export interface Webmail03Snapshot {
	readonly role?: 'anonymous' | 'guest' | 'member' | 'admin';
	readonly discovery?: 'loading' | 'failed' | 'stale' | 'ready';
	readonly features?: Readonly<Partial<Record<Capability, boolean>>>;
	readonly entitlements?: Readonly<Partial<Record<Capability, boolean>>>;
	readonly consoles?: readonly ConsoleId[];
	/** Explicitly reachable sidebar roots in this fixture, independent of console membership. */
	readonly adminPages?: readonly string[];
	readonly permissions?: readonly string[];
	readonly impersonating?: boolean;
	readonly counts?: Readonly<Partial<Record<Badge, number>>>;
	readonly locale?: Locale;
	readonly pathname?: string;
	readonly error?: 'not-found' | 'temporary';
}

interface Target {
	readonly path: string;
	readonly labelKey: string;
	/** Single source for both visual selection and aria-current. */
	readonly current: boolean;
	readonly pending?: Readonly<{ count: number; labelKey: 'shell.view_pending' }>;
}

function visibleConsoles(input: Webmail03Snapshot) {
	return RAIL_ADMIN.flatMap(({ id, path }) => {
		if (!hasGrant(input.consoles, id)) return [];
		const definition = CONSOLES.find((entry) => entry.id === id);
		if (!definition) return [];
		const items = definition.items.filter((item) => {
			if (!hasGrant(input.adminPages, item.path)) return false;
			const required = item.perm;
			if (!required) return true;
			const alternatives = typeof required === 'string' ? [required] : required;
			return alternatives.some((key) => hasGrant(input.permissions, key));
		});
		const landing = items.find((item) => item.path === path) ?? items[0];
		return landing ? [{ path: landing.path, labelKey: definition.label, items }] : [];
	});
}

// Match only known detail shapes. Never pass identifiers or the requested URL to a label.
function adminDetail(path: string) {
	if (/^\/admin\/mam\/devices\/[^/]+$/.test(path)) {
		return { root: '/admin/mam/devices', key: 'shell.page.admin_mam_device_details' };
	}
	if (path === '/admin/identity/sources/new') {
		return { root: '/admin/identity', key: 'shell.page.admin_identity_source_new' };
	}
	if (/^\/admin\/identity\/people\/[^/]+$/.test(path)) {
		return { root: '/admin/identity', key: 'shell.page.admin_identity_person_details' };
	}
	return null;
}

/** Expected presentation only. No store reads, navigation, network or authorization decisions. */
export function projectWebmail03NavMenu(input: Webmail03Snapshot = {}) {
	const locale = input.locale ?? 'en';
	const member = input.role === 'member' || input.role === 'admin';
	const signedIn = member || input.role === 'guest';
	const ready = signedIn && input.discovery === 'ready';
	const enabled = (id: Capability) =>
		ready && input.features?.[id] === true && input.entitlements?.[id] === true;
	const [pathname = ''] = (input.pathname ?? '').split(/[?#]/, 1);
	const path = pathname.replace(/\/+$/, '') || '/';
	const apps = RAIL_APPS.filter(({ id }) => enabled(id) && (member || GUEST_APPS.includes(id)));
	const consoles = ready && input.role === 'admin' ? visibleConsoles(input) : [];
	const detail = adminDetail(path);
	const root = detail?.root ?? path;
	const active = consoles.find(({ items }) => items.some((item) => item.path === root));
	const sidebar = Object.freeze((active?.items ?? []).map(({ path, label }) =>
		Object.freeze({ path, labelKey: label, current: path === root })
	));
	const badgeReads: Badge[] = [];
	const targets: Target[] = apps.map(({ id, path: href }) => {
		const target = { path: href, labelKey: 'app.' + id, current: path === href };
		if (id === 'chat' || (id === 'approvals' && !input.impersonating)) {
			badgeReads.push(id);
			const count = input.counts?.[id];
			if (typeof count === 'number' && Number.isSafeInteger(count) && count > 0) {
				const pending = Object.freeze({ count, labelKey: 'shell.view_pending' as const });
				return Object.freeze({ ...target, pending });
			}
		}
		return Object.freeze(target);
	});
	for (const entry of consoles) {
		targets.push(Object.freeze({
			path: entry.path, labelKey: entry.labelKey, current: entry === active,
		}));
	}

	const launcher = Object.freeze({ path: '/apps', labelKey: 'shell.page.apps' });
	const login = Object.freeze({ path: '/', labelKey: 'login.title' });
	const first = apps[0];
	const home = !signedIn ? login : first
		? Object.freeze({ path: first.path, labelKey: 'app.' + first.id })
		: launcher;
	function taskLabel() {
		if (input.error === 'not-found') return 'errors.not_found.title';
		if (input.error === 'temporary') return 'errors.route.title';
		if (!signedIn && path === '/') return login.labelKey;
		if (signedIn && path === '/apps') return launcher.labelKey;
		if (ready && member) {
			if (path === '/directory') return 'shell.page.directory';
			if (path === '/settings') return 'app.settings';
			if (path === '/admin/my-roles') return 'admin.jit.my_roles_title';
			if (enabled('agentAccess')) {
				if (/^\/agent\/confirm\/[^/]+$/.test(path)) return 'shell.page.agent_confirm';
				if (path === '/agent/oauth/authorize') return 'shell.page.agent_oauth_authorize';
			}
		}
		if (active && detail) return detail.key;
		return sidebar.find((item) => item.current)?.labelKey
			?? targets.find((item) => item.current)?.labelKey ?? 'shell.view_unknown';
	}

	const actions: string[] = [];
	if (signedIn) {
		actions.push('command_palette.toggle_theme');
		if (ready && member) actions.push('app.settings');
		actions.push('shell.sign_out');
	}
	const assist = active && enabled('assist') && !input.error
		? Object.freeze({ labelKey: 'admin.assist.title', replyLocale: locale })
		: null;
	return Object.freeze({
		rolloutEnabled: false as const,
		liveVerification: 'pending' as const,
		locale,
		// Rail, drawer, launcher, command search and remediation use the same destinations.
		targets: Object.freeze(targets),
		sidebar,
		actions: Object.freeze(actions),
		badgeReads: Object.freeze(badgeReads),
		titleKey: taskLabel(),
		home,
		retry: input.error === 'temporary' || input.discovery === 'failed',
		globalMenuKey: signedIn ? 'shell.view_menu' : null,
		consoleMenuKey: active ? 'admin.sidebar.open_menu' : null,
		assist,
	});
}

type Box = Readonly<{ x: number; y: number; width: number; height: number }>;
type Menu = 'global' | 'console';

interface Drawer {
	readonly trigger: Box;
	readonly focusEntered: boolean;
	readonly tabContained: boolean;
	readonly escapeReturnedTo: Menu;
}

/** CSS pixel measurements for one view, with drawers exercised separately. */
export interface Webmail03Page {
	readonly width: number;
	readonly height: number;
	readonly coarsePointer: boolean;
	readonly controls: readonly Box[];
	readonly drawers?: Readonly<Partial<Record<Menu, Drawer>>>;
	readonly navigationEndReachable: boolean;
	readonly mainCount: number;
	readonly skipFocusedMain: boolean;
	/** Zero represents an unnamed heading. */
	readonly headingLevels: readonly number[];
	readonly notification?: Readonly<{
		visible: number;
		announcements: number;
		undoOffered: boolean;
		undoTabStops: number;
	}>;
	readonly scrollRegions: readonly Readonly<{
		name: string;
		tabStops: number;
		keyboardReachedEnd: boolean;
		touchReachedEnd: boolean;
		canExit: boolean;
		table?: Readonly<{
			actionsLabel: string;
			selectRowLabel: string;
			selectAllLabel: string;
			selectionScopePreserved: boolean;
		}>;
	}>[];
	readonly assist?: Readonly<{
		trigger: Box;
		protectedAreas: readonly Box[];
		fontPx: number;
		lightContrast: number;
		darkContrast: number;
		forcedColorsUsable: boolean;
		replyLocale: Locale;
		announcements: readonly ('reply' | 'error' | 'history')[];
		focusRestored: boolean;
	}>;
}

function overlaps(a: Box, b: Box): boolean {
	return a.x < b.x + b.width && b.x < a.x + a.width
		&& a.y < b.y + b.height && b.y < a.y + a.height;
}

function atLeast(value: number, minimum: number): boolean {
	return Number.isFinite(value) && value >= minimum;
}

function validProtectedArea(box: Box): boolean {
	return atLeast(box.x, 0) && atLeast(box.y, 0)
		&& Number.isFinite(box.width) && box.width > 0
		&& Number.isFinite(box.height) && box.height > 0;
}

/** A synthetic check of one supplied page, including one reply followed by one failure for Assist. */
export function assessWebmail03Page(nav: ReturnType<typeof projectWebmail03NavMenu>, page: Webmail03Page) {
	const failures = new SvelteSet<string>();
	const narrow = page.width < 768;
	const touch = narrow || page.coarsePointer !== false;
	const controls = page.controls.filter(box => box != null);
	if (controls.length !== page.controls.length) failures.add('hit-area');
	if (!atLeast(page.width, 1) || !atLeast(page.height, 1)) failures.add('viewport');
	if (page.navigationEndReachable !== true) failures.add('navigation-clipped');
	for (const menu of ['global', 'console'] as const) {
		const drawer = page.drawers?.[menu];
		const visible = menu === 'global' ? nav.globalMenuKey : nav.consoleMenuKey;
		if (narrow && visible && !drawer) failures.add('missing-trigger');
		if (!drawer) continue;
		if (!visible) failures.add('unexpected-trigger');
		if (drawer.trigger) controls.push(drawer.trigger);
		else failures.add('missing-trigger');
		if (drawer.focusEntered !== true || drawer.tabContained !== true || drawer.escapeReturnedTo !== menu) {
			failures.add('drawer-focus');
		}
	}

	const assist = page.assist;
	if (Boolean(nav.assist) !== Boolean(assist)) failures.add('assist-visibility');
	if (assist && nav.assist) {
		if (assist.trigger) controls.push(assist.trigger);
		else failures.add('missing-trigger');
		if (!assist.trigger || hasMissingEntry(assist.protectedAreas) || !assist.protectedAreas.length || assist.protectedAreas.some((box) =>
			!validProtectedArea(box) || overlaps(box, assist.trigger)
		)) {
			failures.add('assist-obstruction');
		}
		if (assist.forcedColorsUsable !== true || !atLeast(assist.fontPx, 13)
			|| ![assist.lightContrast, assist.darkContrast].every(ratio => atLeast(ratio, 4.5) && ratio <= 21)) {
			failures.add('assist-readability');
		}
		const [reply, error] = assist.announcements;
		if (assist.replyLocale !== nav.assist.replyLocale || assist.focusRestored !== true
			|| assist.announcements.length !== 2 || reply !== 'reply' || error !== 'error') {
			failures.add('assist-feedback');
		}
	}

	for (const [index, box] of controls.entries()) {
		if (!atLeast(box.x, 0) || !atLeast(box.y, 0)
			|| !atLeast(box.width, touch ? 44 : 1) || !atLeast(box.height, touch ? 44 : 1)
			|| box.x + box.width > page.width || box.y + box.height > page.height) {
			failures.add('hit-area');
		}
		if (controls.some((other, i) => i < index && overlaps(box, other))) failures.add('overlap');
	}
	if (page.mainCount !== 1 || page.skipFocusedMain !== true) failures.add('main-focus');
	const levels = page.headingLevels;
	if (levels[0] !== 1 || hasMissingEntry(levels) || levels.some((level, i) =>
		!Number.isInteger(level) || level < 1 || level > 6
		|| (i > 0 && (level === 1 || level > (levels[i - 1] ?? 0) + 1))
	)) failures.add('heading');
	const notice = page.notification;
	if (notice && (notice.visible !== 1 || notice.announcements !== 1
		|| typeof notice.undoOffered !== 'boolean' || notice.undoTabStops !== (notice.undoOffered ? 1 : 0))) failures.add('notification');
	for (const region of page.scrollRegions) {
		if (!region) {
			failures.add('scroll-region');
			continue;
		}
		if (typeof region.name !== 'string' || !region.name.trim() || region.tabStops !== 1 || region.keyboardReachedEnd !== true
			|| region.touchReachedEnd !== true || region.canExit !== true) failures.add('scroll-region');
		const table = region.table;
		if (!table) continue;
		const labels = [table.actionsLabel, table.selectRowLabel, table.selectAllLabel]
			.map((label) => typeof label === 'string' ? label.trim() : '');
		if (labels.includes('') || new SvelteSet(labels).size !== 3 || table.selectionScopePreserved !== true) {
			failures.add('table-actions');
		}
	}
	return Object.freeze([...failures]);
}
