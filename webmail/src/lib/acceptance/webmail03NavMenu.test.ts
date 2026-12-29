import { describe, expect, it } from 'vitest';
import {
	assessWebmail03Page as assess,
	projectWebmail03NavMenu as project,
	type Webmail03Page,
	type Webmail03Snapshot,
} from './webmail03NavMenu';

const capabilities = Object.freeze({
	mail: true, calendar: true, contacts: true, tasks: true, notes: true, approvals: true,
	drive: true, chat: true, meet: true, agentAccess: true, assist: true,
});
const admin = {
	role: 'admin',
	discovery: 'ready',
	features: capabilities,
	entitlements: capabilities,
	consoles: ['mail', 'system', 'logs', 'auth', 'access'],
	permissions: ['domains.read', 'system.config', 'audit.read', 'users.read', 'identity.write', 'roles.manage'],
	adminPages: [
		'/admin', '/admin/mam/devices', '/admin/system', '/admin/system/welcome-email',
		'/admin/office', '/admin/audit', '/admin/users', '/admin/identity', '/admin/roles',
		'/admin/scope-sets',
	],
	counts: { chat: 125, approvals: 3 },
	pathname: '/admin/users',
} as const satisfies Webmail03Snapshot;

function current(pathname: string) {
	const nav = project({ ...admin, pathname });
	return [
		nav.targets.filter((item) => item.current).map((item) => item.labelKey),
		nav.sidebar.filter((item) => item.current).map((item) => item.path),
	];
}

describe('W03 visibility and route ownership (#893)', () => {
	it('keeps rollout off and leaves no private destinations without a session', () => {
		const empty = project();
		expect(empty).toMatchObject({
			rolloutEnabled: false, liveVerification: 'pending', targets: [], actions: [],
			sidebar: [], badgeReads: [], globalMenuKey: null, consoleMenuKey: null,
			home: { path: '/', labelKey: 'login.title' }, assist: null,
		});
		expect(project({ ...admin, role: 'anonymous', pathname: '/' })).toEqual(empty);
		expect(project(admin).rolloutEnabled).toBe(false);
	});

	it('discards all old grants during discovery, failure and session replacement', () => {
		for (const discovery of ['loading', 'failed', 'stale'] as const) {
			const nav = project({ ...admin, discovery });
			expect(nav).toEqual(project({ role: 'admin', discovery, pathname: '/unknown' }));
			expect(nav.targets).toEqual([]);
			expect(nav.badgeReads).toEqual([]);
			expect(nav.retry).toBe(discovery === 'failed');
		}
	});

	it('projects only explicitly enabled guest apps even with stale member and admin data', () => {
		const guest = project({ ...admin, role: 'guest' });
		expect(guest).toEqual(project({
			role: 'guest', discovery: 'ready', pathname: '/unknown',
			features: { chat: true, meet: true }, entitlements: { chat: true, meet: true },
			counts: { chat: 125 },
		}));
		expect(guest.targets.map((item) => item.path)).toEqual(['/chat', '/meet']);
		expect(guest.actions).toEqual(['command_palette.toggle_theme', 'shell.sign_out']);
		expect(guest.badgeReads).toEqual(['chat']);
		expect(guest.home).toEqual({ path: '/chat', labelKey: 'app.chat' });
		expect(guest.titleKey).toBe('shell.view_unknown');
	});

	it('never reads or serializes a hidden count, including on a direct deep link', () => {
		const counts = {
			get chat(): number { throw new Error('hidden chat read'); },
			get approvals(): number { throw new Error('hidden approval read'); },
		};
		const nav = project({
			...admin, role: 'member', pathname: '/chat', counts,
			features: { chat: false, approvals: true }, entitlements: { chat: true },
		});
		expect(nav).toEqual(project({ role: 'member', discovery: 'ready', pathname: '/unknown' }));
		expect(nav.home).toEqual({ path: '/apps', labelKey: 'shell.page.apps' });
		expect(nav.targets).toEqual([]);
		expect(nav.badgeReads).toEqual([]);
	});

	it('shares positive pending counts and localized name keys, excluding impersonated approvals', () => {
		const nav = project(admin);
		expect(nav.badgeReads).toEqual(['approvals', 'chat']);
		expect(nav.targets.filter((item) => item.pending)).toEqual([
			{ path: '/approvals', labelKey: 'app.approvals', current: false,
				pending: { count: 3, labelKey: 'shell.view_pending' } },
			{ path: '/chat', labelKey: 'app.chat', current: false,
				pending: { count: 125, labelKey: 'shell.view_pending' } },
		]);
		const acting = project({ ...admin, impersonating: true, counts: { chat: 0, approvals: 91 } });
		expect(acting.badgeReads).toEqual(['chat']);
		expect(acting.targets.some((item) => item.pending)).toBe(false);
		for (const count of [-1, 1.5, NaN, Infinity]) {
			expect(project({ ...admin, counts: { chat: count } }).targets.some((item) => item.pending)).toBe(false);
		}
	});

	it('exposes five named switch targets with one permitted Auth destination across entry points', () => {
		const nav = project(admin);
		expect(nav.targets.filter((item) => item.path.startsWith('/admin'))).toEqual([
			{ path: '/admin', labelKey: 'admin.console.mail', current: false },
			{ path: '/admin/system', labelKey: 'admin.console.system', current: false },
			{ path: '/admin/audit', labelKey: 'admin.console.logs', current: false },
			{ path: '/admin/users', labelKey: 'admin.console.auth', current: true },
			{ path: '/admin/roles', labelKey: 'admin.console.access', current: false },
		]);
		const restricted = project({ ...admin, adminPages: ['/admin/identity'] });
		expect(restricted.targets.find((item) => item.labelKey === 'admin.console.auth')?.path)
			.toBe('/admin/identity');
		expect(restricted.titleKey).toBe('shell.view_unknown');
		expect(restricted.sidebar).toEqual([]);
		expect(JSON.stringify(restricted)).not.toContain('/admin/users');
	});

	it('requires the role, console, reachable page and applicable item permission independently', () => {
		for (const restriction of [{ role: 'member' }, { consoles: [] }, { adminPages: [] }] as const) {
			const nav = project({ ...admin, ...restriction });
			expect(nav).toEqual(project({ ...admin, role: 'member', pathname: '/unknown' }));
		}
		const office = { ...admin, pathname: '/admin/office', adminPages: ['/admin/office'] };
		expect(project(office)).toEqual(project({ ...admin, adminPages: [], pathname: '/unknown' }));
		for (const grant of ['office.manage', 'office.view']) {
			expect(project({ ...office, permissions: [grant] }).titleKey).toBe('admin.sidebar.office');
		}
		const scopes = { ...admin, pathname: '/admin/scope-sets' };
		expect(JSON.stringify(project(scopes))).not.toContain('scope-sets');
		expect(project({ ...scopes, permissions: ['scope_sets.manage'] }).titleKey).toBe('admin.sidebar.scope_sets');
		expect(project({ ...admin, role: 'member', pathname: '/admin/my-roles' }).consoleMenuKey).toBeNull();
	});

	it('never infers console, page or permission grants from substrings of a scalar', () => {
		const users = { ...admin, adminPages: ['/admin/users'] };
		const office = { ...admin, pathname: '/admin/office', adminPages: ['/admin/office'] };
		for (const input of [
			{ ...users, consoles: 'auth-extra' },
			{ ...users, adminPages: '/admin/users/other' },
			{ ...office, permissions: 'office.view.extra' },
		]) {
			expect(project(input as unknown as Webmail03Snapshot)).toMatchObject({
				titleKey: 'shell.view_unknown', sidebar: [], consoleMenuKey: null, assist: null,
			});
		}
	});

	it('recomputes the most specific single selection on forward and back without prefix collisions', () => {
		expect(current('/inbox')).toEqual([['app.mail'], []]);
		expect(current('/admin')).toEqual([['admin.console.mail'], ['/admin']]);
		expect(current('/admin/system')).toEqual([['admin.console.system'], ['/admin/system']]);
		expect(current('/admin/system/welcome-email/?preview=1')).toEqual([
			['admin.console.system'], ['/admin/system/welcome-email'],
		]);
		expect(current('/admin/system')).toEqual([['admin.console.system'], ['/admin/system']]);
		expect(current('/admin/systematic')).toEqual([[], []]);
		expect(current('/admin/auth')).toEqual([[], []]);
		const hidden = project({ ...admin, adminPages: ['/admin/system'], pathname: '/admin/system/welcome-email' });
		expect(hidden.titleKey).toBe('shell.view_unknown');
		expect(hidden.consoleMenuKey).toBeNull();
	});

	it('selects static task names without reflecting content or defaulting to Mail', () => {
		for (const [pathname, key] of [
			['/apps', 'shell.page.apps'],
			['/directory', 'shell.page.directory'],
			['/agent/confirm/private-id', 'shell.page.agent_confirm'],
			['/agent/oauth/authorize?client=private-id', 'shell.page.agent_oauth_authorize'],
			['/unknown#private-id', 'shell.view_unknown'],
		] as const) {
			const nav = project({ ...admin, pathname });
			expect(nav.titleKey).toBe(key);
			expect(current(pathname)).toEqual([[], []]);
			expect(JSON.stringify(nav)).not.toContain('private-id');
		}
		const detail = project({ ...admin, pathname: '/admin/identity/people/private-id' });
		expect(detail.titleKey).toBe('shell.page.admin_identity_person_details');
		expect(JSON.stringify(detail)).not.toContain('private-id');
		const denied = project({ ...admin, features: {}, pathname: '/agent/confirm/private-id' });
		expect(denied.titleKey).toBe('shell.view_unknown');
	});

	it('pairs recovery labels with the permitted home and distinguishes retry from a missing page', () => {
		const guest = project({ ...admin, role: 'guest', entitlements: { meet: true }, error: 'not-found' });
		expect(guest.home).toEqual({ path: '/meet', labelKey: 'app.meet' });
		expect(guest.retry).toBe(false);
		expect(guest.titleKey).toBe('errors.not_found.title');
		expect(project({ ...admin, error: 'temporary' })).toMatchObject({
			home: { path: '/inbox', labelKey: 'app.mail' }, retry: true, titleKey: 'errors.route.title',
		});
	});

	it('freezes nested results without freezing caller data', () => {
		const counts = { chat: 7 };
		const nav = project({ ...admin, counts });
		counts.chat = 42;
		expect(nav.targets.find((item) => item.path === '/chat')?.pending?.count).toBe(7);
		function checkFrozen(value: unknown): void {
			if (typeof value !== 'object' || value === null) return;
			expect(Object.isFrozen(value)).toBe(true);
			for (const child of Object.values(value)) checkFrozen(child);
		}
		checkFrozen(nav);
	});
});

const globalDrawer = {
	trigger: { x: 0, y: 0, width: 44, height: 44 },
	focusEntered: true, tabContained: true, escapeReturnedTo: 'global',
} as const;
const consoleDrawer = {
	...globalDrawer, trigger: { ...globalDrawer.trigger, x: 44 }, escapeReturnedTo: 'console',
} as const;
const assist = {
	trigger: { x: 100, y: 0, width: 44, height: 44 },
	protectedAreas: [{ x: 0, y: 44, width: 300, height: 200 }],
	fontPx: 13, lightContrast: 4.5, darkContrast: 4.5, forcedColorsUsable: true,
	replyLocale: 'en', announcements: ['reply', 'error'], focusRestored: true,
} as const;
const region = {
	name: 'Devices', tabStops: 1, keyboardReachedEnd: true, touchReachedEnd: true, canExit: true,
	table: {
		actionsLabel: 'Actions', selectRowLabel: 'Select row', selectAllLabel: 'Select all',
		selectionScopePreserved: true,
	},
} as const;
const phone = {
	width: 320, height: 480, coarsePointer: false, controls: [],
	drawers: { global: globalDrawer, console: consoleDrawer },
	navigationEndReachable: true, mainCount: 1, skipFocusedMain: true, headingLevels: [1, 2, 3, 2],
	scrollRegions: [region], assist,
} as const satisfies Webmail03Page;

describe('W03 synthetic layout and feedback', () => {
	const nav = project(admin);

	it('requires boolean evidence for navigation, focus and feedback', () => {
		const failed = 'false' as unknown as boolean;
		const global = { ...globalDrawer, focusEntered: failed, tabContained: failed };
		const table = { ...region.table, selectionScopePreserved: failed };
		expect(assess(nav, {
			...phone, navigationEndReachable: failed, skipFocusedMain: failed,
			drawers: { ...phone.drawers, global },
			assist: { ...assist, forcedColorsUsable: failed, focusRestored: failed },
			notification: { visible: 1, announcements: 1, undoOffered: failed, undoTabStops: 1 },
			scrollRegions: [{ ...region, keyboardReachedEnd: failed, touchReachedEnd: failed, canExit: failed, table }],
		})).toEqual([
			'navigation-clipped', 'drawer-focus', 'assist-readability', 'assist-feedback',
			'main-focus', 'notification', 'scroll-region', 'table-actions',
		]);
	});

	it('reports missing layout measurements even when the other entries pass', () => {
		const headingLevels = [1];
		headingLevels.length = 2;
		const boxes = new Array<typeof assist.trigger>(1);
		expect(assess(nav, { ...phone, headingLevels })).toEqual(['heading']);
		expect(assess(nav, { ...phone, controls: boxes })).toEqual(['hit-area']);
		expect(assess(nav, { ...phone, scrollRegions: new Array<typeof region>(1) })).toEqual(['scroll-region']);
		expect(assess(nav, { ...phone, assist: { ...assist, protectedAreas: boxes } })).toEqual(['assist-obstruction']);
		const trigger = null as unknown as typeof assist.trigger;
		const global = { ...globalDrawer, trigger };
		expect(assess(nav, { ...phone, drawers: { ...phone.drawers, global } })).toEqual(['missing-trigger']);
		expect(assess(nav, { ...phone, assist: { ...assist, trigger } })).toEqual(['missing-trigger', 'assist-obstruction']);
	});

	it('requires distinct reachable menu triggers and restores the right focus on Escape', () => {
		expect(nav.globalMenuKey).toBe('shell.view_menu');
		expect(nav.consoleMenuKey).toBe('admin.sidebar.open_menu');
		for (const width of [320, 390, 640, 767, 767.5]) {
			const view = { ...phone, width, height: 360 };
			expect(assess(nav, view)).toEqual([]);
			expect(assess(nav, { ...view, drawers: { global: globalDrawer } })).toEqual(['missing-trigger']);
		}
		const drawers = { global: globalDrawer, console: globalDrawer };
		expect(assess(nav, { ...phone, drawers })).toEqual(['drawer-focus', 'overlap']);
		expect(assess(nav, {
			...phone, drawers: { ...drawers, console: { ...consoleDrawer, tabContained: false } },
		})).toEqual(['drawer-focus']);
	});

	it('enforces both dimensions below 768 or on coarse pointers and preserves fine desktop density', () => {
		const desktop = { ...phone, width: 768, drawers: {} };
		for (const [width, height] of [[43, 44], [44, 43], [18, 26]] as const) {
			const controls = [{ x: 0, y: 100, width, height }];
			expect(assess(nav, { ...desktop, controls })).toEqual([]);
			expect(assess(nav, { ...phone, width: 767, controls })).toEqual(['hit-area']);
			expect(assess(nav, { ...phone, width: 767.5, controls })).toEqual(['hit-area']);
			expect(assess(nav, { ...desktop, coarsePointer: true, controls })).toEqual(['hit-area']);
			expect(assess(nav, { ...desktop, coarsePointer: null as unknown as boolean, controls })).toEqual(['hit-area']);
		}
		expect(assess(nav, { ...phone, controls: [{ x: 277, y: 50, width: 44, height: 44 }] }))
			.toEqual(['hit-area']);
	});

	it('checks the end of the navigation even in short desktop views', () => {
		for (const [width, height] of [[1024, 600], [1280, 600], [1024, 480]] as const) {
			const view = { ...phone, width, height, drawers: {} };
			expect(assess(nav, view)).toEqual([]);
			expect(assess(nav, { ...view, navigationEndReachable: false })).toEqual(['navigation-clipped']);
		}
	});

	it('detects duplicate landmarks, broken heading sequences and repeated undo or speech', () => {
		const notification = { visible: 1, announcements: 1, undoOffered: true, undoTabStops: 1 };
		expect(assess(nav, { ...phone, notification })).toEqual([]);
		for (const headingLevels of [[], [0], [2], [1, 1], [1, 3]]) {
			expect(assess(nav, { ...phone, headingLevels })).toEqual(['heading']);
		}
		expect(assess(nav, {
			...phone, mainCount: 2, notification: { ...notification, announcements: 2, undoTabStops: 2 },
		})).toEqual(['main-focus', 'notification']);
	});

	it('rejects unnamed or trapped wide regions, repeated focus and ambiguous selection scope', () => {
		const missing = undefined as unknown as string;
		for (const change of [{ name: ' ' }, { name: missing }, { tabStops: 2 }, { canExit: false },
			{ keyboardReachedEnd: false }, { touchReachedEnd: false }]) {
			expect(assess(nav, { ...phone, scrollRegions: [{ ...region, ...change }] })).toEqual(['scroll-region']);
		}
		for (const change of [{ actionsLabel: '' }, { actionsLabel: missing }, { selectRowLabel: 'Select all' },
			{ selectionScopePreserved: false }]) {
			const table = { ...region.table, ...change };
			expect(assess(nav, { ...phone, scrollRegions: [{ ...region, table }] })).toEqual(['table-actions']);
		}
	});

	it('rejects invalid Assist protected areas even when they appear clear of the trigger', () => {
		const area = Object.freeze({ x: 0, y: 44, width: 0.5, height: 0.5 });
		const check = (box: NonNullable<Webmail03Page['assist']>['protectedAreas'][number]) => assess(nav, {
			...phone, assist: { ...assist, protectedAreas: [...assist.protectedAreas, box] },
		});
		expect(check(area)).toEqual([]);
		for (const field of ['x', 'y', 'width', 'height'] as const) {
			for (const value of [-1, NaN, Infinity]) {
				expect(check({ ...area, [field]: value })).toEqual(['assist-obstruction']);
			}
		}
		expect(check({ ...area, width: 0 })).toEqual(['assist-obstruction']);
		expect(check({ ...area, height: 0 })).toEqual(['assist-obstruction']);
	});

	it('keeps Assist clear of work and checks color modes, reply language and incremental speech', () => {
		for (const locale of ['zh', 'de', 'en'] as const) {
			const local = project({ ...admin, locale, pathname: '/admin/identity/sources/new' });
			expect(local.assist?.replyLocale).toBe(locale);
			expect(assess(local, { ...phone, assist: { ...assist, replyLocale: locale } })).toEqual([]);
		}
		expect(assess(nav, { ...phone, assist: { ...assist, lightContrast: 21, darkContrast: 21 } })).toEqual([]);
		for (const change of [{ fontPx: 12 }, { darkContrast: 4.49 }, { lightContrast: NaN },
			{ lightContrast: 21.01 }, { darkContrast: 21.01 }, { forcedColorsUsable: false }]) {
			expect(assess(nav, { ...phone, assist: { ...assist, ...change } })).toEqual(['assist-readability']);
		}
		for (const change of [{ replyLocale: 'de' }, { announcements: ['history', 'reply', 'error'] },
			{ announcements: ['reply'] }, { focusRestored: false }] as const) {
			expect(assess(nav, { ...phone, assist: { ...assist, ...change } })).toEqual(['assist-feedback']);
		}
		const covered = { ...assist, trigger: { ...assist.trigger, y: 43 } };
		expect(assess(nav, { ...phone, assist: covered })).toEqual(['assist-obstruction']);
		const disabled = project({ ...admin, features: { ...capabilities, assist: false } });
		expect(disabled.assist).toBeNull();
		expect(assess(disabled, phone)).toEqual(['assist-visibility']);
	});
});
