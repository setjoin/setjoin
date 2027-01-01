import { RAIL_ADMIN } from '$lib/nav/navConfig';
import type { ScopedAgentAudit } from '$lib/stores/auth';
import { CONSOLES, hasItemPermission, type ConsoleId, type ConsoleNavItem } from './consoles';

// Deep links have page grants but are not sidebar entries or landing pages.
const deepLinks: {
	id: ConsoleId;
	perm: NonNullable<ConsoleNavItem['perm']>;
	paths: string[];
	alsoRequires?: ConsoleId;
}[] = [
	{ id: 'mail', perm: 'mam.read', paths: ['abq-quarantine', 'mdm-compliance'] },
	{ id: 'mail', perm: 'mail.pipeline', paths: [
		'autodiscover-srv', 'hybrid-coexistence', 'journal-envelope', 'mailflow-loop-depth',
		'mail/accepted-domains', 'migration/preflight', 'oof-loop-guard', 'public-folders'
	] },
	{ id: 'mail', perm: 'mail.security', paths: [
		'dane-tlsa', 'dkim-rotation', 'mta-sts-cache', 'require-tls', 'security/certificates',
		'spam-verdict-floor', 'transport-dlp'
	] },
	{ id: 'mail', perm: 'compliance.write', paths: [
		'compliance/dlp-policies', 'compliance/journaling', 'compliance/recoverable-quotas',
		'dlp-rule-priority', 'ediscovery-hold', 'retention-holds', 'supervision-review'
	] },
	{ id: 'mail', perm: 'exchange.assessment.read', paths: ['exchange-migration'], alsoRequires: 'system' },
	{ id: 'auth', perm: 'identity.write', paths: ['directory/address-book-policies', 'security/auth-profiles'] },
	{ id: 'system', perm: 'apps.manage', paths: ['extensions/governance', 'system/sidecars'] },
	{ id: 'system', perm: 'backup.read', paths: ['system/recovery-status'] },
	{ id: 'system', perm: 'system.config', paths: ['system/workloads'] },
	// GET /admin/system/version accepts any platform SYSTEM_CONSOLE grant.
	{ id: 'system', perm: ['system.config', 'system.upgrade', 'backup.read', 'mail.offline_policy'], paths: ['system/release-lineage'] },
	{ id: 'logs', perm: 'audit.read', paths: ['security/audit-log'] },
	{ id: 'access', perm: ['guests.view', 'guests.manage'], paths: ['directory/guests'] },
	{ id: 'access', perm: ['roles.manage', 'access.policy_read', 'users.read'], paths: ['security/agent-grants'] },
	{ id: 'access', perm: 'federation.manage', paths: ['chat/federation-allowlist', 'federation-policy', 'guest-federation'] },
	{ id: 'access', perm: 'chat.compliance_view', paths: ['webhook-security'] }
];

// Only known detail routes inherit a sidebar grant.
const details = [
	/^\/admin\/users\/\d+$/,
	/^\/admin\/mam\/devices\/[^/]+$/,
	/^\/admin\/updates\/server$/,
	/^\/admin\/conditional-access\/(auth-strengths|coverage|named-locations|simulate|templates|why)$/,
	/^\/admin\/identity\/(audit|(conflicts|people|sources|transitions)(\/[^/]+)?)$/
];

interface AdminRoute {
	id: ConsoleId;
	item: Pick<ConsoleNavItem, 'path' | 'perm'>;
	alsoRequires?: ConsoleId;
}

export function routeForPath(pathname: string): AdminRoute | null {
	const detail = details.some(pattern => pattern.test(pathname));
	for (const { id, items } of CONSOLES) {
		for (const item of items) {
			if (pathname === item.path) return { id, item };
			if (detail && item.path !== '/admin' && pathname.startsWith(item.path + '/')) return { id, item };
		}
	}
	const link = deepLinks.find(group => group.paths.some(path => pathname === '/admin/' + path));
	return link ? { id: link.id, item: { path: pathname, perm: link.perm }, alsoRequires: link.alsoRequires } : null;
}

export function consoleForPath(pathname: string): ConsoleId | null {
	return routeForPath(pathname)?.id ?? null;
}

// Only explicit grants are safe landing pages. Unannotated sidebar items
// retain their existing console-level visibility.
export function adminNavigation(
	ids: readonly ConsoleId[],
	permissions: readonly string[],
	agentAudit: ScopedAgentAudit | null = null
) {
	function canOpen(id: ConsoleId, item: AdminRoute['item']) {
		if (id === 'access' && agentAudit) {
			if (item.path === '/admin/agent-access' && agentAudit.query) return true;
			if (agentAudit.accessOnly && item.path !== '/admin/my-roles') return false;
		}
		return hasItemPermission(item.perm, permissions);
	}

	const consoles = RAIL_ADMIN.flatMap(({ id, path }) => {
		const def = CONSOLES.find(c => c.id === id);
		if (!def || !ids.includes(id)) return [];
		const items = def.items.filter(item => canOpen(id, item));
		const granted = items.filter(item => item.perm);
		const landing = granted.find(item => item.path === path) ?? granted[0];
		return [{ ...def, items, path: landing?.path ?? null }];
	});
	const destinations = consoles.flatMap(c => c.path === null ? [] : [{ ...c, path: c.path }]);
	return {
		consoles,
		destinations,
		firstPath: destinations[0]?.path ?? null,
		allowedPath(pathname: string) {
			const route = routeForPath(pathname);
			return route !== null && ids.includes(route.id)
				&& (!route.alsoRequires || ids.includes(route.alsoRequires))
				&& canOpen(route.id, route.item);
		}
	};
}
