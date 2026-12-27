import { RAIL_ADMIN } from '$lib/nav/navConfig';
import { CONSOLES, hasItemPermission, type ConsoleId, type ConsoleNavItem } from './consoles';

// Resolve before filtering so a denied child cannot inherit a parent's grant.
export function routeForPath(pathname: string) {
	let best: { id: ConsoleId; item: ConsoleNavItem } | null = null;
	for (const { id, items } of CONSOLES) {
		for (const item of items) {
			if (pathname === item.path) return { id, item };
			if (item.path !== '/admin' && pathname.startsWith(item.path + '/') &&
				(!best || item.path.length > best.item.path.length)) {
				best = { id, item };
			}
		}
	}
	return best;
}

export function consoleForPath(pathname: string): ConsoleId | null {
	return routeForPath(pathname)?.id ?? null;
}

// Only explicit grants are safe landing pages. Unannotated sidebar items
// retain their existing console-level visibility.
export function adminNavigation(ids: readonly ConsoleId[], permissions: readonly string[]) {
	const consoles = RAIL_ADMIN.flatMap(({ id, path }) => {
		const def = CONSOLES.find(c => c.id === id);
		if (!def || !ids.includes(id)) return [];
		const items = def.items.filter(item => hasItemPermission(item.perm, permissions));
		const granted = items.filter(item => item.perm);
		const landing = granted.find(item => item.path === path) ?? granted[0];
		return [{ ...def, items, path: landing?.path ?? null }];
	});
	const destinations = consoles.filter(c => c.path !== null);
	return {
		consoles,
		destinations,
		firstPath: destinations[0]?.path ?? null,
		allowedPath(pathname: string) {
			const route = routeForPath(pathname);
			// Leave unknown paths to the router and server.
			return !route || consoles.some(c => c.id === route.id && c.items.includes(route.item));
		}
	};
}
