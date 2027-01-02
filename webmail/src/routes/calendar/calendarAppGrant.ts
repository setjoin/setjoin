import type { JmapSession } from '$lib/types/jmap';

export function hasCalendarAppGrant(session: JmapSession | null): boolean {
	if (!session || Array.isArray(session) || !Object.hasOwn(session, 'effectiveCapabilities')) return false;
	const caps = session.effectiveCapabilities;
	if (!caps || Array.isArray(caps) || !Object.hasOwn(caps, 'apps')) return false;
	const apps = caps.apps;
	return !!apps && !Array.isArray(apps) && Object.hasOwn(apps, 'calendar') && apps.calendar === true;
}
