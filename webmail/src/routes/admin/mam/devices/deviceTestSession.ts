import { get } from 'svelte/store';
import { authInitializing } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';

export function setDeviceAccess(permissions: string[] = ['mam.read', 'mam.write']) {
	const session = get(jmapSession);
	if (!session) throw new Error('Missing fixture session');
	jmapSession.set({
		...session,
		capabilities: {
			...session.capabilities,
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } }
		}
	});
	authInitializing.set(false);
	sessionResolved.set(true);
}
