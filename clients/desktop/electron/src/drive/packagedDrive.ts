import type { Session } from 'electron';
import { DriveHttp } from '../../../../../webmail/src/lib/drive/sync/protocol.js';
import type { MirrorService } from './service.js';

/** The bundled file page has no HTTP origin. Only main resolves enrollment,
 * verifies session continuity and holds the resulting scoped credential. */
export async function packagedDriveChoices(
	session: Pick<Session, 'cookies' | 'fetch'>,
	gateway: () => string,
	service: Pick<MirrorService, 'addWindowsRoot' | 'reconcileWindowsMembership'>,
) {
	const origin = gateway();
	const url = origin + '/api/drive/native-token';
	async function cookie() {
		if (gateway() !== origin) throw new Error('Gateway changed');
		const rows = await session.cookies.get({ name: 'access_token', url });
		if (rows.length !== 1 || !rows[0].value) throw new Error('Drive session unavailable');
		return rows[0].value;
	}
	const initial = await cookie();
	const response = await session.fetch(url, {
		method: 'POST', credentials: 'include', redirect: 'error', signal: AbortSignal.timeout(30000),
	});
	if (!response.ok || await cookie() !== initial) throw new Error('Drive session changed');
	const { token, expiresAt } = await response.json() as { token: string; expiresAt: string };
	if (typeof token !== 'string' || !token || !(Date.parse(expiresAt) > Date.now())) {
		throw new Error('Drive authorization unavailable');
	}
	const http = new DriveHttp(async (input) => {
		const response = await fetch(input, {
			redirect: 'error', headers: { Authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(30000),
		});
		if (response.status !== 200) throw new Error('Drive membership unavailable');
		return response;
	}, origin + '/api/drive');
	const spaces = await http.spaces();
	if (await cookie() !== initial) throw new Error('Drive session changed');
	await service.reconcileWindowsMembership(origin, token, spaces);
	return spaces.filter((space) => space.classification === 'regular' && space.aclMode === 'acl').map((space) => ({
		label: space.name.replaceAll('&', '&&') + ' (#' + space.id + ')',
		async select() {
			if (await cookie() !== initial) throw new Error('Drive session changed');
			await service.addWindowsRoot(origin, token, expiresAt, space.id);
		},
	}));
}
