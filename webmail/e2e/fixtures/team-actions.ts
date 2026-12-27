import type { Page } from './test';

// The PR project is named admin-chromium. Every action here uses a normal
// synthetic member (or guest), empty storage and an intercepted API.
type Reply = { json?: unknown; status?: number };
type TeamHandler = (method: string, path: string, body: unknown) => Promise<Reply | null>;

export async function teamPage(
	page: Page,
	baseURL: string | undefined,
	app: 'tasks' | 'approvals' | 'chat',
	handle: TeamHandler,
	{ guest = false, contacts = false, locale = 'en' }: { guest?: boolean; contacts?: boolean; locale?: string } = {},
) {
	const base = new URL(baseURL ?? '');
	if (!['http:', 'https:'].includes(base.protocol) || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) {
		throw new Error('Team actions require the loopback SPA');
	}
	const email = guest ? 'guest@example.test' : 'actor@example.test';
	await page.addInitScript(({ actor, language }) => {
		window.localStorage.setItem('locale', language);
		window.localStorage.setItem('sj-welcome-tour:' + actor, '1');
	}, { actor: email, language: locale });
	await page.routeWebSocket(/.*/, (socket) => {
		const url = new URL(socket.url());
		if (url.host !== base.host || url.pathname !== '/jmap/ws') throw new Error('Unexpected socket in team actions');
	});
	await page.route('**/*', async (route) => {
		const request = route.request();
		const { origin, pathname: path } = new URL(request.url());
		const method = request.method();
		if (origin !== base.origin) throw new Error('Unexpected external request in team actions');
		if (method === 'GET') {
			if (path === '/' + app || path === '/' + app + '/' || path === '/brand/logo-mark.svg' ||
				/^\/(?:_app|fonts|icons|assets|images)\//.test(path) || /^\/(?:favicon\.(?:ico|svg|png)|manifest\.webmanifest)$/.test(path)) {
				return route.continue();
			}
			if (path === '/auth/me') return route.fulfill({ json: {
				email, user_id: 42, account_type: guest ? 'guest' : 'member', display_name: 'Sample Member',
				has_mailbox: !guest, is_admin: false, delegates: [], impersonating: false,
			} });
			if (path === '/.well-known/jmap' || path === '/jmap/session') {
				const mail = 'urn:ietf:params:jmap:mail';
				const tasks = 'urn:ietf:params:jmap:tasks';
				return route.fulfill({ json: {
					username: email, apiUrl: '/jmap', state: '1', isGuest: guest,
					accounts: guest ? {} : { '71': { name: email, isPersonal: true, isReadOnly: false,
						accountCapabilities: { [mail]: {}, [tasks]: {} } } },
					primaryAccounts: guest ? {} : { [mail]: '71', [tasks]: '71' },
					capabilities: { 'urn:ietf:params:jmap:core': {}, [tasks]: { sharedLists: true } },
					effectiveCapabilities: { apps: { [app]: true, contacts: !guest && contacts }, features: {} },
				} });
			}
			if (path === '/api/user/vip-senders') return route.fulfill({ json: { list: [] } });
			if (path === '/api/user/offline/caps') return route.fulfill({ json: { allowed: false } });
			if (path === '/api/jmap/eventsource' && request.resourceType() === 'eventsource') return route.fulfill({ status: 204 });
		}
		const payload: unknown = request.postData() ? request.postDataJSON() : undefined;
		if (!guest && method === 'POST' && path === '/jmap') {
			// The authenticated shell reads personal reminders before rendering any workspace.
			const calls = jmapCalls(payload);
			if (calls.length === 1 && calls[0][0] === 'Reminder/get' && calls[0][2] === '0' &&
				calls[0][1].accountId === '71' && Object.keys(calls[0][1]).length === 1) {
				return route.fulfill({ json: {
					methodResponses: [['Reminder/get', { accountId: '71', list: [] }, '0']], sessionState: '1',
				} });
			}
		}
		const response = await handle(method, path, payload);
		if (!response) throw new Error('Unexpected team request ' + method + ' ' + path);
		return route.fulfill(response);
	});
	await page.goto('/' + app);
}

export function jmapCalls(body: unknown): [string, Record<string, unknown>, string][] {
	if (!body || typeof body !== 'object' || !('methodCalls' in body) ||
		!Array.isArray(body.methodCalls) || !body.methodCalls.length) throw new Error('Missing method calls');
	return body.methodCalls;
}

export function teamTasks() {
	const first = { id: '101', title: 'Plan workshop', status: 'needs-action', priority: 9, sortOrder: 1 };
	const second = { id: '102', title: 'Book studio', status: 'completed', priority: 1, sortOrder: 2 };
	const shared = { ...first, id: '103', title: 'Project handover' };
	const assigned = { ...first, id: '104', title: 'Check layout', ownerEmail: 'owner@example.test', ownerName: 'Sam' };
	const contact = { id: '43', displayName: 'Alex Cole', email: 'alex@example.test' };
	const rows = [first, second];
	const writes: Record<string, unknown>[] = [];

	function respond(method: string, args: Record<string, unknown>) {
		if (method === 'TaskList/get') return { lists: [{ id: '29', name: 'Studio', role: 'member', members: [], openCount: 1 }] };
		if (method === 'TaskAssigned/get') return { list: [assigned] };
		if (method === 'TaskList/tasks' && args.listId === '29') return { listId: '29', list: [shared], state: '1' };
		if (method === 'TaskAssigned/setStatus' && args.taskId === '104' && args.status === 'in-progress') {
			writes.push(args);
			assigned.status = 'in-progress';
			// TaskAssigned/setStatus returns the exact stored task id and status.
			return { id: '104', status: assigned.status };
		}
		if (args.accountId !== '71') throw new Error('Task command outside the personal mailbox');
		const accountId = '71';
		if (method === 'ContactCard/galSearch') return { accountId, list: [contact] };
		if (method === 'TaskComment/get') return { accountId, list: [] };
		if (method === 'Task/query') {
			const filter = args.filter as { status?: string; text?: string };
			const ids = rows.filter((row) => (!filter.status || row.status === filter.status) &&
				(!filter.text || row.title.includes(filter.text))).map(({ id }) => id);
			return { accountId, ids, total: ids.length, position: 0, queryState: '1' };
		}
		if (method === 'Task/get' && Array.isArray(args.ids)) {
			const ids = args.ids;
			return { accountId, list: rows.filter((row) => ids.includes(row.id)), state: '1', notFound: [] };
		}
		if (method === 'Task/set') {
			writes.push(args);
			if (args.update && typeof args.update === 'object' && '101' in args.update) {
				first.status = 'in-progress';
				return { accountId, updated: [101] };
			}
			if (Array.isArray(args.destroy) && args.destroy.length === 1 && args.destroy[0] === '101') {
				rows.splice(rows.indexOf(first), 1);
				return { accountId, destroyed: [101] };
			}
			if (args.create && typeof args.create === 'object' && 'k1' in args.create) {
				rows.push({ ...first, id: '105' });
				return { accountId, created: { k1: { id: '105' } } };
			}
		}
		throw new Error('Unexpected task method ' + method);
	}

	const handle: TeamHandler = async (method, path, body) => {
		if (method !== 'POST' || path !== '/jmap') return null;
		const methodResponses = jmapCalls(body).map(([name, args, id]) => [name, respond(name, args), id]);
		return { json: { methodResponses, sessionState: '1' } };
	};
	return { handle, writes };
}

export function teamRequests() {
	const base = {
		consumerType: 'rbac.jit_activation', status: 'pending', approverKind: 'user', approverRef: 42,
		createdAt: new Date(Date.now() - 60_000).toISOString(), expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
	};
	const first = { ...base, id: 101, requesterUserId: 77, subject: 'First workshop request' };
	const second = { ...base, id: 102, requesterUserId: 78, subject: 'Second workshop request' };
	const self = { ...base, id: 103, requesterUserId: 42, subject: 'Self control' };
	const own = { ...base, id: 104, requesterUserId: 42, subject: 'Own request' };
	return {
		initial: { pendingForMe: [first, second, self], myRequests: [own] },
		after: { pendingForMe: [second, self], myRequests: [own] },
	};
}
