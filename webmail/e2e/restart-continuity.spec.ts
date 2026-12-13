import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import type { WebSocketRoute } from '@playwright/test';
import type { ChatMessage } from '../src/lib/chat/api';
import { expect, test } from './fixtures/test';
import { createStaticSpaServer } from './scripts/static-spa-server.mjs';

// Keep the listener and channel history alive across two simulated setjoind
// generations. Only the first and last writes get a wakeup. The real ChatApp
// must register its scope, reconnect and recover the silent write by cursor.
test.describe('Restart continuity @user', () => {
	test.use({ serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });

	for (const account of ['member', 'guest'] as const) {
		test(`${account} replays a socket-activated restart without gaps or duplicates`, async ({ page }) => {
			const guest = account === 'guest';
			const email = `${account}@restart.test`;
			const messages: ChatMessage[] = [];
			const sockets: WebSocketRoute[] = [];
			const streams: ServerResponse[] = [];
			const attached: number[] = [];
			const replay: number[][] = [];
			const spa = createStaticSpaServer();
			const listener = createServer((req, res) => {
				const url = new URL(req.url ?? '/', 'http://127.0.0.1');
				const path = url.pathname;
				if (path === '/api/jmap/eventsource') {
					streams.push(res);
					res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
					res.write(': connected\n\n');
					return;
				}
				const json = (value: unknown) => {
					res.setHeader('Content-Type', 'application/json');
					res.end(JSON.stringify(value));
				};
				if (path === '/auth/me') return json({
					email, display_name: account, user_id: 8, account_type: account,
					has_mailbox: !guest, is_admin: false, delegates: [],
				});
				if (path === '/.well-known/jmap' || path === '/jmap/session') return json({
					isGuest: guest, username: email, state: 'stable', apiUrl: '/jmap',
					accounts: guest ? {} : { me: { name: email, isPersonal: true, accountCapabilities: {} } },
					primaryAccounts: guest ? {} : { 'urn:ietf:params:jmap:mail': 'me' },
					capabilities: {}, effectiveCapabilities: { apps: { chat: true }, features: { guest_accounts: true } },
				});
				if (path === '/api/chat/conversations') return json({
					attachmentsEnabled: false, conversations: [{
						channelId: 7, name: 'Continuity', kind: 'channel', topic: null,
						changeSeq: messages.length, lastReadSeq: 0, unreadCount: 0,
						hasMention: false, hasExternalMembers: true, lastMessagePreview: null, memberIds: [],
					}],
				});
				if (path === '/api/chat/channels/7/messages/since') {
					const since = Number(url.searchParams.get('seq'));
					const rows = messages.filter(row => row.seq > since);
					replay.push([guest ? streams.length : sockets.length, since, ...rows.map(row => row.seq)]);
					res.setHeader('X-Setjoin-Chat-Cursor', messages.length);
					res.setHeader('X-Setjoin-Chat-More', '0');
					return json(rows);
				}
				if (path === '/api/chat/channels/7/messages') return json([...messages].reverse());
				if (path.startsWith('/api/chat/')) return json([]);
				if (/^\/(auth|api|jmap)\b/.test(path)) return json({});
				spa.emit('request', req, res);
			});

			function commit(body: string) {
				const seq = messages.length + 1;
				messages.push({
					channelId: 7, seq, messageId: seq, body, msgType: 'text', authorId: 9,
					authorExternal: false, authorRemoved: false, parentMessageId: null, broadcast: null,
					createdAt: new Date().toISOString(), editedAt: null, deletedAt: null, reactions: [],
					mentionsMe: false, replyCount: 0, lastReplyAt: null,
				});
			}
			function wake() {
				const event = { scopeKind: 'channel', scopeId: '7', seq: messages.length };
				if (guest) streams.at(-1)!.write(`event: sync_wakeup\ndata: ${JSON.stringify(event)}\n\n`);
				else sockets.at(-1)!.send(JSON.stringify({ '@type': 'SyncWakeup', event }));
			}

			await page.routeWebSocket(/\/jmap\/ws$/, socket => {
				const generation = sockets.push(socket);
				socket.onMessage(raw => {
					const frame = JSON.parse(raw.toString());
					if (frame['@type'] === 'ScopeAttach' && frame.scopes.some(
						(scope: { scopeKind: string; scopeId: string }) => scope.scopeKind === 'channel' && scope.scopeId === '7',
					)) attached.push(generation);
				});
			});
			await page.addInitScript(address => localStorage.setItem(`sj-welcome-tour:${address}`, '1'), email);
			listener.listen(0, '127.0.0.1');
			await once(listener, 'listening');
			try {
				const address = listener.address();
				if (!address || typeof address === 'string') throw new Error('Missing loopback listener');
				await page.goto(`http://127.0.0.1:${address.port}/chat`);
				const documentId = await page.evaluate(() => performance.timeOrigin);
				const initial = page.waitForResponse(res => new URL(res.url()).pathname.endsWith('/channels/7/messages'));
				await page.getByText('Continuity', { exact: true }).click();
				expect((await initial).ok()).toBe(true);
				await expect(page.getByTestId('message-list-scroll')).toBeVisible();
				await expect.poll(() => guest ? streams.length : attached.length).toBe(1);
				commit('Before restart');
				wake();
				await expect(page.getByTestId('msg-1')).toContainText('Before restart');

				if (guest) streams[0].end();
				else await sockets[0].close({ code: 1012, reason: 'Service restart' });
				commit('During restart');
				await expect.poll(() => guest ? streams.length : attached.length).toBe(2);
				await expect(page.getByTestId('msg-2')).toContainText('During restart');
				expect(replay).toContainEqual([2, 1, 2]);

				commit('After restart');
				wake();
				wake(); // duplicate invalidation must not append a duplicate row
				await expect(page.getByTestId('msg-3')).toContainText('After restart');
				expect(replay).toContainEqual([2, 2, 3]);
				expect(replay.flatMap(([, , ...ids]) => ids)).toEqual([1, 2, 3]);
				await expect(page.getByTestId('message-list-scroll').getByTestId(/^msg-/)).toHaveText([
					/Before restart/, /During restart/, /After restart/,
				]);
				expect(attached).toEqual(guest ? [] : [1, 2]);
				expect(sockets).toHaveLength(guest ? 0 : 2);
				expect(streams).toHaveLength(guest ? 2 : 0);
				expect(await page.evaluate(() => performance.timeOrigin)).toBe(documentId);
			} finally {
				await page.close();
				const closed = once(listener, 'close');
				listener.close();
				listener.closeAllConnections();
				await closed;
			}
		});
	}
});
