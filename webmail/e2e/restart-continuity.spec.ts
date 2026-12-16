import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import { promisify } from 'node:util';
import type { WebSocketRoute } from '@playwright/test';
import type { ChatMessage } from '../src/lib/chat/api';
import { expect, test } from './fixtures/test';
import { createStaticSpaServer } from './scripts/static-spa-server.mjs';

const execFileAsync = promisify(execFile);
const restartCommand = process.env.E2E_RESTART_CMD?.trim() ?? '';

// Browser-harness continuity check (loopback HTTP listener + Playwright routeWebSocket).
// Runs in both the static PR gate (playwright.pr-browser.config.ts) and main to verify
// ChatApp/SyncCoordinator client state transitions under simulated stream drops. This is NOT
// live setjoind server proof — see the live server suite below for real setjoind WebSocket
// reconnection and cursor-advancement verification.
test.describe('Restart continuity (browser harness) @user', () => {
	test.use({ serviceWorkers: 'block', storageState: { cookies: [], origins: [] } });

	for (const account of ['member', 'guest'] as const) {
		test(`${account} browser-harness check replays simulated stream drop without gaps or duplicates`, async ({ page }) => {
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

// Live setjoind SyncCoordinator continuity check (runs in main against live setjoind + PostgreSQL;
// excluded from the static PR gate by playwright.pr-browser.config.ts's grep).
// Uses Playwright's WebSocket proxy (`socket.connectToServer()`) to observe real ScopeAttachResponse
// and SyncWakeup frames from setjoind. When E2E_RESTART_CMD is set, executes that real server restart
// command while the browser session holds active SyncCoordinator subscriptions and waits for /health;
// otherwise closes the live socket to exercise the browser-level disconnect/reconnect path. In both
// modes a gap message is committed before reconnection so SyncCoordinator must recover it by cursor.
test.describe('Live server SyncCoordinator continuity @user', () => {
	test('member reconnects to live setjoind WebSocket and advances chat cursor without gaps or duplicates', async ({ page }) => {
		if (restartCommand) test.setTimeout(120_000);
		const gapBody = restartCommand ? 'During restart' : 'During disconnect';
		const channelName = `E2E continuity ${Date.now()}`;
		const createRes = await page.request.post('/api/chat/channels', {
			data: { name: channelName, visibility: 'private' },
		});
		expect(createRes.status()).toBe(201);
		const { channelId } = (await createRes.json()) as { channelId: number };

		let connections = 0;
		const serverAttaches: number[] = [];
		const serverWakeups: number[] = [];
		const sinceReads: Promise<void>[] = [];
		const sinceReplay: Array<{ since: number; cursor: number; seqs: number[] }> = [];
		let gapMessage: { messageId: number; seq: number } | null = null;
		let disconnect: (() => Promise<void>) | undefined;
		let restartGate: Promise<void> | null = null;

		page.on('response', (res) => {
			const url = new URL(res.url());
			if (
				url.pathname === `/api/chat/channels/${channelId}/messages/since` &&
				res.request().method() === 'GET' &&
				res.ok()
			) {
				sinceReads.push((async () => {
					const since = Number(url.searchParams.get('seq'));
					const cursor = Number(res.headers()['x-setjoin-chat-cursor']);
					const rows = (await res.json()) as ChatMessage[];
					sinceReplay.push({ since, cursor, seqs: rows.map((row) => row.seq) });
				})());
			}
		});

		await page.routeWebSocket('**/jmap/ws', async (socket) => {
			const generation = ++connections;
			if (generation === 2) {
				if (restartGate) await restartGate;
				// Commit a message against live setjoind before the replacement socket connects.
				const gapRes = await page.request.post(`/api/chat/channels/${channelId}/messages`, {
					data: { body: gapBody },
				});
				expect(gapRes.ok()).toBe(true);
				gapMessage = (await gapRes.json()) as { messageId: number; seq: number };
			}
			const server = socket.connectToServer();
			server.onMessage((raw) => {
				socket.send(raw);
				try {
					const frame = JSON.parse(raw.toString()) as {
						'@type'?: string;
						attached?: Array<{ scopeKind: string; scopeId: string }>;
						event?: { scopeKind?: string; scopeId?: string };
					};
					if (
						frame['@type'] === 'ScopeAttachResponse' &&
						frame.attached?.some(
							(scope) => scope.scopeKind === 'channel' && scope.scopeId === String(channelId),
						)
					) {
						serverAttaches.push(generation);
					}
					if (
						frame['@type'] === 'SyncWakeup' &&
						frame.event?.scopeKind === 'channel' &&
						frame.event?.scopeId === String(channelId)
					) {
						serverWakeups.push(generation);
					}
				} catch {
					// Ignore non-JSON frames.
				}
			});
			disconnect = async () => {
				await Promise.all([socket.close(), server.close()]);
			};
		});

		try {
			await page.goto('/chat');
			const documentId = await page.evaluate(() => performance.timeOrigin);
			const initial = page.waitForResponse(
				(res) =>
					new URL(res.url()).pathname === `/api/chat/channels/${channelId}/messages` &&
					res.request().method() === 'GET',
			);
			await page.getByText(channelName, { exact: true }).click();
			expect((await initial).ok()).toBe(true);
			await expect(page.getByTestId('message-list-scroll')).toBeVisible();
			await expect.poll(() => serverAttaches.length).toBe(1);

			const firstRes = await page.request.post(`/api/chat/channels/${channelId}/messages`, {
				data: { body: 'Before disconnect' },
			});
			expect(firstRes.ok()).toBe(true);
			const firstMessage = (await firstRes.json()) as { messageId: number; seq: number };
			await expect(page.getByTestId(`msg-${firstMessage.messageId}`)).toContainText('Before disconnect');
			await expect.poll(() => serverWakeups.includes(1)).toBe(true);

			if (restartCommand) {
				restartGate = (async () => {
					await execFileAsync('sh', ['-c', restartCommand], { timeout: 60_000 });
					await expect
						.poll(
							async () => (await page.request.get('/health').catch(() => null))?.status() ?? 0,
							{ timeout: 60_000, intervals: [250, 500, 1000] },
						)
						.toBe(200);
				})();
				await restartGate;
			} else {
				await disconnect!();
			}
			await expect.poll(() => serverAttaches.length).toBe(2);
			expect(gapMessage).not.toBeNull();
			await expect(page.getByTestId(`msg-${gapMessage!.messageId}`)).toContainText(gapBody);

			const thirdRes = await page.request.post(`/api/chat/channels/${channelId}/messages`, {
				data: { body: 'After reconnect' },
			});
			expect(thirdRes.ok()).toBe(true);
			const thirdMessage = (await thirdRes.json()) as { messageId: number; seq: number };
			await expect(page.getByTestId(`msg-${thirdMessage.messageId}`)).toContainText('After reconnect');
			await expect.poll(() => serverWakeups.includes(2)).toBe(true);

			await expect(page.getByTestId('message-list-scroll').getByTestId(/^msg-/)).toHaveText([
				/Before disconnect/,
				restartCommand ? /During restart/ : /During disconnect/,
				/After reconnect/,
			]);

			await Promise.all(sinceReads);
			expect(sinceReplay).toEqual(
				expect.arrayContaining([
					expect.objectContaining({
						since: firstMessage.seq,
						cursor: gapMessage!.seq,
						seqs: expect.arrayContaining([gapMessage!.seq]),
					}),
					expect.objectContaining({
						cursor: thirdMessage.seq,
						seqs: expect.arrayContaining([thirdMessage.seq]),
					}),
				]),
			);
			expect(sinceReplay.every((entry) => entry.cursor >= entry.since)).toBe(true);
			expect(serverAttaches).toEqual([1, 2]);
			expect(connections).toBe(2);
			expect(await page.evaluate(() => performance.timeOrigin)).toBe(documentId);
		} finally {
			const archiveResp = await page.request.patch(`/api/chat/channels/${channelId}`, {
				data: { archived: true },
			});
			expect(
				archiveResp.ok(),
				`Failed to archive restart continuity test channel ${channelId}: ${archiveResp.status()}`,
			).toBe(true);
		}
	});
});
