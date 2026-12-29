import { expect, test, type Page, type WebSocketRoute } from './fixtures/test';

const GRANT_ID = '91000100-0000-4000-8000-00000000a726';
const ACTION_ID = '92000200-0000-4000-8000-00000000b726';

const POLICY = {
	maxScopes: [
		'mail:read',
		'mail:write_local',
		'mail:act',
		'calendar:read',
		'calendar:write_local',
		'calendar:act',
		'drive:read',
		'drive:write_local',
		'drive:act',
		'chat:read',
		'chat:act',
	],
	grantDefaultTtlSeconds: 2592000,
	grantMaxTtlSeconds: 7776000,
	grantIdleTtlSeconds: 1209600,
	pendingActionDefaultTtlSeconds: 900,
	pendingActionMaxTtlSeconds: 3600,
};

function futureIso(minutes = 30): string {
	return new Date(Date.now() + minutes * 60_000).toISOString();
}

async function installShellMocks(
	page: Page,
	options: {
		agentAccess: boolean;
		totpEnabled?: boolean;
		onWebSocket?: (ws: WebSocketRoute) => void;
	},
) {
	await page.addInitScript(() => {
		localStorage.setItem('locale', 'en');
		localStorage.setItem('sj-welcome-tour:alice@example.test', '1');
	});

	await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, (ws) => {
		options.onWebSocket?.(ws);
	});

	await page.route(/\/api\/auth\/me(?:\?|$)|\/auth\/me(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				user_id: 101,
				email: 'alice@example.test',
				display_name: 'Alice',
				is_admin: false,
				has_mailbox: true,
				totp_enabled: options.totpEnabled ?? true,
				delegates: [],
				impersonating: false,
			}),
		}),
	);

	await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			headers: {
				'x-setjoin-sync-wakeup': '1',
			},
			body: JSON.stringify({
				apiUrl: '/api/jmap',
				downloadUrl: '/api/blobs/{blobId}',
				uploadUrl: '/api/upload',
				eventSourceUrl: '/api/events',
				state: 'state-1',
				username: 'alice@example.test',
				accounts: {},
				primaryAccounts: {},
				capabilities: {},
				effectiveCapabilities: {
					apps: { mail: true, settings: true },
					features: {
						assist: false,
						bundles: false,
						agent_access: options.agentAccess,
					},
				},
			}),
		}),
	);

	await page.route(/^https?:\/\/[^/]+\/(?:api\/)?jmap(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ methodResponses: [], sessionState: 'state-1' }),
		}),
	);
	await page.route(/\/api\/auth\/webauthn\/credentials(?:\?|$)|\/auth\/webauthn\/credentials(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
	);
	await page.route(/\/api\/user\/notification-preferences(?:\?|$)/, (route) =>
		route.fulfill({ json: { preferences: [] } }),
	);
	await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"list":[]}' }),
	);
	await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }),
	);
	await page.route(/\/api\/user\/offline\/recovery(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }),
	);
	await page.route(/\/api\/terms\/pending(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"pending":[]}' }),
	);
}

test.describe('Connected Agents Settings @user', () => {
	test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block' });

	test('hides Settings link/badge and disables page with zero /api/v1/agent calls when feature.agent_access is OFF', async ({
		page,
	}) => {
		const agentCalls: string[] = [];
		await installShellMocks(page, { agentAccess: false });
		await page.route(/\/api\/v1\/agent\//, (route) => {
			agentCalls.push(route.request().url());
			return route.fulfill({ status: 403, contentType: 'application/problem+json', body: '{"type":"agent_access_disabled"}' });
		});

		await page.goto('/settings');
		await expect(page.locator('.sj-settings-page')).toBeVisible();
		await expect(page.getByTestId('settings-connected-agents-link')).toHaveCount(0);
		await expect(page.getByTestId('settings-connected-agents-badge')).toHaveCount(0);
		await expect(page.getByTestId('settings-rail-badge')).toHaveCount(0);

		await page.goto('/settings/connected-agents');
		await expect(page.getByTestId('connected-agents-disabled')).toBeVisible();
		await expect(page.getByTestId('agent-grant-create-form')).toHaveCount(0);
		expect(agentCalls).toEqual([]);
	});

	test('creates a grant via MfaReauthHandoff with one-time sja_ reveal, widens via agent.grant.widen, revokes it, and keeps audit log read-only', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'Initial grant POST without step-up token returns 403 reauth_required to trigger MfaReauthHandoff',
				http: { status: 403, method: 'POST', url: /\/api\/v1\/agent\/grants(?:\?|$)/ },
				consoleError: /status of 403/,
			},
			{
				reason: 'Initial grant PATCH without step-up token returns 403 reauth_required to trigger MfaReauthHandoff',
				http: { status: 403, method: 'PATCH', url: /\/api\/v1\/agent\/grants\/[^/]+(?:\?|$)/ },
				consoleError: /status of 403/,
			},
		);
		let grantCreated = false;
		let grantWidened = false;
		let grantRevoked = false;
		const postedPayloads: Array<Record<string, unknown>> = [];
		const patchedPayloads: Array<Record<string, unknown>> = [];

		await installShellMocks(page, { agentAccess: true });

		await page.route(/\/api\/auth\/mfa\/possession\/totp(?:\?|$)|\/auth\/mfa\/possession\/totp(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ reauth_token: 'reauth_e2e_726', expires_in: 120 }),
			}),
		);

		await page.route(/\/api\/v1\/agent\/grants\/[^/]+(?:\?|$)/, (route) => {
			if (route.request().method() === 'PATCH') {
				const body = JSON.parse(route.request().postData() ?? '{}') as Record<string, unknown>;
				patchedPayloads.push(body);
				if (!body.reauthToken) {
					return route.fulfill({
						status: 403,
						contentType: 'application/problem+json',
						body: JSON.stringify({ type: 'reauth_required', status: 403, detail: 'Step-up required' }),
					});
				}
				grantWidened = true;
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						id: GRANT_ID,
						name: String(body.name ?? 'Claude Mail Agent'),
						clientId: 'personal_token',
						tokenKind: 'personal_token',
						tokenPrefix: 'sja_e2e1',
						scopes: body.scopes ?? ['mail:read', 'calendar:read', 'drive:read', 'chat:read', 'mail:act'],
						allowDelegatedMailboxes: Boolean(body.allowDelegatedMailboxes),
						createdAt: new Date().toISOString(),
						lastUsedAt: new Date().toISOString(),
						expiresAt: futureIso(1440),
						revokedAt: null,
						revokedReason: null,
					}),
				});
			}
			if (route.request().method() === 'DELETE') {
				grantRevoked = true;
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({ revoked: true, grantId: GRANT_ID }),
				});
			}
			return route.fulfill({ status: 405, body: '{}' });
		});

		await page.route(/\/api\/v1\/agent\/grants(?:\?|$)/, async (route) => {
			if (route.request().method() === 'POST') {
				const body = JSON.parse(route.request().postData() ?? '{}') as Record<string, unknown>;
				postedPayloads.push(body);
				if (!body.reauthToken) {
					return route.fulfill({
						status: 403,
						contentType: 'application/problem+json',
						body: JSON.stringify({ type: 'reauth_required', status: 403, detail: 'Step-up required' }),
					});
				}
				grantCreated = true;
				return route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						grant: {
							id: GRANT_ID,
							name: String(body.name ?? 'Claude Mail Agent'),
							clientId: 'personal_token',
							tokenKind: 'personal_token',
							tokenPrefix: 'sja_e2e1',
							scopes: body.scopes ?? ['mail:read'],
							allowDelegatedMailboxes: Boolean(body.allowDelegatedMailboxes),
							createdAt: new Date().toISOString(),
							lastUsedAt: new Date().toISOString(),
							expiresAt: futureIso(1440),
							revokedAt: null,
							revokedReason: null,
						},
						token: 'sja_e2e_one_time_secret_726',
					}),
				});
			}

			const grants = grantCreated
				? [
						{
							id: GRANT_ID,
							name: 'Claude Mail Agent',
							clientId: 'personal_token',
							tokenKind: 'personal_token',
							tokenPrefix: 'sja_e2e1',
							scopes: grantWidened
								? ['mail:read', 'calendar:read', 'drive:read', 'chat:read', 'mail:act']
								: ['mail:read', 'calendar:read', 'drive:read', 'chat:read'],
							allowDelegatedMailboxes: grantWidened,
							createdAt: new Date().toISOString(),
							lastUsedAt: new Date().toISOString(),
							expiresAt: futureIso(1440),
							revokedAt: grantRevoked ? new Date().toISOString() : null,
							revokedReason: grantRevoked ? 'user_revoked' : null,
						},
					]
				: [];

			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ grants, policy: POLICY }),
			});
		});

		await page.route(/\/api\/v1\/agent\/actions(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ actions: [], pendingCount: 0 }),
			}),
		);

		await page.route(/\/api\/v1\/agent\/audit(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					entries: [
						{
							id: 901,
							occurredAt: new Date().toISOString(),
							agentGrantId: GRANT_ID,
							clientId: 'personal_token',
							surface: 'agent_mcp',
							toolOrAction: 'mail_search',
							targetType: 'email',
							targetIds: ['m-726'],
							outcome: 'allowed',
							confirmationId: null,
						},
					],
				}),
			}),
		);

		await page.goto('/settings/connected-agents');
		await expect(page.getByTestId('agent-grant-create-form')).toBeVisible();
		await expect(page.getByTestId('agent-grant-delegated-wrap').locator('input[type="checkbox"]')).not.toBeChecked();

		await page.getByTestId('agent-grant-name-input').fill('Claude Mail Agent');
		await page.getByTestId('agent-grant-create-submit').click();

		await expect(page.getByTestId('mfa-reauth-code')).toBeVisible();
		await page.getByTestId('mfa-reauth-code').fill('123456');
		await page.getByTestId('mfa-reauth-confirm').click();

		await expect(page.getByTestId('agent-grant-token-reveal')).toContainText('sja_e2e_one_time_secret_726');
		await expect(page.getByTestId(`agent-grant-row-${GRANT_ID}`)).toBeVisible();
		expect(postedPayloads[1]?.allowDelegatedMailboxes).toBe(false);
		expect(postedPayloads[1]?.scopes).toEqual([
			'mail:read',
			'calendar:read',
			'drive:read',
			'chat:read',
		]);

		// Widen grant via Edit Dialog + MfaReauthHandoff (agent.grant.widen).
		await page.getByTestId(`agent-grant-edit-${GRANT_ID}`).click();
		const editDialog = page.getByTestId('agent-grant-edit-dialog');
		await expect(editDialog).toBeVisible();
		await editDialog.getByTestId('agent-grant-edit-scope-mail:act').locator('label.sj-check').click();
		await editDialog.getByTestId('agent-grant-edit-delegated').locator('label.sj-check').click();
		await page.getByTestId('agent-grant-edit-save').click();
		await expect(editDialog.getByTestId('mfa-reauth-code')).toBeVisible();
		await editDialog.getByTestId('mfa-reauth-code').fill('654321');
		await editDialog.getByTestId('mfa-reauth-confirm').click();
		await expect(editDialog).toHaveCount(0);
		await expect(page.getByTestId(`agent-grant-row-${GRANT_ID}`)).toContainText('mail:act');
		expect(patchedPayloads[1]?.reauthToken).toBe('reauth_e2e_726');
		expect(patchedPayloads[1]?.allowDelegatedMailboxes).toBe(true);

		// Read-only audit viewer shows metadata row and has ZERO delete/purge controls.
		await expect(page.getByTestId('agent-audit-row-901')).toBeVisible();
		await expect(page.getByTestId('agent-audit-section').getByRole('button', { name: /delete|clear|purge|remove/i })).toHaveCount(0);

		// Revoke grant through non-native Dialog.
		await page.getByTestId(`agent-grant-revoke-${GRANT_ID}`).click();
		await expect(page.getByTestId('agent-grant-revoke-dialog')).toBeVisible();
		await page.getByTestId('agent-grant-revoke-confirm').click();
		await expect(page.getByTestId(`agent-grant-revoke-${GRANT_ID}`)).toHaveCount(0);
	});

	test('updates live SyncCoordinator badge on AgentPending WebSocket wakeup and links to /agent/confirm/:actionId', async ({
		page,
	}) => {
		let pendingList: Array<Record<string, unknown>> = [];
		let liveWs: WebSocketRoute | undefined;

		await installShellMocks(page, {
			agentAccess: true,
			onWebSocket: (ws) => {
				liveWs = ws;
			},
		});

		await page.route(/\/api\/v1\/agent\/grants(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ grants: [], policy: POLICY }),
			}),
		);
		await page.route(/\/api\/v1\/agent\/audit(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ entries: [] }),
			}),
		);
		await page.route(/\/api\/v1\/agent\/actions(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					actions: pendingList,
					pendingCount: pendingList.length,
				}),
			}),
		);

		await page.goto('/settings');
		await expect(page.getByTestId('settings-connected-agents-link')).toBeVisible();
		await expect(page.getByTestId('settings-rail-badge')).toHaveCount(0);

		// Simulate server app_notify('agent_pending') -> SyncWakeup frame over /jmap/ws.
		pendingList = [
			{
				actionId: ACTION_ID,
				agentGrantId: GRANT_ID,
				grantName: 'Claude Mail Agent',
				grantRevoked: false,
				clientId: 'personal_token',
				toolName: 'mail_send',
				requiredScope: 'mail:act',
				summary: 'Send quarterly update to bob@example.test',
				status: 'pending',
				payload: { to: [{ email: 'bob@example.test' }], subject: 'Quarterly Update' },
				payloadSha256: 'c'.repeat(64),
				expiresAt: futureIso(15),
				createdAt: new Date().toISOString(),
				decidedAt: null,
				resultSummary: null,
				errorDetail: null,
				agentAccessEnabled: true,
			},
		];

		await expect.poll(() => Boolean(liveWs)).toBe(true);
		liveWs!.send(
			JSON.stringify({
				'@type': 'SyncWakeup',
				scopeKind: 'mailbox',
				scopeId: 'primary',
				seq: 1,
				dataTypes: ['AgentPending'],
			}),
		);

		await expect(page.getByTestId('settings-rail-badge')).toHaveText('1');
		await expect(page.getByTestId('settings-connected-agents-badge')).toContainText('1');

		await page.getByTestId('settings-connected-agents-link').click();
		await expect(page.getByTestId('connected-agents-pending-badge')).toContainText('1');

		const reviewLink = page.getByTestId(`agent-pending-review-${ACTION_ID}`);
		await expect(reviewLink).toHaveAttribute('href', `/agent/confirm/${ACTION_ID}`);
	});
});
