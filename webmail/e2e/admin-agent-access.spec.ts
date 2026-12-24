import { expect, test, type Page } from './fixtures/test';

const NOW = '2026-12-04T02:00:00Z';

async function installAdminMocks(page: Page) {
	await page.addInitScript(() => localStorage.setItem('sj-welcome-tour:admin@test.local', '1'));
	await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
	await page.route(/\/auth\/me(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				email: 'admin@test.local',
				display_name: 'Admin',
				is_admin: true,
				has_mailbox: true,
				totp_enabled: true,
				delegates: [],
				impersonating: false,
			}),
		})
	);
	await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				apiUrl: '/jmap',
				downloadUrl: '/blobs/{blobId}',
				uploadUrl: '/upload',
				eventSourceUrl: '/events',
				state: 'state-1',
				username: 'admin@test.local',
				accounts: {},
				primaryAccounts: {},
				capabilities: {
					'urn:setjoin:params:jmap:mail': {
						admin: {
							consoles: ['access'],
							permissions: [
								'system.config',
								'roles.manage',
								'access.policy_read',
								'access.policy_write',
								'users.read',
								'users.suspend',
								'audit.read',
								'audit.export',
							],
						},
					},
				},
			}),
		})
	);
	await page.route(/^https?:\/\/[^/]+\/jmap(?:\?|$)/, (route) =>
		route.fulfill({
			status: 503,
			contentType: 'application/problem+json',
			body: '{"title":"mail warm-up unavailable"}',
		})
	);
	await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: '{"list":[]}',
		})
	);
	await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: '{"allowed":false}',
		})
	);
}

test.describe('@admin Admin Portal -> Agent Access Governance', () => {
	test.use({ serviceWorkers: 'block' });

	test('manages feature toggle, policy ceilings, OAuth clients, grants emergency revoke, and audit export', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'Mocked admin shell warm-up returns 503 for /jmap',
			http: { status: 503, url: /\/jmap(?:\?|$)/ },
		});
		await installAdminMocks(page);

		let featureEnabled = false;
		let policy = {
			maxScopes: ['mail:read', 'mail:write_local', 'mail:act', 'calendar:read'],
			allowedClientIds: ['cli-seeded'],
			cimdEnabled: false,
			cimdAllowedDomains: ['agents.example.test'],
			grantDefaultTtlSeconds: 2592000,
			grantMaxTtlSeconds: 7776000,
			grantIdleTtlSeconds: 1209600,
			pendingActionDefaultTtlSeconds: 900,
			pendingActionMaxTtlSeconds: 3600,
			auditRetentionDays: 365,
			updatedAt: NOW,
			updatedBy: 1,
		};
		const clients = [
			{
				clientId: 'cli-seeded',
				clientName: 'Seeded MCP CLI',
				sourceKind: 'allowlist',
				redirectUris: ['http://127.0.0.1:43210/callback'],
				allowedScopes: ['mail:read', 'mail:act'],
				fetchedAt: null,
				expiresAt: null,
				revokedAt: null,
				createdAt: NOW,
				updatedAt: NOW,
			},
		];
		const grants = [
			{
				id: '91000100-0000-4000-8000-000000000001',
				userId: 70001,
				userEmail: 'alice@example.test',
				userDisplayName: 'Alice',
				name: 'Alice Claude Desktop',
				clientId: 'cli-seeded',
				tokenKind: 'personal_pat',
				tokenPrefix: 'sja_aaaa',
				scopes: ['mail:read', 'mail:act'],
				allowDelegatedMailboxes: false,
				pendingActionCount: 1,
				createdAt: NOW,
				lastUsedAt: NOW,
				expiresAt: '2027-01-04T00:00:00Z',
				revokedAt: null as string | null,
				revokedReason: null as string | null,
			},
		];
		const auditPolicy = {
			level: 'full',
			reasonRequiredAreas: ['audit'],
			agentAuditRetentionDays: 365,
		};
		const auditEntries = [
			{
				id: 101,
				occurredAt: NOW,
				userId: 70001,
				userEmail: 'alice@example.test',
				agentGrantId: grants[0].id,
				clientId: 'cli-seeded',
				surface: 'agent',
				toolOrAction: 'mail_send',
				targetType: 'email',
				targetIds: ['m-1'],
				outcome: 'confirmation_required',
				confirmationId: '92000100-0000-4000-8000-000000000001',
				metadata: {},
			},
		];

		await page.route(/\/api\/admin\/agent\/overview(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					featureEnabled,
					policy,
					clients,
					auditPolicy,
				}),
			})
		);

		await page.route(/\/api\/admin\/agent\/feature(?:\?|$)/, async (route) => {
			const body = route.request().postDataJSON() as { enabled: boolean };
			featureEnabled = body.enabled;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					featureEnabled,
					cancelledPendingActions: featureEnabled ? 0 : 1,
				}),
			});
		});

		await page.route(/\/api\/admin\/agent\/policy(?:\?|$)/, async (route) => {
			const body = route.request().postDataJSON() as typeof policy;
			policy = { ...policy, ...body, updatedAt: NOW };
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ policy, cancelledPendingActions: 1 }),
			});
		});

		await page.route(/\/api\/admin\/agent\/clients$/, async (route) => {
			const body = route.request().postDataJSON() as {
				clientId: string;
				clientName: string;
				redirectUris: string[];
				allowedScopes?: string[];
			};
			const entry = {
				clientId: body.clientId,
				clientName: body.clientName,
				sourceKind: 'allowlist',
				redirectUris: body.redirectUris,
				allowedScopes: body.allowedScopes ?? ['mail:read'],
				fetchedAt: null,
				expiresAt: null,
				revokedAt: null,
				createdAt: NOW,
				updatedAt: NOW,
			};
			clients.push(entry);
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ client: entry }),
			});
		});

		await page.route(/\/api\/admin\/agent\/clients\/revoke(?:\?|$)/, async (route) => {
			const body = route.request().postDataJSON() as { clientId: string };
			const c = clients.find((x) => x.clientId === body.clientId);
			if (c) (c as { revokedAt: string | null }).revokedAt = NOW;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					clientId: body.clientId,
					revokedGrants: 0,
					cancelledPendingActions: 0,
				}),
			});
		});

		await page.route(/\/api\/admin\/agent\/grants(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ grants, total: grants.length, hasMore: false }),
			})
		);

		await page.route(/\/api\/admin\/agent\/grants\/[^/]+\/revoke(?:\?|$)/, async (route) => {
			grants[0].revokedAt = NOW;
			grants[0].pendingActionCount = 0;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					revoked: true,
					grantId: grants[0].id,
					userId: grants[0].userId,
					cancelledPendingActions: 1,
				}),
			});
		});

		await page.route(/\/api\/admin\/agent\/audit(?:\?|$)/, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					entries: auditEntries,
					total: auditEntries.length,
					hasMore: false,
					auditPolicy,
				}),
			})
		);

		let lastExportUrl = '';
		await page.route(/\/api\/admin\/agent\/audit\/export(?:\?|$)/, async (route) => {
			lastExportUrl = route.request().url();
			if (lastExportUrl.includes('format=csv')) {
				await route.fulfill({
					status: 200,
					contentType: 'text/csv; charset=utf-8',
					body: 'id,occurred_at\r\n101,2026-12-04T02:00:00Z\r\n',
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					entries: auditEntries,
					total: auditEntries.length,
					hasMore: false,
					auditPolicy,
				}),
			});
		});

		await page.goto('/admin/agent-access');
		await expect(page.locator('[data-agent-admin-page]')).toBeVisible();

		// 1. Toggle feature ON
		await page.getByRole('switch', { name: 'Agent Access' }).click();
		await expect(page.getByText('Enabled')).toBeVisible();

		// 2. Uncheck mail:act scope ceiling and save policy (click visible label wrapping visually hidden Checkbox input)
		await page.locator('[data-agent-scope="mail:act"] label.aa-scope-text').click();
		await page.locator('[data-agent-policy-save]').click();
		expect(policy.maxScopes).not.toContain('mail:act');

		// 3. OAuth Clients tab: add new client & revoke
		await page.getByRole('tab', { name: 'OAuth Clients' }).click();
		await expect(page.locator('[data-agent-client-row="cli-seeded"]')).toBeVisible();
		await page.locator('[data-agent-client-add]').click();
		await page.getByLabel('Client ID').fill('cli-e2e-727');
		await page.getByLabel('Client name').fill('E2E Test CLI');
		await page.getByRole('button', { name: 'Save client' }).click();
		await expect(page.locator('[data-agent-client-row="cli-e2e-727"]')).toBeVisible();

		// 4. User Grants tab: emergency revoke with REVOKE confirmation
		await page.getByRole('tab', { name: 'User Grants' }).click();
		await expect(page.locator(`[data-agent-grant-row="${grants[0].id}"]`)).toBeVisible();
		await page.locator(`[data-agent-grant-revoke="${grants[0].id}"]`).click();
		await page.getByRole('textbox', { name: /Type REVOKE to confirm/i }).fill('REVOKE');
		await page.getByRole('button', { name: 'Emergency revoke' }).last().click();
		await expect(
			page.locator(`[data-agent-grant-row="${grants[0].id}"]`).getByText('Revoked')
		).toBeVisible();

		// 5. Audit & Export tab: enforces reason requirement before export, then exports CSV
		await page.getByRole('tab', { name: 'Audit & Export' }).click();
		await expect(page.locator('[data-agent-audit-row="101"]')).toBeVisible();
		await page.locator('[data-agent-export-csv]').click();
		await expect(page.getByText(/requires a reason/i)).toBeVisible();
		await page.getByPlaceholder('Ticket or audit purpose').fill('SOC2-727');
		await page.locator('[data-agent-export-csv]').click();
		await expect.poll(() => lastExportUrl).toContain('format=csv');
		expect(lastExportUrl).toContain('reason=SOC2-727');
	});

	test('shows AdminUnavailableState when overview returns 503', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'Mocked admin shell warm-up returns 503 for /jmap',
				http: { status: 503, url: /\/jmap(?:\?|$)/ },
			},
			{
				reason: 'Test intentionally returns 503 from /api/admin/agent/overview',
				http: { status: 503, url: /\/api\/admin\/agent\/overview(?:\?|$)/ },
			}
		);
		await installAdminMocks(page);
		await page.route(/\/api\/admin\/agent\/overview(?:\?|$)/, (route) =>
			route.fulfill({
				status: 503,
				contentType: 'application/problem+json',
				body: JSON.stringify({ title: 'Service unavailable', status: 503 }),
			})
		);

		await page.goto('/admin/agent-access');
		await expect(page.locator('[data-agent-admin-page]')).toBeVisible();
		await expect(page.getByRole('button', { name: /retry|try again/i })).toBeVisible();
	});
});
