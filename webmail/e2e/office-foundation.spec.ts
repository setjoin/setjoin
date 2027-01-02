import { test, expect, type APIRequestContext } from './fixtures/test';
import { createHash } from 'node:crypto';
import { apiLogin, apiToken, loginAsAdmin, loginAsUser, psql, setFeature } from './helpers';
import { TEST_USERS } from './fixtures/test-data';

const MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const ts = Date.now();

type Launch = {
	launchId: string;
	sessionId: string;
	expiresAt: string;
	accessToken: string;
	wopiSrc: string;
	editorUrl: string;
};

function sqlLiteral(value: string): string {
	return `'${value.replaceAll("'", "''")}'`;
}

function seedActiveProvider(providerId: string, adminEmail: string, buildId = 'e2e-fake') {
	const pid = sqlLiteral(providerId);
	const email = sqlLiteral(adminEmail);
	const bid = sqlLiteral(buildId);
	psql(`BEGIN;
		INSERT INTO office_provider_policies(provider_id,enabled,entitlement_state,build_id,config)
			VALUES (${pid},true,'valid',${bid},
			'{"proofMode":"test_disabled","proofDiscoveryUrl":"https://office.test/hosting/discovery","editorUrl":"https://office.test/browser/editor","wopiPublicBaseUrl":"https://setjoin.test"}'::jsonb);
		INSERT INTO office_provider_qualifications(provider_id,provider_generation,config_sha256,status,profile,checks,discovery_fingerprint,route_revision,created_by,expires_at)
			SELECT provider_id,1,config_sha256,'passed','existing-provider',
			'{"discovery":"pass","proof":"pass","editor":"pass","wopiSave":"pass"}'::jsonb,
			repeat('f',64),1,(SELECT id FROM users WHERE email=${email}),now()+interval '1 hour'
			FROM office_provider_policies WHERE provider_id=${pid};
		UPDATE office_provider_policies
			SET generation=2,route_state='active_for_scope',
			active_qualification_id=(SELECT id FROM office_provider_qualifications WHERE provider_id=${pid} AND provider_generation=1 AND profile='existing-provider' ORDER BY created_at DESC LIMIT 1)
			WHERE provider_id=${pid};
		INSERT INTO office_provider_health_observations(provider_id,provider_generation,state,capacity_state,facts,expires_at)
			VALUES (${pid},2,'healthy','available','{}'::jsonb,now()+interval '1 hour');
		COMMIT;`);
}

async function removeProvider(request: APIRequestContext, adminToken: string, providerId: string) {
	return request.delete(`/api/admin/office/providers/${providerId}`, {
		headers: {
			Authorization: `Bearer ${adminToken}`,
			'X-Audit-Reason': `E2E remove provider ${providerId}`,
		},
	});
}

test.describe('Office foundation and Drive History continuity @admin', () => {
	let adminToken = '';
	const fakeProvider = `e2e_fake_${ts}`;
	const drainProvider = `e2e_drain_${ts}`;
	const featureKeys = [
		'feature.office_local_open',
		'feature.office_editing',
		'feature.drive',
	] as const;

	test.afterEach(async ({ request }) => {
		if (adminToken) {
			await removeProvider(request, adminToken, fakeProvider).catch(() => null);
			await removeProvider(request, adminToken, drainProvider).catch(() => null);
			await setFeature(request, adminToken, 'feature.office_local_open', false).catch(() => null);
			await setFeature(request, adminToken, 'feature.office_editing', false).catch(() => null);
			await setFeature(request, adminToken, 'feature.drive', true).catch(() => null);
		}
		const providerList = `${sqlLiteral(fakeProvider)},${sqlLiteral(drainProvider)}`;
		psql(`BEGIN;
			DELETE FROM office_provider_health_observations WHERE provider_id IN (${providerList});
			DELETE FROM office_provider_qualifications WHERE provider_id IN (${providerList});
			COMMIT;`);
	});

	test('OFF → history/local/web combinations → WOPI save/replay/branch → provider removal preserves Drive', async ({ page, request }) => {
		test.setTimeout(120_000);
		adminToken = await apiToken(request, TEST_USERS.admin.email, TEST_USERS.admin.password);
		for (const key of featureKeys) await setFeature(request, adminToken, key, false);
		await new Promise((resolve) => setTimeout(resolve, 1200));

		await loginAsAdmin(page);
		await page.goto('/admin/office');
		await expect(page.getByRole('heading', { name: 'Office', exact: true })).toBeVisible();
		await expect(page.getByText('Web editing', { exact: true })).toBeVisible();
		await expect(page.getByText('App local open', { exact: true })).toBeVisible();

		await setFeature(request, adminToken, 'feature.drive', true);
		await new Promise((resolve) => setTimeout(resolve, 1200));
		await loginAsUser(page);

		const spaceResponse = await page.request.post('/api/drive/spaces', {
			data: { name: `E2E Office ${ts}`, classification: 'regular' },
		});
		expect(spaceResponse.status(), `create space: ${await spaceResponse.text()}`).toBe(201);
		const spaceId = ((await spaceResponse.json()) as { id: number }).id;
		const fileName = `office-continuity-${ts}.docx`;
		const nodeResponse = await page.request.post('/api/drive/nodes', {
			data: { spaceId, parentId: null, kind: 'file', name: fileName, contentType: MIME },
		});
		expect(nodeResponse.status(), `create file: ${await nodeResponse.text()}`).toBe(201);
		const fileId = ((await nodeResponse.json()) as { id: number }).id;
		const original = Buffer.from(`office original ${ts}`);
		const originalSha = createHash('sha256').update(original).digest('hex');
		expect((await page.request.put(`/api/drive/chunks/${originalSha}?space=${spaceId}`, { data: original })).ok()).toBeTruthy();
		const versionResponse = await page.request.post(`/api/drive/files/${fileId}/versions`, {
			data: {
				contentSha256: originalSha,
				size: original.length,
				contentType: MIME,
				baseVersionId: null,
				manifest: [{ sha256: originalSha, size: original.length }],
			},
		});
		expect(versionResponse.status(), `create version: ${await versionResponse.text()}`).toBe(201);
		const baseVersionId = ((await versionResponse.json()) as { versionId: number }).versionId;

		expect((await page.request.get(`/api/drive/files/${fileId}/history`)).ok(), 'history ON with Drive').toBeTruthy();
		expect((await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=web`)).status(), 'Office OFF').toBe(404);

		await setFeature(request, adminToken, 'feature.office_editing', true);
		await setFeature(request, adminToken, 'feature.office_local_open', true);
		await new Promise((resolve) => setTimeout(resolve, 1200));

		seedActiveProvider(fakeProvider, TEST_USERS.admin.email, 'e2e-fake');

		const webChoicesResponse = await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=web`);
		expect(webChoicesResponse.ok()).toBeTruthy();
		const webChoices = (await webChoicesResponse.json()) as { localOpenAllowed: boolean; choices: Array<{ providerId: string }> };
		expect(webChoices.localOpenAllowed).toBe(false);
		expect(webChoices.choices.map((choice) => choice.providerId)).toContain(fakeProvider);
		const electronChoices = (await (await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=electron`)).json()) as {
			localOpenAllowed: boolean;
		};
		expect(electronChoices.localOpenAllowed).toBe(true);
		await setFeature(request, adminToken, 'feature.office_local_open', false);
		await new Promise((resolve) => setTimeout(resolve, 1200));
		const localOffChoices = (await (await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=electron`)).json()) as {
			localOpenAllowed: boolean;
		};
		expect(localOffChoices.localOpenAllowed).toBe(false);

		const bobEmail = TEST_USERS.bob.email.replaceAll("'", "''");
		const aliceEmail = TEST_USERS.alice.email.replaceAll("'", "''");
		const bobId = psql(`SELECT id FROM users WHERE email='${bobEmail}'`);
		psql(`SELECT drive_member_grant((SELECT id FROM users WHERE email='${aliceEmail}'),${spaceId},${bobId},'viewer')`);
		const bobToken = await apiToken(request, TEST_USERS.bob.email, TEST_USERS.bob.password);
		const bobChoices = await request.get(`/api/drive/files/${fileId}/office/choices?platform=web`, {
			headers: { Authorization: `Bearer ${bobToken}` },
		});
		expect(bobChoices.ok(), 'viewer can discover an authorized viewing context').toBeTruthy();
		const bobLaunch = await request.post(`/api/drive/files/${fileId}/office/launches`, {
			headers: { Authorization: `Bearer ${bobToken}` },
			data: { baseVersionId, providerId: fakeProvider, deviceId: 'e2e-viewer', cohortKey: 'viewer-denied' },
		});
		expect(bobLaunch.status(), 'viewer cannot mint a write launch').toBe(403);

		const launch = async (cohortKey: string): Promise<Launch> => {
			const response = await page.request.post(`/api/drive/files/${fileId}/office/launches`, {
				data: { baseVersionId, providerId: fakeProvider, deviceId: `e2e-${cohortKey}`, cohortKey },
			});
			expect(response.status(), `launch ${cohortKey}: ${await response.text()}`).toBe(201);
			return (await response.json()) as Launch;
		};
		const mainLaunch = await launch('main-save');
		const staleLaunch = await launch('stale-save');
		expect(mainLaunch.editorUrl).toContain('WOPISrc=');
		expect(mainLaunch.editorUrl).not.toContain('access_token');

		const wopi = (token: string, suffix = '') => `/api/office/wopi/files/${fileId}${suffix}?access_token=${encodeURIComponent(token)}`;
		const info = await page.request.get(wopi(mainLaunch.accessToken));
		expect(info.ok()).toBeTruthy();
		expect((await info.json()) as { BaseFileName: string; UserCanWrite: boolean }).toMatchObject({
			BaseFileName: fileName,
			UserCanWrite: true,
		});
		const originalRead = await page.request.get(wopi(mainLaunch.accessToken, '/contents'));
		expect(Buffer.from(await originalRead.body())).toEqual(original);

		const mainLock = 'main-lock';
		const staleLock = 'stale-lock';
		const lock = async (editor: Launch, value: string, override: 'LOCK' | 'UNLOCK' = 'LOCK') =>
			page.request.post(wopi(editor.accessToken), {
				headers: { 'X-WOPI-Override': override, 'X-WOPI-Lock': value },
			});
		expect(mainLaunch.sessionId).not.toBe(staleLaunch.sessionId);
		expect((await lock(mainLaunch, mainLock)).status()).toBe(200);
		const conflict = await lock(mainLaunch, 'other-lock');
		expect(conflict.status()).toBe(409);
		expect(conflict.headers()['x-wopi-lock']).toBe(mainLock);
		expect((await lock(staleLaunch, staleLock)).status()).toBe(200);

		// Count all versions, including branches, in the same read as the main head.
		const expectFileState = (head: number, versions: number, receipts: number) => {
			const state = psql(`SELECT f.head_version_id,
				(SELECT count(*) FROM drive_file_versions v WHERE v.file_node_id=f.node_id AND v.space_id=f.space_id),
				(SELECT count(*) FROM office_save_receipts r WHERE r.file_node_id=f.node_id AND r.space_id=f.space_id)
				FROM drive_files f JOIN drive_spaces s ON s.id=f.space_id
				WHERE f.node_id=${fileId} AND f.space_id=${spaceId}
				  AND s.owner_user_id=(SELECT id FROM users WHERE email='${aliceEmail}')`);
			expect(state).toBe(`${head}|${versions}|${receipts}`);
		};

		const mainBytes = Buffer.from(`office accepted ${ts}`);
		const save = async (launchValue: Launch, lockValue: string, operationKey: string, bytes: Buffer) =>
			page.request.post(wopi(launchValue.accessToken, '/contents'), {
				headers: {
					'Content-Type': 'application/octet-stream',
					'X-WOPI-Lock': lockValue,
					'X-Setjoin-Operation-Key': operationKey,
				},
				data: bytes,
			});

		// V013 rejects a new write while another cohort holds a live file lock.
		// Keep the primary lock and bytes identical across the denial and success.
		const blocked = await save(mainLaunch, mainLock, 'e2e-main-blocked', mainBytes);
		expect(blocked.status()).toBe(409);
		const problem = await blocked.json();
		expect(problem).toMatchObject({
			status: 409, code: 'BZ325', detail: 'conflict', type: 'https://setjoin.com/problems/office/lock-conflict',
		});
		const publicReply = JSON.stringify([blocked.headers(), problem]);
		expect(publicReply.includes(mainLock) || publicReply.includes(staleLock)).toBe(false);
		expectFileState(baseVersionId, 1, 0);

		expect((await lock(staleLaunch, staleLock, 'UNLOCK')).status()).toBe(200);
		const acceptedResponse = await save(mainLaunch, mainLock, 'e2e-main-save', mainBytes);
		expect(acceptedResponse.status(), 'accepted save').toBe(200);
		const accepted = (await acceptedResponse.json()) as { versionId: number; conflict: boolean; replayed: boolean };
		expect(accepted).toMatchObject({ conflict: false, replayed: false });
		expect(accepted.versionId).toBeGreaterThan(0);
		expect(accepted.versionId).not.toBe(baseVersionId);
		expectFileState(accepted.versionId, 2, 1);
		const replayResponse = await save(mainLaunch, mainLock, 'e2e-main-save', mainBytes);
		expect(replayResponse.status(), 'save replay').toBe(200);
		expect(await replayResponse.json()).toMatchObject({
			versionId: accepted.versionId,
			replayed: true,
			conflict: false,
		});
		expectFileState(accepted.versionId, 2, 1);

		// Reuse the original secondary launch so its base stays stale.
		expect((await lock(mainLaunch, mainLock, 'UNLOCK')).status()).toBe(200);
		expect((await lock(staleLaunch, staleLock)).status()).toBe(200);
		const staleBytes = Buffer.from(`office stale branch ${ts}`);
		const staleResponse = await save(staleLaunch, staleLock, 'e2e-stale-save', staleBytes);
		// A committed branch returns 409 with a receipt. GetFile stays on the cohort base.
		expect(staleResponse.status(), 'stale save').toBe(409);
		expect(staleResponse.headers()['x-wopi-itemversion']).toBeUndefined();
		const stale = (await staleResponse.json()) as { versionId: number; branchId: number };
		expect(stale).toMatchObject({
			responseClass: 'branched',
			conflict: true,
			replayed: false,
			headVersionId: accepted.versionId,
		});
		expect(stale.branchId).toBeGreaterThan(0);
		expect(stale.versionId).toBeGreaterThan(0);
		expect(stale.versionId).not.toBe(accepted.versionId);
		expect(stale.versionId).not.toBe(baseVersionId);
		expectFileState(accepted.versionId, 3, 2);

		const staleReplay = await save(staleLaunch, staleLock, 'e2e-stale-save', staleBytes);
		expect(staleReplay.status(), 'stale save replay').toBe(409);
		expect(staleReplay.headers()['x-wopi-itemversion']).toBeUndefined();
		expect(await staleReplay.json()).toMatchObject({
			versionId: stale.versionId,
			branchId: stale.branchId,
			conflict: true,
			replayed: true,
		});
		expectFileState(accepted.versionId, 3, 2);

		const historyResponse = await page.request.get(`/api/drive/files/${fileId}/history?limit=2`);
		expect(historyResponse.ok()).toBeTruthy();
		const firstHistory = (await historyResponse.json()) as {
			items: Array<{ source: string }>;
			hasMore: boolean;
			nextCursor: string | null;
		};
		expect(firstHistory.hasMore).toBe(true);
		expect(firstHistory.nextCursor).toBeTruthy();
		const secondHistory = await page.request.get(`/api/drive/files/${fileId}/history?limit=100&cursor=${encodeURIComponent(firstHistory.nextCursor!)}`);
		expect(secondHistory.ok()).toBeTruthy();
		const tamperedCursor = `${firstHistory.nextCursor!.slice(0, -1)}x`;
		expect((await page.request.get(`/api/drive/files/${fileId}/history?cursor=${encodeURIComponent(tamperedCursor)}`)).status()).toBe(400);
		expect(psql(`SELECT count(*) FROM office_save_receipts WHERE file_node_id=${fileId}`)).toBe('2');

		await page.addInitScript(() => {
			(window as unknown as { __officeSubmissions: Array<{ action: string; fields: Record<string, string> }> }).__officeSubmissions = [];
			HTMLFormElement.prototype.submit = function submit() {
				const fields = Object.fromEntries(new FormData(this).entries()) as Record<string, string>;
				(window as unknown as { __officeSubmissions: Array<{ action: string; fields: Record<string, string> }> }).__officeSubmissions.push({ action: this.action, fields });
			};
		});
		await page.goto('/drive');
		await page.getByText(`E2E Office ${ts}`, { exact: true }).click();
		await page.getByText(fileName, { exact: true }).click();
		await expect(page.getByRole('tab', { name: 'Current' })).toBeVisible();
		await page.getByRole('tab', { name: 'Timeline' }).click();
		await expect(page.getByRole('list', { name: 'File timeline' })).toBeVisible();
		await page.getByRole('tab', { name: 'Details' }).click();
		await expect(page.getByText('Office', { exact: true }).first()).toBeVisible();
		await page.getByRole('button', { name: `Edit in ${fakeProvider}` }).click();
		await expect.poll(() => page.evaluate(() =>
			(window as unknown as { __officeSubmissions: unknown[] }).__officeSubmissions.length)).toBe(1);
		const submitted = await page.evaluate(() =>
			(window as unknown as { __officeSubmissions: Array<{ action: string; fields: Record<string, string> }> }).__officeSubmissions[0]);
		expect(submitted.action).toContain('WOPISrc=');
		expect(submitted.action).not.toContain('access_token');
		expect(submitted.fields.access_token).toBeTruthy();

		seedActiveProvider(drainProvider, TEST_USERS.admin.email, 'e2e-build');
		const bothChoices = (await (await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=web`)).json()) as {
			choices: Array<{ providerId: string }>;
		};
		expect(bothChoices.choices.map((choice) => choice.providerId)).toEqual(expect.arrayContaining([fakeProvider, drainProvider]));
		psql(`UPDATE office_provider_policies SET draining=true, route_state='draining' WHERE provider_id=${sqlLiteral(drainProvider)}`);
		const drainedChoices = (await (await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=web`)).json()) as {
			choices: Array<{ providerId: string }>;
		};
		expect(drainedChoices.choices.map((choice) => choice.providerId)).not.toContain(drainProvider);

		const removed = await removeProvider(request, adminToken, fakeProvider);
		expect(removed.ok(), `remove provider: ${await removed.text()}`).toBeTruthy();
		expect((await page.request.get(wopi(mainLaunch.accessToken))).status(), 'provider removal fences existing WOPI tokens').toBe(404);
		expect(psql(`SELECT status FROM office_editor_sessions WHERE id='${mainLaunch.sessionId}'`)).toBe('revoked');
		expect((await page.request.get(`/api/drive/files/${fileId}/history`)).ok(), 'provider removal preserves history').toBeTruthy();
		const preserved = await page.request.get(`/api/drive/versions/${accepted.versionId}/content`);
		expect(preserved.ok(), 'provider removal preserves Drive bytes').toBeTruthy();
		expect(Buffer.from(await preserved.body())).toEqual(mainBytes);

		await setFeature(request, adminToken, 'feature.office_editing', false);
		await new Promise((resolve) => setTimeout(resolve, 1200));
		expect((await page.request.get(`/api/drive/files/${fileId}/office/choices?platform=web`)).status()).toBe(404);
		expect((await page.request.get(`/api/drive/files/${fileId}/history`)).ok(), 'history remains independent of editing').toBeTruthy();
		expect((await page.request.get(`/api/drive/files/${fileId}/versions`)).ok(), 'ordinary Drive versioning survives every Office flag OFF').toBeTruthy();

		await apiLogin(page, TEST_USERS.admin.email, TEST_USERS.admin.password);
		await page.goto('/admin/office');
		await expect(page.getByRole('heading', { name: 'Office', exact: true })).toBeVisible();
		const fakeCard = page.locator('.card', { has: page.getByRole('heading', { level: 3, name: fakeProvider, exact: true }) });
		await expect(fakeCard).toBeVisible();
		await expect(fakeCard.getByText('Build not recorded', { exact: true })).toBeVisible();
		await expect(fakeCard.getByText('e2e-fake', { exact: true })).toHaveCount(0);

		const drainCard = page.locator('.card', { has: page.getByRole('heading', { level: 3, name: drainProvider, exact: true }) });
		await expect(drainCard).toBeVisible();
		await expect(drainCard.getByText('draining', { exact: true })).toBeVisible();
		await expect(drainCard.getByText('e2e-build', { exact: true })).toBeVisible();

		expect(
			psql(`SELECT removed_at IS NOT NULL AND NOT enabled AND NOT draining AND config='{}'::jsonb AND entitlement_state='not_permitted' AND build_id IS NULL FROM office_provider_policies WHERE provider_id=${sqlLiteral(fakeProvider)}`),
		).toBe('t');
	});
});
