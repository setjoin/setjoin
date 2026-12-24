import { expect, test } from './fixtures/test';
import type { AdminSwitch } from '../src/lib/admin/switches';

test.describe('Admin switch governance @admin', () => {
	test('rejects an unknown key without adding a switch to the portal', async ({ page }) => {
		const key = 'feature.unknown_w1_switch';
		const response = await page.request.put('/api/admin/switches/' + key, {
			headers: { 'X-Audit-Reason': 'Verify registered switch requirement' },
			data: { enabled: true }
		});
		expect(response.status()).toBe(404);
		await page.goto('/admin/features');
		await expect(page.getByRole('switch', { name: 'Drive', exact: true })).toBeVisible();
		// Switches are named by their localized display label, not the technical
		// key. Assert against the rendered label and the key-addressed action
		// container so a present switch for this key cannot hide from the check.
		await expect(page.getByRole('switch', { name: 'Unknown W1 Switch', exact: true })).toHaveCount(0);
		await expect(
			page.locator(`[id="feature-actions-${key}"]`).getByRole('switch')
		).toHaveCount(0);
	});
	test('changing Drive updates the current Webmail rail and Drive API admission', async ({ page }) => {
		const list = await page.request.get('/api/admin/switches');
		await expect(list).toBeOK();
		const drive = ((await list.json()) as AdminSwitch[]).find(row => row.key === 'feature.drive');
		if (!drive || drive.storedEnabled === null) throw new Error('Expected a seeded Drive switch');
		const original = drive.storedEnabled;
		const endpoint = '/api/admin/switches/feature.drive';
		const railDrive = page.getByRole('navigation', { name: 'Main navigation' })
			.getByRole('button', { name: 'Drive', exact: true });

		await page.goto('/admin/features');
		const workloads = page.getByRole('region', { name: 'Workloads' });
		try {
			for (const enabled of [!original, original]) {
				await workloads.getByRole('switch', { name: 'Drive', exact: true }).click();
				const dialog = page.getByRole('dialog', { name: 'Change feature setting?' });
				await dialog.getByLabel('Audit reason').fill('Verify Webmail navigation and Drive access');
				const acknowledged = page.waitForResponse(r =>
					new URL(r.url()).pathname === endpoint && r.request().method() === 'PUT'
				);
				await dialog.getByRole('button', { name: enabled ? 'Enable Drive' : 'Disable Drive' }).click();
				expect((await acknowledged).status()).toBe(204);
				await expect(dialog).toHaveCount(0);
				// The same document must update without navigation or reload.
				await expect(railDrive).toHaveCount(enabled ? 1 : 0);
				const spaces = await page.request.get('/api/drive/spaces');
				expect(spaces.status()).toBe(enabled ? 200 : 404);
			}
		} finally {
			const state = await page.request.get('/api/admin/switches');
			await expect(state).toBeOK();
			const latest = ((await state.json()) as AdminSwitch[]).find(row => row.key === drive.key);
			if (latest?.storedEnabled !== original) {
				const restored = await page.request.put(endpoint, {
					headers: { 'X-Audit-Reason': 'Restore seeded Drive setting after browser check' },
					data: { enabled: original }
				});
				expect(restored.status()).toBe(204);
			}
		}
	});
});

test.describe('Admin switch permissions @user', () => {
	test('an ordinary user cannot change Drive or open its admin controls', async ({ page }) => {
		const result = await page.request.put('/api/admin/switches/feature.drive', {
			headers: { 'X-Audit-Reason': 'Verify ordinary user restriction' },
			data: { enabled: false }
		});
		expect(result.status()).toBe(403);
		await page.goto('/admin/features');
		await expect(page).toHaveURL(/\/apps(?:[/?#]|$)/);
		await expect(page.getByRole('switch', { name: 'Drive', exact: true })).toHaveCount(0);
	});
});
