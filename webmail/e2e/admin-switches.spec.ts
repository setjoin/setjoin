import { expect, test } from './fixtures/test';
import type { AdminSwitch } from '../src/lib/admin/switches';

test.describe('Admin switch governance @admin', () => {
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
				await workloads.getByRole('switch', { name: /\(feature\.drive\)$/ }).click();
				const dialog = page.getByRole('dialog', { name: 'Change feature setting?' });
				await dialog.getByLabel('Audit reason').fill('Verify Webmail navigation and Drive access');
				const acknowledged = page.waitForResponse(r =>
					new URL(r.url()).pathname === endpoint && r.request().method() === 'PUT'
				);
				await dialog.getByRole('button', { name: 'Confirm' }).click();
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
