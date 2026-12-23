import { expect, test } from './fixtures/test';
import type { OfflinePolicy, OfflinePolicyInput } from '../src/lib/admin/client';

function policyInput(row: OfflinePolicy): OfflinePolicyInput {
	return {
		name: row.name,
		scope_type: row.scope_type,
		scope_id: row.scope_id,
		enabled: row.enabled,
		max_offline_days: row.max_offline_days,
		require_approval: row.require_approval,
		wipe_on_logout: row.wipe_on_logout,
		priority: row.priority,
		background_sync_allowed: row.background_sync_allowed,
		automatic_network_max: row.automatic_network_max,
		attachment_prefetch_max: row.attachment_prefetch_max,
	};
}

test.describe('Offline policy management @admin', () => {
	test('edits an automatic refresh limit and reopens the persisted policy', async ({ page }) => {
		const list = '/api/admin/offline/policies';
		const readBase = async () => {
			const response = await page.request.get(list);
			await expect(response).toBeOK();
			const base = ((await response.json()) as OfflinePolicy[])
				.find(row => row.scope_type === 'global' && row.scope_id === null);
			if (!base) throw new Error('Expected the seeded global cache policy');
			return base;
		};
		const base = await readBase();
		const original = policyInput(base);
		const nextLimit = original.automatic_network_max === 'unmetered' ? 'never' : 'unmetered';
		const endpoint = list + '/' + base.id;
		const edit = page.locator('.sj-ope__row')
			.filter({ has: page.getByText(base.name, { exact: true }) })
			.getByRole('button', { name: 'Edit' });
		const network = page.getByRole('combobox', { name: 'Automatic refresh network limit' });

		await page.goto('/admin/offline');
		await edit.click();
		await expect(network).toHaveValue(original.automatic_network_max);
		await network.selectOption(nextLimit);
		const ack = page.waitForResponse(response =>
			new URL(response.url()).pathname === endpoint && response.request().method() === 'PUT'
		);
		try {
			await page.getByRole('button', { name: 'Save', exact: true }).click();
			expect((await ack).ok()).toBe(true);
			expect(policyInput(await readBase())).toEqual({ ...original, automatic_network_max: nextLimit });
			await page.reload();
			await edit.click();
			await expect(network).toHaveValue(nextLimit);
		} finally {
			const latest = policyInput(await readBase());
			if (latest.automatic_network_max !== original.automatic_network_max) {
				await expect(await page.request.put(endpoint, { data: original })).toBeOK();
				expect(policyInput(await readBase())).toEqual(original);
			}
		}
	});
});

test.describe('Offline device settings @user', () => {
	test('a signed-in browser explains the native cache requirement without presenting device controls', async ({ page }) => {
		await page.goto('/settings');
		await expect(page.getByText('Offline mail requires the setjoin desktop or mobile app.')).toBeVisible();
		await expect(page.getByRole('switch', { name: 'Cache mail on this device' })).toHaveCount(0);
		await expect(page.getByTestId('e5-network-prefs')).toHaveCount(0);
	});
});
