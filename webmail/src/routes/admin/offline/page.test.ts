import { describe, it, expect, vi } from 'vitest';
import { render, fireEvent } from '@testing-library/svelte';
import Page from './+page.svelte';
import * as client from '$lib/admin/client';

describe('/admin/offline', () => {
	it('opens policy management and the device queue without the retired org-wide switch', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const master = vi.spyOn(client, 'adminOfflineGetEnabled').mockResolvedValue(true);
		const page = render(Page);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		expect(master).not.toHaveBeenCalled();
		expect(page.queryByRole('switch', { name: /enabled org-wide/i })).toBeNull();
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
	});

	it('does not present an empty pending-device queue as first-time use', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = render(Page);
		await page.findByRole('button', { name: /new policy/i });
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		expect(page.queryByText(/offline mail is enabled/i)).toBeNull();
	});
});
