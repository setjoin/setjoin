import { describe, it, expect, vi } from 'vitest';
import { render, fireEvent, waitFor } from '@testing-library/svelte';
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

	it('orders the policy and device panels under one H1 without skipping heading levels', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = render(Page);
		expect(await page.findByRole('heading', { level: 1, name: 'Offline mail' })).toBeVisible();
		await waitFor(() => expect(page.getByRole('heading', { level: 2, name: 'Policies' })).toBeInTheDocument());
		expect(page.getByRole('heading', { level: 2, name: 'Sync policy preview' })).toBeInTheDocument();

		const levels = () =>
			[...page.container.querySelectorAll<HTMLElement>('h1,h2,h3,h4,h5,h6,[role="heading"]')].map((el) => {
				const tagLevel = /^H([1-6])$/.exec(el.tagName)?.[1];
				return tagLevel ? Number(tagLevel) : Number(el.getAttribute('aria-level') ?? 0);
			});
		const assertOrder = () => {
			const found = levels();
			expect(page.container.querySelectorAll('h1')).toHaveLength(1);
			expect(page.container.querySelectorAll('h3,h4,h5,h6')).toHaveLength(0);
			expect(found[0]).toBe(1);
			expect(Math.max(...found)).toBe(2);
			for (let i = 1; i < found.length; i++) {
				expect(found[i] - found[i - 1], `heading jump before index ${i}`).toBeLessThanOrEqual(1);
			}
		};
		assertOrder();

		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(await page.findByRole('heading', { level: 2, name: 'Pending devices' })).toBeInTheDocument();
		expect(page.getByRole('heading', { level: 1, name: 'Offline mail' })).toBeInTheDocument();
		assertOrder();
	});
});
