import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { adminSystemVersion } from '$lib/admin/client';
import Page from './+page.svelte';

vi.mock('$lib/admin/client', () => ({ adminSystemVersion: vi.fn() }));

describe('read-only server version', () => {
	afterEach(() => vi.resetAllMocks());

	it.each([
		['current', 'Up to date', null],
		['update_available', 'Update available', null],
		['stale', 'Advisory expired', null],
		['unknown', 'Update status unknown', '2027.2.0'],
	] as const)('shows %s independently of staging', async (status, label, stagedVersion) => {
		vi.mocked(adminSystemVersion).mockResolvedValue({
			version: '2027.1.0', stagedVersion,
			advisory: {
				status, latestVersion: status === 'unknown' ? null : status === 'current' ? '2027.1.0' : '2027.2.0',
				publishedAt: null, expiresAt: null,
			},
		});
		const { container } = render(Page);
		expect(await screen.findByText(label)).toBeVisible();
		expect(adminSystemVersion).toHaveBeenCalledOnce();
		expect(container.querySelector('button, form, input, a')).toBeNull();
		expect(screen.queryByText(/install the new package/) !== null).toBe(status === 'update_available');
		expect(screen.queryByText(/setjoinctl upgrade/) !== null).toBe(Boolean(stagedVersion));
	});

	it('does not imply a current version on a failed read', async () => {
		vi.mocked(adminSystemVersion).mockRejectedValue(new Error('Offline'));
		render(Page);
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		expect(screen.queryByText('Up to date')).toBeNull();
	});

	it('retries a failed server version check in place', async () => {
		vi.mocked(adminSystemVersion)
			.mockRejectedValueOnce(new Error('Offline'))
			.mockResolvedValueOnce({
				version: '2027.1.0', stagedVersion: null,
				advisory: {
					status: 'update_available', latestVersion: '2027.2.0',
					publishedAt: null, expiresAt: null,
				},
			});
		render(Page);
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		const retry = await screen.findByRole('button', { name: /retry|try again|check|refresh|reload/i });
		retry.click();
		expect(await screen.findByText('Update available')).toBeVisible();
		expect(adminSystemVersion).toHaveBeenCalledTimes(2);
		expect(screen.queryByText('Server version unavailable')).toBeNull();
	});
});
