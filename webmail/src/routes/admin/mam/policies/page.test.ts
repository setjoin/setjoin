import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { setLocale } from '$lib/i18n';
import { setDeviceAccess } from '../devices/deviceTestSession';

const api = vi.hoisted(() => ({
	listPolicies: vi.fn(),
	setGlobal: vi.fn(),
	setGroup: vi.fn(),
	unsetGroup: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminMAMListPolicies: api.listPolicies,
	adminMAMSetGlobalPolicy: api.setGlobal,
	adminMAMSetGroupPolicy: api.setGroup,
	adminMAMUnsetGroupPolicy: api.unsetGroup,
}));

import Page from './+page.svelte';

describe('/admin/mam/policies', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		mockSessionLoad();
		api.listPolicies.mockResolvedValue({
			global: [
				{ policy_key: 'require_pin', policy_value: 'true', updated_at: '2026-07-22T10:00:00Z' },
			],
			groups: [
				{
					group_type: 'department',
					group_id: 5,
					policy_key: 'camera',
					policy_value: 'false',
					updated_at: '2026-07-22T10:00:00Z',
				},
			],
		});
	});

	afterEach(() => {
		resetStores();
		vi.unstubAllGlobals();
	});

	it('names the global and group policy tables as keyboard-scrollable regions with a localized actions column', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		setDeviceAccess();
		await waitFor(() => expect(screen.getByText('require_pin')).toBeInTheDocument());

		const globalRegion = screen.getByRole('region', { name: 'Global policies table' });
		expect(globalRegion).toHaveAttribute('tabindex', '0');
		expect(within(globalRegion).getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();

		const groupRegion = screen.getByRole('region', { name: 'Group policies table' });
		expect(groupRegion).toHaveAttribute('tabindex', '0');
		expect(within(groupRegion).getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();
		expect(within(groupRegion).getByText('camera')).toBeInTheDocument();
	});

	it('localizes the region and actions names in zh', async () => {
		setLocale('zh');
		try {
			await renderAsUser(Page, {}, { isAdmin: true });
			setDeviceAccess();
			await waitFor(() => expect(screen.getByText('require_pin')).toBeInTheDocument());

			const globalRegion = screen.getByRole('region', { name: '全局策略表' });
			expect(within(globalRegion).getByRole('columnheader', { name: '操作' })).toBeInTheDocument();
			const groupRegion = screen.getByRole('region', { name: '组策略表' });
			expect(within(groupRegion).getByRole('columnheader', { name: '操作' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});
});
