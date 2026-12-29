import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, expect, it, vi } from 'vitest';
import { t } from '$lib/i18n';
import IdentityModelConsole from './IdentityModelConsole.svelte';

const api = vi.hoisted(() => ({
	adminIdentityUpgradeStatus: vi.fn(),
	adminIdentityTransitions: vi.fn(),
	adminIdentityTransitionDetail: vi.fn(),
	adminIdentityTransitionChallenge: vi.fn(),
	adminIdentityTransitionChallengeComplete: vi.fn(),
	adminIdentityTransitionApprove: vi.fn(),
}));

vi.mock('$lib/admin/client', () => api);
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return { adminPermissions: readable(['identity.write']), hasPermission: () => true };
});

afterEach(() => {
	cleanup();
	vi.clearAllMocks();
});

it.each(['transitionId', 'personId'] as const)(
	'halts approval without refreshing a receipt with a different %s',
	async (field) => {
		const target = { transitionId: '41', transitionGeneration: '2', previewDigest: 'reviewed' };
		const detail = {
			...target, personId: '17', type: 'directory_to_local', state: 'awaiting_approval',
			approvalRequestId: '61', rollback: { boundary: 'precommit' }, effects: [],
		};
		const challenge = {
			...target, challengeId: '73', expiresAt: '2099-01-01T00:00:00Z',
			completed: false, invalidated: false,
		};
		api.adminIdentityUpgradeStatus.mockResolvedValue(null);
		api.adminIdentityTransitions.mockResolvedValue([]);
		api.adminIdentityTransitionDetail.mockResolvedValue(detail);
		api.adminIdentityTransitionChallenge.mockResolvedValue(challenge);
		api.adminIdentityTransitionChallengeComplete.mockResolvedValue({
			...challenge, elevationId: '82', consumed: false, replayed: false,
		});
		api.adminIdentityTransitionApprove.mockResolvedValue({
			...detail, state: 'authorized', transitionGeneration: '3', [field]: '999',
		});

		render(IdentityModelConsole, { initialSection: 'transitions', selectedId: target.transitionId });
		await fireEvent.input(await screen.findByRole('textbox'), { target: { value: 'Reviewed' } });
		await fireEvent.click(screen.getByRole('button', { name: t('identity.console.stepUpApprove') }));
		const dialog = within(await screen.findByRole('dialog'));
		const complete = dialog.getByRole('button', { name: t('identity.console.completedMfa') });
		await fireEvent.click(complete);

		expect(await dialog.findByRole('alert')).toBeVisible();
		expect(complete).toBeDisabled();
		expect(api.adminIdentityTransitionApprove).toHaveBeenCalledTimes(1);
		expect(api.adminIdentityTransitionDetail.mock.calls).toEqual([['41'], ['41']]);
		expect(screen.queryByText('999')).toBeNull();
	},
);
