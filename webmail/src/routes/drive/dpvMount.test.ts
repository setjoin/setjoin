import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DrivePage from './+page.svelte';
import VersionsPage from './versions/+page.svelte';

vi.mock('$lib/components/drive/DriveApp.svelte', () => ({ default: () => null }));
vi.mock('$app/state', () => ({
	page: { url: new URL('https://setjoin.test/drive/versions?fileId=42') }
}));
vi.mock('$lib/stores/auth', async () => {
	const { readable } = await import('svelte/store');
	return {
		authenticated: readable(true),
		authInitializing: readable(false),
		user: readable({ userId: 1, accountType: 'member' }),
		authIdentity: () => '1',
		authGeneration: readable(1)
	};
});
vi.mock('$lib/stores/session', async () => {
	const { readable } = await import('svelte/store');
	return {
		discoveryRevision: readable(1),
		effectiveCaps: readable({ enabledApps: ['drive'] }),
		isGuestSession: readable(false),
		sessionResolved: readable(true)
	};
});
const get = vi.hoisted(() => vi.fn());
vi.mock('$lib/edge/client', () => ({ edgeClient: { GET: get } }));

afterEach(() => cleanup());

const badge = { name: 'Version protection' };
const nonBoolean = { dpvEnabled: 'true' as unknown as boolean };

function badgeStatus() {
	const group = within(screen.getByRole('group', badge));
	expect(group.getByRole('button', { name: 'Delete' })).toBeDisabled();
	const status = group.getByRole('status');
	expect(status).toHaveTextContent('Delete-Protected Version tag (DPV)');
	return status;
}

describe('Drive DPV badge mount', () => {
	it('keeps Drive unconfirmed without a snapshot and requires explicit opt-in', async () => {
		const { rerender } = render(DrivePage, { props: {} });
		expect(screen.queryByRole('group', badge)).toBeNull();
		await rerender({ data: nonBoolean });
		expect(screen.queryByRole('group', badge)).toBeNull();
		await rerender({ data: { dpvEnabled: true } });
		expect(badgeStatus()).toHaveTextContent('Protection is unconfirmed');
		const dpvFlags = {
			versionId: 3, stale: false, dpv: false, legalHold: true, worm: false,
			effectiveDeleteProtected: true, canSetDeleteProtection: false
		};
		await rerender({ data: { dpvEnabled: true, dpvFlags } });
		expect(badgeStatus()).toHaveTextContent('You cannot delete or overwrite this version');
		await rerender({ data: { dpvEnabled: false, dpvFlags } });
		expect(screen.queryByRole('group', badge)).toBeNull();
	});

	it('shows the main head only on opt-in after the versions graph loads', async () => {
		const response = { ok: true, status: 200 };
		get.mockResolvedValueOnce({ response, data: [{
			nodeId: 42, name: 'Minutes', kind: 'file', deletedAt: null, traverseOnly: false,
			capabilities: ['read_metadata'], headVersionId: 3
		}] }).mockResolvedValueOnce({ response, data: [
			{ id: 9, parentVersionId: 3, branchId: 7 },
			{
				id: 3, parentVersionId: null, branchId: null, deleteProtected: true,
				legalHoldActive: false, wormActive: true, effectiveDeleteProtected: true,
				canSetDeleteProtection: true
			}
		] }).mockResolvedValueOnce({ response, data: [
			{ id: 7, name: 'Review', status: 'review', headVersionId: 9, forkedFromVersionId: 3 }
		] });

		const { rerender } = render(VersionsPage, { props: {} });
		expect(await screen.findByText('Minutes')).toBeVisible();
		expect(screen.queryByRole('group', badge)).toBeNull();
		await rerender({ data: nonBoolean });
		expect(screen.queryByRole('group', badge)).toBeNull();
		await rerender({ data: { dpvEnabled: true } });
		const rows = within(badgeStatus()).getAllByRole('definition');
		expect(rows.map(row => row.textContent?.trim())).toEqual(['Active', 'Inactive', 'Active']);
		await rerender({ data: { dpvEnabled: false } });
		expect(screen.queryByRole('group', badge)).toBeNull();
		expect(get).toHaveBeenCalledTimes(3);
	});
});
