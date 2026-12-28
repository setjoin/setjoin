import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { versionProtection, type ProtectionVersion } from '$lib/drive/versionProtection';
import type { DpvFlags } from './dpvModel';
import DpvProtectionBadge from './DpvProtectionBadge.svelte';

const clearFlags = {
	deleteProtected: false,
	legalHoldActive: false,
	wormActive: false,
	effectiveDeleteProtected: false,
};
const clear = { id: 42, canSetDeleteProtection: true, ...clearFlags };

afterEach(() => cleanup());

function badgeFlags(version: ProtectionVersion & typeof clearFlags, stale = false): DpvFlags {
	return {
		versionId: version.id,
		canSetDeleteProtection: version.canSetDeleteProtection,
		dpv: version.deleteProtected,
		legalHold: version.legalHoldActive,
		worm: version.wormActive,
		effectiveDeleteProtected: version.effectiveDeleteProtected,
		stale,
	};
}

function expectBadge(protection: ReturnType<typeof versionProtection>) {
	const { tagged, held, locked, confirmed, blocked, canToggle } = protection;
	const status = screen.getByRole('status');
	const rows = within(status).getAllByRole('definition');
	expect(rows.map(row => row.textContent?.trim())).toEqual(
		[tagged, held, locked].map(active => {
			if (confirmed) return active ? 'Active' : 'Inactive';
			return active ? 'Reported active' : 'Unconfirmed';
		})
	);
	const outcome = blocked ? 'You cannot delete or overwrite this version.' : 'None of these protections is active.';
	expect(status).toHaveTextContent(confirmed ? outcome : 'Protection is unconfirmed.');

	const remove = screen.getByRole('button', { name: 'Delete' });
	if (blocked) expect(remove).toBeDisabled();
	else expect(remove).toBeEnabled();
	expect(screen.getAllByRole('button')).toHaveLength(canToggle ? 2 : 1);
	if (canToggle) {
		const name = tagged ? 'Remove protection tag' : 'Add protection tag';
		expect(screen.getByRole('button', { name })).toBeEnabled();
	}
	return remove;
}

describe('DpvProtectionBadge with Drive version protection', () => {
	it.each([
		[false, false, false, false],
		[false, false, true, true],
		[false, true, false, true],
		[false, true, true, true],
		[true, false, false, true],
		[true, false, true, true],
		[true, true, false, true],
		[true, true, true, true],
	] as const)(
		'DPV=%s, Legal Hold=%s, WORM=%s gives blocked=%s when fresh and always blocks stale or inconsistent data',
		async (tagged, held, locked, blocked) => {
			const version = {
				...clear,
				deleteProtected: tagged,
				legalHoldActive: held,
				wormActive: locked,
				effectiveDeleteProtected: blocked,
			};
			const onDelete = vi.fn();
			const onDpvChange = vi.fn();
			const { rerender } = render(DpvProtectionBadge, {
				...badgeFlags(version), featureEnabled: true, onDelete, onDpvChange,
			});
			const fresh = versionProtection(version);
			expect(fresh).toEqual({ tagged, held, locked, confirmed: true, blocked, canToggle: true });
			await fireEvent.click(expectBadge(fresh));
			expect(onDelete).toHaveBeenCalledTimes(blocked ? 0 : 1);
			onDelete.mockClear();

			await rerender(badgeFlags(version, true));
			const stale = versionProtection(version, undefined, true);
			expect(stale).toEqual({ tagged, held, locked, confirmed: false, blocked: true, canToggle: false });
			await fireEvent.click(expectBadge(stale));

			await rerender(badgeFlags(version));
			expectBadge(fresh);

			const inconsistent = { ...version, effectiveDeleteProtected: !blocked };
			await rerender(badgeFlags(inconsistent));
			const disputed = versionProtection(inconsistent);
			expect(disputed).toEqual(stale);
			await fireEvent.click(expectBadge(disputed));
			expect(onDelete).not.toHaveBeenCalled();
			expect(onDpvChange).not.toHaveBeenCalled();
		}
	);

	it('uses receipt flags while the version list revokes, omits and restores tag authority', async () => {
		const version = { ...clear, deleteProtected: true, effectiveDeleteProtected: true };
		const onDpvChange = vi.fn();
		const onDelete = vi.fn();
		const { rerender } = render(DpvProtectionBadge, {
			...badgeFlags(version), featureEnabled: true, onDpvChange, onDelete,
		});
		expectBadge(versionProtection(version));
		await fireEvent.click(screen.getByRole('button', { name: 'Remove protection tag' }));
		expect(onDpvChange.mock.calls).toEqual([[false]]);
		expectBadge(versionProtection(version));

		const revoked = { ...version, canSetDeleteProtection: false };
		await rerender(badgeFlags(revoked));
		expectBadge(versionProtection(revoked));

		const receipt = { ...clearFlags, versionId: version.id };
		await rerender(badgeFlags({ ...revoked, ...receipt }));
		const denied = versionProtection(revoked, receipt);
		expect(denied).toMatchObject({ confirmed: true, blocked: false, canToggle: false });
		await fireEvent.click(expectBadge(denied));
		expect(onDelete).toHaveBeenCalledTimes(1);

		const missing = { id: version.id, ...clearFlags };
		await rerender(badgeFlags(missing));
		const unknown = versionProtection(missing);
		expect(unknown).toMatchObject({ confirmed: false, blocked: true, canToggle: false });
		await fireEvent.click(expectBadge(unknown));
		expect(onDelete).toHaveBeenCalledTimes(1);

		await rerender(badgeFlags(clear));
		expectBadge(versionProtection(clear));
		await fireEvent.click(screen.getByRole('button', { name: 'Add protection tag' }));
		expect(onDpvChange.mock.calls).toEqual([[false], [true]]);
	});

	it('withdraws both actions when the parent revokes callbacks on a confirmed clear version', async () => {
		const onDelete = vi.fn();
		const onDpvChange = vi.fn();
		const { rerender } = render(DpvProtectionBadge, {
			...badgeFlags(clear), featureEnabled: true, onDelete, onDpvChange,
		});
		const protection = versionProtection(clear);
		expectBadge(protection);

		await rerender({ onDpvChange: undefined, onDelete: undefined });
		expect(screen.getByRole('status')).toHaveTextContent('None of these protections is active.');
		const remove = screen.getByRole('button');
		expect(remove).toHaveAccessibleName('Delete');
		expect(remove).toBeDisabled();
		await fireEvent.click(remove);
		expect(onDelete).not.toHaveBeenCalled();
		expect(onDpvChange).not.toHaveBeenCalled();

		await rerender({ onDpvChange, onDelete });
		expectBadge(protection);
	});
});
