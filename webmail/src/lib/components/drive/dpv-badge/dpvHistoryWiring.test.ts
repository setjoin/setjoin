import { cleanup, fireEvent, render, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setVersionDeleteProtection, type DriveVersion } from '$lib/drive/api';
import VersionDrawer from '../VersionDrawer.svelte';
import DpvProtectionBadge from './DpvProtectionBadge.svelte';
import type { DpvFlags } from './dpvModel';

vi.mock('$lib/drive/api', async (original) => ({
	...await original<typeof import('$lib/drive/api')>(),
	history: vi.fn().mockRejectedValue({ status: 404 }),
	officeChoices: vi.fn().mockRejectedValue({ status: 404 }),
	listBranches: async () => [],
	listWatches: async () => [],
	setVersionDeleteProtection: vi.fn(),
}));

afterEach(() => {
	cleanup();
	vi.mocked(setVersionDeleteProtection).mockReset();
});

const clear = {
	deleteProtected: false, legalHoldActive: false, wormActive: false, effectiveDeleteProtected: false,
};
const tagged = { ...clear, deleteProtected: true, effectiveDeleteProtected: true };

function version(id: number, parentVersionId: number | null, flags: typeof clear): DriveVersion {
	return {
		id, parentVersionId, conflictOf: null, branchId: null, labels: [],
		sha256: 'a'.repeat(64), size: 128, author: 1, previewStatus: 'none',
		createdAt: '2026-07-10T00:00:00Z', canSetDeleteProtection: true, ...flags,
	};
}

function historyDrawer() {
	const versions = [version(31, 24, tagged), version(24, 11, tagged), version(11, null, clear)];
	const refresh = vi.fn();
	const { container, rerender } = render(VersionDrawer, {
		node: {
			id: 5, parentId: null, kind: 'file', name: 'report.txt',
			branchCount: 0, lock: null, headVersionId: 31,
		},
		versions, loading: false, classification: 'gxp', canWrite: false, mode: 'inline',
		onClose: vi.fn(), onRestoreAsNew: vi.fn(), onUploadNewVersion: vi.fn(), onView: vi.fn(),
		onLabelsChanged: refresh,
	});
	function row(id: number) {
		const element = container.querySelector<HTMLElement>(`[data-version-protection="${id}"]`);
		if (!element) throw new Error(`Missing protection for version ${id}`);
		return element;
	}
	return { versions, row, refresh, rerender };
}

function badge(versionId: number, flags: DpvFlags) {
	const onDelete = vi.fn();
	const onDpvChange = vi.fn();
	const { container, rerender } = render(DpvProtectionBadge, {
		...flags, versionId, stale: false, canSetDeleteProtection: true, featureEnabled: true, onDelete, onDpvChange,
	});
	const controls = within(container);
	return {
		controls, rerender, onDelete, onDpvChange,
		remove: controls.getByRole('button', { name: 'Delete' }),
	};
}

describe('DriveSet version history protection (#1528)', () => {
	const unprotected = { dpv: false, legalHold: false, worm: false, effectiveDeleteProtected: false };
	const protectedTag = { ...unprotected, dpv: true, effectiveDeleteProtected: true };

	it.each([
		[true, false], [false, true], [true, true],
	] as const)('keeps Hold=%s and WORM=%s on the selected badge after DPV removal', async (legalHold, worm) => {
		const current = badge(31, protectedTag);
		const previous = badge(24, { ...protectedTag, legalHold, worm });
		const oldest = badge(11, unprotected);
		const states = () => previous.controls.getAllByRole('definition').map(row => row.textContent?.trim());
		const retention = [legalHold ? 'Active' : 'Inactive', worm ? 'Active' : 'Inactive'];

		await fireEvent.click(previous.controls.getByRole('button', { name: 'Remove protection tag' }));
		expect(previous.onDpvChange.mock.calls).toEqual([[false]]);
		expect(states()).toEqual(['Active', ...retention]);
		await previous.rerender({ dpv: false });
		expect(states()).toEqual(['Inactive', ...retention]);
		expect(previous.remove).toHaveAccessibleDescription(/You cannot delete or overwrite this version/);
		expect(previous.remove).toBeDisabled();
		await fireEvent.click(previous.remove);
		expect(previous.onDelete).not.toHaveBeenCalled();
		expect(current.controls.getByRole('button', { name: 'Remove protection tag' })).toBeEnabled();
		expect(current.remove).toBeDisabled();
		expect(oldest.remove).toBeEnabled();
		expect(current.onDpvChange).not.toHaveBeenCalled();
		expect(oldest.onDpvChange).not.toHaveBeenCalled();
	});

	it('blocks stale badges independently and restores only the refreshed version', async () => {
		const current = badge(31, protectedTag);
		const previous = badge(24, unprotected);
		const oldest = badge(11, unprotected);
		expect(current.remove).toBeDisabled();
		expect(previous.remove).toBeEnabled();
		await current.rerender({ stale: true });
		await previous.rerender({ stale: true });
		expect(current.controls.getByRole('status')).toHaveTextContent('Reported active');
		for (const entry of [current, previous]) {
			expect(entry.controls.getByRole('status')).toHaveTextContent('Protection is unconfirmed.');
			expect(entry.controls.getByRole('button')).toBe(entry.remove);
			expect(entry.remove).toBeDisabled();
			await fireEvent.click(entry.remove);
			expect(entry.onDelete).not.toHaveBeenCalled();
			expect(entry.onDpvChange).not.toHaveBeenCalled();
		}
		await fireEvent.click(oldest.remove);
		expect(oldest.onDelete).toHaveBeenCalledOnce();

		await previous.rerender({ stale: false });
		expect(previous.remove).toBeEnabled();
		await fireEvent.click(previous.controls.getByRole('button', { name: 'Add protection tag' }));
		expect(previous.onDpvChange.mock.calls).toEqual([[true]]);
		expect(current.remove).toBeDisabled();
		expect(current.controls.getByRole('status')).toHaveTextContent('Protection is unconfirmed.');
		expect(current.onDpvChange).not.toHaveBeenCalled();
		expect(oldest.onDpvChange).not.toHaveBeenCalled();
	});

	it('withdraws every drawer toggle on list failure and uses the replacement list on recovery', async () => {
		const { row, versions, rerender } = historyDrawer();
		expect(within(row(31)).getByRole('button')).toHaveAccessibleName('Remove protection tag · Version 31');
		expect(within(row(11)).getByRole('button')).toHaveAccessibleName('Add protection tag · Version 11');
		await rerender({ versionsError: 'Refresh failed' });
		for (const { id } of versions) {
			expect(row(id)).toHaveTextContent('Protection unconfirmed');
			expect(row(id)).toHaveTextContent('Deletion and overwriting are blocked');
			expect(within(row(id)).queryByRole('button')).toBeNull();
		}
		expect(row(31)).toHaveTextContent('Delete-Protected Version');
		expect(row(11)).not.toHaveTextContent('No protection tag');

		await rerender({
			versionsError: '',
			versions: [
				version(31, 24, clear),
				{ ...version(24, 11, tagged), canSetDeleteProtection: false },
				version(11, null, tagged),
			],
		});
		expect(within(row(31)).getByRole('button')).toHaveAccessibleName('Add protection tag · Version 31');
		expect(row(24)).toHaveTextContent('Delete-Protected Version');
		expect(within(row(24)).queryByRole('button')).toBeNull();
		expect(within(row(11)).getByRole('button')).toHaveAccessibleName('Remove protection tag · Version 11');
		expect(setVersionDeleteProtection).not.toHaveBeenCalled();
	});

	it.each([
		[false, false, false],
		[true, false, true],
		[false, true, true],
		[true, true, true],
	] as const)(
		'clears only the middle DPV with receipt Hold=%s, WORM=%s, blocked=%s',
		async (legalHoldActive, wormActive, blocked) => {
			const { row, refresh } = historyDrawer();
			vi.mocked(setVersionDeleteProtection).mockResolvedValueOnce({
				versionId: 24, deleteProtected: false, legalHoldActive, wormActive, effectiveDeleteProtected: blocked,
			});
			await fireEvent.click(within(row(24)).getByRole('button', { name: 'Remove protection tag · Version 24' }));
			await vi.waitFor(() => expect(row(24)).toHaveTextContent('No protection tag'));
			expect(refresh).toHaveBeenCalledOnce();
			expect(vi.mocked(setVersionDeleteProtection).mock.calls).toEqual([[24, false]]);
			expect(within(row(24)).getByRole('button')).toHaveAccessibleName('Add protection tag · Version 24');
			expect(row(24).textContent?.includes('Legal Hold')).toBe(legalHoldActive);
			expect(row(24).textContent?.includes('WORM')).toBe(wormActive);
			expect(row(24).textContent?.includes('cannot be deleted or overwritten')).toBe(blocked);

			expect(row(31)).toHaveTextContent('Delete-Protected Version');
			expect(within(row(31)).getByRole('button')).toHaveAccessibleName('Remove protection tag · Version 31');
			expect(row(11)).toHaveTextContent('No protection tag');
			expect(row(11)).not.toHaveTextContent('cannot be deleted or overwritten');
			for (const id of [31, 11]) expect(row(id)).not.toHaveTextContent(/Legal Hold|WORM/);
		}
	);
});
