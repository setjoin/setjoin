import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import ResolveDialog from './ResolveDialog.svelte';
import type { DriveBranch } from '$lib/drive/api';
import { DriveError } from '$lib/drive/api';

const resolveBranch = vi.fn();
const listBranches = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		resolveBranch: (...a: unknown[]) => resolveBranch(...a),
		listBranches: (...a: unknown[]) => listBranches(...a),
	};
});

function branch(overrides: Partial<DriveBranch> = {}): DriveBranch {
	return {
		id: 3,
		name: 'budget-redo',
		status: 'open',
		autoCreated: false,
		headVersionId: 21,
		forkedFromVersionId: 19,
		createdBy: 1,
		createdAt: '2026-07-09T00:00:00Z',
		resolvedBy: null,
		resolvedAt: null,
		ffEligible: true,
		...overrides,
	};
}

describe('ResolveDialog', () => {
	beforeEach(() => {
		resolveBranch.mockReset();
		listBranches.mockReset();
	});

	it('offers fast-forward only when ffEligible, and it is the first verb', async () => {
		resolveBranch.mockResolvedValue({ verb: 'ff', headVersionId: 21, newNodeId: null });
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: true }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		const verbButtons = screen
			.getAllByRole('button')
			.map((b) => b.textContent?.trim())
			.filter((text) => text && text !== 'Close');
		expect(verbButtons[0]).toBe('Make this the main document');
		await fireEvent.click(screen.getByRole('button', { name: 'Make this the main document' }));
		expect(resolveBranch).toHaveBeenCalledWith(3, 'ff', undefined);
	});

	it('hides fast-forward when not ffEligible', () => {
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: false }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		expect(screen.queryByRole('button', { name: 'Make this the main document' })).toBeNull();
	});

	it('adopt calls resolveBranch with verb adopt', async () => {
		resolveBranch.mockResolvedValue({ verb: 'adopt', headVersionId: 22, newNodeId: null });
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: false }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Take this branch as a new main version' }));
		expect(resolveBranch).toHaveBeenCalledWith(3, 'adopt', undefined);
	});

	it('keep-both reveals a prefilled name input, then submits with it', async () => {
		resolveBranch.mockResolvedValue({ verb: 'keep_both', headVersionId: null, newNodeId: 88 });
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: false }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Keep both as separate files' }));
		await screen.findByDisplayValue('Report — budget-redo.xlsx');
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		expect(resolveBranch).toHaveBeenCalledWith(3, 'keep_both', 'Report — budget-redo.xlsx');
	});

	it('discard requires a confirm step before calling resolveBranch', async () => {
		resolveBranch.mockResolvedValue({ verb: 'discard', headVersionId: null, newNodeId: null });
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: false }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Close without merging' }));
		expect(resolveBranch).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		expect(resolveBranch).toHaveBeenCalledWith(3, 'discard', undefined);
	});

	it.each(['Close without merging', 'Keep both as separate files'])('locks the pending confirmation for %s until failure', async (action) => {
		const pending = Promise.withResolvers<void>();
		resolveBranch.mockReturnValueOnce(pending.promise);
		const { rerender } = render(ResolveDialog, { open: true, branch: branch(), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: action }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		expect(resolveBranch).toHaveBeenCalledOnce();
		await rerender({ branch: branch() });
		expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		if (action === 'Keep both as separate files') expect(screen.getByRole('textbox')).toBeDisabled();

		pending.reject(new Error('offline'));
		await screen.findByRole('alert');
		expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled();
		if (action === 'Keep both as separate files') expect(screen.getByRole('textbox')).toBeEnabled();
	});

	it('requires a fresh discard confirmation when the branch head changes', async () => {
		const { rerender } = render(ResolveDialog, { open: true, branch: branch(), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Close without merging' }));
		expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
		await rerender({ branch: branch({ headVersionId: 22 }) });
		expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
		expect(screen.getByRole('button', { name: 'Close without merging' })).toBeEnabled();
		expect(resolveBranch).not.toHaveBeenCalled();
	});

	it('BZ150 re-fetches branches and re-renders without the ff option', async () => {
		resolveBranch.mockRejectedValue(new DriveError({ status: 409, code: 'BZ150', detail: 'branch is no longer open' }));
		listBranches.mockResolvedValue([branch({ ffEligible: false })]);
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: true }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Make this the main document' }));
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalledWith(5, { all: true }));
		await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Make this the main document' })).toBeNull());
		expect(screen.getByText('That branch name is taken or the branch can no longer be changed.')).toBeTruthy();
	});

	it.each(['merged', 'missing', 'failed'])('retires resolution actions after a BZ150 refresh is %s', async (outcome) => {
		resolveBranch.mockRejectedValue(new DriveError({ status: 409, code: 'BZ150', detail: 'branch closed' }));
		if (outcome === 'failed') listBranches.mockRejectedValue(new Error('offline'));
		else listBranches.mockResolvedValue(outcome === 'merged' ? [branch({ status: 'merged' })] : []);
		render(ResolveDialog, { open: true, branch: branch(), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Close without merging' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		await screen.findByRole('alert');
		await tick();
		expect(listBranches).toHaveBeenCalledWith(5, { all: true });
		expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Take this branch as a new main version' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Make this the main document' })).toBeNull();
	});

	it('does not carry a discard confirmation or late success to another branch', async () => {
		const pending = Promise.withResolvers<{ verb: string }>();
		resolveBranch.mockReturnValue(pending.promise);
		const props = { open: true, branch: branch(), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn(), onResolved: vi.fn() };
		const { rerender } = render(ResolveDialog, props);
		await fireEvent.click(screen.getByRole('button', { name: 'Close without merging' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		expect(resolveBranch).toHaveBeenCalledWith(3, 'discard', undefined);
		await rerender({ ...props, branch: branch({ id: 4, name: 'Next' }) });
		pending.resolve({ verb: 'discard' });
		await tick();
		expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
		expect(screen.getByRole('button', { name: 'Close without merging' })).toBeEnabled();
		expect(props.onClose).not.toHaveBeenCalled();
		expect(props.onResolved).not.toHaveBeenCalled();
	});

	it('BZ148 surfaces the quota error on adopt', async () => {
		resolveBranch.mockRejectedValue(new DriveError({ status: 413, code: 'BZ148', detail: 'space quota exceeded' }));
		render(ResolveDialog, { open: true, branch: branch({ ffEligible: false }), nodeId: 5, fileName: 'Report.xlsx', onClose: vi.fn() });
		await fireEvent.click(screen.getByRole('button', { name: 'Take this branch as a new main version' }));
		await vi.waitFor(() =>
			expect(screen.getByText("This space's storage quota or upload limit was exceeded.")).toBeTruthy(),
		);
	});
});
