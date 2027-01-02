import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import BranchPanel from './BranchPanel.svelte';
import type { DriveBranch } from '$lib/drive/api';
import { DriveError } from '$lib/drive/api';

const listBranches = vi.fn();
const createBranch = vi.fn();
const renameBranch = vi.fn();
const setBranchStatus = vi.fn();
const resolveBranch = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listBranches: (...a: unknown[]) => listBranches(...a),
		createBranch: (...a: unknown[]) => createBranch(...a),
		renameBranch: (...a: unknown[]) => renameBranch(...a),
		setBranchStatus: (...a: unknown[]) => setBranchStatus(...a),
		resolveBranch: (...a: unknown[]) => resolveBranch(...a),
	};
});

function branch(overrides: Partial<DriveBranch> = {}): DriveBranch {
	return {
		id: 1,
		name: 'budget-redo',
		status: 'open',
		autoCreated: false,
		headVersionId: 10,
		forkedFromVersionId: 9,
		createdBy: 42,
		createdAt: '2026-07-01T00:00:00Z',
		resolvedBy: null,
		resolvedAt: null,
		ffEligible: true,
		...overrides,
	};
}

describe('BranchPanel', () => {
	beforeEach(() => {
		listBranches.mockReset();
		createBranch.mockReset();
		renameBranch.mockReset();
		setBranchStatus.mockReset();
		resolveBranch.mockReset();
	});

	it('renders the branch list: name, status chip, age; merged/discarded hidden by default', async () => {
		listBranches.mockResolvedValue([branch()]);
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
		expect(screen.getByText('Open')).toBeTruthy();
		expect(listBranches).toHaveBeenCalledWith(5, { all: false });
	});

	it('"show closed" toggle re-fetches with all:true', async () => {
		listBranches.mockResolvedValue([]);
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalledWith(5, { all: false }));
		const toggle = screen.getByLabelText('Show closed branches');
		await fireEvent.click(toggle);
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalledWith(5, { all: true }));
		expect(listBranches).toHaveBeenCalledTimes(2);
	});

	it('drops stale branch lists and pending drafts on file changes', async () => {
		const old = Promise.withResolvers<DriveBranch[]>();
		listBranches.mockReturnValueOnce(old.promise).mockResolvedValueOnce([branch({ name: 'Current' })]);
		const props = { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' };
		const { rerender } = render(BranchPanel, props);
		await fireEvent.input(screen.getByLabelText('Branch name'), { target: { value: 'private draft' } });
		await rerender({ ...props, nodeId: 6 });
		await screen.findByText('Current');
		old.resolve([branch()]);
		await tick();
		expect(screen.queryByText('budget-redo')).toBeNull();
		expect(screen.getByLabelText('Branch name')).toHaveValue('');
		expect(screen.getByText('Current')).toBeTruthy();
	});

	it('requires a real base version and submits Enter once while a create is pending', async () => {
		const pending = Promise.withResolvers<{ branchId: number }>();
		createBranch.mockReturnValue(pending.promise);
		listBranches.mockResolvedValue([]);
		const props = { nodeId: 5, fromVersionId: 0, canWrite: true, fileName: 'report.xlsx', onChanged: vi.fn() };
		const { rerender } = render(BranchPanel, props);
		const input = screen.getByLabelText('Branch name');
		await fireEvent.input(input, { target: { value: 'draft' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(createBranch).not.toHaveBeenCalled();
		await rerender({ ...props, fromVersionId: 10 });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(createBranch).toHaveBeenCalledOnce();
		expect(createBranch).toHaveBeenCalledWith(5, 'draft', 10);
		await rerender({ ...props, nodeId: 6 });
		pending.resolve({ branchId: 99 });
		await tick();
		expect(props.onChanged).not.toHaveBeenCalled();
		expect(listBranches).toHaveBeenCalledTimes(2);
	});

	it('dismisses an open resolution when write permission is lost', async () => {
		listBranches.mockResolvedValue([branch()]);
		const props = { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' };
		const { rerender } = render(BranchPanel, props);
		await fireEvent.click(await screen.findByRole('button', { name: 'Resolve' }));
		expect(screen.getByRole('button', { name: 'Make this the main document' })).toBeTruthy();
		await rerender({ ...props, canWrite: false });
		expect(screen.queryByRole('button', { name: 'Make this the main document' })).toBeNull();
		expect(resolveBranch).not.toHaveBeenCalled();
	});

	it('"New branch from this version" calls createBranch with the current version id', async () => {
		listBranches.mockResolvedValue([]);
		createBranch.mockResolvedValue({ branchId: 99 });
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		const input = screen.getByLabelText('Branch name');
		await fireEvent.input(input, { target: { value: 'new-idea' } });
		await fireEvent.click(screen.getByRole('button', { name: 'New branch from this version' }));
		await vi.waitFor(() => expect(createBranch).toHaveBeenCalledWith(5, 'new-idea', 10));
	});

	it('rename inline calls renameBranch', async () => {
		listBranches.mockResolvedValue([branch()]);
		renameBranch.mockResolvedValue(undefined);
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Rename branch' }));
		const input = screen.getByDisplayValue('budget-redo');
		expect(input).toHaveFocus();
		expect(input).toHaveAccessibleName('Rename branch');
		await fireEvent.input(input, { target: { value: 'budget-redo-2' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await vi.waitFor(() => expect(renameBranch).toHaveBeenCalledWith(1, 'budget-redo-2'));
	});

	it('"Ready for review" calls setBranchStatus(id, review)', async () => {
		listBranches.mockResolvedValue([branch()]);
		setBranchStatus.mockResolvedValue(undefined);
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Ready for review' }));
		await vi.waitFor(() => expect(setBranchStatus).toHaveBeenCalledWith(1, 'review'));
	});

	it('BZ150 duplicate-name error surfaces the localized message', async () => {
		listBranches.mockResolvedValue([]);
		createBranch.mockRejectedValue(new DriveError({ status: 409, code: 'BZ150', detail: 'branch is no longer open' }));
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx' });
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		const input = screen.getByLabelText('Branch name');
		await fireEvent.input(input, { target: { value: 'dup' } });
		await fireEvent.click(screen.getByRole('button', { name: 'New branch from this version' }));
		await vi.waitFor(() =>
			expect(screen.getByText('That branch name is taken or the branch can no longer be changed.')).toBeTruthy(),
		);
	});

	it('"Resolve" opens ResolveDialog for that branch and calling ff routes through resolveBranch', async () => {
		listBranches.mockResolvedValue([branch()]);
		resolveBranch.mockResolvedValue({ verb: 'ff', headVersionId: 10, newNodeId: null });
		const onChanged = vi.fn();
		render(BranchPanel, { nodeId: 5, fromVersionId: 10, canWrite: true, fileName: 'report.xlsx', onChanged });
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Resolve' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Make this the main document' }));
		await vi.waitFor(() => expect(resolveBranch).toHaveBeenCalledWith(1, 'ff', undefined));
		await vi.waitFor(() => expect(onChanged).toHaveBeenCalled());
	});

	it('renders inside shared Drawer primitive, respects open=false, and stacks ResolveDialog on Escape in overlay mode', async () => {
		listBranches.mockResolvedValue([branch()]);
		const closed = render(BranchPanel, {
			open: false,
			nodeId: 5,
			fromVersionId: 10,
			canWrite: true,
			fileName: 'report.xlsx',
		});
		expect(closed.container.querySelector('.sj-drawer')).toBeNull();
		closed.unmount();

		const onClose = vi.fn();
		const { container } = render(BranchPanel, {
			open: true,
			mode: 'overlay',
			onClose,
			nodeId: 5,
			fromVersionId: 10,
			canWrite: true,
			fileName: 'report.xlsx',
		});
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
		expect(container.querySelector('.sj-drawer[data-drawer-mode="overlay"]')).toBeTruthy();

		const resolveBtn = screen.getByRole('button', { name: 'Resolve' });
		resolveBtn.focus();
		await fireEvent.click(resolveBtn);
		expect(screen.getByRole('dialog', { name: 'Resolve "budget-redo"' })).toBeTruthy();

		// First Escape closes only ResolveDialog and restores focus to Resolve button
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog', { name: 'Resolve "budget-redo"' })).toBeNull();
		expect(onClose).not.toHaveBeenCalled();
		expect(document.activeElement).toBe(resolveBtn);

		// Second Escape closes BranchPanel Drawer
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('consumes Escape inside inline branch rename input without closing overlay Drawer', async () => {
		listBranches.mockResolvedValue([branch()]);
		const onClose = vi.fn();
		const { container } = render(BranchPanel, {
			open: true,
			mode: 'overlay',
			onClose,
			nodeId: 5,
			fromVersionId: 10,
			canWrite: true,
			fileName: 'report.xlsx',
		});
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Rename branch' }));
		const renameInput = container.querySelector('.bp__rename') as HTMLInputElement;
		expect(renameInput).not.toBeNull();

		await fireEvent.keyDown(renameInput, { key: 'Escape' });
		expect(container.querySelector('.bp__rename')).toBeNull();
		expect(onClose).not.toHaveBeenCalled();

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
	});
});
