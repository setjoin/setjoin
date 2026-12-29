import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import MigrationBatchConsole, { type BatchCommand, type MigrationBatch } from './MigrationBatchConsole.svelte';

function batch(name: string, status: MigrationBatch['status'], overrides: Partial<MigrationBatch> = {}): MigrationBatch {
	return {
		batchId: name.toLowerCase(), name, revision: 'r4', status,
		preflight: { blockers: [], warnings: [] }, silentNotifications: false, ...overrides
	};
}

const copying = batch('Finance', 'copying');
const paused = batch('Research', 'paused', {
	preflight: { blockers: [], warnings: ['Full scan required'] }
});
const failed = batch('Archive', 'failed', { silentNotifications: true });
const batches = [
	batch('Legal', 'preflight', {
		preflight: { blockers: ['Retention conflict', 'External link'], warnings: ['Large version history'] }
	}),
	copying, batch('Sales', 'frozen'), batch('Support', 'cutover'), paused, failed
];

const button = (name: string) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });

// jsdom omits the default activation click for native keyboard controls.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('MigrationBatchConsole', () => {
	it('counts batches once by highest risk and shows every phase with its available action', () => {
		render(MigrationBatchConsole, { batches, onAction: vi.fn() });
		expect(screen.getByRole('tablist', { name: 'Preflight risk' })).toBeInTheDocument();
		expect(tab('All batches 6')).toHaveAttribute('aria-selected', 'true');
		expect(tab('Blockers 1')).toHaveAttribute('aria-controls', screen.getByRole('tabpanel').id);
		expect(tab('Warnings 1')).toBeInTheDocument();
		expect(tab('Ready 4')).toBeInTheDocument();
		const region = screen.getByRole('region', { name: 'Migration batch list' });
		expect(region).toHaveAttribute('tabindex', '0');
		const table = within(region).getByRole('table');
		expect(within(table).getAllByRole('row')).toHaveLength(7);
		for (const label of ['Preflight', 'Copying', 'Frozen', 'Cutover', 'Paused', 'Failed']) {
			expect(within(table).getByText(label)).toBeInTheDocument();
		}
		expect(within(table).getByText(/Retention conflict, External link/)).toBeInTheDocument();
		expect(within(table).getAllByRole('button')).toHaveLength(4);
		expect(button('Freeze Finance')).toHaveAttribute('aria-haspopup', 'dialog');
		expect(within(screen.getByRole('row', { name: /Archive/ })).getByText('Notifications silenced')).toBeVisible();
	});

	it('combines risk and status, announces no matches and returns focus when clearing filters', async () => {
		render(MigrationBatchConsole, { batches });
		await fireEvent.click(tab('Warnings 1'));
		expect(screen.getByRole('tabpanel', { name: 'Warnings 1' })).toBeInTheDocument();
		expect(screen.getByText('Showing 1 of 6')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByText('Research')).toBeVisible();
		expect(screen.queryByText('Legal')).toBeNull();
		const status = screen.getByRole('combobox', { name: 'Batch status' });
		await fireEvent.change(status, { target: { value: 'failed' } });
		expect(screen.getByText('No batches match these filters.')).toHaveAttribute('role', 'status');
		expect(screen.queryByRole('table')).toBeNull();
		await fireEvent.click(tab('Ready 4'));
		expect(screen.getByText('Archive')).toBeVisible();
		expect(screen.queryByText('Finance')).toBeNull();
		await fireEvent.click(button('Clear filters'));
		expect(tab('All batches 6')).toHaveFocus();
		expect(status).toHaveValue('');
		expect(screen.getByText('Showing 6 of 6')).toBeVisible();
	});

	it('roves across risk tabs and restores the trigger on Escape without dispatching', async () => {
		const onAction = vi.fn();
		render(MigrationBatchConsole, { batches, onAction });
		const all = tab('All batches 6');
		all.focus();
		await fireEvent.keyDown(all, { key: 'ArrowLeft' });
		const ready = tab('Ready 4');
		expect(ready).toHaveFocus();
		expect(ready).toHaveAttribute('tabindex', '0');
		expect(all).toHaveAttribute('tabindex', '-1');
		await fireEvent.keyDown(ready, { key: 'ArrowRight' });
		expect(all).toHaveFocus();
		await fireEvent.keyDown(all, { key: 'End' });
		expect(ready).toHaveFocus();
		await fireEvent.keyDown(ready, { key: 'Home' });
		expect(all).toHaveFocus();
		const trigger = button('Freeze Finance');
		await activate(trigger, 'Enter');
		const dialog = screen.getByRole('dialog', { name: 'Freeze batch?' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('Confirm freeze')).toHaveFocus();
		await fireEvent.keyDown(button('Confirm freeze'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(onAction).not.toHaveBeenCalled();
	});

	it.each([
		[copying, 'Freeze', 'freeze', /source and target read-only/],
		[paused, 'Resume', 'resume', /new freeze before cutover/],
		[batch('Sales', 'frozen'), 'Resume', 'resume', /source authority/]
	] as const)('confirms the current revision for %s and waits for the host to refresh', async (row, label, action, detail) => {
		const onAction = vi.fn<(command: BatchCommand) => void>();
		const { rerender } = render(MigrationBatchConsole, { batches: [row], onAction });
		await activate(button(`${label} ${row.name}`), ' ');
		expect(screen.getByRole('dialog')).toHaveTextContent(detail);
		expect(onAction).not.toHaveBeenCalled();
		await activate(button(`Confirm ${label.toLowerCase()}`), 'Enter');
		expect(onAction).toHaveBeenCalledExactlyOnceWith({ batchId: row.batchId, revision: 'r4', action });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText(`${label} requested for ${row.name}.`)).toHaveAttribute('role', 'status');
		expect(button(`${label} ${row.name}`)).toBeInTheDocument();
		await rerender({ batches: [{ ...row, status: 'cutover', revision: 'r5' }] });
		expect(within(screen.getByRole('table')).getByText('Cutover')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: `${label} ${row.name}` })).toBeNull();
		expect(screen.queryByText(`${label} requested for ${row.name}.`)).toBeNull();
	});

	it('clears the request notice when the reviewed batch disappears and does not restore it on return', async () => {
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction: vi.fn() });
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		const notice = screen.getByText('Freeze requested for Finance.');
		await rerender({ batches: [paused, { ...copying }] });
		expect(notice).toHaveTextContent('Freeze requested for Finance.');
		await rerender({ batches: [paused] });
		expect(screen.queryByText(/Finance/)).toBeNull();
		expect(notice.textContent).toBe('');
		await rerender({ batches: [copying] });
		expect(button('Freeze Finance')).toBeEnabled();
		expect(screen.queryByText(/requested for Finance/)).toBeNull();
	});

	it('requires fresh acknowledgement of silent notifications on retry and resets it on cancel', async () => {
		const onAction = vi.fn();
		render(MigrationBatchConsole, { batches: [failed], onAction });
		await fireEvent.click(button('Retry failed Archive'));
		expect(screen.getByRole('dialog')).toHaveTextContent('Retry only the failed items');
		await fireEvent.click(button('Confirm retry failed'));
		const check = screen.getByRole('checkbox', { name: /no notifications/ });
		expect(check).toHaveFocus();
		expect(check).toHaveAttribute('aria-invalid', 'true');
		expect(check).toHaveAccessibleDescription('Acknowledge silent notifications before continuing.');
		await fireEvent.click(check);
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(button('Cancel'));
		expect(onAction).not.toHaveBeenCalled();
		await fireEvent.click(button('Retry failed Archive'));
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Confirm retry failed'));
		expect(onAction).toHaveBeenCalledExactlyOnceWith({ batchId: 'archive', revision: 'r4', action: 'retry-failed' });
	});

	it('requires a new silent notification acknowledgement after a rejected request', async () => {
		const onAction = vi.fn().mockRejectedValueOnce(new Error('rejected')).mockResolvedValue(undefined);
		render(MigrationBatchConsole, { batches: [failed], onAction });
		await fireEvent.click(button('Retry failed Archive'));
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Confirm retry failed'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Request failed');
		expect(screen.getByRole('checkbox')).not.toBeChecked();

		await fireEvent.click(button('Confirm retry failed'));
		expect(onAction).toHaveBeenCalledOnce();
		expect(screen.getByRole('checkbox')).toHaveFocus();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Confirm retry failed'));
		expect(onAction).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('blocks incomplete assessments, findings and unavailable callbacks', async () => {
		const rows = [
			batch('Partial', 'copying', { preflight: null }),
			batch('External', 'failed', { preflight: { blockers: ['External link'], warnings: [] } }),
			copying
		];
		const { rerender } = render(MigrationBatchConsole, { batches: rows });
		expect(button('Freeze Finance')).toBeDisabled();
		await rerender({ onAction: vi.fn() });
		expect(button('Freeze Finance')).toBeEnabled();
		await fireEvent.click(tab('Blockers 2'));
		expect(screen.getByText('Assessment incomplete')).toBeVisible();
		expect(button('Freeze Partial')).toBeDisabled();
		expect(button('Retry failed External')).toBeDisabled();
	});

	it.each([
		{ preflight: { blockers: {}, warnings: [] } },
		{ preflight: { blockers: [], warnings: [null] } },
		{ preflight: { blockers: [], warnings: ['   '] } },
		{ silentNotifications: null },
		{ status: 'unknown' }
	])('drops an open confirmation on malformed batch data %j', async change => {
		const onAction = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(tab('Ready 1'));
		await fireEvent.click(button('Freeze Finance'));
		expect(screen.getByRole('dialog')).toBeVisible();
		await rerender({ batches: [{ ...copying, ...change } as unknown as MigrationBatch] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Cannot load batches.');
		await rerender({ batches: [copying] });
		expect(button('Freeze Finance')).toBeEnabled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('rejects duplicate batch IDs even when a risk filter hides the conflicting blocker', async () => {
		const onAction = vi.fn();
		const onReload = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction, onReload });
		await fireEvent.click(tab('Ready 1'));
		await fireEvent.click(button('Freeze Finance'));
		expect(screen.getByRole('dialog')).toBeVisible();
		await rerender({ batches: [copying, { ...copying, preflight: null }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Duplicate batch IDs');
		await fireEvent.click(button('Reload batches'));
		expect(onReload).toHaveBeenCalledOnce();
		await rerender({ batches: [copying] });
		expect(button('Freeze Finance')).toBeEnabled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('invalidates confirmation on a new revision, read-only access or revocation', async () => {
		const onAction = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await rerender({ batches: [{ ...copying, revision: 'r5' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText(/Batch changed/)).toBeVisible();
		await fireEvent.click(button('Freeze Finance'));
		await rerender({ readOnly: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Freeze Finance')).toBeDisabled();
		expect(screen.getByText(/Read-only access/)).toBeVisible();
		await rerender({ readOnly: false });
		await fireEvent.click(button('Freeze Finance'));
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Finance')).toBeNull();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('requires a fresh confirmation when the host replaces the action handler for the same batch', async () => {
		const onAction = vi.fn();
		const replacement = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await rerender({ onAction: replacement });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(replacement).not.toHaveBeenCalled();
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		expect(replacement).toHaveBeenCalledExactlyOnceWith({ batchId: 'finance', revision: 'r4', action: 'freeze' });
		expect(screen.getByText('Freeze requested for Finance.')).toBeVisible();
		await rerender({ onAction });
		expect(screen.queryByText(/requested for Finance/)).toBeNull();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('invalidates silent acknowledgement when warnings change without a revision bump', async () => {
		const onAction = vi.fn();
		const row = (warning: string) => ({ ...failed, preflight: { blockers: [], warnings: [warning] } });
		const { rerender } = render(MigrationBatchConsole, { batches: [row('Full scan required')], onAction });
		await fireEvent.click(button('Retry failed Archive'));
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ batches: [row('Full scan required')] });
		expect(screen.getByRole('checkbox')).toBeChecked();
		await rerender({ batches: [row('Large version history')] });
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(button('Retry failed Archive'));
		expect(screen.getByRole('dialog')).toHaveTextContent('Large version history');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('prevents duplicate submissions and permits recovery without exposing raw failures', async () => {
		let reject!: (error: Error) => void;
		const pending = new Promise<void>((_, fail) => { reject = fail; });
		const onAction = vi.fn().mockReturnValueOnce(pending).mockResolvedValue(undefined);
		render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		const submitting = button('Submitting…');
		expect(submitting).toBeDisabled();
		expect(submitting).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(submitting);
		expect(onAction).toHaveBeenCalledTimes(1);
		reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Request failed');
		expect(screen.queryByText(/private detail/)).toBeNull();
		await fireEvent.click(button('Confirm freeze'));
		expect(onAction).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('keeps the same command locked across a failed refresh until the pending request settles', async () => {
		const pending = Promise.withResolvers<void>();
		const onAction = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		await rerender({ loading: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ loading: false, error: 'Cannot load batches.' });
		await rerender({ error: null, batches: [{ ...copying }, paused] });
		expect(button('Freeze Finance')).toBeDisabled();
		expect(button('Resume Research')).toBeEnabled();
		await act(() => pending.reject(new Error('old request')));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button('Freeze Finance')).toBeEnabled();
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		expect(onAction).toHaveBeenCalledTimes(2);
		expect(screen.getByText('Freeze requested for Finance.')).toBeVisible();
	});

	it('blocks a conflicting action on the same revision until the pending action settles', async () => {
		const pending = Promise.withResolvers<void>();
		const onAction = vi.fn().mockReturnValueOnce(pending.promise);
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		expect(onAction).toHaveBeenCalledExactlyOnceWith({ batchId: 'finance', revision: 'r4', action: 'freeze' });

		await rerender({ batches: [{ ...copying, status: 'paused' }, paused] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Resume Finance')).toBeDisabled();
		expect(button('Resume Research')).toBeEnabled();
		await act(pending.resolve);
		expect(button('Resume Finance')).toBeEnabled();
		expect(screen.queryByText('Freeze requested for Finance.')).toBeNull();
	});

	it('announces a revision change and unlocks actions while the old request is pending', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction: () => pending.promise });
		const notice = screen.getAllByRole('status').find(node => !node.textContent);
		expect(notice).toHaveAttribute('aria-live', 'polite');
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		await rerender({ batches: [{ ...copying, revision: 'r5' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Freeze Finance')).toBeEnabled();
		expect(notice).toHaveTextContent('Batch changed.');
		await act(pending.resolve);
		expect(screen.getByText(/Batch changed/)).toBe(notice);
	});

	it.each(['revoked', 'readOnly'] as const)('recovers after %s clears and ignores the old response during a new request', async access => {
		const abandoned = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onAction = vi.fn().mockReturnValueOnce(abandoned.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction });
		await fireEvent.click(button('Freeze Finance'));
		await fireEvent.click(button('Confirm freeze'));
		await rerender({ [access]: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ [access]: false, batches: [paused] });
		expect(button('Resume Research')).toBeEnabled();
		await fireEvent.click(button('Resume Research'));
		await fireEvent.click(button('Confirm resume'));
		await act(abandoned.resolve);
		expect(button('Submitting…')).toBeDisabled();
		expect(screen.queryByText(/Finance/)).toBeNull();
		await act(next.resolve);
		expect(screen.getByText('Resume requested for Research.')).toBeVisible();
	});

	it.each(['', '   '])('blocks a stale confirmation when a refresh fails with a blank message (%j)', async error => {
		const onAction = vi.fn();
		const onReload = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches: [copying], onAction, onReload });
		await fireEvent.click(button('Freeze Finance'));
		expect(screen.getByRole('dialog')).toBeVisible();
		await rerender({ error });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Cannot load batches. Reload the batch list.');
		await fireEvent.click(button('Reload batches'));
		expect(onReload).toHaveBeenCalledOnce();
		await rerender({ error: null });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Freeze Finance')).toBeEnabled();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('replaces stale data during loading, load failure and empty results', async () => {
		const onReload = vi.fn();
		const { rerender } = render(MigrationBatchConsole, { batches, loading: true, onReload });
		expect(screen.getByRole('status', { name: 'Loading migration batches' })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ loading: false, error: 'Cannot load batches.' });
		expect(screen.getByRole('alert')).toHaveTextContent('Cannot load batches.');
		await fireEvent.click(button('Reload batches'));
		expect(onReload).toHaveBeenCalledOnce();
		await rerender({ error: null, batches: [] });
		expect(screen.getByText('No migration batches yet.')).toHaveAttribute('role', 'status');
	});
});
