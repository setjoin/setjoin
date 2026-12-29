import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, {
	type CutoverRequest,
	type FenceChange,
	type MigrationPhase,
	type MigrationSnapshot
} from './ExchangeCutoverShadowPanel.svelte';

const snapshot: MigrationSnapshot = {
	runId: 'run-17',
	phase: 'Shadow',
	authorityEpoch: 42,
	writeFences: { JMAP: true, IMAP: true, SMTP: true, DAV: true, ECF: true },
	reconciliation: [
		{ entity: 'Messages', source: 1201, canonical: 1200, client: 1199 },
		{ entity: 'Contacts', source: 36, canonical: 36, client: 36 }
	],
	unexplainedLoss: 0
};

function setup(overrides: Partial<MigrationSnapshot> = {}) {
	const onCutover = vi.fn<(request: CutoverRequest) => Promise<void>>().mockResolvedValue(undefined);
	const onFenceChange = vi.fn<(change: FenceChange) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(Panel, {
		props: { snapshot: { ...snapshot, ...overrides }, onCutover, onFenceChange }
	});
	return { ...view, onCutover, onFenceChange };
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

function review() {
	return button('Review cutover');
}

async function sign(customer = 'customer-1', release = 'release-2') {
	await fireEvent.input(screen.getByLabelText('Customer acceptance owner ID'), { target: { value: customer } });
	await fireEvent.input(screen.getByLabelText('Product release owner ID'), { target: { value: release } });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Exchange shadow migration', () => {
	it('shows the checkpoint and distinguishes raw count differences from classified loss', () => {
		setup();
		expect(screen.getByText('run-17')).toBeInTheDocument();
		expect(screen.getByText('42')).toBeInTheDocument();
		expect(screen.getByText('Shadow')).toBeInTheDocument();
		const table = within(screen.getByRole('table', { name: 'Three-way reconciliation' }));
		expect(table.getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual([
			'Entity', 'Source', 'Canonical', 'Client', 'Counts'
		]);
		expect(table.getByRole('row', { name: /Messages/ })).toHaveTextContent(/1,201.*1,200.*1,199.*Differ/);
		expect(table.getByRole('row', { name: /Contacts/ })).toHaveTextContent('Match');
		expect(review()).toBeEnabled();
	});

	it.each<[MigrationPhase, string]>([
		['Assessment', 'Assessment'], ['InitialCopy', 'Initial copy'], ['Cutover', 'Cutover'],
		['Completed', 'Completed'], ['RolledBack', 'Rolled back']
	])('prevents mutations in %s', async (phase, label) => {
		const { onFenceChange } = setup({ phase });
		expect(screen.getByText(label)).toBeInTheDocument();
		expect(review()).toBeDisabled();
		for (const control of screen.getAllByRole('switch')) {
			expect(control).toBeDisabled();
			await fireEvent.click(control);
		}
		expect(onFenceChange).not.toHaveBeenCalled();
	});

	it('keeps unavailable actions read-only', () => {
		render(Panel, { props: { snapshot } });
		expect(review()).toBeDisabled();
		expect(screen.getAllByRole('switch')).toHaveLength(5);
		for (const control of screen.getAllByRole('switch')) expect(control).toBeDisabled();
	});

	it.each(['JMAP', 'IMAP', 'SMTP', 'DAV', 'ECF'] as const)(
		'requires server evidence for %s even after a successful toggle request',
		async (protocol) => {
			const { onFenceChange, rerender } = setup({ writeFences: { ...snapshot.writeFences, [protocol]: false } });
			const control = screen.getByRole('switch', { name: protocol });
			expect(control).toHaveAccessibleDescription('Unfenced');
			expect(review()).toBeDisabled();
			await fireEvent.click(control);
			expect(onFenceChange).toHaveBeenCalledExactlyOnceWith({
				runId: 'run-17', authorityEpoch: 42, protocol, fenced: true
			});
			expect(control).not.toBeChecked();
			expect(control).toBeDisabled();
			expect(review()).toBeDisabled();
			await rerender({ snapshot });
			expect(control).toBeChecked();
			expect(control).toHaveAccessibleDescription('Fenced');
			expect(review()).toBeEnabled();
		}
	);

	it('requires a new poll after a fence change succeeds even if a poll arrived while pending', async () => {
		const { onFenceChange, rerender } = setup();
		let resolve!: () => void;
		onFenceChange.mockReturnValueOnce(new Promise<void>((done) => { resolve = done; }));
		const control = screen.getByRole('switch', { name: 'DAV' });

		await fireEvent.click(control);
		await rerender({ snapshot: { ...snapshot } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Waiting for confirmation');
		resolve();
		await waitFor(() => expect(status).toHaveTextContent('Refresh the run to verify the write fence.'));
		expect(control).toBeDisabled();
		expect(review()).toBeDisabled();

		await rerender({ snapshot: { ...snapshot, writeFences: { ...snapshot.writeFences, DAV: false } } });
		expect(control).toBeEnabled();
		expect(control).not.toBeChecked();
		expect(review()).toBeDisabled();
	});

	it.each(['resolve', 'reject'] as const)('rejects a replayed early poll after switching runs while a fence change settles (%s)', async (outcome) => {
		const { onFenceChange, rerender } = setup();
		let settle!: () => void;
		onFenceChange.mockReturnValueOnce(new Promise<void>((resolve, reject) => {
			settle = outcome === 'resolve' ? resolve : reject;
		}));
		const earlyPoll: MigrationSnapshot = { ...snapshot };
		const control = screen.getByRole('switch', { name: 'DAV' });
		await fireEvent.click(control);
		await rerender({ snapshot: earlyPoll });
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for confirmation');
		await rerender({ snapshot: { ...snapshot, runId: 'run-18' } });
		settle();
		await tick();
		expect(review()).toBeEnabled();

		await rerender({ snapshot: earlyPoll });
		expect(screen.getByRole('status')).toHaveTextContent(outcome === 'resolve' ? 'Refresh the run' : 'Change unconfirmed');
		expect(review()).toBeDisabled();
		expect(control).toBeDisabled();
		await fireEvent.click(control);
		expect(onFenceChange).toHaveBeenCalledTimes(1);

		await rerender({ snapshot: { ...earlyPoll } });
		expect(control).toBeEnabled();
		expect(review()).toBeEnabled();
	});

	it('rejects a snapshot seen before the submission poll, including across successive fence changes', async () => {
		const { onFenceChange, rerender } = setup();
		const earlier: MigrationSnapshot = { ...snapshot };
		const control = screen.getByRole('switch', { name: 'DAV' });
		await rerender({ snapshot: earlier });
		await rerender({ snapshot: { ...snapshot } });
		await fireEvent.click(control);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh the run'));

		await rerender({ snapshot: earlier });
		expect(review()).toBeDisabled();
		expect(control).toBeDisabled();

		const refreshed: MigrationSnapshot = { ...snapshot, writeFences: { ...snapshot.writeFences, DAV: false } };
		await rerender({ snapshot: refreshed });
		expect(control).toBeEnabled();
		await rerender({ snapshot: { ...refreshed } });
		await fireEvent.click(control);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh the run'));
		await rerender({ snapshot: refreshed });
		expect(control).toBeDisabled();
		expect(onFenceChange).toHaveBeenCalledTimes(2);

		await rerender({ snapshot: { ...snapshot } });
		expect(review()).toBeEnabled();
	});

	it('blocks cutover while a fence removal is unconfirmed', async () => {
		const { onFenceChange } = setup();
		onFenceChange.mockRejectedValueOnce(new Error('private detail'));
		const control = screen.getByRole('switch', { name: 'DAV' });
		await fireEvent.click(control);
		expect(onFenceChange).toHaveBeenCalledWith(expect.objectContaining({ fenced: false }));
		expect(control).toBeChecked();
		expect(review()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Change unconfirmed');
		expect(screen.queryByText(/private detail/)).toBeNull();
	});

	it.each([1, -1, 0.5, NaN, Infinity])('rejects unexplained loss of %s', async (unexplainedLoss) => {
		const { onCutover } = setup({ unexplainedLoss });
		expect(review()).toBeDisabled();
		await fireEvent.click(review());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onCutover).not.toHaveBeenCalled();
	});

	it('fails closed on incomplete evidence, invalid counts and an invalid checkpoint', async () => {
		const { rerender } = setup({ writeFences: { JMAP: true } });
		expect(screen.getByRole('switch', { name: 'ECF' })).toBeDisabled();
		expect(review()).toBeDisabled();
		for (const invalid of [
			{ reconciliation: [] },
			{ reconciliation: [{ ...snapshot.reconciliation[0], source: -1 }] },
			{ reconciliation: [{ ...snapshot.reconciliation[0], client: NaN }] },
			{ runId: ' ' },
			{ authorityEpoch: Number.MAX_SAFE_INTEGER + 1 },
			{ authorityEpoch: -1 }
		]) {
			await rerender({ snapshot: { ...snapshot, ...invalid } });
			expect(review()).toBeDisabled();
		}
	});
});

describe('Dual signoff', () => {
	it('rejects blank and equivalent IDs and sends the trimmed role-specific IDs once', async () => {
		const { onCutover, rerender } = setup();
		let resolve!: () => void;
		onCutover.mockReturnValueOnce(new Promise<void>((done) => { resolve = done; }));
		await fireEvent.click(review());
		expect(screen.getByRole('dialog', { name: 'Confirm cutover' })).toHaveTextContent('run-17');
		const confirm = button('Confirm cutover');
		expect(confirm).toBeDisabled();
		await sign('   ', 'ops');
		expect(confirm).toBeDisabled();
		await sign(' Ops ', 'ops');
		expect(confirm).toBeDisabled();
		expect(screen.getByLabelText('Product release owner ID')).toBeInvalid();
		await sign('ＯＰＳ', 'ops');
		expect(confirm).toBeDisabled();
		await sign(' customer-1 ', ' release-2 ');
		expect(confirm).toBeEnabled();
		confirm.click();
		confirm.click();
		await tick();
		expect(onCutover).toHaveBeenCalledExactlyOnceWith({
			runId: 'run-17', authorityEpoch: 42, customerApproverId: 'customer-1', releaseApproverId: 'release-2'
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(review()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Waiting');
		await rerender({ snapshot: { ...snapshot } });
		expect(review()).toBeDisabled();
		resolve();
		expect(await screen.findByText(/Cutover requested/)).toHaveAttribute('role', 'status');
		await rerender({ snapshot: { ...snapshot } });
		expect(review()).toBeDisabled();
	});

	it('retains pending and submitted cutovers when another checkpoint also writes', async () => {
		const { onCutover, onFenceChange, rerender } = setup();
		let resolve!: () => void;
		onCutover.mockReturnValueOnce(new Promise<void>((done) => { resolve = done; }));
		await fireEvent.click(review());
		await sign();
		await fireEvent.click(button('Confirm cutover'));

		await rerender({ snapshot: { ...snapshot, authorityEpoch: 43 } });
		await fireEvent.click(screen.getByRole('switch', { name: 'DAV' }));
		expect(onFenceChange).toHaveBeenCalledTimes(1);
		await rerender({ snapshot });
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for confirmation');
		expect(review()).toBeDisabled();
		resolve();
		expect(await screen.findByText(/Cutover requested/)).toBeInTheDocument();
		await rerender({ snapshot: { ...snapshot } });
		expect(review()).toBeDisabled();
		expect(onCutover).toHaveBeenCalledTimes(1);
	});

	it('requires fresh evidence after a rejected cutover and never retries automatically', async () => {
		const { onCutover, rerender } = setup();
		let reject!: () => void;
		onCutover.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(review());
		await sign();
		await fireEvent.click(button('Confirm cutover'));
		await rerender({ snapshot: { ...snapshot } });
		reject();
		expect(await screen.findByText(/Change unconfirmed/)).toHaveAttribute('role', 'status');
		expect(review()).toBeDisabled();
		await rerender({ snapshot: { ...snapshot } });
		await fireEvent.click(review());
		expect(button('Confirm cutover')).toBeDisabled();
		expect(onCutover).toHaveBeenCalledTimes(1);
	});

	it('restores focus and discards both IDs on Escape or cancel', async () => {
		const { onCutover } = setup();
		review().focus();
		await fireEvent.click(review());
		await sign();
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(review()).toHaveFocus();
		await fireEvent.click(review());
		for (const input of screen.getAllByRole('textbox')) expect(input).toHaveValue('');
		await fireEvent.click(button('Cancel'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onCutover).not.toHaveBeenCalled();
	});

	it('keeps signoff across fence callback changes but retires it for a new cutover action', async () => {
		const { rerender, onCutover } = setup();
		await fireEvent.click(review());
		await sign();
		await rerender({ onFenceChange: undefined });
		expect(button('Confirm cutover')).toBeEnabled();
		expect(screen.getByLabelText('Customer acceptance owner ID')).toHaveValue('customer-1');
		const replacement = vi.fn<(request: CutoverRequest) => Promise<void>>();
		await rerender({ onCutover: replacement });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onCutover).not.toHaveBeenCalled();
		expect(replacement).not.toHaveBeenCalled();
	});

	it('retires an open confirmation when loss appears or the checkpoint changes', async () => {
		const { rerender, onCutover } = setup();
		for (const update of [
			{ unexplainedLoss: 1 }, { authorityEpoch: 43 }, { runId: 'run-18' },
			{ writeFences: { ...snapshot.writeFences, SMTP: false } }
		]) {
			await fireEvent.click(review());
			await sign();
			await rerender({ snapshot: { ...snapshot, ...update } });
			expect(screen.queryByRole('dialog')).toBeNull();
			await rerender({ snapshot });
			expect(screen.queryByRole('dialog')).toBeNull();
		}
		expect(onCutover).not.toHaveBeenCalled();
	});

	it('does not apply an old failure to a different run', async () => {
		const { onCutover, rerender } = setup();
		let reject!: () => void;
		onCutover.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(review());
		await sign();
		await fireEvent.click(button('Confirm cutover'));
		await rerender({ snapshot: { ...snapshot, runId: 'run-18' } });
		reject();
		await tick();
		expect(review()).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('Two approvals');
	});

	it('updates the table, phase and open dialog with the active locale', async () => {
		setup();
		await fireEvent.click(review());
		setLocale('zh');
		await tick();
		expect(screen.getByText('影子同步')).toBeInTheDocument();
		expect(screen.getByRole('table', { name: '三方核对' })).toBeInTheDocument();
		expect(screen.getByRole('dialog', { name: '确认切换' })).toBeInTheDocument();
		setLocale('de');
		await tick();
		expect(screen.getByText('Schattenbetrieb')).toBeInTheDocument();
		expect(screen.getByRole('table', { name: 'Drei-Wege-Abgleich' })).toHaveTextContent('1.201');
		expect(screen.getByRole('dialog', { name: 'Umschaltung bestätigen' })).toBeInTheDocument();
	});
});
