import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import Wizard, { type MergeBatch, type MergePlan, type MergeSource } from './DocxMailMergeWizard.svelte';

const digest = 'a'.repeat(64);
const csv: MergeSource = {
	id: 'team', name: 'Team.csv', format: 'csv', version: 'v1',
	headers: ['Email', 'Name', 'Code'],
	rows: [
		{ rowIndex: 2, cells: ['ada@example.org', 'Ada', '0012'] },
		{ rowIndex: 3, cells: ['ben@example.org', 'Ben', ''] }
	]
};
const xlsx: MergeSource = {
	id: 'members', name: 'Members.xlsx', format: 'xlsx', sheet: 'East', version: 'v2',
	headers: ['Full name', 'Contact', 'Code'],
	rows: [
		{ rowIndex: 4, cells: ['<b>Ava</b>', 'ava@example.org', '0007'] },
		{ rowIndex: 5, cells: [' ', '', '0013'] },
		{ rowIndex: 6, cells: ['Invalid', 'a..b@example.org', ''] },
		{ rowIndex: 7, cells: ['Duplicate', 'AVA@example.org', ''] },
		{ rowIndex: 8, cells: ['Formula', 'cam@example.org', ''], diagnostics: ['Unconfirmed formula'] },
		{ rowIndex: 9, cells: ['Short row', 'dan@example.org'] }
	]
};
const approved: MergeBatch = {
	sha256: digest, sender: 'sender@example.org', policy: 'selfConfirm', approval: 'approved',
	delivery: 'unconfirmed', receipts: []
};
const running: MergeBatch = {
	...approved, delivery: 'running',
	receipts: [
		{ rowIndex: 3, recipient: 'ben@example.org', state: 'unknown' },
		{ rowIndex: 2, recipient: 'ada@example.org', state: 'succeeded' }
	]
};

function setup(batch: MergeBatch = approved, sources: MergeSource[] = [csv, xlsx], readOnly = false) {
	const inputs = {
		sources, batch, readOnly, revoked: false,
		placeholders: [{ name: 'Name', required: true }, { name: 'Code', required: false }],
		onClose: vi.fn(), onConfirm: vi.fn(), onDispatch: vi.fn(), onControl: vi.fn(),
		onPrepare: vi.fn<(plan: MergePlan) => string | Promise<string>>(() => digest)
	};
	return { ...render(Wizard, { props: inputs }), ...inputs };
}

const button = (name: string) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });
const click = (name: string) => fireEvent.click(button(name));
const check = () => screen.getByRole('checkbox', { name: 'I confirm dispatch to 2 recipients' });

async function prepare() {
	await click('Preview recipients');
	await click('Prepare batch');
	expect(tab('Approval')).toHaveAttribute('aria-selected', 'true');
}

async function dispatch() {
	await prepare();
	await fireEvent.click(check());
	await click('Dispatch batch');
}

// jsdom omits the native button activation that follows an unhandled Enter or Space.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	target.focus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

describe('DOCX mail merge', () => {
	it('exposes a modal, linked step panels, keyboard navigation and a polite summary', async () => {
		const { onClose, onDispatch } = setup();
		const dialog = screen.getByRole('dialog', { name: 'Mail merge' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(screen.getByRole('tablist', { name: 'Mail merge steps' })).toBeInTheDocument();
		const panel = screen.getByRole('tabpanel', { name: 'Source' });
		expect(tab('Source')).toHaveAttribute('aria-controls', panel.id);
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(tab('Approval')).toBeDisabled();
		expect(tab('Progress')).toBeDisabled();
		await fireEvent.keyDown(tab('Source'), { key: 'ArrowRight' });
		expect(tab('Recipients')).toHaveFocus();
		expect(screen.getByRole('region', { name: 'Recipient preview' })).toHaveAttribute('tabindex', '0');
		expect(screen.getByText('0012')).toBeInTheDocument();
		await fireEvent.keyDown(tab('Recipients'), { key: 'ArrowLeft' });
		expect(tab('Source')).toHaveFocus();
		await activate(button('Preview recipients'), 'Enter');
		await activate(button('Back'), ' ');
		expect(tab('Source')).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledOnce();
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('leaves modified navigation keys to the browser', async () => {
		setup();
		const first = tab('Source');
		first.focus();
		for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey', 'isComposing']) {
			expect(await fireEvent.keyDown(first, { key: 'ArrowRight', [modifier]: true })).toBe(true);
			expect(first).toHaveAttribute('aria-selected', 'true');
			expect(first).toHaveFocus();
		}
	});

	it('falls back to the first source when the selected worksheet disappears', async () => {
		const { rerender } = setup();
		await fireEvent.change(screen.getByLabelText('Data source'), { target: { value: xlsx.id } });
		await rerender({ sources: [csv] });
		expect(screen.getByLabelText('Data source')).toHaveValue(csv.id);
		expect(screen.getByLabelText('Recipient email')).toHaveValue('Email');
		await rerender({ sources: [csv, xlsx] });
		expect(screen.getByLabelText('Data source')).toHaveValue(csv.id);
		await click('Preview recipients');
		expect(screen.getByText('ada@example.org')).toBeInTheDocument();
	});

	it('clamps the preview to the last remaining page even when the pager disappears', async () => {
		const rows = Array.from({ length: 51 }, (_, i) => ({
			rowIndex: i + 2, cells: [`user${i}@example.org`, 'User', '']
		}));
		const { rerender } = setup(approved, [{ ...csv, rows }]);
		await click('Preview recipients');
		await click('Next page');
		await click('Next page');
		expect(screen.getByText('user50@example.org')).toBeInTheDocument();
		await rerender({ sources: [{ ...csv, rows: rows.slice(0, 26) }] });
		expect(screen.getByText('user25@example.org')).toBeInTheDocument();
		expect(button('Next page')).toBeDisabled();
		await rerender({ sources: [csv] });
		expect(screen.queryByRole('button', { name: 'Next page' })).toBeNull();
		expect(screen.getByText('ada@example.org')).toBeInTheDocument();
		await rerender({ sources: [{ ...csv, rows }] });
		expect(button('Previous page')).toBeDisabled();
		expect(screen.getByText('user0@example.org')).toBeInTheDocument();
	});

	it('remaps a worksheet, isolates invalid rows and prepares only the exact valid source rows', async () => {
		const { onPrepare, onDispatch, container, rerender } = setup();
		await fireEvent.change(screen.getByLabelText('Data source'), { target: { value: 'members' } });
		expect(button('Preview recipients')).toBeDisabled();
		expect(screen.getByLabelText('Recipient email')).toHaveValue('');
		await fireEvent.change(screen.getByLabelText('Recipient email'), { target: { value: 'Contact' } });
		await fireEvent.change(screen.getByLabelText('«Name» (required)'), { target: { value: 'Full name' } });
		await click('Preview recipients');
		expect(screen.getByRole('status')).toHaveTextContent('1 ready · 5 excluded');
		expect(screen.getByText('<b>Ava</b>')).toBeInTheDocument();
		expect(container.querySelector('b')).toBeNull();
		expect(screen.getByText('0007')).toBeInTheDocument();
		expect(screen.getByText('Missing email · Missing Name')).toBeInTheDocument();
		expect(screen.getByText('Invalid email')).toBeInTheDocument();
		expect(screen.getByText('Duplicate of row 4')).toBeInTheDocument();
		expect(screen.getByText('Unconfirmed formula')).toBeInTheDocument();
		expect(screen.getByText('Column count mismatch')).toBeInTheDocument();
		expect(screen.queryByText('0013')).toBeNull();
		await click('Prepare batch');
		expect(onPrepare).toHaveBeenCalledWith({
			sourceId: 'members', version: 'v2', sheet: 'East', recipientColumn: 'Contact', rowIndices: [4],
			fields: [
				{ placeholder: 'Name', column: 'Full name', required: true },
				{ placeholder: 'Code', column: 'Code', required: false }
			]
		});
		await rerender({ batch: { ...approved }, sources: [csv, { ...xlsx }] });
		expect(screen.getByRole('status')).toHaveTextContent('Approved');
		await click('Back');
		await click('Back');
		expect(screen.getByLabelText('Recipient email')).toHaveValue('Contact');
		expect(screen.getByLabelText('«Name» (required)')).toHaveValue('Full name');
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('blocks empty sources, unmapped fields and batches without valid recipients', async () => {
		const { rerender, onPrepare } = setup(approved, []);
		expect(screen.getByRole('status')).toHaveTextContent('No CSV or XLSX');
		expect(button('Preview recipients')).toBeDisabled();
		await rerender({ sources: [{ ...csv, rows: [] }] });
		expect(screen.getByRole('alert')).toHaveTextContent('no recipients');
		await rerender({ sources: [csv] });
		await fireEvent.change(screen.getByLabelText('Recipient email'), { target: { value: 'Name' } });
		await click('Preview recipients');
		expect(screen.getByRole('alert')).toHaveTextContent('No valid recipients');
		expect(button('Prepare batch')).toBeDisabled();
		expect(onPrepare).not.toHaveBeenCalled();
	});

	it('keeps initiator confirmation, independent review and explicit dispatch separate', async () => {
		const dual: MergeBatch = {
			...approved, policy: 'dualReview', reviewer: 'Jo', approval: 'awaitingConfirmation'
		};
		const { rerender, onConfirm, onDispatch } = setup(dual);
		await prepare();
		expect(screen.getByText('Jo')).toBeInTheDocument();
		expect(screen.getByText(digest)).toBeInTheDocument();
		await click('Confirm approval');
		expect(onConfirm).toHaveBeenCalledWith(digest);
		await rerender({ batch: { ...dual, approval: 'awaitingReview' } });
		expect(screen.getByRole('status')).toHaveTextContent('Awaiting the second reviewer');
		expect(button('Dispatch batch')).toBeDisabled();
		expect(screen.queryByRole('checkbox')).toBeNull();
		await rerender({ batch: { ...dual, approval: 'approved' } });
		expect(button('Dispatch batch')).toBeDisabled();
		await fireEvent.click(check());
		expect(onDispatch).not.toHaveBeenCalled();
		await activate(button('Dispatch batch'), 'Enter');
		expect(onDispatch).toHaveBeenCalledExactlyOnceWith(digest);
		expect(tab('Approval')).toBeDisabled();
		expect(tab('Progress')).toHaveFocus();
	});

	it('drops consent on back navigation, digest mismatch and changed source version', async () => {
		const { rerender, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		await click('Back');
		await click('Prepare batch');
		expect(check()).not.toBeChecked();
		await fireEvent.click(check());
		await rerender({ batch: { ...approved, sha256: 'b'.repeat(64) } });
		expect(button('Dispatch batch')).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('could not be verified');
		await rerender({ batch: approved });
		expect(check()).not.toBeChecked();
		await fireEvent.click(check());
		await rerender({ sources: [{ ...csv, version: 'changed' }] });
		expect(button('Dispatch batch')).toBeDisabled();
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it.each([
		{ cells: ['eve@example.org', 'Ada', '0012'] },
		{ cells: ['ada@example.org', 'Ada', '0013'] }
	])('invalidates the prepared batch when preview data changes at the same version %o', async ({ cells }) => {
		const { rerender, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		await rerender({ sources: [{ ...csv, rows: csv.rows.map(row => ({ ...row })) }] });
		expect(button('Dispatch batch')).toBeEnabled();
		await rerender({ sources: [{ ...csv, rows: [{ ...csv.rows[0], cells }, csv.rows[1]] }] });
		expect(screen.getByRole('alert')).toHaveTextContent('could not be verified');
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Dispatch batch');
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('invalidates a confirmed batch when its source ID becomes ambiguous', async () => {
		const { rerender, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		expect(button('Dispatch batch')).toBeEnabled();
		const other = { ...csv, rows: [{ rowIndex: 2, cells: ['other@example.org', 'Other', ''] }] };
		await rerender({ sources: [csv, other] });
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Dispatch batch');
		expect(onDispatch).not.toHaveBeenCalled();
		await click('Back');
		expect(button('Prepare batch')).toBeDisabled();
		await click('Back');
		expect(button('Preview recipients')).toBeDisabled();
		await rerender({ sources: [csv, other, xlsx] });
		expect(screen.getByLabelText('Data source')).toHaveValue(xlsx.id);
	});

	it.each(['Email', 'name', ' '])('blocks ambiguous column %j even when the preview values would match', async header => {
		const { rerender, onPrepare, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		expect(button('Dispatch batch')).toBeEnabled();
		await rerender({ sources: [{
			...csv, headers: [...csv.headers, header],
			rows: csv.rows.map(row => ({ ...row, cells: [...row.cells, 'other@example.org'] }))
		}] });
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Dispatch batch');
		expect(onDispatch).not.toHaveBeenCalled();
		await click('Back');
		expect(button('Prepare batch')).toBeDisabled();
		await click('Back');
		expect(button('Preview recipients')).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('blank or duplicate column names');
		expect(onPrepare).toHaveBeenCalledOnce();
	});

	it('blocks ambiguous merge fields and requires a fresh review after correction', async () => {
		const { rerender, placeholders, onPrepare, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		await rerender({ placeholders: [placeholders[0], { name: 'Name', required: false }] });
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Back');
		expect(button('Prepare batch')).toBeDisabled();
		await click('Back');
		expect(screen.getByRole('alert')).toHaveTextContent('invalid or duplicate merge fields');
		expect(tab('Recipients')).toBeDisabled();
		expect(button('Preview recipients')).toBeDisabled();
		expect(onPrepare).toHaveBeenCalledOnce();
		await rerender({ placeholders: [{ name: null as unknown as string, required: true }] });
		expect(screen.getByLabelText('Recipient email')).toBeDisabled();
		expect(button('Preview recipients')).toBeDisabled();
		await rerender({ placeholders });
		await prepare();
		expect(check()).not.toBeChecked();
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('keeps preview disabled when the only source entry is missing', () => {
		const sources = [csv];
		Reflect.deleteProperty(sources, 0);
		setup(approved, sources);
		expect(screen.getByRole('status')).toHaveTextContent('No CSV or XLSX');
		expect(button('Preview recipients')).toBeDisabled();
	});

	it('blocks a missing header before matching columns', () => {
		const headers = [...csv.headers];
		Reflect.deleteProperty(headers, 1);
		setup(approved, [{ ...csv, headers }]);
		expect(screen.getByRole('alert')).toHaveTextContent('blank or duplicate column names');
		expect(button('Preview recipients')).toBeDisabled();
	});

	it('blocks a missing source row before previewing recipients', () => {
		const rows = [...csv.rows];
		Reflect.deleteProperty(rows, 1);
		setup(approved, [{ ...csv, rows }]);
		expect(screen.getByRole('alert')).toHaveTextContent('invalid or duplicate row numbers');
		expect(button('Preview recipients')).toBeDisabled();
	});

	it('distinguishes a missing optional cell from a confirmed blank value', async () => {
		const { rerender, onPrepare, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		expect(button('Dispatch batch')).toBeEnabled();
		const cells = [...csv.rows[1].cells];
		Reflect.deleteProperty(cells, 2);
		await rerender({ sources: [{ ...csv, rows: [csv.rows[0], { ...csv.rows[1], cells }] }] });
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Dispatch batch');
		expect(onDispatch).not.toHaveBeenCalled();
		await click('Back');
		expect(screen.getByText('Invalid cell value')).toBeVisible();
		await click('Prepare batch');
		expect(onPrepare).toHaveBeenLastCalledWith(expect.objectContaining({ rowIndices: [2] }));
	});

	it.each([0, 1, 2])('excludes a non-text value in column %i before checking the row', async index => {
		const cells = [...csv.rows[1].cells];
		Reflect.set(cells, index, 42);
		const { onPrepare } = setup(approved, [{ ...csv, rows: [csv.rows[0], { ...csv.rows[1], cells }] }]);
		await click('Preview recipients');
		expect(screen.getByRole('status')).toHaveTextContent('1 ready · 1 excluded');
		await click('Prepare batch');
		expect(onPrepare).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ rowIndices: [2] }));
	});

	it('invalidates approval when an excluded row shares a prepared row number', async () => {
		const { rerender, onPrepare, onDispatch } = setup();
		await prepare();
		await fireEvent.click(check());
		expect(button('Dispatch batch')).toBeEnabled();
		const excluded = { rowIndex: 2, cells: ['', 'Other', ''] };
		await rerender({ sources: [{ ...csv, rows: [...csv.rows, excluded] }] });
		expect(button('Dispatch batch')).toBeDisabled();
		await click('Dispatch batch');
		expect(onDispatch).not.toHaveBeenCalled();
		await click('Back');
		expect(button('Prepare batch')).toBeDisabled();
		await click('Back');
		expect(screen.getByRole('alert')).toHaveTextContent('invalid or duplicate row numbers');
		expect(onPrepare).toHaveBeenCalledOnce();
	});

	it.each([3, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1])(
		'blocks ambiguous or invalid source row number %s', rowIndex => {
			setup(approved, [{ ...csv, rows: [{ ...csv.rows[0], rowIndex }, csv.rows[1]] }]);
			expect(button('Preview recipients')).toBeDisabled();
			expect(tab('Recipients')).toBeDisabled();
			expect(screen.getByRole('alert')).toHaveTextContent('invalid or duplicate row numbers');
		}
	);

	it.each([{ format: 'unknown' }, { format: 'xlsx' }, { format: 'xlsx', sheet: ' ' }])(
		'cannot reuse CSV approval or prepare a batch with an invalid source %o', async change => {
			const { rerender, onPrepare, onDispatch } = setup();
			await prepare();
			await fireEvent.click(check());
			expect(button('Dispatch batch')).toBeEnabled();
			await rerender({ sources: [{ ...csv, ...change } as MergeSource] });
			expect(button('Dispatch batch')).toBeDisabled();
			await click('Dispatch batch');
			expect(onDispatch).not.toHaveBeenCalled();
			await click('Back');
			expect(button('Prepare batch')).toBeDisabled();
			await click('Back');
			expect(button('Preview recipients')).toBeDisabled();
			expect(screen.getByRole('alert')).toHaveTextContent('Choose a CSV file or an XLSX worksheet');
			expect(onPrepare).toHaveBeenCalledOnce();
		}
	);

	it('requires new consent when the sender or reviewer changes under the same digest', async () => {
		const { rerender, onDispatch } = setup();
		await prepare();
		const dual = { ...approved, policy: 'dualReview' as const, reviewer: 'Jo' };
		for (const batch of [dual, { ...dual, reviewer: 'Sam' }, { ...dual, reviewer: 'Sam', sender: 'sam@example.org' }]) {
			await fireEvent.click(check());
			expect(button('Dispatch batch')).toBeEnabled();
			await rerender({ batch });
			expect(check()).not.toBeChecked();
			expect(button('Dispatch batch')).toBeDisabled();
		}
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it.each<Partial<MergeBatch>>([
		{ sender: null as unknown as string }, { policy: 'dualReview', reviewer: 1 as unknown as string },
		{ policy: 'unknown' }, { policy: 'dualReview' }, { approval: 'revoked' },
		{ approval: 'invalidated' }, { approval: 'rejected' }
	])('blocks dispatch under an unavailable policy or decision %o', async change => {
		const { onDispatch } = setup({ ...approved, ...change });
		await prepare();
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(button('Dispatch batch')).toBeDisabled();
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('allows read-only inspection and hides recipient data immediately on revocation', async () => {
		const { rerender, onPrepare } = setup(approved, [csv], true);
		for (const input of screen.getAllByRole('combobox')) expect(input).toBeDisabled();
		await click('Preview recipients');
		expect(button('Prepare batch')).toBeDisabled();
		expect(screen.getByText('ada@example.org')).toBeInTheDocument();
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('Access revoked');
		expect(screen.queryByText('ada@example.org')).toBeNull();
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(onPrepare).not.toHaveBeenCalled();
	});

	it('suppresses repeat preparation and ignores late results after access changes', async () => {
		const { onPrepare, rerender } = setup();
		let finish!: (value: string) => void;
		onPrepare.mockReturnValueOnce(new Promise<string>(resolve => { finish = resolve; }));
		await click('Preview recipients');
		await click('Prepare batch');
		expect(button('Prepare batch')).toBeDisabled();
		await click('Prepare batch');
		expect(onPrepare).toHaveBeenCalledOnce();
		await rerender({ readOnly: true });
		finish(digest);
		await rerender({ batch: approved });
		expect(tab('Recipients')).toHaveAttribute('aria-selected', 'true');
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it.each(['readOnly', 'revoked'] as const)('ignores a late rejection after %s takes effect', async restriction => {
		const { onPrepare, rerender } = setup();
		let fail!: () => void;
		onPrepare.mockReturnValueOnce(new Promise<string>((_, reject) => { fail = reject; }));
		await click('Preview recipients');
		await click('Prepare batch');
		await rerender({ [restriction]: true });
		fail();
		await rerender({ batch: approved });
		expect(screen.queryByText(/Could not prepare/)).toBeNull();
		await rerender({ readOnly: false, revoked: false });
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('isolates a new preparation from a stale result after access returns', async () => {
		const { onPrepare, rerender } = setup();
		let finishOld!: (value: string) => void;
		let finishNew!: (value: string) => void;
		onPrepare.mockReturnValueOnce(new Promise<string>(resolve => { finishOld = resolve; }));
		onPrepare.mockReturnValueOnce(new Promise<string>(resolve => { finishNew = resolve; }));
		await click('Preview recipients');
		await click('Prepare batch');
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		expect(tab('Source')).toHaveAttribute('aria-selected', 'true');
		await click('Preview recipients');
		await click('Prepare batch');
		expect(onPrepare).toHaveBeenCalledTimes(2);
		finishOld(digest);
		await rerender({ batch: approved });
		expect(button('Prepare batch')).toBeDisabled();
		finishNew(digest);
		await rerender({ batch: approved });
		expect(tab('Approval')).toHaveAttribute('aria-selected', 'true');
	});

	it('clears old dispatch errors and recipient snapshots on revocation', async () => {
		const { onDispatch, rerender } = setup();
		onDispatch.mockRejectedValueOnce(new Error());
		await dispatch();
		expect(screen.getByRole('alert')).toHaveTextContent('Dispatch status is uncertain');
		await rerender({ revoked: true });
		await rerender({ revoked: false, sources: [xlsx] });
		expect(tab('Source')).toHaveAttribute('aria-selected', 'true');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByText('ada@example.org')).toBeNull();
		expect(tab('Progress')).toBeDisabled();
		expect(screen.getByLabelText('Data source')).toBeEnabled();
	});

	it('keeps an uncertain dispatch closed when access returns to the same batch', async () => {
		const { onDispatch, rerender } = setup();
		onDispatch.mockRejectedValueOnce(new Error());
		await dispatch();
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		await click('Preview recipients');
		await click('Prepare batch');
		expect(screen.getByRole('alert')).toHaveTextContent('Dispatch was already attempted');
		expect(tab('Approval')).toBeDisabled();
		expect(onDispatch).toHaveBeenCalledOnce();
	});

	it('rejects an invalid digest and lets the operator retry preparation', async () => {
		const { onPrepare, onDispatch } = setup();
		onPrepare.mockReturnValueOnce('invalid').mockReturnValueOnce([digest] as unknown as string);
		await click('Preview recipients');
		await click('Prepare batch');
		expect(screen.getByRole('alert')).toHaveTextContent('missing or invalid');
		expect(tab('Approval')).toBeDisabled();
		await click('Prepare batch');
		expect(screen.getByRole('alert')).toHaveTextContent('missing or invalid');
		expect(tab('Approval')).toBeDisabled();
		await click('Prepare batch');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(check()).not.toBeChecked();
		expect(onDispatch).not.toHaveBeenCalled();
	});

	it('keeps uncertain dispatch closed and ignores receipts for other batches or recipients', async () => {
		const { onDispatch, rerender } = setup();
		onDispatch.mockRejectedValueOnce(new Error('internal details'));
		await dispatch();
		expect(screen.getByRole('alert')).toHaveTextContent('Dispatch status is uncertain');
		expect(screen.queryByText(/internal details/)).toBeNull();
		await rerender({ batch: { ...running, sha256: 'b'.repeat(64) } });
		expect(screen.getAllByText('Awaiting receipt')).toHaveLength(2);
		await rerender({ batch: { ...running, receipts: [{ ...running.receipts[1], recipient: 'other@example.org' }] } });
		expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '0');
		expect(screen.queryByRole('button', { name: 'Dispatch batch' })).toBeNull();
		expect(onDispatch).toHaveBeenCalledOnce();
	});

	it('tracks verified receipts and gates pause, resume and irreversible cancellation', async () => {
		const { rerender, onControl, onClose } = setup();
		await dispatch();
		await rerender({ batch: running });
		const progress = screen.getByRole('progressbar', { name: 'Resolved recipients' });
		expect(progress).toHaveAttribute('aria-valuemax', '2');
		expect(progress).toHaveAttribute('aria-valuenow', '1');
		expect(screen.getByRole('row', { name: /ada@example.org/ })).toHaveTextContent('Succeeded');
		expect(screen.getByRole('row', { name: /ben@example.org/ })).toHaveTextContent('Unknown');
		await click('Pause');
		expect(onControl).toHaveBeenLastCalledWith('pause', digest);
		const paused: MergeBatch = { ...running, delivery: 'paused' };
		await rerender({ batch: paused, readOnly: true });
		expect(button('Resume')).toBeDisabled();
		expect(button('Cancel batch')).toBeDisabled();
		await rerender({ readOnly: false });
		await click('Resume');
		expect(onControl).toHaveBeenLastCalledWith('resume', digest);
		await rerender({ batch: running });
		await click('Cancel batch');
		const prompt = screen.getByRole('dialog', { name: 'Cancel batch?' });
		await fireEvent.keyDown(prompt, { key: 'Escape' });
		expect(onControl).toHaveBeenCalledTimes(2);
		expect(onClose).not.toHaveBeenCalled();
		await click('Cancel batch');
		const confirmation = within(screen.getByRole('dialog', { name: 'Cancel batch?' }));
		await fireEvent.click(confirmation.getByRole('button', { name: 'Confirm cancellation' }));
		expect(onControl).toHaveBeenLastCalledWith('cancel', digest);
		await rerender({ batch: { ...running, delivery: 'cancelled' } });
		expect(screen.getByRole('status')).toHaveTextContent('Cancelled');
		expect(screen.queryByRole('button', { name: 'Resume' })).toBeNull();
		await rerender({ revoked: true });
		expect(screen.queryByRole('progressbar')).toBeNull();
		expect(screen.queryByText('ben@example.org')).toBeNull();
	});

	it('keeps missing receipt slots unresolved without losing other receipts', async () => {
		const { rerender } = setup();
		await dispatch();
		const receipts = [...running.receipts];
		Reflect.deleteProperty(receipts, 0);
		await rerender({ batch: { ...running, receipts } });
		expect(screen.getByRole('status')).toHaveTextContent('Running · 1 of 2 resolved');
		expect(screen.getByRole('row', { name: /ben@example.org/ })).toHaveTextContent('Awaiting receipt');
		expect(screen.getByRole('row', { name: /ada@example.org/ })).toHaveTextContent('Succeeded');
	});

	it('keeps conflicting receipts unresolved in either order and accepts identical replays', async () => {
		const { rerender } = setup();
		await dispatch();
		const [unknown, succeeded] = running.receipts;
		const final = { ...unknown, state: 'succeeded' as const };
		for (const receipts of [[unknown, final, succeeded], [succeeded, final, unknown]]) {
			await rerender({ batch: { ...running, receipts } });
			expect(screen.getByRole('status')).toHaveTextContent('Running · 1 of 2 resolved');
			expect(screen.getByRole('row', { name: /ben@example.org/ })).toHaveTextContent('Awaiting receipt');
			expect(button('Pause')).toBeEnabled();
		}
		await rerender({ batch: { ...running, receipts: [succeeded, final, { ...final }] } });
		expect(screen.getByRole('status')).toHaveTextContent('Complete · 2 of 2 resolved');
	});

	it('counts final failures as resolved and removes controls on completion', async () => {
		const { rerender } = setup();
		await dispatch();
		await rerender({ batch: { ...running, receipts: [{ ...running.receipts[0], state: 'failed' }, running.receipts[1]] } });
		expect(screen.getByRole('status')).toHaveTextContent('Complete · 2 of 2 resolved');
		expect(screen.getByText('Failed')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Pause' })).toBeNull();
	});
});
