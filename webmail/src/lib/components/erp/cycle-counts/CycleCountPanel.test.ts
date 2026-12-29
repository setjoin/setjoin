import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import CycleCountPanel from './CycleCountPanel.svelte';
import type { ApprovalReceipt, ApproveAdjustment, CycleCount } from './cycleCount';

const access = { revoked: false, activeCompanyId: 'Company A', identityKey: 'Session A' } as const;
const stock = {
	countId: 'CC-41', warehouse: 'WH-3', bin: 'C-8', sku: 'PART-12',
	expected: 1200, asOf: '2026-04-30T23:59:00Z'
};
const count: CycleCount = { ...stock, companyId: access.activeCompanyId, identityKey: access.identityKey };
const props = { enabled: true, access, count };
const adjustment = { ...stock, counted: 1198, delta: -2, reason: 'Damaged packaging' };
const receipt: ApprovalReceipt = {
	...adjustment, auditId: 'ADJ-25', approvedBy: 'Reviewer B', approvedAt: '2026-05-01T00:01:02Z'
};

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function button(name: string) {
	return screen.getByRole('button', { name });
}

async function enter(name: string, value: string) {
	await fireEvent.input(screen.getByRole('textbox', { name }), { target: { value } });
}

async function review() {
	await enter('Counted quantity', '1198');
	await enter('Reason for adjustment', '  Damaged packaging  ');
	await fireEvent.click(button('Review adjustment'));
}

function expectTombstone(container: HTMLElement) {
	expect(screen.getByRole('status')).toHaveTextContent('unavailable');
	expect(container.querySelector('input, textarea, button, dl, time')).toBeNull();
	for (const value of [
		count.companyId, count.identityKey, count.countId, count.warehouse, count.bin, count.sku,
		count.asOf, '1,200', '1,198', adjustment.reason, receipt.auditId, receipt.approvedBy, receipt.approvedAt
	]) {
		expect(container.innerHTML).not.toContain(value);
	}
}

function expectEmptyDraft() {
	expect(screen.getByRole('status')).toHaveTextContent('Please enter');
	expect(screen.getByLabelText('Counted quantity')).toHaveValue('');
	expect(button('Review adjustment')).toBeDisabled();
	expect(screen.queryByRole('button', { name: 'Approve adjustment' })).toBeNull();
	expect(screen.queryByText(adjustment.reason)).toBeNull();
	expect(screen.queryByText(receipt.auditId)).toBeNull();
	expect(screen.queryByText(receipt.approvedBy)).toBeNull();
}

describe('warehouse cycle count', () => {
	it('renders nothing by default and drops the draft when the capability is withdrawn', async () => {
		const { container, rerender } = render(CycleCountPanel, { props: { count } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		await review();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		expect(screen.getByLabelText('Counted quantity')).toHaveValue('');
		expect(screen.queryByText(adjustment.reason)).toBeNull();
	});

	it('withholds stock details and actions without live access or a usable snapshot', async () => {
		const { container, rerender } = render(CycleCountPanel, { props: { enabled: true, count } });
		expectTombstone(container);
		await rerender({ access, count: { ...count, expected: -1 } });
		expectTombstone(container);
	});

	it.each([
		{ ...access, activeCompanyId: 'Company B' },
		{ ...access, identityKey: 'Session B' }
	] as const)('hides a retained snapshot on a scope change %# and requires a fresh review', async next => {
		const onApprove = vi.fn<ApproveAdjustment>();
		const { container, rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		expect(button('Approve adjustment')).toBeEnabled();
		await rerender({ access: next });
		expectTombstone(container);
		await rerender({ count: { ...count, companyId: next.activeCompanyId, identityKey: next.identityKey } });
		expectEmptyDraft();
		expect(onApprove).not.toHaveBeenCalled();
	});

	it('announces invalid, matched, surplus and shortage states in one live region', async () => {
		const onApprove = vi.fn<ApproveAdjustment>();
		render(CycleCountPanel, { props: { ...props, onApprove } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please enter');
		const action = button('Review adjustment');
		expect(action).toBeDisabled();
		await enter('Counted quantity', '2.5');
		expect(status).toHaveTextContent('whole number');
		expect(screen.getByLabelText('Counted quantity')).toHaveAttribute('aria-invalid', 'true');
		await enter('Counted quantity', '1200');
		expect(status).toHaveTextContent('No adjustment is needed');
		expect(screen.queryByLabelText('Reason for adjustment')).toBeNull();
		expect(action).toBeDisabled();
		await enter('Counted quantity', '1205');
		expect(status).toHaveTextContent('Variance +5');
		expect(screen.getByLabelText('Reason for adjustment')).toBeRequired();
		await enter('Reason for adjustment', '   ');
		await fireEvent.click(action);
		expect(status).toHaveTextContent('Please explain');
		expect(action).toBeDisabled();
		await enter('Counted quantity', '0');
		expect(status).toHaveTextContent('Variance -1,200');
		await enter('Reason for adjustment', 'Bin empty');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('ready for review');
		expect(action).toBeEnabled();
		expect(onApprove).not.toHaveBeenCalled();
	});

	it('allows local review and correction without claiming an approval', async () => {
		render(CycleCountPanel, { props });
		const status = screen.getByRole('status');
		await review();
		expect(status).toHaveTextContent('Review only');
		expect(button('Approve adjustment')).toBeDisabled();
		expect(screen.getByText(adjustment.reason)).toBeVisible();
		await fireEvent.click(button('Edit count'));
		expect(screen.getByLabelText('Counted quantity')).toHaveFocus();
		await enter('Reason for adjustment', '');
		expect(button('Review adjustment')).toBeDisabled();
		expect(status).toHaveTextContent('Please explain');
	});

	it('switches language and UTC formatting in place while preserving the draft', async () => {
		const { container } = render(CycleCountPanel, { props });
		const region = screen.getByRole('region', { name: 'Warehouse cycle count' });
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText('1,200')).toBeVisible();
		await enter('Counted quantity', '1198');
		const reason = screen.getByLabelText('Reason for adjustment');
		reason.focus();
		for (const [language, title, label, instruction] of [
			['zh', '仓库循环盘点', '库存调整原因', '请您'],
			['de', 'Zyklische Inventur', 'Grund für die Bestandskorrektur', 'Bitte begründen Sie']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toBe(region);
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(instruction);
			expect(screen.getByLabelText(label)).toBe(reason);
			expect(reason).toHaveFocus();
			expect(screen.getByDisplayValue('1198')).toBeVisible();
			const expected = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23'
			}).format(Date.parse(count.asOf));
			expect(container.querySelector('time')?.textContent).toBe(expected + ' UTC');
		}
		expect(screen.getByText('1.200')).toBeVisible();
		await enter('Grund für die Bestandskorrektur', 'Rücksendung');
		setLocale('en');
		await tick();
		expect(reason).toHaveValue('Rücksendung');
		expect(status).toHaveTextContent('ready for review');
	});

	it('keeps the draft, review, pending approval and receipt across equivalent access updates', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await enter('Counted quantity', '1198');
		await enter('Reason for adjustment', adjustment.reason);
		await rerender({ access: { ...access } });
		expect(screen.getByLabelText('Counted quantity')).toHaveValue('1198');
		expect(screen.getByLabelText('Reason for adjustment')).toHaveValue(adjustment.reason);

		await fireEvent.click(button('Review adjustment'));
		await rerender({ access: { ...access } });
		expect(screen.getByText(adjustment.reason)).toBeVisible();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ access: { ...access } });
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for approval');
		expect(button('Approve adjustment')).toBeDisabled();
		expect(button('Edit count')).toBeDisabled();

		pending.resolve(receipt);
		await pending.promise;
		await tick();
		expect(screen.getByText(receipt.auditId)).toBeVisible();
		await rerender({ access: { ...access } });
		expect(screen.getByRole('status')).toHaveTextContent('Adjustment approved');
		expect(screen.getByText(receipt.auditId)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onApprove).toHaveBeenCalledExactlyOnceWith(adjustment);
	});

	it('submits the reviewed values once and displays the confirmed audit details', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const extra = { ...count, approvedBy: 'Untrusted' };
		render(CycleCountPanel, { props: { ...props, count: extra, onApprove } });
		const status = screen.getByRole('status');
		await review();
		expect(onApprove).not.toHaveBeenCalled();
		const approve = button('Approve adjustment');
		await fireEvent.click(approve);
		expect(approve).toBeDisabled();
		expect(button('Edit count')).toBeDisabled();
		await fireEvent.click(approve);
		expect(onApprove).toHaveBeenCalledTimes(1);
		expect(onApprove).toHaveBeenCalledWith(adjustment);
		expect(status).toHaveTextContent('Waiting for approval');
		const scopedReceipt = { ...receipt, companyId: count.companyId, identityKey: count.identityKey };
		pending.resolve(scopedReceipt);
		await pending.promise;
		await tick();
		expect(status).toHaveTextContent('Adjustment approved');
		expect(screen.getByText(receipt.auditId)).toBeVisible();
		expect(screen.getByText(receipt.approvedBy)).toBeVisible();
		expect(screen.getByText(/00:01:02 UTC/)).toHaveAttribute('datetime', receipt.approvedAt);
		expect(screen.getByText(adjustment.reason)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each(['mismatch', 'error'])('does not claim success or resubmit on %s', async mode => {
		const onApprove = vi.fn<ApproveAdjustment>();
		if (mode === 'error') onApprove.mockRejectedValue(new Error('Diagnostic details'));
		else onApprove.mockResolvedValue({ ...receipt, delta: 2 });
		render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByText(receipt.auditId)).toBeNull();
		expect(screen.queryByText(/Diagnostic details/)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ ...receipt, companyId: 'Company B' },
		{ ...receipt, identityKey: 'Session B' },
		Object.defineProperty({ ...receipt }, 'companyId', { value: 'Company B' }),
		Object.defineProperty({ ...receipt }, 'auditId', { enumerable: false })
	])('withholds conflicting or incomplete audit evidence %#', async response => {
		const onApprove = vi.fn<ApproveAdjustment>().mockResolvedValue(response);
		render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByText(receipt.auditId)).toBeNull();
		expect(screen.queryByText(receipt.approvedBy)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onApprove).toHaveBeenCalledExactlyOnceWith(adjustment);
	});

	it('clears both draft fields when approval capability changes', async () => {
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove: vi.fn<ApproveAdjustment>() } });
		await enter('Counted quantity', '1198');
		await enter('Reason for adjustment', adjustment.reason);
		await rerender({ onApprove: vi.fn<ApproveAdjustment>() });
		expectEmptyDraft();
		await enter('Counted quantity', '1198');
		expect(screen.getByLabelText('Reason for adjustment')).toHaveValue('');
	});

	it.each(['preview', 'approval'])('requires fresh review when replacing %s authority', async mode => {
		const original = vi.fn<ApproveAdjustment>();
		const replacement = vi.fn<ApproveAdjustment>().mockResolvedValue(receipt);
		const onApprove = mode === 'preview' ? undefined : original;
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await rerender({ onApprove: replacement });
		expectEmptyDraft();
		expect(original).not.toHaveBeenCalled();
		expect(replacement).not.toHaveBeenCalled();
		await review();
		await fireEvent.click(button('Approve adjustment'));
		expect(replacement).toHaveBeenCalledExactlyOnceWith(adjustment);
		expect(screen.getByText(receipt.auditId)).toBeVisible();
	});

	it('discards a confirmed receipt when approval authority is withdrawn or replaced', async () => {
		const onApprove = vi.fn<ApproveAdjustment>().mockResolvedValue(receipt);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		for (const next of [vi.fn<ApproveAdjustment>().mockResolvedValue(receipt), undefined]) {
			await review();
			await fireEvent.click(button('Approve adjustment'));
			expect(screen.getByText(receipt.auditId)).toBeVisible();
			await rerender({ onApprove: next });
			expectEmptyDraft();
		}
	});

	it('replaces confirmed stock and audit details with an opaque tombstone on revocation', async () => {
		const onApprove = vi.fn<ApproveAdjustment>().mockResolvedValue(receipt);
		const { container, rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		expect(screen.getByText(receipt.approvedBy)).toBeVisible();
		// Revocation wins even when the host retains matching scope fields.
		const revoked = { ...access, revoked: true } as const;
		await rerender({ access: revoked });
		expectTombstone(container);
		await rerender({ access: { ...access, identityKey: 'Renewed session' } });
		expectTombstone(container);
	});

	it.each(['success', 'failure'])('blocks replacement approval until the original settles with %s', async outcome => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const original = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const replacement = vi.fn<ApproveAdjustment>().mockResolvedValue({ ...receipt, auditId: 'ADJ-26' });
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove: original } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ onApprove: replacement });
		expectEmptyDraft();
		await review();
		expect(screen.getByRole('status')).toHaveTextContent('previous approval is still pending');
		expect(button('Approve adjustment')).toBeDisabled();
		await fireEvent.click(button('Approve adjustment'));
		expect(original).toHaveBeenCalledExactlyOnceWith(adjustment);
		expect(replacement).not.toHaveBeenCalled();

		if (outcome === 'success') pending.resolve(receipt);
		else pending.reject(new Error('Interrupted'));
		await pending.promise.catch(() => {});
		await tick();
		expect(screen.queryByText(receipt.auditId)).toBeNull();
		expect(button('Approve adjustment')).toBeEnabled();
		await fireEvent.click(button('Approve adjustment'));
		expect(replacement).toHaveBeenCalledExactlyOnceWith(adjustment);
		expect(screen.getByText('ADJ-26')).toBeVisible();
	});

	it.each(['success', 'failure'])('ignores late %s after withdrawing and restoring approval', async outcome => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ onApprove: undefined });
		expectEmptyDraft();
		await rerender({ onApprove });
		await review();
		expect(button('Approve adjustment')).toBeDisabled();
		await fireEvent.click(button('Approve adjustment'));
		if (outcome === 'success') pending.resolve(receipt);
		else pending.reject(new Error('Interrupted'));
		await pending.promise.catch(() => {});
		await tick();
		expect(button('Approve adjustment')).toBeEnabled();
		expect(onApprove).toHaveBeenCalledTimes(1);
		expect(screen.queryByText(receipt.approvedBy)).toBeNull();
	});

	it.each(['success', 'failure'])('blocks duplicate approval across a stock refresh until %s', async outcome => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ count: { ...count } });
		expectEmptyDraft();
		await review();
		expect(screen.getByRole('status')).toHaveTextContent('previous approval is still pending');
		expect(button('Approve adjustment')).toBeDisabled();
		await fireEvent.click(button('Approve adjustment'));
		expect(onApprove).toHaveBeenCalledExactlyOnceWith(adjustment);

		if (outcome === 'success') pending.resolve(receipt);
		else pending.reject(new Error('Interrupted'));
		await pending.promise.catch(() => {});
		await tick();
		expect(screen.queryByText(receipt.auditId)).toBeNull();
		expect(button('Approve adjustment')).toBeEnabled();
	});

	it.each([
		{ ...access, activeCompanyId: 'Company B' },
		{ ...access, identityKey: 'Session B' }
	] as const)('isolates pending approvals for identical stock in another scope %#', async next => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({
			access: next, count: { ...count, companyId: next.activeCompanyId, identityKey: next.identityKey }
		});
		await review();
		expect(button('Approve adjustment')).toBeEnabled();
		await rerender({ access, count });
		await review();
		expect(button('Approve adjustment')).toBeDisabled();
		pending.resolve(receipt);
		await pending.promise;
		await tick();
		expect(button('Approve adjustment')).toBeEnabled();
		expect(screen.queryByText(receipt.auditId)).toBeNull();
		expect(onApprove).toHaveBeenCalledExactlyOnceWith(adjustment);
	});

	it('isolates late approval even when a replacement snapshot has identical fields', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ count: { ...count } });
		pending.resolve(receipt);
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
		expect(screen.getByLabelText('Counted quantity')).toHaveValue('');
		expect(screen.queryByText(receipt.auditId)).toBeNull();
	});
});
