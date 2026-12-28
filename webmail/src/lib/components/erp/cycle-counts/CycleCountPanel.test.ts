import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import CycleCountPanel from './CycleCountPanel.svelte';
import type { ApprovalReceipt, ApproveAdjustment, CycleCount } from './cycleCount';

const count: CycleCount = {
	countId: 'CC-41', warehouse: 'WH-3', bin: 'C-8', sku: 'PART-12',
	expected: 1200, asOf: '2026-04-30T23:59:00Z'
};
const props = { enabled: true, count };
const adjustment = { ...count, counted: 1198, delta: -2, reason: 'Damaged packaging' };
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

describe('warehouse cycle count', () => {
	it('renders nothing by default and drops the draft when the capability is withdrawn', async () => {
		const { container, rerender } = render(CycleCountPanel, { props: { count } });
		expect(container).toBeEmptyDOMElement();
		await rerender(props);
		await review();
		await rerender({ enabled: false });
		expect(container).toBeEmptyDOMElement();
		await rerender(props);
		expect(screen.getByLabelText('Counted quantity')).toHaveValue('');
		expect(screen.queryByText(adjustment.reason)).toBeNull();
	});

	it('withholds stock details and actions for an unusable snapshot', () => {
		render(CycleCountPanel, { props: { ...props, count: { ...count, expected: -1 } } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByText(count.sku)).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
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

	it('submits the reviewed values once and displays the confirmed audit details', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const extra = { ...count, approvedBy: 'Untrusted' };
		render(CycleCountPanel, { props: { enabled: true, count: extra, onApprove } });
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
		pending.resolve(receipt);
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

	it('withholds a pending receipt if approval access is withdrawn', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ onApprove: undefined });
		pending.resolve(receipt);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByText(receipt.approvedBy)).toBeNull();
	});

	it('isolates late approval even when a replacement snapshot has identical fields', async () => {
		const pending = Promise.withResolvers<ApprovalReceipt>();
		const onApprove = vi.fn<ApproveAdjustment>().mockReturnValue(pending.promise);
		const { rerender } = render(CycleCountPanel, { props: { ...props, onApprove } });
		await review();
		await fireEvent.click(button('Approve adjustment'));
		await rerender({ count: { ...count } });
		pending.resolve(receipt);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
		expect(screen.getByLabelText('Counted quantity')).toHaveValue('');
		expect(screen.queryByText(receipt.auditId)).toBeNull();
	});
});
