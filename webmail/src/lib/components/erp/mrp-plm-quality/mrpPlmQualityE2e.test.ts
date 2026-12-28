import { cleanup, fireEvent, render, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { copy } from './copy';
import type { Blocker, Decisions, ReleasePreview, WorkOrder } from './gate';
import MrpPlmQualityPreview from './MrpPlmQualityPreview.svelte';
import { sampleContext, sampleOrder } from './sample';

const labels = copy.en;
const passing: Decisions = { approval: 'approved', quality: 'passed', maintenance: 'operational' };
const receipt: ReleasePreview = {
	orderId: 'WO-204', revision: 'B', ecoId: 'ECO-18', checkId: 'QC-53', equipmentId: 'MX-07'
};

function openReview(order: WorkOrder = sampleOrder) {
	const onPreview = vi.fn<(preview: ReleasePreview) => void>();
	const { container, rerender } = render(MrpPlmQualityPreview, {
		props: { enabled: true, context: sampleContext, order, onPreview }
	});
	const view = within(container);
	const action = () => view.getByRole('button', { name: labels.action });
	const status = () => view.getByRole('status');

	let current = order;
	async function replaceOrder(next: WorkOrder) {
		await rerender({ order: next });
		current = next;
	}

	function field(key: keyof Decisions) {
		const ids = { approval: current.eco.id, quality: current.quality.id, maintenance: current.equipment.id };
		return view.getByRole('combobox', { name: `${labels[key]} · ${ids[key]}` });
	}

	async function review(decisions: Decisions = passing) {
		for (const key of ['approval', 'quality', 'maintenance'] as const) {
			await fireEvent.change(field(key), { target: { value: decisions[key] } });
		}
	}

	function expectBlocked(...reasons: Blocker[]) {
		const items = within(status()).getAllByRole('listitem');
		expect(items.map(item => item.textContent)).toEqual(reasons.map(key => labels.reasons[key]));
		expect(action()).toBeDisabled();
	}

	function expectUnavailable() {
		expect(status()).toHaveTextContent(labels.unavailable);
		expect(view.queryAllByRole('combobox')).toHaveLength(0);
		expect(view.queryAllByRole('button')).toHaveLength(0);
		for (const id of [current.id, current.ecoId, current.eco.id, current.quality.id,
			current.equipmentId, current.equipment.id]) {
			expect(container.innerHTML).not.toContain(id);
		}
		expect(onPreview).not.toHaveBeenCalled();
	}

	return { view, replaceOrder, onPreview, action, status, field, review, expectBlocked, expectUnavailable };
}

describe('MRP shop floor release preview (#1979)', () => {
	afterEach(cleanup);

	it.each([
		['approval', 'pending'], ['approval', 'rejected'],
		['quality', 'unchecked'], ['quality', 'failed'],
		['maintenance', 'unknown'], ['maintenance', 'servicing']
	] as const)('withdraws readiness immediately when %s becomes %s', async (key, reason) => {
		const panel = openReview();
		await panel.review();
		const action = panel.action();
		expect(action).toBeEnabled();

		// A queued click can reach the handler before the button is painted disabled.
		const field = panel.field(key);
		if (!(field instanceof HTMLSelectElement)) throw new Error('Expected a decision selector');
		field.value = reason;
		field.dispatchEvent(new Event('change', { bubbles: true }));
		action.click();
		await tick();
		panel.expectBlocked(reason);
		expect(panel.onPreview).not.toHaveBeenCalled();

		await fireEvent.change(field, { target: { value: passing[key] } });
		expect(panel.status()).toHaveTextContent(labels.ready);
		action.click();
		action.click();
		await tick();
		expect(panel.onPreview.mock.calls).toStrictEqual([[receipt]]);
		expect(panel.status()).toHaveTextContent(labels.reviewed);
		expect(panel.action()).toBeDisabled();
		for (const select of panel.view.getAllByRole('combobox')) expect(select).toBeDisabled();
	});

	it('requires fresh approval and inspection for a replacement ECO on the same BOM revision', async () => {
		const panel = openReview();
		await panel.review();
		expect(panel.action()).toBeEnabled();

		const replacement = { ...sampleOrder, ecoId: 'ECO-21' };
		await panel.replaceOrder(replacement);
		panel.expectUnavailable();
		const matched = { ...replacement, eco: { ...replacement.eco, id: replacement.ecoId } };
		await panel.replaceOrder(matched);
		panel.expectBlocked('pending', 'unchecked', 'unknown');
		await panel.review({ ...passing, quality: 'failed' });
		panel.expectBlocked('failed');

		await panel.replaceOrder({ ...matched, quality: { ...matched.quality, id: 'QC-60' } });
		panel.expectBlocked('pending', 'unchecked', 'unknown');
		await panel.review();
		await fireEvent.click(panel.action());
		expect(panel.onPreview.mock.calls).toStrictEqual([[{ ...receipt, ecoId: 'ECO-21', checkId: 'QC-60' }]]);
	});

	it('isolates simultaneous inspections sharing the same ECO and equipment', async () => {
		const first = openReview();
		const second = openReview({
			...sampleOrder, id: 'WO-205',
			quality: { ...sampleOrder.quality, orderId: 'WO-205', id: 'QC-54' }
		});
		await first.review();
		second.expectBlocked('pending', 'unchecked', 'unknown');
		await second.review({ ...passing, quality: 'failed' });
		second.expectBlocked('failed');
		await fireEvent.click(first.action());
		expect(first.onPreview.mock.calls).toStrictEqual([[receipt]]);
		expect(second.onPreview).not.toHaveBeenCalled();

		await fireEvent.change(second.field('quality'), { target: { value: 'passed' } });
		await fireEvent.click(first.view.getByRole('button', { name: labels.reset }));
		first.expectBlocked('pending', 'unchecked', 'unknown');
		await fireEvent.click(second.action());
		expect(second.onPreview.mock.calls).toStrictEqual([[
			{ ...receipt, orderId: 'WO-205', checkId: 'QC-54' }
		]]);
		expect(first.onPreview).toHaveBeenCalledTimes(1);
	});

	it('requires matching equipment and fresh maintenance coverage after reassignment', async () => {
		const panel = openReview();
		await panel.review();
		expect(panel.action()).toBeEnabled();
		const assigned = { ...sampleOrder, equipmentId: 'MX-08' };
		await panel.replaceOrder(assigned);
		panel.expectUnavailable();

		const withDeadline = (maintenanceDueAt: number): WorkOrder => ({
			...assigned, equipment: { ...assigned.equipment, id: assigned.equipmentId, maintenanceDueAt }
		});
		for (const due of [assigned.startAt - 1, assigned.startAt]) {
			await panel.replaceOrder(withDeadline(due));
			panel.expectBlocked('pending', 'unchecked', 'unknown', 'due');
			await panel.review({ approval: 'rejected', quality: 'failed', maintenance: 'servicing' });
			panel.expectBlocked('rejected', 'failed', 'servicing', 'due');
			await panel.review();
			panel.expectBlocked('due');
			expect(panel.onPreview).not.toHaveBeenCalled();
		}

		await panel.replaceOrder(withDeadline(assigned.startAt + 1));
		panel.expectBlocked('pending', 'unchecked', 'unknown');
		await panel.review();
		await fireEvent.click(panel.action());
		expect(panel.onPreview.mock.calls).toStrictEqual([[{ ...receipt, equipmentId: 'MX-08' }]]);
	});

	it.each([
		{ eco: { ...sampleOrder.eco, revoked: true } },
		{ quality: { ...sampleOrder.quality, tenantId: 'other-tenant' } },
		{ equipment: { ...sampleOrder.equipment, companyId: 'other-company' } },
		{ startAt: sampleOrder.startAt + 0.5 },
		{ startAt: -8_640_000_000_000_001 },
		{ equipment: { ...sampleOrder.equipment, maintenanceDueAt: 8_640_000_000_000_001 } }
	])('hides a ready order on invalid evidence and requires reinspection after recovery %o', async change => {
		const panel = openReview();
		await panel.review();
		expect(panel.action()).toBeEnabled();
		await panel.replaceOrder({ ...sampleOrder, ...change });
		panel.expectUnavailable();
		await panel.replaceOrder(sampleOrder);
		panel.expectBlocked('pending', 'unchecked', 'unknown');
		expect(panel.onPreview).not.toHaveBeenCalled();
	});
});
