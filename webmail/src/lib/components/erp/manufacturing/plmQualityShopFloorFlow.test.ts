import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { copy } from '../mrp-plm-quality/copy';
import type { Blocker, Decisions, ReleasePreview, WorkOrder } from '../mrp-plm-quality/gate';
import MrpPlmQualityPreview from '../mrp-plm-quality/MrpPlmQualityPreview.svelte';
import { sampleContext, sampleOrder } from '../mrp-plm-quality/sample';

const labels = copy.en;
const passed: Decisions = { approval: 'approved', quality: 'passed', maintenance: 'operational' };

function openOrder(order: WorkOrder) {
	const onPreview = vi.fn<(preview: ReleasePreview) => void>();
	const { rerender } = render(MrpPlmQualityPreview, {
		props: { enabled: true, context: sampleContext, order, onPreview }
	});
	return { rerender, onPreview };
}

function action() {
	return screen.getByRole('button', { name: labels.action });
}

async function choose(label: string, id: string, value: Decisions[keyof Decisions]) {
	const field = screen.getByRole('combobox', { name: `${label} · ${id}` });
	await fireEvent.change(field, { target: { value } });
}

async function review(order: WorkOrder, decisions: Decisions = passed) {
	await choose(labels.approval, order.eco.id, decisions.approval);
	await choose(labels.quality, order.quality.id, decisions.quality);
	await choose(labels.maintenance, order.equipment.id, decisions.maintenance);
}

function expectBlocked(...reasons: Blocker[]) {
	const status = screen.getByRole('status');
	const items = within(status).getAllByRole('listitem');
	expect(items.map(item => item.textContent)).toEqual(reasons.map(reason => labels.reasons[reason]));
	expect(action()).toBeDisabled();
}

function expectUnavailable(order: WorkOrder) {
	const region = screen.getByRole('region', { name: labels.title });
	expect(within(region).getByRole('status')).toHaveTextContent(labels.unavailable);
	expect(within(region).queryByRole('combobox')).toBeNull();
	expect(within(region).queryByRole('button')).toBeNull();
	for (const id of [order.id, order.eco.id, order.quality.id, order.equipment.id]) {
		expect(region).not.toHaveTextContent(id);
	}
}

describe('PLM, quality and shop floor release previews (#1979)', () => {
	afterEach(cleanup);

	it('requires both the new ECO and a matching inspection after a BOM revision change', async () => {
		const { rerender, onPreview } = openOrder(sampleOrder);
		await review(sampleOrder);
		expect(action()).toBeEnabled();

		const revised: WorkOrder = {
			...sampleOrder, revision: 'C', ecoId: 'ECO-19',
			eco: { ...sampleOrder.eco, id: 'ECO-19', revision: 'C' },
			quality: { ...sampleOrder.quality, id: 'QC-54', revision: 'C' }
		};
		const staleEco = { ...revised, ecoId: sampleOrder.ecoId, eco: sampleOrder.eco };
		await rerender({ order: staleEco });
		expectUnavailable(staleEco);
		const staleCheck = { ...revised, quality: sampleOrder.quality };
		await rerender({ order: staleCheck });
		expectUnavailable(staleCheck);

		await rerender({ order: revised });
		expectBlocked('pending', 'unchecked', 'unknown');
		await review(revised, { ...passed, approval: 'rejected', quality: 'failed' });
		expectBlocked('rejected', 'failed');
		await choose(labels.approval, revised.eco.id, 'approved');
		expectBlocked('failed');
		await fireEvent.click(action());
		expect(onPreview).not.toHaveBeenCalled();

		await choose(labels.quality, revised.quality.id, 'passed');
		await fireEvent.click(action());
		expect(onPreview.mock.calls).toStrictEqual([[{
			orderId: 'WO-204', revision: 'C', ecoId: 'ECO-19', checkId: 'QC-54', equipmentId: 'MX-07'
		}]]);
	});

	it('requires another review when maintenance coverage changes with all record IDs intact', async () => {
		const due = sampleOrder.equipment.maintenanceDueAt;
		const scheduled = { ...sampleOrder, startAt: due - 1 };
		const { rerender, onPreview } = openOrder(scheduled);
		await review(scheduled);
		expect(action()).toBeEnabled();

		const delayed = { ...scheduled, startAt: due };
		await rerender({ order: delayed });
		expectBlocked('pending', 'unchecked', 'unknown', 'due');
		await review(delayed, { ...passed, maintenance: 'servicing' });
		expectBlocked('servicing', 'due');
		await choose(labels.maintenance, delayed.equipment.id, 'operational');
		expectBlocked('due');
		await fireEvent.click(action());
		expect(onPreview).not.toHaveBeenCalled();

		const serviced = {
			...delayed, equipment: { ...delayed.equipment, maintenanceDueAt: due + 1 }
		};
		await rerender({ order: serviced });
		expectBlocked('pending', 'unchecked', 'unknown');
		await review(serviced);
		expect(screen.getByRole('status')).toHaveTextContent(labels.ready);
		await fireEvent.click(action());
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('status')).toHaveTextContent(labels.reviewed);
	});

	it('keeps inspections separate for consecutive orders sharing an ECO and machine', async () => {
		const { rerender, onPreview } = openOrder(sampleOrder);
		await review(sampleOrder);
		await fireEvent.click(action());
		expect(action()).toBeDisabled();

		const next = { ...sampleOrder, id: 'WO-205' };
		await rerender({ order: next });
		expectUnavailable(next);
		const inspected = {
			...next, quality: { ...next.quality, id: 'QC-55', orderId: next.id }
		};
		await rerender({ order: inspected });
		expectBlocked('pending', 'unchecked', 'unknown');
		await review(inspected);
		await fireEvent.click(action());
		await fireEvent.click(action());
		expect(onPreview.mock.calls).toStrictEqual([
			[{ orderId: 'WO-204', revision: 'B', ecoId: 'ECO-18', checkId: 'QC-53', equipmentId: 'MX-07' }],
			[{ orderId: 'WO-205', revision: 'B', ecoId: 'ECO-18', checkId: 'QC-55', equipmentId: 'MX-07' }]
		]);
	});
});
