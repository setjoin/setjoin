import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import CnAttendanceBatchPanel from './CnAttendanceBatchPanel.svelte';
import { copy } from './copy';
import { context, exception, order, snapshot } from './fixtures';
import type { Batch, Distribution, PreviewIntent, ShiftException } from './validator';

const text = copy.zh;
const conflict: ShiftException = {
	...exception,
	id: 'exception-2',
	employee: '林月',
	orgPath: '华东 / 仓储 / 发货组',
	shift: '跨日夜班',
	startUtc: '2028-02-29T23:30:00Z',
	endUtc: '2028-03-01T07:30:00Z',
	kind: 'shiftConflict',
	proposedCorrection: '请核对跨日排班。'
};

function lot(id: string, expiresOn: string, available: number, quality: Batch['quality'] = 'released'): Batch {
	return { tenantId: order.tenantId, companyId: order.companyId, id, expiresOn, available, quality };
}

const shipment: Distribution = {
	...order,
	dispatchOn: '2028-02-28',
	minShelfDays: 2,
	outstanding: 6,
	batches: [
		lot('later', '2028-03-02', 2),
		lot('pick-z', '2028-03-01', 2),
		lot('held', '2028-03-01', 8, 'held'),
		lot('empty', '2028-03-01', 0),
		lot('pick-a', '2028-03-01', 3),
		lot('leap-day', '2028-02-29', 9),
		lot('dispatch', '2028-02-28', 4)
	]
};

beforeEach(() => {
	setLocale('zh');
});

afterEach(() => {
	cleanup();
	setLocale('en');
});

function select(label: string, value: string) {
	return fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function enter(label: string, value: string) {
	return fireEvent.input(screen.getByRole('textbox', { name: label }), { target: { value } });
}

function preview() {
	return screen.getByRole('button', { name: text.action });
}

function expectLot(id: string, status: string, units: number) {
	const row = screen.getByText(id).closest('li');
	if (!row) throw new Error(`Missing batch row for ${id}`);
	expect(within(row).getByText(status)).toBeInTheDocument();
	expect(within(row).getByText(text.allocated).nextElementSibling?.textContent).toBe(String(units));
}

describe('CN attendance and batch expiry preview (#1991)', () => {
	it('resets the decision across org units and returns the selected overnight shift at the reason limit', async () => {
		const onPreview = vi.fn<(intent: PreviewIntent) => void>();
		render(CnAttendanceBatchPanel, {
			props: { enabled: true, context, snapshot: { ...snapshot, exceptions: [exception, conflict] }, onPreview }
		});
		await select(text.exception, exception.id);
		await select(text.decision, 'approve');
		await enter(text.note, '已核对');
		expect(preview()).toBeEnabled();

		await select(text.exception, conflict.id);
		expect(screen.getByLabelText(text.exception)).toHaveDisplayValue(/林月 · 排班冲突/);
		expect(screen.getByText(text.org).nextElementSibling).toHaveTextContent(conflict.orgPath);
		expect(screen.queryByText(exception.orgPath)).toBeNull();
		expect(screen.getByText(text.correction).nextElementSibling).toHaveTextContent(conflict.proposedCorrection);
		const utc = new Intl.DateTimeFormat('zh-CN', {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		});
		const range = utc.formatRange(Date.parse(conflict.startUtc), Date.parse(conflict.endUtc));
		expect(screen.getByText(text.shift).nextElementSibling?.textContent).toBe(`${conflict.shift} · ${range}`);
		expect(screen.getByLabelText(text.decision)).toHaveValue('');
		expect(screen.getByLabelText(text.note)).toHaveValue('');
		expect(screen.getByLabelText(text.note)).toHaveAttribute('maxlength', '300');
		expect(preview()).toBeDisabled();

		await select(text.decision, 'return');
		const note = '核'.repeat(300);
		await enter(text.note, note + '对');
		expect(screen.getByRole('status')).toHaveTextContent(text.noteRequired);
		expect(preview()).toBeDisabled();
		await enter(text.note, note);
		expect(preview()).toBeEnabled();
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'review', exceptionId: conflict.id, decision: 'return', note
		});
	});

	it.each([
		{ orgPath: '  ' },
		{ shift: '  ' },
		{ endUtc: conflict.startUtc },
		{ endUtc: '2028-02-29T23:29:59.999Z' },
		{ endUtc: '2028-03-01T08:30:00+08:00' }
	])('withholds the projection for an invalid shift %j', (change) => {
		const exceptions = [exception, { ...conflict, ...change }];
		const { container } = render(CnAttendanceBatchPanel, {
			props: { enabled: true, context, snapshot: { ...snapshot, exceptions } }
		});
		expect(container.textContent?.trim()).toBe(text.unavailable);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it.each(['2027-02-29', '2028-02-30', '2028-03-01T00:00:00Z'])(
		'withholds even a fillable order when a batch has an invalid expiry %s',
		(expiresOn) => {
			const batches = [...shipment.batches, lot('invalid', expiresOn, 1)];
			const orders = [{ ...shipment, batches }];
			const { container } = render(CnAttendanceBatchPanel, {
				props: { enabled: true, context, snapshot: { ...snapshot, orders } }
			});
			expect(container.textContent?.trim()).toBe(text.unavailable);
			expect(screen.queryByRole('button')).toBeNull();
		}
	);

	it('counts leap day toward the minimum and previews tied batches in host order up to the outstanding limit', async () => {
		const onPreview = vi.fn<(intent: PreviewIntent) => void>();
		render(CnAttendanceBatchPanel, {
			props: { enabled: true, context, snapshot: { ...snapshot, orders: [shipment] }, onPreview }
		});
		await fireEvent.click(screen.getByRole('tab', { name: /批次配送/ }));
		await select(text.order, shipment.id);
		await enter(text.units, '7');
		expect(screen.getByRole('status')).toHaveTextContent(text.invalidUnits);
		expect(preview()).toBeDisabled();

		await enter(text.units, '6');
		expectLot('dispatch', text.expired, 0);
		expectLot('leap-day', text.shortLife, 0);
		expectLot('held', text.held, 0);
		expectLot('empty', text.emptyStock, 0);
		expectLot('pick-z', text.eligible, 2);
		expectLot('pick-a', text.eligible, 3);
		expectLot('later', text.eligible, 1);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'distribution', orderId: shipment.id,
			allocations: [
				{ batchId: 'pick-z', units: 2 },
				{ batchId: 'pick-a', units: 3 },
				{ batchId: 'later', units: 1 }
			]
		});
	});

	it('drops a stale plan on redispatch and excludes same-day expiry even with zero minimum days', async () => {
		const onPreview = vi.fn<(intent: PreviewIntent) => void>();
		const view = render(CnAttendanceBatchPanel, {
			props: {
				enabled: true, context: { ...context, canReviewAttendance: false },
				snapshot: { ...snapshot, orders: [shipment] }, onPreview
			}
		});
		await select(text.order, shipment.id);
		await enter(text.units, '3');
		expectLot('pick-z', text.eligible, 2);
		expectLot('pick-a', text.eligible, 1);

		const delayed = { ...shipment, dispatchOn: '2028-03-01', minShelfDays: 0 };
		await view.rerender({ snapshot: { ...snapshot, orders: [delayed] } });
		expect(screen.getByLabelText(text.order)).toHaveValue('');
		expect(screen.queryByRole('listitem')).toBeNull();
		await select(text.order, delayed.id);
		expect(screen.getByRole('textbox', { name: text.units })).toHaveValue('');
		await enter(text.units, '2');
		expectLot('later', text.eligible, 2);
		await enter(text.units, '3');
		expect(screen.getByRole('status')).toHaveTextContent(text.insufficientStock);
		expect(preview()).toBeDisabled();
		expectLot('leap-day', text.expired, 0);
		expectLot('pick-z', text.expired, 0);
		expectLot('pick-a', text.expired, 0);
		expectLot('later', text.eligible, 0);
		expect(onPreview).not.toHaveBeenCalled();

		await enter(text.units, '2');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'distribution', orderId: delayed.id, allocations: [{ batchId: 'later', units: 2 }]
		});
	});
});
