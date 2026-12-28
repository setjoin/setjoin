import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import { availableStock, postStockMove } from '../stock-moves/stockMoves';
import { rules, sampleWaves } from './preview';
import { previewPutaway, type PickPreview } from './validator';
import WmsBarcodeWave from './WmsBarcodeWave.svelte';

const [tape, box] = sampleWaves[0].batches[0].lines;
const [ink] = sampleWaves[0].batches[1].lines;

afterEach(() => cleanup());

function openPreview() {
	const picks: PickPreview[] = [];
	render(WmsBarcodeWave, {
		enabled: true,
		onPickPreview: (pick: PickPreview) => { picks.push(pick); }
	});
	const queue = within(screen.getByRole('region', { name: 'Wave picking queue' }));
	const wave = queue.getByRole('combobox', { name: 'Wave' });
	const batch = queue.getByRole('combobox', { name: 'Batch' });
	const barcode = queue.getByRole('textbox', { name: 'Barcode (GTIN)' });
	const submit = queue.getByRole('button', { name: 'Check scan' });
	async function scan(value: string) {
		await fireEvent.input(barcode, { target: { value } });
		await fireEvent.click(submit);
	}
	return { picks, queue, wave, batch, barcode, submit, scan };
}

describe('Wave picking and putaway previews (#1980)', () => {
	it('keeps every finished batch closed across wave changes until the picker resets', async () => {
		const { picks, queue, wave, batch, barcode, submit, scan } = openPreview();
		const status = queue.getByRole('status');
		const current = () => queue.getByRole('listitem', { current: 'step' });

		await scan('00214321700017');
		await scan(box.gtin);
		expect(status).toHaveTextContent('does not match');
		expect(current()).toHaveTextContent(/TAP-40.*1 \/ 2/);
		expect(picks).toHaveLength(1);
		await scan(tape.gtin);
		expect(current()).toHaveTextContent('BOX-12');
		await scan(box.gtin);
		expect(status).toHaveTextContent('Batch complete.');
		expect(batch).toHaveFocus();

		await fireEvent.change(batch, { target: { value: 'B-12' } });
		expect(current()).toHaveTextContent('INK-08');
		await scan(ink.gtin);
		expect(barcode).toBeDisabled();
		await fireEvent.change(wave, { target: { value: 'W-02' } });
		expect(batch).toHaveValue('B-21');
		expect(current()).toHaveTextContent(/TAP-40.*0 \/ 3/);
		await scan(tape.gtin);
		await scan(tape.gtin);
		await scan(tape.gtin);
		expect(wave).toHaveFocus();
		expect(submit).toBeDisabled();

		await fireEvent.change(wave, { target: { value: 'W-01' } });
		expect(batch).toHaveValue('B-11');
		expect(queue.getByText('3 / 3')).toBeVisible();
		expect(queue.queryByRole('listitem', { current: 'step' })).toBeNull();
		expect(status).toHaveTextContent('Batch complete.');
		expect(barcode).toBeDisabled();
		await fireEvent.change(batch, { target: { value: 'B-12' } });
		expect(queue.getByRole('listitem')).toHaveTextContent(/INK-08.*1 \/ 1/);
		expect(submit).toBeDisabled();
		await fireEvent.change(wave, { target: { value: 'W-02' } });
		expect(queue.getByRole('listitem')).toHaveTextContent(/TAP-40.*3 \/ 3/);
		expect(barcode).toBeDisabled();

		await fireEvent.click(queue.getByRole('button', { name: 'Reset preview' }));
		expect(wave).toHaveValue('W-01');
		expect(batch).toHaveValue('B-11');
		expect(queue.getByText('0 / 3')).toBeVisible();
		expect(current()).toHaveTextContent('TAP-40');
		await fireEvent.change(batch, { target: { value: 'B-12' } });
		expect(current()).toHaveTextContent(/INK-08.*0 \/ 1/);
		await fireEvent.change(wave, { target: { value: 'W-02' } });
		expect(current()).toHaveTextContent(/TAP-40.*0 \/ 3/);
		expect(submit).toBeEnabled();
		expect(picks).toEqual([
			{ waveId: 'W-01', batchId: 'B-11', sku: 'TAP-40', bin: 'A-01', picked: 1, required: 2 },
			{ waveId: 'W-01', batchId: 'B-11', sku: 'TAP-40', bin: 'A-01', picked: 2, required: 2 },
			{ waveId: 'W-01', batchId: 'B-11', sku: 'BOX-12', bin: 'A-05', picked: 1, required: 1 },
			{ waveId: 'W-01', batchId: 'B-12', sku: 'INK-08', bin: 'C-02', picked: 1, required: 1 },
			{ waveId: 'W-02', batchId: 'B-21', sku: 'TAP-40', bin: 'A-01', picked: 1, required: 3 },
			{ waveId: 'W-02', batchId: 'B-21', sku: 'TAP-40', bin: 'A-01', picked: 2, required: 3 },
			{ waveId: 'W-02', batchId: 'B-21', sku: 'TAP-40', bin: 'A-01', picked: 3, required: 3 }
		]);
	});

	it('cross-docks a completed line once and fits the remainder in the dedicated bin', async () => {
		const { picks, wave, barcode, scan } = openPreview();
		const putaway = within(screen.getByRole('region', { name: 'Putaway preview' }));
		const quantity = putaway.getByRole('textbox', { name: 'Units to store' });
		const destination = putaway.getByRole('status');
		const receipt = postStockMove({ balances: [], moves: [] }, {
			reference: 'IN-7', kind: 'receipt', sku: tape.sku, quantity: '7', source: '', destination: 'Dock'
		}, 1);
		expect(receipt.status).toBe('posted');
		const received = availableStock(receipt.ledger, tape.sku, 'Dock');
		expect(received).toBe(7);
		await fireEvent.input(quantity, { target: { value: String(received) } });
		expect(destination).toHaveTextContent(/A-09.*Category rule.*Available units 18/);

		await fireEvent.change(wave, { target: { value: 'W-02' } });
		await scan(tape.gtin);
		await scan('0214321700018');
		expect(barcode).toHaveAccessibleDescription(/check digit is incorrect/);
		expect(picks).toHaveLength(1);
		await scan(tape.gtin);
		await scan(tape.gtin);
		expect(quantity).toHaveValue('7');

		// Picks are cumulative snapshots. Only the final count feeds the local delivery.
		const completed = picks.filter(pick => pick.picked === pick.required);
		expect(completed).toHaveLength(1);
		const [line] = completed;
		const delivery = {
			reference: `${line.waveId}/${line.batchId}/${line.sku}`, kind: 'delivery',
			sku: line.sku, quantity: String(line.picked),
			source: 'Dock', destination: ''
		};
		const shipped = postStockMove(receipt.ledger, delivery, 2);
		expect(shipped.status).toBe('posted');
		const retry = postStockMove(shipped.ledger, delivery, 3);
		expect(retry).toEqual({ status: 'replayed', ledger: shipped.ledger });
		const remaining = availableStock(retry.ledger, line.sku, 'Dock');
		expect(remaining).toBe(4);
		await fireEvent.input(quantity, { target: { value: String(remaining) } });
		expect(destination).toHaveTextContent(/A-01.*Item rule.*Available units 4/);

		const target = previewPutaway(tape, String(remaining), rules);
		if (!('bin' in target)) throw new Error(target.kind);
		const stored = postStockMove(retry.ledger, {
			reference: 'STORE-4', kind: 'transfer', sku: line.sku, quantity: String(remaining),
			source: 'Dock', destination: target.bin
		}, 4);
		expect(stored.status).toBe('posted');
		expect(availableStock(stored.ledger, tape.sku, 'Dock')).toBe(0);
		expect(availableStock(stored.ledger, tape.sku, 'A-01')).toBe(4);
		expect(availableStock(stored.ledger, tape.sku, 'A-09')).toBe(0);
		expect(picks).toHaveLength(3);
	});
});
