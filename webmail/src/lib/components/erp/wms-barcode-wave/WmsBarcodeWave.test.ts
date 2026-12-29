import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale, switchLocale } from '$lib/i18n';
import WmsBarcodeWave from './WmsBarcodeWave.svelte';

const network = vi.fn();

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

const queue = () => within(screen.getByRole('region', { name: 'Wave picking queue' }));
const barcode = () => screen.getByRole('textbox', { name: 'Barcode (GTIN)' });
const submit = () => screen.getByRole('button', { name: 'Check scan' });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

async function scan(value: string) {
	await fireEvent.input(barcode(), { target: { value } });
	await fireEvent.click(submit());
}

describe('WMS barcode and wave preview', () => {
	it('is absent by default and drops local progress when switched off', async () => {
		const view = render(WmsBarcodeWave);
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender({ enabled: true });
		await scan('0214321700017');
		expect(queue().getByRole('status')).toHaveTextContent('1 of 2 picked');
		await view.rerender({ enabled: false });
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByText('TAP-40')).toBeNull();
		await view.rerender({ enabled: true });
		expect(queue().getByRole('status')).toHaveTextContent('Please scan');
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('0 / 2');
	});

	it.each([
		['company', { companyId: 'company-b' }],
		['identity', { identityKey: 'picker-b' }],
		['capability', { capabilityKey: 'grant-b' }],
		['scope', { scopeKey: 'warehouse-b' }]
	] as const)('clears drafts, feedback and all picks when %s changes while enabled', async (_, change) => {
		const props = {
			enabled: true,
			companyId: 'company-a',
			identityKey: 'picker-a',
			capabilityKey: 'grant-a',
			scopeKey: 'warehouse-a'
		};
		const view = render(WmsBarcodeWave, props);
		await scan('0214321700017');
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('1 / 2');
		await select('Wave', 'W-02');
		await scan('0214321700017');
		await scan('0214321700018');
		await select('Incoming item', 'INK-08');
		const quantity = () => screen.getByRole('textbox', { name: 'Units to store' });
		await fireEvent.input(quantity(), { target: { value: '7' } });

		await view.rerender({ ...props });
		expect(queue().getByRole('listitem')).toHaveTextContent('1 / 3');
		expect(barcode()).toHaveValue('0214321700018');
		expect(queue().getByRole('status')).toHaveTextContent('check digit is incorrect');
		expect(screen.getByText(/No matching bin/)).toBeVisible();

		await view.rerender({ ...props, ...change });

		expect(barcode()).toHaveValue('');
		expect(barcode()).not.toHaveAttribute('aria-invalid', 'true');
		expect(queue().getByRole('status')).toHaveTextContent('Please scan one unit of the next item.');
		expect(screen.getByRole('combobox', { name: 'Incoming item' })).toHaveValue('TAP-40');
		expect(quantity()).toHaveValue('1');
		expect(screen.getByRole('region', { name: 'Putaway preview' })).toHaveTextContent(/A-01.*Item rule/);
		expect(screen.getByRole('combobox', { name: 'Wave' })).toHaveValue('W-01');
		expect(screen.getByRole('combobox', { name: 'Batch' })).toHaveValue('B-11');
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('0 / 2');
		await select('Wave', 'W-02');
		expect(queue().getByRole('listitem')).toHaveTextContent('0 / 3');
	});

	it('announces rejected scans without advancing, then reports the original pick as the queue advances', async () => {
		const onPickPreview = vi.fn();
		render(WmsBarcodeWave, { enabled: true, onPickPreview });
		const status = queue().getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		await fireEvent.click(submit());
		expect(status).toHaveTextContent('Please scan or enter');
		await scan('0214321700018');
		expect(status).toHaveTextContent('check digit is incorrect');
		expect(barcode()).toHaveAttribute('aria-invalid', 'true');
		expect(barcode()).toHaveAccessibleDescription(/check digit is incorrect/);
		expect(barcode()).toHaveFocus();
		await scan('0214321700024');
		expect(status).toHaveTextContent('does not match');
		expect(onPickPreview).not.toHaveBeenCalled();
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('0 / 2');

		await scan('0214321700017');
		expect(status).toHaveTextContent('TAP-40 accepted. 1 of 2 picked.');
		expect(barcode()).toHaveValue('');
		await scan('0214321700017');
		expect(onPickPreview).toHaveBeenLastCalledWith({
			waveId: 'W-01', batchId: 'B-11', sku: 'TAP-40', bin: 'A-01', picked: 2, required: 2
		});
		expect(queue().getAllByRole('listitem')[1]).toHaveAttribute('aria-current', 'step');
		await scan('0214321700024');
		expect(status).toHaveTextContent('BOX-12 accepted');
		expect(status).toHaveTextContent('Batch complete.');
		expect(barcode()).toBeDisabled();
		expect(submit()).toBeDisabled();
		expect(screen.getByRole('combobox', { name: 'Batch' })).toHaveFocus();
		await fireEvent.click(submit());
		expect(onPickPreview).toHaveBeenCalledTimes(3);
		await fireEvent.click(screen.getByRole('button', { name: 'Reset preview' }));
		expect(submit()).toBeEnabled();
		expect(status).toHaveTextContent('Please scan');
	});

	it('consumes each input once and accepts a fresh scan of the same product', async () => {
		const onPickPreview = vi.fn();
		render(WmsBarcodeWave, { enabled: true, onPickPreview });
		await scan('0214321700017');
		await fireEvent.click(submit());
		expect(onPickPreview).toHaveBeenCalledTimes(1);
		expect(queue().getByRole('status')).toHaveTextContent('TAP-40 accepted. 1 of 2 picked.');
		expect(barcode()).not.toHaveAttribute('aria-invalid', 'true');
		expect(barcode()).toHaveFocus();

		await scan('0214321700017');
		await fireEvent.click(submit());
		expect(onPickPreview).toHaveBeenCalledTimes(2);
		expect(queue().getByRole('status')).toHaveTextContent('TAP-40 accepted. 2 of 2 picked.');
		expect(queue().getByRole('listitem', { current: 'step' })).toHaveTextContent('BOX-12');
	});

	it('clears stale input on selection changes and isolates progress even for shared items', async () => {
		const onPickPreview = vi.fn();
		render(WmsBarcodeWave, { enabled: true, onPickPreview });
		await scan('0214321700017');
		await fireEvent.input(barcode(), { target: { value: '0214321700017' } });
		await select('Batch', 'B-12');
		expect(barcode()).toHaveValue('');
		expect(queue().getByRole('listitem')).toHaveTextContent('INK-08');
		await scan('0214321700017');
		expect(queue().getByRole('status')).toHaveTextContent('does not match');
		await select('Wave', 'W-02');
		expect(screen.getByRole('combobox', { name: 'Batch' })).toHaveValue('B-21');
		expect(queue().getByRole('listitem')).toHaveTextContent('0 / 3');
		expect(queue().getByRole('status')).toHaveTextContent('Please scan');
		await scan('0214321700017');
		expect(onPickPreview).toHaveBeenLastCalledWith({
			waveId: 'W-02', batchId: 'B-21', sku: 'TAP-40', bin: 'A-01', picked: 1, required: 3
		});
		await select('Wave', 'W-01');
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('1 / 2');
	});

	it('updates the putaway decision in place without changing picks', async () => {
		render(WmsBarcodeWave, { enabled: true });
		const putaway = within(screen.getByRole('region', { name: 'Putaway preview' }));
		const status = putaway.getByRole('status');
		const quantity = putaway.getByRole('textbox', { name: 'Units to store' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent(/A-01.*Item rule/);
		await fireEvent.input(quantity, { target: { value: '5' } });
		expect(status).toHaveTextContent(/A-09.*Category rule/);
		await select('Incoming item', 'INK-08');
		expect(status).toHaveTextContent(/C-02.*Available units 6/);
		await fireEvent.input(quantity, { target: { value: '7' } });
		expect(status).toHaveTextContent('No matching bin');
		await fireEvent.input(quantity, { target: { value: '0' } });
		expect(status).toHaveTextContent('positive whole number');
		expect(quantity).toHaveAttribute('aria-invalid', 'true');
		expect(quantity).toHaveAccessibleDescription(/positive whole number/);
		expect(queue().getAllByRole('listitem')[0]).toHaveTextContent('0 / 2');
	});

	it('relocalizes both cards, UTC time and live feedback without losing progress or input', async () => {
		render(WmsBarcodeWave, { enabled: true });
		const region = screen.getByRole('region', { name: 'Wave picking queue' });
		const storage = screen.getByRole('region', { name: 'Putaway preview' });
		const status = within(region).getByRole('status');
		const input = barcode();
		await scan('0214321700017');
		await scan('0214321700018');

		for (const [language, title, error, rule] of [
			['en', 'Wave picking queue', 'Please scan again', 'Item rule'],
			['zh', '波次拣货队列', '请您重新扫描', '商品规则'],
			['de', 'Kommissionierliste nach Welle', 'Scannen Sie bitte erneut', 'Artikelregel']
		] as const) {
			await switchLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(storage).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(within(region).getByRole('heading', { name: title })).toBeVisible();
			expect(status).toHaveTextContent(error);
			expect(within(storage).getByRole('status')).toHaveTextContent(rule);
			expect(input).toHaveValue('0214321700018');
			expect(within(region).getAllByRole('listitem')[0]).toHaveTextContent('1 / 2');
			const due = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(Date.parse('2026-12-28T07:30:00Z'));
			expect(region).toHaveTextContent(due + ' UTC');
		}
	});
});
