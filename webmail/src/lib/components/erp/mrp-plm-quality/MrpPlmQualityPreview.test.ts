import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import { copy } from './copy';
import { sampleContext, sampleOrder } from './sample';
import MrpPlmQualityPreview from './MrpPlmQualityPreview.svelte';

const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

async function select(name: RegExp, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
}

async function clearChecks() {
	await select(/ECO-18/, 'approved');
	await select(/QC-53/, 'passed');
	await select(/MX-07/, 'operational');
}

describe('MrpPlmQualityPreview', () => {
	it('renders nothing by default and discards decisions when switched off', async () => {
		const { container, rerender } = render(MrpPlmQualityPreview, {});
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await clearChecks();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.ready);
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.reasons.pending);
		expect(screen.getByRole('button', { name: copy.en.action })).toBeDisabled();
	});

	it('announces changes in place and previews only the selected work order once', async () => {
		const onPreview = vi.fn();
		render(MrpPlmQualityPreview, { enabled: true, onPreview });
		const status = screen.getByRole('status');
		const action = screen.getByRole('button', { name: 'Preview release' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(within(status).getAllByRole('listitem')).toHaveLength(3);
		expect(action).toBeDisabled();

		await select(/Engineering change approval/, 'rejected');
		expect(status).toHaveTextContent(copy.en.reasons.rejected);
		await select(/Quality check/, 'failed');
		expect(status).toHaveTextContent(copy.en.reasons.failed);
		await select(/Equipment status/, 'servicing');
		expect(status).toHaveTextContent(copy.en.reasons.servicing);
		await fireEvent.click(action);
		expect(onPreview).not.toHaveBeenCalled();

		await select(/ECO-18/, 'approved');
		expect(status).not.toHaveTextContent(copy.en.reasons.rejected);
		await select(/QC-53/, 'passed');
		expect(within(status).getAllByRole('listitem')).toHaveLength(1);
		expect(action).toBeDisabled();
		await select(/MX-07/, 'operational');
		expect(status).toHaveTextContent(copy.en.ready);
		expect(action).toBeEnabled();
		await fireEvent.click(action);
		expect(status).toHaveTextContent(copy.en.reviewed);
		expect(action).toBeDisabled();
		await fireEvent.click(action);
		expect(onPreview.mock.calls).toStrictEqual([[{
			orderId: 'WO-204', revision: 'B', ecoId: 'ECO-18',
			checkId: 'QC-53', equipmentId: 'MX-07'
		}]]);

		await fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
		expect(status).toHaveTextContent(copy.en.reasons.pending);
		expect(action).toBeDisabled();
		expect(screen.getByRole('combobox', { name: /ECO-18/ })).toHaveValue('pending');
		expect(screen.getByRole('combobox', { name: /QC-53/ })).toHaveValue('unchecked');
		expect(screen.getByRole('combobox', { name: /MX-07/ })).toHaveValue('unknown');
	});

	it('keeps a maintenance deadline blocking even with a positive equipment report', async () => {
		const order = { ...sampleOrder, startAt: sampleOrder.equipment.maintenanceDueAt };
		render(MrpPlmQualityPreview, { enabled: true, order });
		await clearChecks();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.reasons.due);
		expect(screen.getByRole('button', { name: copy.en.action })).toBeDisabled();
	});

	it('requires a fresh review when the work order changes in the same company', async () => {
		const onPreview = vi.fn();
		const { rerender } = render(MrpPlmQualityPreview, { enabled: true, order: sampleOrder, onPreview });
		await clearChecks();
		const order = {
			...sampleOrder,
			id: 'WO-205',
			quality: { ...sampleOrder.quality, id: 'QC-54', orderId: 'WO-205' }
		};
		await rerender({ order });
		const action = screen.getByRole('button', { name: copy.en.action });
		expect(action).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.reasons.pending);
		await select(/ECO-18/, 'approved');
		await select(/QC-54/, 'passed');
		await select(/MX-07/, 'operational');
		await fireEvent.click(action);
		expect(onPreview).toHaveBeenCalledWith({
			orderId: 'WO-205', revision: 'B', ecoId: 'ECO-18',
			checkId: 'QC-54', equipmentId: 'MX-07'
		});
	});

	it('updates the named section, heading, UTC dates and live text without losing a decision', async () => {
		render(MrpPlmQualityPreview, { enabled: true });
		const region = screen.getByRole('region', { name: 'Production release' });
		const status = screen.getByRole('status');
		await select(/ECO-18/, 'approved');
		for (const language of ['en', 'zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const labels = copy[language];
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(labels.title);
			expect(within(region).getByRole('heading', { name: labels.title })).toBeVisible();
			expect(region).toHaveTextContent({ en: 'Please', zh: '您', de: 'Sie' }[language]);
			expect(status).toHaveTextContent(labels.reasons.unchecked);
			expect(status).not.toHaveTextContent(labels.reasons.pending);
			expect(screen.getByRole('combobox', { name: /ECO-18/ }))
				.toHaveDisplayValue(labels.options.approved);
			expect(screen.getByRole('button', { name: labels.action })).toBeDisabled();
			const format = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			});
			expect(region).toHaveTextContent(format.format(sampleOrder.startAt));
			expect(region).toHaveTextContent(format.format(sampleOrder.equipment.maintenanceDueAt));
		}
	});

	it('removes all record details on access loss and never reuses the previous approval', async () => {
		const { container, rerender } = render(MrpPlmQualityPreview, {
			enabled: true, context: sampleContext, order: sampleOrder
		});
		await clearChecks();
		await rerender({ context: { ...sampleContext, canReview: false } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		expect(container.innerHTML).not.toMatch(/WO-204|QC-53|ECO-18|MX-07/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ context: sampleContext });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.reasons.pending);
		await clearChecks();
		await rerender({ order: {
			...sampleOrder, quality: { ...sampleOrder.quality, companyId: 'other' }
		} });
		expect(container.innerHTML).not.toMatch(/WO-204|QC-53|ECO-18|MX-07/);
		expect(screen.queryByRole('combobox')).toBeNull();
	});
});
