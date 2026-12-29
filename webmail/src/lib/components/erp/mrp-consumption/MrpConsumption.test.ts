import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import type { ConsumptionPreview, ManufacturingOrder } from './consumption';
import { copy } from './copy';
import MrpConsumption from './MrpConsumption.svelte';

const activeCompany = { tenantId: 11, companyId: 12 };
const order: ManufacturingOrder = {
	...activeCompany, orderId: 'MO-42', asOf: '2026-01-01', state: 'released', currency: 'USD',
	materials: [
		{ ...activeCompany, materialId: 'Copper', available: 12n, unit: 'm', unitCostMinor: 250n, currency: 'USD' },
		{ ...activeCompany, materialId: 'Sleeve', available: 4n, unit: 'pc', unitCostMinor: 75n, currency: 'USD' }
	]
};
const access = { identityKey: 'operator-a', hasPreviewCapability: true };
const props = { enabled: true, ...access, activeCompany, order };
const en = copy.en;
const status = () => screen.getByRole('status');
const button = (name: string) => screen.getByRole('button', { name });
const field = (name: string, material = 'Copper') =>
	within(screen.getByRole('group', { name: material })).getByRole('textbox', { name });

async function enter(name: string, value: string, material = 'Copper') {
	await fireEvent.input(field(name, material), { target: { value } });
}

beforeEach(() => {
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	try {
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.restoreAllMocks();
	}
});

describe('raw material consumption preview', () => {
	it('renders nothing by default and hides the entire snapshot if one scope is wrong', async () => {
		const onPreview = vi.fn<(preview: ConsumptionPreview) => void>();
		const { container, rerender } = render(MrpConsumption, { ...access, activeCompany, order, onPreview });
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true, activeCompany: { ...activeCompany, companyId: 22 } });
		expect(status()).toHaveTextContent(en.unavailable);
		expect(container).not.toHaveTextContent(order.orderId);
		await rerender({
			activeCompany,
			order: { ...order, materials: [order.materials[0], { ...order.materials[1], tenantId: 21 }] }
		});
		expect(status()).toHaveTextContent(en.unavailable);
		expect(container).not.toHaveTextContent('Copper');
		expect(container).not.toHaveTextContent('Sleeve');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('requires both an effective identity and an explicit preview capability', async () => {
		const { container, rerender } = render(MrpConsumption, {
			enabled: true, identityKey: access.identityKey, activeCompany, order
		});
		expect(status()).toHaveTextContent(en.unavailable);
		expect(container).not.toHaveTextContent(order.orderId);
		for (const identityKey of [null, '  ']) {
			await rerender({ identityKey, hasPreviewCapability: true });
			expect(status()).toHaveTextContent(en.unavailable);
			expect(container).not.toHaveTextContent(order.orderId);
			expect(screen.queryByRole('textbox')).toBeNull();
		}
	});

	it('announces errors and reconciled costs in one live region and passes the reviewed values once', async () => {
		const onPreview = vi.fn<(preview: ConsumptionPreview) => void>();
		render(MrpConsumption, { ...props, onPreview });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent(en.empty);
		expect(button(en.review)).toBeDisabled();
		await enter(en.consumed, '13');
		expect(live).toHaveTextContent(en.stock);
		expect(field(en.consumed)).toHaveAttribute('aria-invalid', 'true');
		await enter(en.consumed, '6');
		expect(live).toHaveTextContent('1,500');
		await enter(en.scrap, '7');
		expect(live).toHaveTextContent(en.excessScrap);
		expect(live).not.toHaveTextContent('1,500');
		await enter(en.scrap, '2');
		expect(live).toHaveTextContent(en.missingReason);
		expect(button(en.review)).toBeDisabled();
		await enter(en.reason, '  Damaged  ');
		await enter(en.consumed, '3', 'Sleeve');
		expect(within(live).getByText('1,225')).toBeVisible();
		expect(within(live).getByText('500')).toBeVisible();
		expect(within(live).getByText('1,725')).toBeVisible();
		expect(onPreview).not.toHaveBeenCalled();
		await fireEvent.click(button(en.review));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			orderId: 'MO-42', asOf: '2026-01-01', currency: 'USD',
			productionMinor: 1225n, scrapMinor: 500n, totalMinor: 1725n,
			lines: [
				{
					materialId: 'Copper', consumed: 6n, scrap: 2n, productive: 4n, reason: 'Damaged',
					productionMinor: 1000n, scrapMinor: 500n, totalMinor: 1500n
				},
				{
					materialId: 'Sleeve', consumed: 3n, scrap: 0n, productive: 3n, reason: null,
					productionMinor: 225n, scrapMinor: 0n, totalMinor: 225n
				}
			]
		});
		expect(live).toHaveTextContent(en.reviewed);
		expect(button(en.review)).toBeDisabled();
		await fireEvent.click(button(en.reset));
		expect(live).toHaveTextContent(en.empty);
		expect(field(en.consumed)).toHaveValue('0');
		expect(screen.queryByLabelText(en.reason)).toBeNull();
	});

	it('keeps identical normalized lines reviewed until the values or context change', async () => {
		const onPreview = vi.fn<(preview: ConsumptionPreview) => void>();
		const { rerender } = render(MrpConsumption, { ...props, onPreview });
		await enter(en.consumed, '3');
		await enter(en.scrap, '1');
		await enter(en.reason, 'Cut ends');
		await fireEvent.click(button(en.review));
		await enter(en.reason, ' Cut ends ');
		expect(status()).toHaveTextContent(en.reviewed);
		expect(button(en.review)).toBeDisabled();
		await fireEvent.click(button(en.review));
		expect(onPreview).toHaveBeenCalledTimes(1);

		await enter(en.consumed, '2');
		expect(button(en.review)).toBeEnabled();
		await enter(en.consumed, '3');
		expect(button(en.review)).toBeDisabled();
		await enter(en.reason, 'Damaged');
		expect(button(en.review)).toBeEnabled();
		await fireEvent.click(button(en.review));
		expect(onPreview).toHaveBeenCalledTimes(2);

		await rerender({ identityKey: 'operator-b' });
		await enter(en.consumed, '3');
		await enter(en.scrap, '1');
		await enter(en.reason, 'Damaged');
		expect(button(en.review)).toBeEnabled();
		await fireEvent.click(button(en.review));
		expect(onPreview).toHaveBeenCalledTimes(3);
	});

	it('switches language, UTC date and exact integer formatting without losing the draft', async () => {
		const large = 9_007_199_254_740_993n;
		render(MrpConsumption, {
			...props, order: { ...order, materials: [{ ...order.materials[0], unitCostMinor: large }] }
		});
		const region = screen.getByRole('region', { name: en.title });
		const live = status();
		await enter(en.consumed, '3');
		await enter(en.scrap, '1');
		await enter(en.reason, 'Cut ends');
		for (const language of ['en', 'zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(text.title);
			expect(within(region).getByRole('heading', { name: text.title })).toBeVisible();
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(region).toHaveTextContent(day.format(Date.UTC(2026, 0, 1)));
			expect(field(text.reason)).toHaveValue('Cut ends');
			expect(live).toHaveTextContent(text.loss);
			expect(live).toHaveTextContent(new Intl.NumberFormat(localeCode()).format(3n * large));
			expect(button(text.reset)).toBeEnabled();
		}
	});

	it.each(['identity change', 'capability withdrawal'] as const)(
		'clears drafts on same-company %s and isolates the next pending review', async (change) => {
			const previous = Promise.withResolvers<void>();
			const current = Promise.withResolvers<void>();
			const onPreview = vi.fn<(preview: ConsumptionPreview) => Promise<void>>()
				.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
			const { container, rerender } = render(MrpConsumption, { ...props, onPreview });
			await enter(en.consumed, '3');
			await enter(en.scrap, '1');
			await enter(en.reason, 'Cut ends');
			await enter(en.consumed, '2', 'Sleeve');
			await fireEvent.click(button(en.review));
			expect(status()).toHaveTextContent(en.pending);

			if (change === 'identity change') {
				await rerender({ identityKey: 'operator-b' });
			} else {
				await rerender({ hasPreviewCapability: false });
				expect(status()).toHaveTextContent(en.unavailable);
				expect(container).not.toHaveTextContent(order.orderId);
				expect(container).not.toHaveTextContent('Copper');
				expect(container).not.toHaveTextContent('Sleeve');
				expect(status()).not.toHaveTextContent(en.pending);
				expect(screen.queryByRole('textbox')).toBeNull();
				expect(screen.queryByRole('button')).toBeNull();
				await rerender({ hasPreviewCapability: true });
			}

			expect(status()).toHaveTextContent(en.empty);
			expect(field(en.consumed)).toBeEnabled();
			expect(field(en.consumed)).toHaveValue('0');
			expect(field(en.consumed, 'Sleeve')).toHaveValue('0');
			expect(field(en.scrap)).toHaveValue('0');
			expect(screen.queryByLabelText(en.reason)).toBeNull();
			expect(button(en.review)).toBeDisabled();
			await enter(en.consumed, '3');
			await enter(en.scrap, '1');
			expect(field(en.reason)).toHaveValue('');
			// Even identical values in the new context must get an independent review.
			await enter(en.reason, 'Cut ends');
			await enter(en.consumed, '2', 'Sleeve');
			await fireEvent.click(button(en.review));
			expect(onPreview).toHaveBeenCalledTimes(2);
			expect(status()).toHaveTextContent(en.pending);

			if (change === 'identity change') await act(previous.resolve);
			else await act(() => previous.reject(new Error('obsolete review')));
			expect(status()).toHaveTextContent(en.pending);
			expect(status()).not.toHaveTextContent(en.reviewed);
			expect(status()).not.toHaveTextContent(en.failed);
			expect(button(en.review)).toBeDisabled();
			expect(field(en.reason)).toBeDisabled();
			expect(field(en.reason)).toHaveValue('Cut ends');
			await act(current.resolve);
			expect(status()).toHaveTextContent(en.reviewed);
			expect(field(en.consumed)).toBeEnabled();
		}
	);

	it('allows retry after a failed review and ignores late replies after access changes', async () => {
		const pending = Promise.withResolvers<void>();
		const onPreview = vi.fn<(preview: ConsumptionPreview) => Promise<void>>()
			.mockRejectedValueOnce(new Error('private detail')).mockReturnValue(pending.promise);
		const { rerender, container } = render(MrpConsumption, { ...props, onPreview });
		await enter(en.consumed, '2');
		await fireEvent.click(button(en.review));
		expect(status()).toHaveTextContent(en.failed);
		expect(container).not.toHaveTextContent('private detail');
		expect(field(en.consumed)).toHaveValue('2');
		await fireEvent.click(button(en.review));
		expect(status()).toHaveTextContent(en.pending);
		expect(field(en.consumed)).toBeDisabled();
		expect(button(en.review)).toBeDisabled();
		await fireEvent.click(button(en.review));
		expect(onPreview).toHaveBeenCalledTimes(2);
		await rerender({ activeCompany: null });
		expect(status()).toHaveTextContent(en.unavailable);
		expect(container).not.toHaveTextContent(order.orderId);
		await rerender({ activeCompany });
		expect(status()).toHaveTextContent(en.empty);
		expect(field(en.consumed)).toHaveValue('0');
		await enter(en.consumed, '1');
		await act(pending.resolve);
		expect(status()).toHaveTextContent('250');
		expect(status()).not.toHaveTextContent(en.reviewed);
		expect(button(en.review)).toBeEnabled();
		await rerender({ order: { ...order, orderId: 'MO-43' } });
		expect(status()).toHaveTextContent(en.empty);
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
	});
});
