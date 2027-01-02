import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DriveOcrVouchers from '../drive-ocr-vouchers/DriveOcrVouchers.svelte';
import { copy } from '../drive-ocr-vouchers/copy';
import type { GlDraftPreview, ReadableVoucher } from '../drive-ocr-vouchers/voucher';
import { voucher } from '../drive-ocr-vouchers/voucher.fixture';

const props = { enabled: true, activeScope: voucher.scopeKey };

afterEach(() => cleanup());

async function selectVoucher() {
	await fireEvent.change(screen.getByRole('combobox'), { target: { value: voucher.extractionId } });
}

function expectBlocked(message: string) {
	expect(screen.getByRole('status')).toHaveTextContent(message);
	expect(screen.getByRole('checkbox')).toBeDisabled();
	expect(screen.getByRole('button')).toBeDisabled();
}

function extraction(
	currency: string, total: string, totalBps = 10000, date = voucher.fields.date.value,
): ReadableVoucher {
	return {
		...voucher,
		fields: {
			supplier: { ...voucher.fields.supplier, confidenceBps: 10000 },
			reference: { ...voucher.fields.reference, confidenceBps: 10000 },
			date: { value: date, confidenceBps: 10000 },
			currency: { value: currency, confidenceBps: 10000 },
			total: { value: total, confidenceBps: totalBps },
		},
	};
}

describe('DriveSet OCR voucher review boundaries (#1978)', () => {
	it.each([
		{ minimumBps: 1, invalidMinimum: 0 },
		{ minimumBps: 10000, invalidMinimum: 10001 },
	])('requires fresh confirmation at $minimumBps bps', async ({ minimumBps, invalidMinimum }) => {
		const onDraft = vi.fn();
		const below = extraction('EUR', '0.01', minimumBps - 1);
		const atLimit = extraction('EUR', '0.01', minimumBps);
		const review = { ...props, minimumBps, vouchers: [atLimit], onDraft };
		const { rerender } = render(DriveOcrVouchers, { ...review, vouchers: [below] });
		await selectVoucher();
		expectBlocked(copy.en.low);
		expect(screen.getByText(copy.en.lowField)).toBeInTheDocument();

		await rerender(review);
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unconfirmed);
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ ...review, minimumBps: invalidMinimum });
		expectBlocked(copy.en.invalid);
		await rerender(review);
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();
		expect(onDraft).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(copy.en.prepared)).toBeInTheDocument();
		expect(onDraft).toHaveBeenCalledTimes(1);
		expect(onDraft).toHaveBeenCalledWith(expect.objectContaining({ total: '0.01' }));
	});

	it('keeps a low score visible while rejecting a non-leap century date', async () => {
		const onDraft = vi.fn();
		const dated = (date: string, score: number) => extraction('EUR', '1', score, date);
		const { rerender } = render(DriveOcrVouchers, {
			...props, vouchers: [dated('1900-02-29', 8999)], onDraft,
		});
		await selectVoucher();
		expectBlocked(copy.en.invalid);
		expect(screen.getByText('1900-02-29')).toBeInTheDocument();
		expect(screen.getByText(copy.en.invalidField)).toBeInTheDocument();
		expect(screen.getByText(copy.en.lowField)).toBeInTheDocument();

		await rerender({ ...props, vouchers: [dated('2000-02-29', 8999)], onDraft });
		expectBlocked(copy.en.low);
		expect(screen.queryByText(copy.en.invalidField)).toBeNull();
		await rerender({ ...props, vouchers: [dated('2000-02-29', 9000)], onDraft });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unconfirmed);
		expect(onDraft).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(onDraft).toHaveBeenCalledWith(expect.objectContaining({ date: '2000-02-29' }));
	});

	it.each([
		['JPY', '1.0', '1', '1'],
		['EUR', '0.010', '0.01', '0.01'],
		['KWD', '0.0010', '0.001', '0.001'],
		['CLF', '0.00010', '0.0001', '0.0001'],
		['UYW', '9007199254740993.10000', '9007199254740993.1', '9007199254740993.1000'],
	])('rejects excess precision in %s %s before correction', async (currency, excess, raw, total) => {
		const onDraft = vi.fn<(draft: GlDraftPreview) => void>();
		const { rerender } = render(DriveOcrVouchers, {
			...props, vouchers: [extraction(currency, excess)], onDraft,
		});
		await selectVoucher();
		expectBlocked(copy.en.invalid);
		expect(screen.getByText(excess)).toBeInTheDocument();
		expect(screen.getByText(copy.en.invalidField)).toBeInTheDocument();

		const corrected = extraction(currency, raw);
		await rerender({ ...props, vouchers: [corrected], onDraft });
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(onDraft).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(copy.en.prepared)).toBeInTheDocument();
		expect(onDraft).toHaveBeenCalledTimes(1);
		expect(onDraft).toHaveBeenCalledWith({
			extractionId: voucher.extractionId, sha256: voucher.sha256,
			supplier: 'Sample Supplies', reference: 'V-17', date: '2024-02-29', currency, total,
		});
		expect(screen.getByText(raw)).toBeInTheDocument();
		expect(corrected.fields.total.value).toBe(raw);
	});

	it('keeps a replacement review intact when a draft for an ambiguous ID finishes late', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onDraft = vi.fn<(draft: GlDraftPreview) => Promise<void>>()
			.mockReturnValueOnce(pending)
			.mockResolvedValueOnce(undefined);
		const replacement = { ...voucher, sha256: 'CD'.repeat(32), fileName: 'replacement.pdf' };
		const { rerender } = render(DriveOcrVouchers, { ...props, vouchers: [voucher], onDraft });
		await selectVoucher();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expectBlocked(copy.en.preparing);
		expect(onDraft).toHaveBeenCalledWith(expect.objectContaining({ sha256: voucher.sha256 }));

		await rerender({ ...props, vouchers: [voucher, replacement], onDraft });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.empty);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText(voucher.fields.supplier.value)).toBeNull();
		await rerender({ ...props, vouchers: [replacement], onDraft });
		expect(screen.getByRole('combobox')).toHaveValue('');
		await selectVoucher();
		expectBlocked(copy.en.preparing);
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(onDraft).toHaveBeenCalledTimes(1);

		finish();
		await pending;
		await tick();
		expect(screen.getByRole('combobox')).toHaveDisplayValue(replacement.fileName);
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unconfirmed);
		expect(screen.getByRole('checkbox')).toBeEnabled();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();

		await fireEvent.click(screen.getByRole('checkbox'));
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.confirmed);
		expect(screen.getByRole('button')).toBeEnabled();
		expect(onDraft).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(copy.en.prepared)).toBeInTheDocument();
		expect(onDraft).toHaveBeenCalledTimes(2);
		expect(onDraft).toHaveBeenLastCalledWith({
			extractionId: voucher.extractionId, sha256: 'CD'.repeat(32),
			supplier: 'Sample Supplies', reference: 'V-17', date: '2024-02-29', currency: 'EUR', total: '147.50',
		});
	});
});
