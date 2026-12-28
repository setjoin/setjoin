import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import DriveOcrVouchers from './DriveOcrVouchers.svelte';
import { voucher } from './voucher.fixture';
import type { GlDraftPreview } from './voucher';

const props = { enabled: true, activeScope: voucher.scopeKey, vouchers: [voucher] };
const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

async function select(id = voucher.extractionId) {
	await fireEvent.change(screen.getByRole('combobox'), { target: { value: id } });
}

describe('DriveSet voucher review preview', () => {
	it('is absent by default, even with an extraction and a scope', () => {
		render(DriveOcrVouchers, { activeScope: props.activeScope, vouchers: [voucher] });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('forgets confirmation when the preview is disabled and supports a local preview', async () => {
		const { rerender } = render(DriveOcrVouchers, props);
		await select();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ ...props, enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender(props);
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(/Draft preview ready/)).toHaveTextContent('No entry has been posted');
		expect(screen.getByText(/147\.50 EUR/)).toBeInTheDocument();
	});

	it('keeps revoked and foreign metadata out of the DOM', async () => {
		const { container, rerender } = render(DriveOcrVouchers, props);
		await select();
		expect(screen.getByText('Sample Supplies')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({
			...props,
			vouchers: [
				{ ...voucher, access: 'revoked' },
				{ ...voucher, scopeKey: 'session-b', fileName: 'foreign.pdf' },
			],
		});
		expect(screen.getByRole('status')).toHaveTextContent('No vouchers');
		expect(container.textContent).not.toMatch(/receipt-17|foreign|Sample Supplies|V-17|147\.50/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender(props);
		await select();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('names a low field, displays the exact score and disables both steps', async () => {
		const onDraft = vi.fn();
		const fields = { ...voucher.fields, total: { value: '147.50', confidenceBps: 8999 } };
		render(DriveOcrVouchers, { ...props, vouchers: [{ ...voucher, fields }], onDraft });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Select a voucher');
		await select();
		expect(status).toHaveTextContent('Confidence is too low');
		expect(screen.getByText('Below minimum')).toBeInTheDocument();
		expect(screen.getByText('89.99%')).toBeInTheDocument();
		expect(screen.getByRole('checkbox')).toBeDisabled();
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onDraft).not.toHaveBeenCalled();
	});

	it('does not format an invalid date or allow a malformed source through', async () => {
		const fields = { ...voucher.fields, date: { value: 'invalid', confidenceBps: 9500 } };
		render(DriveOcrVouchers, { ...props, vouchers: [{ ...voucher, sha256: '', fields }] });
		await select();
		expect(screen.getByRole('status')).toHaveTextContent('invalid');
		expect(screen.getByText('Check value or score')).toBeInTheDocument();
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('announces review, confirmation and completion without submitting twice', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onDraft = vi.fn<(draft: GlDraftPreview) => Promise<void>>(() => pending);
		render(DriveOcrVouchers, { ...props, onDraft });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		await select();
		expect(status).toHaveTextContent('Please compare');
		const checkbox = screen.getByRole('checkbox');
		const button = screen.getByRole('button', { name: 'Preview GL draft' });
		expect(button).toBeDisabled();
		await fireEvent.click(checkbox);
		expect(status).toHaveTextContent('Review confirmed');
		expect(button).toBeEnabled();
		await fireEvent.click(checkbox);
		expect(button).toBeDisabled();
		await fireEvent.click(checkbox);
		expect(onDraft).not.toHaveBeenCalled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Preparing');
		expect(button).toBeDisabled();
		expect(checkbox).toBeDisabled();
		expect(screen.getByRole('combobox')).toBeDisabled();
		await fireEvent.click(button);
		expect(onDraft).toHaveBeenCalledTimes(1);
		expect(onDraft).toHaveBeenCalledWith({
			extractionId: 'scan-17', sha256: voucher.sha256, supplier: 'Sample Supplies',
			reference: 'V-17', date: '2024-02-29', currency: 'EUR', total: '147.50',
		});
		finish();
		await pending;
		await tick();
		expect(status).toHaveTextContent('Draft preview ready');
		expect(button).toBeDisabled();
	});

	it('requires new confirmation after switching files, changing policy or refreshing data', async () => {
		const second = { ...voucher, extractionId: 'scan-18', fileName: 'receipt-18.pdf' };
		const both = { ...props, vouchers: [voucher, second] };
		const { rerender } = render(DriveOcrVouchers, both);
		await select();
		await fireEvent.click(screen.getByRole('checkbox'));
		await select(second.extractionId);
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await select();
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ ...both, minimumBps: 8900 });
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		const fields = { ...voucher.fields, total: { value: '148.50', confidenceBps: 9000 } };
		await rerender({ ...both, minimumBps: 8900, vouchers: [{ ...voucher, fields }] });
		expect(screen.getByText('148.50')).toBeInTheDocument();
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('discards a late completion after the active company changes', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const { rerender } = render(DriveOcrVouchers, { ...props, onDraft: () => pending });
		await select();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ ...props, activeScope: 'session-b', vouchers: [{ ...voucher, scopeKey: 'session-b' }] });
		expect(screen.getByRole('status')).toHaveTextContent('Select a voucher');
		await select();
		finish();
		await pending;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Please compare');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('keeps the source on failure and requires reconfirmation before retrying', async () => {
		const onDraft = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private detail'))
			.mockResolvedValueOnce(undefined);
		render(DriveOcrVouchers, { ...props, onDraft });
		await select();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(/The preview failed/)).toHaveAttribute('role', 'status');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(/Draft preview ready/)).toBeInTheDocument();
		expect(onDraft).toHaveBeenCalledTimes(2);
	});

	it('switches the card, live status and UTC date in place without losing confirmation', async () => {
		render(DriveOcrVouchers, props);
		const region = screen.getByRole('region', { name: 'DriveSet voucher review' });
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		await select();
		await fireEvent.click(screen.getByRole('checkbox'));
		for (const [language, title, message] of [
			['zh', 'DriveSet 凭证复核', '您现在可以'],
			['de', 'DriveSet-Belegprüfung', 'Sie können'],
			['en', 'DriveSet voucher review', 'Review confirmed'],
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(region).toContainElement(screen.getByRole('heading', { name: title }));
			expect(status).toHaveTextContent(message);
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
				.format(Date.parse('2024-02-29T00:00:00Z'));
			expect(screen.getByText(day)).toBeInTheDocument();
			expect(screen.getByRole('checkbox')).toBeChecked();
			expect(screen.getByRole('button')).toBeEnabled();
		}
	});
});
