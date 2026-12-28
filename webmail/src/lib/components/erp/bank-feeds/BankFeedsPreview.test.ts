import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import BankFeedsPreview from './BankFeedsPreview.svelte';
import type { BankFeed, BankFeedPreview, BankFeedSnapshot } from './bankFeeds';

const euro: BankFeed = {
	accountId: 'north', name: 'North', currency: 'EUR',
	lastSuccessAt: '2024-04-01T00:05:00Z', syncFailed: false,
	importedIds: ['A2'],
	transactions: [
		{ externalId: 'A1', bookingDate: '2024-04-01', amountMinor: -123456, currency: 'EUR' },
		{ externalId: 'A2', bookingDate: '2024-04-01', amountMinor: 5900, currency: 'EUR' },
		{ externalId: 'A3', bookingDate: '2024-03-31', amountMinor: 7100, currency: 'EUR' }
	]
};
const yen: BankFeed = {
	...euro, accountId: 'east', name: 'East', currency: 'JPY', importedIds: [],
	transactions: [{ externalId: 'Y1', bookingDate: '2024-04-01', amountMinor: 1200, currency: 'JPY' }]
};
const snapshot: BankFeedSnapshot = {
	asOf: '2024-04-01T00:10:00Z', lockDate: '2024-03-31', feeds: [euro, yen]
};
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('BankFeedsPreview', () => {
	it('renders nothing by default and retires the report when disabled', async () => {
		const { container, rerender } = render(BankFeedsPreview, { props: { snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true, snapshot });
		expect(screen.getByText('A1')).toBeInTheDocument();
		await rerender({ enabled: false, snapshot });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('keeps a live status for missing, empty and invalid data and hides account details on failure', async () => {
		const { rerender } = render(BankFeedsPreview, { props: { enabled: true, snapshot: null } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('could not be verified');
		await rerender({ enabled: true, snapshot: { ...snapshot, feeds: [] } });
		expect(status).toHaveTextContent('No bank accounts');
		await rerender({ enabled: true, snapshot: { ...snapshot, lockDate: '2024-02-30' } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText('A1')).toBeNull();
	});

	it('previews only eligible references and keeps the lock and duplicate findings on return', async () => {
		const onPreview = vi.fn();
		render(BankFeedsPreview, { props: { enabled: true, snapshot, onPreview } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Eligible 1');
		expect(status).toHaveTextContent('Excluded 2');
		const items = screen.getAllByRole('listitem');
		expect(items[0]).toHaveTextContent(/-EUR\s*1,234\.56/);
		expect(items[1]).toHaveTextContent('Duplicate reference');
		expect(items[2]).toHaveTextContent('Period locked');

		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ accountId: 'north', transactionIds: ['A1'] });
		expect(status).toHaveTextContent('Import preview');
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByRole('listitem')).toHaveTextContent('A1');
		await fireEvent.click(screen.getByRole('button', { name: 'Show all transactions' }));
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('North');
		expect(screen.getByText('Duplicate reference')).toBeInTheDocument();
		expect(screen.getByText('Period locked')).toBeInTheDocument();
	});

	it('switches the account and locale in place and formats UTC days and zero-decimal amounts', async () => {
		const onPreview = vi.fn();
		render(BankFeedsPreview, { props: { enabled: true, snapshot, onPreview } });
		const region = screen.getByRole('region', { name: 'Bank feed preview' });
		const status = within(region).getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading')).toHaveTextContent('Bank feed preview');
		expect(region).toHaveTextContent(/Apr 1, 2024.*00:05 UTC/);
		const select = screen.getByRole('combobox', { name: 'Bank account' });
		await fireEvent.change(select, { target: { value: 'east' } });
		expect(status).toHaveTextContent('East · JPY');
		expect(screen.getByRole('listitem')).toHaveTextContent(/JPY\s*1,200(?!\.)/);
		expect(screen.queryByText('A1')).toBeNull();

		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '银行流水预览' })).toBe(region);
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('请您');
		expect(status).toHaveTextContent('可导入 1');
		expect(screen.getByRole('combobox', { name: '银行账户' })).toHaveValue('east');

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(within(region).getByRole('heading')).toHaveTextContent('Vorschau der Bankumsätze');
		expect(region).toHaveTextContent('Prüfen Sie');
		expect(region).toHaveTextContent(/01\.04\.2024.*00:05 UTC/);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Importierbar 1');
		expect(screen.getByRole('listitem')).toHaveTextContent(/1\.200\s*JPY/);
		await fireEvent.click(screen.getByRole('button', { name: 'Importvorschau öffnen' }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ accountId: 'east', transactionIds: ['Y1'] });
	});

	it('preserves negative subunits and the last digit of large three-decimal amounts', () => {
		const transaction = { ...euro.transactions[0], currency: 'KWD', amountMinor: -1 };
		const account = {
			...euro, currency: 'KWD',
			transactions: [transaction, { ...transaction, externalId: 'B1', amountMinor: Number.MAX_SAFE_INTEGER }]
		};
		render(BankFeedsPreview, { props: { enabled: true, snapshot: { ...snapshot, feeds: [account] } } });
		const items = screen.getAllByRole('listitem');
		expect(items[0]).toHaveTextContent(/-KWD\s*0\.001/);
		expect(items[1]).toHaveTextContent(/KWD\s*9,007,199,254,740\.991/);
	});

	it('blocks failed syncs and updated lock dates, including after a successful preview', async () => {
		const onPreview = vi.fn();
		const props = { enabled: true, snapshot, onPreview };
		const { rerender } = render(BankFeedsPreview, { props });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Import preview');
		await rerender({ ...props, snapshot: { ...snapshot, lockDate: '2024-04-01' } });
		expect(status).toHaveTextContent('Eligible 0');
		expect(screen.getByRole('button', { name: 'Preview import' })).toBeDisabled();
		await rerender({ ...props, snapshot: { ...snapshot, feeds: [{ ...yen, syncFailed: true }] } });
		expect(status).toHaveTextContent('Sync failed');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('fences pending and late callbacks to the selected account and permits retry after failure', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onPreview = vi.fn<(selection: BankFeedPreview) => Promise<void>>()
			.mockReturnValueOnce(pending)
			.mockRejectedValueOnce(new Error('unavailable'))
			.mockResolvedValueOnce(undefined);
		render(BankFeedsPreview, { props: { enabled: true, snapshot, onPreview } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(status).toHaveTextContent('Preparing preview');
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledTimes(1);
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'east' } });
		finish();
		await pending;
		await tick();
		expect(status).toHaveTextContent('East');
		expect(status).not.toHaveTextContent('Import preview');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Please try again');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Import preview');
		expect(onPreview).toHaveBeenLastCalledWith({ accountId: 'east', transactionIds: ['Y1'] });
	});
});
