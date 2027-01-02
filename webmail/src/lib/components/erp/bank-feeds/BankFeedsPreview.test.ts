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
		{ externalId: 'A1', bookingDate: '2024-04-01', amountMinor: -123456n, currency: 'EUR' },
		{ externalId: 'A2', bookingDate: '2024-04-01', amountMinor: 5900n, currency: 'EUR' },
		{ externalId: 'A3', bookingDate: '2024-03-31', amountMinor: 7100n, currency: 'EUR' }
	]
};
const yen: BankFeed = {
	...euro, accountId: 'east', name: 'East', currency: 'JPY', importedIds: [],
	transactions: [{ externalId: 'Y1', bookingDate: '2024-04-01', amountMinor: 1200n, currency: 'JPY' }]
};
const scope = { companyId: 'company-a', identityId: 'user-a', capabilityId: 'grant-a', scopeId: 'v1' };
const access = { ...scope, canPreview: true };
const snapshot: BankFeedSnapshot = {
	status: 'available', scope,
	asOf: '2024-04-01T00:10:00Z', lockDate: '2024-03-31', feeds: [euro, yen]
};
const authorized = { enabled: true, access, snapshot };
const scopeKeys = ['companyId', 'identityId', 'capabilityId', 'scopeId'] as const;
const incompleteHistory = [...euro.importedIds];
incompleteHistory.length += 1;
const blockedCases = [
	{
		reason: 'incomplete import history',
		change: { snapshot: { ...snapshot, feeds: [{ ...euro, importedIds: incompleteHistory }, yen] } }
	},
	{ reason: 'revocation', change: { snapshot: { status: 'revoked' as const } } },
	{ reason: 'missing access', change: { access: null } },
	{ reason: 'capability loss', change: { access: { ...access, canPreview: false } } },
	...scopeKeys.map((key) => ({
		reason: key, change: { access: { ...access, [key]: 'changed' } }
	}))
];
const network = vi.fn();

function pendingPreview() {
	let resolve!: () => void;
	let reject!: (error: Error) => void;
	const promise = new Promise<void>((accept, fail) => {
		resolve = accept;
		reject = fail;
	});
	return { promise, resolve, reject };
}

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
		const { container, rerender } = render(BankFeedsPreview, { props: { access, snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(authorized);
		expect(screen.getByText('A1')).toBeInTheDocument();
		await rerender({ ...authorized, enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('keeps a live status for missing, empty and invalid data and hides account details on failure', async () => {
		const { rerender } = render(BankFeedsPreview, { props: { ...authorized, snapshot: null } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('could not be verified');
		await rerender({ ...authorized, snapshot: { ...snapshot, feeds: [] } });
		expect(status).toHaveTextContent('No bank accounts');
		await rerender({ ...authorized, snapshot: { ...snapshot, lockDate: '2024-02-30' } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText('A1')).toBeNull();
	});

	it('requires a live grant even for a populated snapshot and ignores data attached to a tombstone', async () => {
		const { container, rerender } = render(BankFeedsPreview, { props: { enabled: true, snapshot } });
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('list')).toBeNull();
		const unavailable = container.textContent;
		await rerender(authorized);
		expect(screen.getByText('A1')).toBeInTheDocument();
		const revoked = { ...snapshot, status: 'revoked' as const };
		await rerender({ ...authorized, snapshot: revoked });
		expect(container.textContent).toBe(unavailable);
		expect(container.innerHTML).not.toMatch(/North|East|EUR|JPY|A1|2024|company-a|user-a|grant-a/i);
	});

	it.each(scopeKeys)('resets the account and completed preview on a simultaneous %s switch', async (key) => {
		const onPreview = vi.fn();
		const { rerender } = render(BankFeedsPreview, { props: { ...authorized, onPreview } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'east' } });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Import preview');

		const next = { ...scope, [key]: 'changed' };
		await rerender({
			enabled: true, access: { ...next, canPreview: true }, snapshot: { ...snapshot, scope: next }, onPreview
		});
		expect(screen.getByRole('combobox')).toHaveValue('north');
		expect(screen.getByRole('status')).toHaveTextContent('North');
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenLastCalledWith({ scope: next, accountId: 'north', transactionIds: ['A1'] });
	});

	for (const outcome of ['success', 'failure']) {
		it.each(blockedCases)(`hides details and ignores late ${outcome} after $reason`, async ({ change }) => {
			const old = pendingPreview();
			const current = pendingPreview();
			const onPreview = vi.fn<(selection: BankFeedPreview) => Promise<void>>()
				.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
			const props = { ...authorized, onPreview };
			const { container, rerender } = render(BankFeedsPreview, { props });
			await fireEvent.click(screen.getByRole('button'));
			expect(screen.getByRole('status')).toHaveTextContent('Preparing preview');
			expect(onPreview).toHaveBeenCalledExactlyOnceWith({ scope, accountId: 'north', transactionIds: ['A1'] });

			await rerender({ ...props, ...change });
			expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
			expect(screen.queryByRole('combobox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('list')).toBeNull();
			expect(container.innerHTML).not.toMatch(/North|East|JPY|EUR|A1|2024|1,234|Preparing preview/i);

			// Return to the same account under a new grant before the old callback settles.
			const next = { ...scope, scopeId: 'v2' };
			await rerender({
				...props, access: { ...next, canPreview: true }, snapshot: { ...snapshot, scope: next }
			});
			expect(screen.getByRole('combobox')).toHaveValue('north');
			await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
			expect(onPreview).toHaveBeenCalledTimes(2);
			expect(onPreview).toHaveBeenLastCalledWith({ scope: next, accountId: 'north', transactionIds: ['A1'] });
			if (outcome === 'success') old.resolve();
			else old.reject(new Error('old preview'));
			await old.promise.catch(() => undefined);
			await tick();
			expect(screen.getByRole('status')).toHaveTextContent('Preparing preview');
			expect(screen.getByRole('button')).toBeDisabled();
			current.resolve();
			await current.promise;
			await tick();
			expect(screen.getByRole('status')).toHaveTextContent('Import preview');
		});
	}

	it('previews only eligible references and keeps the lock and duplicate findings on return', async () => {
		const onPreview = vi.fn();
		render(BankFeedsPreview, { props: { ...authorized, onPreview } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Eligible 1');
		expect(status).toHaveTextContent('Excluded 2');
		const items = screen.getAllByRole('listitem');
		expect(items[0]).toHaveTextContent(/-EUR\s*1,234\.56/);
		expect(items[1]).toHaveTextContent('Duplicate reference');
		expect(items[2]).toHaveTextContent('Period locked');

		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ scope, accountId: 'north', transactionIds: ['A1'] });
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
		render(BankFeedsPreview, { props: { ...authorized, onPreview } });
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
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ scope, accountId: 'east', transactionIds: ['Y1'] });
	});

	it('previews exact negative subunits and amounts beyond the safe integer range', async () => {
		const transaction = { ...euro.transactions[0], currency: 'KWD', amountMinor: -1n };
		const account = {
			...euro, currency: 'KWD',
			transactions: [
				transaction,
				{ ...transaction, externalId: 'B1', amountMinor: 9007199254740993123n },
				{ ...transaction, externalId: 'B2', amountMinor: -9007199254740993001n }
			]
		};
		const onPreview = vi.fn();
		render(BankFeedsPreview, { props: { ...authorized, snapshot: { ...snapshot, feeds: [account] }, onPreview } });
		const items = screen.getAllByRole('listitem');
		expect(items[0]).toHaveTextContent(/-KWD\s*0\.001/);
		expect(items[1]).toHaveTextContent(/KWD\s*9,007,199,254,740,993\.123/);
		expect(items[2]).toHaveTextContent(/-KWD\s*9,007,199,254,740,993\.001/);
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			scope, accountId: 'north', transactionIds: ['A1', 'B1', 'B2']
		});
	});

	it('blocks failed syncs and updated lock dates, including after a successful preview', async () => {
		const onPreview = vi.fn();
		const props = { ...authorized, onPreview };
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
		const pending = pendingPreview();
		const onPreview = vi.fn<(selection: BankFeedPreview) => Promise<void>>()
			.mockReturnValueOnce(pending.promise)
			.mockRejectedValueOnce(new Error('unavailable'))
			.mockResolvedValueOnce(undefined);
		render(BankFeedsPreview, { props: { ...authorized, onPreview } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(status).toHaveTextContent('Preparing preview');
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledTimes(1);
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'east' } });
		expect(status).toHaveTextContent('East');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'north' } });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status).toHaveTextContent('North');
		expect(status).not.toHaveTextContent('Import preview');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'east' } });
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Please try again');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Import preview');
		expect(onPreview).toHaveBeenLastCalledWith({ scope, accountId: 'east', transactionIds: ['Y1'] });
	});
});
