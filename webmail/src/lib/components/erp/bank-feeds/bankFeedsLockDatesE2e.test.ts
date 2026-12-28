import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import BankFeedsPreview from './BankFeedsPreview.svelte';
import { validateBankFeeds, type BankFeed, type BankFeedPreview, type BankFeedSnapshot } from './bankFeeds';

const scope = { companyId: 'company-a', identityId: 'user-a', capabilityId: 'preview', scopeId: 'v1' };
const access = { ...scope, canPreview: true };
const dinar: BankFeed = {
	accountId: 'kw', name: 'Dinar deposits', currency: 'KWD',
	lastSuccessAt: '2024-03-01T00:05:00Z', syncFailed: false, importedIds: ['closing'],
	transactions: [
		{ externalId: 'prior', bookingDate: '2024-02-28', currency: 'KWD', amountMinor: -1n },
		{ externalId: 'closing', bookingDate: '2024-02-29', currency: 'JPY', amountMinor: 9000n },
		{ externalId: 'foreign', bookingDate: '2024-03-01', currency: 'JPY', amountMinor: 3000n },
		{ externalId: 'settlement', bookingDate: '2024-03-01', currency: 'KWD', amountMinor: 1205n }
	]
};
const yen: BankFeed = {
	...dinar, accountId: 'jp', name: 'Yen deposits', currency: 'JPY', importedIds: ['settlement'],
	transactions: [
		{ externalId: 'closing', bookingDate: '2024-02-29', currency: 'JPY', amountMinor: 9000n },
		{ externalId: 'settlement', bookingDate: '2024-03-01', currency: 'JPY', amountMinor: 1205n },
		{ externalId: 'transfer', bookingDate: '2024-03-01', currency: 'JPY', amountMinor: 1205n }
	]
};
const base: Omit<BankFeedSnapshot, 'lockDate'> = {
	status: 'available', scope, asOf: '2024-03-01T00:10:00Z', feeds: [dinar, yen]
};
const snapshot: BankFeedSnapshot = { ...base, lockDate: '2024-02-29' };
const authorized = { enabled: true, access, snapshot };

afterEach(() => {
	cleanup();
});

describe('multi-currency bank feed lock dates (#1977)', () => {
	it('applies the inclusive cutoff to both accounts and previews only their own eligible references', async () => {
		const onPreview = vi.fn<(selection: BankFeedPreview) => void>();
		render(BankFeedsPreview, { props: { ...authorized, onPreview } });
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(/prior.*-KWD\s*0\.001.*Period locked/);
		expect(rows[1]).toHaveTextContent(/closing.*Amount\s*—.*Account currency mismatch · Duplicate reference · Period locked/);
		expect(rows[2]).toHaveTextContent(/foreign.*Amount\s*—.*Account currency mismatch/);
		expect(screen.getByRole('status')).toHaveTextContent(/Eligible 1.*Excluded 3/);

		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ scope, accountId: 'kw', transactionIds: ['settlement'] });
		expect(screen.getByRole('listitem')).toHaveTextContent(/settlement.*KWD\s*1\.205/);

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'jp' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Yen deposits.*Eligible 1.*Excluded 2/);
		const yenRows = screen.getAllByRole('listitem');
		expect(yenRows[0]).toHaveTextContent(/closing.*Feb 29, 2024.*Period locked/);
		expect(yenRows[1]).toHaveTextContent(/settlement.*Duplicate reference/);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith({ scope, accountId: 'jp', transactionIds: ['transfer'] });
		expect(screen.getByRole('listitem')).toHaveTextContent(/transfer.*JPY\s*1,205(?!\.)/);
	});

	it.each([
		{ reason: 'missing field', fields: {} },
		{ reason: 'empty string', fields: { lockDate: '' } },
		{ reason: 'impossible day', fields: { lockDate: '2024-02-30' } },
		{ reason: 'noncanonical day', fields: { lockDate: '2024-2-29' } },
		{ reason: 'timestamp', fields: { lockDate: '2024-02-29T00:00:00Z' } }
	])('retires an open preview when the lock is invalid ($reason)', async ({ fields }) => {
		const onPreview = vi.fn();
		const props = { ...authorized, snapshot: { ...base, lockDate: null }, onPreview };
		const { rerender } = render(BankFeedsPreview, { props });
		expect(screen.getByText('No lock date')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			scope, accountId: 'kw', transactionIds: ['prior', 'settlement']
		});
		expect(screen.getByRole('status')).toHaveTextContent('Import preview');

		// A snapshot from the wire can omit the required field entirely.
		const invalid = { ...base, ...fields } as BankFeedSnapshot;
		expect(validateBankFeeds(invalid, access)).toBeNull();
		await rerender({ ...props, snapshot: invalid });
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('No lock date')).toBeNull();
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('ignores a pending preview when the same grant receives a later cutoff', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onPreview = vi.fn<(selection: BankFeedPreview) => Promise<void>>().mockReturnValue(pending);
		const props = { ...authorized, onPreview };
		const { rerender } = render(BankFeedsPreview, { props });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview import' }));
		expect(screen.getByRole('status')).toHaveTextContent('Preparing preview');
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ scope, accountId: 'kw', transactionIds: ['settlement'] });

		await rerender({ ...props, snapshot: { ...snapshot, lockDate: '2024-03-01' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Dinar deposits.*Eligible 0/);
		finish();
		await pending;
		await tick();
		expect(screen.getAllByRole('listitem')[3]).toHaveTextContent(/settlement.*Period locked/);
		expect(screen.getByRole('button', { name: 'Preview import' })).toBeDisabled();

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'jp' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Yen deposits.*Eligible 0/);
		expect(screen.getAllByRole('listitem')[2]).toHaveTextContent(/transfer.*Period locked/);
		const button = screen.getByRole('button', { name: 'Preview import' });
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledTimes(1);
	});
});
