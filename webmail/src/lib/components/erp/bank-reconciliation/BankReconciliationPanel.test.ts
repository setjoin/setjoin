import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import Panel from './BankReconciliationPanel.svelte';
import type { LedgerEntry } from './reconciliation';

const scope = { tenantId: 'T', companyId: 'C', accountId: 'A' };
const entry: LedgerEntry = {
	...scope, id: 'L1', currency: 'USD', amountMinor: -1250, date: '2026-01-01',
	reference: 'R8', status: 'open'
};
const props = { enabled: true, scope, ledger: [entry] };
const csv = 'id,date,amount,currency,reference\nS1,2026-01-01,-12.50,USD,R8';
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

async function parse(text = csv) {
	await fireEvent.input(screen.getByRole('textbox', { name: 'Bank statement' }), { target: { value: text } });
	await fireEvent.click(screen.getByRole('button', { name: 'Find matches' }));
}

describe('bank reconciliation preview', () => {
	it('defaults off, requires an active scope and discards input when disabled', async () => {
		const { rerender } = render(Panel, { props: { scope, ledger: [entry] } });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true, scope: null });
		expect(screen.getByRole('status')).toHaveTextContent('active company');
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender(props);
		await parse();
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender(props);
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('keeps one live region across parse, manual review and locale switches', async () => {
		render(Panel, { props });
		const region = screen.getByRole('region', { name: 'Bank reconciliation' });
		const status = within(region).getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please paste');
		await parse(csv + '\nS2,2026-01-01,7.50,USD,R9');
		expect(status).toHaveTextContent('Transactions 2 · Selected 1 · No match 1');
		expect(region).toHaveTextContent('Highest confidence 100%');
		const select = screen.getByRole('combobox', { name: 'Ledger entry for S1' });
		expect(select).toHaveValue('L1');
		await fireEvent.change(select, { target: { value: '' } });
		expect(status).toHaveTextContent('Selected 0');
		for (const [language, title, count] of [
			['zh', '银行对账', '已选择 0'], ['de', 'Bankabstimmung', 'Ausgewählt 0'], ['en', 'Bank reconciliation', 'Selected 0']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toBe(region);
			expect(region).toHaveAttribute('lang', language);
			expect(within(region).getByRole('heading', { name: title })).toBeInTheDocument();
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(count);
			expect(select).toHaveValue('');
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(region.querySelector('time')).toHaveTextContent(date.format(Date.UTC(2026, 0, 1)));
		}
	});

	it('keeps rejected statements out of the review and invalidates stale results on edit or format change', async () => {
		render(Panel, { props });
		const status = screen.getByRole('status');
		await parse(csv + '\nS1,2026-01-02,1,USD,R9');
		expect(status).toHaveTextContent('Transaction 2 · Duplicate transaction ID');
		expect(screen.queryByRole('list')).toBeNull();
		await parse();
		expect(screen.getByRole('list')).toBeInTheDocument();
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: csv + 'X' } });
		expect(screen.queryByRole('list')).toBeNull();
		await parse();
		await fireEvent.change(screen.getByRole('combobox', { name: 'Statement format' }), { target: { value: 'OFX' } });
		expect(screen.queryByRole('list')).toBeNull();
		await parse('<OFX><STMTRS><CURDEF>USD<BANKTRANLIST><STMTTRN><DTPOSTED>20260101'
			+ '<TRNAMT>-12.50<FITID>S3<REFNUM>R8</STMTTRN></BANKTRANLIST></STMTRS></OFX>');
		expect(status).toHaveTextContent('Selected 1');
		await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
		expect(status).toHaveTextContent('Please paste');
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('requires one-to-one assignment and sends only validated pairs to the local callback', async () => {
		const onPreview = vi.fn();
		render(Panel, { props: { ...props, onPreview, ledger: [entry, { ...entry, companyId: 'B', id: 'excluded' }] } });
		await parse(csv + '\nS2,2026-01-02,-12.50,USD,R8');
		const button = screen.getByRole('button', { name: 'Preview selection' });
		expect(button).toBeDisabled();
		expect(screen.queryByText(/excluded/)).toBeNull();
		const first = screen.getByRole('combobox', { name: 'Ledger entry for S1' });
		const second = screen.getByRole('combobox', { name: 'Ledger entry for S2' });
		await fireEvent.change(first, { target: { value: 'L1' } });
		await fireEvent.change(second, { target: { value: 'L1' } });
		expect(screen.getByRole('status')).toHaveTextContent('only once');
		expect(button).toBeDisabled();
		await fireEvent.change(first, { target: { value: '' } });
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledExactlyOnceWith([{ statementId: 'S2', ledgerId: 'L1', confidence: 90 }]);
		expect(screen.getByRole('status')).toHaveTextContent('No entries were posted');
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S2.*L1.*90%/);
		expect(button).toBeDisabled();
	});

	it('allows retry after failure and isolates late completions across company changes', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onPreview = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('ignored detail')).mockReturnValueOnce(pending);
		const { rerender } = render(Panel, { props: { ...props, onPreview } });
		await parse();
		const button = screen.getByRole('button', { name: 'Preview selection' });
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Please try again');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Preparing preview');
		expect(button).toBeDisabled();
		await rerender({ scope: { ...scope, companyId: 'B' } });
		expect(screen.getByRole('textbox')).toHaveValue('');
		finish();
		await pending;
		await tick();
		expect(status).toHaveTextContent('Please paste');
		expect(screen.queryByRole('list')).toBeNull();
		expect(onPreview).toHaveBeenCalledTimes(2);
	});
});
