import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import Panel from './BankReconciliationPanel.svelte';
import type { LedgerEntry, PreviewMatch } from './reconciliation';

const scope = { tenantId: 'T', companyId: 'C', accountId: 'A', identityId: 'U', capabilityKey: 'grant-1' };
const entry: LedgerEntry = {
	...scope, id: 'L1', currency: 'USD', amountMinor: -1250n, date: '2026-01-01',
	reference: 'R8', status: 'open'
};
const props = { enabled: true, scope, ledger: [entry] };
const csv = 'id,date,amount,currency,reference\nS1,2026-01-01,-12.50,USD,R8';
const camt = `<Document><BkToCstmrStmt><Stmt><Ntry>
	<NtryRef>S1</NtryRef><Amt Ccy="USD">12.50</Amt><CdtDbtInd>DBIT</CdtDbtInd>
	<Sts>BOOK</Sts><BookgDt><Dt>2026-01-01</Dt></BookgDt>
	<NtryDtls><TxDtls><Refs><EndToEndId>R8</EndToEndId></Refs></TxDtls></NtryDtls>
</Ntry></Stmt></BkToCstmrStmt></Document>`;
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

	it.each(['tenantId', 'companyId', 'accountId', 'identityId', 'capabilityKey'] as const)(
		'discards the statement, format and completed review when %s changes', async field => {
			const { rerender } = render(Panel, { props });
			const textbox = screen.getByRole('textbox');
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'CAMT' } });
			await parse(camt);
			await fireEvent.click(screen.getByRole('button', { name: 'Preview selection' }));
			expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent('L1');

			await rerender({ scope: { ...scope, [field]: 'changed' } });
			expect(textbox).not.toBeInTheDocument();
			expect(screen.getByRole('textbox')).toHaveValue('');
			expect(screen.getByRole('combobox')).toHaveValue('CSV');
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('Please paste');
			await parse();
			expect(screen.getByRole('status')).toHaveTextContent('Selected 0 · No match 1');
			expect(screen.queryByText(/L1/)).toBeNull();
		}
	);

	it('shows only an opaque tombstone and ignores a revoked preview after access returns', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onPreview = vi.fn(() => pending);
		const { rerender } = render(Panel, { props: { ...props, onPreview } });
		await parse();
		await fireEvent.click(screen.getByRole('button', { name: 'Preview selection' }));
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Preparing preview');

		await rerender({ scope: { revoked: true } });
		expect(status).toHaveTextContent(/^Access revoked\.$/);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.getByRole('region').innerHTML).not.toMatch(/S1|L1|R8|12\.50|grant-1/);

		await rerender({ scope });
		expect(screen.getByRole('textbox')).toHaveValue('');
		await parse();
		finish();
		await pending;
		await tick();
		expect(status).toHaveTextContent(/^Transactions 1 · Selected 1 · No match 0$/);
		expect(screen.getByRole('button', { name: 'Preview selection' })).toBeEnabled();
		expect(screen.queryByRole('list', { name: 'Selected' })).toBeNull();
	});

	it('fails closed when an identity or capability is withdrawn without a replacement', async () => {
		const { rerender } = render(Panel, { props });
		for (const withdrawn of [null, { ...scope, identityId: '' }, { ...scope, capabilityKey: '' }]) {
			await parse();
			await rerender({ scope: withdrawn });
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('list')).toBeNull();
			await rerender({ scope });
			expect(screen.getByRole('textbox')).toHaveValue('');
		}
	});

	it('matches exact signed minor units and formats currency precision across locales', async () => {
		const ledger = [
			{ ...entry, amountMinor: -1n, currency: 'KWD' },
			{ ...entry, id: 'near', amountMinor: -2n, currency: 'KWD' }
		];
		render(Panel, { props: { ...props, ledger } });
		await parse('id,date,amount,currency,reference\nS1,2026-01-01,-0.001,KWD,R8'
			+ '\nS2,2026-01-01,9999999999999.99,USD,R9\nS3,2026-01-01,15,JPY,R10');
		expect(screen.getByRole('combobox', { name: 'Ledger entry for S1' })).toHaveValue('L1');
		expect(screen.queryByRole('option', { name: /near/ })).toBeNull();
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent('-KWD 0.001');
		expect(rows[1]).toHaveTextContent('USD 9,999,999,999,999.99');
		expect(rows[2]).toHaveTextContent(/JPY 15(?![.,])/);
		setLocale('de');
		await tick();
		expect(rows[0]).toHaveTextContent('-0,001 KWD');
		expect(rows[1]).toHaveTextContent('9.999.999.999.999,99 USD');
		expect(rows[2]).toHaveTextContent('15 JPY');
	});

	it('requires explicit BOOK status before a CAMT entry can be reviewed', async () => {
		render(Panel, { props });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'CAMT' } });
		await parse(camt.replace('<Sts>BOOK</Sts>', ''));
		expect(screen.getByRole('status')).toHaveTextContent('Transaction 1 · Please check the format');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Preview selection' })).toBeNull();
		await parse(camt);
		expect(screen.getByRole('status')).toHaveTextContent('Selected 1');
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

	it('isolates the validated selection from callback references retained across retries', async () => {
		const onPreview = vi.fn<(matches: readonly PreviewMatch[]) => Promise<void>>()
			.mockRejectedValueOnce(new Error('retry')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { ...props, onPreview } });
		await parse();
		const button = screen.getByRole('button', { name: 'Preview selection' });
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Please try again');
		await fireEvent.click(button);
		const [[first], [retry]] = onPreview.mock.calls;
		expect(retry).toStrictEqual([{ statementId: 'S1', ledgerId: 'L1', confidence: 100 }]);
		expect(retry).not.toBe(first);
		expect(retry[0]).not.toBe(first[0]);
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S1.*L1.*100%/);
	});

	it('preserves a partial preview across equivalent refreshes and repeated matching', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onPreview = vi.fn(() => pending);
		const second = { ...entry, id: 'L2', amountMinor: 750n, reference: 'R9' };
		const { rerender } = render(Panel, { props: { ...props, ledger: [entry, second], onPreview } });
		await parse(csv + '\nS2,2026-01-01,7.50,USD,R9');
		const skip = screen.getByRole('combobox', { name: 'Ledger entry for S2' });
		await fireEvent.change(skip, { target: { value: '' } });
		const button = screen.getByRole('button', { name: 'Preview selection' });
		await fireEvent.click(button);

		await rerender({ ledger: [{ ...second }, { ...entry }] });
		expect(screen.getByRole('status')).toHaveTextContent('Transactions 2 · Selected 1 · No match 0 · Preparing preview');
		expect(skip).toHaveValue('');
		expect(button).toBeDisabled();
		finish();
		await pending;
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Find matches' }));
		expect(button).toBeDisabled();
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S1.*L1/);
		expect(onPreview).toHaveBeenCalledExactlyOnceWith([{ statementId: 'S1', ledgerId: 'L1', confidence: 100 }]);

		await rerender({ ledger: [] });
		expect(screen.queryByRole('list', { name: 'Selected' })).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(/^Transactions 2 · Selected 0 · No match 2$/);
	});

	it('keeps a partial preview locked when only unselected ledger options change', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onPreview = vi.fn(() => pending);
		const second = { ...entry, id: 'L2', amountMinor: 750n, reference: 'R9' };
		const weaker = { ...entry, id: 'L3', reference: '' };
		const { rerender } = render(Panel, { props: { ...props, ledger: [entry, second], onPreview } });
		await parse(csv + '\nS2,2026-01-01,7.50,USD,R9');
		const skip = screen.getByRole('combobox', { name: 'Ledger entry for S2' });
		await fireEvent.change(skip, { target: { value: '' } });
		const button = screen.getByRole('button', { name: 'Preview selection' });
		await fireEvent.click(button);

		await rerender({ ledger: [entry, second, weaker] });
		expect(skip).toHaveValue('');
		expect(button).toBeDisabled();
		await rerender({ ledger: [entry, weaker] });
		expect(screen.getByRole('status')).toHaveTextContent('Transactions 2 · Selected 1 · No match 1 · Preparing preview');
		expect(button).toBeDisabled();
		finish();
		await pending;
		await tick();
		await rerender({ ledger: [entry, second] });
		expect(screen.getByRole('combobox', { name: 'Ledger entry for S2' })).toHaveValue('');
		await fireEvent.change(screen.getByRole('combobox', { name: 'Ledger entry for S1' }), { target: { value: 'L1' } });
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S1.*L1/);
		expect(button).toBeDisabled();
		expect(onPreview).toHaveBeenCalledExactlyOnceWith([{ statementId: 'S1', ledgerId: 'L1', confidence: 100 }]);

		await rerender({ ledger: [entry, second, { ...entry, id: 'tie' }] });
		expect(screen.queryByRole('list', { name: 'Selected' })).toBeNull();
		expect(screen.getByRole('combobox', { name: 'Ledger entry for S1' })).toHaveValue('');
	});

	it('keeps a manual preview locked when a new tied entry sorts before the selection', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onPreview = vi.fn(() => pending);
		const ledger = [entry, { ...entry, id: 'L2' }];
		const { rerender } = render(Panel, { props: { ...props, ledger, onPreview } });
		await parse();
		const select = screen.getByRole('combobox', { name: 'Ledger entry for S1' });
		await fireEvent.change(select, { target: { value: 'L1' } });
		const button = screen.getByRole('button', { name: 'Preview selection' });
		await fireEvent.click(button);

		await rerender({ ledger: [...ledger, { ...entry, id: 'L0' }] });
		expect(select).toHaveValue('L1');
		expect(select).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Preparing preview');
		finish();
		await pending;
		await tick();
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S1.*L1.*100%/);
		expect(button).toBeDisabled();
		expect(onPreview).toHaveBeenCalledExactlyOnceWith([{ statementId: 'S1', ledgerId: 'L1', confidence: 100 }]);
	});

	it('invalidates a completed suggestion when a stronger ledger match arrives', async () => {
		const near = { ...entry, date: '2026-01-02' };
		const { rerender } = render(Panel, { props: { ...props, ledger: [near] } });
		await parse();
		const button = screen.getByRole('button', { name: 'Preview selection' });
		await fireEvent.click(button);
		expect(screen.getByRole('list', { name: 'Selected' })).toHaveTextContent(/S1.*L1.*90%/);
		await rerender({ ledger: [near, { ...entry, id: 'L2' }] });
		expect(screen.queryByRole('list', { name: 'Selected' })).toBeNull();
		expect(screen.getByRole('combobox', { name: 'Ledger entry for S1' })).toHaveValue('L2');
		expect(button).toBeEnabled();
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
