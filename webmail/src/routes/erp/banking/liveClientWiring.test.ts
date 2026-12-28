import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { createV031AccountingClient, JournalCreateRequest } from '$lib/api/erp/v031Accounting';
import type { LedgerEntry } from '$lib/components/erp/bank-reconciliation/reconciliation';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const scope = {
	tenantId: '9007199254740992', companyId: '9007199254740993',
	accountId: 'A', identityId: 'U', capabilityKey: 'grant-1'
};
const ledger: LedgerEntry[] = [{
	...scope, id: 'L1', date: '2026-01-01', amountMinor: -1250n, currency: 'USD', reference: 'R8', status: 'open'
}];
const snapshot = { scope, ledger };
const journalCreate = vi.fn<ReturnType<typeof createV031AccountingClient>['journalCreate']>();
const data = { enabled: true, scope, liveClient: { journalCreate } };
const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	journalCreate.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

const createButton = () => screen.getByRole('button', { name: 'Create bank journal' });
const codeField = () => screen.getByRole('textbox', { name: 'Journal code' });
const nameField = () => screen.getByRole('textbox', { name: 'Journal name' });

async function submit() {
	await fireEvent.input(codeField(), { target: { value: ' BK ' } });
	await fireEvent.input(nameField(), { target: { value: ' Operating ' } });
	await fireEvent.click(createButton());
}

describe('/erp/banking live client', () => {
	it('renders nothing and never calls the client without a literal true flag', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, snapshot, enabled: enabled as boolean } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(journalCreate).not.toHaveBeenCalled();
	});

	it('keeps the snapshot review local and requires current access for live commands', async () => {
		const { rerender } = render(Page, { props: { data: { enabled: true, snapshot } } });
		const csv = 'id,date,amount,currency,reference\nS1,2026-01-01,-12.50,USD,R8';
		await fireEvent.input(screen.getByRole('textbox', { name: 'Bank statement' }), { target: { value: csv } });
		await fireEvent.click(screen.getByRole('button', { name: 'Find matches' }));
		expect(screen.getByRole('combobox', { name: 'Ledger entry for S1' })).toHaveValue('L1');
		await fireEvent.click(screen.getByRole('button', { name: 'Preview selection' }));
		expect(screen.getByRole('status')).toHaveTextContent('No entries were posted');
		expect(screen.queryByRole('button', { name: 'Create bank journal' })).toBeNull();

		await rerender({ data: { enabled: true, snapshot, liveClient: data.liveClient } });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(journalCreate).not.toHaveBeenCalled();
	});

	it('creates only on explicit submission, prevents duplicates and clears the receipt on grant rotation', async () => {
		const held = Promise.withResolvers<string>();
		journalCreate.mockReturnValueOnce(held.promise);
		const { container, rerender } = render(Page, { props: { data } });
		expect(journalCreate).not.toHaveBeenCalled();
		expect(createButton()).toBeDisabled();
		await submit();
		expect(container).toHaveTextContent('Creating bank journal');
		expect(createButton()).toBeDisabled();
		await fireEvent.click(createButton());
		expect(journalCreate).toHaveBeenCalledTimes(1);
		const [request, options] = journalCreate.mock.calls[0];
		expect(request).toStrictEqual({
			tenantId: scope.tenantId, companyId: scope.companyId, code: 'BK', name: 'Operating', journalKind: 'bank'
		} satisfies JournalCreateRequest);
		expect(options?.enabled).toBe(true);
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);

		held.resolve('9223372036854775807');
		expect(await screen.findByText('9223372036854775807')).toBeVisible();
		expect(container).toHaveTextContent('Bank journal created');
		expect(createButton()).toBeDisabled();
		await rerender({ data: { ...data, scope: { ...scope, capabilityKey: 'grant-2' } } });
		expect(container).not.toHaveTextContent(/Bank journal created|9223372036854775807/);
	});

	it('reports an unconfirmed outcome without leaking errors and clears it on company change', async () => {
		journalCreate.mockRejectedValueOnce(new Error('internal detail'));
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		expect(await screen.findByText(/Could not confirm creation/)).toBeVisible();
		expect(container).not.toHaveTextContent(/internal detail|Bank journal created/);
		expect(createButton()).toBeEnabled();
		await rerender({ data: { ...data, scope: { ...scope, companyId: '2' } } });
		expect(container).not.toHaveTextContent('Could not confirm creation');
		expect(codeField()).toHaveValue('');
		expect(nameField()).toHaveValue('');
	});

	it('aborts on company change and ignores a late success while the new request is pending', async () => {
		const first = Promise.withResolvers<string>();
		const second = Promise.withResolvers<string>();
		journalCreate.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const options = journalCreate.mock.calls[0][1];
		await rerender({ data: { ...data, scope: { ...scope, companyId: '2' } } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).toHaveTextContent('Context changed');
		expect(codeField()).toHaveValue('');
		expect(nameField()).toHaveValue('');
		await submit();
		expect(journalCreate.mock.calls[1][0].companyId).toBe('2');
		first.resolve('111');
		await first.promise;
		await tick();
		expect(container).not.toHaveTextContent('111');
		expect(container).toHaveTextContent('Creating bank journal');
		second.resolve('222');
		expect(await screen.findByText('222')).toBeVisible();
	});

	it.each(['disabled', 'revoked'])('drops pending work when %s even if the same scope returns', async reason => {
		const held = Promise.withResolvers<string>();
		journalCreate.mockReturnValueOnce(held.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		const options = journalCreate.mock.calls[0][1];
		if (reason === 'disabled') {
			await rerender({ data: { ...data, enabled: false } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		} else {
			await rerender({ data: { ...data, snapshot, scope: { revoked: true } } });
			expect(screen.getByRole('status')).toHaveTextContent('Access revoked');
		}
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(options?.signal?.aborted).toBe(true);
		await rerender({ data });
		expect(options?.stillCurrent?.()).toBe(false);
		held.reject(new Error('old failure'));
		await expect(held.promise).rejects.toThrow('old failure');
		await tick();
		expect(container).not.toHaveTextContent(/old failure|Could not confirm|Creating bank journal/);
		expect(codeField()).toHaveValue('');
		expect(journalCreate).toHaveBeenCalledTimes(1);
	});
});
