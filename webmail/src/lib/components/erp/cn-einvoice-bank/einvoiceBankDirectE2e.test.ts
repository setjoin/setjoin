import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import CnEinvoiceBank from './CnEinvoiceBank.svelte';
import { copy } from './copy';
import type { InvoicePreview, OriginalInvoice, Snapshot } from './validator';

const en = copy.en;
const scope = { tenantId: 'tenant', companyId: 'east', identityId: 'reviewer' };
const original: OriginalInvoice = {
	number: '00001234567890123456', vatRate: 0, redLetterStatus: 'eligible'
};
const snapshot = {
	kind: 'available', scope, originals: [original],
	bank: { status: 'connected', checkedAtMs: 0 }
} satisfies Snapshot;
const props = { enabled: true, canPreview: true, scope, snapshot };
const field = (name: string) => screen.getByRole('combobox', { name });
const preview = () => screen.getByRole('button', { name: en.preview });
const status = () => screen.getByRole('status');
const bank = () => within(screen.getByRole('region', { name: en.bank }));

async function choose(name: string, value: string) {
	await fireEvent.change(field(name), { target: { value } });
}

async function selectOriginal() {
	await choose(en.kind, 'red');
	await choose(en.original, original.number);
}

beforeEach(() => {
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	try {
		cleanup();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.restoreAllMocks();
	}
});

describe('CN red-letter and bank-direct preview (#1990)', () => {
	it('keeps a zero-rated correction in flight through read-only bank updates', async () => {
		const pending = Promise.withResolvers<void>();
		const onPreview = vi.fn<(value: InvoicePreview) => Promise<void>>(() => pending.promise);
		const { rerender } = render(CnEinvoiceBank, { ...props, onPreview });
		await choose(en.vat, '13');
		await selectOriginal();
		expect(field(en.vat)).toBeDisabled();
		expect(field(en.vat)).toHaveValue('0');
		expect(status()).toHaveTextContent(en.issues.reason);
		expect(preview()).toBeDisabled();
		await choose(en.reason, 'termination');
		await fireEvent.click(preview());

		for (const connection of ['pending', 'error', 'disconnected', 'connected'] as const) {
			await rerender({
				snapshot: { ...snapshot, bank: { status: connection, checkedAtMs: null } }
			});
			expect(bank().getByText(en.connection[connection])).toBeVisible();
			expect(bank().queryByRole('button')).toBeNull();
			expect(bank().queryByRole('link')).toBeNull();
			expect(bank().queryByRole('textbox')).toBeNull();
			expect(status()).toHaveTextContent(en.busy);
			expect(field(en.original)).toHaveValue(original.number);
			expect(field(en.reason)).toHaveValue('termination');
			expect(preview()).toBeDisabled();
			await fireEvent.click(preview());
		}

		await act(pending.resolve);
		expect(status()).toHaveTextContent(en.ready);
		expect(status()).toHaveTextContent(original.number);
		expect(status()).toHaveTextContent(en.reasons.termination);
		expect(onPreview.mock.calls).toStrictEqual([[{
			kind: 'red', originalNumber: original.number, vatRate: 0, reason: 'termination'
		}]]);
	});

	it.each(['pending', 'confirmed', 'issued'] as const)(
		'ignores a late failure when the same original becomes %s',
		async redLetterStatus => {
			const pending = Promise.withResolvers<void>();
			const onPreview = vi.fn(() => pending.promise);
			const { rerender } = render(CnEinvoiceBank, { ...props, onPreview });
			await selectOriginal();
			await choose(en.reason, 'return');
			await fireEvent.click(preview());
			expect(status()).toHaveTextContent(en.busy);

			await rerender({ snapshot: { ...snapshot, originals: [{ ...original, redLetterStatus }] } });
			expect(field(en.kind)).toHaveValue('blue');
			expect(field(en.vat)).toHaveValue('');
			await selectOriginal();
			expect(status()).toHaveTextContent(en.redStatus[redLetterStatus]);
			expect(status()).toHaveTextContent(en.issues.blocked);
			expect(field(en.reason)).toHaveValue('');
			expect(field(en.reason)).toBeDisabled();
			expect(preview()).toBeDisabled();
			await fireEvent.click(preview());
			expect(onPreview).toHaveBeenCalledTimes(1);

			await act(() => pending.reject(new Error('obsolete preview')));
			expect(status()).toHaveTextContent(en.issues.blocked);
			expect(status()).not.toHaveTextContent(en.failed);
		}
	);

	it('requires a fresh preview when only the original VAT changes', async () => {
		const pending = Promise.withResolvers<void>();
		const onPreview = vi.fn<(value: InvoicePreview) => Promise<void>>()
			.mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { rerender } = render(CnEinvoiceBank, { ...props, onPreview });
		await selectOriginal();
		await choose(en.reason, 'error');
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent(en.busy);

		await rerender({ snapshot: { ...snapshot, originals: [{ ...original, vatRate: 6 }] } });
		expect(field(en.kind)).toHaveValue('blue');
		await selectOriginal();
		expect(field(en.vat)).toHaveValue('6');
		expect(field(en.reason)).toHaveValue('');
		await choose(en.reason, 'error');
		await act(pending.resolve);
		expect(status()).toHaveTextContent(en.reasons.error);
		expect(status()).not.toHaveTextContent(en.ready);
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent(en.ready);
		expect(onPreview).toHaveBeenNthCalledWith(2, {
			kind: 'red', originalNumber: original.number, vatRate: 6, reason: 'error'
		});
	});

	it.each([
		{ problem: '19 digits', number: original.number.slice(1) },
		{ problem: '21 digits', number: original.number + '0' },
		{ problem: 'duplicate number', number: original.number }
	])('withdraws both regions for a second invoice with $problem', async ({ number }) => {
		const { rerender, container } = render(CnEinvoiceBank, props);
		await selectOriginal();
		await choose(en.reason, 'error');
		expect(preview()).toBeEnabled();
		expect(bank().getByText(en.connection.connected)).toBeVisible();

		await rerender({ snapshot: { ...snapshot, originals: [original, { ...original, number }] } });
		expect(container.textContent?.trim()).toBe(en.unavailable);
		expect(screen.queryByRole('region')).toBeNull();
		expect(container.innerHTML).not.toContain(original.number);

		await rerender({ snapshot });
		expect(field(en.kind)).toHaveValue('blue');
		await selectOriginal();
		expect(field(en.reason)).toHaveValue('');
		expect(preview()).toBeDisabled();
	});
});

describe('bank-direct check time', () => {
	const limit = 8_640_000_000_000_000;

	it.each([-limit, 0, limit])('shows the UTC check at %i milliseconds', checkedAtMs => {
		render(CnEinvoiceBank, {
			...props, snapshot: { ...snapshot, bank: { ...snapshot.bank, checkedAtMs } }
		});
		const timestamp = new Intl.DateTimeFormat('en-US', {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(checkedAtMs);
		expect(bank().getByText(/UTC/).textContent).toBe(`${en.checked} ${timestamp} UTC`);
	});

	it.each([null, -limit - 1, limit + 1, 0.5, NaN, Infinity, -Infinity])(
		'replaces the previous check with an unavailable time for %s',
		async checkedAtMs => {
			const { rerender } = render(CnEinvoiceBank, props);
			expect(bank().getByText(/UTC/)).toBeVisible();
			await rerender({ snapshot: { ...snapshot, bank: { ...snapshot.bank, checkedAtMs } } });
			expect(bank().getByText(en.unknown)).toBeVisible();
			expect(bank().queryByText(/UTC/)).toBeNull();
			expect(bank().getByText(en.connection.connected)).toBeVisible();
		}
	);
});
