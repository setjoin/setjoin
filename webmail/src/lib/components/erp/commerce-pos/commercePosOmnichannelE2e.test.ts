import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import CommercePosReconciliation from './CommercePosReconciliation.svelte';
import { copy } from './copy';
import type { Payment, ReconciliationPreview, SessionSnapshot } from './reconciliation';

const scope = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'cashier-a' };
const context = { ...scope, canReconcile: true };
const queue = { ...scope, sessionId: 'shift-7', revision: 'r1', outstanding: 0 };
const payments: readonly Payment[] = [
	{ id: 'counter', channel: 'pos', tender: 'cash', kind: 'sale', amountMinor: '3200' },
	{ id: 'pickup', channel: 'online', tender: 'cash', kind: 'sale', amountMinor: '875' },
	{ id: 'card', channel: 'pos', tender: 'nonCash', kind: 'sale', amountMinor: '1500' },
	{ id: 'prepaid', channel: 'online', tender: 'nonCash', kind: 'sale', amountMinor: '3000' },
	{ id: 'pickup-return', channel: 'online', tender: 'cash', kind: 'refund', amountMinor: '950' },
	{ id: 'counter-return', channel: 'pos', tender: 'cash', kind: 'refund', amountMinor: '425' },
	{ id: 'prepaid-return', channel: 'online', tender: 'nonCash', kind: 'refund', amountMinor: '250' },
	{ id: 'card-return', channel: 'pos', tender: 'nonCash', kind: 'refund', amountMinor: '125' }
];
const session: SessionSnapshot = {
	...scope,
	state: 'open',
	sessionId: queue.sessionId,
	revision: queue.revision,
	register: 'Pickup counter',
	openedAt: '2026-12-28T09:00:00Z',
	currency: 'USD',
	minorDigits: 2,
	openingMinor: '10000',
	paidInMinor: '500',
	paidOutMinor: '800',
	payments,
	offlineQueue: queue
};

function openDrawer() {
	const onPreview = vi.fn<(preview: ReconciliationPreview) => void>();
	const { rerender } = render(CommercePosReconciliation, {
		props: { enabled: true, context, session, onPreview }
	});
	return { rerender, onPreview };
}

const count = () => screen.getByRole('textbox', { name: 'Counted cash (USD)' });
const enter = (value: string) => fireEvent.input(count(), { target: { value } });
const preview = () => screen.getByRole('button', { name: copy.en.action });
const status = () => screen.getByRole('status');

function expectRow(label: string, amount: string) {
	expect(screen.getByText(amount, { selector: 'dd' }).previousElementSibling).toHaveTextContent(label);
}

function expectBlocked(message: string) {
	expect(status()).toHaveTextContent(message);
	expect(screen.queryByText(session.register)).toBeNull();
	expect(screen.queryByText(/UTC/)).toBeNull();
	expect(screen.queryByText(/USD/)).toBeNull();
	expect(screen.queryByRole('textbox')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('omnichannel drawer reconciliation (#1986)', () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it('nets returns by channel and excludes both card and prepaid funds from the local preview', async () => {
		const network = vi.spyOn(globalThis, 'fetch');
		const { onPreview } = openDrawer();
		expectRow(copy.en.opening, 'USD 100.00');
		expectRow(copy.en.pos, 'USD 27.75');
		expectRow(copy.en.online, '-USD 0.75');
		expectRow(copy.en.movements, '-USD 3.00');
		expectRow(copy.en.nonCash, 'USD 41.25');
		expectRow(copy.en.expected, 'USD 124.00');

		await enter('165.25');
		expect(status()).toHaveTextContent('Cash difference (USD 41.25)');
		expect(preview()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();

		await enter('124.00');
		expect(status()).toHaveTextContent(copy.en.balanced);
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('The session remains open. No entries were posted.');
		expect(preview()).toBeDisabled();
		await fireEvent.click(preview());
		expect(onPreview.mock.calls).toStrictEqual([[{
			sessionId: 'shift-7', revision: 'r1', currency: 'USD', minorDigits: 2,
			expectedMinor: 12400n, countedMinor: 12400n
		}]]);
		expect(network).not.toHaveBeenCalled();
	});

	it('discards a balanced draft on close even when the next shift opens with the same cash', async () => {
		const { rerender, onPreview } = openDrawer();
		await enter('124.00');
		expect(preview()).toBeEnabled();
		await rerender({ session: { ...session, state: 'closed' } });
		expectBlocked(copy.en.closed);

		const next: SessionSnapshot = {
			...session, sessionId: 'shift-8', openedAt: '2026-12-28T17:00:00Z',
			openingMinor: '12400', paidInMinor: '0', paidOutMinor: '0', payments: [],
			offlineQueue: { ...queue, sessionId: 'shift-8' }
		};
		await rerender({ session: next });
		expect(count()).toHaveValue('');
		expect(preview()).toBeDisabled();
		await enter('123.99');
		expect(status()).toHaveTextContent('Cash difference (-USD 0.01)');
		expect(preview()).toBeDisabled();
		await enter('124.01');
		expect(status()).toHaveTextContent('Cash difference (USD 0.01)');
		expect(preview()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();

		await enter('124.00');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			sessionId: 'shift-8', revision: 'r1', currency: 'USD', minorDigits: 2,
			expectedMinor: 12400n, countedMinor: 12400n
		});
	});

	it('nets split tenders separately and rejects a reused refund ID even at an exact count', async () => {
		const { rerender, onPreview } = openDrawer();
		const split: SessionSnapshot = {
			...session, revision: 'r2', offlineQueue: { ...queue, revision: 'r2' },
			payments: [
				{ id: 'cash', channel: 'pos', tender: 'cash', kind: 'sale', amountMinor: '3001' },
				{ id: 'card', channel: 'pos', tender: 'nonCash', kind: 'sale', amountMinor: '6999' },
				{ id: 'cash-return', channel: 'pos', tender: 'cash', kind: 'refund', amountMinor: '301' },
				{ id: 'card-return', channel: 'pos', tender: 'nonCash', kind: 'refund', amountMinor: '699' }
			]
		};
		await rerender({ session: split });
		expectRow(copy.en.pos, 'USD 27.00');
		expectRow(copy.en.nonCash, 'USD 63.00');
		expectRow(copy.en.expected, 'USD 124.00');
		await enter('124');
		expect(preview()).toBeEnabled();

		const duplicate = split.payments.map((payment) =>
			payment.id === 'card-return' ? { ...payment, id: 'cash-return' } : payment
		);
		await rerender({
			session: { ...split, payments: duplicate, revision: 'r3', offlineQueue: { ...queue, revision: 'r3' } }
		});
		expectBlocked(copy.en.invalid);
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('withdraws the refund-inclusive preview when reconciliation access is revoked', async () => {
		const { rerender, onPreview } = openDrawer();
		await enter('124');
		expect(preview()).toBeEnabled();
		await rerender({ context: { ...context, canReconcile: false } });
		expectBlocked(copy.en.unavailable);
		await rerender({ context });
		expect(count()).toHaveValue('');
		expect(preview()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('requires a fresh count after offline sales and refunds sync to a new revision', async () => {
		const { rerender, onPreview } = openDrawer();
		await enter('124');
		expect(preview()).toBeEnabled();

		const pending = { ...queue, revision: 'r2', outstanding: 2 };
		await rerender({ session: { ...session, revision: 'r2', offlineQueue: pending } });
		expectBlocked('Offline orders awaiting confirmation (2)');

		const synced: SessionSnapshot = {
			...session,
			revision: 'r3',
			offlineQueue: { ...queue, revision: 'r3' },
			payments: [
				...payments,
				{ id: 'late-sale', channel: 'pos', tender: 'cash', kind: 'sale', amountMinor: '301' },
				{ id: 'late-return', channel: 'online', tender: 'cash', kind: 'refund', amountMinor: '300' }
			]
		};
		await rerender({ session: { ...synced, offlineQueue: { ...pending, outstanding: 0 } } });
		expectBlocked(copy.en.unknownQueue);

		await rerender({ session: synced });
		expect(count()).toHaveValue('');
		expect(preview()).toBeDisabled();
		expectRow(copy.en.pos, 'USD 30.76');
		expectRow(copy.en.online, '-USD 3.75');
		expectRow(copy.en.expected, 'USD 124.01');
		await enter('124.00');
		expect(status()).toHaveTextContent('Cash difference (-USD 0.01)');
		expect(preview()).toBeDisabled();
		await enter('124.01');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			sessionId: 'shift-7', revision: 'r3', currency: 'USD', minorDigits: 2,
			expectedMinor: 12401n, countedMinor: 12401n
		});

		await rerender({ session: { ...synced, state: 'closed' } });
		expectBlocked(copy.en.closed);
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('rejects a payment ID reused across channels and tenders even when cash still balances', async () => {
		const { rerender, onPreview } = openDrawer();
		await enter('124');
		expect(preview()).toBeEnabled();
		const duplicate = payments.map((payment) =>
			payment.id === 'prepaid' ? { ...payment, id: 'counter' } : payment
		);
		await rerender({
			session: { ...session, payments: duplicate, revision: 'r2', offlineQueue: { ...queue, revision: 'r2' } }
		});
		expectBlocked(copy.en.invalid);
		await rerender({
			session: { ...session, revision: 'r3', offlineQueue: { ...queue, revision: 'r3' } }
		});
		expectRow(copy.en.expected, 'USD 124.00');
		expect(count()).toHaveValue('');
		expect(preview()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)(
		'withdraws the receipt when an empty queue belongs to another %s', async (key) => {
			const { rerender, onPreview } = openDrawer();
			await enter('124');
			await fireEvent.click(preview());
			expect(status()).toHaveTextContent('Counted and expected cash both total USD 124.00');
			await rerender({ session: { ...session, offlineQueue: { ...queue, [key]: 'other' } } });
			expectBlocked(copy.en.unavailable);
			await rerender({ session });
			expect(status()).toHaveTextContent(copy.en.empty);
			expect(count()).toHaveValue('');
			expect(preview()).toBeDisabled();
			expect(onPreview).toHaveBeenCalledTimes(1);
		}
	);
});
