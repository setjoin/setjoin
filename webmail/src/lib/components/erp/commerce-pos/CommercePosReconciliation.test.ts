import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import CommercePosReconciliation from './CommercePosReconciliation.svelte';
import type { ReconciliationPreview, SessionSnapshot } from './reconciliation';

const scope = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'operator-a' };
const context = { ...scope, canReconcile: true };
const queue = { ...scope, sessionId: 'shift-a', revision: 'version-a', outstanding: 0 };
const session: SessionSnapshot = {
	...scope,
	state: 'open',
	register: 'East counter',
	sessionId: queue.sessionId,
	revision: queue.revision,
	openedAt: '2026-12-28T23:45:00Z',
	currency: 'USD',
	minorDigits: 2,
	openingMinor: '10000',
	paidInMinor: '0',
	paidOutMinor: '0',
	payments: [
		{ id: 'sale', channel: 'pos', kind: 'sale', tender: 'cash', amountMinor: '2200' },
		{ id: 'pickup', channel: 'online', kind: 'sale', tender: 'cash', amountMinor: '345' },
		{ id: 'prepaid', channel: 'online', kind: 'sale', tender: 'nonCash', amountMinor: '900' }
	],
	offlineQueue: queue
};

const network = vi.fn();
const onPreview = vi.fn<(value: ReconciliationPreview) => void>();
const props = { enabled: true, context, session, onPreview };
const field = () => screen.getByRole('textbox');
const action = () => screen.getByRole('button');
const enter = (value: string) => fireEvent.input(field(), { target: { value } });

beforeEach(() => {
	network.mockReset();
	onPreview.mockReset();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('CommercePosReconciliation', () => {
	it('renders nothing unless explicitly enabled and forgets drafts when switched off', async () => {
		const { container, rerender } = render(CommercePosReconciliation, {
			props: { context, session, onPreview }
		});
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		await enter('125.45');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		expect(field()).toHaveValue('');
		expect(action()).toBeDisabled();
	});

	it('announces validation and emits one local, identity-free preview for an exact count', async () => {
		render(CommercePosReconciliation, { props });
		const region = screen.getByRole('region', { name: 'Online and POS reconciliation' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveTextContent('23:45 UTC');
		expect(region).toHaveTextContent('USD 125.45');
		expect(region).toHaveTextContent('USD 9.00');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('All orders are synced');
		expect(field()).toHaveAccessibleName('Counted cash (USD)');
		expect(action()).toBeDisabled();
		await enter('1e3');
		expect(field()).toHaveAttribute('aria-invalid', 'true');
		expect(status).toHaveTextContent('Please enter zero');
		await enter('125.44');
		expect(status).toHaveTextContent('-USD 0.01');
		await fireEvent.click(action());
		expect(onPreview).not.toHaveBeenCalled();
		await enter('125.45');
		expect(status).toHaveTextContent('The cash matches');
		await fireEvent.click(action());
		expect(status).toHaveTextContent('The session remains open');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			sessionId: 'shift-a', revision: 'version-a', currency: 'USD', minorDigits: 2,
			expectedMinor: 12545n, countedMinor: 12545n
		});
	});

	it('keeps a completed preview locked on unchanged input until the count is edited', async () => {
		render(CommercePosReconciliation, { props });
		await enter('125.45');
		await fireEvent.click(action());
		await enter('125.45');
		expect(screen.getByRole('status')).toHaveTextContent('The session remains open');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onPreview).toHaveBeenCalledTimes(1);

		await enter('125.44');
		expect(screen.getByRole('status')).toHaveTextContent('-USD 0.01');
		expect(action()).toBeDisabled();
		await enter('125.45');
		expect(action()).toBeEnabled();
		await fireEvent.click(action());
		expect(onPreview).toHaveBeenCalledTimes(2);
	});

	it('blocks reentry and drops a stale receipt if the preview callback edits the draft', async () => {
		render(CommercePosReconciliation, { props });
		await enter('125.45');
		const input = screen.getByRole<HTMLInputElement>('textbox');
		const button = action();
		onPreview.mockImplementationOnce(() => {
			input.value = '125,45';
			input.dispatchEvent(new Event('input', { bubbles: true }));
			button.click();
		});
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(input).toHaveValue('125,45');
		expect(screen.getByRole('status')).toHaveTextContent('The cash matches');
		expect(button).toBeEnabled();
	});

	it('retries a failed local preview with the exact payment after a language switch', async () => {
		const payment = { ...session.payments[0], amountMinor: '9007199254740993' };
		const drawer = { ...session, currency: 'KWD', minorDigits: 3, openingMinor: '0', payments: [payment] };
		onPreview.mockImplementationOnce(() => { throw new Error('local preview detail'); });
		render(CommercePosReconciliation, { props: { ...props, session: drawer } });
		const status = screen.getByRole('status');
		const button = action();
		await enter('9007199254740,992');
		expect(status).toHaveTextContent('-KWD 0.001');
		expect(button).toBeDisabled();
		await enter('9007199254740,993');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('The preview failed. Please try again.');
		expect(status).not.toHaveTextContent(/local preview detail|session remains open/);
		expect(button).toHaveAccessibleName('Retry preview');
		expect(button).toBeEnabled();

		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('预览失败。请您重试。');
		expect(button).toHaveAccessibleName('重新预览');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Die Vorschau ist fehlgeschlagen');
		expect(button).toHaveAccessibleName('Vorschau erneut anzeigen');
		expect(field()).toHaveValue('9007199254740,993');
		expect(onPreview).toHaveBeenCalledTimes(1);
		await fireEvent.click(button);
		expect(status).toHaveTextContent('9.007.199.254.740,993 KWD');
		expect(button).toHaveAccessibleName('Vorschau anzeigen');
		expect(button).toBeDisabled();
		const receipt = {
			sessionId: 'shift-a', revision: 'version-a', currency: 'KWD', minorDigits: 3,
			expectedMinor: 9007199254740993n, countedMinor: 9007199254740993n
		};
		expect(onPreview.mock.calls).toEqual([[receipt], [receipt]]);
	});

	it('clears retry feedback when the cashier edits the count', async () => {
		onPreview.mockImplementationOnce(() => { throw new Error(); });
		render(CommercePosReconciliation, { props });
		await enter('125.45');
		await fireEvent.click(action());
		expect(action()).toHaveAccessibleName('Retry preview');
		await enter('125.44');
		expect(screen.getByRole('status')).toHaveTextContent('-USD 0.01');
		expect(action()).toHaveAccessibleName('Preview reconciliation');
		expect(action()).toBeDisabled();
		await enter('125.45');
		expect(screen.getByRole('status')).toHaveTextContent('The cash matches');
		expect(action()).toBeEnabled();
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('displays an exact large balance and clears the receipt when the revision changes', async () => {
		const large = { ...session, payments: [], openingMinor: '9007199254740993' };
		const { rerender } = render(CommercePosReconciliation, { props: { ...props, session: large } });
		await enter('90071992547409.93');
		await fireEvent.click(action());
		expect(screen.getByRole('status')).toHaveTextContent('USD 90,071,992,547,409.93');
		await rerender({
			session: { ...large, revision: 'version-b', offlineQueue: { ...queue, revision: 'version-b' } }
		});
		expect(field()).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('All orders are synced');
		expect(action()).toBeDisabled();
	});

	it('reformats the same draft, timestamp and live feedback across locales', async () => {
		render(CommercePosReconciliation, { props });
		const status = screen.getByRole('status');
		await enter('125,45');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '线上订单与门店收银对账' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('heading')).toHaveTextContent('线上订单与门店收银对账');
		expect(status).toHaveTextContent('您可以预览对账结果');
		expect(field()).toHaveValue('125,45');
		setLocale('de');
		await tick();
		const region = screen.getByRole('region', { name: 'Abgleich von Onlineshop und Kasse' });
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('125,45 USD');
		expect(region).toHaveTextContent('28.12.2026');
		expect(region).toHaveTextContent('23:45 UTC');
		expect(status).toHaveTextContent('Sie können die Vorschau öffnen');
		expect(field()).toHaveValue('125,45');
		expect(action()).toBeEnabled();
	});

	it.each(['companyId', 'identityId', 'tenantId'] as const)(
		'clears a balanced draft on a direct %s switch even with reused session IDs', async (key) => {
			const { rerender } = render(CommercePosReconciliation, { props });
			await enter('125.45');
			expect(action()).toBeEnabled();
			await rerender({
				context: { ...context, [key]: 'other' },
				session: {
					...session, [key]: 'other', register: 'West counter',
					offlineQueue: { ...queue, [key]: 'other' }
				}
			});
			expect(screen.queryByText('East counter')).toBeNull();
			expect(screen.getByText('West counter')).toBeVisible();
			expect(field()).toHaveValue('');
			expect(action()).toBeDisabled();
		}
	);

	it('hides all metadata and discards drafts on revocation, capability loss or stale scope', async () => {
		const { container, rerender } = render(CommercePosReconciliation, { props });
		for (const denied of [
			{ session: { state: 'revoked' } as const },
			{ context: { ...context, canReconcile: false } },
			{ context: { ...context, companyId: 'company-b' } }
		]) {
			await enter('125.45');
			await rerender(denied);
			expect(screen.getByRole('status')).toHaveTextContent('This session is unavailable.');
			expect(container.innerHTML).not.toMatch(/East counter|125[.,]45|USD|2026|shift-a|company-a/);
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			await rerender({ context, session });
			expect(field()).toHaveValue('');
			expect(action()).toBeDisabled();
		}
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('withdraws the action when offline orders arrive and requires a fresh count after sync', async () => {
		const { rerender } = render(CommercePosReconciliation, { props });
		await enter('125.45');
		await rerender({ session: { ...session, offlineQueue: { ...queue, outstanding: 2 } } });
		expect(screen.getByRole('status')).toHaveTextContent('Offline orders awaiting confirmation (2)');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ session: { ...session, revision: 'version-b' } });
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({
			session: { ...session, revision: 'version-b', offlineQueue: { ...queue, revision: 'version-b' } }
		});
		expect(field()).toHaveValue('');
		expect(action()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();
	});
});
