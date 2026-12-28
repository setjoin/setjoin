import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import ThreeWayMatch from './ThreeWayMatch.svelte';
import { documents } from './fixture';

const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('ThreeWayMatch', () => {
	it('renders nothing by default and removes document details when disabled again', async () => {
		const onRequestRelease = vi.fn();
		const { container, rerender } = render(ThreeWayMatch, {
			props: { match: documents(), onRequestRelease }
		});
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
		await rerender({ enabled: true });
		expect(screen.getByRole('table')).toHaveTextContent('Billed');
		expect(screen.getByText('PO-104')).toBeInTheDocument();
		await rerender({ enabled: false });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(onRequestRelease).not.toHaveBeenCalled();
	});

	it('updates the same live region and gates the request on the latest comparison', async () => {
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, {
			props: { enabled: true, match: null, onRequestRelease }
		});
		const status = screen.getByRole('status');
		const request = screen.getByRole('button', { name: 'Request payment release' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Payment blocked');
		expect(request).toBeDisabled();

		const short = documents();
		short.receipt.lines[0].quantity = 11;
		await rerender({ match: short });
		expect(status).toHaveTextContent('reconcile');
		const row = screen.getByRole('row', { name: /Quantity mismatch/ });
		expect(within(row).getByRole('cell', { name: '11' })).toBeInTheDocument();
		expect(request).toBeDisabled();
		await fireEvent.click(request);

		const high = documents();
		high.vendorBill.lines[0].unitPriceMinor = 10_126;
		await rerender({ match: high });
		expect(status).toHaveTextContent('outside the permitted tolerance');
		expect(request).toBeDisabled();
		await fireEvent.click(request);
		expect(onRequestRelease).not.toHaveBeenCalled();

		const boundary = documents();
		boundary.vendorBill.lines[0].unitPriceMinor = 10_125;
		await rerender({ match: boundary });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('All lines match');
		expect(request).toBeEnabled();
		await fireEvent.click(request);
		expect(status).toHaveTextContent('Payment release requested');
		expect(request).toBeDisabled();
		await fireEvent.click(request);
		expect(onRequestRelease).toHaveBeenCalledTimes(1);
		expect(onRequestRelease).toHaveBeenCalledWith('B-37');

		await rerender({ match: high });
		expect(status).toHaveTextContent('Payment blocked');
		expect(request).toBeDisabled();
	});

	it('withdraws eligibility on an invalid tolerance and hides unrelated documents', async () => {
		const { rerender } = render(ThreeWayMatch, {
			props: { enabled: true, match: documents(), onRequestRelease: vi.fn() }
		});
		const request = screen.getByRole('button');
		expect(request).toBeEnabled();
		await rerender({ match: { ...documents(), toleranceBps: -1 } });
		expect(request).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('basis points');
		const unrelated = documents();
		unrelated.vendorBill.vendorId = 'V-99';
		await rerender({ match: unrelated });
		expect(screen.getByRole('status')).toHaveTextContent('vendor and currency');
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(screen.queryByText('PO-104')).not.toBeInTheDocument();
		expect(request).toBeDisabled();
	});

	it('switches language, date, price and tolerance in place without resetting the request', async () => {
		const onRequestRelease = vi.fn();
		const { container } = render(ThreeWayMatch, {
			props: { enabled: true, match: documents(), onRequestRelease }
		});
		const status = screen.getByRole('status');
		const request = screen.getByRole('button');
		const time = container.querySelector('time');
		expect(time).toHaveAttribute('datetime', '2026-01-02');
		expect(time).toHaveTextContent('Jan 2, 2026');
		expect(screen.getByText(/±1\.25%/)).toBeInTheDocument();
		await fireEvent.click(request);

		for (const [language, heading, action, message] of [
			['zh', '三单匹配', '申请付款放行', '尚未付款'],
			['de', 'Drei-Wege-Abgleich', 'Zahlungsfreigabe beantragen', 'Es wurde keine Zahlung ausgeführt'],
			['en', 'Three-way match', 'Request payment release', 'No payment has been made']
		] as const) {
			setLocale(language);
			await tick();
			const section = screen.getByRole('region', { name: heading });
			expect(section).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
			expect(screen.getByRole('button', { name: action })).toBe(request);
			expect(request).toBeDisabled();
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
			const expected = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(time?.textContent?.trim()).toBe(expected.format(Date.UTC(2026, 0, 2)));
			if (language === 'de') {
				expect(screen.getByText(/±1,25\s*%/)).toBeInTheDocument();
				expect(screen.getByRole('table')).toHaveTextContent(/8,25\s*EUR/);
			}
		}
		expect(onRequestRelease).toHaveBeenCalledTimes(1);
	});

	it('shows a read-only assessment without a host action', () => {
		render(ThreeWayMatch, { props: { enabled: true, match: documents() } });
		expect(screen.getByRole('status')).toHaveTextContent('eligible');
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
	});
});
