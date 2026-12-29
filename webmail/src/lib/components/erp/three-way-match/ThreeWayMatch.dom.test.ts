import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { flushSync, mount, tick, unmount } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { localeCode, setLocale } from '$lib/i18n';
import ThreeWayMatch from './ThreeWayMatch.svelte';
import { companyId, documents } from './fixture';

const network = vi.fn();
const active = { enabled: true, activeCompanyId: companyId };

function expectTombstone() {
	const section = screen.getByRole('region', { name: 'Three-way match' });
	expect(section).toHaveAttribute('lang', 'en');
	expect(section.firstElementChild).toHaveClass('card');
	expect(screen.getByRole('status')).toHaveTextContent('This information is unavailable.');
	expect(section).toHaveTextContent(/^Three-way match\s*This information is unavailable\.$/);
	expect(section.innerHTML).not.toMatch(/C-17|PO-104|GR-8|B-37|V-31|2026-01-02|EUR/);
	expect(section.querySelector('dl, time, table, button')).toBeNull();
}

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
			props: { activeCompanyId: companyId, match: documents(), onRequestRelease }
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

	it('hides the snapshot until its company is active and resets the request on switching away', async () => {
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, {
			props: { enabled: true, match: documents(), onRequestRelease }
		});
		expectTombstone();
		await rerender({ activeCompanyId: 'C-18' });
		expectTombstone();
		expect(onRequestRelease).not.toHaveBeenCalled();

		await rerender({ activeCompanyId: companyId });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Payment release requested');
		await rerender({ activeCompanyId: 'C-18' });
		expectTombstone();
		await rerender({ activeCompanyId: companyId });
		expect(screen.getByRole('status')).toHaveTextContent('All lines match');
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ match: null });
		expectTombstone();
		expect(onRequestRelease).toHaveBeenCalledTimes(1);
	});

	it('replaces revoked data with the same opaque tombstone even when stale fields remain', async () => {
		const match = documents();
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, { props: { ...active, match, onRequestRelease } });
		const request = screen.getByRole('button');
		expect(request).toBeEnabled();
		const revoked = { ...match, revoked: true } as const;
		await rerender({ match: revoked });
		expectTombstone();
		await fireEvent.click(request);
		expect(onRequestRelease).not.toHaveBeenCalled();

		await rerender({ match });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ match: { revoked: true } });
		expectTombstone();
		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Diese Informationen sind nicht verfügbar.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('此信息不可用。');
		await rerender({ match });
		expect(screen.getByRole('button')).toBeEnabled();
		expect(onRequestRelease).toHaveBeenCalledTimes(1);
	});

	it('clears the request when the same capability returns or its callback changes', async () => {
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, {
			props: { ...active, match: documents(), onRequestRelease }
		});
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Payment release requested');
		await rerender({ onRequestRelease: undefined });
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
		expect(status).toHaveTextContent('All lines match');
		await rerender({ onRequestRelease });
		expect(screen.getByRole('button')).toBeEnabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onRequestRelease).toHaveBeenCalledTimes(2);

		const replacement = vi.fn();
		await rerender({ onRequestRelease: replacement });
		expect(status).toHaveTextContent('All lines match');
		await fireEvent.click(screen.getByRole('button'));
		expect(replacement).toHaveBeenCalledWith('B-37');
		expect(onRequestRelease).toHaveBeenCalledTimes(2);
	});

	it('keeps the request locked when host updates return the same snapshot and callback', async () => {
		const onRequestRelease = vi.fn();
		const host = { match: documents(), onRequestRelease };
		const state = new SvelteMap([['current', host]]);
		const component = mount(ThreeWayMatch, {
			target: document.body,
			props: {
				...active,
				get match() { return state.get('current')?.match ?? null; },
				get onRequestRelease() { return state.get('current')?.onRequestRelease; }
			}
		});
		try {
			flushSync();
			const request = screen.getByRole('button');
			onRequestRelease.mockImplementationOnce(() => {
				state.set('current', { ...host });
				flushSync();
			});
			await fireEvent.click(request);
			expect(screen.getByRole('status')).toHaveTextContent('Payment release requested');
			state.set('current', { ...host });
			await tick();
			expect(screen.getByRole('button')).toBe(request);
			expect(request).toBeDisabled();
			await fireEvent.click(request);
			expect(onRequestRelease.mock.calls).toEqual([['B-37']]);
		} finally {
			await unmount(component);
		}
	});

	it('does not confirm an earlier request after its callback is withdrawn and restored during handoff', async () => {
		const onRequestRelease = vi.fn();
		const actions = new SvelteMap([['release', onRequestRelease]]);
		const component = mount(ThreeWayMatch, {
			target: document.body,
			props: { ...active, match: documents(), get onRequestRelease() { return actions.get('release'); } }
		});
		try {
			flushSync();
			onRequestRelease.mockImplementationOnce(() => {
				actions.delete('release');
				flushSync();
				actions.set('release', onRequestRelease);
				flushSync();
			});
			await fireEvent.click(screen.getByRole('button'));
			expect(onRequestRelease.mock.calls).toEqual([['B-37']]);
			expect(screen.getByRole('status')).toHaveTextContent('All lines match');
			expect(screen.getByRole('button')).toBeEnabled();
		} finally {
			await unmount(component);
		}
	});

	it('keeps a throwing release callback unconfirmed and prevents replay until reassessment', async () => {
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, {
			props: { ...active, match: documents(), onRequestRelease }
		});
		const request = screen.getByRole('button');
		const status = screen.getByRole('status');
		onRequestRelease.mockImplementationOnce(() => {
			request.click();
			throw new Error('Host handoff failed');
		});
		await fireEvent.click(request);
		expect(status).toHaveTextContent(/^Payment release request unconfirmed\. Check the bill status before trying again\.$/);
		expect(request).toBeDisabled();
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Antrag auf Zahlungsfreigabe unbestätigt');
		expect(request).toBeDisabled();
		await fireEvent.click(request);
		expect(onRequestRelease.mock.calls).toEqual([['B-37']]);

		setLocale('en');
		await rerender({ match: { revoked: true } });
		expectTombstone();
		await rerender({ match: documents() });
		expect(screen.getByRole('button')).toBeEnabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Payment release requested');
		expect(onRequestRelease.mock.calls).toEqual([['B-37'], ['B-37']]);
	});

	it.each([
		['company switch', 'capture'],
		['disable', 'capture'],
		['revocation', 'capture'],
		['company switch', 'handoff'],
		['disable', 'handoff'],
		['company switch', 'throw'],
		['callback withdrawal', 'capture'],
		['callback replacement', 'capture'],
		['callback replacement', 'handoff'],
		['callback replacement', 'throw']
	])('detects a host %s during %s without a render', async (change, timing) => {
		const match = documents();
		let changed = false;
		const onRequestRelease = vi.fn();
		const replacement = vi.fn();
		const component = mount(ThreeWayMatch, {
			target: document.body,
			props: {
				get enabled() { return !(changed && change === 'disable'); },
				get activeCompanyId() { return changed && change === 'company switch' ? 'C-18' : companyId; },
				get match() { return changed && change === 'revocation' ? { revoked: true } as const : match; },
				get onRequestRelease() {
					if (changed && change === 'callback withdrawal') return undefined;
					return changed && change === 'callback replacement' ? replacement : onRequestRelease;
				}
			}
		});
		try {
			flushSync();
			const request = screen.getByRole('button');
			expect(request).toBeEnabled();
			if (timing === 'capture') {
				request.addEventListener('click', () => { changed = true; }, { capture: true, once: true });
			} else {
				onRequestRelease.mockImplementationOnce(() => {
					changed = true;
					if (timing === 'throw') throw new Error('Host handoff failed');
				});
			}
			await fireEvent.click(request);
			expect(onRequestRelease.mock.calls).toEqual(timing === 'capture' ? [] : [['B-37']]);
			expect(replacement).not.toHaveBeenCalled();
			if (change === 'disable') expect(screen.queryByRole('region')).not.toBeInTheDocument();
			else if (change === 'callback withdrawal') {
				expect(screen.getByRole('status')).toHaveTextContent('All lines match');
				expect(screen.queryByRole('button')).not.toBeInTheDocument();
			} else if (change === 'callback replacement') {
				expect(request).not.toBeInTheDocument();
				expect(screen.getByRole('status')).toHaveTextContent('All lines match');
				const next = screen.getByRole('button');
				expect(next).toBeEnabled();
				await fireEvent.click(next);
				expect(replacement.mock.calls).toEqual([['B-37']]);
				expect(next).toBeDisabled();
			} else expectTombstone();
		} finally {
			await unmount(component);
		}
	});

	it.each(['deferred', 'synchronous', 'blocked then matched'])('does not redirect a click during a %s bill replacement', async timing => {
		const onRequestRelease = vi.fn();
		const snapshots = new SvelteMap([['current', documents()]]);
		const next = documents();
		next.vendorBill.id = 'B-38';
		const component = mount(ThreeWayMatch, {
			target: document.body,
			props: { ...active, get match() { return snapshots.get('current') ?? null; }, onRequestRelease }
		});
		try {
			flushSync();
			const request = screen.getByRole('button');
			expect(screen.getByRole('region', { name: 'Three-way match' })).toHaveTextContent('B-37');
			request.addEventListener('click', () => {
				if (timing === 'blocked then matched') {
					const partial = documents();
					partial.receipt.lines[0].quantity = 11;
					partial.vendorBill.lines[0].quantity = 11;
					snapshots.set('current', partial);
					flushSync();
					expect(screen.getByRole('status')).toHaveTextContent('reconcile');
					expect(request).toBeDisabled();
				}
				snapshots.set('current', next);
				if (timing !== 'deferred') flushSync();
			}, { capture: true, once: true });
			request.click();
			await tick();
			expect(onRequestRelease).not.toHaveBeenCalled();
			expect(screen.getByRole('region', { name: 'Three-way match' })).toHaveTextContent('B-38');
			expect(screen.getByRole('status')).toHaveTextContent('All lines match');
			await fireEvent.click(screen.getByRole('button'));
			expect(onRequestRelease.mock.calls).toEqual([['B-38']]);
		} finally {
			await unmount(component);
		}
	});

	it('resets the request on bill replacement and feature reactivation', async () => {
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, {
			props: { ...active, match: documents(), onRequestRelease }
		});
		await fireEvent.click(screen.getByRole('button'));
		const next = documents();
		next.vendorBill.id = 'B-38';
		await rerender({ match: next });
		expect(screen.getByRole('status')).toHaveTextContent('All lines match');
		await fireEvent.click(screen.getByRole('button'));
		expect(onRequestRelease.mock.calls).toEqual([['B-37'], ['B-38']]);
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).not.toBeInTheDocument();
		await rerender({ enabled: true });
		expect(screen.getByRole('button')).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('All lines match');
	});

	it('updates the same live region and gates the request on the latest comparison', async () => {
		const onRequestRelease = vi.fn();
		const invalid = documents();
		invalid.vendorBill.issuedOn = '';
		const { rerender } = render(ThreeWayMatch, {
			props: { ...active, match: invalid, onRequestRelease }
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
			props: { ...active, match: documents(), onRequestRelease: vi.fn() }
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

	it.each([
		['JPY', '9,007,199,254,740,991'],
		['KWD', '9,007,199,254,740.991']
	])('shows exact %s prices and withdraws eligibility if the currency becomes unspecified', async (currency, price) => {
		const match = documents();
		for (const document of [match.purchaseOrder, match.vendorBill]) {
			document.currency = currency;
			document.lines[0].unitPriceMinor = Number.MAX_SAFE_INTEGER;
		}
		const onRequestRelease = vi.fn();
		const { rerender } = render(ThreeWayMatch, { props: { ...active, match, onRequestRelease } });
		expect(screen.getAllByText(`${currency} ${price}`)).toHaveLength(2);
		const request = screen.getByRole('button');
		expect(request).toBeEnabled();

		const unspecified = documents();
		unspecified.purchaseOrder.currency = 'XXX';
		unspecified.vendorBill.currency = 'XXX';
		await rerender({ match: unspecified });
		expect(screen.getByRole('status')).toHaveTextContent('Payment blocked');
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(request).toBeDisabled();
		await fireEvent.click(request);
		expect(onRequestRelease).not.toHaveBeenCalled();
	});

	it('switches language, date, price and tolerance in place without resetting the request', async () => {
		const onRequestRelease = vi.fn();
		const { container } = render(ThreeWayMatch, {
			props: { ...active, match: documents(), onRequestRelease }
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
			expect(section.firstElementChild).toHaveClass('card');
			expect(section.firstElementChild).toContainElement(screen.getByRole('table'));
			expect(section.firstElementChild).toContainElement(request);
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
		render(ThreeWayMatch, { props: { ...active, match: documents() } });
		expect(screen.getByRole('status')).toHaveTextContent('eligible');
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
	});
});
