import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { SvelteSet } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import FiscalPeriods from './FiscalPeriods.svelte';
import type { FiscalPeriod, FxSnapshot } from './validator';

const companyId = 'company-a';
const membership = { companyId, actorId: 'reviewer', revoked: false };
const period: FiscalPeriod = {
	companyId, id: 'FY24-Q1', start: '2024-01-01', end: '2024-03-31', state: 'open'
};
const fx: FxSnapshot = {
	companyId, baseCurrency: 'USD', requiredCurrencies: ['EUR', 'CNY'],
	asOf: '2024-03-31T23:59:59Z', maxAgeMs: 3_600_000,
	rates: [
		{ currency: 'EUR', rate: '1.0800', quotedAt: '2024-03-31T23:00:00Z' },
		{ currency: 'CNY', rate: '0.14', quotedAt: '2024-03-31T23:50:00Z' }
	]
};
const props = { enabled: true, activeCompanyId: companyId, actorId: membership.actorId, membership, period, fx };
const closed = { ...period, state: 'closed' } as const;
const fetchSpy = vi.fn();

function expectUnavailable() {
	const region = screen.getByRole('region');
	expect(screen.getByRole('status')).toHaveTextContent(/^Fiscal period unavailable\.$/);
	expect(region.innerHTML).not.toMatch(/company-|FY24|2024-|reviewer|EUR|USD|CNY|1\.0800|Audit history|accrual|Draft/);
	expect(region.querySelector('time, input, button, ul, ol')).toBeNull();
}

async function createHistoryAndDraft() {
	await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Correct accrual' } });
	await fireEvent.click(screen.getByRole('button', { name: 'Reopen period' }));
	await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
	await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
	expect(screen.getByRole('list', { name: 'Audit history' })).toHaveTextContent('Correct accrual');
	await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Draft' } });
	expect(screen.getByRole('button')).toBeEnabled();
}

function expectFreshClosedPeriod() {
	expect(screen.getByRole('textbox')).toHaveValue('');
	expect(screen.getByRole('button', { name: 'Reopen period' })).toBeDisabled();
	expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
}

beforeEach(() => {
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
	fetchSpy.mockClear();
});

describe('FiscalPeriods', () => {
	it('defaults off and hides period, actor, quotes and actions', () => {
		const { container } = render(FiscalPeriods, { ...props, enabled: undefined, canReopen: true });
		expect(screen.getByRole('status')).toHaveTextContent('Fiscal periods are disabled.');
		expect(container).not.toHaveTextContent(/FY24|reviewer|EUR|CNY/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('shows only an opaque status when enabled without company context', () => {
		render(FiscalPeriods, { enabled: true, actorId: 'reviewer', period: closed, canReopen: true, fx });
		expectUnavailable();
	});

	it.each([
		{ cause: 'missing company', patch: { activeCompanyId: undefined } },
		{ cause: 'blank company', patch: { activeCompanyId: ' ' } },
		{ cause: 'missing membership', patch: { membership: undefined } },
		{ cause: 'foreign membership', patch: { membership: { ...membership, companyId: 'company-b' } } },
		{ cause: 'stale actor membership', patch: { actorId: 'other' } },
		{ cause: 'blank actor', patch: { actorId: '' } },
		{ cause: 'invisible actor', patch: { actorId: '\u200b', membership: { ...membership, actorId: '\u200b' } } },
		{ cause: 'revocation', patch: { membership: { ...membership, revoked: true } } },
		{ cause: 'unscoped period', patch: { period: { ...closed, companyId: '' } } },
		{ cause: 'foreign quotes', patch: { fx: { ...fx, companyId: 'company-b', maxAgeMs: 0 } } }
	])('hides details and discards history and drafts on $cause', async ({ patch }) => {
		const initial = { ...props, period: closed, canReopen: true };
		const view = render(FiscalPeriods, initial);
		await createHistoryAndDraft();
		await view.rerender(patch);
		expectUnavailable();
		await view.rerender(initial);
		expectFreshClosedPeriod();
	});

	it('keeps revocation opaque even when period and quote data are invalid', async () => {
		const view = render(FiscalPeriods, { ...props, membership: { ...membership, revoked: true } });
		expectUnavailable();
		const status = screen.getByRole('region').textContent;
		await view.rerender({ period: { ...period, end: 'invalid' }, fx: { ...fx, maxAgeMs: 0 } });
		expectUnavailable();
		expect(screen.getByRole('region').textContent).toBe(status);
	});

	it('validates transitions against the current membership after a same-actor refresh', async () => {
		const revoked = new SvelteSet<string>();
		const previous = { ...membership, get revoked() { return revoked.has('previous'); } };
		const current = { ...membership, get revoked() { return revoked.has('current'); } };
		const view = render(FiscalPeriods, { ...props, membership: previous });
		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		await view.rerender({ membership: current });
		revoked.add('previous');
		await tick();
		const close = screen.getByRole('button', { name: 'Close period' });
		expect(close).toBeEnabled();
		await fireEvent.click(close);
		expect(screen.getByRole('status')).toHaveTextContent('Closed');
		revoked.add('current');
		await tick();
		expectUnavailable();
	});

	it.each(['membership', 'replacement membership', 'period', 'fx'] as const)(
		'hides history and the draft when a click detects lost access after an in-place %s change',
		async (source) => {
			const current = {
				...props, membership: { ...membership }, period: { ...closed }, fx: { ...fx }, canReopen: true
			};
			const component = mount(FiscalPeriods, { target: document.body, props: current });
			try {
				await tick();
				await createHistoryAndDraft();
				if (source === 'membership') current.membership.revoked = true;
				else if (source === 'replacement membership') current.membership = { ...membership, revoked: true };
				else current[source].companyId = 'company-b';
				await fireEvent.click(screen.getByRole('button', { name: 'Reopen period' }));
				expectUnavailable();
			} finally {
				await unmount(component);
			}
		}
	);

	it('uses the current reopening permission after a successful close', async () => {
		const current = { ...props, canReopen: true };
		const component = mount(FiscalPeriods, { target: document.body, props: current });
		try {
			await tick();
			await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
			current.canReopen = false;
			await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
			expect(screen.getByRole('status')).toHaveTextContent('You do not have permission');
			expect(screen.getByRole('button', { name: 'Reopen period' })).toBeDisabled();
			expect(screen.queryByRole('textbox')).toBeNull();
		} finally {
			await unmount(component);
		}
	});

	it('rejects a reopen when permission was withdrawn since the draft was entered', async () => {
		const current = { ...props, period: closed, canReopen: true };
		const component = mount(FiscalPeriods, { target: document.body, props: current });
		try {
			await tick();
			await createHistoryAndDraft();
			current.canReopen = false;
			await fireEvent.click(screen.getByRole('button', { name: 'Reopen period' }));
			expect(screen.getByRole('status')).toHaveTextContent('Closed');
			expect(screen.getByRole('status')).toHaveTextContent('You do not have permission');
			expect(screen.getByRole('button', { name: 'Reopen period' })).toBeDisabled();
			expect(screen.queryByRole('textbox')).toBeNull();
			const history = screen.getByRole('list', { name: 'Audit history' });
			expect(within(history).getAllByRole('listitem')).toHaveLength(3);
			expect(history).not.toHaveTextContent('Draft');
		} finally {
			await unmount(component);
		}
	});

	it.each([
		{ patch: { id: 'FY24-Q1B' }, action: 'Start closing' },
		{ patch: { start: '2024-01-02' }, action: 'Start closing' },
		{ patch: { end: '2024-03-30' }, action: 'Start closing' },
		{ patch: { state: 'closing' }, action: 'Close period' },
		{ patch: { end: '2024-02-31' }, action: null }
	] as const)('rejects a stale close after an in-place period change %o', async ({ patch, action }) => {
		const model = { ...period };
		const component = mount(FiscalPeriods, { target: document.body, props: { ...props, period: model } });
		try {
			await tick();
			await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
			expect(screen.getByRole('list', { name: 'Audit history' })).toHaveTextContent('Open → Closing');
			Object.assign(model, patch);
			await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
			expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
			if (action) {
				expect(screen.getByRole('button', { name: action })).toBeEnabled();
				expect(screen.getByText(model.id)).toBeInTheDocument();
			} else {
				expect(screen.getByRole('status')).toHaveTextContent('Please check the period');
				expect(screen.queryByRole('button')).toBeNull();
			}
		} finally {
			await unmount(component);
		}
	});

	it('withholds data during a company switch until both period and quotes match', async () => {
		const view = render(FiscalPeriods, props);
		await fireEvent.click(screen.getByRole('button'));
		await view.rerender({
			activeCompanyId: 'company-b', membership: { ...membership, companyId: 'company-b' }
		});
		expectUnavailable();
		await view.rerender({ period: { ...period, companyId: 'company-b' } });
		expectUnavailable();
		await view.rerender({ fx: { ...fx, companyId: 'company-b', baseCurrency: 'GBP' } });
		expect(screen.getByText('1 EUR = 1.0800 GBP')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start closing' })).toBeEnabled();
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
	});

	it('clears a draft and history across authorized companies sharing a period ID and actor', async () => {
		const initial = { ...props, period: closed, canReopen: true };
		const view = render(FiscalPeriods, initial);
		await createHistoryAndDraft();
		await view.rerender({
			activeCompanyId: 'company-b', membership: { ...membership, companyId: 'company-b' },
			period: { ...closed, companyId: 'company-b' },
			fx: { ...fx, companyId: 'company-b', baseCurrency: 'GBP' }
		});
		expectFreshClosedPeriod();
		expect(screen.getByText('1 EUR = 1.0800 GBP')).toBeInTheDocument();
		expect(screen.getByRole('region')).not.toHaveTextContent(/USD|accrual|reviewer/);
		await view.rerender(initial);
		expectFreshClosedPeriod();
	});

	it('keeps malformed dates out of the formatter and disables the workflow', () => {
		render(FiscalPeriods, { ...props, period: { ...period, end: '2024-02-31' } });
		expect(screen.getByRole('status')).toHaveTextContent('Please check the period');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps the validated closed state when a later read would offer closing again', async () => {
		let reads = 0;
		const model = { ...period, get state(): FiscalPeriod['state'] { return reads++ === 0 ? 'closed' : 'open'; } };
		const component = mount(FiscalPeriods, { target: document.body, props: { ...props, period: model } });
		try {
			await tick();
			expect(screen.getByRole('status')).toHaveTextContent('Closed');
			expect(screen.getByRole('button', { name: 'Reopen period' })).toBeDisabled();
		} finally {
			await unmount(component);
		}
	});

	it('renders inherited period dates and keeps the company scope when closing', async () => {
		const model = Object.create(period) as FiscalPeriod;
		render(FiscalPeriods, { ...props, period: model });
		expect(screen.getByText('Mar 31, 2024')).toHaveAttribute('datetime', period.end);
		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
		expect(screen.getByRole('status')).toHaveTextContent('Closed');
	});

	it('consumes only one transition per double-click or synchronous repeat', async () => {
		render(FiscalPeriods, props);
		const start = screen.getByRole('button', { name: 'Start closing' });
		start.click();
		start.click();
		await tick();
		const close = screen.getByRole('button', { name: 'Close period' });
		await fireEvent.click(close, { detail: 2 });
		expect(screen.getByRole('status')).toHaveTextContent('Closing');
		const history = screen.getByRole('list', { name: 'Audit history' });
		expect(within(history).getAllByRole('listitem')).toHaveLength(1);
		await fireEvent.click(close, { detail: 1 });
		expect(screen.getByRole('status')).toHaveTextContent('Closed');
		expect(within(history).getAllByRole('listitem')).toHaveLength(2);
	});

	it('requires a fresh Enter press to finish closing after starting it', async () => {
		render(FiscalPeriods, props);
		const button = screen.getByRole('button', { name: 'Start closing' });
		button.focus();
		async function pressEnter(repeat: boolean) {
			const event = new KeyboardEvent('keydown', { key: 'Enter', repeat, bubbles: true, cancelable: true });
			// Synthetic keydowns need the browser's default button activation supplied explicitly.
			if (button.dispatchEvent(event)) button.click();
			await tick();
		}

		await pressEnter(false);
		expect(screen.getByRole('button', { name: 'Close period' })).toHaveFocus();
		await pressEnter(true);
		expect(screen.getByRole('status')).toHaveTextContent('Closing');
		const history = screen.getByRole('list', { name: 'Audit history' });
		expect(within(history).getAllByRole('listitem')).toHaveLength(1);
		await pressEnter(false);
		expect(screen.getByRole('status')).toHaveTextContent('Closed');
		expect(within(history).getAllByRole('listitem')).toHaveLength(2);
	});

	it('announces each change and records a reason only on authorized reopening', async () => {
		render(FiscalPeriods, { ...props, canReopen: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Open');
		expect(screen.getByText('1 EUR = 1.0800 USD')).toBeInTheDocument();
		expect(screen.getByText('1 CNY = 0.14 USD')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		expect(status).toHaveTextContent('Closing');
		await fireEvent.click(screen.getByRole('button', { name: 'Close period' }));
		expect(status).toHaveTextContent('Closed');
		expect(status).toHaveTextContent('Please enter a reason');
		const reason = screen.getByRole('textbox', { name: 'Reason for reopening' });
		const reopen = screen.getByRole('button', { name: 'Reopen period' });
		await fireEvent.input(reason, { target: { value: '   ' } });
		expect(reopen).toBeDisabled();
		await fireEvent.click(reopen);
		expect(status).toHaveTextContent('Closed');
		await fireEvent.input(reason, { target: { value: '  Correct accrual  ' } });
		expect(reopen).toBeEnabled();
		await fireEvent.click(reopen);
		expect(status).toHaveTextContent('Open');
		expect(screen.queryByRole('textbox')).toBeNull();

		const history = screen.getByRole('list', { name: 'Audit history' });
		const entries = within(history).getAllByRole('listitem');
		expect(entries).toHaveLength(3);
		expect(entries[2]).toHaveTextContent('Closed → Open');
		expect(entries[2]).toHaveTextContent('reviewer');
		expect(entries[2]).toHaveTextContent('UTC');
		expect(within(entries[2]).getByText('Correct accrual').textContent).toBe('Correct accrual');
		expect(period.state).toBe('open');
	});

	it('keeps the draft when unrelated permissions refresh the reopening prop', async () => {
		const permissions = new SvelteSet(['reopen']);
		const component = mount(FiscalPeriods, {
			target: document.body,
			props: {
				...props, period: closed,
				get canReopen() { return [...permissions].includes('reopen'); }
			}
		});
		try {
			await tick();
			await createHistoryAndDraft();
			permissions.add('report');
			await tick();
			expect(screen.getByRole('textbox')).toHaveValue('Draft');
			expect(screen.getByRole('button', { name: 'Reopen period' })).toBeEnabled();
			expect(screen.getByRole('list', { name: 'Audit history' })).toHaveTextContent('Correct accrual');
			permissions.delete('reopen');
			await tick();
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.getByRole('button')).toBeDisabled();
		} finally {
			await unmount(component);
		}
	});

	it('requires explicit permission and forgets the draft when permission is revoked', async () => {
		const view = render(FiscalPeriods, { ...props, period: closed });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('You do not have permission');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender({ canReopen: true });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Draft' } });
		await view.rerender({ canReopen: false });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByRole('button')).toBeDisabled();
		await view.rerender({ canReopen: true });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
	});

	it('blocks closing until every required quote is valid and current', async () => {
		const view = render(FiscalPeriods, props);
		await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
		const status = screen.getByRole('status');
		const close = screen.getByRole('button', { name: 'Close period' });
		await view.rerender({ fx: { ...fx, maxAgeMs: 1 } });
		expect(status).toHaveTextContent('EUR · The exchange rate exceeds the age limit.');
		expect(close).toBeDisabled();
		await view.rerender({ fx: { ...fx, rates: [fx.rates[0], { ...fx.rates[1], rate: 0 }] } });
		expect(status).toHaveTextContent('CNY · Please provide a positive decimal exchange rate.');
		expect(close).toBeDisabled();
		await view.rerender({ fx });
		expect(status).toHaveTextContent('Exchange rate checks passed.');
		expect(close).toBeEnabled();
		await fireEvent.click(close);
		expect(status).toHaveTextContent('Closed');
	});

	it('hides quotes if the FX company changes before reading the rates', async () => {
		let reads = 0;
		const source = { ...fx, get companyId() { return reads++ === 0 ? companyId : 'company-b'; } };
		const component = mount(FiscalPeriods, { target: document.body, props: { ...props, fx: source } });
		try {
			await tick();
			expectUnavailable();
		} finally {
			await unmount(component);
		}
	});

	it('uses the same quote for close eligibility, feedback and the displayed rate', async () => {
		let reads = 0;
		const euro = { ...fx.rates[0], get rate() { return reads++ === 0 ? '0' : '1.0800'; } };
		const component = mount(FiscalPeriods, {
			target: document.body,
			props: { ...props, period: { ...period, state: 'closing' }, fx: { ...fx, rates: [euro, fx.rates[1]] } }
		});
		try {
			await tick();
			expect(screen.getByRole('button', { name: 'Close period' })).toBeDisabled();
			expect(screen.getByRole('status')).toHaveTextContent('EUR · Please provide a positive decimal exchange rate.');
			expect(screen.getByRole('status')).not.toHaveTextContent('Exchange rate checks passed.');
			expect(screen.getByText('1 EUR = 0 USD')).toBeInTheDocument();
		} finally {
			await unmount(component);
		}
	});

	it.each([
		{ before: 1.08, after: 0 },
		{ before: 0, after: 1.08 }
	])('refreshes close eligibility when a quote changes in place from $before to $after', async ({ before, after }) => {
		const euro = { ...fx.rates[0], rate: before };
		const component = mount(FiscalPeriods, {
			target: document.body,
			props: { ...props, fx: { ...fx, rates: [euro, fx.rates[1]] } }
		});
		try {
			await tick();
			expect(screen.getByText(`1 EUR = ${before} USD`)).toBeInTheDocument();
			euro.rate = after;
			await fireEvent.click(screen.getByRole('button', { name: 'Start closing' }));
			expect(screen.getByText(`1 EUR = ${after} USD`)).toBeInTheDocument();
			const close = screen.getByRole('button', { name: 'Close period' });
			const status = screen.getByRole('status');
			if (after === 0) {
				expect(status).toHaveTextContent('EUR · Please provide a positive decimal exchange rate.');
				expect(close).toBeDisabled();
			} else {
				expect(status).toHaveTextContent('Exchange rate checks passed.');
				expect(close).toBeEnabled();
			}
			expect(screen.getByRole('list', { name: 'Audit history' })).toHaveTextContent('Open → Closing');
		} finally {
			await unmount(component);
		}
	});

	it('rechecks the live quote before recording a close', async () => {
		const euro = { ...fx.rates[0] };
		const component = mount(FiscalPeriods, {
			target: document.body,
			props: { ...props, period: { ...period, state: 'closing' }, fx: { ...fx, rates: [euro, fx.rates[1]] } }
		});
		try {
			await tick();
			const close = screen.getByRole('button', { name: 'Close period' });
			expect(close).toBeEnabled();
			euro.rate = 0;
			await fireEvent.click(close);
			const status = screen.getByRole('status');
			expect(status).toHaveTextContent('Closing');
			expect(status).toHaveTextContent('EUR · Please provide a positive decimal exchange rate.');
			expect(status).not.toHaveTextContent('Exchange rate checks passed.');
			expect(screen.getByText('1 EUR = 0 USD')).toBeInTheDocument();
			expect(close).toBeDisabled();
			expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
		} finally {
			await unmount(component);
		}
	});

	it('rejects non-scalar FX fields without coercing them into quote text', async () => {
		const view = render(FiscalPeriods, { ...props, period: { ...period, state: 'closing' } });
		const close = screen.getByRole('button', { name: 'Close period' });
		const malformed = { toString: null } as unknown as string;
		for (const [patch, message] of [
			[{ baseCurrency: malformed }, 'three uppercase letters'],
			[{ rates: [{ ...fx.rates[0], currency: malformed }] }, 'three uppercase letters'],
			[{ rates: [{ ...fx.rates[0], rate: malformed }] }, 'EUR · Please provide a positive decimal exchange rate.']
		] as const) {
			await view.rerender({ fx: { ...fx, ...patch } });
			expect(close).toBeDisabled();
			expect(screen.getByRole('status')).toHaveTextContent(message);
			expect(screen.queryByRole('listitem')).toBeNull();
		}
		await view.rerender({ fx });
		expect(screen.getByText('1 EUR = 1.0800 USD')).toBeInTheDocument();
		expect(close).toBeEnabled();
	});

	it('switches language and UTC date formatting in place without losing the draft', async () => {
		render(FiscalPeriods, { ...props, period: closed, canReopen: true });
		const status = screen.getByRole('status');
		const region = screen.getByRole('region');
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Mar 31, 2024')).toHaveAttribute('datetime', period.end);

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('已结账');
		expect(status).toHaveTextContent('请您填写');
		const input = screen.getByRole('textbox', { name: '重新开放的原因' });
		await fireEvent.input(input, { target: { value: 'Audit adjustment' } });

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Abgeschlossen');
		const end = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
		expect(screen.getByText(end.format(Date.parse(period.end)))).toHaveAttribute('datetime', period.end);
		expect(screen.getByRole('textbox', { name: 'Grund für die Wiedereröffnung' })).toBe(input);
		expect(input).toHaveValue('Audit adjustment');
		await fireEvent.click(screen.getByRole('button', { name: 'Periode wieder öffnen' }));
		expect(status).toHaveTextContent('Offen');
		expect(screen.getByRole('list', { name: 'Prüfprotokoll' })).toHaveTextContent('Audit adjustment');
	});

	it('resets the preview on authorized actor changes and feature revocation', async () => {
		const view = render(FiscalPeriods, { ...props, period: closed, canReopen: true });
		await createHistoryAndDraft();
		await view.rerender({ actorId: 'other', membership: { ...membership, actorId: 'other' } });
		expectFreshClosedPeriod();
		await createHistoryAndDraft();
		await view.rerender({ enabled: false });
		expect(screen.getByRole('status')).toHaveTextContent('disabled');
		expect(screen.queryByText(period.id)).toBeNull();
		await view.rerender({ enabled: true });
		expectFreshClosedPeriod();
	});
});
