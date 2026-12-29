import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import HelpdeskFieldService from './HelpdeskFieldService.svelte';
import source from './HelpdeskFieldService.svelte?raw';
import type { DispatchBoard, DispatchPreview } from './dispatch';

const scopeKey = 'session-a';
const snapshot: DispatchBoard = {
	scopeKey,
	tickets: [{ id: 'T7', subject: 'Inspect pump', dueUtc: '2026-12-29T00:00:00Z' }],
	slots: [{
		id: 'S2', technicianId: 'tech-4', technicianName: 'Lee', busy: false,
		startUtc: '2026-12-29T00:30:00Z', endUtc: '2026-12-29T01:30:00Z'
	}]
};

const expected: DispatchPreview = {
	ticketId: 'T7', slotId: 'S2', technicianId: 'tech-4',
	startUtc: '2026-12-29T00:30:00Z', endUtc: '2026-12-29T01:30:00Z'
};

const select = () => screen.getByRole('button', { name: 'Select ticket T7' });
const visit = () => screen.getByRole('button', { name: /^Preview visit Lee/ });
const status = () => screen.getByRole('status');
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] });
	vi.setSystemTime(Date.parse('2026-12-28T23:59:58Z'));
	setLocale('en');
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

describe('Helpdesk and field service preview', () => {
	it('withdraws the board and stops the clock when the gate receives the string "false"', async () => {
		const { container, rerender } = render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot });
		await fireEvent.click(select());
		await rerender({ enabled: 'false' as unknown as boolean });
		expect(container.textContent).toBe('');
		expect(vi.getTimerCount()).toBe(0);
		await rerender({ enabled: true });
		expect(visit()).toBeDisabled();
	});

	it('defaults off, stops the clock on disable and forgets the selected ticket', async () => {
		const { container, rerender } = render(HelpdeskFieldService, { scopeKey, snapshot });
		expect(container.textContent).toBe('');
		expect(vi.getTimerCount()).toBe(0);
		await rerender({ enabled: true, scopeKey, snapshot });
		await fireEvent.click(select());
		expect(visit()).toBeEnabled();
		await rerender({ enabled: false, snapshot });
		expect(container.textContent).toBe('');
		expect(vi.getTimerCount()).toBe(0);
		await rerender({ enabled: true, scopeKey, snapshot });
		expect(visit()).toBeDisabled();
	});

	it('updates the clock across UTC midnight and announces the breach in place', async () => {
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('Overdue 0');
		expect(screen.getByText('00:00:02')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(2000);
		await tick();
		expect(screen.getByText('Due now')).toBeInTheDocument();
		expect(screen.getByText('00:00:00')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(1000);
		await tick();
		expect(screen.getByText('00:00:01')).toBeInTheDocument();
		expect(live).toHaveTextContent('Overdue 1');
		expect(status()).toBe(live);
	});

	it('uses secondary text for the deadline on the selected surface', async () => {
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot });
		const deadline = screen.getByText('Deadline');
		// Match the component's CSS rules against the DOM before theme variables resolve.
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const usesSecondary = () => Array.from(sheet.cssRules).some((rule) =>
			rule instanceof CSSStyleRule && rule.style.color === 'var(--text-secondary)' &&
			deadline.matches(rule.selectorText)
		);
		expect(usesSecondary()).toBe(false);
		await fireEvent.click(select());
		expect(usesSecondary()).toBe(true);
		expect(deadline).toHaveTextContent('00:00:00 UTC');
		await fireEvent.click(select());
		expect(usesSecondary()).toBe(false);
	});

	it('switches language and UTC dates without remounting or losing the selection', async () => {
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot });
		const tickets = screen.getByRole('region', { name: 'Helpdesk SLA deadlines' });
		const calendar = screen.getByRole('region', { name: 'Field service calendar' });
		expect(tickets).toHaveAttribute('lang', 'en');
		expect(calendar).toHaveAttribute('lang', 'en');
		expect(tickets).toHaveTextContent(/Dec 29, 2026.*00:00:00 UTC/);
		expect(calendar).toHaveTextContent(/00:30:00.*01:30:00 UTC/);
		await fireEvent.click(select());
		setLocale('zh');
		await tick();
		expect(tickets).toHaveAttribute('lang', 'zh');
		expect(calendar).toHaveAccessibleName('现场服务日历');
		expect(tickets).toHaveTextContent(/2026年12月29日.*00:00:00 UTC/);
		expect(status()).toHaveTextContent('请您为此工单选择服务时段 T7');
		setLocale('de');
		await tick();
		expect(calendar).toHaveAttribute('lang', 'de');
		expect(tickets).toHaveAccessibleName('SLA-Fristen im Helpdesk');
		expect(tickets).toHaveTextContent(/29\. Dez.*2026.*00:00:00 UTC/);
		expect(status()).toHaveTextContent('Bitte wählen Sie einen Termin für Ticket T7');
		expect(screen.getByRole('button', { name: /Einsatz ansehen/ })).toBeEnabled();
	});

	it('distinguishes adjacent visits within one second and shows the exact SLA deadline', async () => {
		const first = {
			...snapshot.slots[0], startUtc: '2026-12-29T00:30:00.1Z', endUtc: '2026-12-29T00:30:00.25Z'
		};
		const second = { ...first, id: 'S3', startUtc: first.endUtc, endUtc: '2026-12-29T00:30:00.375Z' };
		const tickets = [{ ...snapshot.tickets[0], dueUtc: '2026-12-29T00:00:00.125Z' }];
		const onPreview = vi.fn();
		render(HelpdeskFieldService, {
			enabled: true, scopeKey, snapshot: { scopeKey, tickets, slots: [first, second] }, onPreview
		});
		expect(screen.getByText('Deadline')).toHaveTextContent('00:00:00.125 UTC');
		await fireEvent.click(select());
		expect(screen.getByRole('button', { name: /Preview visit Lee.*00:30:00\.100.*00:30:00\.250 UTC/ })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: /Preview visit Lee.*00:30:00\.250.*00:30:00\.375 UTC/ }));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			...expected, slotId: second.id, startUtc: second.startUtc, endUtc: second.endUtc
		});
	});

	it('rechecks a slot at click time between clock ticks', async () => {
		const onPreview = vi.fn();
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		await fireEvent.click(select());
		vi.setSystemTime(Date.parse(expected.startUtc) + 1);
		await fireEvent.click(visit());
		expect(onPreview).not.toHaveBeenCalled();
		expect(status()).toHaveTextContent('That slot has started.');
		expect(select()).toBeDisabled();
	});

	it.each([0, 1])('expires a pending preview resolved %i ms after the slot starts', async (delay) => {
		const result = Promise.withResolvers<void>();
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview: () => result.promise });
		await fireEvent.click(select());
		await fireEvent.click(visit());
		expect(status()).toHaveTextContent('Preparing the preview');

		// Move the wall clock without firing the board's interval.
		vi.setSystemTime(Date.parse(expected.startUtc) + delay);
		result.resolve();
		await result.promise;
		await tick();
		expect(status()).toHaveTextContent('That slot has started.');
		expect(screen.getByText('Started')).toBeInTheDocument();
		expect(select()).toHaveAttribute('aria-pressed', 'true');
		expect(select()).toBeDisabled();
		expect(screen.queryByText('Preview')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Clear previews' })).toBeNull();
	});

	it('captures the selected ticket, blocks duplicate clicks and clears local previews', async () => {
		const result = Promise.withResolvers<void>();
		const onPreview = vi.fn(() => result.promise);
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		expect(visit()).toBeDisabled();
		await fireEvent.click(select());
		expect(status()).toHaveTextContent('Please choose a time for ticket T7');
		await fireEvent.click(visit());
		expect(status()).toHaveTextContent('Preparing the preview');
		expect(visit()).toBeDisabled();
		await fireEvent.click(visit());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith(expected);
		result.resolve();
		await result.promise;
		await tick();
		expect(status()).toHaveTextContent('Visit preview ready for ticket T7');
		expect(screen.getAllByText('Preview')).toHaveLength(2);
		expect(screen.queryByText('Scheduled')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear previews' }));
		expect(select()).toHaveAttribute('aria-pressed', 'false');
		expect(visit()).toBeDisabled();
	});

	it('keeps the selection for a retry and hides callback errors', async () => {
		const onPreview = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('opaque failure')).mockResolvedValueOnce(undefined);
		render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		await fireEvent.click(select());
		await fireEvent.click(visit());
		expect(status()).toHaveTextContent('The preview failed. Please try again.');
		expect(status()).not.toHaveTextContent('opaque failure');
		expect(select()).toHaveAttribute('aria-pressed', 'true');
		await fireEvent.click(visit());
		expect(onPreview).toHaveBeenLastCalledWith(expected);
		expect(status()).toHaveTextContent('Visit preview ready for ticket T7');
	});

	it('ignores stale completions even if another snapshot reuses both IDs', async () => {
		const result = Promise.withResolvers<void>();
		const onPreview = () => result.promise;
		const { rerender } = render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot, onPreview });
		await fireEvent.click(select());
		await fireEvent.click(visit());
		await rerender({ scopeKey: 'session-b' });
		expect(screen.queryByText(/Inspect pump/)).toBeNull();
		expect(status()).toHaveTextContent('The schedule is unavailable.');
		const replacement = {
			...snapshot, scopeKey: 'session-b', tickets: [{ ...snapshot.tickets[0], subject: 'Check valve' }]
		};
		await rerender({ snapshot: replacement });
		result.resolve();
		await result.promise;
		await tick();
		expect(screen.queryByText(/Inspect pump/)).toBeNull();
		expect(screen.getByText(/Check valve/)).toBeInTheDocument();
		expect(visit()).toBeDisabled();
		expect(status()).toHaveTextContent('Please select a ticket');
	});

	it('forgets a completed preview on revocation even when the same board returns', async () => {
		const { container, rerender } = render(HelpdeskFieldService, { enabled: true, scopeKey, snapshot });
		await fireEvent.click(select());
		await fireEvent.click(visit());
		expect(status()).toHaveTextContent('Visit preview ready for ticket T7');
		expect(screen.getAllByText('Preview')).toHaveLength(2);

		await rerender({ scopeKey: null });
		expect(status()).toHaveTextContent('The schedule is unavailable.');
		expect(container.innerHTML).not.toMatch(/T7|Inspect pump|Lee|2026-12-29|Preview/);
		expect(vi.getTimerCount()).toBe(0);

		await rerender({ scopeKey });
		expect(status()).toHaveTextContent('Please select a ticket');
		expect(select()).toHaveAttribute('aria-pressed', 'false');
		expect(visit()).toBeDisabled();
		expect(screen.queryByText('Preview')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Clear previews' })).toBeNull();
	});

	it('keeps a busy Calendar slot but hides its linked ticket when withdrawn', async () => {
		const slots = [{ ...snapshot.slots[0], busy: true, ticketId: 'T7' }];
		const { container, rerender } = render(HelpdeskFieldService, {
			enabled: true, scopeKey, snapshot: { ...snapshot, slots }
		});
		const calendar = () => screen.getByRole('region', { name: 'Field service calendar' });
		expect(calendar()).toHaveTextContent('T7');
		expect(screen.getByText('Scheduled')).toBeInTheDocument();

		await rerender({ snapshot: { scopeKey, tickets: [], slots } });
		expect(calendar()).toHaveTextContent('Lee');
		expect(calendar()).toHaveTextContent(/00:30:00.*01:30:00 UTC/);
		expect(calendar()).toHaveTextContent('Busy');
		expect(container.innerHTML).not.toMatch(/T7|Inspect pump|Scheduled/);
		expect(screen.queryByRole('button', { name: /^Preview visit/ })).toBeNull();
	});

	it('distinguishes empty projections from invalid or withdrawn data', async () => {
		const { rerender } = render(HelpdeskFieldService, {
			enabled: true, scopeKey, snapshot: { scopeKey, tickets: [], slots: [] }
		});
		expect(screen.getByText('There are no open tickets.')).toBeInTheDocument();
		expect(screen.getByText('There are no Calendar slots.')).toBeInTheDocument();
		await rerender({ snapshot: { ...snapshot, slots: [{ ...snapshot.slots[0], startUtc: 'invalid' }] } });
		expect(status()).toHaveTextContent('The schedule is unavailable.');
		expect(screen.queryByText(/Inspect pump/)).toBeNull();
		await rerender({ snapshot: null });
		expect(status()).toHaveTextContent('The schedule is unavailable.');
		expect(vi.getTimerCount()).toBe(0);
	});
});
