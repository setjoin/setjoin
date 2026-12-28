import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MessageTrackingTimeline from './MessageTrackingTimeline.svelte';
import type { MessageTrackingEvent, TrackingKind } from './messageTracking';

const scope = { tenantId: 'north', messageId: 'message-1' };
const sales = 'sales@example.com';
const support = 'support@example.com';

function row(recipient: string, kind: TrackingKind, second: number): MessageTrackingEvent {
	return { ...scope, recipient, kind, timestamp: `2026-01-12T14:30:0${second}Z` };
}

const events = [
	row(sales, 'deliver', 6), row(support, 'fail', 3),
	row(sales, 'receive', 0), row(sales, 'submit', 1),
	row(sales, 'expand', 2), row(sales, 'redirect', 3),
	row(sales, 'retry', 4), row(sales, 'retry', 5)
];

const request = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', request);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(request).not.toHaveBeenCalled();
	request.mockClear();
});

describe('MessageTrackingTimeline', () => {
	it('renders chronological, named lists and latest outcomes for only the active tenant and message', () => {
		const { container } = render(MessageTrackingTimeline, { props: {
			...scope, events: [
				...events,
				{ ...row('outside@example.com', 'receive', 0), tenantId: 'south' },
				{ ...row(sales, 'fail', 7), tenantId: 'North' },
				{ ...row('unrelated@example.com', 'submit', 1), messageId: 'message-2' }
			]
		} });
		expect(screen.getByRole('region', { name: 'Message tracking' })).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('status')).toHaveTextContent('2 recipients · 8 events');
		expect(screen.getAllByRole('option').map(option => option.textContent))
			.toEqual(['All recipients', sales, support]);
		expect(container.innerHTML).not.toMatch(/outside|unrelated|south|message-2/);
		const timeline = within(screen.getByRole('list', { name: sales }));
		const rows = timeline.getAllByRole('listitem');
		expect(rows.map(item => item.querySelector('span')?.textContent)).toEqual([
			'Received', 'Submitted', 'Distribution group expanded', 'Redirected',
			'Delivery retried', 'Delivery retried', 'Delivered'
		]);
		expect(rows[0].querySelector('time')).toHaveAttribute('datetime', '2026-01-12T14:30:00.000Z');
		expect(rows[0]).toHaveTextContent('14:30:00 UTC');
		expect(within(screen.getByRole('list', { name: support })).getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getAllByText('Delivered')).toHaveLength(2);
		expect(screen.getAllByText('Delivery failed')).toHaveLength(2);
	});

	it('updates one live status on selection, new events and clearing the filter', async () => {
		const { rerender } = render(MessageTrackingTimeline, { props: { ...scope, events } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		const select = screen.getByRole('combobox', { name: 'Recipient' });
		await fireEvent.change(select, { target: { value: support } });
		expect(status).toHaveTextContent(`${support} · 1 event · Delivery failed`);
		expect(screen.queryByRole('list', { name: sales })).toBeNull();
		await rerender({ events: [...events.filter(entry => entry.recipient === sales), row(support, 'retry', 2)] });
		expect(status).toHaveTextContent(`${support} · 1 event · Delivery retried`);
		await rerender({ events: [...events, row(support, 'submit', 1)] });
		expect(status).toHaveTextContent(`${support} · 2 events · Delivery failed`);
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		await fireEvent.change(select, { target: { value: '' } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('2 recipients · 9 events');
		expect(screen.getAllByRole('list')).toHaveLength(2);
	});

	it('retires selections across tenant and message changes even when an address is shared', async () => {
		const other = [
			{ ...row(support, 'receive', 1), tenantId: 'south' },
			{ ...row('billing@example.com', 'retry', 2), tenantId: 'south' }
		];
		const { container, rerender } = render(MessageTrackingTimeline, {
			props: { ...scope, events: [...events, ...other] }
		});
		const status = screen.getByRole('status');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: support } });
		await rerender({ tenantId: 'south' });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(status).toHaveTextContent('2 recipients · 2 events');
		expect(container.innerHTML).not.toContain(sales);
		expect(container).not.toHaveTextContent('Delivery failed');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: support } });
		await rerender({ messageId: 'message-2', events: other.map(entry => ({ ...entry, messageId: 'message-2' })) });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getAllByRole('list')).toHaveLength(2);
		await rerender({ tenantId: 'north' });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No tracking events were found for this message.');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(container.innerHTML).not.toContain('@example.com');
	});

	it('switches locales in place and distinguishes missing data from an empty result', async () => {
		const { rerender } = render(MessageTrackingTimeline, { props: { ...scope, events } });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox');
		await fireEvent.change(select, { target: { value: sales } });
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '邮件跟踪' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('combobox', { name: '收件人' })).toBe(select);
		expect(select).toHaveValue(sales);
		expect(status).toHaveTextContent(`${sales} · 7 个事件`);
		expect(screen.getByText('已重定向')).toBeInTheDocument();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Nachrichtenverfolgung' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('combobox', { name: 'Empfänger' })).toHaveValue(sales);
		expect(status).toHaveTextContent(`${sales} · 7 Ereignisse`);
		expect(screen.getByText('Umgeleitet')).toBeInTheDocument();
		await rerender({ events: null });
		expect(status).toHaveTextContent('Bitte prüfen Sie die Nachricht');
		expect(screen.queryByRole('list')).toBeNull();
		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('请您核对邮件后重试');
		await rerender({ events: [] });
		expect(status).toHaveTextContent('未找到此邮件的跟踪事件。');
		setLocale('en');
		await tick();
		await rerender({ events: [events[0], { ...events[1], timestamp: 'invalid' }] });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Tracking is unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
	});
});
