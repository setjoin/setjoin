import { afterEach, describe, it, expect } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import DeliveryTimelineDetail from './DeliveryTimelineDetail.svelte';
import type { QueueState, TraceTimeline } from '$lib/admin/client';
import type { Recipient } from '$lib/types/delivery';
import { setLocale } from '$lib/i18n';

afterEach(() => {
	setLocale('en');
});

// Build fixture helpers
function makeTimeline(overrides: Partial<TraceTimeline> = {}): TraceTimeline {
	return {
		messageId: 'test-msg-id-001',
		events: [
			{
				event: 'received',
				rcptAddr: 'alice@example.com',
				fromAddr: 'bob@remote.test',
				remoteHost: 'mx.remote.test',
				details: null,
				occurredAt: '2026-06-21T10:00:00Z',
			},
			{
				event: 'delivered',
				rcptAddr: 'alice@example.com',
				fromAddr: null,
				remoteHost: null,
				details: null,
				occurredAt: '2026-06-21T10:00:01Z',
			},
		],
		queue: null,
		multiRecipient: false,
		...overrides,
	};
}

function makeQueue(status: string): QueueState {
	return {
		status,
		attemptCount: 1,
		nextAttemptAt: new Date(2026, 5, 21, 11, 12, 13).toISOString(),
		lastError: null,
		rcptAddrs: ['same@dest.test'],
		queuedAt: '2026-06-21T10:00:00Z',
	};
}

describe('DeliveryTimelineDetail', () => {
	it('renders each event in the timeline', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline() });
		expect(screen.getByText(/^received$/i)).toBeTruthy();
		expect(screen.getByText(/^delivered$/i)).toBeTruthy();
	});

	it('distinguishes timeline events one second apart', () => {
		const timeline = makeTimeline({
			events: [
				{
					event: 'received',
					rcptAddr: 'alice@example.com',
					fromAddr: 'bob@remote.test',
					remoteHost: 'mx.remote.test',
					details: null,
					occurredAt: new Date(2026, 5, 21, 10, 0, 0).toISOString(),
				},
				{
					event: 'delivered',
					rcptAddr: 'alice@example.com',
					fromAddr: null,
					remoteHost: null,
					details: null,
					occurredAt: new Date(2026, 5, 21, 10, 0, 1).toISOString(),
				},
			],
		});
		render(DeliveryTimelineDetail, { timeline });
		expect(screen.getByText(/10:00:00/)).toBeTruthy();
		expect(screen.getByText(/10:00:01/)).toBeTruthy();
	});

	it('localizes timeline labels, events and caveats in Chinese', () => {
		setLocale('zh');
		render(DeliveryTimelineDetail, { timeline: makeTimeline() });
		expect(screen.getAllByRole('list', { name: '投递时间线' })).toHaveLength(1);
		expect(screen.getByText('已接收')).toBeTruthy();
		expect(screen.getByText('已投递')).toBeTruthy();
		expect(screen.getByText('早于约 30 天的事件会被清理，可能不会显示。')).toBeTruthy();
		expect(screen.queryByText(/Delivery timeline/)).toBeNull();
		expect(screen.queryByText(/Events older than/)).toBeNull();
	});

	it('shows rcptAddr and remoteHost in mono when present', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline() });
		// Both events have rcptAddr so multiple elements expected
		expect(screen.getAllByText('alice@example.com').length).toBeGreaterThan(0);
		expect(screen.getByText('mx.remote.test')).toBeTruthy();
	});

	it('renders the 30-day retention caveat always', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline() });
		expect(screen.getByText(/30 days/i)).toBeTruthy();
	});

	it('renders the bounce-reason caveat always', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline() });
		expect(screen.getByText(/best.effort/i)).toBeTruthy();
	});

	it('renders the generic per-recipient-unavailable note when multiRecipient is true with no recipients', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ multiRecipient: true }) });
		// Phase 2b replaced the old "first recipient only" caveat with this generic fallback.
		expect(screen.getByText(/isn't available for this message/i)).toBeTruthy();
		expect(screen.queryByText(/first recipient/i)).toBeNull();
	});

	it('does not render any per-recipient note when multiRecipient is false', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ multiRecipient: false }) });
		expect(screen.queryByText(/first recipient/i)).toBeNull();
		expect(screen.queryByText(/isn't available for this message/i)).toBeNull();
	});

	it('shows empty message when events array is empty', () => {
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ events: [] }),
		});
		expect(screen.getByText(/no delivery events/i)).toBeTruthy();
	});

	it('renders the live queue block when queue is non-null', () => {
		const queue = {
			status: 'deferred',
			attemptCount: 3,
			nextAttemptAt: '2026-06-21T11:00:00Z',
			lastError: 'Connection timed out',
			rcptAddrs: ['alice@example.com'],
			queuedAt: '2026-06-21T10:00:00Z',
		};
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ queue }) });
		expect(screen.getByText(/deferred/i)).toBeTruthy();
		expect(screen.getByText(/connection timed out/i)).toBeTruthy();
		expect(screen.getByText(/3 attempt/i)).toBeTruthy(); // attemptCount label
	});

	// smtp_outbound_claim uses next_attempt_at only for pending and deferred rows.
	it.each(['pending', 'deferred'])('shows the local next attempt for a %s queue', (status) => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ events: [], queue: makeQueue(status) }) });
		expect(screen.getByText(/Next attempt/)).toHaveTextContent('11:12:13');
	});

	it.each(['sending', 'delivered', 'bounced'])('does not advertise a retained queue time as a retry for %s', (status) => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ events: [], queue: makeQueue(status) }) });
		expect(screen.getByText('Live queue')).toBeVisible();
		expect(screen.queryByText(/Next attempt/)).toBeNull();
		expect(screen.queryByText(/11:12:13/)).toBeNull();
	});

	it('does not render the queue block when queue is null', () => {
		render(DeliveryTimelineDetail, { timeline: makeTimeline({ queue: null }) });
		expect(screen.queryByText(/live queue/i)).toBeNull();
	});

	it('does not show rcptAddr cell when rcptAddr is null', () => {
		const timeline = makeTimeline({
			events: [
				{
					event: 'bounced',
					rcptAddr: null,
					fromAddr: null,
					remoteHost: null,
					details: null,
					occurredAt: '2026-06-21T10:05:00Z',
				},
			],
		});
		render(DeliveryTimelineDetail, { timeline });
		// Should render the event without erroring (no null shown as text)
		expect(screen.getByText(/^bounced$/i)).toBeTruthy();
	});

	// ── Phase 2b: per-recipient OutboundTimeline (replaces the first-recipient caveat) ──

	const recipients: Recipient[] = [
		{
			email: 'bob@example.com',
			status: 'bounced',
			mxHost: 'mx.example.com',
			deliveredAt: null,
			nextAttemptAt: null,
			lastSmtpCode: 550,
			lastSmtpText: 'mailbox unavailable',
			attempts: [
				{
					n: 1,
					at: '2026-06-21T10:00:00Z',
					mxHost: 'mx.example.com',
					smtpCode: 550,
					smtpText: 'mailbox unavailable',
					outcome: 'rejected',
					tls: true,
				},
			],
		},
		{
			email: 'alice@example.com',
			status: 'delivered',
			mxHost: 'mx.other.test',
			deliveredAt: '2026-06-21T10:00:01Z',
			nextAttemptAt: null,
			lastSmtpCode: 250,
			lastSmtpText: 'ok',
			attempts: [
				{
					n: 1,
					at: '2026-06-21T10:00:01Z',
					mxHost: 'mx.other.test',
					smtpCode: 250,
					smtpText: 'ok',
					outcome: 'accepted',
					tls: true,
				},
			],
		},
	];

	// mail-security/slices/trace.md preserves every unresolved position. History is
	// grouped by address and can contain several copies from the same queue attempt.
	it('keeps duplicate uncertain positions distinct without inferring delivery or retry from history', async () => {
		const email = 'same@dest.test';
		const queue = { ...makeQueue('uncertain'), rcptAddrs: [email, email], lastError: 'Manual reconciliation required.' };
		const held: Recipient = {
			email, status: 'uncertain', mxHost: null, deliveredAt: null, nextAttemptAt: null,
			lastSmtpCode: null, lastSmtpText: null, attempts: [],
		};
		const previous: Recipient = {
			...held, mxHost: 'mx.dest.test', lastSmtpCode: 250, lastSmtpText: 'accepted earlier',
			attempts: [
				{ n: 1, at: queue.queuedAt, mxHost: 'mx.dest.test', smtpCode: 450, smtpText: 'busy', outcome: 'deferred', tls: true },
				{ n: 1, at: queue.queuedAt, mxHost: 'mx.dest.test', smtpCode: 250, smtpText: 'accepted earlier', outcome: 'accepted', tls: true },
			],
		};
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ events: [], queue, multiRecipient: true, overallStatus: 'uncertain', recipients: [previous, held] }),
		});

		const summary = screen.getByRole('region', { name: 'Message-level status' });
		expect(within(summary).getAllByText('Unconfirmed')).toHaveLength(2);
		expect(summary).toHaveTextContent('Manual reconciliation required.');
		expect(summary).not.toHaveTextContent(/Next attempt|11:12:13/);
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		for (const [i, button] of buttons.entries()) {
			expect(button).toHaveAccessibleName(`Recipient ${i + 1} of 2, ${email}, Unconfirmed, Held`);
			expect(within(button).getByText('Unconfirmed')).toBeVisible();
			expect(within(button).getByText('Held')).toBeVisible();
			expect(button).toHaveAttribute('aria-expanded', 'false');
			expect(button).not.toHaveTextContent(/delivered|retrying|queued|accepted earlier/i);
		}

		await fireEvent.click(buttons[0]);
		expect(screen.getAllByText('attempt 1')).toHaveLength(2);
		expect(screen.getByText('450 busy')).toBeVisible();
		expect(screen.getByText('250 accepted earlier')).toBeVisible();
		await fireEvent.click(buttons[1]);
		expect(buttons[0]).toHaveAttribute('aria-expanded', 'false');
		expect(buttons[1]).toHaveAttribute('aria-expanded', 'true');
		expect(screen.queryByText('250 accepted earlier')).toBeNull();
		expect(screen.getByText('No details returned.')).toBeVisible();

		setLocale('zh');
		await tick();
		expect(buttons[1]).toHaveAccessibleName(/收件人 2\/2.*未确认.*已扣留/);
		expect(buttons[1]).toHaveAttribute('aria-expanded', 'true');
		expect(screen.getByText('未返回详情。')).toBeVisible();
	});

	it('renders OutboundTimeline (per-recipient) when recipients are present', () => {
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ multiRecipient: true, recipients, overallStatus: 'bounced' }),
		});
		// OutboundTimeline rows render each recipient email + a status WORD chip.
		// (alice also appears in the default event fixtures, so it can occur more than once.)
		expect(screen.getByText('bob@example.com')).toBeTruthy();
		expect(screen.getAllByText('alice@example.com').length).toBeGreaterThan(0);
		expect(screen.getAllByText('Bounced').length).toBeGreaterThan(1);
		expect(screen.getAllByText('Delivered').length).toBeGreaterThan(1);
		expect(screen.getByText('Per-recipient delivery')).toBeTruthy();
		// The old "first recipient only" caveat must NOT render when recipients are present.
		expect(screen.queryByText(/first recipient/i)).toBeNull();
	});

	it('localizes the nested OutboundTimeline inside the trace detail in Chinese', () => {
		setLocale('zh');
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ multiRecipient: true, recipients, overallStatus: 'bounced' }),
		});
		expect(screen.getByText('按收件人投递')).toBeTruthy();
		expect(screen.getAllByText('已退信').length).toBeGreaterThan(0);
		expect(screen.getAllByText('已投递').length).toBeGreaterThan(0);
		expect(screen.queryByText('Per-recipient delivery')).toBeNull();
		expect(screen.queryByText('Bounced')).toBeNull();
		expect(screen.queryByText('Delivered')).toBeNull();
		expect(screen.queryByText(/rejected by/i)).toBeNull();
	});

	it('localizes the sending overall status in Chinese', () => {
		setLocale('zh');
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ events: [], overallStatus: 'sending' }),
		});
		expect(screen.getAllByText('投递中').length).toBeGreaterThan(0);
		expect(screen.queryByText('sending')).toBeNull();
		const badges = Array.from(document.querySelectorAll('.badge'));
		expect(badges.some((badge) => badge.getAttribute('style')?.includes('--info-bg'))).toBe(true);
	});

	it('renders the detail-expired retention note when recipients are empty but detailExpired is true', () => {
		render(DeliveryTimelineDetail, {
			timeline: makeTimeline({ multiRecipient: true, recipients: [], detailExpired: true }),
		});
		expect(screen.getByText(/no longer available/i)).toBeTruthy();
		// Neither the per-recipient timeline nor the old first-recipient caveat should appear.
		expect(screen.queryByText(/first recipient/i)).toBeNull();
	});
});
