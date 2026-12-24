import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, it, expect } from 'vitest';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import OutboundTimeline from './OutboundTimeline.svelte';
import type { Recipient } from '$lib/types/delivery';

const minsAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const minsFromNow = (m: number) => new Date(Date.now() + m * 60_000).toISOString();

const delivered: Recipient = {
	email: 'alice@example.com',
	status: 'delivered',
	mxHost: 'mx1.example.com',
	deliveredAt: minsAgo(2),
	nextAttemptAt: null,
	lastSmtpCode: 250,
	lastSmtpText: '2.0.0 OK',
	attempts: [
		{ n: 1, at: minsAgo(2), mxHost: 'mx1.example.com', smtpCode: 250, smtpText: '2.0.0 OK', outcome: 'accepted', tls: true },
	],
};

const bounced: Recipient = {
	email: 'bob@bigcorp.com',
	status: 'bounced',
	mxHost: 'mx.bigcorp.com',
	deliveredAt: null,
	nextAttemptAt: null,
	lastSmtpCode: 550,
	lastSmtpText: '5.1.1 <bob@bigcorp.com> User unknown',
	attempts: [
		{ n: 1, at: minsAgo(2), mxHost: 'mx.bigcorp.com', smtpCode: 550, smtpText: '5.1.1 <bob@bigcorp.com> User unknown', outcome: 'rejected', tls: true },
	],
};

const deferred: Recipient = {
	email: 'carol@slowmail.net',
	status: 'deferred',
	mxHost: 'mx.slowmail.net',
	deliveredAt: null,
	nextAttemptAt: minsFromNow(8),
	lastSmtpCode: 450,
	lastSmtpText: '4.2.1 Mailbox busy',
	attempts: [
		{ n: 1, at: minsAgo(5), mxHost: 'mx.slowmail.net', smtpCode: 450, smtpText: '4.2.1 Mailbox busy', outcome: 'deferred', tls: true },
		{ n: 2, at: minsAgo(1), mxHost: 'mx.slowmail.net', smtpCode: 450, smtpText: '4.2.1 Mailbox busy', outcome: 'deferred', tls: true },
	],
};

const queued: Recipient = {
	email: 'dave@queued.net',
	status: 'queued',
	mxHost: null,
	deliveredAt: null,
	nextAttemptAt: null,
	lastSmtpCode: null,
	lastSmtpText: null,
	attempts: [],
};

// Server delivers problems-first; the client renders as-is.
const all: Recipient[] = [bounced, deferred, queued, delivered];

afterEach(() => {
	setLocale('en');
});

describe('OutboundTimeline', () => {
	it('renders an ordered list with one disclosure per recipient, in the given order', () => {
		render(OutboundTimeline, { recipients: all });
		expect(screen.getByRole('list')).toBeTruthy();
		const buttons = screen.getAllByRole('button');
		expect(buttons.length).toBe(4);
		// Order preserved (no client sort): bounced first, delivered last.
		expect(buttons[0].textContent).toContain('bob@bigcorp.com');
		expect(buttons[3].textContent).toContain('alice@example.com');
	});

	it('a bounced recipient shows the danger chip, the verbatim SMTP text, and is auto-expanded', () => {
		const { container } = render(OutboundTimeline, { recipients: all });
		// danger chip word
		expect(screen.getByText('Bounced')).toBeTruthy();
		// the first bounced row is open on mount
		const bouncedBtn = screen.getAllByRole('button')[0];
		expect(bouncedBtn.getAttribute('aria-expanded')).toBe('true');
		// the verbatim remote text is rendered (in the expand detail)
		const detail = container.querySelector('.rcpt__detail');
		expect(detail).toBeTruthy();
		expect(detail?.textContent).toContain('5.1.1 <bob@bigcorp.com> User unknown');
		// danger chip class present
		expect(container.querySelector('.chip--bad')).toBeTruthy();
	});

	it('a queued recipient uses the info chip, not warning', () => {
		const { container } = render(OutboundTimeline, { recipients: [queued] });
		expect(screen.getByText('Queued')).toBeTruthy();
		expect(container.querySelector('.chip--info')).toBeTruthy();
		expect(container.querySelector('.chip--warn')).toBeNull();
	});

	it('keeps the MX host in the primary mono span on a recipient sub-line', () => {
		const { container } = render(OutboundTimeline, { recipients: [delivered] });
		expect(container.querySelector('.rcpt__sub .mx')?.textContent).toBe('mx1.example.com');
	});

	it('never renders a per-recipient "Sending" chip (C3: sending lives only on the overall digest)', () => {
		// The per-recipient surface dropped 'sending'; only delivered/bounced/deferred/queued chips exist.
		render(OutboundTimeline, { recipients: all });
		expect(screen.queryByText('Sending')).toBeNull();
	});

	it('expanding a recipient reveals the per-attempt grid', async () => {
		const { container } = render(OutboundTimeline, { recipients: [deferred] });
		const btn = screen.getByRole('button');
		expect(btn.getAttribute('aria-expanded')).toBe('false');
		// no detail grid before opening
		expect(container.querySelector('.rcpt__detail')).toBeNull();
		btn.click();
		await screen.findByRole('button', { expanded: true });
		// the per-attempt grid is now present with one "attempt N" row per attempt
		const rows = container.querySelectorAll('.rcpt__detail .att__n');
		expect(rows.length).toBe(2);
		expect(rows[0].textContent).toContain('attempt 1');
		expect(rows[1].textContent).toContain('attempt 2');
	});

	it('a null mxHost omits the "to {mx}" clause from the aria-label', () => {
		render(OutboundTimeline, { recipients: [queued] });
		const label = screen.getByRole('button').getAttribute('aria-label') ?? '';
		expect(label).toContain('dave@queued.net');
		expect(label).toContain('queued');
		// no dangling "to null"
		expect(label.toLowerCase()).not.toContain('to null');
		expect(label.toLowerCase()).not.toContain('null');
	});

	it('a delivered recipient omits the SMTP code/text from the inline sub-line (lives in the expand)', () => {
		const { container } = render(OutboundTimeline, { recipients: [delivered] });
		const sub = container.querySelector('.rcpt__sub');
		expect(sub?.textContent).toContain('mx1.example.com');
		// D-D11: the 250 code is NOT inline on the happy path
		expect(sub?.textContent).not.toContain('250');
	});

	it('bounced inline sub-line shows the real MX + code, never literal {mx}/{code} placeholders', () => {
		const { container } = render(OutboundTimeline, { recipients: [bounced] });
		const sub = container.querySelector('.rcpt__sub');
		expect(sub?.textContent).toContain('rejected by');
		expect(sub?.textContent).toContain('mx.bigcorp.com');
		expect(sub?.textContent).toContain('550');
		expect(sub?.textContent).not.toContain('{mx}');
		expect(sub?.textContent).not.toContain('{code}');
	});

	it('deferred inline sub-line shows the relative next-attempt time, not a raw timestamp', () => {
		const { container } = render(OutboundTimeline, { recipients: [deferred] });
		const sub = container.querySelector('.rcpt__sub');
		expect(sub?.textContent).toMatch(/next attempt in/i);
		expect(sub?.textContent).toContain('(attempt 2)');
		// no ISO timestamp leaked
		expect(sub?.textContent).not.toMatch(/\dT\d/);
	});

	it('escapes remote SMTP text (no raw HTML injection)', () => {
		const evil: Recipient = {
			...bounced,
			lastSmtpText: '<img src=x onerror=alert(1)>',
			attempts: [{ ...bounced.attempts[0], smtpText: '<img src=x onerror=alert(1)>' }],
		};
		const { container } = render(OutboundTimeline, { recipients: [evil] });
		// No actual <img> element was injected — it's rendered as text.
		expect(container.querySelector('img')).toBeNull();
		expect(container.textContent).toContain('<img src=x onerror=alert(1)>');
	});

	it('renders recipient chips, sub-lines, attempts and aria labels in Chinese', () => {
		setLocale('zh');
		const { container } = render(OutboundTimeline, { recipients: all });
		expect(screen.getByText('已退信')).toBeTruthy();
		expect(screen.getByText('重试中')).toBeTruthy();
		expect(screen.getByText('排队中')).toBeTruthy();
		expect(screen.getByText('已投递')).toBeTruthy();
		const subtexts = Array.from(container.querySelectorAll('.rcpt__sub'), (node) => node.textContent ?? '').join(' | ');
		expect(subtexts).toContain('被 mx.bigcorp.com 拒收');
		expect(subtexts).toContain('下次尝试 8分钟后（第 2 次尝试）');
		expect(subtexts).toContain('等待发送 — 尚未尝试');
		expect(subtexts).toContain('发送至 mx1.example.com · 2分钟前已投递');
		expect(container.querySelector('.rcpt__detail')?.textContent).toContain('第 1 次尝试');
		expect(container.querySelector('.rcpt__detail')?.textContent).toContain('2分钟前');
		for (const english of ['Delivered', 'Bounced', 'Retrying', 'Queued', 'rejected by', 'next attempt', 'No delivery attempts']) {
			expect(screen.queryByText(new RegExp(english))).toBeNull();
		}
		const labels = screen.getAllByRole('button').map((button) => button.getAttribute('aria-label') ?? '');
		expect(labels[0]).toContain('收件人 1/4');
		expect(labels[0]).toContain('已退信');
		expect(labels[0]).toContain('被 mx.bigcorp.com 拒收');
		expect(labels[2]).toContain('排队中');
		expect(labels[2]).toContain('尚未尝试');
		expect(labels.every((label) => !/Recipient|delivered|bounced|retrying|queued|not yet attempted/i.test(label.replace(/@[^,]+/g, '')))).toBe(true);
	});

	it('renders German recipient chips, sub-lines, attempts and aria labels without English fallback', async () => {
		setLocale('de');
		const { container } = render(OutboundTimeline, { recipients: all });
		expect(screen.getByText('Abgelehnt')).toBeTruthy();
		expect(screen.getByText('Wiederholung')).toBeTruthy();
		expect(screen.getByText('Wartend')).toBeTruthy();
		expect(screen.getByText('Zugestellt')).toBeTruthy();
		const subtexts = Array.from(container.querySelectorAll('.rcpt__sub'), (node) => node.textContent ?? '').join(' | ');
		expect(subtexts).toContain('abgelehnt von mx.bigcorp.com');
		expect(subtexts).toContain('Nächster Versuch in 8 Minuten (Versuch 2)');
		expect(subtexts).toContain('Wartet auf Versand — noch nicht versucht');
		expect(subtexts).toContain('an mx1.example.com · zugestellt vor 2 Minuten');
		expect(container.querySelector('.rcpt__detail')?.textContent).toContain('Versuch 1');
		const labels = screen.getAllByRole('button').map((button) => button.getAttribute('aria-label') ?? '');
		expect(labels[0]).toContain('Empfänger 1 von 4');
		expect(labels[0]).toContain('abgelehnt von mx.bigcorp.com');
		expect(labels[2]).toContain('Wartend');
		expect(labels[2]).toContain('noch nicht versucht');
		expect(labels.every((label) => !/Recipient|not yet attempted|rejected by|next attempt/i.test(label.replace(/@[^,]+/g, '')))).toBe(true);
		await fireEvent.click(screen.getByRole('button', { name: /Wartend/ }));
		expect(await screen.findByText('Es wurden noch keine Zustellversuche unternommen.')).toBeTruthy();
	});

	it('localizes empty history and a missing attempt timestamp in Chinese', async () => {
		setLocale('zh');
		const noTime: Recipient = {
			...delivered,
			email: 'notime@example.com',
			attempts: [{ ...delivered.attempts[0], at: null }],
		};
		const { unmount } = render(OutboundTimeline, { recipients: [queued] });
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText('尚未进行任何投递尝试。')).toBeTruthy();
		expect(screen.queryByText(/No delivery attempts/i)).toBeNull();
		unmount();
		render(OutboundTimeline, { recipients: [noTime] });
		await fireEvent.click(screen.getByRole('button'));
		expect(await screen.findByText(/时间未知/)).toBeTruthy();
		expect(screen.queryByText(/time unknown/i)).toBeNull();
	});

	it('updates recipient labels when the locale changes live', async () => {
		const { container } = render(OutboundTimeline, { recipients: all });
		expect(screen.getByText('Delivered')).toBeTruthy();
		setLocale('zh');
		await tick();
		expect(screen.getByText('已投递')).toBeTruthy();
		expect(screen.queryByText('Delivered')).toBeNull();
		const subtexts = Array.from(container.querySelectorAll('.rcpt__sub'), (node) => node.textContent ?? '').join(' | ');
		expect(subtexts).toContain('2分钟前已投递');
	});
});
