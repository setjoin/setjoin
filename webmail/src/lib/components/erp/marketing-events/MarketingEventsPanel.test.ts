import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import MarketingEventsPanel from './MarketingEventsPanel.svelte';
import { context as session, snapshot } from './marketingEvents.fixtures';
import type { Preview } from './marketingEvents';

const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

function props() {
	return { enabled: true, session, snapshot: snapshot(), onpreview: vi.fn<(p: Preview) => void>() };
}

function choose(value: string) {
	return fireEvent.change(screen.getByRole('combobox'), { target: { value } });
}

function invite() {
	return screen.getByRole('button', { name: 'Preview invitation' });
}

function register() {
	return screen.getByRole('button', { name: 'Preview registration' });
}

function expectTombstone(container: HTMLElement) {
	expect(screen.getByRole('status')).toHaveTextContent('This preview is unavailable.');
	expect(screen.queryByRole('combobox')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(container.innerHTML).not.toMatch(/workshop|Alex|Blair|2031-|mail-1|event-1|session-a/i);
}

describe('MarketingEventsPanel', () => {
	it('is absent by default even with data and a capable session', () => {
		const { container } = render(MarketingEventsPanel, { session, snapshot: snapshot() });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('provides a named region, localized live status and a UTC time across locale changes', async () => {
		render(MarketingEventsPanel, props());
		const region = screen.getByRole('region', { name: 'Campaign consent and event registration' });
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Please select a contact');
		expect(region.querySelector('time')).toHaveTextContent(/Apr 2, 2031.*00:15 UTC/);
		expect(invite()).toBeDisabled();
		expect(register()).toBeDisabled();
		await choose('b');
		expect(status).toHaveTextContent('withdrew email consent');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('营销邮件授权与活动报名');
		expect(status).toHaveTextContent('已撤回邮件授权');
		expect(screen.getByRole('combobox', { name: '营销活动联系人' })).toHaveValue('b');
		expect(region.querySelector('time')).toHaveTextContent(/2031年4月2日.*00:15 UTC/);

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('Einwilligung und Veranstaltungsanmeldung');
		expect(status).toHaveTextContent('widerrufen');
		expect(region.querySelector('time')).toHaveTextContent(/02\.04\.2031.*00:15 UTC/);
		await choose('');
		expect(status).toHaveTextContent('Wählen Sie einen Kontakt');
	});

	it('previews locally without a host callback and clears the result on revocation', async () => {
		const { rerender, container } = render(MarketingEventsPanel, {
			enabled: true, session, snapshot: snapshot()
		});
		await choose('a');
		await fireEvent.click(invite());
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Invitation preview for Alex');
		expect(status).toHaveTextContent('Your workshop invitation');
		await rerender({ snapshot: { revoked: true } });
		expectTombstone(container);
		await rerender({ snapshot: snapshot() });
		expect(status).toHaveTextContent('Please select a contact');
	});

	it('clears a completed preview when the event start cannot be converted to a string', async () => {
		const input = props();
		const { rerender, container } = render(MarketingEventsPanel, input);
		await choose('a');
		await fireEvent.click(invite());
		expect(screen.getByRole('status')).toHaveTextContent('Invitation preview for Alex');

		const start = { toString: null } as unknown as string;
		await rerender({ snapshot: { ...input.snapshot, event: { ...input.snapshot.event, start } } });
		expectTombstone(container);
		await rerender(input);
		expect(screen.getByRole('status')).toHaveTextContent('Please select a contact');
		expect(input.onpreview).toHaveBeenCalledTimes(1);
	});

	it('captures each native reference before clearing the selected contact', async () => {
		const input = props();
		render(MarketingEventsPanel, input);
		await choose('a');
		expect(invite()).toBeEnabled();
		await fireEvent.click(invite());
		expect(input.onpreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'MailSet', campaignId: 'spring', contactId: 'a', emailId: 'mail-1'
		});
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Invitation preview for Alex');

		await choose('b');
		expect(invite()).toBeDisabled();
		await fireEvent.click(invite());
		expect(input.onpreview).toHaveBeenCalledTimes(1);
		await fireEvent.click(register());
		expect(input.onpreview).toHaveBeenLastCalledWith({
			kind: 'Calendar', campaignId: 'spring', contactId: 'b', eventId: 'event-1'
		});
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Registration preview for Blair');
		expect(input.snapshot).toEqual(snapshot());
	});

	it('shows the empty state and explains why a full event blocks both previews', async () => {
		const input = props();
		const { rerender } = render(MarketingEventsPanel, {
			...input, snapshot: { ...input.snapshot, recipients: [] }
		});
		expect(screen.getByRole('status')).toHaveTextContent('There are no contacts');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({
			snapshot: { ...input.snapshot, event: { ...input.snapshot.event, seatsRemaining: 0 } }
		});
		await choose('a');
		expect(screen.getByRole('status')).toHaveTextContent('The event is full.');
		expect(invite()).toBeDisabled();
		expect(register()).toBeDisabled();
	});

	it.each(['companyId', 'identityKey', 'tenantId'] as const)(
		'resets the draft across a %s switch even when contact ids are reused', async (key) => {
			const input = props();
			const { rerender } = render(MarketingEventsPanel, input);
			await choose('a');
			const next = { ...session, [key]: 'changed' };
			await rerender({ session: next, snapshot: snapshot(next) });
			expect(screen.getByRole('combobox')).toHaveValue('');
			expect(register()).toBeDisabled();
			await choose('b');
			await rerender({ session });
			expectTombstone(screen.getByRole('region'));
			await rerender({ snapshot: input.snapshot });
			expect(screen.getByRole('combobox')).toHaveValue('');
			expect(input.onpreview).not.toHaveBeenCalled();
		}
	);

	it('removes protected metadata and draft state on revocation or capability loss', async () => {
		const input = props();
		const { container, rerender } = render(MarketingEventsPanel, input);
		for (const change of [
			{ snapshot: { revoked: true } },
			{ snapshot: { ...input.snapshot, mail: { revoked: true } } },
			{ snapshot: { ...input.snapshot, event: { revoked: true } } },
			{ session: { ...session, canPreview: false } }
		] as const) {
			await choose('a');
			await rerender(change);
			expectTombstone(container);
			await rerender(input);
			expect(screen.getByRole('combobox')).toHaveValue('');
			expect(invite()).toBeDisabled();
		}
		await choose('a');
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByRole('combobox')).toHaveValue('');
	});

	it('ignores completion after revocation and prevents duplicate previews', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onpreview = vi.fn(() => pending);
		const input = { ...props(), onpreview };
		const { rerender, container } = render(MarketingEventsPanel, input);
		await choose('a');
		await fireEvent.click(invite());
		expect(screen.getByRole('status')).toHaveTextContent('Preparing');
		expect(screen.getByRole('combobox')).toBeDisabled();
		expect(register()).toBeDisabled();
		await fireEvent.click(invite());
		expect(onpreview).toHaveBeenCalledTimes(1);
		await rerender({ snapshot: { revoked: true } });
		expectTombstone(container);
		await rerender(input);
		await choose('b');
		finish();
		await pending;
		await tick();
		expect(screen.getByRole('combobox')).toHaveValue('b');
		expect(screen.getByRole('status')).toHaveTextContent('withdrew email consent');
	});

	it('keeps the draft for retry without displaying host error details', async () => {
		const onpreview = vi.fn<(p: Preview) => Promise<void>>()
			.mockResolvedValue(undefined)
			.mockRejectedValueOnce(new Error('private detail'));
		render(MarketingEventsPanel, { ...props(), onpreview });
		await choose('a');
		await fireEvent.click(register());
		expect(screen.getByRole('status')).toHaveTextContent('Please try again.');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(screen.getByRole('combobox')).toHaveValue('a');
		await fireEvent.click(register());
		expect(screen.getByRole('status')).toHaveTextContent('Registration preview for Alex');
	});
});
