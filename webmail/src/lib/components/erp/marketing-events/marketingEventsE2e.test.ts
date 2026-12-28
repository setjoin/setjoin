import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MarketingEventsPanel from './MarketingEventsPanel.svelte';
import { copy } from './copy';
import type { Campaign, Preview, Scoped } from './marketingEvents';
import { context as session, snapshot } from './marketingEvents.fixtures';

const labels = copy.en;
const contact = () => screen.getByRole('combobox', { name: labels.contact });
const invite = () => screen.getByRole('button', { name: labels.invite });
const register = () => screen.getByRole('button', { name: labels.register });
const status = () => screen.getByRole('status');
const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function choose(value: string) {
	return fireEvent.change(contact(), { target: { value } });
}

function openCampaign() {
	const data = snapshot();
	const onpreview = vi.fn<(preview: Preview) => void | Promise<void>>();
	const { rerender, container } = render(MarketingEventsPanel, {
		enabled: true, session, snapshot: data, onpreview
	});
	return { data, onpreview, rerender, container };
}

describe('Marketing and event suite references (#1987)', () => {
	it.each(['unknown', 'withdrawn', 'suppressed'] as const)(
		'uses the current event and requires fresh email consent when consent becomes %s',
		async (consent) => {
			const { data, onpreview, rerender } = openCampaign();
			const [alex] = data.recipients;
			await choose(alex.id);
			await fireEvent.click(invite());
			expect(status()).toHaveTextContent(data.mail.subject);

			const next = {
				...data,
				mail: { ...data.mail, id: 'mail-2', subject: 'Updated invitation' },
				event: { ...data.event, id: 'event-2', title: 'Second workshop' },
				recipients: [{ ...alex, consent }]
			};
			await rerender({ snapshot: next });
			expect(status()).toHaveTextContent(labels.prompt);
			expect(status()).not.toHaveTextContent(data.mail.subject);
			await choose(alex.id);
			expect(status()).toHaveTextContent(labels[consent]);
			expect(invite()).toBeDisabled();
			await fireEvent.click(invite());
			expect(register()).toBeEnabled();
			await fireEvent.click(register());
			expect(status()).toHaveTextContent(next.event.title);
			await choose(alex.id);
			expect(invite()).toBeDisabled();
			expect(status()).toHaveTextContent(labels[consent]);

			await rerender({ snapshot: { ...next, recipients: [alex] } });
			expect(contact()).toHaveValue('');
			await choose(alex.id);
			await fireEvent.click(invite());
			expect(status()).toHaveTextContent(next.mail.subject);
			expect(onpreview.mock.calls).toStrictEqual([
				[{ kind: 'MailSet', campaignId: 'spring', contactId: 'a', emailId: 'mail-1' }],
				[{ kind: 'Calendar', campaignId: 'spring', contactId: 'a', eventId: 'event-2' }],
				[{ kind: 'MailSet', campaignId: 'spring', contactId: 'a', emailId: 'mail-2' }]
			]);
			expect(data).toStrictEqual(snapshot());
		}
	);

	it.each(['registered', 'full', 'closed'] as const)(
		'blocks both previews when registration changes to %s despite granted consent',
		async (reason) => {
			const { data, onpreview, rerender } = openCampaign();
			const [alex] = data.recipients;
			await choose(alex.id);
			expect(invite()).toBeEnabled();
			expect(register()).toBeEnabled();

			const event = {
				...data.event,
				seatsRemaining: reason === 'full' ? 0 : data.event.seatsRemaining,
				registrationOpen: reason !== 'closed'
			};
			const recipients = [{ ...alex, registered: reason === 'registered' }];
			await rerender({ snapshot: { ...data, event, recipients } });
			expect(contact()).toHaveValue('');
			await choose(alex.id);
			expect(status()).toHaveTextContent(labels.granted);
			expect(status()).toHaveTextContent(labels[reason]);
			expect(invite()).toBeDisabled();
			expect(register()).toBeDisabled();
			await fireEvent.click(invite());
			await fireEvent.click(register());
			expect(onpreview).not.toHaveBeenCalled();
		}
	);

	it('removes the entire preview when any linked item loses access, even an unselected contact', async () => {
		const { data, onpreview, rerender, container } = openCampaign();
		const [alex, blair] = data.recipients;
		const invalid: Scoped<Campaign>[] = [
			{ ...data, mail: { ...data.mail, companyId: 'company-b' } },
			{ ...data, event: { ...data.event, tenantId: 'tenant-b' } },
			{ ...data, recipients: [alex, { ...blair, identityKey: 'session-b' }] },
			{ ...data, recipients: [alex, { revoked: true }] }
		];
		for (const stale of invalid) {
			await choose(alex.id);
			expect(invite()).toBeEnabled();
			expect(register()).toBeEnabled();
			await rerender({ snapshot: stale });
			expect(container.textContent?.trim()).toBe(labels.unavailable);
			expect(screen.queryByRole('combobox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toMatch(/workshop|Alex|Blair|2031-|mail-1|event-1|session-a/i);

			await rerender({ snapshot: data });
			expect(contact()).toHaveValue('');
			expect(invite()).toBeDisabled();
			expect(register()).toBeDisabled();
		}
		expect(onpreview).not.toHaveBeenCalled();
	});

	it.each(['success', 'failure'])(
		'ignores late invitation %s while another company previews registration for the same contact id',
		async (outcome) => {
			const { onpreview, rerender } = openCampaign();
			const previous = Promise.withResolvers<void>();
			const current = Promise.withResolvers<void>();
			onpreview.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
			await choose('a');
			await fireEvent.click(invite());
			expect(status()).toHaveTextContent(labels.pending);

			const nextSession = { ...session, companyId: 'company-b' };
			const autumn = snapshot(nextSession);
			const next = {
				...autumn,
				id: 'autumn',
				event: { ...autumn.event, id: 'event-3', title: 'Autumn seminar' },
				recipients: [{ ...autumn.recipients[0], displayName: 'Casey' }]
			};
			await rerender({ session: nextSession, snapshot: next });
			expect(contact()).toHaveValue('');
			await choose('a');
			await fireEvent.click(register());
			expect(onpreview.mock.calls).toStrictEqual([
				[{ kind: 'MailSet', campaignId: 'spring', contactId: 'a', emailId: 'mail-1' }],
				[{ kind: 'Calendar', campaignId: 'autumn', contactId: 'a', eventId: 'event-3' }]
			]);

			if (outcome === 'success') previous.resolve();
			else previous.reject(new Error('Earlier invitation failed'));
			await Promise.allSettled([previous.promise]);
			await tick();
			expect(status()).toHaveTextContent(labels.pending);
			expect(contact()).toHaveValue('a');
			expect(contact()).toBeDisabled();
			expect(invite()).toBeDisabled();
			expect(register()).toBeDisabled();

			current.resolve();
			await current.promise;
			await tick();
			expect(status()).toHaveTextContent('Registration preview for Casey');
			expect(status()).toHaveTextContent('Autumn seminar');
			expect(contact()).toBeEnabled();
			expect(contact()).toHaveValue('');
		}
	);
});
