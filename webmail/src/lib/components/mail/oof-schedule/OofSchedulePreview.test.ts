import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import type { ExchangeOofSettings } from '../ExchangeOofSchedulePanel.svelte';
import { copy } from './copy';
import OofSchedulePreview from './OofSchedulePreview.svelte';
import type { Sender } from './preview';

const settings = {
	state: 'Scheduled', startUtc: '2028-02-29T09:00:00.000000001Z', endUtc: '2028-03-02T12:00:00Z',
	internalReply: 'Contact the team lead.', externalAudience: 'Known', externalReply: '<b>Away</b>'
} satisfies ExchangeOofSettings;
const status = () => screen.getByRole('status');
const received = () => screen.getByRole('textbox', { name: copy.en.received });
const selectSender = (value: Sender) => fireEvent.change(screen.getByRole('combobox'), { target: { value } });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('OofSchedulePreview', () => {
	it('offers exact boundary checks and recovers from invalid input without rounding', async () => {
		render(OofSchedulePreview, { settings });
		expect(received()).toHaveValue(settings.startUtc);
		expect(status()).toHaveTextContent(copy.en.results.internal);
		await fireEvent.click(screen.getByRole('button', { name: /Test at end/ }));
		expect(received()).toHaveValue(settings.endUtc);
		expect(status()).toHaveTextContent(copy.en.results.ended);
		expect(screen.queryByText(settings.internalReply)).toBeNull();
		await fireEvent.input(received(), { target: { value: '2028-02-29T09:00:00' } });
		expect(received()).toHaveAttribute('aria-invalid', 'true');
		expect(received()).toHaveAccessibleDescription(copy.en.results.invalidTime);
		await fireEvent.click(screen.getByRole('button', { name: /Test at start/ }));
		expect(received()).toHaveValue(settings.startUtc);
		expect(screen.getByText(settings.internalReply)).toBeVisible();
	});

	it('renders only the selected plain text and removes it immediately when eligibility changes', async () => {
		const view = render(OofSchedulePreview, { settings });
		expect(screen.queryByText(settings.externalReply)).toBeNull();
		await selectSender('KnownExternal');
		expect(screen.queryByText(settings.internalReply)).toBeNull();
		expect(screen.getByText(settings.externalReply)).toBeVisible();
		await selectSender('UnknownExternal');
		expect(status()).toHaveTextContent(copy.en.results.outsideAudience);
		expect(screen.queryByText(settings.externalReply)).toBeNull();
		await view.rerender({ settings: { ...settings, externalAudience: 'All' } });
		expect(status()).toHaveTextContent(copy.en.results.external);
		await view.rerender({ settings: { ...settings, externalAudience: 'All', externalReply: settings.internalReply } });
		expect(status()).toHaveTextContent(copy.en.results.sameReply);
		expect(screen.queryByText(settings.internalReply)).toBeNull();
		await view.rerender({ settings: null });
		expect(status()).toHaveTextContent(copy.en.results.unavailable);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('keeps simulated history through edits and clears it on a new sender or window', async () => {
		const view = render(OofSchedulePreview, { settings });
		const prior = () => screen.getByRole('checkbox', { name: copy.en.prior });
		await fireEvent.click(prior());
		expect(status()).toHaveTextContent(copy.en.results.alreadyReplied);
		expect(screen.queryByText(settings.internalReply)).toBeNull();
		await view.rerender({ settings: { ...settings, internalReply: 'Updated', externalAudience: 'All' } });
		expect(prior()).toBeChecked();
		expect(screen.queryByText('Updated')).toBeNull();
		await selectSender('KnownExternal');
		expect(prior()).not.toBeChecked();
		expect(screen.getByText(settings.externalReply)).toBeVisible();
		await fireEvent.click(prior());
		expect(screen.queryByText(settings.externalReply)).toBeNull();
		await view.rerender({ settings: { ...settings, endUtc: '2028-03-03T12:00:00Z' } });
		expect(prior()).not.toBeChecked();
		expect(screen.getByText(settings.externalReply)).toBeVisible();
	});

	it('drops the previous body and controls if the schedule becomes invalid', async () => {
		const view = render(OofSchedulePreview, { settings });
		await view.rerender({ settings: { ...settings, endUtc: settings.startUtc } });
		expect(status()).toHaveTextContent(copy.en.results.outOfOrder);
		expect(screen.queryByText(settings.internalReply)).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('isolates instances and preserves the sample across language changes', async () => {
		render(OofSchedulePreview, { settings });
		render(OofSchedulePreview, { settings });
		const [first, second] = screen.getAllByRole('region', { name: copy.en.title });
		expect(first.getAttribute('aria-labelledby')).not.toBe(second.getAttribute('aria-labelledby'));
		await fireEvent.click(within(second).getByRole('checkbox'));
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(first).toHaveAccessibleName(text.title);
			expect(within(first).getByRole('status')).toHaveTextContent(text.results.internal);
			expect(within(second).getByLabelText(text.prior)).toBeChecked();
			expect(within(second).getByRole('status')).toHaveTextContent(text.results.alreadyReplied);
		}
	});
});
