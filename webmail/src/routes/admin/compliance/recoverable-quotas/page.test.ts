import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';
import { maxMiB } from './recoverableQuotas';

afterEach(() => {
	cleanup();
	setLocale('en');
});

function result(name: string) {
	return within(screen.getByRole('region', { name })).getByRole('status');
}

function edit(label: string, value: string) {
	return fireEvent.input(screen.getByRole('textbox', { name: label }), { target: { value } });
}

describe('Recoverable Items preview', () => {
	it('keeps a remaining hold in force across a full mailbox and resets the sample', async () => {
		render(Page);
		const holds = result(copy.en.holds);
		const quota = result(copy.en.quota);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'WORM' }));
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Litigation Hold' }));
		await edit('Mailbox usage (MiB)', '5632');
		expect(quota).toHaveTextContent(copy.en.sendReceiveBlocked);
		expect(holds).toHaveTextContent(copy.en.held);
		expect(holds).toHaveTextContent('WORM');
		expect(holds).not.toHaveTextContent('Litigation Hold');

		await fireEvent.click(screen.getByRole('checkbox', { name: 'WORM' }));
		expect(holds).toHaveTextContent(copy.en.clear);
		expect(quota).toHaveTextContent(copy.en.sendReceiveBlocked);
		await fireEvent.click(screen.getByRole('button', { name: copy.en.reset }));
		expect(holds).toHaveTextContent('Litigation Hold');
		expect(quota).toHaveTextContent(copy.en.warned);
	});

	it('withdraws invalid results and restores them on correction', async () => {
		render(Page);
		const storage = result(copy.en.storage);
		const quota = result(copy.en.quota);
		expect(storage).toHaveTextContent('1,024 MiB');
		await edit('Versions (MiB)', String(maxMiB));
		expect(storage).toHaveTextContent(copy.en.overflow);
		expect(storage).not.toHaveTextContent('1,024 MiB');
		await edit('Versions (MiB)', '');
		expect(screen.getByLabelText('Versions (MiB)')).toBeInvalid();
		expect(storage).toHaveTextContent(copy.en.invalidFolder);
		await edit('Versions (MiB)', '0');
		expect(storage).toHaveTextContent('768 MiB');
		expect(quota).toHaveTextContent(copy.en.warned);

		await edit('Prohibit sending (MiB)', '4095');
		expect(quota).toHaveTextContent(copy.en.unordered);
		expect(screen.getByLabelText('Prohibit sending (MiB)')).toHaveAccessibleDescription(copy.en.unordered);
		await edit('Prohibit sending (MiB)', '4096');
		expect(quota).toHaveTextContent(copy.en.sendBlocked);
	});

	it('keeps edited values and localized recipient rows when switching languages', async () => {
		render(Page);
		await edit('Mailbox usage (MiB)', '0');
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(text.title);
			expect(result(text.quota)).toHaveTextContent(text.belowWarning);
			const table = screen.getByRole('table', { name: text.tracking });
			expect(table).toHaveAccessibleDescription(text.redaction);
			expect(within(table).getAllByRole('rowheader').map(cell => cell.textContent))
				.toEqual([1, 2, 3, 4].map(n => `${text.recipient} ${n}`));
			expect(within(table).getAllByRole('cell').map(cell => cell.textContent?.trim()))
				.toEqual([text.bounced, text.deferred, text.queued, text.delivered]);
		}
	});
});
