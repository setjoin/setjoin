import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { switchLocale } from '$lib/i18n';
import { copy } from './copy';
import Page from './+page.svelte';

afterEach(async () => {
	cleanup();
	await switchLocale('en');
});

describe('authentication profile preview', () => {
	it('shows the blocker and generation pair on the affected protocol only', async () => {
		await switchLocale('en');
		render(Page);
		const report = within(screen.getByRole('region', { name: copy.en.results }));
		expect(report.getAllByRole('row')).toHaveLength(8);
		const ews = report.getByRole('row', { name: /EWS/ });
		expect(ews).toHaveTextContent(copy.en.blockers.certificateExpired);
		expect(ews).toHaveTextContent('12 / 12');
		expect(ews).not.toHaveTextContent(copy.en.blockers.generationMismatch);
		const mapi = report.getByRole('row', { name: /MAPI\/HTTP/ });
		expect(mapi).toHaveTextContent('6 / 7');
		expect(mapi).toHaveTextContent(copy.en.blockers.generationMismatch);
		expect(mapi).not.toHaveTextContent(copy.en.blockers.certificateExpired);
		expect(screen.getByRole('status')).toHaveTextContent('Blocked 5');
		expect(screen.getByRole('status')).toHaveTextContent('Passed 2');
	});

	it('updates all rows and retains the selected scenario across locale changes', async () => {
		await switchLocale('en');
		render(Page);
		const select = screen.getByRole('combobox', { name: copy.en.scenario });
		await fireEvent.change(select, { target: { value: 'plaintext' } });
		for (const language of ['en', 'zh', 'de'] as const) {
			await switchLocale(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('region', { name: labels.title })).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByRole('combobox', { name: labels.scenario })).toHaveValue('plaintext');
			expect(screen.getAllByText(labels.blockers.plaintext)).toHaveLength(7);
			expect(screen.getByRole('status')).toHaveTextContent(labels.blocked + ' 7');
		}
		await fireEvent.change(select, { target: { value: 'corrected' } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.de.passed + ' 7');
		expect(screen.queryByText(copy.de.blockers.plaintext)).toBeNull();
		expect(screen.getAllByText(copy.de.passed)).toHaveLength(7);
	});

	it('uses formal address and provides the same blocker explanations in each locale', () => {
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toContain('Sie');
		for (const labels of Object.values(copy)) {
			expect(Object.keys(labels.blockers).sort()).toStrictEqual(Object.keys(copy.en.blockers).sort());
			for (const reason of Object.values(labels.blockers)) expect(reason.trim()).not.toBe('');
		}
	});
});
