import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import Page from './+page.svelte';

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
});

describe('local migration preview', () => {
	it('updates the review and discards stale custody without contacting a service', async () => {
		const network = vi.fn(() => { throw new Error('Unexpected network request'); });
		vi.stubGlobal('fetch', network);
		const { unmount } = render(Page);
		const status = within(screen.getByRole('status'));
		expect(status.getByText(copy.en.blocked)).toBeInTheDocument();
		expect(status.getByText('3')).toBeInTheDocument();
		expect(status.getByText('1')).toBeInTheDocument();
		expect(screen.getByText(copy.en.needsDecision)).toBeInTheDocument();

		const select = (name: string, value: string) =>
			fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
		await select(copy.en.driveLabel, 'cloud');
		await select(copy.en.teamsLabel, 'edited');
		await select(copy.en.ownerLabel + ' A1', 'retained');
		expect(status.getByText(copy.en.clear)).toBeInTheDocument();
		expect(status.getByText('0')).toBeInTheDocument();
		expect(status.getByText('2')).toBeInTheDocument();
		expect(screen.getByText('records-1')).toBeInTheDocument();

		await select(copy.en.mappingLabel, 'shared');
		expect(status.getByText(copy.en.blocked)).toBeInTheDocument();
		expect(screen.getAllByText(copy.en.rejected)).toHaveLength(2);
		expect(screen.getByText(copy.en.needsMapping)).toBeInTheDocument();
		expect(screen.queryByText('records-1')).not.toBeInTheDocument();
		await unmount();
		await tick();
		expect(network).not.toHaveBeenCalled();
	});

	it('preserves the selection across locale changes and uses formal guidance', async () => {
		render(Page);
		await fireEvent.change(screen.getByLabelText(copy.en.mappingLabel), { target: { value: 'duplicate' } });
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(Object.keys(text).sort()).toStrictEqual(Object.keys(copy.en).sort());
			expect(Object.values(text).every(value => value.trim().length > 0)).toBe(true);
			expect(screen.getByRole('heading', { level: 1, name: text.title })).toBeInTheDocument();
			expect(screen.getByLabelText(text.mappingLabel)).toHaveValue('duplicate');
			expect(screen.getAllByText(text.rejected)).toHaveLength(2);
			expect(screen.getByText(text.needsMapping)).toBeInTheDocument();
		}
		expect(copy.zh.intro).toContain('您');
		expect(copy.de.intro).toContain('Sie');
	});
});
