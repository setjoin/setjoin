import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import { impersonating } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';

const member = { accountType: 'member' } as const;
const { en } = copy;

beforeEach(() => {
	resetStores();
	setLocale('en');
	sessionResolved.set(true);
	impersonating.set(false);
});

afterEach(() => {
	cleanup();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	setLocale('en');
});

describe('/office/grid/calc', () => {
	it('withholds all inputs during discovery and after Drive access is revoked', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, member);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(en.checking);
		sessionResolved.set(true);
		await tick();
		expect(screen.getAllByRole('region')).toHaveLength(5);
		jmapSession.set(null);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(en.denied);
	});

	it('denies guests even with Drive enabled', async () => {
		await renderAsUser(Page, {}, member, { isGuest: true });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(en.denied);
	});

	it('counts separators toward the 255-character limit for inline validation lists', async () => {
		await renderAsUser(Page, {}, member);
		const table = within(screen.getByRole('region', { name: en.table }));
		await fireEvent.change(table.getByLabelText(en.kind), { target: { value: 'list' } });
		const choices = table.getByLabelText(en.choices);
		const limit = 'A'.repeat(127) + ',' + 'B'.repeat(127);
		await fireEvent.input(choices, { target: { value: limit } });
		expect(table.getByRole('status')).toHaveTextContent(en.validRule);
		await fireEvent.input(choices, { target: { value: limit + 'B' } });
		expect(table.getByRole('status')).toHaveTextContent(en.badList);
	});

	it('replaces successful results immediately when any example becomes invalid', async () => {
		await renderAsUser(Page, {}, member);
		const region = (name: string) => within(screen.getByRole('region', { name }));
		const calc = region(en.calculation);
		await fireEvent.change(calc.getByLabelText(en.mode), { target: { value: 'manual' } });
		expect(calc.getByText(en.manualHint)).toBeVisible();
		await fireEvent.click(calc.getByRole('checkbox', { name: en.iterate }));
		expect(calc.getByText(en.converged)).toBeVisible();
		await fireEvent.input(calc.getByLabelText(en.count), { target: { value: '0' } });
		expect(calc.getByLabelText(en.count)).toHaveAttribute('aria-invalid', 'true');
		expect(calc.queryByText(en.converged)).toBeNull();

		const spill = region(en.spill);
		await fireEvent.input(spill.getByLabelText(en.occupied), { target: { value: 'D5' } });
		expect(spill.getByRole('status')).toHaveTextContent(en.blocked);
		expect(spill.getByRole('status')).toHaveTextContent('D5');

		const table = region(en.table);
		await fireEvent.change(table.getByLabelText(en.kind), { target: { value: 'list' } });
		await fireEvent.input(table.getByLabelText(en.choices), { target: { value: 'A,a' } });
		expect(table.getByRole('status')).toHaveTextContent(en.badList);

		const limits = region(en.limits);
		expect(limits.getByText(en.atCap)).toBeVisible();
		await fireEvent.input(limits.getByLabelText(en.cells), { target: { value: '1000001' } });
		expect(limits.getByText(en.overCap)).toBeVisible();

		const solver = region(en.solver);
		expect(solver.getByRole('status')).toHaveTextContent(en.feasible);
		await fireEvent.input(solver.getByLabelText(en.target), { target: { value: '' } });
		expect(solver.getByRole('status')).toHaveTextContent(en.unknown);
		expect(solver.getByRole('status')).not.toHaveTextContent('16');
		await fireEvent.click(screen.getByRole('button', { name: en.reset }));
		expect(solver.getByRole('status')).toHaveTextContent('16');
		expect(spill.getByRole('status')).toHaveTextContent(en.clear);
		expect(table.getByRole('status')).toHaveTextContent('Orders[Units]');
	});

	it('keeps focused inputs across language changes and clears them on session replacement', async () => {
		await renderAsUser(Page, {}, member);
		const anchor = screen.getByLabelText(en.anchor);
		anchor.focus();
		await fireEvent.input(anchor, { target: { value: 'X5' } });
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByLabelText(copy[language].anchor)).toBe(anchor);
			expect(anchor).toHaveFocus();
			expect(anchor).toHaveValue('X5');
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(copy[language].title);
		}
		jmapSession.update((session) => session && { ...session });
		await tick();
		expect(screen.getByLabelText(copy.de.anchor)).toHaveValue('B2');
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
	});
});
