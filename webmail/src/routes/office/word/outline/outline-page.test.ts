import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale } from '$lib/i18n';
import { impersonating } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';

const member = { accountType: 'member' } as const;
const drive = { effectiveCapabilities: { apps: { drive: true }, features: {} } };
const openPage = () => renderAsUser(Page, {}, member, drive);

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	impersonating.set(false);
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.unstubAllGlobals();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	setLocale('en');
	expect(requests).toBe(0);
});

describe('read-only Word outline', () => {
	it('shows accessible navigation and all alternatives without a merge action', async () => {
		await openPage();
		const toc = screen.getByRole('navigation', { name: copy.en.toc });
		const links = within(toc).getAllByRole('link');
		expect(links).toHaveLength(3);
		for (const link of links) {
			const fragment = link.getAttribute('href');
			expect(fragment).toMatch(/^#/);
			const target = document.getElementById(fragment?.slice(1) ?? '');
			expect(target).toHaveRole('heading');
			expect(link).toHaveTextContent(target?.textContent ?? '');
		}
		const comparison = screen.getByRole('region', { name: copy.en.merge });
		for (const text of ['Start at 08:00.', 'Start at 12:00.', 'Start at 18:00.', 'Conflict']) {
			expect(within(comparison).getByText(text)).toBeVisible();
		}
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('withdraws the entire preview on invalid input and recovers on a fresh selection', async () => {
		await openPage();
		const select = screen.getByRole('combobox', { name: copy.en.example });
		const status = screen.getByRole('status');
		select.focus();
		for (const [value, issue] of [
			['invalidLevel', 'outline'], ['missingNote', 'note'], ['missingSource', 'citation'],
			['misnumbered', 'numbering'], ['staleBase', 'stale']
		] as const) {
			await fireEvent.change(select, { target: { value } });
			expect(status).toHaveTextContent(copy.en.issues[issue]);
			expect(screen.queryByRole('region')).toBeNull();
			expect(screen.queryByRole('navigation')).toBeNull();
			expect(screen.queryByText(copy.en.sample.morning)).toBeNull();
			expect(select).toHaveFocus();
		}
		await fireEvent.change(select, { target: { value: 'separate' } });
		expect(status).toHaveTextContent(copy.en.clear);
		expect(screen.getByRole('region', { name: copy.en.merge })).toBeVisible();
		expect(screen.queryByText(copy.en.outcomes.conflict)).toBeNull();
	});

	it('keeps the selected example and focus when the language changes', async () => {
		await openPage();
		const select = screen.getByRole('combobox');
		select.focus();
		await fireEvent.change(select, { target: { value: 'gap' } });
		for (const language of ['zh', 'de', 'en'] as const) {
			await switchLocale(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByRole('status')).toHaveTextContent(labels.skipped);
			expect(select).toHaveAccessibleName(labels.example);
			expect(select).toHaveValue('gap');
			expect(select).toHaveFocus();
		}
	});

	it('withholds samples during discovery and returns focus on loss of access', async () => {
		sessionResolved.set(false);
		await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.checking);
		expect(screen.queryByRole('combobox')).toBeNull();
		sessionResolved.set(true);
		await tick();
		screen.getByRole('combobox').focus();
		impersonating.set(true);
		await tick();
		expect(heading).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.denied);
		expect(screen.queryByRole('region')).toBeNull();
	});

	it.each([{ ...drive, isGuest: true }, { effectiveCapabilities: { apps: {}, features: {} } }])(
		'denies guest or missing Drive capability %#', async session => {
			await renderAsUser(Page, {}, member, session);
			expect(screen.getByRole('status')).toHaveTextContent(copy.en.denied);
			expect(screen.queryByRole('combobox')).toBeNull();
			expect(screen.queryByRole('link')).toBeNull();
		}
	);
});
