import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';
import { snapshot } from './preview';

const { en } = copy;
const chain = (name: string) => screen.getByRole('article', { name });

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch);
	vi.unstubAllGlobals();
	setLocale('en');
	expect(requests).not.toHaveBeenCalled();
});

describe('certificate chain preview page', () => {
	it('filters the sample chains and announces the visible count', async () => {
		render(Page);
		const filter = screen.getByRole('combobox', { name: en.filter });
		const count = screen.getByRole('status');
		expect(filter).toHaveValue('all');
		expect(count).toHaveTextContent('Chains shown 4 / 4');

		for (const [value, names] of [
			['review', [en.signing, en.tlsServer]],
			['denied', [en.tlsClient]],
			['clear', [en.encryption]],
			['all', [en.signing, en.tlsServer, en.tlsClient, en.encryption]]
		] as const) {
			await fireEvent.change(filter, { target: { value } });
			expect(screen.getAllByRole('article')).toHaveLength(names.length);
			for (const name of names) expect(chain(name)).toBeVisible();
			expect(count).toHaveTextContent(`Chains shown ${names.length} / 4`);
		}
	});

	it('shows certificate and CRL findings only on the relevant chains', () => {
		render(Page);
		const signing = within(chain(en.signing));
		expect(signing.getByText(en.expired)).toBeVisible();
		expect(signing.getByText(en.weakKey)).toBeVisible();
		expect(signing.getByText(en.current)).toBeVisible();

		const server = within(chain(en.tlsServer));
		expect(server.getByText(en.unpinned)).toBeVisible();
		expect(server.getByText(en.issuerUnpinned)).toBeVisible();
		expect(server.getByText(en.stale)).toBeVisible();

		const denied = chain(en.tlsClient);
		expect(denied).toHaveTextContent(en.crossTenant);
		expect(denied.querySelector('dl')).toBeNull();

		const clear = within(chain(en.encryption));
		expect(clear.getAllByText(en.pinned)).toHaveLength(2);
		expect(clear.getByText(en.current)).toBeVisible();
	});

	it('pairs each chain status with its badge variant and dot', () => {
		render(Page);
		for (const [name, status, variant] of [
			[en.signing, en.review, 'warning'],
			[en.tlsServer, en.review, 'warning'],
			[en.tlsClient, en.denied, 'danger'],
			[en.encryption, en.clear, 'success']
		]) {
			const badge = within(chain(name)).getByText(status);
			expect(badge).toHaveClass('badge');
			expect(badge.getAttribute('style')).toContain(`var(--${variant}-fg)`);
			expect(badge.querySelector('.badge__dot')).toBeInTheDocument();
		}
	});

	it('switches language, formal guidance and UTC dates without losing the filter', async () => {
		render(Page);
		const region = screen.getByRole('region', { name: en.title });
		const filter = screen.getByRole('combobox', { name: en.filter });
		await fireEvent.change(filter, { target: { value: 'denied' } });

		for (const language of ['en', 'zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const labels = copy[language];
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(labels.title);
			expect(filter).toHaveAccessibleName(labels.filter);
			expect(filter).toHaveDisplayValue(labels.denied);
			const intro = screen.getByText(labels.intro);
			const denied = chain(labels.tlsClient);
			expect(denied).toHaveTextContent(labels.crossTenant);
			if (language === 'zh') expect(intro).toHaveTextContent('您');
			if (language === 'de') expect(intro).toHaveTextContent(/\bSie\b/);

			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			});
			expect(screen.getByText(date.format(snapshot))).toBeVisible();
		}
	});
});
