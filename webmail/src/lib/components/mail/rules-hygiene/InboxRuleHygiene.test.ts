import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import type { InboxRule, InboxRuleSnapshot } from './hygiene';
import InboxRuleHygiene from './InboxRuleHygiene.svelte';

const viewer = { tenantId: 'tenant', userId: 'owner', mailboxId: 'inbox' };
const first: InboxRule = {
	scope: viewer, id: 1, priority: 1, name: 'News', enabled: true, stopProcessing: false,
	matchClasses: ['updates'], locationKey: 'archive', forwards: []
};
const destination = { external: true, silent: true, address: 'hidden-recipient' };
const second: InboxRule = {
	...first, id: 2, priority: 2, name: '<em>Invoices</em>', locationKey: 'inbox',
	forwards: [destination], reentersRuleId: 2, stopProcessing: true
};
const snapshot: InboxRuleSnapshot = {
	scope: viewer, revision: 'v1', diagnosticsEnabled: true,
	rules: [first, second, { ...first, id: 3, priority: 3, name: 'Receipts' }]
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('inbox rule review panel', () => {
	it('shows all four findings with explanatory text and no destination data or write controls', () => {
		const { container } = render(InboxRuleHygiene, { viewer, snapshot });
		const region = screen.getByRole('region', { name: 'Inbox rule review' });
		expect(within(region).getByRole('status')).toHaveTextContent('4 issues to review');
		const rows = within(region).getAllByRole('listitem');
		expect(rows).toHaveLength(4);
		expect(rows[0]).toHaveTextContent('Blocked in preview');
		expect(rows[0]).toHaveTextContent('without notifying you');
		expect(rows[0]).toHaveTextContent('<em>Invoices</em>');
		expect(rows[1]).toHaveTextContent('Rule 1 (News)');
		expect(rows[2]).toHaveTextContent('Rule never runs');
		expect(rows[2]).toHaveTextContent('Rule 2 (<em>Invoices</em>)');
		expect(rows[3]).toHaveTextContent('Forwarding loop');
		expect(container.querySelector('em')).toBeNull();
		expect(region).not.toHaveTextContent(destination.address);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates the same accessible region and all four messages on a locale change', async () => {
		render(InboxRuleHygiene, { viewer, snapshot });
		const region = screen.getByRole('region');
		for (const lang of ['zh', 'de', 'en'] as const) {
			setLocale(lang);
			await tick();
			const words = copy[lang];
			expect(region).toHaveAttribute('lang', lang);
			expect(region).toHaveAccessibleName(words.title);
			expect(region).toHaveTextContent(words.blocked);
			expect(region).toHaveTextContent(words.summary(4));
			for (const message of Object.values(words.findings)) {
				expect(within(region).getByRole('heading', { name: message.title })).toBeVisible();
			}
			if (lang === 'zh') expect(region).toHaveTextContent('请您');
			if (lang === 'de') expect(region).toHaveTextContent('Sie');
		}
	});

	it('withdraws results on a scope change and hides the panel when disabled', async () => {
		const view = render(InboxRuleHygiene, { props: { viewer, snapshot } });
		await view.rerender({ viewer: { ...viewer, userId: 'other' } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		expect(view.container).not.toHaveTextContent('Invoices');
		await view.rerender({ viewer, snapshot: { ...snapshot, diagnosticsEnabled: false } });
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('never reports a clean result for incomplete evidence or no enabled rules', async () => {
		const view = render(InboxRuleHygiene, { props: { viewer, snapshot: { ...snapshot, rules: [first] } } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(copy.en.clear);
		await view.rerender({ snapshot: { ...snapshot, rules: [{ ...first, matchClasses: [] }] } });
		expect(status).toHaveTextContent(copy.en.incomplete);
		expect(status).not.toHaveTextContent(copy.en.clear);
		await view.rerender({ snapshot: { ...snapshot, rules: [{ ...first, enabled: false }] } });
		expect(status).toHaveTextContent(copy.en.empty);
		expect(screen.queryByRole('list')).toBeNull();
	});
});
