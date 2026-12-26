import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type SupervisionReviewItem } from './SupervisionReviewPanel.svelte';
import panelSource from './SupervisionReviewPanel.svelte?raw';

const item: SupervisionReviewItem = {
	id: 'review-37',
	sender: 'alice+audit@example.org',
	recipient: 'bob@company.test',
	conflictOfInterest: false,
	legalHold: false,
	sampled: true
};
const held = { ...item, id: 'review-81', legalHold: true, sampled: false, lexiconHit: true };

function actions(message = 'Message 1') {
	return within(screen.getByRole('group', { name: message }));
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Supervision queue', () => {
	it('identifies each row without exposing addresses, message content or queue keys', () => {
		const enriched = { ...item, subject: 'Private subject', body: 'Private body' };
		const { container } = render(Panel, { props: { items: [enriched, held], onDisposition: vi.fn() } });
		const panel = screen.getByRole('region', { name: 'Supervision review queue' });
		const rows = within(panel).getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent('Random sample');
		expect(rows[0]).not.toHaveTextContent(/Keyword match|Legal hold/);
		expect(rows[0]).toHaveTextContent(/Sender\s*a•••@e•••/);
		expect(rows[0]).toHaveTextContent(/Recipient\s*b•••@c•••/);
		expect(rows[1]).toHaveTextContent('Keyword match');
		const badge = within(rows[1]).getByText('Legal hold');
		expect(badge.querySelector('svg[aria-hidden="true"]')).toBeInTheDocument();
		expect(container.innerHTML).not.toMatch(/alice|bob|example\.org|company\.test|review-37|review-81|Private/i);
	});

	it('redacts absent or unsafe identities independently and never falls back to raw text', async () => {
		const { rerender, container } = render(Panel, { props: {
			items: [{ ...item, sender: null, recipient: undefined }]
		} });
		expect(screen.getAllByText('Redacted')).toHaveLength(2);
		await rerender({ items: [
			{ ...item, sender: 'Alice <alice@example.org>' },
			{ ...held, sender: 'a'.repeat(255) + '@example.org', recipient: 'bob@company.test, carol@example.org' }
		] });
		expect(screen.getAllByText('Redacted')).toHaveLength(3);
		expect(screen.getByText('b•••@c•••')).toBeVisible();
		expect(container.innerHTML).not.toMatch(/alice|bob|carol|aaaa|company\.test|example\.org/i);
	});

	it('distinguishes absent and empty pages and withdraws stale rows during loading, errors and revocation', async () => {
		const view = render(Panel, { props: { onDisposition: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Review queue unavailable.');
		await view.rerender({ items: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No messages are waiting for review.');
		await view.rerender({ items: [item] });
		expect(screen.getAllByRole('button')).toHaveLength(3);
		await view.rerender({ loading: true });
		expect(screen.getByRole('status', { name: /Loading the review queue/ })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('list')).toBeNull();
		await view.rerender({ loading: false, error: 'Sensitive transport details' });
		expect(screen.getByRole('alert')).toHaveTextContent('Could not load the review queue.');
		expect(view.container.innerHTML).not.toContain('Sensitive transport details');
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ error: null });
		expect(screen.getByText('a•••@e•••')).toBeVisible();
		await view.rerender({ items: null });
		expect(screen.getByRole('status')).toHaveTextContent('Review queue unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ reason: 'non-array', items: { length: 0 } },
		{ reason: 'missing item', items: [item, null] },
		{ reason: 'blank key', items: [item, { ...held, id: ' ' }] },
		{ reason: 'duplicate key', items: [item, { ...held, id: item.id }] },
		{ reason: 'oversized key', items: [{ ...item, id: 'x'.repeat(129) }] },
		{ reason: 'oversized page', items: Array.from({ length: 201 }, (_, i) => ({ ...item, id: String(i) })) }
	])('rejects the whole page for $reason', ({ items }) => {
		render(Panel, { props: { items: items as unknown as SupervisionReviewItem[], onDisposition: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Review queue unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Review decisions', () => {
	it('lets decision labels wrap at zoom and keeps both touch dimensions', () => {
		render(Panel, { props: { items: [item], onDisposition: vi.fn() } });
		expect(screen.getByRole('group', { name: 'Message 1' })).toHaveClass('actions');
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const isButton = (rule: CSSRule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.actions :global(button)';
		const base = rules.find(isButton);
		expect(base?.style.height).toBe('auto');
		expect(base?.style.minHeight).toBe('var(--control-height)');
		expect(base?.style.whiteSpace).toBe('normal');
		const media = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(pointer: coarse), (max-width: 767px)');
		const touch = Array.from(media?.cssRules ?? []).find(isButton);
		expect(touch?.style.minWidth).toBe('var(--touch-target-min)');
		expect(touch?.style.minHeight).toBe('var(--touch-target-min)');
	});

	it.each(['Approve', 'Escalate', 'Flag'] as const)('emits only the selected key and %s for a held message', async disposition => {
		const onDisposition = vi.fn();
		render(Panel, { props: { items: [item, held], onDisposition } });
		const button = actions('Message 2').getByRole('button', { name: disposition });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAccessibleDescription('Message 2');
		await fireEvent.click(button);
		expect(onDisposition.mock.calls).toEqual([[held.id, disposition]]);
		expect(screen.getByRole('status')).toHaveTextContent('Decision submitted.');
		for (const control of actions('Message 2').getAllByRole('button')) expect(control).toBeDisabled();
		for (const control of actions().getAllByRole('button')) expect(control).toBeEnabled();
	});

	it('blocks all actions on conflict, including synthetic clicks, without affecting other rows', async () => {
		const onDisposition = vi.fn();
		const view = render(Panel, { props: { items: [item, held], onDisposition } });
		await view.rerender({ items: [{ ...item, conflictOfInterest: true }, held] });
		expect(screen.getByRole('status')).toHaveTextContent('Conflict of interest');
		const controls = actions().getAllByRole('button');
		expect(controls).toHaveLength(3);
		for (const control of controls) {
			expect(control).toBeDisabled();
			expect(control).toHaveAccessibleDescription(/Message 1 Conflict of interest/);
			await fireEvent.click(control);
		}
		expect(onDisposition).not.toHaveBeenCalled();
		await fireEvent.click(actions('Message 2').getByRole('button', { name: 'Escalate' }));
		expect(onDisposition.mock.calls).toEqual([[held.id, 'Escalate']]);
	});

	it.each([
		{ conflictOfInterest: null }, { conflictOfInterest: undefined }, { conflictOfInterest: 'false' },
		{ legalHold: null }, { legalHold: 0 }
	])('requires explicit eligibility and hold information for %o', async overrides => {
		const onDisposition = vi.fn();
		render(Panel, { props: { items: [{ ...item, ...overrides } as SupervisionReviewItem], onDisposition } });
		expect(screen.getByRole('status')).toHaveTextContent('unknown');
		for (const button of actions().getAllByRole('button')) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(onDisposition).not.toHaveBeenCalled();
	});

	it('remains read only without a callback', () => {
		render(Panel, { props: { items: [item] } });
		expect(screen.getByRole('status')).toHaveTextContent('Read only');
		for (const button of actions().getAllByRole('button')) expect(button).toBeDisabled();
	});

	it('blocks competing decisions until the same key is refreshed after the callback settles', async () => {
		let finish!: () => void;
		const onDisposition = vi.fn(() => new Promise<void>(resolve => { finish = resolve; }));
		const view = render(Panel, { props: { items: [item], onDisposition } });
		await fireEvent.click(actions().getByRole('button', { name: 'Approve' }));
		expect(screen.getByRole('status')).toHaveTextContent('Submitting decision');
		await view.rerender({ items: [{ ...item }] });
		for (const button of actions().getAllByRole('button')) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(onDisposition).toHaveBeenCalledTimes(1);
		finish();
		expect(await screen.findByText(/Refresh the queue to check this message/)).toBeVisible();
		expect(actions().getByRole('button', { name: 'Flag' })).toBeDisabled();
		await view.rerender({ items: [{ ...item }] });
		expect(screen.queryByRole('status')).toBeNull();
		expect(actions().getByRole('button', { name: 'Flag' })).toBeEnabled();
	});

	it('does not attach an old failure to a new queue after access is withdrawn', async () => {
		let reject!: (reason: Error) => void;
		const request = new Promise<void>((_, fail) => { reject = fail; });
		const view = render(Panel, { props: { items: [item], onDisposition: () => request } });
		await fireEvent.click(actions().getByRole('button', { name: 'Approve' }));
		await view.rerender({ items: null });
		expect(screen.getByRole('status')).toHaveTextContent('Review queue unavailable.');
		await view.rerender({ items: [held] });
		reject(new Error('Private diagnostic'));
		await expect(request).rejects.toThrow('Private diagnostic');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		expect(actions().getByRole('button', { name: 'Approve' })).toBeEnabled();
	});

	it('hides rejected callback details and requires fresh evidence before retrying', async () => {
		const onDisposition = vi.fn().mockRejectedValue(new Error('Private diagnostic'));
		const view = render(Panel, { props: { items: [item], onDisposition } });
		await fireEvent.click(actions().getByRole('button', { name: 'Flag' }));
		expect(screen.getByRole('alert')).toHaveTextContent('Decision unconfirmed.');
		expect(view.container.innerHTML).not.toContain('Private diagnostic');
		for (const button of actions().getAllByRole('button')) expect(button).toBeDisabled();
		await view.rerender({ items: [{ ...item }] });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(actions().getByRole('button', { name: 'Flag' })).toBeEnabled();
	});

	it('updates labels in place and keeps disposition values independent of locale', async () => {
		const onDisposition = vi.fn();
		const view = render(Panel, { props: { items: [held, { ...item, conflictOfInterest: true }], onDisposition } });
		const approve = actions().getByRole('button', { name: 'Approve' });
		approve.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { name: '监督审核队列' })).toBeVisible();
		expect(screen.getByText('法律保留')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('利益冲突');
		expect(actions('邮件 1').getByRole('button', { name: '批准' })).toHaveFocus();
		setLocale('de');
		await tick();
		expect(screen.getByText('Rechtliche Aufbewahrungspflicht')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Interessenkonflikt');
		expect(actions('Nachricht 1').getByRole('button', { name: 'Genehmigen' })).toHaveFocus();
		await fireEvent.click(actions('Nachricht 1').getByRole('button', { name: 'Markieren' }));
		expect(onDisposition.mock.calls).toEqual([[held.id, 'Flag']]);
		await view.rerender({ items: null });
		expect(screen.getByRole('status')).toHaveTextContent('Warteschlange nicht verfügbar.');
	});
});
