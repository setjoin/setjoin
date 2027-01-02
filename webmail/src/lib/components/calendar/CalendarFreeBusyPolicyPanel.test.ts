import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import CalendarFreeBusyPolicyPanel, { type CalendarFreeBusyPolicy } from './CalendarFreeBusyPolicyPanel.svelte';
import panelSource from './CalendarFreeBusyPolicyPanel.svelte?raw';

const policy: CalendarFreeBusyPolicy = {
	calendarName: 'Work',
	level: 'Limited',
	allowedDomains: ['partner.example'],
	blockedDomains: ['blocked.example']
};

afterEach(() => setLocale('en'));

describe('CalendarFreeBusyPolicyPanel', () => {
	it.each([
		['BusyOnly', 'Busy only'],
		['Limited', 'Limited details'],
		['Full', 'Full details'],
		['Private', 'Private events']
	] as const)('identifies %s without suggesting full external access', (level, label) => {
		render(CalendarFreeBusyPolicyPanel, { policy: { ...policy, level } });
		const panel = within(screen.getByRole('region', { name: 'Free/busy sharing' }));
		expect(panel.getByText('Current').closest('dt')).toHaveTextContent(label);
		expect(panel.getAllByRole('definition')).toHaveLength(4);
		expect(panel.getByText(/highest sharing level for external viewers/)).toBeVisible();
		expect(panel.getByText(/Others see only when you are busy/)).toBeVisible();
		expect(panel.getByText(/Event titles and locations/)).toBeVisible();
		expect(panel.getByText(/Delegates with full access.*attendees and notes/)).toBeVisible();
		expect(panel.getByText(/External viewers see only busy times.*permission to read private events/)).toBeVisible();
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('isolates untrusted text, strips controls and keeps markup literal', () => {
		const calendarName = '\u202eTeam\u2066\u0000\u0085 <em>East</em>\u200f';
		const { container } = render(CalendarFreeBusyPolicyPanel, { policy: { ...policy, calendarName } });
		expect(container.querySelector('em')).toBeNull();
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['Team <em>East</em>', 'partner.example', 'blocked.example']);
	});

	it('groups exact domains, deduplicates root dots and case, and gives blocks precedence', () => {
		render(CalendarFreeBusyPolicyPanel, {
			policy: {
				...policy,
				allowedDomains: ['PARTNER.example.', 'partner.example', 'Blocked.Example', 'sub.blocked.example'],
				blockedDomains: ['blocked.example.', 'BLOCKED.EXAMPLE']
			}
		});
		const names = (name: string) => within(screen.getByRole('list', { name }))
			.getAllByRole('listitem').map(item => item.textContent);
		expect(names('Allowed domains')).toEqual(['partner.example', 'sub.blocked.example']);
		expect(names('Blocked domains')).toEqual(['blocked.example']);
	});

	it('distinguishes an empty policy from missing data', () => {
		render(CalendarFreeBusyPolicyPanel, {
			policy: { ...policy, allowedDomains: [], blockedDomains: [] }
		});
		expect(screen.getByText(/External sharing is off/)).toBeVisible();
		expect(screen.getByText('No domains are explicitly blocked.')).toBeVisible();
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('does not focus an unavailable panel when another calendar has focus', async () => {
		const { rerender } = render(CalendarFreeBusyPolicyPanel, { policy, onEdit: vi.fn() });
		render(CalendarFreeBusyPolicyPanel, { policy: null, onRetry: vi.fn() });
		const retry = screen.getByRole('button', { name: 'Try again' });
		retry.focus();
		await rerender({ policy: null });
		expect(retry).toHaveFocus();
		expect(screen.getAllByRole('status')).toHaveLength(2);
		expect(screen.queryByRole('button', { name: 'Edit sharing policy' })).toBeNull();
	});

	it.each([
		{ level: 'Unknown' },
		{ allowedDomains: null },
		{ blockedDomains: [null] },
		{ allowedDomains: ['ok.example', 'bad\u202e.example'] },
		{ blockedDomains: ['blocked.example\n'] },
		{ allowedDomains: ['*.example'] },
		{ allowedDomains: ['a'.repeat(64) + '.example'] },
		{ blockedDomains: Array<string>(256).fill('blocked.example') }
	])('withholds the whole snapshot and edit action for invalid input %#', invalid => {
		render(CalendarFreeBusyPolicyPanel, {
			policy: { ...policy, ...invalid } as CalendarFreeBusyPolicy, onEdit: vi.fn()
		});
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByText('Work')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('retires the focused action on policy loss and offers only retry while unavailable', async () => {
		const onEdit = vi.fn();
		const onRetry = vi.fn();
		const { rerender } = render(CalendarFreeBusyPolicyPanel, { policy, onEdit, onRetry });
		const panel = screen.getByRole('region');
		const edit = screen.getByRole('button', { name: 'Edit sharing policy' });
		edit.focus();
		await fireEvent.click(edit);
		expect(onEdit).toHaveBeenCalledExactlyOnceWith();
		await rerender({ policy: { ...policy, level: 'BusyOnly' } });
		expect(edit).toHaveFocus();
		await rerender({ policy: null });
		expect(panel).toHaveFocus();
		expect(panel).not.toHaveTextContent(/Work|example|Busy only/);
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		const retry = screen.getByRole('button', { name: 'Try again' });
		retry.focus();
		await fireEvent.click(retry);
		expect(onRetry).toHaveBeenCalledExactlyOnceWith();
		expect(onEdit).toHaveBeenCalledTimes(1);
		await rerender({ policy });
		expect(panel).toHaveFocus();
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('keeps focus during a request, suppresses duplicates and ignores late failures', async () => {
		let reject!: (error: Error) => void;
		const onRetry = vi.fn(() => new Promise<void>((_, fail) => { reject = fail; }));
		const { rerender } = render(CalendarFreeBusyPolicyPanel, { policy: null, onRetry, onEdit: vi.fn() });
		const retry = screen.getByRole('button');
		retry.focus();
		await fireEvent.click(retry);
		expect(retry).toHaveFocus();
		expect(retry).toHaveAttribute('aria-disabled', 'true');
		await rerender({ onEdit: vi.fn() });
		expect(retry).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(retry);
		expect(onRetry).toHaveBeenCalledTimes(1);
		await rerender({ policy });
		reject(new Error('private detail'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'false');
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('keeps the pending edit and its failure when only the retry callback changes', async () => {
		const request = Promise.withResolvers<void>();
		const onEdit = vi.fn(() => request.promise);
		const { rerender } = render(CalendarFreeBusyPolicyPanel, { policy, onEdit });
		const edit = screen.getByRole('button');
		await fireEvent.click(edit);
		await rerender({ onRetry: vi.fn() });
		expect(edit).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(edit);
		expect(onEdit).toHaveBeenCalledOnce();
		request.reject(new Error('rejected'));
		expect(await screen.findByRole('alert')).toHaveTextContent('The request failed. Please try again.');
	});

	it('distinguishes failures and pending actions in both themes and forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, forced?: 'none' | 'active') {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === `(forced-colors: ${forced})`);
			const rules = forced ? media?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		expect(style('[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('[role="alert"]', 'active')?.color).toMatch(/^canvastext$/i);
		expect(style(".body :global(button[aria-disabled='true'][aria-busy='true'])", 'none')).toMatchObject({
			color: 'var(--text-secondary)', background: 'var(--surface-disabled)', borderColor: 'var(--border-disabled)'
		});
		expect(style(".body :global(button[aria-disabled='true'])", 'active')?.color).toMatch(/^graytext$/i);
	});

	it('reports a generic error and clears it on retry', async () => {
		const onRetry = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private detail')).mockResolvedValue(undefined);
		render(CalendarFreeBusyPolicyPanel, { policy: null, onRetry });
		const retry = screen.getByRole('button');
		await fireEvent.click(retry);
		expect(await screen.findByRole('alert')).toHaveTextContent('The request failed. Please try again.');
		expect(screen.queryByText(/private detail/)).toBeNull();
		await fireEvent.click(retry);
		expect(onRetry).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
	});

	it('updates formal copy in place and returns focus if the parent withdraws editing', async () => {
		const { rerender } = render(CalendarFreeBusyPolicyPanel, { policy, onEdit: vi.fn() });
		const edit = screen.getByRole('button');
		edit.focus();
		setLocale('zh');
		await tick();
		expect(edit).toHaveFocus();
		expect(edit).toHaveAccessibleName('编辑共享策略');
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/您最多/)).toBeVisible();
		expect(screen.getByRole('list', { name: '允许的域名' })).toHaveTextContent('partner.example');
		setLocale('de');
		await tick();
		expect(edit).toHaveFocus();
		expect(edit).toHaveAccessibleName('Freigaberichtlinie bearbeiten');
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText(/Sie können.*zugelassenen Domains.*Subdomains/)).toBeVisible();
		expect(screen.getByRole('list', { name: 'Zugelassene Domains' })).toHaveTextContent('partner.example');
		expect(screen.getByRole('list', { name: 'Gesperrte Domains' })).toHaveTextContent('blocked.example');
		await rerender({ policy: { ...policy, allowedDomains: [], blockedDomains: [] } });
		expect(screen.getByText(/Keine Domains zugelassen/)).toBeVisible();
		expect(screen.getByText('Keine Domains ausdrücklich gesperrt.')).toBeVisible();
		await rerender({ onEdit: undefined });
		expect(screen.getByRole('region')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
	});
});
