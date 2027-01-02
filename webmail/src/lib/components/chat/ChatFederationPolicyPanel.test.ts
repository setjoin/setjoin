import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ChatFederationPolicyPanel, { type ChatFederationPolicy } from './ChatFederationPolicyPanel.svelte';
import panelSource from './ChatFederationPolicyPanel.svelte?raw';

const policy: ChatFederationPolicy = {
	localDomain: 'home.test',
	enabled: true,
	allowedDomains: ['partner.test', 'studio.test'],
	blockedDomains: ['blocked.test'],
	guestSandbox: { canPost: true, canUploadToDrive: false, canManageMembers: false },
	attachmentGate: 'required',
};

function trigger() {
	return screen.getByRole('button', { name: 'Disable federation' });
}

async function openDialog() {
	await fireEvent.click(trigger());
	return screen.getByRole('dialog', { name: 'Disable chat federation?' });
}

function confirmButton() {
	return screen.getByRole('button', { name: 'Confirm and disconnect' });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ChatFederationPolicyPanel', () => {
	function style(selector: string, forced?: 'none' | 'active') {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === `(forced-colors: ${forced})`);
		const rules = forced ? media?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
	}

	it('keeps the status dot visible and at full size in forced colors', () => {
		expect(style('strong::before')).toMatchObject({ width: 'var(--space-2)', height: 'var(--space-2)' });
		const dot = style("[role='status'] strong::before", 'active');
		expect(dot?.getPropertyValue('forced-color-adjust')).toBe('none');
		expect(dot?.background).toMatch(/^canvastext$/i);
	});

	it('uses the AA-tested danger pair when the available secondary action is pressed', () => {
		// theme/tokens.test.ts checks this pair at 4.5:1 in both themes.
		expect(style('.actions :global(.sj-btn)')?.color).toBe('var(--danger-fg)');
		expect(style(".actions :global(.sj-btn:active:not([aria-disabled='true']))", 'none')?.background)
			.toBe('var(--danger-bg)');
	});

	it('separates exact allow rules from blocks and shows guest permissions without granting management', () => {
		render(ChatFederationPolicyPanel, { policy });
		expect(screen.getByRole('region', { name: 'Chat federation' })).toHaveTextContent('home.test');
		expect(screen.getByRole('status')).toHaveTextContent('Federation enabled');
		const allowed = screen.getByRole('list', { name: 'Allowed domains' });
		expect(within(allowed).getAllByRole('listitem').map(item => item.textContent))
			.toEqual(['partner.test', 'studio.test']);
		expect(screen.getByRole('list', { name: 'Blocked domains' })).toHaveTextContent('blocked.test');
		expect(screen.getByText(/Blocks also cover subdomains/)).toBeVisible();
		expect(screen.getByText('Post messages').nextElementSibling).toHaveTextContent('Allowed');
		expect(screen.getByText('Upload to Drive').nextElementSibling).toHaveTextContent('Blocked');
		expect(screen.getByText('Manage members').nextElementSibling).toHaveTextContent('Blocked');
		expect(screen.getByText(/must pass a data loss prevention check/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['pending', 'Attachments are blocked while the check is pending.'],
		['blocked', 'Blocked'],
		['unavailable', 'DLP checks are unavailable. Attachments are blocked.'],
	] as const)('shows the %s attachment gate without promising access', (attachmentGate, message) => {
		render(ChatFederationPolicyPanel, { policy: { ...policy, attachmentGate } });
		expect(screen.getByText('Attachment checks (DLP)').nextElementSibling).toHaveTextContent(message);
	});

	it('distinguishes empty lists and disabled federation from an unavailable policy', async () => {
		const onKillSwitch = vi.fn();
		const { rerender } = render(ChatFederationPolicyPanel, {
			policy: { ...policy, enabled: false, allowedDomains: [], blockedDomains: [] }, onKillSwitch,
		});
		expect(screen.getByRole('status')).toHaveTextContent('Federation disabled');
		expect(screen.getAllByText('None')).toHaveLength(2);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ policy: null });
		expect(screen.getByRole('status')).toHaveTextContent('Federation policy unavailable');
		expect(screen.queryByText('Guest sandbox')).toBeNull();
		expect(screen.queryByText('home.test')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onKillSwitch).not.toHaveBeenCalled();
	});

	it('isolates domain text, strips controls and never uses a rewritten tenant as an action target', () => {
		const { container } = render(ChatFederationPolicyPanel, {
			policy: {
				...policy, localDomain: 'ho\u202eme.test',
				allowedDomains: ['\u2066مثال\u2069.test\u0000'], blockedDomains: ['<b>\u0085bad</b>\u200f.test'],
			},
			onKillSwitch: vi.fn(),
		});
		expect([...container.querySelectorAll('bdi[dir="auto"]')].map(node => node.textContent))
			.toEqual(['home.test', 'مثال.test', '<b>bad</b>.test']);
		expect(container.querySelector('b')).toBeNull();
		expect(container.innerHTML).not.toMatch(/[\p{Cc}\p{Cf}]/u);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ reason: 'a control-only name', allowedDomains: ['\u200f'] },
		{ reason: 'an oversized name', allowedDomains: ['x'.repeat(254)] },
		{ reason: 'an oversized list', allowedDomains: Array<string>(257).fill('partner.test') },
	])('fails closed on $reason', ({ allowedDomains }) => {
		render(ChatFederationPolicyPanel, { policy: { ...policy, allowedDomains }, onKillSwitch: vi.fn() });
		expect(screen.getByRole('status')).toHaveTextContent('Federation policy unavailable');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names the tenant and impact, traps focus, and restores the trigger on Cancel or Escape', async () => {
		const onKillSwitch = vi.fn();
		render(ChatFederationPolicyPanel, { policy, onKillSwitch });
		expect(trigger()).toHaveAccessibleDescription('home.test');
		const dialog = await openDialog();
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(within(dialog).getByText('home.test')).toHaveAttribute('dir', 'auto');
		expect(confirmButton()).toHaveAccessibleDescription(/home\.test.*across all channels.*Local sessions will stay connected/);
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(confirmButton()).toHaveFocus();
		await fireEvent.keyDown(confirmButton(), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger()).toHaveFocus();
		await openDialog();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(trigger()).toHaveFocus();
		expect(onKillSwitch).not.toHaveBeenCalled();
	});

	it('dispatches once on explicit confirmation and waits for the authoritative policy', async () => {
		let finish!: () => void;
		const request = new Promise<void>(resolve => { finish = resolve; });
		const onKillSwitch = vi.fn(() => request);
		const { rerender } = render(ChatFederationPolicyPanel, { policy, onKillSwitch });
		await openDialog();
		expect(onKillSwitch).not.toHaveBeenCalled();
		const button = confirmButton();
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onKillSwitch).toHaveBeenCalledExactlyOnceWith('home.test');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger()).toHaveFocus();
		expect(trigger()).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Requesting shutdown');
		await rerender({ policy: { ...policy } });
		expect(trigger()).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Requesting shutdown');
		await fireEvent.click(trigger());
		expect(screen.queryByRole('dialog')).toBeNull();
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/Federation enabled.*Waiting for an updated policy/);
		await fireEvent.click(trigger());
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ policy: { ...policy, enabled: false } });
		expect(screen.getByRole('status')).toHaveTextContent(/^Federation disabled$/);
		expect(screen.getByRole('heading', { name: 'Chat federation' })).toHaveFocus();
	});

	it('requires a new confirmation after failure and hides callback details', async () => {
		const onKillSwitch = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private details')).mockResolvedValueOnce(undefined);
		render(ChatFederationPolicyPanel, { policy, onKillSwitch });
		await openDialog();
		await fireEvent.click(confirmButton());
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm the change');
		expect(screen.queryByText(/private details/)).toBeNull();
		expect(trigger()).toHaveFocus();
		await openDialog();
		expect(onKillSwitch).toHaveBeenCalledTimes(1);
		await fireEvent.click(confirmButton());
		expect(onKillSwitch).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each([
		{ change: 'policy loss', props: { policy: null } },
		{ change: 'shutdown', props: { policy: { ...policy, enabled: false } } },
		{ change: 'permission loss', props: { onKillSwitch: undefined } },
	])('closes the dialog and focuses the stable heading on $change', async ({ props }) => {
		const onKillSwitch = vi.fn();
		const { rerender } = render(ChatFederationPolicyPanel, { policy, onKillSwitch });
		await openDialog();
		confirmButton().focus();
		await rerender(props);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('heading', { name: 'Chat federation' })).toHaveFocus();
		expect(onKillSwitch).not.toHaveBeenCalled();
	});

	it('invalidates confirmation on a new snapshot and ignores late results across tenants', async () => {
		let fail!: () => void;
		const request = new Promise<void>((_, reject) => { fail = () => reject(new Error('late')); });
		const onKillSwitch = vi.fn(() => request);
		const { rerender } = render(ChatFederationPolicyPanel, { policy, onKillSwitch });
		await openDialog();
		await rerender({ policy: { ...policy, blockedDomains: [] } });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger()).toHaveFocus();
		await openDialog();
		await fireEvent.click(confirmButton());
		await rerender({ policy: { ...policy, localDomain: 'other.test' } });
		const dialog = await openDialog();
		fail();
		await tick();
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('other.test');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(onKillSwitch).toHaveBeenCalledExactlyOnceWith('home.test');
	});

	it('does not move focus from another panel when an unfocused action disappears', async () => {
		const { rerender } = render(ChatFederationPolicyPanel, { policy, onKillSwitch: vi.fn() });
		const first = trigger();
		render(ChatFederationPolicyPanel, { policy, onKillSwitch: vi.fn() });
		const other = screen.getAllByRole('button').find(button => button !== first);
		other?.focus();
		await rerender({ policy: null });
		expect(other).toHaveFocus();
	});

	it('keeps confirmation open while switching to formal Chinese and German copy', async () => {
		render(ChatFederationPolicyPanel, { policy, onKillSwitch: vi.fn() });
		const panel = screen.getByRole('region');
		expect(panel).toHaveAttribute('lang', 'en');
		const dialog = await openDialog();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(dialog).toHaveAccessibleName('要停用聊天联合吗？');
		expect(dialog).toHaveTextContent('您将断开');
		expect(screen.getByRole('button', { name: '确认并断开连接' })).toBeVisible();
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(dialog).toHaveAccessibleName('Chatföderation deaktivieren?');
		expect(dialog).toHaveTextContent('Sie trennen');
		expect(screen.getByRole('button', { name: 'Bestätigen und trennen' })).toBeVisible();
		expect(dialog).toHaveFocus();
	});
});
