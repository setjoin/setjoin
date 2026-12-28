import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import SharedSendAsPreview from './SharedSendAsPreview.svelte';
import type { SharedMailboxSnapshot } from './preview';

const mailbox: SharedMailboxSnapshot = {
	name: 'Support',
	fullAccess: true,
	sendAs: false,
	sendOnBehalf: true,
	messageCopyForSentAsEnabled: true,
	messageCopyForSendOnBehalfEnabled: false
};

function permission(name: string) {
	return within(screen.getByRole('group', { name }));
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('SharedSendAsPreview', () => {
	it('pairs each sending identity with its own grant and shared Sent setting', () => {
		render(SharedSendAsPreview, { props: { mailbox } });
		const full = permission('Full access');
		expect(full.getByText('Granted')).toBeVisible();
		expect(full.getByText(/separate grant/)).toBeVisible();
		expect(full.queryByText(/Sent copy/)).toBeNull();
		const asMailbox = permission('Send as');
		expect(asMailbox.getByText('Not granted')).toBeVisible();
		expect(asMailbox.getByText(/only the shared mailbox/)).toBeVisible();
		expect(asMailbox.getByText('On')).toBeVisible();
		const behalf = permission('Send on behalf');
		expect(behalf.getByText('Granted')).toBeVisible();
		expect(behalf.getByText(/you sent the message on behalf/)).toBeVisible();
		expect(behalf.getByText('Off')).toBeVisible();
		expect(screen.getByText(/server decides/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it('clears old settings and identity on replacement and withdrawal', async () => {
		const { rerender } = render(SharedSendAsPreview, { props: { mailbox } });
		const replacement = {
			name: 'Sales', legacy: true, fullAccess: true, sendAs: false, sendOnBehalf: false,
			messageCopyForSendOnBehalfEnabled: true
		};
		await rerender({ mailbox: replacement });
		expect(screen.queryByText('Support')).toBeNull();
		expect(screen.getByRole('note')).toHaveTextContent('administrator');
		expect(screen.getAllByText('Not granted')).toHaveLength(2);
		expect(permission('Send as').getByText('Unknown')).toBeVisible();
		expect(permission('Send on behalf').getByText('On')).toBeVisible();
		await rerender({ mailbox: null });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByText('Sales')).toBeNull();
		expect(screen.queryByRole('group')).toBeNull();
		expect(screen.queryByRole('note')).toBeNull();
	});

	it('uses distinct labels for multiple mailboxes and renders names as isolated text', () => {
		render(SharedSendAsPreview, { props: { mailbox } });
		render(SharedSendAsPreview, { props: { mailbox: { ...mailbox, name: '<em>Sales</em>' } } });
		const sales = screen.getByRole('region', { name: /<em>Sales<\/em>/ });
		expect(sales.querySelector('em')).toBeNull();
		expect(within(sales).getByText('<em>Sales</em>')).toHaveAttribute('dir', 'auto');
		const ids = screen.getAllByRole('heading').map(heading => heading.id);
		expect(ids).toHaveLength(8);
		expect(ids).not.toContain('');
		expect(new Set(ids).size).toBe(ids.length);
	});

	it('updates formal copy, accessible names and flag labels in place', async () => {
		render(SharedSendAsPreview, { props: { mailbox } });
		const region = screen.getByRole('region', { name: /Shared mailbox permissions/ });
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName(/共享邮箱权限/);
		expect(permission('完全访问').getByText(/您/)).toBeVisible();
		expect(permission('以共享邮箱身份发送').getByText('开启')).toBeVisible();
		expect(permission('代表共享邮箱发送').getByText('关闭')).toBeVisible();
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName(/Berechtigungen/);
		expect(permission('Vollzugriff').getByText(/Sie/)).toBeVisible();
		expect(permission('Senden als').getByText('Ein')).toBeVisible();
		expect(permission('Senden im Auftrag von').getByText('Aus')).toBeVisible();
	});
});
