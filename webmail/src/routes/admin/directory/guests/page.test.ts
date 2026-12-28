import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';

const { en } = copy;

function renderPreview() {
	const { unmount } = render(Page);
	return {
		unmount,
		invite: screen.getByLabelText(en.inviteExpiry),
		account: screen.getByLabelText(en.accountExpiry),
		role: screen.getByRole('combobox', { name: en.role }),
		badge: screen.getByRole('checkbox', { name: en.showBadge }),
		disclosure: screen.getByRole('checkbox', { name: en.accepted }),
		status: screen.getByRole('status')
	};
}

function expectExpiryError(field: HTMLElement, reason: keyof typeof en.reasons, hint: string) {
	expect(field).toHaveAttribute('aria-invalid', 'true');
	expect(field).toHaveAttribute('aria-describedby', `${reason} ${field.id}-hint`);
	expect(field).toHaveAccessibleDescription(`${en.reasons[reason]} ${hint}`);
}

describe('guest access preview page', () => {
	const fetchSpy = vi.fn();

	beforeEach(() => {
		vi.stubGlobal('fetch', fetchSpy.mockClear());
		vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
		vi.setSystemTime(new Date('2028-02-28T12:00:45Z'));
	});

	afterEach(() => {
		cleanup();
		vi.useRealTimers();
		vi.unstubAllGlobals();
		setLocale('en');
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('requires disclosure, the External badge and the Guest role for access', async () => {
		const { badge, disclosure, role, status } = renderPreview();
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(en.blocked);
		expect(status).toHaveTextContent(en.reasons.disclosureRequired);
		expect(disclosure).not.toBeChecked();
		expect(badge).toBeChecked();
		expect(screen.getByText('External')).toBeVisible();

		await fireEvent.click(disclosure);
		expect(status).toHaveTextContent(en.allowed);
		await fireEvent.click(badge);
		expect(screen.queryByText('External')).not.toBeInTheDocument();
		expect(status).toHaveTextContent(en.reasons.externalBadgeRequired);
		await fireEvent.click(badge);
		expect(screen.getByText('External')).toBeVisible();
		expect(status).toHaveTextContent(en.allowed);

		await fireEvent.change(role, { target: { value: 'member' } });
		expect(status).toHaveTextContent(en.blocked);
		expect(role).toHaveAttribute('aria-invalid', 'true');
		expect(role).toHaveAttribute('aria-describedby', 'guestRoleRequired');
		expect(role).toHaveAccessibleDescription(en.reasons.guestRoleRequired);
		await fireEvent.change(role, { target: { value: 'guest' } });
		expect(role).toHaveAttribute('aria-invalid', 'false');
		expect(role).not.toHaveAttribute('aria-describedby');
		expect(status).toHaveTextContent(en.allowed);
		expect(screen.queryByRole('list')).not.toBeInTheDocument();
	});

	it('keeps expiry hints alongside errors and resets all controls from the current UTC minute', async () => {
		const { invite, account, role, badge, disclosure, status } = renderPreview();
		await fireEvent.input(invite, { target: { value: '' } });
		await fireEvent.input(account, { target: { value: '' } });
		expectExpiryError(invite, 'invalidInviteExpiry', en.inviteHint);
		expectExpiryError(account, 'invalidAccountExpiry', en.accountHint);
		await fireEvent.change(role, { target: { value: 'member' } });
		await fireEvent.click(badge);
		await fireEvent.click(disclosure);

		vi.setSystemTime(new Date('2028-02-28T12:05:30Z'));
		await fireEvent.click(screen.getByRole('button', { name: en.reset }));
		expect(invite).toHaveValue('2028-02-29T12:05');
		expect(account).toHaveValue('2028-03-29T12:05');
		for (const field of [invite, account]) {
			expect(field).toHaveAttribute('aria-invalid', 'false');
			expect(field).toHaveAttribute('aria-describedby', `${field.id}-hint`);
		}
		expect(role).toHaveValue('guest');
		expect(role).not.toHaveAttribute('aria-describedby');
		expect(badge).toBeChecked();
		expect(screen.getByText('External')).toBeVisible();
		expect(disclosure).not.toBeChecked();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(status).toHaveTextContent(en.reasons.disclosureRequired);
	});

	it('refreshes at the minute boundary and on visibilitychange, then stops on unmount', async () => {
		const { invite, account, disclosure, status, unmount } = renderPreview();
		await fireEvent.input(invite, { target: { value: '2028-02-28T12:01' } });
		await fireEvent.input(account, { target: { value: '2028-02-28T12:02' } });
		await fireEvent.click(disclosure);
		await vi.advanceTimersByTimeAsync(14_999);
		expect(status).toHaveTextContent(en.allowed);
		await vi.advanceTimersByTimeAsync(1);
		expect(status).toHaveTextContent(en.blocked);
		expectExpiryError(invite, 'inviteExpired', en.inviteHint);
		expect(account).toHaveAttribute('aria-invalid', 'false');
		expect(vi.getTimerCount()).toBe(1);

		// Simulate a suspended tab whose timeout never ran at the account cutoff.
		vi.setSystemTime(new Date('2028-02-28T12:03:30Z'));
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		expectExpiryError(account, 'accountExpired', en.accountHint);
		expect(vi.getTimerCount()).toBe(1);

		unmount();
		expect(vi.getTimerCount()).toBe(0);
		document.dispatchEvent(new Event('visibilitychange'));
		expect(vi.getTimerCount()).toBe(0);
		await vi.advanceTimersByTimeAsync(60_000);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('switches language, formal address, badge and guidance in place', async () => {
		const { role, status } = renderPreview();
		await fireEvent.change(role, { target: { value: 'member' } });
		for (const [locale, address, external] of [
			['zh', '您', '外部'],
			['de', 'Sie', 'Extern'],
			['en', 'Try different settings', 'External']
		] as const) {
			setLocale(locale);
			await tick();
			const labels = copy[locale];
			expect(screen.getByRole('region', { name: labels.title })).toHaveAttribute('lang', locale);
			expect(screen.getByText(labels.intro)).toHaveTextContent(address);
			expect(screen.getByText(external)).toBeVisible();
			expect(screen.getByRole('combobox', { name: labels.role })).toBe(role);
			expect(role).toHaveValue('member');
			expect(role).toHaveAccessibleDescription(labels.reasons.guestRoleRequired);
			expect(status).toHaveTextContent(labels.blocked);
		}
	});
});
