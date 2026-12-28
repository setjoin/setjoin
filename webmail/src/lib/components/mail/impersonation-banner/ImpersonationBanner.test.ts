import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import ImpersonationBanner from './ImpersonationBanner.svelte';
import type { ExitRequest, MailAccess } from './policy';

const admin = {
	generation: 3, mailboxId: 'team', mailbox: 'team@example.test',
	impersonating: true, delegated: false,
} satisfies MailAccess;
const delegated = { ...admin, impersonating: false, delegated: true };
const personal = { ...admin, impersonating: false, mailboxId: 'primary', mailbox: 'owner@example.test' };
const button = (name: string) => screen.getByRole('button', { name });

function setup(access: MailAccess = admin) {
	const onExit = vi.fn<(request: ExitRequest) => Promise<void>>().mockResolvedValue(undefined);
	const remove = vi.fn();
	const save = vi.fn();
	const read = vi.fn();
	const actions = [
		{ id: 'remove', kind: 'destructive', label: 'Delete', run: remove },
		{ id: 'save', kind: 'export', label: 'Export', run: save },
		{ id: 'read', kind: 'standard', label: 'Read', run: read },
	] as const;
	const view = render(ImpersonationBanner, { props: { access, actions, onExit } });
	return { ...view, actions, onExit, remove, save, read };
}

afterEach(() => setLocale('en'));

describe('ImpersonationBanner', () => {
	it('shows no banner, commands or identity in a personal mailbox', () => {
		const { container } = setup(personal);
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(personal.mailbox);
	});

	it('announces the mailbox and guards both restricted commands during impersonation', async () => {
		const { remove, save, read } = setup({ ...admin, delegated: true });
		expect(screen.getByRole('region', { name: copy.en.impersonation })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.delegation);
		expect(screen.getByRole('alert')).toHaveTextContent(admin.mailbox);
		for (const label of ['Delete', 'Export']) {
			const control = button(label);
			expect(control).toBeDisabled();
			expect(control).toHaveAccessibleDescription(copy.en.restrictions);
			await fireEvent.click(control);
		}
		expect(remove).not.toHaveBeenCalled();
		expect(save).not.toHaveBeenCalled();
		await fireEvent.click(button('Read'));
		expect(read).toHaveBeenCalledOnce();
	});

	it('respects delegated permissions and exits to the primary mailbox in one click', async () => {
		const { actions, rerender, remove, save, onExit } = setup(delegated);
		await rerender({ actions: [{ ...actions[0], disabled: true }, actions[1]] });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.delegation);
		expect(screen.queryByText(copy.en.restrictions)).toBeNull();
		await fireEvent.click(button('Delete'));
		expect(remove).not.toHaveBeenCalled();
		await fireEvent.click(button('Export'));
		expect(save).toHaveBeenCalledOnce();
		await fireEvent.click(button(copy.en.returnToMailbox));
		expect(onExit).toHaveBeenCalledExactlyOnceWith({
			generation: 3, mailboxId: 'team', reset: 'primary-mailbox',
		});
		expect(button('Export')).toBeDisabled();
		await rerender({ access: personal });
		expect(screen.queryByRole('region')).toBeNull();
	});

	it('keeps the warning and blocks duplicate resets until the host retires the session', async () => {
		const { onExit, rerender } = setup();
		await fireEvent.click(button(copy.en.signOut));
		await rerender({ access: { ...admin } });
		expect(button(copy.en.exiting)).toBeDisabled();
		expect(button('Read')).toBeDisabled();
		expect(button('Delete')).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.restrictions);
		await fireEvent.click(button(copy.en.exiting));
		expect(onExit).toHaveBeenCalledExactlyOnceWith({
			generation: 3, mailboxId: 'team', reset: 'sign-out',
		});
		await rerender({ access: personal });
		expect(screen.queryByRole('alert')).toBeNull();
		await rerender({ access: admin });
		expect(button(copy.en.signOut)).toBeEnabled();
	});

	it('keeps the restrictions on failure, hides error details and permits retry', async () => {
		const { onExit, container } = setup();
		onExit.mockRejectedValueOnce(new Error('untrusted detail'));
		await fireEvent.click(button(copy.en.signOut));
		expect(await screen.findByText(copy.en.failed)).toBeVisible();
		expect(container).not.toHaveTextContent('untrusted detail');
		expect(button('Export')).toBeDisabled();
		await fireEvent.click(button(copy.en.signOut));
		expect(onExit).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(copy.en.failed)).toBeNull();
	});

	it.each([{ generation: 4 }, { mailboxId: 'another' }])('ignores a late rejection after changing %o', async change => {
		const { onExit, rerender } = setup();
		let rejectExit!: (reason: Error) => void;
		onExit.mockReturnValueOnce(new Promise<void>((_, reject) => { rejectExit = reject; }));
		await fireEvent.click(button(copy.en.signOut));
		await rerender({ access: { ...admin, ...change } });
		await fireEvent.click(button(copy.en.signOut));
		rejectExit(new Error('old owner'));
		await tick();
		expect(onExit).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(copy.en.failed)).toBeNull();
		expect(button(copy.en.exiting)).toBeDisabled();
	});

	it('keeps the exit available with missing or untrusted display text', async () => {
		const { rerender, container } = setup({ ...admin, mailbox: null });
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.unknownMailbox);
		expect(button(copy.en.signOut)).toBeEnabled();
		const mailbox = '<strong>team</strong>';
		await rerender({ access: { ...admin, mailbox } });
		expect(container.querySelector('bdi')?.textContent).toBe(mailbox);
		expect(button(copy.en.signOut)).toHaveAccessibleDescription(copy.en.mailbox + ' ' + mailbox);
	});

	it('updates the warning and exit label in all three locales', async () => {
		render(ImpersonationBanner, { access: admin, onExit: vi.fn() });
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const words = copy[language];
			expect(screen.getByRole('region', { name: words.impersonation })).toHaveAttribute('lang', language);
			expect(screen.getByRole('alert')).toHaveTextContent(words.restrictions);
			expect(button(words.signOut)).toBeEnabled();
		}
		expect(copy.zh.restrictions).toContain('您');
		expect(copy.de.restrictions).toContain('Sie');
	});
});
