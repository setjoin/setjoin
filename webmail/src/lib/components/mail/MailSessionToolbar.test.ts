import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { setLocale } from '$lib/i18n';
import { QuickCommands } from '$lib/stores/quickCommands.svelte';
import MailSessionToolbar from './MailSessionToolbar.svelte';

type Props = ComponentProps<typeof MailSessionToolbar>;
const personal = { id: '42', email: 'primary@example.test', scope: 'personal' } as const;
const shared = { id: '77', email: 'support@example.test', scope: 'shared' } as const;
const receipt = (accountId: string) => ({ accountId, clearedCount: 0, abortedRequests: 2 });
const button = (name: string) => screen.getByRole('button', { name });
const commands = () => screen.queryByRole('toolbar');
const key = 'sj-quick-commands:v1:toolbar-test:42';

function setup(overrides: Partial<Props> = {}) {
	const onSwitch = vi.fn<Props['onSwitch']>();
	const onRun = vi.fn<Props['onRun']>();
	const preferences = new QuickCommands(key, () => ['compose', 'calendar', 'contacts']);
	const view = render(MailSessionToolbar, {
		activeAccount: personal, targetAccountId: shared.id, hasUnsavedDraft: false,
		isolation: null, preferences, readOnly: false, onRun, onSwitch, ...overrides
	});
	return { ...view, onSwitch, onRun, preferences };
}

afterEach(() => {
	setLocale('en');
	localStorage.removeItem(key);
});

describe('MailSessionToolbar', () => {
	it('groups the active mailbox and a single localized command toolbar', async () => {
		const { onRun, container } = setup();
		for (const [locale, mail, switchLabel, title] of [
			['en', 'Mail', 'Switch mailbox', 'Quick commands'],
			['zh', '邮件', '切换邮箱', '常用命令'],
			['de', 'E-Mail', 'Postfach wechseln', 'Schnellzugriff']
		] as const) {
			setLocale(locale);
			await tick();
			const region = within(screen.getByRole('region', { name: mail }));
			expect(region.getByRole('button', { name: switchLabel })).toBeEnabled();
			expect(region.getByRole('toolbar')).toHaveAccessibleName(title);
			expect(region.getByText(personal.email)).toBeVisible();
			expect(container.innerHTML).not.toContain(shared.email);
		}
		setLocale('en');
		await tick();
		await fireEvent.click(button('Calendar'));
		expect(onRun).toHaveBeenCalledExactlyOnceWith('calendar');
	});

	it('waits for draft consent, the controlled account change and its cleanup receipt', async () => {
		const { rerender, onSwitch } = setup({ hasUnsavedDraft: true });
		await fireEvent.click(button('Switch mailbox'));
		await fireEvent.click(button('Cancel'));
		expect(onSwitch).not.toHaveBeenCalled();
		expect(commands()).toBeVisible();
		await fireEvent.click(button('Switch mailbox'));
		await fireEvent.click(button('Discard and switch'));
		expect(onSwitch).toHaveBeenCalledExactlyOnceWith({
			fromAccountId: personal.id, targetAccountId: shared.id, discard: true
		});
		expect(commands()).toBeNull();
		await rerender({ activeAccount: shared, targetAccountId: personal.id, hasUnsavedDraft: false });
		expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/);
		expect(commands()).toBeNull();
		await rerender({ isolation: receipt(shared.id) });
		expect(screen.getByRole('status')).toHaveTextContent('Items cleared 0');
		expect(commands()).toBeVisible();
		await rerender({ isolation: null, activeAccount: personal });
		expect(commands()).toBeNull();
		await rerender({ isolation: receipt(personal.id) });
		expect(commands()).toBeVisible();
	});

	it.each([
		receipt(shared.id),
		{ ...receipt(personal.id), clearedCount: -1 },
		{ ...receipt(personal.id), abortedRequests: 0.5 },
		{ ...receipt(personal.id), clearedCount: Number.MAX_SAFE_INTEGER + 1 },
		{ ...receipt(personal.id), abortedRequests: Number.NaN }
	])('withholds commands and switching for an invalid receipt %o', isolation => {
		setup({ isolation });
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(commands()).toBeNull();
	});

	it('distinguishes first resolution from teardown and rejects incomplete identities', async () => {
		const { rerender } = setup({ activeAccount: null });
		expect(commands()).toBeNull();
		await rerender({ activeAccount: personal });
		expect(commands()).toBeVisible();
		await rerender({ activeAccount: null });
		expect(commands()).toBeNull();
		await rerender({ activeAccount: personal });
		expect(commands()).toBeNull();
		await rerender({ activeAccount: { ...personal, email: ' ' }, isolation: receipt(personal.id) });
		expect(commands()).toBeNull();
	});

	it('does not read incoming preferences before the host attests to cleanup', async () => {
		const { rerender } = setup();
		const allowed = vi.fn(() => ['calendar'] as const);
		const preferences = new QuickCommands(key, allowed);
		await rerender({ activeAccount: shared, preferences });
		expect(allowed).not.toHaveBeenCalled();
		expect(commands()).toBeNull();
		await rerender({ isolation: receipt(shared.id) });
		expect(button('Calendar')).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'New message' })).toBeNull();
	});

	it('keeps the editor across same-account updates and retires it on a verified switch', async () => {
		const { rerender, preferences } = setup();
		await fireEvent.click(button('Customize quick commands'));
		const editor = screen.getByRole('dialog');
		await rerender({ activeAccount: { ...personal }, targetAccountId: null, hasUnsavedDraft: true });
		expect(screen.getByRole('dialog')).toBe(editor);
		await rerender({ activeAccount: shared, isolation: receipt(shared.id), targetAccountId: null });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(commands()).toBeVisible();
		await rerender({ preferences: null });
		expect(commands()).toBeNull();
		expect(screen.getByText(shared.email)).toBeVisible();
		await rerender({ preferences });
		expect(commands()).toBeVisible();
		await rerender({ isolation: null });
		expect(commands()).toBeNull();
	});

	it('restores the source on rejection without exposing the failure details', async () => {
		const { onSwitch, container } = setup();
		let rejectSwitch!: (error: Error) => void;
		onSwitch.mockReturnValueOnce(new Promise<void>((_, reject) => { rejectSwitch = reject; }));
		await fireEvent.click(button('Switch mailbox'));
		expect(commands()).toBeNull();
		expect(button('Loading...')).toBeDisabled();
		rejectSwitch(new Error(shared.email));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not switch/i);
		expect(container.innerHTML).not.toContain(shared.email);
		expect(commands()).toBeVisible();
		expect(button('Switch mailbox')).toBeEnabled();
	});

	it('ignores a late switch completion after the host publishes the next mailbox', async () => {
		const { onSwitch, rerender } = setup();
		let complete!: () => void;
		onSwitch.mockReturnValueOnce(new Promise<void>(resolve => { complete = resolve; }));
		await fireEvent.click(button('Switch mailbox'));
		expect(onSwitch).toHaveBeenCalledExactlyOnceWith({
			fromAccountId: personal.id, targetAccountId: shared.id, discard: false
		});
		await rerender({ activeAccount: shared, targetAccountId: personal.id, isolation: receipt(shared.id) });
		expect(commands()).toBeVisible();
		complete();
		await tick();
		expect(button('Switch mailbox')).toBeEnabled();
		expect(commands()).toBeVisible();
	});

	it('forwards read-only, command-specific and global restrictions', async () => {
		const { onRun, rerender } = setup({ readOnly: true });
		expect(button('New message')).toBeDisabled();
		expect(button('Customize quick commands')).toBeDisabled();
		await fireEvent.click(button('Calendar'));
		await rerender({ readOnly: false, disabledCommands: ['calendar'] });
		expect(button('Calendar')).toBeDisabled();
		await fireEvent.click(button('Calendar'));
		await rerender({ disabled: true });
		expect(screen.queryByRole('button', { name: 'Switch mailbox' })).toBeNull();
		expect(button('New message')).toBeDisabled();
		await fireEvent.click(button('New message'));
		expect(onRun).toHaveBeenCalledExactlyOnceWith('calendar');
	});
});
