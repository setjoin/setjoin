import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import { extension } from './governance';
import Page from './+page.svelte';

const c = copy.en;
const deadline = Date.UTC(2030, 0, 1);
const button = (name: string) => screen.getByRole('button', { name });

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

async function approveSample() {
	vi.spyOn(Date, 'now').mockReturnValue(deadline - 60_000);
	render(Page);
	expect(screen.getByRole('status')).toHaveTextContent(c.denied);
	await fireEvent.click(button(c.approve));
	const dialog = within(screen.getByRole('dialog', { name: c.approve }));
	const submit = dialog.getByRole('button', { name: c.approve });
	expect(submit).toBeDisabled();
	await fireEvent.input(dialog.getByLabelText(c.expiry), { target: { value: '2030-01-01T00:00' } });
	await fireEvent.input(dialog.getByLabelText(c.pin), { target: { value: 'a'.repeat(64) } });
	expect(dialog.getByText(c.mismatch)).toBeInTheDocument();
	expect(submit).toBeDisabled();
	await fireEvent.input(dialog.getByLabelText(c.pin), { target: { value: extension.sha256 } });
	expect(submit).toBeEnabled();
	await fireEvent.click(submit);
	expect(screen.getByRole('status')).toHaveTextContent(c.approved);
	expect(screen.getByText(c.consent)).toBeInTheDocument();
}

describe('extension governance page', () => {
	it('keeps the approval on Escape and revokes only after confirmation of the pinned package', async () => {
		await approveSample();
		const trigger = button(c.revoke);
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: c.question });
		expect(dialog).toHaveTextContent(extension.id);
		expect(dialog).toHaveTextContent(extension.sha256);
		expect(dialog).toHaveTextContent(c.consequence);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent(c.approved);
		await fireEvent.click(trigger);
		await fireEvent.click(button(c.revokeNow));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(c.revoked);
		expect(screen.queryByRole('button', { name: c.revoke })).toBeNull();
		await fireEvent.click(button(c.approve));
		expect(screen.getByLabelText(c.pin)).toHaveValue('');
		expect(screen.getByLabelText(c.expiry)).toHaveValue('');
	});

	it('withdraws a stale confirmation on return from sleep at the exact deadline', async () => {
		await approveSample();
		await fireEvent.click(button(c.revoke));
		expect(button(c.revokeNow)).toBeEnabled();
		vi.mocked(Date.now).mockReturnValue(deadline);
		window.dispatchEvent(new Event('focus'));
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(c.expired);
		expect(button(c.approve)).toBeEnabled();
	});

	it.each(['en', 'zh', 'de'] as const)('keeps audit and unsupported hosts read-only in %s', locale => {
		setLocale(locale);
		render(Page);
		const labels = copy[locale];
		for (const name of [labels.audit, labels.policy, labels.desktop]) {
			const section = within(screen.getByRole('region', { name }));
			expect(section.queryByRole('button')).toBeNull();
		}
		expect(screen.getByText(labels.unsupported)).toBeInTheDocument();
		expect(screen.getByText(labels.boundary)).toBeInTheDocument();
		expect(screen.getByText(labels.RewriteRequired)).toBeInTheDocument();
		expect(screen.getByText(labels.Blocked)).toBeInTheDocument();
	});
});
