import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import type { AutoForwardLoopReport, ForwardingCheck } from '$lib/mail/autoForwardLoop';
import AutoForwardPolicy from './AutoForwardPolicy.svelte';

const report: AutoForwardLoopReport = {
	tier: 'allowlist', maxHops: 3, externalRefusals: 0, hopLimitRefusals: 0,
	cycleRefusals: 0, adminOverrides: 0
};
const check: ForwardingCheck = { hops: 3, external: true, tenantApproved: true, loopDetected: false };

function reviewButton() {
	return screen.getByRole('button', { name: 'Review forwarding' });
}

async function openDialog() {
	const button = reviewButton();
	button.focus();
	await fireEvent.click(button);
	return screen.getByRole('dialog', { name: 'Confirm forwarding' });
}

async function submit() {
	const dialog = await openDialog();
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Save forwarding rule' }));
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('AutoForwardPolicy', () => {
	it('explains each veto and keeps the review action inert', async () => {
		const onSave = vi.fn<() => Promise<boolean>>();
		const { rerender } = render(AutoForwardPolicy, { props: { report: null, check, onSave } });
		const trigger = reviewButton();
		expect(screen.getByText('10')).toBeVisible();
		expect(trigger).toHaveAccessibleDescription(/checks are unavailable/);
		await fireEvent.click(trigger);
		expect(screen.queryByRole('dialog')).toBeNull();

		await rerender({ report: { ...report, tier: 'internal' } });
		expect(trigger).toHaveAccessibleDescription(/does not allow forwarding/);
		await fireEvent.click(trigger);
		expect(screen.queryByRole('dialog')).toBeNull();

		await rerender({ report, check: { ...check, hops: 4, loopDetected: true } });
		expect(trigger).toHaveAttribute('aria-disabled', 'true');
		expect(trigger).toHaveAccessibleDescription(/forwarding loop/);
		expect(trigger).toHaveAccessibleDescription(/exceeds the hop limit/);
		await fireEvent.click(trigger);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('keeps an eligible rule read-only without a save callback', async () => {
		render(AutoForwardPolicy, { props: { report, check } });
		expect(reviewButton()).toHaveAccessibleDescription(/cannot save changes/);
		await fireEvent.click(reviewButton());
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('shows the external consequence and returns focus on cancellation or Escape', async () => {
		const onSave = vi.fn<() => Promise<boolean>>();
		const proposal = { ...check, destination: 'hidden destination' };
		const { container } = render(AutoForwardPolicy, { props: { report, check: proposal, onSave } });
		const dialog = await openDialog();
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('will leave your organization');
		expect(within(dialog).getAllByRole('definition').map(node => node.textContent)).toEqual(['3', '3']);
		expect(container).not.toHaveTextContent('hidden destination');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(reviewButton()).toHaveFocus();

		await fireEvent.keyDown(await openDialog(), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(reviewButton()).toHaveFocus();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('withdraws an open confirmation if external approval is lost in place', async () => {
		const proposal = { ...check, tenantApproved: true };
		const onSave = vi.fn<() => Promise<boolean>>();
		render(AutoForwardPolicy, { props: { report, check: proposal, onSave } });
		const dialog = await openDialog();
		proposal.tenantApproved = false;
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save forwarding rule' }));
		expect(onSave).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(reviewButton()).toHaveAttribute('aria-disabled', 'true');
	});

	it('invalidates an open dialog on policy, check or callback replacement', async () => {
		const onSave = vi.fn<() => Promise<boolean>>();
		const replacement = vi.fn<() => Promise<boolean>>();
		const { rerender } = render(AutoForwardPolicy, { props: { report, check, onSave } });
		for (const change of [
			{ report: { ...report } },
			{ check: { ...check } },
			{ onSave: replacement },
			{ report: { ...report, tier: 'off' } as const }
		]) {
			await openDialog();
			await rerender(change);
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(reviewButton()).toHaveFocus();
		}
		expect(reviewButton()).toHaveAttribute('aria-disabled', 'true');
		expect(onSave).not.toHaveBeenCalled();
		expect(replacement).not.toHaveBeenCalled();
	});

	it('consumes a single confirmation and displays success only on a confirmed save', async () => {
		const pending = Promise.withResolvers<boolean>();
		const onSave = vi.fn(() => pending.promise);
		render(AutoForwardPolicy, { props: { report, check, onSave } });
		const dialog = await openDialog();
		expect(onSave).not.toHaveBeenCalled();
		const save = within(dialog).getByRole('button', { name: 'Save forwarding rule' });
		save.click();
		save.click();
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(reviewButton()).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(reviewButton());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onSave).toHaveBeenCalledTimes(1);
		pending.resolve(true);
		await Promise.resolve();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Forwarding rule saved.');
		expect(reviewButton()).toHaveAttribute('aria-disabled', 'true');
	});

	it('requires another review after a rejected or unconfirmed save', async () => {
		const onSave = vi.fn<() => Promise<boolean>>()
			.mockRejectedValueOnce(new Error('hidden details')).mockResolvedValueOnce(false);
		render(AutoForwardPolicy, { props: { report, check, onSave } });
		for (const attempt of [1, 2]) {
			await submit();
			await tick();
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('Could not confirm the save');
			expect(screen.getByRole('status')).not.toHaveTextContent('hidden details');
			expect(onSave).toHaveBeenCalledTimes(attempt);
		}
	});

	it('ignores an older receipt while a new internal rule is under review', async () => {
		const pending = Promise.withResolvers<boolean>();
		const onSave = () => pending.promise;
		const { rerender } = render(AutoForwardPolicy, { props: { report, check, onSave } });
		await submit();
		await rerender({ check: { ...check, external: false } });
		const dialog = await openDialog();
		pending.resolve(true);
		await Promise.resolve();
		await tick();
		expect(dialog).toBeVisible();
		expect(dialog).toHaveTextContent('another mailbox in your organization');
		expect(screen.getByRole('status')).not.toHaveTextContent('Forwarding rule saved.');
	});

	it('switches the open dialog to formal Chinese and German without losing focus', async () => {
		render(AutoForwardPolicy, { props: { report, check, onSave: vi.fn<() => Promise<boolean>>() } });
		const dialog = await openDialog();
		setLocale('zh');
		await tick();
		expect(dialog).toHaveAccessibleName('确认转发');
		expect(dialog).toHaveTextContent('请您确认');
		expect(dialog).toHaveFocus();
		setLocale('de');
		await tick();
		expect(dialog).toHaveAccessibleName('Weiterleitung bestätigen');
		expect(dialog).toHaveTextContent('Prüfen Sie');
		expect(dialog).toHaveFocus();
	});
});
