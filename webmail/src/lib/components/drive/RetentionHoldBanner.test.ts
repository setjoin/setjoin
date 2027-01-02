import { afterEach, describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { setLocale } from '$lib/i18n';
import RetentionHoldBanner from './RetentionHoldBanner.svelte';

const policy = {
	nodeId: 42,
	retentionLabel: 'Financial records',
	retainUntil: '2032-06-30T23:59:59.123Z',
	legalHold: false,
	wormState: 'none',
} as const;

function viewDetails() {
	return screen.getByRole('button', { name: 'View details' });
}

describe('RetentionHoldBanner', () => {
	afterEach(async () => {
		await setLocale('en');
	});

	it('preserves the exact deadline and exposes the custodian policy as read-only', async () => {
		render(RetentionHoldBanner, { ...policy, isCustodian: true });
		const summary = screen.getByRole('status');
		expect(summary).toHaveAttribute('aria-live', 'polite');
		expect(summary).toHaveTextContent('Financial records');
		expect(summary).toHaveTextContent('Custodian · Read-only');
		expect(summary).toHaveTextContent('No legal hold');
		expect(summary).toHaveTextContent('WORM Object Lock · None');
		expect(summary).not.toHaveTextContent(/deletion/i);
		expect(within(summary).getByText('2032-06-30 23:59:59.123 UTC')).toHaveAttribute(
			'datetime', policy.retainUntil,
		);

		await fireEvent.click(viewDetails());
		const drawer = screen.getByRole('dialog');
		expect(drawer).toHaveTextContent('This retention deadline is immutable.');
		expect(drawer).toHaveTextContent('Custodian · Read-only');
		expect(within(drawer).queryByRole('textbox')).toBeNull();
		expect(within(drawer).getAllByRole('button')).toHaveLength(1);
	});

	it.each([
		[true, 'pending', 'A legal hold blocks deletion.'],
		[false, 'locked', 'Deletion is blocked by WORM Object Lock.'],
		[true, 'locked', 'A legal hold and WORM Object Lock both block deletion.'],
	] as const)('explains deletion restrictions for hold=%s and lock=%s', async (legalHold, wormState, reason) => {
		render(RetentionHoldBanner, { ...policy, legalHold, wormState });
		const summary = screen.getByRole('status');
		expect(summary).toHaveTextContent(reason);
		expect(summary).toHaveTextContent(legalHold ? 'Legal hold active' : 'No legal hold');
		expect(summary.querySelector('svg[aria-hidden="true"]') !== null).toBe(legalHold);
		await fireEvent.click(viewDetails());
		expect(screen.getByRole('dialog')).toHaveTextContent(reason);
	});

	it('updates a pending lock in place without implying a confirmed lock or permission to delete', async () => {
		const { rerender } = render(RetentionHoldBanner, { ...policy, wormState: 'pending' });
		const summary = screen.getByRole('status');
		expect(summary).toHaveTextContent('WORM Object Lock · Pending');
		expect(summary).not.toHaveTextContent(/delet|locked/i);
		await fireEvent.click(viewDetails());
		const drawer = screen.getByRole('dialog');
		expect(drawer).toHaveTextContent('Storage has not yet confirmed the object lock.');
		await rerender({ wormState: 'locked' });
		expect(summary).toHaveTextContent('WORM Object Lock · Locked');
		expect(screen.getByRole('dialog')).toBe(drawer);
		expect(drawer).toHaveTextContent('Deletion is blocked by WORM Object Lock.');
		expect(drawer).not.toHaveTextContent(/pending|not yet confirmed/i);
		await rerender({ wormState: 'none' });
		expect(screen.getByRole('dialog')).toBe(drawer);
		expect(drawer).not.toHaveTextContent(/deletion/i);
	});

	it('limits case references to active hold details and renders supplied values as text', async () => {
		const caseReference = '<em>CASE-0042</em>';
		const { rerender } = render(RetentionHoldBanner, {
			...policy, legalHold: true, caseReference, retentionLabel: '<i>Records</i>',
		});
		expect(screen.queryByText(caseReference)).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('<i>Records</i>');
		await fireEvent.click(viewDetails());
		const drawer = screen.getByRole('dialog');
		expect(drawer).toHaveTextContent('Case reference ID');
		expect(drawer).toHaveTextContent(caseReference);
		expect(drawer.querySelector('em, i')).toBeNull();
		await rerender({ legalHold: false });
		expect(screen.getByRole('dialog')).toBe(drawer);
		expect(drawer).not.toHaveTextContent('Case reference ID');
		expect(drawer).not.toHaveTextContent(caseReference);
		expect(drawer).not.toHaveTextContent('blocks deletion');
	});

	it('does not guess a time zone or remove a lock when the deadline is ambiguous', () => {
		render(RetentionHoldBanner, { ...policy, wormState: 'locked', retainUntil: '2032-06-30T05:00:00' });
		const summary = screen.getByRole('status');
		expect(summary).toHaveTextContent('Retain until Unavailable');
		expect(summary.querySelector('time')).toBeNull();
		expect(summary).toHaveTextContent('Deletion is blocked by WORM Object Lock.');
	});

	it('keeps a hold visible without a label, end date or disclosed case ID', async () => {
		render(RetentionHoldBanner, { ...policy, legalHold: true, retentionLabel: null, retainUntil: null });
		expect(screen.getByRole('status')).toHaveTextContent('No retention label');
		expect(screen.getByRole('status')).toHaveTextContent('A legal hold blocks deletion.');
		await fireEvent.click(viewDetails());
		const drawer = screen.getByRole('dialog');
		expect(drawer).not.toHaveTextContent('Retain until');
		expect(drawer).toHaveTextContent('Unavailable');
	});

	it('links the expanded region, traps Tab and restores focus on Escape and Close', async () => {
		render(RetentionHoldBanner, policy);
		const trigger = viewDetails();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(trigger);
		const drawer = screen.getByRole('dialog', { name: 'Retention details' });
		const scrollRegion = within(drawer).getByRole('region', { name: 'Retention details' });
		const region = within(drawer).getByRole('region', { name: 'Retention policy' });
		expect(scrollRegion).toHaveAttribute('tabindex', '0');
		expect(scrollRegion).toContainElement(region);
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		expect(trigger).toHaveAttribute('aria-controls', region.id);
		expect(drawer).toHaveFocus();
		await fireEvent.keyDown(drawer, { key: 'Tab' });
		const close = within(drawer).getByRole('button', { name: 'Close' });
		expect(close).toHaveFocus();
		await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
		expect(scrollRegion).toHaveFocus();
		await fireEvent.keyDown(scrollRegion, { key: 'Tab' });
		expect(close).toHaveFocus();
		await fireEvent.keyDown(close, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(trigger).toHaveFocus();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('closes the case view when switching files', async () => {
		const { rerender } = render(RetentionHoldBanner, { ...policy, legalHold: true, caseReference: 'CASE-7' });
		await fireEvent.click(viewDetails());
		expect(screen.getByText('CASE-7')).toBeTruthy();
		await rerender({ nodeId: 43, caseReference: 'CASE-8' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText(/CASE-/)).toBeNull();
		expect(viewDetails()).toHaveFocus();
	});

	it('follows locale changes without altering the timestamp or closing the drawer', async () => {
		render(RetentionHoldBanner, { ...policy, retainUntil: '2032-07-01T07:59:59+08:00' });
		await fireEvent.click(viewDetails());
		await setLocale('zh');
		expect(screen.getByRole('dialog', { name: '保留详情' })).toHaveTextContent('2032-07-01 07:59:59+08:00');
		await setLocale('de');
		expect(screen.getByRole('dialog', { name: 'Aufbewahrungsdetails' })).toHaveTextContent('Keine rechtliche Sperre');
	});
});
