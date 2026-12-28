import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ApprovalsPolicy from './ApprovalsPolicy.svelte';
import { context, first, policy, second, third } from './fixtures';
import { validatePolicy, type ActivePolicy, type ApprovalTier, type RoutingPreview } from './policy';

// The host resolves one hop before projecting eligible reviewers into the UI.
const delegate = { id: 'delegate', name: 'Alex' };
const reviewer = { id: 'reviewer-finance', name: 'Blair' };
const lead: ApprovalTier = { ...first, approvers: [delegate] };
const finance: ApprovalTier = { ...second, approvers: [delegate, reviewer] };
const delegated: ActivePolicy = { ...policy, tiers: [lead, finance, third] };
const signed = { ...lead, approvedById: delegate.id };

describe('ERP Approvals delegation (#1946, #1959, #1985)', () => {
	it.each(['delegator', 'onward-delegate'])('refuses %s in place of the named delegate', (id) => {
		expect(validatePolicy(context, delegated, [id, reviewer.id])).toMatchObject({
			state: 'visible', outcome: 'ineligible', preview: null,
		});
		expect(validatePolicy(context, {
			...delegated, tiers: [{ ...lead, approvedById: id }, finance, third],
		})).toStrictEqual({ state: 'invalid' });
	});

	it('requires a second signer from the finance floor even after the delegate has approved', () => {
		const partial = { ...delegated, tiers: [signed, finance, third] };
		expect(validatePolicy(context, { ...partial, amountMinor: finance.thresholdMinor - 1n }))
			.toMatchObject({ outcome: 'complete', pending: false, preview: null });
		for (const amountMinor of [finance.thresholdMinor, finance.thresholdMinor + 1n]) {
			const snapshot = { ...partial, amountMinor };
			expect(validatePolicy(context, snapshot)).toMatchObject({
				outcome: 'missing', pending: true, preview: null,
			});
			expect(validatePolicy(context, snapshot, ['', delegate.id]))
				.toMatchObject({ outcome: 'repeated', preview: null });
			expect(validatePolicy(context, snapshot, ['', reviewer.id])).toMatchObject({
				outcome: 'ready',
				preview: { assignments: [{ tierId: finance.id, approverId: reviewer.id }] },
			});
		}
	});

	it('gives revocation precedence over self-approval in drafts and recorded history', () => {
		const alternate = { id: 'alternate', name: delegate.name };
		const tier = { ...lead, approvers: [delegate, alternate] };
		const own = { ...delegated, requesterId: delegate.id, tiers: [tier, finance, third] };
		const selections = [delegate.id, reviewer.id];
		expect(validatePolicy(context, own, selections)).toMatchObject({
			outcome: 'self', preview: null,
		});
		expect(validatePolicy(context, own, [alternate.id, reviewer.id])).toMatchObject({ outcome: 'ready' });
		const forged = { ...tier, approvedById: delegate.id };
		expect(validatePolicy(context, { ...own, tiers: [forged, finance, third] }))
			.toStrictEqual({ state: 'invalid' });

		// The board tier is outside the current amount but still gates the whole preview.
		const revoked: ApprovalTier = { ...third, access: 'revoked' };
		const unavailable = { state: 'unavailable' };
		for (const linked of [tier, forged]) {
			expect(validatePolicy(context, { ...own, tiers: [linked, finance, revoked] }, selections))
				.toStrictEqual(unavailable);
		}
		expect(validatePolicy(context, { kind: 'revoked' }, selections)).toStrictEqual(unavailable);
	});

	it('hides completed review when the recorded delegate loses access', () => {
		const approved = { ...finance, approvedById: reviewer.id };
		const complete = { ...delegated, tiers: [signed, approved, third] };
		expect(validatePolicy(context, complete)).toMatchObject({ outcome: 'complete' });
		expect(validatePolicy(context, {
			...complete, tiers: [{ ...signed, access: 'revoked' }, approved, third],
		})).toStrictEqual({ state: 'unavailable' });
	});
});

describe('delegated routing preview for audit review', () => {
	afterEach(cleanup);

	it('emits the same ordered evidence once per check and clears both choices on replacement', async () => {
		setLocale('en');
		const onPreview = vi.fn<(preview: RoutingPreview) => void>();
		const { rerender } = render(ApprovalsPolicy, {
			props: { enabled: true, context, snapshot: delegated, onPreview },
		});
		const leadSelect = () => screen.getByRole('combobox', { name: /Team lead/ });
		const financeSelect = () => screen.getByRole('combobox', { name: /Finance/ });
		const check = () => screen.getByRole('button', { name: 'Check routing' });
		const original: RoutingPreview = {
			requestId: delegated.requestId,
			revision: delegated.revision,
			assignments: [
				{ tierId: lead.id, approverId: delegate.id },
				{ tierId: finance.id, approverId: reviewer.id },
			],
		};

		await fireEvent.change(financeSelect(), { target: { value: reviewer.id } });
		await fireEvent.change(leadSelect(), { target: { value: delegate.id } });
		await fireEvent.click(check());
		expect(check()).toBeDisabled();
		await fireEvent.click(check());
		expect(onPreview.mock.calls).toStrictEqual([[original]]);

		await fireEvent.click(screen.getByRole('button', { name: 'Reset selections' }));
		await fireEvent.change(leadSelect(), { target: { value: delegate.id } });
		await fireEvent.change(financeSelect(), { target: { value: delegate.id } });
		expect(check()).toBeDisabled();
		expect(financeSelect()).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.click(check());
		expect(onPreview.mock.calls).toStrictEqual([[original]]);
		await fireEvent.change(financeSelect(), { target: { value: reviewer.id } });
		await fireEvent.click(check());
		expect(onPreview.mock.calls).toStrictEqual([[original], [original]]);

		const replacement = { id: 'replacement', name: delegate.name };
		await rerender({ snapshot: {
			...delegated, revision: 'r2', tiers: [{ ...lead, approvers: [replacement] }, finance, third],
		} });
		expect(leadSelect()).toHaveValue('');
		expect(financeSelect()).toHaveValue('');
		await fireEvent.change(leadSelect(), { target: { value: replacement.id } });
		expect(check()).toBeDisabled();
		await fireEvent.change(financeSelect(), { target: { value: reviewer.id } });
		await fireEvent.click(check());
		expect(onPreview.mock.calls).toStrictEqual([[original], [original], [{
			requestId: delegated.requestId,
			revision: 'r2',
			assignments: [
				{ tierId: lead.id, approverId: replacement.id },
				{ tierId: finance.id, approverId: reviewer.id },
			],
		}]]);
	});
});
