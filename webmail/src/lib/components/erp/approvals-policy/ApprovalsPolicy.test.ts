import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import ApprovalsPolicy from './ApprovalsPolicy.svelte';
import { context, first, policy, second, third } from './fixtures';
import type { PolicySnapshot, RoutingPreview } from './policy';

const props = { enabled: true, context, snapshot: policy };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

const lead = () => screen.getByRole('combobox', { name: /Team lead/ });
const finance = () => screen.getByRole('combobox', { name: /Finance/ });
const check = () => screen.getByRole('button', { name: 'Check routing' });
const status = () => screen.getByRole('status');

async function choose(control: HTMLElement, value: string) {
	await fireEvent.change(control, { target: { value } });
}

async function fillDraft() {
	await choose(lead(), 'a');
	await choose(finance(), 'b');
	expect(check()).toBeEnabled();
}

function expectBlankDraft() {
	expect(lead()).toHaveValue('');
	expect(finance()).toHaveValue('');
	expect(check()).toBeDisabled();
	expect(status()).toHaveTextContent('Please select');
}

describe('ApprovalsPolicy', () => {
	it('renders nothing by default even with an active projection', () => {
		const { container } = render(ApprovalsPolicy, { props: { context, snapshot: policy } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('checks threshold and segregation rules live and emits only the proposed routing once', async () => {
		const onPreview = vi.fn<(preview: RoutingPreview) => void>();
		render(ApprovalsPolicy, { props: { ...props, onPreview } });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(screen.getByRole('region', { name: 'Approval tiers' })).toHaveAttribute('tabindex', '0');
		expect(screen.getByRole('row', { name: /Board/ })).toHaveTextContent('Below threshold');
		expect(screen.getAllByRole('combobox')).toHaveLength(2);
		expectBlankDraft();

		await choose(lead(), 'requester');
		expect(live).toHaveTextContent('requester cannot approve');
		expect(lead()).toHaveAttribute('aria-invalid', 'true');
		await choose(lead(), 'a');
		await choose(finance(), 'a');
		expect(live).toHaveTextContent('only once');
		expect(finance()).toHaveAttribute('aria-invalid', 'true');
		expect(check()).toBeDisabled();
		await fireEvent.click(check());
		expect(onPreview).not.toHaveBeenCalled();

		await choose(finance(), 'b');
		expect(live).toHaveTextContent('check the proposed routing');
		await fireEvent.click(check());
		expect(live).toHaveTextContent('No approval request was sent');
		expect(check()).toBeDisabled();
		await fireEvent.click(check());
		await fireEvent.click(screen.getByRole('button', { name: 'Reset selections' }));
		expectBlankDraft();
		expect(onPreview.mock.calls).toEqual([[{
			requestId: 'purchase-1',
			revision: 'r1',
			assignments: [
				{ tierId: 'lead', approverId: 'a' },
				{ tierId: 'finance', approverId: 'b' },
			],
		}]]);
	});

	it('keeps a checked route locked on repeated change events until an approver changes', async () => {
		const onPreview = vi.fn<(preview: RoutingPreview) => void>();
		render(ApprovalsPolicy, { props: { ...props, onPreview } });
		await fillDraft();
		await fireEvent.click(check());
		await choose(finance(), 'b');
		expect(status()).toHaveTextContent('Routing checked');
		expect(check()).toBeDisabled();
		await fireEvent.click(check());
		expect(onPreview).toHaveBeenCalledTimes(1);

		await choose(finance(), 'c');
		expect(check()).toBeEnabled();
		await fireEvent.click(check());
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(onPreview).toHaveBeenLastCalledWith({
			requestId: policy.requestId, revision: policy.revision,
			assignments: [{ tierId: first.id, approverId: 'a' }, { tierId: second.id, approverId: 'c' }],
		});
	});

	it('displays exact cents and applies the inclusive floor beyond safe integer precision', async () => {
		const amountMinor = 900_719_925_474_099_301n;
		const thresholdMinor = amountMinor + 1n;
		const snapshot = { ...policy, amountMinor, tiers: [first, { ...second, thresholdMinor }] };
		const { rerender } = render(ApprovalsPolicy, { props: { ...props, snapshot } });

		expect(screen.getByText('EUR 9,007,199,254,740,993.01')).toBeVisible();
		const row = screen.getByRole('row', { name: /Finance/ });
		expect(row).toHaveTextContent('EUR 9,007,199,254,740,993.02');
		expect(row).toHaveTextContent('Below threshold');
		expect(screen.getAllByRole('combobox')).toHaveLength(1);

		setLocale('de');
		await tick();
		expect(screen.getByText('9.007.199.254.740.993,01 EUR')).toBeVisible();
		expect(row).toHaveTextContent('9.007.199.254.740.993,02 EUR');
		await rerender({ snapshot: { ...snapshot, revision: 'r2', amountMinor: thresholdMinor } });
		expect(finance()).toBeEnabled();
	});

	it('locks recorded approvals and removes actions when all required tiers are complete', async () => {
		const recorded = { ...first, approvedById: 'a' };
		const { rerender } = render(ApprovalsPolicy, {
			props: { ...props, snapshot: { ...policy, tiers: [recorded, second, third] } },
		});
		expect(screen.getByRole('row', { name: /Team lead/ })).toHaveTextContent('Alex');
		expect(screen.getAllByRole('combobox')).toHaveLength(1);
		await choose(finance(), 'a');
		expect(status()).toHaveTextContent('only once');
		await rerender({
			snapshot: { ...policy, revision: 'r2', tiers: [recorded, { ...second, approvedById: 'b' }, third] },
		});
		expect(status()).toHaveTextContent('All required tiers have approved');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('halts instead of offering an impossible assignment', () => {
		render(ApprovalsPolicy, {
			props: { ...props, snapshot: { ...policy, tiers: [{ ...first, approvers: [] }] } },
		});
		expect(status()).toHaveTextContent('Routing is on hold');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('clears a ready draft if a linked tier has an incomplete approver list', async () => {
		const onPreview = vi.fn();
		const { rerender } = render(ApprovalsPolicy, { props: { ...props, onPreview } });
		await fillDraft();
		const approvers = [...third.approvers];
		approvers.length += 1;
		await rerender({ snapshot: { ...policy, tiers: [first, second, { ...third, approvers }] } });
		expect(status()).toHaveTextContent('Routing is on hold');
		expect(screen.queryByText(policy.subject)).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender(props);
		expectBlankDraft();
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('holds routing when two required tiers share their only eligible approver', async () => {
		const approvers = first.approvers.filter(({ id }) => id === 'a');
		const restricted = { ...second, approvers };
		const snapshot = { ...policy, tiers: [{ ...first, approvers }, restricted, third] };
		const { rerender } = render(ApprovalsPolicy, { props: { ...props, snapshot } });
		expect(status()).toHaveTextContent('Routing is on hold');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ snapshot: { ...policy, revision: 'r2', tiers: [first, restricted, third] } });
		expectBlankDraft();
		await choose(lead(), 'b');
		await choose(finance(), 'a');
		expect(check()).toBeEnabled();
	});

	it('shows the matrix without approval actions below the first threshold', () => {
		render(ApprovalsPolicy, { props: { ...props, snapshot: { ...policy, tiers: [third] } } });
		expect(status()).toHaveTextContent('below the first threshold');
		expect(screen.getByRole('table')).toHaveTextContent('Board');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('replaces even a ready draft with an opaque tombstone and never restores stale choices', async () => {
		const onPreview = vi.fn();
		const { container, rerender } = render(ApprovalsPolicy, { props: { ...props, onPreview } });
		const live = status();
		const revoked: PolicySnapshot[] = [
			{ kind: 'revoked' },
			{ ...policy, tiers: [first, second, { ...third, access: 'revoked' }] },
		];
		for (const snapshot of revoked) {
			await fillDraft();
			await rerender({ snapshot });
			expect(status()).toBe(live);
			expect(live).toHaveTextContent('This preview is unavailable.');
			expect(container.innerHTML).not.toMatch(/Equipment purchase|purchase-1|Team lead|Blair|EUR|2026/);
			expect(screen.queryByRole('table')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			await rerender(props);
			expectBlankDraft();
		}
		expect(onPreview).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)('clears drafts across a %s change even with reused IDs', async (key) => {
		const { rerender } = render(ApprovalsPolicy, { props: { ...props } });
		await fillDraft();
		await rerender({
			context: { ...context, [key]: 'other' },
			snapshot: { ...policy, [key]: 'other', subject: 'Travel claim' },
		});
		expect(screen.getByText('Travel claim')).toBeVisible();
		expectBlankDraft();
		await fillDraft();
		await rerender({ context });
		expect(status()).toHaveTextContent('unavailable');
		expect(screen.queryByText('Travel claim')).toBeNull();
		await rerender(props);
		expectBlankDraft();
	});

	it('resets checked state and drafts on capability loss, feature shutdown or revision change', async () => {
		const { rerender } = render(ApprovalsPolicy, { props: { ...props } });
		await fillDraft();
		await fireEvent.click(check());
		await rerender({ context: { ...context, canPreview: false } });
		expect(status()).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender(props);
		expectBlankDraft();
		await fillDraft();
		await rerender({ enabled: false });
		expect(screen.queryByRole('status')).toBeNull();
		await rerender(props);
		expectBlankDraft();
		await fillDraft();
		await rerender({ snapshot: { ...policy, revision: 'r2' } });
		expectBlankDraft();
	});

	it('switches the section language, UTC timestamp and live copy without discarding selections', async () => {
		render(ApprovalsPolicy, { props: { ...props } });
		await fillDraft();
		await fireEvent.click(check());
		const live = status();
		for (const [language, title, message, instruction] of [
			['zh', '审批策略预览', '未发送审批请求', '请您'],
			['de', 'Vorschau der Genehmigungsrichtlinie', 'Ablauf geprüft', 'Wählen Sie'],
			['en', 'Approval policy preview', 'Routing checked', 'Choose a different approver'],
		] as const) {
			setLocale(language);
			await tick();
			const section = screen.getByRole('region', { name: title });
			expect(section).toHaveAttribute('lang', language);
			expect(section).toContainElement(screen.getByRole('heading', { name: title }));
			expect(section).toHaveTextContent(instruction);
			expect(section).toHaveTextContent('UTC');
			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23',
			});
			expect(section).toHaveTextContent(date.format(policy.createdAtMs));
			expect(live).toHaveTextContent(message);
			expect(lead()).toHaveValue('a');
			expect(finance()).toHaveValue('b');
		}
	});
});
