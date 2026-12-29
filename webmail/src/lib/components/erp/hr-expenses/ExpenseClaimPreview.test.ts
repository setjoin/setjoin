import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ExpenseClaimPreview from './ExpenseClaimPreview.svelte';
import type { ExpenseContext } from './expenseClaim';

const scope = { tenantId: 'tenant-a', companyId: 'company-a' };
const receipt = {
	...scope, fileId: 'rail-42', sha256: 'a1'.repeat(32), name: 'Rail ticket', available: true
};
const reviewer = { ...scope, userId: 'reviewer-42', name: 'Robin', canApprove: true };
const context: ExpenseContext = {
	...scope, requesterId: 'requester', canSubmit: true,
	receipts: [receipt], approvers: [reviewer]
};
const props = { enabled: true, context };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

const status = () => screen.getByRole('status');
const submit = () => screen.getByRole('button', { name: 'Submit preview' });

async function input(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function select(label: string, name: string) {
	const option = screen.getByRole('option', { name }) as HTMLOptionElement;
	await fireEvent.change(screen.getByLabelText(label), { target: { value: option.value } });
}

async function fillClaim() {
	await input('Business purpose', 'Client visit');
	await input('Expense date', '2028-02-29');
	await input('Amount', '24.50');
	await select('Currency', 'EUR');
	await select('DriveSet receipt', receipt.name);
	await select('Approvals reviewer', reviewer.name);
}

function expectEmptyDraft() {
	for (const label of [
		'Business purpose', 'Expense date', 'Amount', 'Currency', 'DriveSet receipt', 'Approvals reviewer'
	]) {
		expect(screen.getByLabelText(label)).toHaveValue('');
	}
	expect(screen.queryByText(receipt.sha256)).toBeNull();
	expect(status()).toHaveTextContent(/^Please enter the business purpose\.$/);
	expect(submit()).toBeDisabled();
}

function pausedSubmission() {
	let finish!: () => void;
	const pending = new Promise<void>(resolve => { finish = resolve; });
	return { onSubmit: vi.fn(() => pending), finish };
}

describe('ExpenseClaimPreview', () => {
	it('is off by default and withholds all fields without submission access', async () => {
		const view = render(ExpenseClaimPreview, { props: { context } });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await view.rerender({ enabled: true, context: { ...context, canSubmit: false } });
		expect(status()).toHaveTextContent('unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText(receipt.name)).toBeNull();
	});

	it('discards private draft fields when the preview gate closes', async () => {
		const view = render(ExpenseClaimPreview, { props: { ...props } });
		await fillClaim();
		await view.rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await view.rerender({ enabled: true });
		expectEmptyDraft();
	});

	it.each(['requesterId', 'companyId', 'tenantId'] as const)(
		'resets the draft when %s changes and returns with the same choices', async key => {
			const view = render(ExpenseClaimPreview, { props: { ...props } });
			await fillClaim();
			const next = { ...context, [key]: 'other' };
			const nextScope = { tenantId: next.tenantId, companyId: next.companyId };
			await view.rerender({ context: {
				...next, receipts: [{ ...receipt, ...nextScope }], approvers: [{ ...reviewer, ...nextScope }]
			} });
			expectEmptyDraft();
			await fillClaim();
			await view.rerender({ context });
			expectEmptyDraft();
		}
	);

	it('clears both notices when the requester changes after revocation', async () => {
		const view = render(ExpenseClaimPreview, { props: { ...props } });
		await fillClaim();
		await view.rerender({ context: { ...context, receipts: [], approvers: [] } });
		expect(status()).toHaveTextContent('previous receipt was unavailable');
		expect(status()).toHaveTextContent('previous reviewer was unavailable');
		await view.rerender({ context: { ...context, requesterId: 'other' } });
		expectEmptyDraft();
	});

	it('discards the draft on submission access loss and ignores late completion after restoration', async () => {
		const { onSubmit, finish } = pausedSubmission();
		const view = render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await fireEvent.click(submit());
		expect(status()).toHaveTextContent('Submitting');
		await view.rerender({ context: { ...context, canSubmit: false } });
		expect(status()).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByLabelText('Business purpose')).toBeNull();
		expect(view.container.innerHTML).not.toContain(receipt.sha256);
		await view.rerender({ context });
		expectEmptyDraft();
		await input('Business purpose', 'New draft');
		finish();
		await tick();
		expect(screen.getByLabelText('Business purpose')).toHaveValue('New draft');
		expect(status()).toHaveTextContent('valid expense date');
	});

	it('updates one live status and submits a snapshot before resetting the selections', async () => {
		const onSubmit = vi.fn();
		render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('Please enter the business purpose.');
		expect(submit()).toBeDisabled();
		await fillClaim();
		expect(live).toHaveTextContent('Ready for review.');
		expect(screen.getByText(receipt.sha256)).toBeVisible();
		await input('Amount', '0');
		expect(live).toHaveTextContent('positive amount');
		await fireEvent.submit(submit().closest('form')!);
		expect(onSubmit).not.toHaveBeenCalled();
		await input('Amount', '24,50');
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledExactlyOnceWith({
			purpose: 'Client visit', expenseDate: '2028-02-29', amountMinor: 2450n, currency: 'EUR',
			receipt: { fileId: receipt.fileId, sha256: receipt.sha256 }, approverId: reviewer.userId
		});
		expect(live).toHaveTextContent('Preview submitted. No approval request was sent.');
		expect(screen.getByLabelText('DriveSet receipt')).toHaveValue('');
		expect(screen.getByLabelText('Approvals reviewer')).toHaveValue('');
		expect(screen.queryByText(receipt.sha256)).toBeNull();
		expect(submit()).toBeDisabled();
	});

	it('passes exact bigint minor units above the safe integer range to the observer', async () => {
		const onSubmit = vi.fn();
		render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await input('Amount', '90071992547409,93');
		expect(submit()).toBeEnabled();
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			amountMinor: 9007199254740993n
		}));
	});

	it('keeps the draft and updates the region, heading, UTC day and status in place', async () => {
		render(ExpenseClaimPreview, { props });
		const region = screen.getByRole('region', { name: 'Expense claim preview' });
		const live = status();
		expect(region).toHaveAttribute('lang', 'en');
		await fillClaim();
		expect(live).toHaveTextContent('Feb 29, 2028');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('费用报销预览');
		expect(screen.getByRole('heading', { name: '费用报销预览' })).toBeVisible();
		expect(live).toHaveTextContent('请您核对');
		expect(live).toHaveTextContent('2028年2月29日');
		expect(screen.getByLabelText('费用用途')).toHaveValue('Client visit');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Vorschau der Spesenabrechnung');
		expect(screen.getByText(/Bitte prüfen Sie/)).toBeVisible();
		expect(live).toHaveTextContent('Bereit zur Prüfung.');
		expect(live).toHaveTextContent('29.02.2028');
		expect(screen.getByLabelText('Prüfperson in Approvals')).toHaveValue(reviewer.userId);
		await fireEvent.click(screen.getByRole('button', { name: 'Vorschau einreichen' }));
		expect(live).toHaveTextContent('Vorschau eingereicht.');
	});

	it('hides foreign and revoked metadata and excludes the claimant from Approvals', async () => {
		const view = render(ExpenseClaimPreview, { props: { enabled: true, context: {
			...context,
			receipts: [
				{ ...receipt, name: 'Foreign receipt', tenantId: 'tenant-b' },
				{ ...receipt, name: 'Restricted receipt', available: false }
			],
			approvers: [
				{ ...reviewer, name: 'Self', userId: context.requesterId },
				{ ...reviewer, name: 'Foreign reviewer', companyId: 'company-b' }
			]
		} } });
		expect(screen.queryByText(/Foreign|Restricted|Self/)).toBeNull();
		expect(status()).toHaveTextContent('No DriveSet receipt');
		await view.rerender({ context: { ...context, approvers: [{ ...reviewer, canApprove: false }] } });
		expect(status()).toHaveTextContent('No independent reviewer');
		expect(submit()).toBeDisabled();
	});

	it('requires a new selection after replacement and removes revoked receipt details', async () => {
		const view = render(ExpenseClaimPreview, { props: { ...props } });
		await fillClaim();
		const replacement = { ...receipt, sha256: 'b2'.repeat(32) };
		await view.rerender({ context: { ...context, receipts: [replacement] } });
		expect(screen.queryByText(receipt.sha256)).toBeNull();
		expect(screen.getByLabelText('DriveSet receipt')).toHaveValue('');
		expect(status()).toHaveTextContent('previous receipt was unavailable');
		expect(status()).toHaveTextContent('Please select an available DriveSet receipt');
		expect(submit()).toBeDisabled();
		await select('DriveSet receipt', receipt.name);
		expect(screen.getByText(replacement.sha256)).toBeVisible();
		expect(submit()).toBeEnabled();
		await view.rerender({ context: { ...context, receipts: [{ ...replacement, available: false }] } });
		expect(screen.queryByText(replacement.sha256)).toBeNull();
		expect(screen.queryByText(receipt.name)).toBeNull();
		expect(status()).toHaveTextContent('No DriveSet receipt');
		expect(submit()).toBeDisabled();
	});

	it('keeps a revoked receipt cleared after the same file and digest return', async () => {
		const onSubmit = vi.fn();
		const view = render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await view.rerender({ context: { ...context, receipts: [{ ...receipt, available: false }] } });
		expect(status()).toHaveTextContent('previous receipt was unavailable');
		for (const detail of [receipt.fileId, receipt.sha256, receipt.name]) {
			expect(view.container.innerHTML).not.toContain(detail);
		}
		expect(screen.getByLabelText('DriveSet receipt')).not.toHaveAttribute('aria-describedby');
		expect(screen.getByLabelText('Approvals reviewer')).toHaveValue(reviewer.userId);
		await view.rerender({ context });
		expect(screen.getByLabelText('DriveSet receipt')).toHaveValue('');
		expect(screen.queryByText(receipt.sha256)).toBeNull();
		expect(submit()).toBeDisabled();
		await fireEvent.submit(submit().closest('form')!);
		expect(onSubmit).not.toHaveBeenCalled();
		await select('DriveSet receipt', receipt.name);
		expect(status()).not.toHaveTextContent('previous receipt');
		expect(submit()).toBeEnabled();
	});

	it('requires explicit reviewer reselection after a grant returns and preserves the receipt', async () => {
		const onSubmit = vi.fn();
		const view = render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await view.rerender({ context: { ...context, approvers: [
			{ ...reviewer, canApprove: false }, { ...reviewer, userId: 'alternate', name: 'Alex' }
		] } });
		expect(status()).toHaveTextContent('previous reviewer was unavailable');
		expect(view.container.innerHTML).not.toContain(reviewer.userId);
		expect(view.container.innerHTML).not.toContain(reviewer.name);
		expect(screen.getByLabelText('Approvals reviewer')).toHaveValue('');
		expect(screen.getByText(receipt.sha256)).toBeVisible();
		await view.rerender({ context });
		expect(screen.getByLabelText('Approvals reviewer')).toHaveValue('');
		expect(submit()).toBeDisabled();
		await fireEvent.submit(submit().closest('form')!);
		expect(onSubmit).not.toHaveBeenCalled();
		await select('Approvals reviewer', reviewer.name);
		expect(status()).not.toHaveTextContent('previous reviewer');
		expect(submit()).toBeEnabled();
	});

	it('clears a conflicting reviewer grant before retry and keeps it cleared after refresh', async () => {
		const onSubmit = vi.fn().mockRejectedValueOnce(new Error());
		const view = render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await fireEvent.click(submit());
		expect(status()).toHaveTextContent('Please try again');

		const revoked = { ...reviewer, userId: reviewer.userId.toUpperCase(), canApprove: false };
		await view.rerender({ context: { ...context, approvers: [reviewer, revoked] } });
		expect(status()).toHaveTextContent('previous reviewer was unavailable');
		expect(screen.queryByRole('option', { name: reviewer.name })).toBeNull();
		expect(submit()).toBeDisabled();
		await view.rerender({ context });
		expect(screen.getByLabelText('Approvals reviewer')).toHaveValue('');
		await fireEvent.submit(submit().closest('form')!);
		expect(onSubmit).toHaveBeenCalledTimes(1);
		await select('Approvals reviewer', reviewer.name);
		expect(submit()).toBeEnabled();
	});

	it('blocks duplicate submissions and ignores completion in a different company', async () => {
		const { onSubmit, finish } = pausedSubmission();
		const view = render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await fireEvent.click(submit());
		expect(status()).toHaveTextContent('Submitting');
		expect(submit()).toBeDisabled();
		await fireEvent.submit(submit().closest('form')!);
		expect(onSubmit).toHaveBeenCalledTimes(1);
		await view.rerender({ context: { ...context, companyId: 'company-b' } });
		expect(screen.getByLabelText('Business purpose')).toHaveValue('');
		expect(screen.queryByText(receipt.sha256)).toBeNull();
		await input('Business purpose', 'New company');
		finish();
		await tick();
		expect(screen.getByLabelText('Business purpose')).toHaveValue('New company');
		expect(status()).toHaveTextContent('No DriveSet receipt');
	});

	it('keeps selections on failure and permits retry without exposing callback details', async () => {
		const onSubmit = vi.fn().mockRejectedValueOnce(new Error('private detail')).mockResolvedValueOnce(undefined);
		render(ExpenseClaimPreview, { props: { ...props, onSubmit } });
		await fillClaim();
		await fireEvent.click(submit());
		expect(status()).toHaveTextContent('Please try again');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(screen.getByText(receipt.sha256)).toBeVisible();
		await fireEvent.click(submit());
		expect(onSubmit).toHaveBeenCalledTimes(2);
		expect(status()).toHaveTextContent('Preview submitted.');
	});
});
