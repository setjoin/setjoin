import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ApprovalsPolicy from './ApprovalsPolicy.svelte';
import { context, first, policy, second, third } from './fixtures';
import type { ActivePolicy, ApprovalTier, RoutingPreview } from './policy';

const [requester, alex, blair, casey] = first.approvers;
const lead = { ...first, approvers: [alex, blair] };
const finance = { ...second, approvers: [blair, casey] };
const board = { ...third, approvers: [requester, alex] };
const matrix: ActivePolicy = {
	...policy, amountMinor: board.thresholdMinor, tiers: [lead, finance, board],
};

function openMatrix(snapshot: ActivePolicy) {
	const onPreview = vi.fn<(preview: RoutingPreview) => void>();
	const { rerender } = render(ApprovalsPolicy, {
		props: { enabled: true, context, snapshot, onPreview },
	});
	return { rerender, onPreview };
}

const status = () => screen.getByRole('status');
const check = () => screen.getByRole('button', { name: 'Check routing' });
const selector = (tier: ApprovalTier) =>
	screen.getByRole('combobox', { name: `Approver · ${tier.label}` });

async function choose(tier: ApprovalTier, value: string) {
	await fireEvent.change(selector(tier), { target: { value } });
}

describe('ERP Approvals routing matrix (#1985)', () => {
	beforeEach(() => setLocale('en'));
	afterEach(cleanup);

	it('allows both earlier choices to move when the board floor adds a single eligible signer', async () => {
		const { rerender, onPreview } = openMatrix({ ...matrix, amountMinor: board.thresholdMinor - 1n });
		expect(screen.getByRole('row', { name: /Board/ })).toHaveTextContent('Below threshold');
		await choose(lead, alex.id);
		await choose(finance, blair.id);
		expect(check()).toBeEnabled();

		await rerender({ snapshot: { ...matrix, revision: 'r2' } });
		for (const tier of matrix.tiers) expect(selector(tier)).toHaveValue('');
		await choose(lead, alex.id);
		await choose(finance, blair.id);
		expect(check()).toBeDisabled();
		await choose(board, requester.id);
		expect(status()).toHaveTextContent('The requester cannot approve');
		expect(check()).toBeDisabled();

		// Board needs Alex, so the lead must move to Blair and finance to Casey.
		await choose(board, alex.id);
		expect(selector(board)).toHaveAttribute('aria-invalid', 'true');
		expect(status()).toHaveTextContent('An approver can serve only once');
		await choose(lead, blair.id);
		expect(selector(finance)).toHaveAttribute('aria-invalid', 'true');
		expect(selector(board)).not.toHaveAttribute('aria-invalid', 'true');
		expect(check()).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();

		await choose(finance, casey.id);
		expect(check()).toBeEnabled();
		await fireEvent.click(check());
		expect(status()).toHaveTextContent('No approval request was sent');
		expect(onPreview.mock.calls).toStrictEqual([[{
			requestId: matrix.requestId, revision: 'r2',
			assignments: [
				{ tierId: lead.id, approverId: blair.id },
				{ tierId: finance.id, approverId: casey.id },
				{ tierId: board.id, approverId: alex.id },
			],
		}]]);
	});

	it('holds an impossible remainder until the host restores a distinct board signer', async () => {
		const limited = { ...board, approvers: [requester, blair, casey] };
		const { rerender, onPreview } = openMatrix({ ...matrix, tiers: [lead, finance, limited] });
		await choose(lead, alex.id);
		await choose(finance, blair.id);
		await choose(limited, casey.id);
		expect(check()).toBeEnabled();

		// The actual lead signer leaves only Casey for both outstanding tiers.
		const signed = { ...lead, approvedById: blair.id };
		await rerender({ snapshot: { ...matrix, revision: 'r2', tiers: [signed, finance, limited] } });
		expect(status()).toHaveTextContent('Routing is on hold');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onPreview).not.toHaveBeenCalled();

		const restored = { ...matrix, revision: 'r3', tiers: [signed, finance, board] };
		await rerender({ snapshot: restored });
		expect(screen.getByRole('row', { name: /Team lead/ })).toHaveTextContent(blair.name);
		expect(screen.getAllByRole('combobox')).toHaveLength(2);
		expect(selector(finance)).toHaveValue('');
		expect(selector(board)).toHaveValue('');
		await choose(board, alex.id);
		await choose(finance, blair.id);
		expect(status()).toHaveTextContent('An approver can serve only once');
		expect(check()).toBeDisabled();
		await choose(finance, casey.id);
		await fireEvent.click(check());
		expect(onPreview.mock.calls).toStrictEqual([[{
			requestId: matrix.requestId, revision: 'r3',
			assignments: [
				{ tierId: finance.id, approverId: casey.id },
				{ tierId: board.id, approverId: alex.id },
			],
		}]]);

		await rerender({ snapshot: {
			...restored, revision: 'r4',
			tiers: [signed, { ...finance, approvedById: casey.id }, { ...board, approvedById: alex.id }],
		} });
		expect(status()).toHaveTextContent('All required tiers have approved');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('isolates checked drafts when two requests share a revision and the same recorded signers', async () => {
		const snapshot = {
			...matrix,
			tiers: [{ ...lead, approvedById: blair.id }, { ...finance, approvedById: casey.id }, board],
		};
		const { rerender, onPreview } = openMatrix(snapshot);
		await choose(board, alex.id);
		await fireEvent.click(check());
		expect(check()).toBeDisabled();

		const next = { ...snapshot, requestId: 'purchase-2' };
		await rerender({ snapshot: next });
		expect(selector(board)).toHaveValue('');
		expect(status()).toHaveTextContent('Please select an approver');
		expect(check()).toBeDisabled();
		await choose(board, alex.id);
		expect(check()).toBeEnabled();
		await fireEvent.click(check());
		const assignments = [{ tierId: board.id, approverId: alex.id }];
		expect(onPreview.mock.calls).toStrictEqual([
			[{ requestId: snapshot.requestId, revision: snapshot.revision, assignments }],
			[{ requestId: next.requestId, revision: next.revision, assignments }],
		]);
	});
});
