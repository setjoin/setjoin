import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { locale } from '$lib/i18n';
import Panel from './WordMailMergePanel.svelte';
import type { MergeSnapshot, StageRequest } from './mailMerge';

const batch: MergeSnapshot = {
	sha256: 'b'.repeat(64), revision: 1, sender: 'team@example.org', recipientCount: 12,
	policy: 'selfConfirm', approval: 'approved', delivery: 'unconfirmed', cursor: 0
};
const checkpoint = { sha256: batch.sha256, revision: 3, cursor: 4 };
const paused: MergeSnapshot = { ...batch, ...checkpoint, delivery: 'paused', checkpoint };
const network = vi.fn<typeof fetch>();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	locale.set('en');
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	locale.set('en');
	expect(network).not.toHaveBeenCalled();
});

function mount(snapshot: MergeSnapshot = batch) {
	const onStage = vi.fn<(request: StageRequest) => void | Promise<void>>();
	return { ...render(Panel, { props: { batch: snapshot, onStage } }), onStage };
}

const status = () => screen.getByRole('status');
const safety = () => screen.getByRole('switch', { name: 'Drafts only' });
const action = () => screen.getByRole('button');
const review = () => screen.getByRole('checkbox', { name: /I have reviewed/ });

async function acknowledge() {
	await fireEvent.click(safety());
	expect(action()).toBeDisabled();
	expect(status()).toHaveTextContent('Please confirm');
	await fireEvent.click(review());
}

describe('Word mail merge approval panel', () => {
	it('defaults to staging drafts even with approval and updates one persistent polite status', async () => {
		const { onStage } = mount();
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('Drafts only');
		expect(safety()).toBeChecked();
		expect(action()).toHaveAccessibleName('Stage drafts');
		expect(onStage).not.toHaveBeenCalled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledExactlyOnceWith({
			action: 'drafts', sha256: batch.sha256, revision: 1, recipientCount: 12, cursor: 0
		});
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Request staged. No messages were sent.');
		expect(action()).toBeDisabled();
		expect(safety()).toBeDisabled();
	});

	it('separates confirmation, second review and approval, clearing consent when safety is restored', async () => {
		const dual: MergeSnapshot = {
			...batch, policy: 'dualReview', reviewer: 'Lee', approval: 'awaitingConfirmation'
		};
		const { onStage, rerender } = mount(dual);
		expect(screen.getByText('Lee')).toBeVisible();
		await acknowledge();
		expect(action()).toHaveAccessibleName('Stage confirmation');
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledWith(expect.objectContaining({ action: 'confirm' }));
		await rerender({ batch: { ...dual, revision: 2, approval: 'awaitingReview' } });
		expect(status()).toHaveTextContent('Please wait for the second reviewer');
		expect(safety()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledTimes(1);

		await rerender({ batch: { ...dual, revision: 3, approval: 'approved' } });
		expect(safety()).toBeChecked();
		await acknowledge();
		await fireEvent.click(safety());
		expect(screen.queryByRole('checkbox')).toBeNull();
		await fireEvent.click(safety());
		expect(review()).not.toBeChecked();
		expect(action()).toBeDisabled();
		await fireEvent.click(review());
		expect(action()).toHaveAccessibleName('Stage delivery');
		await fireEvent.click(action());
		expect(onStage).toHaveBeenLastCalledWith(expect.objectContaining({ action: 'delivery', revision: 3 }));
	});

	it('enforces the cap and resets the review on changes to the batch or access', async () => {
		const { rerender, onStage } = mount({ ...batch, recipientCount: 1_000 });
		await acknowledge();
		expect(action()).toBeEnabled();
		await rerender({ batch: { ...batch, recipientCount: 1_001 } });
		expect(status()).toHaveTextContent('recipient limit');
		expect(safety()).toBeChecked();
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		await rerender({ batch, readOnly: true });
		expect(status()).toHaveTextContent('read-only');
		expect(safety()).toBeDisabled();
		await rerender({ readOnly: false });
		await acknowledge();
		await rerender({ batch: { ...batch } });
		expect(review()).toBeChecked();
		await rerender({ batch: { ...batch, sha256: 'a'.repeat(64) } });
		expect(safety()).toBeChecked();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(onStage).not.toHaveBeenCalled();
	});

	it('stages a pause and resumes only from the verified paused position', async () => {
		const { rerender, onStage } = mount({ ...batch, delivery: 'running', revision: 2, cursor: 4 });
		expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '4');
		expect(status()).toHaveTextContent('4 / 12');
		expect(action()).toHaveAccessibleName('Stage pause');
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledWith(expect.objectContaining({ action: 'pause', cursor: 4, revision: 2 }));

		await rerender({ batch: paused });
		expect(status()).toHaveTextContent('Delivery is paused');
		expect(action()).toBeDisabled();
		await acknowledge();
		expect(action()).toHaveAccessibleName('Stage resume');
		await rerender({ batch: { ...paused, cursor: 5 } });
		expect(status()).toHaveTextContent('saved position could not be verified');
		expect(safety()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledTimes(1);

		await rerender({ batch: paused });
		expect(safety()).toBeChecked();
		await acknowledge();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenLastCalledWith({ action: 'resume', ...checkpoint, recipientCount: 12 });
	});

	it('remembers verified progress seen with read-only access when write access returns', async () => {
		const { rerender, onStage } = mount();
		await rerender({ readOnly: true, batch: { ...batch, delivery: 'running', revision: 4, cursor: 5 } });
		expect(status()).toHaveTextContent('read-only');
		await rerender({ readOnly: false, batch: paused });
		expect(status()).toHaveTextContent('saved position could not be verified');
		expect(safety()).toBeDisabled();
		expect(action()).toBeDisabled();
		expect(onStage).not.toHaveBeenCalled();
	});

	it('rejects an older pause after seeing progress, even with a matching checkpoint', async () => {
		const { rerender, onStage } = mount({ ...batch, delivery: 'running', revision: 4, cursor: 5 });
		await rerender({ batch: paused });
		expect(status()).toHaveTextContent('saved position could not be verified');
		expect(safety()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).not.toHaveBeenCalled();

		const fresh = { ...checkpoint, revision: 5, cursor: 5 };
		await rerender({ batch: { ...paused, ...fresh, checkpoint: fresh } });
		await acknowledge();
		expect(action()).toHaveAccessibleName('Stage resume');
	});

	it('switches languages in place without dropping the review or caching a translated receipt', async () => {
		mount();
		const live = status();
		await fireEvent.click(safety());
		locale.set('zh');
		await tick();
		expect(screen.getByRole('region', { name: '邮件合并审批' })).toBeVisible();
		expect(live).toHaveTextContent('请确认您已核对此批次');
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(action()).toHaveAccessibleName('暂存发送请求');
		locale.set('de');
		await tick();
		expect(screen.getByRole('switch', { name: 'Nur Entwürfe' })).not.toBeChecked();
		expect(screen.getByRole('checkbox')).toBeChecked();
		expect(screen.getByText(/Hier merken Sie/)).toBeVisible();
		expect(action()).toHaveAccessibleName('Versand vormerken');
		await fireEvent.click(action());
		expect(live).toHaveTextContent('Anfrage vorgemerkt');
		locale.set('en');
		await tick();
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Request staged');
	});

	it('locks duplicate requests and isolates a late result from a revoked batch', async () => {
		const { onStage, rerender } = mount();
		const pending = Promise.withResolvers<void>();
		onStage.mockReturnValueOnce(pending.promise);
		await acknowledge();
		await fireEvent.click(action());
		expect(status()).toHaveTextContent('Staging your request');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledTimes(1);
		await rerender({ batch: { ...batch, approval: 'revoked', revision: 2 } });
		pending.resolve();
		await tick();
		expect(status()).toHaveTextContent('Approval is no longer valid');
		expect(action()).toBeDisabled();
	});

	it('keeps a pending request locked through a same-revision refresh and isolates its late failure', async () => {
		const { onStage, rerender } = mount();
		const pending = Promise.withResolvers<void>();
		onStage.mockReturnValueOnce(pending.promise);
		await fireEvent.click(action());
		await rerender({ batch: { ...batch, sender: 'other@example.org' } });
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledOnce();
		await rerender({ batch: { ...batch, revision: 2 } });
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledTimes(2);
		pending.reject(new Error());
		await tick();
		expect(status()).toHaveTextContent('Request staged');
		expect(action()).toBeDisabled();
	});

	it('keeps an uncertain outcome locked until the host publishes a new revision', async () => {
		const { onStage, rerender } = mount();
		onStage.mockRejectedValueOnce(new Error('private failure detail'));
		await fireEvent.click(action());
		expect(status()).toHaveTextContent('Please refresh the batch');
		expect(status()).not.toHaveTextContent('private failure detail');
		expect(action()).toBeDisabled();
		await rerender({ readOnly: true });
		expect(status()).toHaveTextContent('read-only');
		await rerender({ batch: { ...batch }, readOnly: false });
		expect(action()).toBeDisabled();
		await rerender({ batch: { ...batch, sender: 'other@example.org' } });
		expect(status()).toHaveTextContent('Please refresh the batch');
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onStage).toHaveBeenCalledOnce();
		await rerender({ batch: { ...batch, revision: 2 } });
		expect(action()).toBeEnabled();
		expect(safety()).toBeChecked();
	});
});
