import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Checklist from './MigrationCutoverChecklist.svelte';
import { batch, evidence, original } from './fixtures';

const network = vi.fn<typeof fetch>();
const status = () => screen.getByRole('status');
const boxes = () => screen.getAllByRole('checkbox');

function setup() {
	return render(Checklist, { props: { batch, evidence } });
}

async function complete() {
	for (const box of boxes()) await fireEvent.click(box);
}

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	vi.useFakeTimers();
	vi.setSystemTime(batch.cutoverAt * 1000);
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('Exchange cutover checklist', () => {
	it('announces progress, completion and revocation in the same live region', async () => {
		setup();
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('0 / 4');
		expect(screen.getByText(batch.sha256)).toBeVisible();
		expect(screen.getByText(evidence.measuredSha256)).toBeVisible();
		expect(screen.getByText('Digests match')).toBeVisible();
		expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
		await complete();
		expect(live).toHaveTextContent('Review complete');
		expect(live).toHaveTextContent('No messages lost or duplicated.');
		await fireEvent.click(screen.getByRole('checkbox', { name: /SMTP journal/ }));
		expect(live).toHaveTextContent('3 / 4');
	});

	it('keeps focus and answers when switching between English, Chinese and German', async () => {
		setup();
		const live = status();
		const first = screen.getByRole('checkbox', { name: /Source writes/ });
		first.focus();
		await fireEvent.click(first);
		expect(live).toHaveTextContent('1 / 4');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { name: 'Exchange GA-3 切换检查清单' })).toBeVisible();
		expect(screen.getByText(/请您核对本批次/)).toBeVisible();
		expect(screen.getByRole('checkbox', { name: /源端已停止写入/ })).toBeChecked();
		expect(live).toHaveTextContent(/已确认项数\s*1 \/ 4/);
		setLocale('de');
		await tick();
		expect(screen.getByText(/Prüfen Sie die Nachweise/)).toBeVisible();
		expect(screen.getByRole('checkbox', { name: /Die Quelle war schreibgeschützt/ })).toHaveFocus();
		expect(live).toHaveTextContent(/Bestätigte Prüfpunkte\s*1 \/ 4/);
		for (const box of boxes().slice(1)) await fireEvent.click(box);
		expect(live).toHaveTextContent('Prüfung abgeschlossen');
		setLocale('en');
		await tick();
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Review complete');
	});

	it('keeps confirmations only while the same batch and evidence remain in view', async () => {
		const { rerender } = setup();
		await complete();
		await rerender({});
		expect(status()).toHaveTextContent('Review complete');
		for (const box of boxes()) expect(box).toBeChecked();
		await rerender({ evidence: { ...evidence } });
		expect(status()).toHaveTextContent('0 / 4');
		for (const box of boxes()) expect(box).not.toBeChecked();
	});

	it('discards confirmations on a new snapshot and blocks digest changes', async () => {
		const { rerender } = setup();
		await complete();
		await rerender({ batch, evidence: { ...evidence, measuredSha256: 'd'.repeat(64) } });
		expect(status()).toHaveTextContent('Batch digest verification failed');
		expect(screen.queryByText('Digests match')).not.toBeInTheDocument();
		for (const box of boxes()) {
			expect(box).toBeDisabled();
			expect(box).not.toBeChecked();
		}
		await rerender({ batch, evidence });
		expect(status()).toHaveTextContent('0 / 4');
		await complete();
		await rerender({ batch, evidence: { ...evidence, target: [...evidence.target] } });
		expect(status()).toHaveTextContent('0 / 4');
	});

	it('blocks an equal-count replacement and a missing journal entry', async () => {
		const { rerender } = setup();
		await rerender({ batch, evidence: { ...evidence, target: [original, original] } });
		expect(status()).toHaveTextContent('Resolve all discrepancies');
		for (const label of ['Missing', 'Duplicates']) {
			expect(screen.getByText(label).nextElementSibling).toHaveTextContent('1');
		}
		for (const box of boxes()) expect(box).toBeDisabled();
		await rerender({ batch, evidence: { ...evidence, journal: [] } });
		expect(status()).toHaveTextContent(/SMTP entries/);
		for (const box of boxes()) expect(box).toBeDisabled();
	});

	it('requires fresh confirmations after the MX switch', async () => {
		const before = { ...evidence, phase: 'cutover' as const, target: [original], delta: [], journal: [] };
		const { rerender } = render(Checklist, { props: { batch, evidence: before } });
		expect(boxes()).toHaveLength(3);
		await complete();
		expect(status()).toHaveTextContent('Review complete');
		await rerender({ batch, evidence });
		expect(status()).toHaveTextContent('0 / 4');
		expect(screen.getByRole('checkbox', { name: /SMTP journal/ })).not.toBeChecked();
	});

	it('opens on time and revokes a completed review at the exclusive deadline', async () => {
		vi.setSystemTime(batch.cutoverAt * 1000 - 250);
		const { unmount } = render(Checklist, {
			props: { evidence, batch: { ...batch, rollbackUntil: batch.cutoverAt + 2 } }
		});
		const live = status();
		expect(live).toHaveTextContent('has not opened');
		for (const box of boxes()) expect(box).toBeDisabled();
		await vi.advanceTimersByTimeAsync(250);
		await tick();
		expect(live).toHaveTextContent('0 / 4');
		await complete();
		await vi.advanceTimersByTimeAsync(1999);
		await tick();
		expect(live).toHaveTextContent('Review complete');
		await vi.advanceTimersByTimeAsync(1);
		await tick();
		expect(live).toHaveTextContent('window has closed');
		for (const box of boxes()) expect(box).toBeDisabled();
		await unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('cancels the pending window update on unmount', async () => {
		const { unmount } = setup();
		expect(vi.getTimerCount()).toBe(1);
		await unmount();
		expect(vi.getTimerCount()).toBe(0);
	});
});
