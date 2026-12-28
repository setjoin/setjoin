import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, type Locale } from '$lib/i18n';
import RecoverableQuotasDetail from './RecoverableQuotasDetail.svelte';
import { copy } from './copy';
import { sample } from './preview';
import type { Threshold } from './validator';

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
	expect(network).toHaveBeenCalledTimes(0);
});

function status(name: string) {
	return within(screen.getByRole('region', { name })).getByRole('status');
}

function field(key: Threshold, language: Locale = 'en') {
	return screen.getByRole('textbox', { name: `${copy[language].labels[key]} (MiB)` });
}

function toggle(key: Threshold, language: Locale = 'en') {
	const text = copy[language];
	return fireEvent.click(screen.getByRole('checkbox', { name: `${text.inherit} · ${text.labels[key]}` }));
}

function edit(input: HTMLElement, value: string) {
	return fireEvent.input(input, { target: { value } });
}

describe('RecoverableQuotasDetail', () => {
	it('announces the selected version and never treats an unverified hold as clear', async () => {
		render(RecoverableQuotasDetail);
		const history = status(copy.en.chain);
		expect(history).toHaveAttribute('aria-live', 'polite');
		expect(history).toHaveTextContent('Version 3');
		expect(history).toHaveTextContent(copy.en.blocked);
		expect(history).toHaveTextContent(copy.en.litigationHold);
		expect(history).toHaveTextContent(copy.en.dpv);
		await fireEvent.click(screen.getByRole('button', { name: 'Version 2' }));
		expect(history).toHaveTextContent(copy.en.blocked);
		expect(history).toHaveTextContent(copy.en.unknown);
		expect(history).toHaveTextContent(copy.en.inPlaceHold);
		expect(history).not.toHaveTextContent(copy.en.litigationHold);
		await fireEvent.click(screen.getByRole('button', { name: 'Version 1' }));
		expect(history).toHaveTextContent(copy.en.clear);
		expect(history).not.toHaveTextContent(copy.en.blocked);
		expect(screen.getByRole('button', { pressed: true })).toHaveTextContent('Version 1');
	});

	it('keeps holds independent from all inclusive mailbox thresholds', async () => {
		render(RecoverableQuotasDetail);
		const quota = status(copy.en.quota);
		const history = status(copy.en.chain);
		const used = screen.getByRole('textbox', { name: copy.en.used });
		expect(quota).toHaveAttribute('aria-atomic', 'true');
		for (const [value, level] of [
			['4095', 'normal'], ['4096', 'IssueWarning'], ['5120', 'ProhibitSend'], ['5632', 'ProhibitSendReceive']
		] as const) {
			await edit(used, value);
			expect(quota).toHaveTextContent(copy.en.levels[level]);
			expect(history).toHaveTextContent(copy.en.blocked);
		}
		await edit(used, '-1');
		expect(used).toHaveAttribute('aria-invalid', 'true');
		expect(quota).toHaveTextContent(copy.en.levels.invalid);
		expect(quota).not.toHaveTextContent(copy.en.levels.ProhibitSendReceive);
	});

	it('revalidates mixed thresholds and discards overrides on individual and full reset', async () => {
		render(RecoverableQuotasDetail);
		const quota = status(copy.en.quota);
		const reset = screen.getByRole('button', { name: copy.en.reset });
		const send = field('ProhibitSend');
		expect(reset).toBeDisabled();
		expect(send).toBeDisabled();
		expect(quota).toHaveTextContent(copy.en.inherited);
		await toggle('ProhibitSend');
		expect(send).toBeEnabled();
		expect(send).toHaveValue('5120');
		await edit(send, '4095');
		expect(quota).toHaveTextContent(copy.en.mixed);
		expect(quota).toHaveTextContent(copy.en.levels.unordered);
		expect(send).toHaveAccessibleDescription(quota.textContent?.trim());
		expect(field('IssueWarning')).toHaveAttribute('aria-invalid', 'true');
		await edit(send, '4096');
		expect(quota).toHaveTextContent(copy.en.levels.ProhibitSend);
		await toggle('ProhibitSend');
		expect(send).toHaveValue('5120');
		await toggle('ProhibitSend');
		expect(send).toHaveValue('5120');
		await edit(send, '');
		expect(send).toHaveAttribute('aria-invalid', 'true');
		expect(quota).toHaveTextContent(copy.en.levels.invalid);
		await toggle('IssueWarning');
		await toggle('ProhibitSendReceive');
		expect(quota).toHaveTextContent(copy.en.custom);
		await edit(screen.getByLabelText(copy.en.used), '0');
		await fireEvent.click(screen.getByRole('button', { name: 'Version 2' }));
		await fireEvent.click(reset);
		expect(send).toBeDisabled();
		expect(send).toHaveValue('5120');
		expect(reset).toBeDisabled();
		expect(quota).toHaveTextContent(copy.en.inherited);
		expect(quota).toHaveTextContent(copy.en.levels.normal);
		expect(screen.getByLabelText(copy.en.used)).toHaveValue('0');
		expect(status(copy.en.chain)).toHaveTextContent(copy.en.unknown);
	});

	it('replaces stale inspection and draft state when the supplied snapshot changes', async () => {
		const { rerender } = render(RecoverableQuotasDetail, { props: { snapshot: sample } });
		const history = status(copy.en.chain);
		await fireEvent.click(screen.getByRole('button', { name: 'Version 1' }));
		await toggle('IssueWarning');
		await edit(field('IssueWarning'), '42');
		await rerender({ snapshot: { ...sample, versions: [] } });
		expect(history).toHaveTextContent(copy.en.emptyChain);
		expect(field('IssueWarning')).toHaveValue('4096');
		expect(field('IssueWarning')).toBeDisabled();
		await rerender({ snapshot: { ...sample, versions: sample.versions.slice(1) } });
		expect(history).toHaveTextContent(copy.en.brokenChain);
		expect(screen.queryByRole('button', { name: 'Version 2' })).not.toBeInTheDocument();
		await rerender({ snapshot: sample });
		expect(history).toHaveTextContent('Version 3');
		expect(history).toHaveTextContent(copy.en.blocked);
	});

	it('switches both live regions in place and preserves the selected version and draft', async () => {
		render(RecoverableQuotasDetail);
		const history = status(copy.en.chain);
		const quota = status(copy.en.quota);
		await fireEvent.click(screen.getByRole('button', { name: 'Version 2' }));
		await toggle('ProhibitSend');
		await edit(field('ProhibitSend'), '4400');
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			expect(status(text.chain)).toBe(history);
			expect(status(text.quota)).toBe(quota);
			expect(history).toHaveTextContent(text.unknown);
			expect(history).toHaveTextContent(text.inPlaceHold);
			expect(quota).toHaveTextContent(text.levels.ProhibitSend);
			expect(field('ProhibitSend', language)).toHaveValue('4400');
			expect(screen.getByRole('button', { name: text.reset })).toBeEnabled();
		}
	});
});
