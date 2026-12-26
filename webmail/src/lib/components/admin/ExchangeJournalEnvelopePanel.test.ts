import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type JournalEnvelopeStatus } from './ExchangeJournalEnvelopePanel.svelte';
import source from './ExchangeJournalEnvelopePanel.svelte?raw';

const status: JournalEnvelopeStatus = {
	p1Verified: 1234,
	p2Verified: 1230,
	bccVerified: 17,
	digestMatch: true,
	ruleIds: ['rule-42', 'rule-7']
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Exchange journal envelope capture', () => {
	it('keeps vertical padding when the refresh label wraps', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const button = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.journal-actions :global(button.sj-btn)');
		expect(button?.style).toMatchObject({
			height: 'auto', paddingBlock: 'var(--space-1)', whiteSpace: 'normal'
		});
	});

	it('shows separate verified counts and keeps the live region across unavailable and mismatch states', async () => {
		const { rerender } = render(Panel, { props: { status: null, onRefresh: vi.fn() } });
		const notice = screen.getByRole('status');
		expect(notice).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();

		await rerender({ status });
		expect(screen.getByRole('region', { name: 'Exchange journal capture' })).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(notice);
		expect(notice).toHaveTextContent('Digests match.');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'P1 envelopes verified', 'P2 messages verified', 'BCC recipients verified'
		]);
		expect(screen.getAllByRole('definition').map(value => value.textContent)).toEqual(['1,234', '1,230', '17']);
		await rerender({ status: { ...status, digestMatch: false, bccVerified: 0, ruleIds: [] } });
		expect(notice).toHaveTextContent('Digests differ.');
		expect(screen.getByText('0')).toBeInTheDocument();
		expect(screen.getByText('No matching rules.')).toBeInTheDocument();
	});

	it.each([
		{ p1Verified: -1 }, { p2Verified: 0.5 }, { bccVerified: Number.NaN },
		{ p1Verified: Number.MAX_SAFE_INTEGER + 1 }, { p2Verified: 'private body' },
		{ digestMatch: 'true' }, { digestMatch: null }, { ruleIds: null },
		{ ruleIds: Array<string>(257).fill('rule-42') }
	])('withholds incomplete or invalid evidence (case %#)', change => {
		const invalid = { ...status, ...change } as unknown as JournalEnvelopeStatus;
		const { container } = render(Panel, { props: { status: invalid, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(container.innerHTML).not.toMatch(/rule-42|private body/);
	});

	it('isolates only exact authorized IDs and never echoes message fields, addresses or spoofed IDs', async () => {
		const unsafe = ['user@example.invalid', 'private body', 'rule\u202e-42', 'rule-7\n', 'a'.repeat(65)];
		const extra = {
			...status,
			messageBody: 'confidential content', sender: 'sender@example.invalid', digest: 'raw-hash',
			ruleIds: [...status.ruleIds, 'RULE-42', 'rule-42', ...unsafe]
		};
		const { container, rerender } = render(Panel, { props: { status: extra } });
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ allowedRuleIds: ['rule-42', ...unsafe] });
		expect(screen.getByRole('list', { name: 'Allowed rule IDs' })).toBeInTheDocument();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByText('rule-42').closest('bdi')).toHaveAttribute('dir', 'auto');
		expect(screen.getByText('Some rule IDs are hidden.')).toBeInTheDocument();
		expect(container.innerHTML).not.toMatch(/@|private body|confidential content|raw-hash|RULE-42|rule-7|\u202e|a{65}/);
		await rerender({ allowedRuleIds: [] });
		expect(container.innerHTML).not.toContain('rule-42');
	});

	it('moves focus before disabling refresh, blocks duplicate requests and redacts failures', async () => {
		let reject!: (error: Error) => void;
		const pending = new Promise<void>((_, fail) => { reject = fail; });
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { status, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const notice = screen.getByRole('status');
		let movedBeforeDisable = false;
		notice.addEventListener('focus', () => {
			movedBeforeDisable = button.isConnected && !button.hasAttribute('disabled');
		}, { once: true });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toBeDisabled();
		expect(notice).toHaveFocus();
		expect(movedBeforeDisable).toBe(true);
		expect(notice).toHaveTextContent('Digests match. Refreshing status…');
		reject(new Error('private body user@example.invalid'));
		await waitFor(() => expect(notice).toHaveTextContent('Refresh failed.'));
		expect(container.innerHTML).not.toMatch(/private body|@/);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(notice).toHaveTextContent(/^Digests match\.$/);
	});

	it('retains focus when access or the callback disappears without stealing unrelated focus', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { status, onRefresh } });
		const notice = screen.getByRole('status');
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(notice).toHaveFocus();
		await rerender({ onRefresh });
		screen.getByRole('button').focus();
		await rerender({ status: null });
		expect(notice).toHaveFocus();
		expect(notice).toHaveTextContent(/unavailable/);
		expect(screen.queryByText('1,234')).toBeNull();
		notice.blur();
		await rerender({ status });
		await rerender({ status: null });
		expect(notice).not.toHaveFocus();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('ignores a failed refresh from a replaced snapshot', async () => {
		let reject!: () => void;
		const onRefresh = () => new Promise<void>((_, fail) => { reject = fail; });
		const { rerender } = render(Panel, { props: { status, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ status: { ...status, digestMatch: false } });
		reject();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/^Digests differ\. Please review the journal capture\.$/);
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('updates formal German and Chinese copy and number formatting in place', async () => {
		const request = Promise.withResolvers<void>();
		render(Panel, { props: { status: { ...status, digestMatch: false }, onRefresh: () => request.promise } });
		const notice = screen.getByRole('status');
		setLocale('de');
		await tick();
		expect(notice).toHaveTextContent('Prüfen Sie die Journalerfassung.');
		expect(screen.getByText('1.234')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Status aktualisieren' })).toBeEnabled();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'已验证的信封数（P1）', '已验证的原始邮件数（P2）', '已验证的密送收件人数（BCC）'
		]);
		expect(notice).toHaveTextContent('请您检查日志归档。');
		expect(screen.getByText('1,234')).toBeInTheDocument();
		const button = screen.getByRole('button', { name: '刷新状态' });
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(notice).toHaveTextContent('摘要不一致。请您检查日志归档。正在刷新状态…');
		request.reject();
		await waitFor(() => expect(notice).toHaveTextContent('摘要不一致。请您检查日志归档。刷新失败。请您重试。'));
	});
});
