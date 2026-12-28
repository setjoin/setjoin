import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel from './JournalDeadLetterPanel.svelte';
import type { JournalEvidence, JournalFailurePolicy } from './journalPolicy';

const evidence: JournalEvidence = {
	transportIdVerified: true, messageIdVerified: true, senderVerified: true,
	timestampVerified: true, onBehalfOfVerified: true, originalVerified: true,
	to: 1, cc: 0, bcc: 3, expanded: 2,
	reportSha256: 'ab'.repeat(32), pinnedReportSha256: 'AB'.repeat(32)
};

const fetchSpy = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', fetchSpy.mockClear());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('journal delivery policy draft', () => {
	it('announces policy changes in place and preserves the choice across evidence updates', async () => {
		const { rerender } = render(Panel, { props: { evidence } });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox', { name: 'If journal delivery fails' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(select).toHaveValue('defer');
		expect(select).toHaveAccessibleDescription(/redacted alert.*draft only/);
		expect(screen.getAllByRole('option')).toHaveLength(2);
		expect(status).toHaveTextContent('Envelope complete');
		expect(status).toHaveTextContent('Matches the pinned digest');
		expect(screen.getByText('Bcc').nextElementSibling).toHaveTextContent(/^3$/);
		expect(screen.getByText('Cc').nextElementSibling).toHaveTextContent(/^0$/);

		await fireEvent.change(select, { target: { value: 'fail_closed' } });
		expect(select).toHaveDisplayValue('Fail closed');
		expect(status).toHaveTextContent('A journal failure blocks primary delivery.');
		expect(status).not.toHaveTextContent('redacted alert');
		await rerender({ evidence: { ...evidence, bcc: null, senderVerified: false } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Envelope incomplete');
		expect(status).toHaveTextContent('envelope sender (P1), Bcc');
		expect(screen.getByText('Bcc').nextElementSibling).toHaveTextContent('Unknown');
		expect(select).toHaveValue('fail_closed');
		await fireEvent.change(select, { target: { value: 'defer' } });
		expect(status).toHaveTextContent('redacted alert');
	});

	it('never renders payload, addresses, digest values or invalid policy tokens', async () => {
		const extra = {
			...evidence, payload: 'hidden body', sender: 'hidden@example.invalid',
			bccAddresses: ['blind@example.invalid'], report: '<img src="hidden-report">'
		};
		const { container, rerender } = render(Panel, { props: {
			evidence: extra, policy: 'hidden-policy' as JournalFailurePolicy
		} });
		const select = screen.getByRole('combobox');
		const status = screen.getByRole('status');
		expect(select).toHaveAttribute('aria-invalid', 'true');
		expect(select).toHaveValue('');
		expect(status).toHaveTextContent('Please select a valid failure policy.');
		const sensitive = /hidden body|hidden-(?:report|policy|digest)|example\.invalid|(?:ab){32}/i;
		expect(container.innerHTML).not.toMatch(sensitive);
		await rerender({ policy: 'fail_closed', evidence: { ...extra, reportSha256: 'hidden-digest' } });
		expect(select).toHaveValue('fail_closed');
		expect(status).toHaveTextContent('Invalid digest format');
		expect(container.innerHTML).not.toMatch(sensitive);
	});

	it('updates SHA-256 status independently of envelope completeness and clears stale data', async () => {
		const { rerender } = render(Panel, { props: { evidence: null } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Envelope evidence is unavailable.');
		for (const [change, message] of [
			[{ reportSha256: null }, 'Missing'],
			[{ pinnedReportSha256: null }, 'Present, no reference for comparison'],
			[{ pinnedReportSha256: 'c'.repeat(64) }, 'Differs from the pinned digest'],
			[{}, 'Matches the pinned digest']
		] as const) {
			await rerender({ evidence: { ...evidence, ...change } });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Envelope complete');
			expect(status).toHaveTextContent('Report SHA-256');
			expect(status).toHaveTextContent(message);
		}
		await rerender({ evidence: null });
		expect(status).toHaveTextContent('Envelope evidence is unavailable.');
		expect(status).not.toHaveTextContent(/SHA-256|complete|pinned digest/);
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it('switches EN, ZH and DE without losing focus, the draft or the live region', async () => {
		render(Panel, { props: { evidence: { ...evidence, timestampVerified: false } } });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox');
		select.focus();
		await fireEvent.change(select, { target: { value: 'fail_closed' } });
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '日志投递' })).toHaveAttribute('lang', 'zh');
		expect(select).toHaveAccessibleName('日志投递失败时');
		expect(select).toHaveDisplayValue('阻止原邮件投递');
		expect(status).toHaveTextContent('请您检查：时间戳');
		expect(status).toHaveTextContent('与已保存的基准摘要一致');

		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Journalzustellung' })).toHaveAttribute('lang', 'de');
		expect(select).toHaveDisplayValue('Zustellung sperren');
		expect(status).toHaveTextContent('Prüfen Sie folgende Angaben: Zeitstempel');
		expect(status).toHaveTextContent('Stimmt mit der gespeicherten Prüfsumme überein');

		setLocale('en');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Please check: timestamp');
		expect(select).toHaveValue('fail_closed');
		expect(select).toHaveFocus();
	});
});
