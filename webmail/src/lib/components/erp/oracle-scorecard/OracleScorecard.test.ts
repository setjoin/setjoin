import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import OracleScorecard from './OracleScorecard.svelte';
import { waveOne, type Check, type Evidence } from './scorecard';

const ledger = {
	check: 'ledger',
	source: 'oracle-20.0-offline',
	status: 'pass',
	runId: 42,
	checkedAt: '2026-12-28T00:05:00Z'
} as const satisfies Evidence;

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

describe('OracleScorecard preview', () => {
	it('stays hidden until explicitly enabled and disappears when disabled', async () => {
		const view = render(OracleScorecard, { props: { evidence: [ledger] } });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender({ enabled: true });
		expect(screen.getByRole('region', { name: 'Wave 1 acceptance scorecard' })).toHaveAttribute('lang', 'en');
		await view.rerender({ enabled: false });
		expect(view.container.childElementCount).toBe(0);
	});

	it('announces snapshot changes in place, including removal of prior evidence', async () => {
		const view = render(OracleScorecard, { props: { enabled: true } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Pending 15');
		expect(screen.getAllByRole('listitem')).toHaveLength(15);
		expect(screen.getByRole('list', { name: 'Reference version 20.0 · Offline comparisons' })).toBeInTheDocument();
		expect(screen.getByRole('list', { name: 'Setjoin checks' })).toHaveTextContent('CompanyTx');

		await view.rerender({ evidence: [ledger] });
		expect(status).toHaveTextContent('Overall result · Pending');
		expect(status).toHaveTextContent('Passed 1');
		await view.rerender({ evidence: [{ ...ledger, status: 'fail' }] });
		expect(status).toHaveTextContent('Overall result · Failed');
		expect(status).toHaveTextContent('Pending 14');
		await view.rerender({ evidence: [ledger, ledger] });
		expect(status).toHaveTextContent('The scorecard is unavailable');
		expect(screen.queryByRole('listitem')).toBeNull();
		await view.rerender({ evidence: [] });
		expect(status).toHaveTextContent('Pending 15');
		expect(screen.queryByText(/Run 42/)).toBeNull();
	});

	it('filters only the visible checks and keeps the overall verdict pending', async () => {
		render(OracleScorecard, { props: { enabled: true, evidence: [ledger] } });
		const filter = screen.getByRole('combobox', { name: 'Show results' });
		const status = screen.getByRole('status');
		await fireEvent.change(filter, { target: { value: 'pass' } });
		expect(screen.getByRole('listitem')).toHaveTextContent('Balance journal entries');
		expect(status).toHaveTextContent('Shown 1/15');
		expect(status).toHaveTextContent('Overall result · Pending');
		await fireEvent.change(filter, { target: { value: 'fail' } });
		expect(status).toHaveTextContent('Shown 0/15');
		expect(screen.getByText('No checks match this filter.')).toBeInTheDocument();
		await fireEvent.change(filter, { target: { value: 'all' } });
		expect(status).toHaveTextContent('Shown 15/15');
	});

	it('clears the previous run when a replacement record carries hidden company data', async () => {
		const view = render(OracleScorecard, { props: { enabled: true, evidence: [ledger] } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Passed 1');
		expect(screen.getByText(/Run 42/)).toBeInTheDocument();
		const scoped = Object.defineProperty({ ...ledger }, 'company_id', { value: 1 });
		await view.rerender({ evidence: [scoped] });
		expect(status).toHaveTextContent('The scorecard is unavailable');
		expect(status).not.toHaveTextContent('Passed');
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.queryByText(/Run 42/)).toBeNull();
	});

	it('withdraws an earlier pass even if the pending check is hidden by the filter', async () => {
		const evidence = (Object.keys(waveOne) as Check[]).map((check) => ({
			...ledger, check, source: waveOne[check]
		}));
		const view = render(OracleScorecard, { props: { enabled: true, evidence } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Overall result · Passed');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'pass' } });
		await view.rerender({
			evidence: [
				...evidence.filter((row) => row.check !== 'isolation'),
				{ check: 'isolation', source: 'setjoin', status: 'pending' }
			]
		});
		expect(status).toHaveTextContent('Overall result · Pending');
		expect(status).toHaveTextContent('Shown 14/15 · Passed');
		expect(screen.getAllByRole('listitem')).toHaveLength(14);
	});

	it('switches the region, title, results and UTC time together without losing the filter', async () => {
		render(OracleScorecard, { props: { enabled: true, evidence: [ledger] } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const filter = screen.getByRole('combobox');
		await fireEvent.change(filter, { target: { value: 'pass' } });

		for (const [language, title, verdict, label, formal] of [
			['zh', '第一阶段验收评分表', '总体验收结果 · 待验证', '显示结果', '请您'],
			['de', 'Abnahmeübersicht für Welle 1', 'Gesamtergebnis · Ausstehend', 'Ergebnisse anzeigen', 'prüfen Sie'],
			['en', 'Wave 1 acceptance scorecard', 'Overall result · Pending', 'Show results', 'Please review']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(region).toHaveTextContent(formal);
			expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
			expect(status).toHaveTextContent(verdict);
			expect(filter).toHaveAccessibleName(label);
			expect(filter).toHaveValue('pass');
			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(Date.parse(ledger.checkedAt));
			expect(screen.getByRole('listitem')).toHaveTextContent(date + ' UTC');
			expect(screen.getByText(date + ' UTC')).toHaveAttribute('datetime', ledger.checkedAt);
		}
	});
});
