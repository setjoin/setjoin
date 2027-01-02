import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { SvelteSet } from 'svelte/reactivity';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import { SUITE_TEN_APPS } from '$lib/nav/suiteApps';
import OracleScorecard from './OracleScorecard.svelte';
import { copy } from './copy';
import { validateScorecard, waveOne, type Check, type Evidence } from './scorecard';

const passed = (Object.keys(waveOne) as Check[]).map((check, index) => ({
	check,
	source: waveOne[check],
	status: 'pass',
	runId: index + 1,
	checkedAt: '2026-12-28T00:05:00Z'
} as const satisfies Evidence));
const others = passed.filter((row) => row.check !== 'licensing');
const pending = { check: 'licensing', source: 'setjoin', status: 'pending' } as const satisfies Evidence;

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('#1969 licensing evidence', () => {
	it('rejects an offline comparison as proof of the native licensing check', () => {
		expect(waveOne.licensing).toBe('setjoin');
		const evidence = passed.map((row) =>
			row.check === 'licensing' ? { ...row, source: waveOne.ledger } : row
		);
		expect(validateScorecard(evidence)).toEqual({ status: 'invalid', rows: [] });
	});

	it.each([
		{ language: 'en', open: 'Pending', pass: 'Passed' },
		{ language: 'zh', open: '待验证', pass: '已通过' },
		{ language: 'de', open: 'Ausstehend', pass: 'Bestanden' }
	] as const)('withdraws a pass for missing, pending or blocked evidence in $language', async ({
		language, open, pass
	}) => {
		setLocale(language);
		const text = copy[language];
		const view = render(OracleScorecard, { props: { enabled: true } });
		const status = screen.getByRole('status');

		async function restorePass() {
			await view.rerender({ evidence: passed });
			expect(status).toHaveTextContent(`${text.overall} · ${pass}`);
			expect(screen.getByText(text.check.licensing).closest('li')).toHaveTextContent(pass);
		}

		for (const evidence of [others, [...others, pending]]) {
			await restorePass();
			await view.rerender({ evidence });
			expect(status).toHaveTextContent(`${text.overall} · ${open}`);
			expect(status).not.toHaveTextContent(`${text.overall} · ${pass}`);
			expect(status).toHaveTextContent(`${pass} ${others.length}`);
			const row = screen.getByText(text.check.licensing).closest('li');
			expect(row).toHaveTextContent(open);
			expect(row).not.toHaveTextContent(pass);
		}

		await restorePass();
		// @ts-expect-error A blocked result from an untyped caller is outside the evidence contract.
		const blocked: Evidence = { ...pending, status: 'blocked' };
		await view.rerender({ evidence: [...others, blocked] });
		expect(status).toHaveTextContent(text.invalid);
		expect(status).not.toHaveTextContent(pass);
		expect(screen.queryByRole('listitem')).toBeNull();
	});
});

describe('#1969 scorecard naming', () => {
	const forbidden = new RegExp([
		'Calendar' + 'Set', 'Chat' + 'Set', 'Approvals' + 'Set', 'l10' + 'n_', 'Od' + 'oo', 'LG' + 'PL'
	].join('|'), 'i');
	const allowed = new SvelteSet<string>(SUITE_TEN_APPS.map((app) => app.name));

	function suiteNames(content: string) {
		const names = content.match(/\b[A-Za-z][A-Za-z0-9]*Set\b/g) ?? [];
		return { names, unknown: names.filter((name) => !allowed.has(name)) };
	}

	it('recognizes ratified suite names and flags only unlisted names', () => {
		expect(suiteNames('MailSet, FlowSet.')).toEqual({
			names: ['MailSet', 'FlowSet'], unknown: []
		});
		expect(suiteNames('MailSet, ExampleSet.')).toEqual({
			names: ['MailSet', 'ExampleSet'], unknown: ['ExampleSet']
		});
	});

	it.each(['en', 'zh', 'de'] as const)('uses only ratified suite names in %s', (language) => {
		setLocale(language);
		render(OracleScorecard, { props: { enabled: true } });
		const region = screen.getByRole('region');
		expect(region).toHaveTextContent(copy[language].check.licensing);

		// Include messages outside the default view, such as the invalid and empty states.
		const content = JSON.stringify(copy[language]) + ' ' + region.textContent;
		expect(content).not.toMatch(forbidden);
		expect(suiteNames(content).unknown).toEqual([]);
	});
});
