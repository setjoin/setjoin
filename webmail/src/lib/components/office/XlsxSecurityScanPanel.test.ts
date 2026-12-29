import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { locale } from '$lib/i18n';
import Panel, {
	type XlsxSecurityFinding as Finding,
	type XlsxSecurityScanReport as Report
} from './XlsxSecurityScanPanel.svelte';
import panelSource from './XlsxSecurityScanPanel.svelte?raw';

afterEach(() => {
	cleanup();
	locale.set('en');
});

const cell = { kind: 'Cell', sheetIndex: 0, address: 'B7' } as const;
const pivot = { kind: 'PivotCalculatedField', pivot: 0, field: 3 } as const;
const web: Finding = { risk: 'WebService', source: cell };
const report: Report = { findings: [web] };
const findings = () => within(screen.getByRole('list', { name: 'Findings' })).getAllByRole('listitem');

describe('XLSX formula security report', () => {
	it('distinguishes a missing scan, a completed empty scan and a blocking scan', async () => {
		const { rerender } = render(Panel, { report: null });
		expect(screen.getByRole('region', { name: 'Formula security scan' })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent(/unavailable.*keep formulas disabled/i);
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();

		await rerender({ report: Object.create({ findings: [] }) as Report });
		expect(screen.getByRole('alert')).toHaveTextContent(/unavailable/i);
		expect(screen.queryByRole('status')).toBeNull();
		await rerender({ report: { findings: [] } });
		expect(screen.getByRole('status')).toHaveTextContent('The scan reported no risks.');
		expect(screen.queryByRole('alert')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('alert')).toHaveTextContent(/Risks detected.*Findings · 1/);
		expect(screen.queryByRole('status')).toBeNull();
		expect(findings()[0]).toHaveTextContent('Sheet 0 · Cell B7');
		await rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByText(/B7/)).toBeNull();
	});

	it('shows each risk and its source without conflating a calculated field with a function', () => {
		const rows: Finding[] = [
			web,
			{ risk: 'Rtd', source: { ...cell, sheetIndex: 2, address: 'XFD1048576' } },
			{ risk: 'Dde', source: { kind: 'PivotCalculatedItem', pivot: 4, item: 0 } },
			{ risk: 'ExternalReference', source: pivot, functionName: 'CUBEVALUE' },
			{ risk: 'NetworkPath', source: { kind: 'DefinedName', index: 7 } },
			{ risk: 'CsvInjection', source: cell }
		];
		render(Panel, { report: { findings: rows } });
		expect(screen.getByRole('alert')).toHaveTextContent('Findings · 6');
		expect(screen.getByText('Indices start at 0.')).toBeVisible();
		const items = findings();
		expect(items.map(item => item.getElementsByClassName('badge')[0]?.textContent?.trim())).toEqual([
			'Web service', 'RTD', 'DDE', 'External reference', 'Network path', 'CSV formula injection'
		]);
		expect(items[0]).toHaveTextContent('WEBSERVICE(…)');
		expect(items[1]).toHaveTextContent(/Sheet 2 · Cell XFD1048576.*RTD\(…\)/);
		expect(items[2]).toHaveTextContent(/Pivot table 4 · Calculated item 0.*DDE\(…\)/);
		expect(within(items[3]).getByText('Pivot table 0 · Calculated field 3')).toHaveClass('badge');
		expect(items[3]).toHaveTextContent('CUBEVALUE(…)');
		expect(items[4]).toHaveTextContent(/Defined name 7.*Target hidden/);
		expect(items[5]).toHaveTextContent('may interpret this text as a formula');
	});

	it.each([
		'CUBEMEMBER', 'CUBEMEMBERPROPERTY', 'CUBEKPIMEMBER', 'CUBERANKEDMEMBER',
		'CUBESET', 'CUBESETCOUNT', 'CUBEVALUE'
	])('shows only the approved %s identifier for an external reference', functionName => {
		const finding: Finding = {
			risk: 'ExternalReference', source: cell, functionName: functionName.toLowerCase()
		};
		render(Panel, { report: { findings: [finding] } });
		expect(screen.getByText('External reference')).toBeVisible();
		expect(screen.getByText(functionName + '(…)')).toHaveAttribute('dir', 'auto');
	});

	it('never copies expressions, injected markup, targets or arbitrary function names into the DOM', () => {
		const payload = 'sensitive-marker';
		const formula = '=WEBSERVICE("https://example.invalid/' + payload + '")';
		const markup = '<script>' + payload + '</script><img src="x">';
		const injected = [
			{ ...web, formula, summary: markup },
			{ risk: 'ExternalReference', source: pivot, functionName: 'CUBE' + markup },
			{ risk: 'NetworkPath', source: cell, path: '//' + payload },
			{ risk: 'CsvInjection', source: cell, formula: '+' + payload },
			{ risk: 'Dde', source: cell, formula: '=service|topic!' + payload }
		] as const;
		const { container } = render(Panel, { report: { findings: injected } });
		expect(findings()).toHaveLength(5);
		expect(findings()[1]).toHaveTextContent('Target hidden');
		expect(container.innerHTML).not.toMatch(/sensitive-marker|example\.invalid|script>|&lt;script|service\|topic|CUBE/);
		expect(container.querySelector('script, img, a, iframe, object')).toBeNull();
	});

	it('strips controls and isolates validated coordinates and redacted summaries', () => {
		const source = Object.freeze({ ...cell, address: '\u202eB\u00007\u2069' });
		const { container } = render(Panel, { report: { findings: [
			{ risk: 'ExternalReference', source, functionName: '\u061cCube\u200bSet\u007f' }
		] } });
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['Sheet 0 · Cell B7', 'CUBESET(…)']);
		expect(container.textContent).not.toMatch(/[\p{Cf}\p{Bidi_Control}]/u);
		expect(container.textContent).not.toContain('\u0000');
		expect(container.textContent).not.toContain('\u007f');
	});

	it('keeps workbook, rule and table findings blocking even without a cell address', () => {
		render(Panel, { report: { findings: [
			{ risk: 'LimitExceeded', source: { kind: 'Workbook' } },
			{ risk: 'UnsupportedFormula', source: { kind: 'Validation', sheet: 1, rule: 0 } },
			{ risk: 'NativeCall', source: { kind: 'ConditionalFormat', sheet: 2, rule: 7 } },
			{ risk: 'UnsafeHyperlink', source: { kind: 'TableColumn', table: 6, column: 4 } }
		] } });
		expect(screen.getByRole('alert')).toHaveTextContent('Risks detected');
		const items = findings();
		expect(items[0]).toHaveTextContent(/Scan limit exceeded.*Workbook/);
		expect(items[1]).toHaveTextContent('Sheet 1 · Validation rule 0');
		expect(items[2]).toHaveTextContent('Sheet 2 · Conditional formatting rule 7');
		expect(items[3]).toHaveTextContent(/Table 6 · Column 4.*HYPERLINK\(…\)/);
	});

	it.each([
		{}, { findings: null }, { findings: 'invalid' }, { findings: [null] },
		{ findings: [web, { ...web, risk: 'constructor' }] },
		{ findings: [{ ...web, risk: 'Unrecognized' }] },
		{ findings: [{ ...web, source: null }] },
		{ findings: [{ ...web, source: { kind: 'Unknown' } }] },
		{ findings: [{ ...web, source: { ...cell, address: 'XFE1' } }] },
		{ findings: [{ ...web, source: { ...cell, address: 'A1048577' } }] },
		{ findings: [{ ...web, source: { ...cell, address: '<b>A1</b>' } }] },
		{ findings: [{ ...web, source: { ...cell, sheetIndex: -1 } }] },
		{ findings: [{ ...web, source: { ...pivot, pivot: 0.25 } }] },
		{ findings: [{ ...web, source: { ...pivot, field: Number.MAX_SAFE_INTEGER + 1 } }] }
	])('rejects the complete malformed report %#', invalid => {
		render(Panel, { report: invalid as Report });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('bounds report work before reading rows and never presents partial results', () => {
		const oversized = Array<Finding>(65).fill(web);
		Object.defineProperty(oversized, 0, { get() { throw new Error('Oversized report read'); } });
		render(Panel, { report: { findings: oversized } });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('keeps the native disclosure focused across locale switches, revocation and refresh', async () => {
		const { rerender } = render(Panel, { report });
		const summary = screen.getByText('How to read the results');
		expect(summary.tagName).toBe('SUMMARY');
		summary.focus();
		await fireEvent.click(summary);
		expect(screen.getByText(/first location for each risk/)).toBeVisible();
		locale.set('zh');
		await tick();
		expect(screen.getByRole('region', { name: '公式安全扫描' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('请您');
		expect(screen.getByText('工作表 0 · 单元格 B7')).toBeVisible();
		expect(summary).toHaveFocus();
		await rerender({ locale: 'de', revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent(/nicht verfügbar.*Lassen Sie/);
		expect(screen.queryByText(/B7/)).toBeNull();
		expect(summary).toHaveFocus();
		await rerender({ revoked: false, report: { findings: [{ risk: 'NetworkPath', source: pivot }] } });
		expect(screen.getByRole('alert')).toHaveTextContent('prüfen Sie');
		expect(screen.getByText('Netzwerkpfad')).toBeVisible();
		expect(screen.getByText('Pivot-Tabelle 0 · Berechnetes Feld 3')).toBeVisible();
		expect(summary).toHaveFocus();
		expect(summary.closest('details')).toHaveAttribute('open');
	});

	function mediaStyle(condition: string, selector: string) {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === condition);
		return Array.from(media?.cssRules ?? []).findLast((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText.split(',').some(part => part.trim() === selector))?.style;
	}

	it('uses active text for the index hint in forced colors', () => {
		const color = mediaStyle('(forced-colors: active)', '.hint')?.color;
		expect(color).not.toMatch(/^graytext$/i);
		expect(color).toMatch(/^canvastext$/i);
	});

	it('applies the forced-color disclosure border only to the details container', () => {
		expect(mediaStyle('(forced-colors: active)', 'details')?.borderColor).toMatch(/^buttonborder$/i);
		expect(mediaStyle('(forced-colors: active)', 'summary')?.borderColor).toBeFalsy();
	});

	it('keeps touch geometry and system focus outlines independent of theme shadows', () => {
		const touch = mediaStyle('(pointer: coarse), (max-width: 767px)', 'summary');
		expect(touch?.minHeight).toBe('var(--touch-target-min)');
		expect(touch?.minWidth).toBe('var(--touch-target-min)');
		expect(mediaStyle('(forced-colors: none)', 'summary:focus-visible')?.boxShadow).toBe('var(--focus-ring)');
		const forced = mediaStyle('(forced-colors: active)', 'summary:focus-visible');
		expect(forced?.outline).toMatch(/solid highlight/i);
		expect(forced?.boxShadow).toBe('none');
	});
});
