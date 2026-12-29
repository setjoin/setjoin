import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { packCopy } from './copy';
import JurisdictionPackSelector from './JurisdictionPackSelector.svelte';
import type { JurisdictionPack } from './jurisdictionPacks';

const { details, provenance, references } = packCopy.en;
const cnRates = '13% / 9% / 6% / 0%';

function expectSources(code: JurisdictionPack['code']) {
	expect(screen.getByText(references[code])).toBeVisible();
	const notice = screen.getByText(provenance);
	expect(notice).toBeVisible();
	expect(notice).toHaveTextContent('Clean-room implementation based on public standards and tax law.');
	expect(notice).toHaveTextContent('No code or assets from other ERP systems are included.');
}

function expectEnhancedChina() {
	expect(screen.getByRole('radio', { checked: true })).toHaveAccessibleName('China (CN)');
	expect(screen.getByRole('status')).toHaveTextContent('China (CN) · Enhanced pack');
	expect(screen.getByText('VAT rates')).toBeVisible();
	expect(screen.getByText(cnRates)).toBeVisible();
	expect(screen.getAllByRole('definition').map((item) => item.textContent)).toEqual([
		cnRates,
		details.cas[1],
		details.redStorno[1],
		details.eInvoiceSlot[1],
		details.extensions[1],
	]);
	expectSources('CN');
}

describe('CN enhanced pack and standard baselines (#1962, #1963)', () => {
	afterEach(() => {
		cleanup();
		setLocale('en');
	});

	it.each([
		{
			code: 'US' as const,
			name: 'United States (US)',
			descriptions: [details.salesTax[1], details.form1099[1]],
		},
		{
			code: 'EU' as const,
			name: 'European Union (EU)',
			descriptions: [details.euVat[1], details.peppol[1]],
		},
	])('keeps provenance visible from CN to $code and back', async ({ code, name, descriptions }) => {
		const onchange = vi.fn();
		render(JurisdictionPackSelector, { enabled: true, onchange });
		expectEnhancedChina();
		expect(onchange).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('radio', { name }));
		expect(screen.getByRole('radio', { checked: true })).toHaveAccessibleName(name);
		expect(screen.getByRole('status')).toHaveTextContent(`${name} · Standard baseline`);
		expect(screen.queryByText('VAT rates')).toBeNull();
		expect(screen.queryByText(/\d+%/)).toBeNull();
		expect(screen.getAllByRole('definition').map((item) => item.textContent)).toEqual(descriptions);
		expect(screen.queryByText(references.CN)).toBeNull();
		expectSources(code);

		await fireEvent.click(screen.getByRole('radio', { name: 'China (CN)' }));
		expectEnhancedChina();
		expect(screen.queryByText(references[code])).toBeNull();
		expect(onchange.mock.calls).toEqual([[code], ['CN']]);
	});

	it('localizes all four CN rates and the notice without changing the selection', async () => {
		setLocale('zh');
		const onchange = vi.fn();
		render(JurisdictionPackSelector, { enabled: true, onchange });
		expect(screen.getByRole('status')).toHaveTextContent('中国 (CN) · 增强版');
		expect(screen.getByText('增值税税率')).toBeVisible();
		expect(screen.getByText(cnRates)).toBeVisible();
		expect(screen.getByText(packCopy.zh.provenance)).toBeVisible();

		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('China (CN) · Erweitertes Paket');
		expect(screen.getByText('Umsatzsteuersätze')).toBeVisible();
		expect(screen.getByText('13 % / 9 % / 6 % / 0 %')).toBeVisible();
		expect(screen.queryByText(packCopy.zh.provenance)).toBeNull();
		expect(screen.getByText(packCopy.de.provenance)).toBeVisible();
		expect(onchange).not.toHaveBeenCalled();
	});
});
