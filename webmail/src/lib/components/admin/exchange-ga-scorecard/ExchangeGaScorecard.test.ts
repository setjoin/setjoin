import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import ExchangeGaScorecard from './ExchangeGaScorecard.svelte';
import type { ScorecardCell } from './scorecard';

const pass: ScorecardCell = {
	client: 'AndroidOutlook',
	journey: 'AttachmentsAndSearch',
	outcome: 'pass',
	evidence: {
		referenceLabVerified: true,
		cleanRoom: true,
		execution: 'live_client',
		artifactSha256: 'b'.repeat(64)
	}
};
const failure: ScorecardCell = { client: 'IosOutlook', journey: 'OfflineRestartAndSync', outcome: 'fail' };
const probe: ScorecardCell = { ...failure, client: 'IosMailProbe' };

const fetchSpy = vi.fn<typeof fetch>();

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('Exchange GA scorecard', () => {
	it('renders a keyboard-scrollable matrix with all 28 results pending by default', () => {
		render(ExchangeGaScorecard, { props: {} });
		const region = screen.getByRole('region', { name: 'Exchange client journeys' });
		expect(region).toHaveAttribute('tabindex', '0');
		const table = within(region).getByRole('table', { name: 'Exchange client journeys' });
		expect(within(table).getAllByRole('columnheader').map((header) => header.textContent?.trim()))
			.toEqual([
				'Journey', 'Outlook 2024 LTSC (Windows)', 'Outlook for Android',
				'Outlook for iOS', 'iOS Mail (informational)'
			]);
		expect(within(table).getAllByRole('rowheader')).toHaveLength(7);
		expect(within(table).getAllByRole('cell', { name: 'Pending' })).toHaveLength(28);
		expect(screen.getByRole('status')).toHaveTextContent('0 verified · 21 pending lab evidence · 0 failed');
		expect(screen.getByRole('status')).toHaveTextContent('0 verified · 7 pending lab evidence · 0 failed');
	});

	it('updates the same live region and withdraws a pass when evidence disappears', async () => {
		const view = render(ExchangeGaScorecard, { props: { cells: [probe] } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('0 verified · 21 pending lab evidence · 0 failed');
		expect(status).toHaveTextContent('0 verified · 6 pending lab evidence · 1 failed');

		await view.rerender({ cells: [pass, failure, probe] });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('1 verified · 19 pending lab evidence · 1 failed');
		const row = screen.getByRole('row', { name: /Send and retrieve attachments/ });
		expect(within(row).getAllByRole('cell')[1]).toHaveTextContent('Verified pass');
		expect(screen.getAllByRole('cell', { name: 'Failed' })).toHaveLength(2);
		expect(view.container.textContent).not.toContain('b'.repeat(64));

		await view.rerender({ cells: [{ ...pass, evidence: undefined }, failure] });
		expect(status).toHaveTextContent('0 verified · 20 pending lab evidence · 1 failed');
		expect(status).toHaveTextContent('0 verified · 7 pending lab evidence · 0 failed');
		expect(within(row).getAllByRole('cell')[1]).toHaveTextContent('Live clean-room evidence required');
		expect(screen.queryByText('Verified pass')).toBeNull();
	});

	it('switches the table, gate reasons and status in place with the active locale', async () => {
		const incomplete: ScorecardCell = { ...pass, journey: 'AdDisableCrossProtocolRevocation' };
		render(ExchangeGaScorecard, { props: { cells: [incomplete, failure] } });
		const table = screen.getByRole('table');
		const status = screen.getByRole('status');
		expect(table).toHaveTextContent('Incomplete protocol checks');

		setLocale('zh');
		await tick();
		expect(screen.getByRole('table', { name: 'Exchange 客户端测试场景' })).toBe(table);
		expect(screen.getByText(/请您/)).toBeInTheDocument();
		expect(table).toHaveTextContent('协议检查不完整');
		expect(table).toHaveTextContent('iOS 邮件（仅供参考）');
		expect(status).toHaveTextContent('20 项待补充实验室证据 · 1 项未通过');

		setLocale('de');
		await tick();
		expect(screen.getByRole('table', { name: 'Testszenarien der Exchange-Clients' })).toBe(table);
		expect(screen.getByText(/Bitte prüfen Sie/)).toBeInTheDocument();
		expect(table).toHaveTextContent('Protokollprüfungen unvollständig');
		expect(screen.getByRole('cell', { name: 'Fehlgeschlagen' })).toBeInTheDocument();
		expect(status).toHaveTextContent('20 Labornachweise ausstehend · 1 fehlgeschlagen');
		expect(table).not.toHaveTextContent('待验证');
	});
});
