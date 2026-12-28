import { render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { versionProtection } from '$lib/drive/versionProtection';
import { setLocale } from '$lib/i18n';
import DpvSummary from './DpvSummary.svelte';

const version = {
	id: 12,
	canSetDeleteProtection: true,
	deleteProtected: true,
	legalHoldActive: false,
	wormActive: false,
	effectiveDeleteProtected: true,
};

describe('DpvSummary', () => {
	afterEach(() => setLocale('en'));

	it.each([
		[true, false],
		[false, true],
		[true, true],
	] as const)('clearing the tag preserves Legal Hold=%s and WORM=%s', async (legalHoldActive, wormActive) => {
		const before = { ...version, legalHoldActive, wormActive };
		const { rerender } = render(DpvSummary, { protection: versionProtection(before) });
		const card = screen.getByRole('region', { name: 'Version protection' });
		const status = within(card).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(within(card).queryByRole('button')).toBeNull();
		expect(card).toHaveTextContent('Removing the tag never lifts a legal hold or ends WORM retention.');
		expect(within(status).getAllByRole('definition')[0]).toHaveTextContent(/^Active$/);

		const receipt = { ...before, deleteProtected: false };
		await rerender({ protection: versionProtection(before, receipt) });
		expect(status).toHaveTextContent('You cannot delete or overwrite this version.');
		expect(within(status).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Delete-Protected Version tag', 'Legal Hold', 'WORM retention',
		]);
		expect(within(status).getAllByRole('definition').map(value => value.textContent?.trim())).toEqual([
			'Inactive', legalHoldActive ? 'Active' : 'Inactive', wormActive ? 'Active' : 'Inactive',
		]);
	});

	it('keeps a reported hold visible when the server aggregate disagrees', () => {
		const protection = versionProtection({
			...version, deleteProtected: false, legalHoldActive: true, effectiveDeleteProtected: false,
		});
		render(DpvSummary, { protection });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Deletion and overwriting remain blocked. Refresh version history.');
		expect(within(status).getAllByRole('definition').map(value => value.textContent?.trim())).toEqual([
			'Unconfirmed', 'Reported active', 'Unconfirmed',
		]);
	});

	it('uses separate heading IDs and scopes each result to its own version', () => {
		const clear = { ...version, id: 13, deleteProtected: false, effectiveDeleteProtected: false };
		render(DpvSummary, { protection: versionProtection(version) });
		render(DpvSummary, { protection: versionProtection(clear) });
		const [first, second] = screen.getAllByRole('region', { name: 'Version protection' });
		expect(first.getAttribute('aria-labelledby')).not.toBe(second.getAttribute('aria-labelledby'));
		expect(within(first).getByRole('status')).toHaveTextContent('You cannot delete or overwrite');
		expect(within(second).getByRole('status')).toHaveTextContent('None of these protections is active.');
	});

	it('updates the explanation and protection names when the language changes', async () => {
		render(DpvSummary, { protection: versionProtection(version) });
		setLocale('zh');
		await tick();
		const card = screen.getByRole('region', { name: '版本保护' });
		expect(card).toHaveAttribute('lang', 'zh');
		expect(card).toHaveTextContent('您无法删除或覆盖此版本。');
		expect(card).toHaveTextContent('移除标记不会解除法律保留，也不会终止 WORM 保留。');

		setLocale('de');
		await tick();
		expect(card).toHaveAttribute('lang', 'de');
		expect(card).toHaveAccessibleName('Versionsschutz');
		expect(card).toHaveTextContent('Wenn Sie die Markierung entfernen, bleiben rechtliche Sperren und die WORM-Aufbewahrung in Kraft.');
		expect(within(card).getByText('Rechtliche Sperre')).toBeVisible();
	});
});
