import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { locale } from '$lib/i18n';
import FormulaCompatibilityMatrix from './FormulaCompatibilityMatrix.svelte';
import type { FamilyReport } from './matrix';

afterEach(() => {
	cleanup();
	locale.set('en');
});

const reports: FamilyReport[] = [
	{ id: 'X01', status: 'partial', total: 10, passed: 2, failed: 1 },
	{ id: 'X02', status: 'verified', total: 4, passed: 4, failed: 0 }
];

function bodyRows() {
	return within(screen.getByRole('table')).getAllByRole('row').slice(1);
}

describe('Excel formula compatibility matrix', () => {
	it('names the scroll region, explains restrictions and shows no fabricated counts', () => {
		render(FormulaCompatibilityMatrix, { reports: [] });
		const region = screen.getByRole('region', { name: 'ID and formula family' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(screen.getByText('No comparison results have been supplied.')).toBeVisible();
		expect(bodyRows()).toHaveLength(29);
		const first = within(bodyRows()[0]);
		expect(first.getByText('Unverified')).toBeVisible();
		expect(first.getAllByText('No data')).toHaveLength(3);
		expect(bodyRows()[27]).toHaveTextContent(/Six external functions are blocked/);
		expect(bodyRows()[28]).toHaveTextContent(/Refusal checks do not verify calculations/);
		expect(bodyRows()[28]).toHaveTextContent('Unsupported');
		expect(region).not.toHaveTextContent('%');
	});

	it('filters, resets and sorts with stable full-report totals and accessible sort state', async () => {
		render(FormulaCompatibilityMatrix, { reports });
		const sort = screen.getByRole('button', { name: 'Checked / planned' });
		await fireEvent.click(sort);
		expect(sort.closest('th')).toHaveAttribute('aria-sort', 'ascending');
		expect(bodyRows()[0]).toHaveTextContent('X01');
		await fireEvent.click(sort);
		expect(sort.closest('th')).toHaveAttribute('aria-sort', 'descending');
		expect(bodyRows()[0]).toHaveTextContent('X02');

		const filter = screen.getByRole('combobox', { name: 'Status' });
		const search = screen.getByRole('searchbox', { name: 'Family name or ID' });
		await fireEvent.change(filter, { target: { value: 'partial' } });
		expect(screen.getByRole('status')).toHaveTextContent('Families shown 1 / 29');
		expect(bodyRows()).toHaveLength(1);
		expect(bodyRows()[0]).toHaveTextContent('3 / 10');
		expect(screen.getByText('7 / 14')).toBeVisible();

		await fireEvent.input(search, { target: { value: 'x02' } });
		expect(screen.getByRole('status')).toHaveTextContent('No families match your filters.');
		expect(screen.queryByRole('table')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		expect(filter).toHaveValue('all');
		expect(search).toHaveValue('');
		expect(bodyRows()).toHaveLength(29);
		expect(bodyRows()[0]).toHaveTextContent('X02');
	});

	it('updates labels and numeric formatting without losing the current search', async () => {
		render(FormulaCompatibilityMatrix, { reports: [{ ...reports[0], total: 1200 }] });
		const search = screen.getByRole('searchbox', { name: 'Family name or ID' });
		await fireEvent.input(search, { target: { value: 'X01' } });
		expect(bodyRows()[0]).toHaveTextContent('3 / 1,200');
		locale.set('de');
		await tick();
		expect(screen.getByRole('searchbox', { name: 'Gruppenname oder ID' })).toHaveValue('X01');
		expect(bodyRows()).toHaveLength(1);
		expect(bodyRows()[0]).toHaveTextContent('3 / 1.200');
	});

	it('replaces stale results with a localized error and recovers on a valid update', async () => {
		const { rerender } = render(FormulaCompatibilityMatrix, { reports });
		expect(screen.getByText('7 / 14')).toBeVisible();
		await rerender({ reports: [reports[0], { ...reports[1], failed: -1 }] });
		expect(screen.getByRole('alert')).toHaveTextContent(/invalid or conflicting data/);
		expect(screen.queryByText('7 / 14')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();

		locale.set('zh');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('请您');
		locale.set('de');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Prüfen Sie');
		await rerender({ reports });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('heading', { name: 'Kompatibilität mit Excel-Formeln' })).toBeVisible();
		expect(bodyRows()[0]).toHaveTextContent('Teilweise verifiziert');
	});
});
