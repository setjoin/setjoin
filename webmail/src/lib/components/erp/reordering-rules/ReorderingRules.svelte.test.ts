import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import ReorderingRules from './ReorderingRules.svelte';

const fetchSpy = vi.fn();
const scope = {
	companyId: 'company-a',
	identityKey: 'identity-a',
	capabilityKey: 'grant-a',
	canPreview: true,
	revoked: false
};
const admitted = { enabled: true, activeCompanyId: scope.companyId, scope };

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

async function enter(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function plan() {
	const view = render(ReorderingRules, { props: { ...admitted } });
	await enter('Maximum stock', '30');
	await enter('Minimum stock', '10');
	await enter('Safety stock', '4');
	await enter('Stock on hand', '18');
	await enter('Already reserved', '3');
	await enter('New demand', '5');
	await enter('Planning date (UTC)', '2028-02-29');
	return view;
}

describe('ReorderingRules', () => {
	it('renders nothing by default and discards the draft when access is withdrawn', async () => {
		const { container, rerender } = render(ReorderingRules);
		expect(container.querySelector('section')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await rerender(admitted);
		await enter('New demand', '7');
		expect(screen.getByRole('status')).toHaveTextContent('Suggested order 7');
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender(admitted);
		expect(screen.getByLabelText('New demand')).toHaveValue('0');
		expect(screen.getByRole('status')).toHaveTextContent('No order needed');
	});

	it('requires a scope even when enabled and localizes the tombstone', async () => {
		const { container } = render(ReorderingRules, { props: { enabled: true } });
		for (const [language, message] of [
			['en', 'This item is unavailable.'],
			['zh', '此项暂不可用。'],
			['de', 'Dieser Eintrag ist nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			expect(container.textContent?.trim()).toBe(message);
			expect(screen.getByRole('status')).toHaveAttribute('lang', language);
			expect(screen.queryByRole('region')).toBeNull();
		}
	});

	it.each([
		{ change: 'company', next: { ...scope, companyId: 'company-b' } },
		{ change: 'identity', next: { ...scope, identityKey: 'identity-b' } },
		{ change: 'capability', next: { ...scope, capabilityKey: 'grant-b' } }
	])('clears the draft when the $change changes while enabled', async ({ next }) => {
		const { rerender } = await plan();
		await enter('New demand', '6');
		expect(screen.getByRole('status')).toHaveTextContent('Suggested order 21');
		await enter('Planning date (UTC)', '');
		expect(screen.getByLabelText('Planning date (UTC)')).toHaveAttribute('aria-invalid', 'true');

		await rerender({ enabled: true, activeCompanyId: next.companyId, scope: next });
		for (const input of screen.getAllByRole('textbox')) expect(input).toHaveValue('0');
		expect(screen.getByLabelText('Planning date (UTC)')).not.toHaveValue('');
		expect(screen.getByLabelText('Planning date (UTC)')).not.toHaveAttribute('aria-invalid');
		expect(screen.getByRole('status')).toHaveTextContent('No order needed');

		await enter('New demand', '9');
		await rerender(admitted);
		expect(screen.getByLabelText('New demand')).toHaveValue('0');
		expect(screen.getByRole('status')).toHaveTextContent('No order needed');
	});

	it('preserves edits across an equivalent scope refresh', async () => {
		const { rerender } = await plan();
		await rerender({ ...admitted, scope: { ...scope } });
		expect(screen.getByLabelText('New demand')).toHaveValue('5');
		expect(screen.getByLabelText('Planning date (UTC)')).toHaveValue('2028-02-29');
	});

	it.each([
		{ reason: 'missing scope', props: { scope: null } },
		{ reason: 'missing active company', props: { activeCompanyId: null } },
		{ reason: 'company mismatch', props: { activeCompanyId: 'company-b' } },
		{ reason: 'blank company', props: { activeCompanyId: ' ', scope: { ...scope, companyId: ' ' } } },
		{ reason: 'blank identity', props: { scope: { ...scope, identityKey: ' ' } } },
		{ reason: 'blank capability', props: { scope: { ...scope, capabilityKey: '' } } },
		{ reason: 'lost capability', props: { scope: { ...scope, canPreview: false } } },
		{ reason: 'revocation', props: { scope: { ...scope, revoked: true } } }
	])('shows only an opaque tombstone on $reason and discards edits', async ({ props }) => {
		const { container, rerender } = await plan();
		await rerender({ ...admitted, ...props });
		expect(container.textContent?.trim()).toBe('This item is unavailable.');
		expect(container.querySelector('section, input, button, time')).toBeNull();
		expect(container.innerHTML).not.toMatch(/company-a|identity-a|grant-a|2028-02-29/);

		await rerender(admitted);
		expect(screen.getByLabelText('New demand')).toHaveValue('0');
		expect(screen.getByRole('status')).toHaveTextContent('No order needed');
	});

	it('updates the same live summary across the threshold, shortfall and reset', async () => {
		await plan();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('No order needed');
		await enter('New demand', '6');
		expect(status).toHaveTextContent('Suggested order 21');
		await enter('New demand', '18');
		expect(status).toHaveTextContent('Suggested order 33');
		expect(within(status).getAllByRole('term').map(term => term.textContent))
			.toEqual(['Reservable now', 'Demand left to reserve', 'Projected stock']);
		expect(within(status).getAllByRole('definition').map(value => value.textContent))
			.toEqual(['11', '7', '-3']);
		await fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No order needed');
		expect(screen.getByLabelText('Minimum stock')).toHaveValue('0');
	});

	it.each([
		['Minimum stock', '-1', 'Please enter zero or a positive whole number.'],
		['Maximum stock', '9', 'Maximum stock must be at least the minimum.'],
		['Safety stock', '11', 'Safety stock cannot exceed the minimum.'],
		['Already reserved', '19', 'Existing reservations cannot exceed stock on hand.'],
		['Planning date (UTC)', '', 'Please enter a valid calendar date.']
	])('withdraws the plan and describes the invalid field for %s', async (label, invalid, message) => {
		await plan();
		const status = screen.getByRole('status');
		const field = screen.getByLabelText(label) as HTMLInputElement;
		const original = field.value;
		await enter(label, invalid);
		expect(field).toHaveAttribute('aria-invalid', 'true');
		expect(field).toHaveAccessibleDescription(message);
		expect(status).toHaveTextContent(label);
		expect(status).toHaveTextContent(message);
		expect(status).not.toHaveTextContent('No order needed');
		expect(within(status).queryByRole('definition')).toBeNull();
		await enter(label, original);
		expect(field).not.toHaveAttribute('aria-invalid');
		expect(status).toHaveTextContent('No order needed');
	});

	it('switches language, UTC dates, quantities and errors in place', async () => {
		await plan();
		await enter('Maximum stock', '1234');
		await enter('New demand', '15');
		const region = screen.getByRole('region', { name: 'Reordering rule' });
		const status = screen.getByRole('status');
		const demand = screen.getByLabelText('New demand');
		demand.focus();
		for (const [language, label, order, instruction] of [
			['en', 'New demand', 'Suggested order 1,234', 'Use whole units.'],
			['zh', '新增需求量', '建议补货量 1,234', '请您'],
			['de', 'Neuer Bedarf', 'Vorgeschlagene Bestellmenge 1.234', 'Geben Sie']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveTextContent(instruction);
			expect(screen.getByLabelText(label)).toBe(demand);
			expect(demand).toHaveFocus();
			expect(demand).toHaveValue('15');
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(order);
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
				.format(Date.UTC(2028, 1, 29));
			expect(status).toHaveTextContent(day + ' UTC');
		}
		await enter('Neuer Bedarf', '-1');
		expect(demand).toHaveAccessibleDescription(/Geben Sie/);
		setLocale('zh');
		await tick();
		expect(demand).toHaveAccessibleDescription(/请您/);
		expect(status).toHaveTextContent('新增需求量');
	});
});
