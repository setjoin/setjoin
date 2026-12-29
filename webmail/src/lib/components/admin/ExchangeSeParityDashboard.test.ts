import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import Dashboard, { type CellAssessment, type VersionOverride } from './ExchangeSeParityDashboard.svelte';

const asOf = '2026-06-01T12:00:00Z';
const se = 'EXSE-CU1-ONPREM';
const legacy = 'EX2019-ONPREM-INITIAL';
const assessment: CellAssessment = {
	evidenceTier: 'T0',
	capabilities: [
		{ id: 'calendar', mapping: 'native' },
		{ id: 'contacts', mapping: 'native' },
		{ id: 'archive', mapping: 'alternative' },
		{ id: 'routing', mapping: 'partial' },
		{ id: 'folders', mapping: 'missing' }
	],
	waivers: [
		{ capabilityId: 'routing', owner: 'Mail team', expiresAt: '2026-07-01T12:00:00Z' },
		{ capabilityId: 'folders', owner: 'Operations', expiresAt: '2026-06-01T14:00:00+02:00' },
		{ capabilityId: 'archive', owner: 'Records', expiresAt: '2026-07-01T12:00:01Z' }
	]
};
const cells = {
	[se]: assessment,
	[legacy]: {
		evidenceTier: 'T1',
		capabilities: [{ id: 'contacts', mapping: 'missing' }],
		waivers: []
	}
} as const;

const rules: readonly VersionOverride[] = [
	{ client: 'Mail', version: '16.2', action: 'allow' },
	{ client: 'Mail', version: '16.*', action: 'block' }
];

function button(name: string) {
	return screen.getByRole('button', { name });
}

function count(mapping: string) {
	return screen.getByText(mapping, { selector: 'dt' }).nextElementSibling?.textContent;
}

function versions() {
	const table = screen.getByRole('table', { name: 'MDM client version overrides' });
	return within(table).getAllByRole('row').slice(1).map((row) => within(row).getAllByRole('cell')[2].textContent);
}

afterEach(cleanup);

describe('Exchange SE parity dashboard', () => {
	it('keeps evidence, waiver and action labels free of global badge styles', () => {
		render(Dashboard, { props: { cells, asOf, rules } });
		for (const label of ['experimental · T0', 'Expired', 'Warning', 'allow', 'block']) {
			expect(screen.getByText(label)).not.toHaveClass('badge');
		}
	});

	it('scopes counts, evidence and waivers to the selected support cell', async () => {
		render(Dashboard, { props: { cells, asOf } });
		const selector = screen.getByRole('combobox', { name: 'Support cell' });
		expect(selector).toHaveValue(se);
		expect(screen.getByText('experimental · T0')).toBeInTheDocument();
		expect(['native', 'alternative', 'partial', 'missing'].map(count)).toEqual(['2', '1', '1', '1']);
		await fireEvent.change(selector, { target: { value: legacy } });
		expect(screen.getByRole('heading', { name: 'Exchange 2019' })).toBeInTheDocument();
		expect(screen.getByText('experimental · T1')).toBeInTheDocument();
		expect(['native', 'alternative', 'partial', 'missing'].map(count)).toEqual(['0', '0', '0', '1']);
		expect(screen.queryByText('Expired')).toBeNull();
		expect(screen.getByText('No waivers need attention.')).toBeInTheDocument();
	});

	it('keeps tiers explicit on refresh and never infers admission or evidence from counts', async () => {
		const view = render(Dashboard, { props: { asOf, cells: {} } });
		expect(screen.getByText('Unassessed')).toBeInTheDocument();
		expect(screen.queryByText(/T[012]/)).toBeNull();
		const capabilities = [{ id: 'routing', mapping: 'native' }] as const;
		await view.rerender({ cells: { [se]: { capabilities } } });
		expect(count('native')).toBe('1');
		expect(screen.getByText('experimental · No evidence tier')).toBeInTheDocument();
		expect(screen.getByText('Waiver data unavailable.')).toBeInTheDocument();
		await view.rerender({ cells: { [se]: { capabilities, evidenceTier: 'T2' } } });
		expect(screen.getByText('experimental · T2')).toBeInTheDocument();
		expect(screen.queryByText(/supported|provisional/i)).toBeNull();
	});

	it('includes the precise expiry and 30-day boundaries and reacts to a newer snapshot', async () => {
		const view = render(Dashboard, { props: { cells, asOf } });
		const [expired, warning] = screen.getAllByRole('listitem');
		expect(expired).toHaveTextContent('folders');
		expect(expired).toHaveTextContent('Expired');
		expect(expired).toHaveTextContent('2026-06-01 12:00:00 UTC');
		expect(warning).toHaveTextContent('routing');
		expect(warning).toHaveTextContent('Warning');
		expect(screen.queryByText('archive')).toBeNull();
		await view.rerender({ asOf: '2026-07-01T12:00:00Z' });
		expect(screen.getAllByText('Expired')).toHaveLength(2);
		expect(screen.getByText('archive')).toBeInTheDocument();
	});

	it('lists invalid expiries first in input order and flags an invalid snapshot', async () => {
		const waivers = [
			{ capabilityId: 'routing', owner: 'Operations', expiresAt: '2026-02-30T12:00:00Z' },
			{ capabilityId: 'folders', owner: 'Mail team', expiresAt: asOf },
			{ capabilityId: 'archive', owner: 'Records', expiresAt: 'unknown' }
		];
		const view = render(Dashboard, { props: { asOf, cells: { [se]: { ...assessment, waivers } } } });
		const [first, second, expired] = screen.getAllByRole('listitem');
		expect(first).toHaveTextContent(/routing.*Invalid expiry/);
		expect(second).toHaveTextContent(/archive.*Invalid expiry/);
		expect(expired).toHaveTextContent(/folders.*Expired/);
		await view.rerender({ asOf: '2026-06-01T12:00:00' });
		expect(screen.getByText(/Check the assessment time/)).toBeInTheDocument();
		expect(screen.queryByText('No waivers need attention.')).toBeNull();
	});
});

describe('MDM override drafts', () => {
	it('keeps local rule order across assessment refreshes until the rules are replaced', async () => {
		const onRulesChange = vi.fn();
		const view = render(Dashboard, { props: { cells, asOf, rules, onRulesChange } });
		await fireEvent.click(button('Move Mail 16.* up'));
		await view.rerender({ asOf: '2026-06-02T12:00:00Z' });
		expect(versions()).toEqual(['16.*', '16.2']);
		await view.rerender({ rules: [...rules] });
		expect(versions()).toEqual(['16.2', '16.*']);
		expect(onRulesChange).toHaveBeenCalledExactlyOnceWith([rules[1], rules[0]]);
	});

	it('focuses the inline editor, cancels with Escape and discards unsubmitted input', async () => {
		const onRulesChange = vi.fn();
		render(Dashboard, { props: { cells, asOf, onRulesChange } });
		const open = button('Add rule');
		await fireEvent.click(open);
		const client = screen.getByLabelText('Client');
		expect(client).toHaveFocus();
		await fireEvent.input(client, { target: { value: 'Mobile' } });
		await fireEvent.keyDown(client, { key: 'Escape' });
		expect(screen.queryByRole('form')).toBeNull();
		expect(open).toHaveFocus();
		expect(open).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.click(open);
		expect(screen.getByLabelText('Client')).toHaveValue('');
		await fireEvent.click(button('Cancel'));
		expect(screen.getByText('No version overrides.')).toBeInTheDocument();
		expect(onRulesChange).not.toHaveBeenCalled();
	});

	it('rejects empty names, invalid versions and duplicate matches before emitting a draft', async () => {
		const onRulesChange = vi.fn();
		render(Dashboard, { props: { cells, asOf, rules, onRulesChange } });
		await fireEvent.click(button('Add rule'));
		const submit = button('Add to draft');
		const version = screen.getByLabelText('Version');
		await fireEvent.click(submit);
		expect(screen.getByRole('alert')).toHaveTextContent('Enter a client name');
		await fireEvent.input(screen.getByLabelText('Client'), { target: { value: ' Mail ' } });
		await fireEvent.input(version, { target: { value: '*.*' } });
		await fireEvent.click(submit);
		expect(screen.getByRole('alert')).toHaveTextContent('Enter a version');
		expect(version).toHaveAttribute('aria-invalid', 'true');
		expect(version).toHaveAccessibleDescription('Enter a version such as 16.2 or 16.*.');
		expect(version).toHaveFocus();
		await fireEvent.input(version, { target: { value: '16.*' } });
		await fireEvent.click(submit);
		expect(screen.getByRole('alert')).toHaveTextContent('already exists');
		expect(onRulesChange).not.toHaveBeenCalled();
		await fireEvent.input(screen.getByLabelText('Client'), { target: { value: ' mAiL ' } });
		await fireEvent.click(submit);
		expect(screen.getByRole('alert')).toHaveTextContent('already exists');
		expect(onRulesChange).not.toHaveBeenCalled();
		await fireEvent.input(version, { target: { value: '17.*' } });
		await fireEvent.click(submit);
		expect(onRulesChange).toHaveBeenCalledExactlyOnceWith([
			...rules, { client: 'mAiL', version: '17.*', action: 'quarantine' }
		]);
		expect(button('Add rule')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Added mAiL 17.* at position 3');
		expect(versions()).toEqual(['16.2', '16.*', '17.*']);
	});

	it.each(['allow', 'block', 'quarantine'] as const)('adds an explicit %s rule across cells', async (action) => {
		const onRulesChange = vi.fn();
		render(Dashboard, { props: { cells, asOf, onRulesChange } });
		await fireEvent.click(button('Add rule'));
		await fireEvent.input(screen.getByLabelText('Client'), { target: { value: 'Mobile' } });
		await fireEvent.input(screen.getByLabelText('Version'), { target: { value: '4.1' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: action } });
		await fireEvent.click(button('Add to draft'));
		await fireEvent.change(screen.getByLabelText('Support cell'), { target: { value: legacy } });
		expect(screen.getByRole('cell', { name: action })).toBeInTheDocument();
		expect(onRulesChange).toHaveBeenCalledExactlyOnceWith([{ client: 'Mobile', version: '4.1', action }]);
	});

	it('reorders both ways, preserves input order and restores focus after each removal', async () => {
		const onRulesChange = vi.fn();
		const view = render(Dashboard, { props: { cells, asOf, rules, onRulesChange } });
		expect(button('Move Mail 16.2 up')).toBeDisabled();
		expect(button('Move Mail 16.* down')).toBeDisabled();
		await fireEvent.click(button('Move Mail 16.* up'));
		expect(versions()).toEqual(['16.*', '16.2']);
		expect(onRulesChange).toHaveBeenLastCalledWith([rules[1], rules[0]]);
		expect(button('Move Mail 16.* down')).toHaveFocus();
		await fireEvent.click(button('Move Mail 16.* down'));
		expect(versions()).toEqual(['16.2', '16.*']);
		await fireEvent.click(button('Remove Mail 16.2'));
		expect(button('Remove Mail 16.*')).toHaveFocus();
		expect(onRulesChange).toHaveBeenLastCalledWith([rules[1]]);
		await fireEvent.click(button('Remove Mail 16.*'));
		expect(onRulesChange).toHaveBeenLastCalledWith([]);
		expect(button('Add rule')).toHaveFocus();
		expect(rules.map((rule) => rule.version)).toEqual(['16.2', '16.*']);
		await view.rerender({ rules: [rules[1]] });
		expect(versions()).toEqual(['16.*']);
		expect(onRulesChange).toHaveBeenCalledTimes(4);
	});
});
