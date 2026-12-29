import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import CompanyTxSwitcher from './CompanyTxSwitcher.svelte';
import type { CompanyMembership, CompanyTx } from './companyTx';

const a: CompanyMembership = {
	userId: 'user', companyId: 'a', companyName: 'Company A', status: 'active', roles: ['cfo'],
};
const b: CompanyMembership = { ...a, companyId: 'b', companyName: 'Company B', roles: ['sales'] };
const group: CompanyMembership = { ...a, roles: ['cfo', 'group_consolidation'] };
const props = { enabled: true, userId: 'user', memberships: [a, b] };
const network = vi.fn();
const selectionPrompt = /^Please select an active company\.$/;
const draft = createRawSnippet<[CompanyTx]>(() => ({
	render: () => '<input aria-label="Draft" />',
}));

function company(name: string) {
	return screen.getByRole('radio', { name });
}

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

describe('CompanyTxSwitcher', () => {
	it('renders nothing by default and clears the selection when disabled', async () => {
		const view = render(CompanyTxSwitcher, { props: { userId: 'user', memberships: [a, b] } });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender(props);
		await fireEvent.click(company('Company A'));
		expect(company('Company A')).toBeChecked();
		await view.rerender({ ...props, enabled: false });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender(props);
		expect(company('Company A')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
	});

	it('shows one role per assigned company and announces switches in the same live region', async () => {
		render(CompanyTxSwitcher, { props });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(selectionPrompt);
		const rows = screen.getAllByRole('row');
		expect(within(rows[1]).getByRole('cell')).toHaveTextContent(/^CFO$/);
		expect(within(rows[2]).getByRole('cell')).toHaveTextContent(/^Sales$/);

		await fireEvent.click(company('Company A'));
		expect(status).toHaveTextContent('Company A as CFO');
		expect(screen.queryByRole('combobox')).toBeNull();
		await fireEvent.click(company('Company B'));
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Company B as Sales');
		expect(status).not.toHaveTextContent('CFO');
		expect(company('Company A')).not.toBeChecked();
		expect(company('Company B')).toBeChecked();
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('distinguishes same-name companies by exact ID when switching and viewing a report', async () => {
		const first = { ...group, companyId: '9223372036854775806', companyName: 'Linden' };
		const second = { ...first, companyId: '9223372036854775807' };
		const firstLabel = `Linden (${first.companyId})`;
		const secondLabel = `Linden (${second.companyId})`;
		render(CompanyTxSwitcher, { props: { ...props, memberships: [first, second], children: draft } });
		const status = screen.getByRole('status');
		await fireEvent.click(company(firstLabel));
		expect(status).toHaveTextContent(`working in ${firstLabel} as CFO`);
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'First draft' } });

		const report = screen.getByRole('combobox');
		expect(report).toHaveValue(first.companyId);
		expect(within(report).getByRole('option', { name: secondLabel })).toHaveValue(second.companyId);
		await fireEvent.change(report, { target: { value: second.companyId } });
		expect(status).toHaveTextContent(`viewing ${secondLabel} from ${firstLabel}`);
		expect(status).toHaveTextContent('Read only');
		expect(screen.getByRole('textbox')).toHaveValue('');

		await fireEvent.click(company(secondLabel));
		expect(company(secondLabel)).toBeChecked();
		expect(status).toHaveTextContent(`working in ${secondLabel} as CFO`);
		expect(status).not.toHaveTextContent('Read only');
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Second draft' } });
		await fireEvent.click(company(firstLabel));
		expect(screen.getByRole('combobox')).toHaveValue(first.companyId);
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('keeps a directional override in a company name from reversing the displayed ID', async () => {
		const first = { ...group, companyId: '123', companyName: 'Linden\u202e' };
		const second = { ...b, companyId: '321', companyName: 'Linden' };
		render(CompanyTxSwitcher, { props: { ...props, memberships: [first, second] } });
		await fireEvent.click(company('Linden (123)'));
		expect(screen.getByRole('status')).toHaveTextContent('working in Linden (123) as CFO');

		const report = screen.getByRole('combobox');
		expect(within(report).getByRole('option', { name: 'Linden (123)' })).toHaveValue('123');
		await fireEvent.change(report, { target: { value: '321' } });
		expect(screen.getByRole('status')).toHaveTextContent('viewing Linden (321) from Linden (123)');
	});

	it('qualifies companies that differ only by a zero-width space in the picker and reports', async () => {
		const first = { ...group, companyName: 'Linden' };
		const second = { ...b, companyName: 'Lin\u200bden' };
		render(CompanyTxSwitcher, { props: { ...props, memberships: [first, second] } });
		await fireEvent.click(company('Linden (a)'));
		expect(company('Lin\u200bden (b)')).not.toBeChecked();
		const report = screen.getByRole('combobox');
		expect(within(report).getByRole('option', { name: 'Lin\u200bden (b)' })).toHaveValue('b');
		await fireEvent.change(report, { target: { value: 'b' } });
		expect(screen.getByRole('status')).toHaveTextContent('viewing Lin\u200bden (b) from Linden (a)');
	});

	it.each([
		['tab', '\t'],
		['Braille blank', '\u2800'],
		['Hangul choseong filler', '\u115F'],
		['Hangul jungseong filler', '\u1160'],
		['Hangul filler', '\u3164'],
		['halfwidth Hangul filler', '\uFFA0'],
	])('keeps IDs visible when a %s looks like a space in company labels', async (_, blank) => {
		const first = { ...group, companyName: 'Linden Works' };
		const second = { ...b, companyName: `Linden${blank}Works` };
		render(CompanyTxSwitcher, { props: { ...props, memberships: [first, second] } });
		await fireEvent.click(company('Linden Works (a)'));
		const report = screen.getByRole('combobox');
		expect(within(report).getByRole('option', {
			name: /^Linden[\s\u115F\u1160\u2800\u3164\uFFA0]Works \(b\)$/,
		})).toHaveValue('b');
	});

	it('updates ambiguous labels on refresh without discarding a draft in the same company', async () => {
		const first = { ...group, companyName: 'Linden Works' };
		const input = { ...props, memberships: [first, b], children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Linden Works'));
		const editor = screen.getByRole('textbox');
		await fireEvent.input(editor, { target: { value: 'Unsaved' } });

		await view.rerender({ ...input, memberships: [{ ...b, companyName: ' Linden  Works ' }, first] });
		expect(company('Linden Works (a)')).toBeChecked();
		expect(company('Linden Works (b)')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Linden Works (a) as CFO');
		expect(screen.getByRole('textbox')).toBe(editor);

		await view.rerender(input);
		expect(company('Linden Works')).toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Linden Works as CFO');
		expect(screen.getByRole('textbox')).toHaveValue('Unsaved');
	});

	it('limits reporting to group reads and resets the target when switching companies', async () => {
		render(CompanyTxSwitcher, { props: { ...props, memberships: [group, b] } });
		const status = screen.getByRole('status');
		await fireEvent.click(company('Company A'));
		const report = screen.getByRole('combobox', { name: 'Company to view' });
		await fireEvent.change(report, { target: { value: 'b' } });
		expect(company('Company A')).toBeChecked();
		expect(status).toHaveTextContent('viewing Company B from Company A');
		expect(status).toHaveTextContent('Read only');
		expect(status).not.toHaveTextContent(/CFO|Sales/);

		await fireEvent.click(company('Company B'));
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(status).toHaveTextContent('Company B as Sales');
		expect(status).not.toHaveTextContent('Read only');
		await fireEvent.click(company('Company A'));
		expect(screen.getByRole('combobox')).toHaveValue('a');
	});

	it('keeps a draft across equivalent snapshots and clears it when permissions change', async () => {
		const input = { ...props, memberships: [group, b], children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		const editor = screen.getByRole('textbox');
		await fireEvent.input(editor, { target: { value: 'Unsaved' } });

		await view.rerender({
			...input,
			memberships: [b, { ...group, roles: ['group_consolidation', 'cfo'] }],
		});
		expect(screen.getByRole('textbox')).toBe(editor);
		expect(editor).toHaveValue('Unsaved');

		await view.rerender({ ...input, memberships: [a, b] });
		expect(company('Company A')).toBeChecked();
		expect(editor).not.toBeInTheDocument();
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('clears a draft when only the reporting target changes', async () => {
		const c = { ...b, companyId: 'c', companyName: 'Company C' };
		render(CompanyTxSwitcher, { props: { ...props, memberships: [group, b, c], children: draft } });
		await fireEvent.click(company('Company A'));
		const report = screen.getByRole('combobox');
		await fireEvent.change(report, { target: { value: 'b' } });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unsaved' } });
		await fireEvent.change(report, { target: { value: 'c' } });
		expect(screen.getByRole('status')).toHaveTextContent('viewing Company C from Company A');
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('keeps cleanup bound to the outgoing transaction on report changes, switches and revocation', async () => {
		const released: CompanyTx[] = [];
		const children = createRawSnippet<[CompanyTx]>((tx) => ({
			render: () => '<span>Company content</span>',
			setup: () => () => {
				released.push(tx());
			},
		}));
		const input = { ...props, memberships: [group, b], children };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'b' } });
		await fireEvent.click(company('Company B'));
		await view.rerender({ ...input, memberships: [group, { ...b, status: 'revoked' }] });

		expect(released).toMatchObject([
			{ activeCompanyId: 'a', targetCompanyId: 'a', readOnly: false },
			{ activeCompanyId: 'a', targetCompanyId: 'b', readOnly: true },
			{ activeCompanyId: 'b', targetCompanyId: 'b', readOnly: false },
		]);
	});

	it('withdraws content on revocation and requires a fresh choice after reinstatement', async () => {
		const mounted = vi.fn<(tx: CompanyTx) => void>();
		const children = createRawSnippet<[CompanyTx]>((tx) => ({
			render: () => '<span>Company content</span>',
			setup: () => mounted(tx()),
		}));
		const input = { ...props, children };
		const view = render(CompanyTxSwitcher, { props: input });
		const status = screen.getByRole('status');
		expect(screen.queryByText('Company content')).toBeNull();
		await fireEvent.click(company('Company B'));
		const previous = screen.getByText('Company content');
		expect(mounted).toHaveBeenLastCalledWith(expect.objectContaining({ roles: ['sales'] }));
		await fireEvent.click(company('Company A'));
		expect(previous).not.toBeInTheDocument();
		expect(mounted).toHaveBeenLastCalledWith(expect.objectContaining({ roles: ['cfo'] }));
		expect(screen.getByText('Company content')).toBeInTheDocument();
		await view.rerender({ ...input, memberships: [{ ...a, status: 'revoked' }, b] });
		expect(screen.queryByText('Company content')).toBeNull();
		expect(screen.queryByText('Company A')).toBeNull();
		expect(status).toHaveTextContent('Access denied');
		expect(company('Company B')).not.toBeChecked();
		await view.rerender(input);
		expect(company('Company A')).not.toBeChecked();
		expect(screen.queryByText('Company content')).toBeNull();
	});

	it.each([NaN, Infinity, 8.64e15 + 1])('rejects an invalid first snapshot time of %s', async (checkedAtMs) => {
		const view = render(CompanyTxSwitcher, { props: { ...props, checkedAtMs } });
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('radio')).toBeNull();

		await view.rerender({ ...props, checkedAtMs: 100 });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
	});

	it('blocks a grant replayed at the same time as a revocation received while disabled', async () => {
		const input = { ...props, checkedAtMs: 200, children: draft };
		const revoked: CompanyMembership = { ...a, status: 'revoked' };
		const view = render(CompanyTxSwitcher, {
			props: { ...input, enabled: false, memberships: [revoked, b] },
		});
		await view.rerender(input);
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('radio')).toBeNull();
	});

	it('preserves equivalent grants but requires a newer check after conflicting roles', async () => {
		const input = { ...props, checkedAtMs: 200, memberships: [group, b], children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unsaved' } });
		await view.rerender({
			...input, memberships: [b, { ...group, roles: ['group_consolidation', 'cfo'] }],
		});
		expect(screen.getByRole('textbox')).toHaveValue('Unsaved');

		await view.rerender({ ...input, memberships: [a, b] });
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender(input);
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();

		await view.rerender({ ...input, checkedAtMs: 201 });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(company('Company A'));
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('remembers a newer revocation received while disabled when an older grant returns', async () => {
		const input = { ...props, checkedAtMs: 100, children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		const revoked: CompanyMembership = { ...a, status: 'revoked' };
		const current = { ...input, checkedAtMs: 200, memberships: [revoked, b] };
		await view.rerender({ ...current, enabled: false });
		await view.rerender(input);
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();

		await view.rerender(current);
		expect(screen.queryByRole('radio', { name: 'Company A' })).toBeNull();
		expect(company('Company B')).not.toBeChecked();
	});

	it.each([100, undefined])('rejects stale grants on return to a user (checkedAtMs=%s)', async (checkedAtMs) => {
		const revoked: CompanyMembership = { ...a, status: 'revoked' };
		const input = { ...props, children: draft };
		const view = render(CompanyTxSwitcher, {
			props: { ...input, checkedAtMs: 200, memberships: [revoked, b] },
		});
		await view.rerender({
			...input, userId: 'other', checkedAtMs: 50, memberships: [{ ...a, userId: 'other' }],
		});
		await fireEvent.click(company('Company A'));
		expect(screen.getByRole('textbox')).toBeInTheDocument();

		await view.rerender({ ...input, checkedAtMs });
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();

		await view.rerender({ ...input, checkedAtMs: 300 });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
	});

	it('blocks stale grants after a downgrade and requires a fresh choice on recovery', async () => {
		const input = { ...props, checkedAtMs: 100, children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		const readOnly: CompanyMembership = { ...a, roles: ['group_consolidation'] };
		const current = { ...input, checkedAtMs: 200, memberships: [readOnly, b] };
		await view.rerender(current);
		expect(screen.getByRole('status')).toHaveTextContent('Read only');
		const editor = screen.getByRole('textbox');
		await fireEvent.input(editor, { target: { value: 'Unsaved' } });
		await view.rerender({ ...current, checkedAtMs: 300 });
		expect(screen.getByRole('textbox')).toHaveValue('Unsaved');

		await view.rerender(input);
		expect(screen.getByRole('status')).toHaveTextContent('Company memberships are out of date');
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender({ ...input, checkedAtMs: undefined });
		expect(screen.queryByRole('radio')).toBeNull();

		await view.rerender({ ...current, checkedAtMs: 300 });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(company('Company A'));
		expect(screen.getByRole('status')).toHaveTextContent('Read only');
		expect(screen.getByRole('textbox')).toHaveValue('');

		await view.rerender({ ...input, userId: 'other', memberships: [{ ...a, userId: 'other' }] });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
	});

	it('drops the report draft and selection when the target refresh repeats a role', async () => {
		const input = { ...props, memberships: [group, b], children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'b' } });
		const editor = screen.getByRole('textbox');
		await fireEvent.input(editor, { target: { value: 'Unsaved' } });

		await view.rerender({ ...input, memberships: [group, { ...b, roles: ['sales', 'sales'] }] });
		expect(editor).not.toBeInTheDocument();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Access denied');

		await view.rerender(input);
		expect(company('Company A')).not.toBeChecked();
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(company('Company A'));
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'b' } });
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('denies an open group view if the target disappears or the group role is removed', async () => {
		const input = { ...props, memberships: [group, b] };
		const view = render(CompanyTxSwitcher, { props: input });
		for (const memberships of [[group], [a, b]]) {
			await view.rerender(input);
			await fireEvent.click(company('Company A'));
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'b' } });
			expect(screen.getByRole('status')).toHaveTextContent('Read only');
			await view.rerender({ ...props, memberships });
			expect(screen.getByRole('status')).toHaveTextContent('Access denied');
			expect(screen.queryByRole('combobox')).toBeNull();
			expect(company('Company A')).not.toBeChecked();
		}
	});

	it('never selects a company for a different user or reveals unavailable memberships', async () => {
		const view = render(CompanyTxSwitcher, { props });
		await fireEvent.click(company('Company A'));
		await view.rerender({ ...props, userId: 'other' });
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('no active company memberships');
		await view.rerender({ ...props, userId: 'other', memberships: [{ ...a, userId: 'other' }] });
		expect(company('Company A')).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
	});

	it('clears both drafts and prior denials when switching directly between users', async () => {
		const input = { ...props, children: draft };
		const view = render(CompanyTxSwitcher, { props: input });
		await fireEvent.click(company('Company A'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unsaved' } });
		await view.rerender({ ...input, userId: 'other', memberships: [{ ...a, userId: 'other' }] });
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(company('Company A'));
		expect(screen.getByRole('textbox')).toHaveValue('');

		await view.rerender({ ...input, userId: 'other', memberships: [{ ...b, userId: 'other' }] });
		expect(screen.getByRole('status')).toHaveTextContent('Access denied');
		await view.rerender(input);
		expect(screen.getByRole('status')).toHaveTextContent(selectionPrompt);
		expect(company('Company A')).not.toBeChecked();
	});

	it('updates language, role labels and UTC time in place without losing the selection', async () => {
		const checkedAtMs = Date.UTC(2026, 0, 2, 23, 45);
		render(CompanyTxSwitcher, { props: { ...props, checkedAtMs } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveTextContent(/Jan 2, 2026.*23:45 UTC/);
		await fireEvent.click(company('Company B'));

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent(/2026年1月2日.*23:45 UTC/);
		expect(status).toHaveTextContent('您在Company B的角色为销售人员');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent(/02\.01\.2026.*23:45 UTC/);
		expect(status).toHaveTextContent('Sie arbeiten bei Company B');
		expect(status).toHaveTextContent('Vertrieb');
		expect(company('Company B')).toBeChecked();
	});
});
