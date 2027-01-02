import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import PartyMaster from './PartyMaster.svelte';

const party = {
	companyId: 'north', name: 'Linden', taxId: 'DE123456789',
	customer: true, vendor: false, employee: false
};
const sequence = {
	companyId: 'north', series: 'INV', lastNumber: 41, asOfMs: Date.UTC(2026, 11, 31, 23, 55)
};
const membership = {
	companyId: 'north', identityId: 'member-a', active: true, canAccessPartyMaster: true
};
const props = { enabled: true, companyId: 'north', identityId: 'member-a', membership, party, sequence };
const request = vi.fn();

beforeEach(() => {
	request.mockClear();
	vi.stubGlobal('fetch', request);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(request).not.toHaveBeenCalled();
});

describe('PartyMaster', () => {
	it('renders nothing until explicitly enabled and drops the draft when disabled', async () => {
		const { container, rerender } = render(PartyMaster, { ...props, enabled: undefined });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		await fireEvent.input(screen.getByLabelText('Partner name'), { target: { value: 'Edited' } });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
		await rerender({ ...props, enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		expect(screen.getByLabelText('Partner name')).toHaveValue('Linden');
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
	});

	it.each([
		['revoked membership', { ...membership, active: false }],
		['lost capability', { ...membership, canAccessPartyMaster: false }],
		['missing membership', undefined],
		['another company', { ...membership, companyId: 'south' }],
		['another identity', { ...membership, identityId: 'member-b' }]
	] as const)('hides retained records and discards edits on %s', async (_, denied) => {
		const { container, rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Partner name'), { target: { value: 'Local draft' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Vendor' }));
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');

		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		await rerender({ ...props, membership: denied, sequence: { ...sequence, lastNumber: 81 } });
		const region = screen.getByRole('region', { name: 'Business partner' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region.firstElementChild).toHaveClass('card');
		expect(screen.getByRole('status')).toHaveTextContent('Partner data is unavailable for this company.');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/north|south|member-|Linden|Local draft|DE123456789|INV|UTC/);

		await rerender(props);
		expect(screen.getByLabelText('Partner name')).toHaveValue('Linden');
		expect(screen.getByRole('checkbox', { name: 'Vendor' })).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
	});

	it.each([
		['\u200B', props.identityId],
		[props.companyId, '\u2060'],
		['no\u200Brth', props.identityId],
		[props.companyId, 'member-\u2060a'],
		['no\u034Frth', props.identityId],
		['\u0301', props.identityId],
		[props.companyId, '\u0301'],
		['no\u0000rth', props.identityId],
		[props.companyId, 'member-\u202Ea'],
		['no\uFFF9rth', props.identityId],
		[props.companyId, 'member-\uFFFAa'],
		['no\uD800rth', props.identityId],
		[props.companyId, 'member-\u2028a'],
		['no\u2029rth', props.identityId],
		[props.companyId, 'member-\u2800a']
	])('hides matching records for an invalid scope (%j, %j)', (companyId, identityId) => {
		const { container } = render(PartyMaster, {
			...props, companyId, identityId, membership: { ...membership, companyId, identityId },
			party: { ...party, companyId }, sequence: { ...sequence, companyId }
		});
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Linden|DE123456789|INV/);
	});

	it('keeps combining marks attached to visible scope, name and series text', async () => {
		const companyId = 'Cafe\u0301';
		render(PartyMaster, {
			...props, companyId, membership: { ...membership, companyId },
			party: { ...party, companyId, name: 'Rene\u0301' },
			sequence: { ...sequence, companyId, series: 'RE\u0301' }
		});
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('RE\u0301-42');
	});

	it('discards the entire draft and preview on partner replacement without allowing rollback', async () => {
		const { rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Tax ID (optional)'), { target: { value: '987654' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Employee' }));
		await fireEvent.click(screen.getByRole('button'));
		const replacement = { ...props, party: { ...party, name: 'Cedar' } };
		await rerender(replacement);
		expect(screen.getByLabelText('Partner name')).toHaveValue('Cedar');
		expect(screen.getByLabelText('Tax ID (optional)')).toHaveValue(party.taxId);
		expect(screen.getByRole('checkbox', { name: 'Employee' })).not.toBeChecked();
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
		await rerender({ ...replacement, sequence: { ...sequence, lastNumber: 40 } });
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('keeps edits through a counter refresh and starts a clean preview for a different series', async () => {
		const { container, rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Partner name'), { target: { value: 'Edited' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Vendor' }));
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ ...props, membership: { ...membership }, party: { ...party }, sequence: { ...sequence } });
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		expect(screen.getByLabelText('Partner name')).toHaveValue('Edited');
		expect(screen.getByRole('checkbox', { name: 'Vendor' })).toBeChecked();
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-63');

		const orders = { ...sequence, series: 'PO', lastNumber: 5 };
		await rerender({ ...props, sequence: orders });
		expect(screen.getByLabelText('Partner name')).toHaveValue(party.name);
		expect(screen.getByRole('checkbox', { name: 'Vendor' })).not.toBeChecked();
		expect(container).not.toHaveTextContent('INV');
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('PO-6');

		await rerender(props);
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(container).not.toHaveTextContent(/INV-41|PO-6|UTC/);
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender({ ...props, sequence: { ...orders, lastNumber: 4 } });
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-64');
	});

	it('keeps edits across rejected snapshots until a different valid series arrives', async () => {
		const { rerender } = render(PartyMaster, props);
		const tax = screen.getByLabelText('Tax ID (optional)');
		const vendor = screen.getByRole('checkbox', { name: 'Vendor' });
		await fireEvent.input(tax, { target: { value: '987654' } });
		await fireEvent.click(vendor);
		const invalid = { ...sequence, series: ' INV ' };
		await rerender({ ...props, sequence: invalid });
		expect(screen.getByRole('button')).toBeDisabled();
		expect(tax).toHaveValue('987654');
		expect(vendor).toBeChecked();

		await rerender({ ...props, party: { ...party }, sequence: { ...sequence } });
		expect(screen.getByRole('button')).toBeEnabled();
		expect(tax).toHaveValue('987654');
		expect(vendor).toBeChecked();

		await rerender({ ...props, sequence: { ...sequence, series: 'PO', lastNumber: -1 } });
		expect(screen.getByRole('button')).toBeDisabled();
		expect(tax).toHaveValue('987654');
		await rerender({ ...props, sequence: { ...sequence, series: 'PO' } });
		expect(tax).toHaveValue(party.taxId);
		expect(vendor).not.toBeChecked();
	});

	it('does not bind a new draft to a rolled-back initial series', async () => {
		const { rerender } = render(PartyMaster, { ...props, party: undefined });
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 40 } });
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(screen.getByRole('button')).toBeDisabled();
		const name = screen.getByLabelText('Partner name');
		await fireEvent.input(name, { target: { value: 'Edited' } });

		await rerender({ ...props, sequence: { ...sequence, series: 'PO', lastNumber: 5 } });
		expect(name).toHaveValue('Edited');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('PO-6');

		await rerender(props);
		expect(name).toHaveValue(party.name);
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
	});

	it('keeps the current draft when a different series rolls back', async () => {
		const { rerender } = render(PartyMaster, props);
		const orders = { ...props, sequence: { ...sequence, series: 'PO', lastNumber: 5 } };
		const stale = { ...props, sequence: { ...sequence, lastNumber: 40 } };
		await rerender(orders);
		const name = screen.getByLabelText('Partner name');
		const vendor = screen.getByRole('checkbox', { name: 'Vendor' });
		await fireEvent.input(name, { target: { value: 'Edited' } });
		await fireEvent.click(vendor);

		await rerender(stale);
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(name).toHaveValue('Edited');
		expect(vendor).toBeChecked();

		await rerender(orders);
		expect(name).toHaveValue('Edited');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('PO-6');
		await rerender(stale);
		expect(name).toHaveValue('Edited');
		await rerender(props);
		expect(name).toHaveValue(party.name);
		expect(vendor).not.toBeChecked();
	});

	it('discards edits on an identity change even while the series is invalid', async () => {
		const invalid = { ...props, sequence: { ...sequence, series: '' } };
		const { rerender } = render(PartyMaster, invalid);
		await fireEvent.input(screen.getByLabelText('Tax ID (optional)'), { target: { value: '987654' } });
		const identityId = 'member-b';
		await rerender({ ...invalid, identityId, membership: { ...membership, identityId } });
		expect(screen.getByLabelText('Tax ID (optional)')).toHaveValue(party.taxId);
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('rejects malformed series without echoing them or losing the last valid counter', async () => {
		const { container, rerender } = render(PartyMaster, props);
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
		const missingSeries = { ...sequence };
		Reflect.deleteProperty(missingSeries, 'series');
		for (const invalid of [
			missingSeries,
			{ ...sequence, series: '\u0301' },
			{ ...sequence, series: ' Hidden ', lastNumber: 90 },
			{ ...sequence, series: 'INV\u200B', lastNumber: 40 },
			{ ...sequence, series: 'IN\u2060V', lastNumber: 40 },
			{ ...sequence, series: 'IN\uFEFFV', lastNumber: 40 },
			{ ...sequence, series: 'INV\uFE0F', lastNumber: 40 },
			{ ...sequence, series: 'IN\u200DV', lastNumber: 40 },
			{ ...sequence, series: 'IN\u2800V', lastNumber: 40 },
			{ ...sequence, series: 'IN\u0600V', lastNumber: 40 },
			{ ...sequence, series: 'IN\uD800V', lastNumber: 40 },
			{ ...sequence, series: 'IN\u2028V', lastNumber: 40 },
			{ ...sequence, series: 'IN\u2029V', lastNumber: 40 },
			{ ...sequence, series: 'INV\u202E' },
			{ ...sequence, series: 'IN\nV' }
		]) {
			await rerender({ ...props, sequence: invalid });
			expect(screen.getByRole('status')).toHaveTextContent('The document sequence is invalid.');
			expect(screen.getByRole('button')).toBeDisabled();
			expect(container).not.toHaveTextContent(/Hidden|INV|UTC/);
		}
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 12 } });
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender(props);
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-43');
	});

	it('rejects a malformed counter after a preview without coercing it or advancing', async () => {
		const { container, rerender } = render(PartyMaster, props);
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-42');

		const malformed = { ...sequence };
		Reflect.set(malformed, 'lastNumber', { toString: null });
		await rerender({ ...props, sequence: malformed });
		expect(status).toHaveTextContent('The document sequence is invalid.');
		expect(container).not.toHaveTextContent(/INV|UTC/);
		expect(button).toBeDisabled();
		await fireEvent.click(button);

		await rerender(props);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-43');
	});

	it('remembers an unpreviewed counter across invalid and unrelated series', async () => {
		const { container, rerender } = render(PartyMaster, props);
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 70 } });
		await rerender({ ...props, sequence: { ...sequence, series: '' } });
		await rerender({ ...props, sequence: { ...sequence, series: 'PO', lastNumber: 1 } });
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 69 } });
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(container).not.toHaveTextContent(/INV-69|UTC/);
	});

	it('retains only authorized counters while records are missing, malformed or mismatched', async () => {
		const { container, rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Partner name'), { target: { value: 'Edited' } });
		await fireEvent.click(screen.getByRole('button'));
		const incomplete = { ...party };
		Reflect.deleteProperty(incomplete, 'name');
		const latest = { ...sequence, lastNumber: 62 };
		for (const patch of [
			{ party: undefined, sequence: latest },
			{ party: incomplete },
			{ sequence: undefined },
			{ sequence: { ...sequence, companyId: 'south', lastNumber: 99 } }
		]) {
			await rerender({ ...props, ...patch });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toMatch(/north|south|Linden|Edited|DE123456789|INV|UTC/);
		}
		await rerender(props);
		expect(screen.getByLabelText('Partner name')).toHaveValue(party.name);
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender({ ...props, sequence: latest });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-63');
	});

	it('resets edits and sequence history when the authorized identity changes in place', async () => {
		const { rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Tax ID (optional)'), { target: { value: '987654' } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		const identityId = 'member-b';
		await rerender({ ...props, identityId, membership: { ...membership, identityId } });
		expect(screen.getByLabelText('Tax ID (optional)')).toHaveValue(party.taxId);
		expect(screen.getByRole('status')).toHaveTextContent('Ready to preview.');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-42');
	});

	it('blocks an invisible name without consuming a preview and allows embedded join controls', async () => {
		render(PartyMaster, props);
		const name = screen.getByLabelText('Partner name');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-42');
		for (const value of [' \u200B\u2800\uFE0F ', '\u0301']) {
			await fireEvent.input(name, { target: { value } });
			expect(status).toHaveTextContent('Please enter the partner’s name.');
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		await fireEvent.input(name, { target: { value: 'نیک\u200Cنام' } });
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-43');
	});

	it('announces validation and increments without advancing on failed edits', async () => {
		render(PartyMaster, props);
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Preview next number' });
		const tax = screen.getByLabelText('Tax ID (optional)');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-42');
		await fireEvent.input(tax, { target: { value: '??' } });
		expect(tax).toHaveAttribute('aria-invalid', 'true');
		expect(tax).toHaveAccessibleDescription(/6–20/);
		expect(status).toHaveTextContent('Please enter 6–20');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		await fireEvent.input(tax, { target: { value: 'DE987654321' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Customer' }));
		expect(button).toBeDisabled();
		expect(status).toHaveTextContent('Please select at least one partner role.');
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Vendor' }));
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Employee' }));
		expect(screen.getByRole('checkbox', { name: 'Vendor' })).toBeChecked();
		expect(screen.getByRole('checkbox', { name: 'Employee' })).toBeChecked();
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-43');
		expect(party.taxId).toBe('DE123456789');
		expect(sequence.lastNumber).toBe(41);
	});

	it('never renders a mismatched party or sequence, even during a company switch', async () => {
		const { container, rerender } = render(PartyMaster, props);
		await fireEvent.input(screen.getByLabelText('Partner name'), { target: { value: 'Local draft' } });
		await fireEvent.click(screen.getByRole('button'));
		const south = { ...party, companyId: 'south', name: 'Cedar', taxId: '123456' };
		const other = { ...sequence, companyId: 'south', series: 'PO', lastNumber: 0 };
		for (const patch of [
			{ party: south }, { sequence: other }, { companyId: '' }, { companyId: 'south' }
		]) {
			await rerender({ ...props, ...patch });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toMatch(/Linden|Cedar|Local draft|123456|INV-|PO-/);
		}
		await rerender({
			...props, companyId: 'south', membership: { ...membership, companyId: 'south' },
			party: south, sequence: other
		});
		expect(screen.getByLabelText('Partner name')).toHaveValue('Cedar');
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('PO-1');
	});

	it('clears the local counter when the company changes even with an identical series', async () => {
		const { rerender } = render(PartyMaster, props);
		await fireEvent.click(screen.getByRole('button'));
		const companyId = 'south';
		await rerender({
			...props, companyId, membership: { ...membership, companyId }, party: { ...party, companyId },
			sequence: { ...sequence, companyId, lastNumber: 1 }
		});
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('INV-2');
	});

	it('blocks a rollback from an observed counter even without a click at that counter', async () => {
		const { container, rerender } = render(PartyMaster, props);
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-42');
		const latest = { ...props, sequence: { ...sequence, lastNumber: 62 } };
		await rerender(latest);
		expect(container).toHaveTextContent('INV-62');
		expect(status).toHaveTextContent('Ready to preview.');

		await rerender({ ...props, sequence: { ...sequence, lastNumber: 50 } });
		expect(status).toHaveTextContent('The sequence has changed.');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(container).not.toHaveTextContent(/INV-(42|50|51)/);

		await rerender(latest);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-63');
	});

	it('uses updated snapshots, blocks rollbacks and handles invalid dates without throwing', async () => {
		const { rerender } = render(PartyMaster, props);
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		await fireEvent.click(button);
		expect(status).toHaveTextContent('INV-63');
		await rerender(props);
		expect(status).toHaveTextContent('The sequence has changed.');
		expect(button).toBeDisabled();
		await rerender({ ...props, sequence: { ...sequence, asOfMs: NaN } });
		expect(status).toHaveTextContent('The document sequence is invalid.');
		expect(button).toBeDisabled();
	});

	it('tracks valid counters before the first preview even while the draft is invalid', async () => {
		const { container, rerender } = render(PartyMaster, props);
		const name = screen.getByLabelText('Partner name');
		const button = screen.getByRole('button');
		await fireEvent.input(name, { target: { value: '' } });
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 99, asOfMs: NaN } });
		await rerender(props);
		expect(container).not.toHaveTextContent('INV-41');
		await fireEvent.input(name, { target: { value: 'Linden' } });
		expect(screen.getByRole('status')).toHaveTextContent('The sequence has changed.');
		expect(button).toBeDisabled();
		await rerender({ ...props, sequence: { ...sequence, lastNumber: 62 } });
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('INV-63');
	});

	it('handles back-to-back clicks and leaves the final preview visible at the limit', async () => {
		render(PartyMaster, {
			...props, sequence: { ...sequence, lastNumber: Number.MAX_SAFE_INTEGER - 2 }
		});
		const button = screen.getByRole('button');
		button.click();
		button.click();
		button.click();
		await tick();
		expect(button).toBeDisabled();
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(`INV-${Number.MAX_SAFE_INTEGER}`);
		expect(status).toHaveTextContent('The sequence has reached its limit.');
	});

	it('updates language, validation and UTC time in place without resetting the preview', async () => {
		render(PartyMaster, props);
		const region = screen.getByRole('region', { name: 'Business partner' });
		const status = screen.getByRole('status');
		const name = screen.getByLabelText('Partner name');
		expect(region).toHaveAttribute('lang', 'en');
		expect(region.firstElementChild).toHaveClass('card');
		await fireEvent.click(screen.getByRole('button'));
		await fireEvent.input(name, { target: { value: ' ' } });
		expect(status).toHaveTextContent('Please enter the partner’s name.');
		for (const [language, heading, message] of [
			['zh', '业务伙伴', '请您输入伙伴名称。'],
			['de', 'Geschäftspartner', 'Bitte geben Sie den Namen des Geschäftspartners ein.']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { name: heading })).toBeVisible();
			expect(name).toHaveValue(' ');
			expect(status).toHaveTextContent(message);
			const timestamp = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(sequence.asOfMs);
			expect(region.textContent).toContain(`${timestamp} UTC`);
		}
		await fireEvent.input(name, { target: { value: 'Linde' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Nächste Nummer anzeigen' }));
		expect(status).toHaveTextContent('Nummer in der Vorschau INV-43');
	});
});
