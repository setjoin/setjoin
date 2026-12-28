import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import ProxyAddressesEditor from './ProxyAddressesEditor.svelte';
import type { ProxyAddresses, ProxyScheme } from './proxyAddresses';

const snapshot: ProxyAddresses = {
	addresses: [
		{ scheme: 'SMTP', value: 'alex@example.org' },
		{ scheme: 'smtp', value: 'team@example.org' },
		{ scheme: 'X500', value: '/o=Example/cn=Old' }
	],
	legacyExchangeDNs: ['/o=Original/ou=First Group/cn=Alex']
};

const status = () => screen.getByRole('status');
const field = (row: number) => screen.getByRole('textbox', { name: 'Address ' + row });
const type = (row: number) => screen.getByRole('combobox', { name: 'Address type ' + row });
const enter = (row: number, value: string) => fireEvent.input(field(row), { target: { value } });
const choose = (row: number, value: ProxyScheme) => fireEvent.change(type(row), { target: { value } });
const add = () => screen.getByRole('button', { name: 'Add address' });
const remove = (row: number) => screen.getByRole('button', { name: 'Remove address ' + row });

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	try {
		cleanup();
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('ProxyAddressesEditor', () => {
	it('announces primary changes in place and retains every historical X500 for replies', async () => {
		render(ProxyAddressesEditor, { snapshot, conflicts: [] });
		const live = status();
		expect(live).toHaveTextContent('Addresses 4 · Replies go to alex@example.org');
		expect(screen.getAllByRole('textbox')).toHaveLength(2);
		expect(screen.getAllByText('Retained for replies')).toHaveLength(2);

		await choose(2, 'SMTP');
		expect(live).toHaveTextContent('Only one address can be primary');
		expect(type(2)).toHaveAttribute('aria-invalid', 'true');
		expect(type(2)).toHaveAttribute('aria-describedby', live.id);
		expect(screen.queryByRole('list')).toBeNull();

		await choose(1, 'smtp');
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Replies go to team@example.org');
		expect(screen.getByText('SMTP:team@example.org')).toBeInTheDocument();
		expect(screen.getByText('smtp:alex@example.org')).toBeInTheDocument();
		await fireEvent.click(remove(1));
		expect(field(1)).toHaveFocus();
		expect(screen.getByText('X500:/o=Example/cn=Old')).toBeInTheDocument();
		expect(screen.getByText('X500:/o=Original/ou=First Group/cn=Alex')).toBeInTheDocument();
		expect(snapshot.addresses[0].scheme).toBe('SMTP');
		expect(snapshot.addresses).toHaveLength(3);
	});

	it('creates a primary from an empty draft, edits SIP and X500, then returns focus after removal', async () => {
		render(ProxyAddressesEditor, { snapshot: { addresses: [], legacyExchangeDNs: [] }, conflicts: [] });
		expect(status()).toHaveTextContent('Please select one primary SMTP address');
		await fireEvent.click(add());
		expect(field(1)).toHaveFocus();
		expect(type(1)).toHaveValue('SMTP');
		await enter(1, 'alex@example.org');
		await fireEvent.click(add());
		expect(type(2)).toHaveValue('smtp');
		await enter(2, 'Alex@EXAMPLE.org');
		expect(status()).toHaveTextContent('already in the list');
		expect(field(2)).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByRole('list')).toBeNull();
		await choose(2, 'SIP');
		expect(screen.getByText('SIP:Alex@EXAMPLE.org')).toBeInTheDocument();
		await choose(2, 'X500');
		expect(status()).toHaveTextContent('Please enter an Exchange name');
		await enter(2, '/o=Example/cn=Previous');
		expect(screen.getByText('X500:/o=Example/cn=Previous')).toBeInTheDocument();
		await fireEvent.click(remove(1));
		expect(status()).toHaveTextContent('Please select one primary SMTP address');
		await fireEvent.click(remove(1));
		expect(add()).toHaveFocus();
	});

	it('rejects cross-tenant collisions without exposing other reservations or keeping stale results', async () => {
		const { rerender } = render(ProxyAddressesEditor, { snapshot, conflicts: [] });
		await enter(2, 'reserved@example.org');
		expect(screen.getByText('smtp:reserved@example.org')).toBeInTheDocument();
		await rerender({ snapshot, conflicts: [
			{ scheme: 'SMTP', value: 'RESERVED@example.org' },
			{ scheme: 'SIP', value: 'hidden@example.org' }
		] });
		expect(status()).toHaveTextContent('This address is already in use');
		expect(screen.queryByRole('list')).toBeNull();
		expect(document.body).not.toHaveTextContent(/hidden@example.org/);
		await enter(2, 'other@example.org');
		expect(screen.getByText('smtp:other@example.org')).toBeInTheDocument();
		await rerender({ snapshot, conflicts: null });
		expect(status()).toHaveTextContent('Address data is unavailable');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('blocks a conflicting historical name without offering to delete it', () => {
		render(ProxyAddressesEditor, { snapshot, conflicts: [
			{ scheme: 'X500', value: '/O=EXAMPLE/CN=old' }
		] });
		expect(status()).toHaveTextContent('A retained Exchange name');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('switches formal copy and live errors without losing the focused draft', async () => {
		render(ProxyAddressesEditor, { snapshot, conflicts: [] });
		const input = field(2);
		input.focus();
		await enter(2, 'ALEX@example.org');
		const live = status();
		expect(live).toHaveTextContent('Please remove the duplicate');
		setLocale('zh');
		await tick();
		expect(live).toHaveTextContent('请您移除重复项');
		expect(screen.getByRole('textbox', { name: '地址 2' })).toBe(input);
		expect(screen.getByRole('button', { name: '添加地址' })).toBeInTheDocument();
		setLocale('de');
		await tick();
		expect(live).toHaveTextContent('Entfernen Sie den doppelten Eintrag');
		expect(screen.getByRole('textbox', { name: 'Adresse 2' })).toBe(input);
		expect(input).toHaveFocus();
		expect(input).toHaveValue('ALEX@example.org');
		await fireEvent.input(input, { target: { value: 'sales@example.org' } });
		expect(live).toHaveTextContent('Antworten gehen an alex@example.org');
	});

	it('forgets the draft when the mailbox snapshot is withdrawn', async () => {
		const { rerender } = render(ProxyAddressesEditor, { snapshot, conflicts: [] });
		await enter(1, 'draft@example.org');
		await rerender({ snapshot: null, conflicts: [] });
		expect(status()).toHaveTextContent('Address data is unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ snapshot, conflicts: [] });
		expect(field(1)).toHaveValue('alex@example.org');
	});
});
