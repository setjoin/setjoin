import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { locale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	locale.set('en');
});

describe('read-only address book policy preview', () => {
	it('switches segments, withdraws all details on failure and recovers without requests', async () => {
		const network = vi.fn();
		vi.stubGlobal('fetch', network);
		const view = render(Page);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Address book policies');
		expect(screen.getByText(/read-only preview/)).toBeVisible();
		const mailbox = screen.getByRole('combobox', { name: 'Sample mailbox' });
		const check = screen.getByRole('combobox', { name: 'Isolation check' });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('abp-north');
		expect(screen.getAllByRole('list')).toHaveLength(3);
		const rooms = screen.getByRole('list', { name: 'Room list' });
		expect(within(rooms).getAllByRole('listitem')).toHaveLength(1);
		expect(rooms).toHaveTextContent('Cedar room');
		expect(screen.queryByText('Birch room')).toBeNull();

		await fireEvent.change(mailbox, { target: { value: 'lea' } });
		expect(status).toHaveTextContent('abp-south');
		expect(screen.queryByText('Cedar room')).toBeNull();
		expect(screen.getByRole('list', { name: 'Room list' })).toHaveTextContent('Birch room');
		const offline = screen.getByRole('list', { name: 'Offline address book (OAB)' });
		expect(within(offline).getAllByRole('listitem').map(item => item.textContent))
			.toStrictEqual(['Lea Klein', 'Sam Park']);

		for (const [value, reason] of [
			['unassigned', 'assignment'], ['duplicate', 'duplicate'], ['foreign', 'tenant'],
			['gal', 'leak'], ['roomList', 'leak'], ['oab', 'leak']
		] as const) {
			await fireEvent.change(check, { target: { value } });
			expect(status).toHaveTextContent('Preview blocked');
			expect(status).toHaveTextContent(copy.en.reasons[reason]);
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.queryByText(/abp-|rooms-|gal-|oab-/)).toBeNull();
			expect(screen.queryByText('Sam Park')).toBeNull();
			await fireEvent.change(check, { target: { value: 'isolated' } });
			expect(status).toHaveTextContent('abp-south');
			expect(screen.getAllByRole('list')).toHaveLength(3);
		}
		expect(screen.queryByRole('button')).toBeNull();
		view.unmount();
		await tick();
		expect(network).not.toHaveBeenCalled();
	});

	it('preserves the selected example and uses formal localized guidance', async () => {
		render(Page);
		const mailbox = screen.getByRole('combobox', { name: copy.en.mailbox });
		await fireEvent.change(mailbox, { target: { value: 'lea' } });
		for (const code of ['zh', 'de'] as const) {
			locale.set(code);
			await tick();
			const labels = copy[code];
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByText(labels.intro)).toHaveTextContent(code === 'zh' ? '您' : 'Sie');
			expect(screen.getByRole('combobox', { name: labels.mailbox })).toHaveValue('lea');
			expect(screen.getByRole('list', { name: labels.listNames.roomList }))
				.toHaveTextContent(labels.names.birch);
			const check = screen.getByRole('combobox', { name: labels.scenario });
			await fireEvent.change(check, { target: { value: 'foreign' } });
			expect(screen.getByRole('status')).toHaveTextContent(labels.reasons.tenant);
			expect(screen.queryByRole('list')).toBeNull();
			await fireEvent.change(check, { target: { value: 'isolated' } });
		}
	});
});
