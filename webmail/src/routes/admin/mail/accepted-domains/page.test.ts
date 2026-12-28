import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { locale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';

const { en } = copy;
const enter = (name: string, value: string) =>
	fireEvent.input(screen.getByRole('textbox', { name }), { target: { value } });
const choose = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

async function planSwitch() {
	await enter(en.domains, 'Example.ORG\nother.test');
	await choose(en.before, 'Authoritative');
	await choose(en.after, 'InternalRelay');
	await enter(en.afterHost, 'MX.example.net');
}

afterEach(() => {
	cleanup();
	locale.set('en');
	vi.unstubAllGlobals();
});

describe('accepted domains preview', () => {
	it('keeps the comparison local through edits, confirmation and unmount', async () => {
		const network = vi.fn();
		vi.stubGlobal('fetch', network);
		const page = render(Page);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(en.title);
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('combobox', { name: en.before })).toHaveValue('');
		expect(screen.getByRole('combobox', { name: en.after })).toHaveValue('');
		await planSwitch();
		expect(screen.getByRole('status')).toHaveTextContent(en.pending);
		expect(screen.queryByRole('table')).toBeNull();
		const approval = screen.getByRole('checkbox', { name: en.approval });
		expect(approval).not.toBeChecked();
		await fireEvent.click(approval);
		const table = screen.getByRole('table', { name: en.preview });
		expect(table).toHaveAccessibleDescription('example.org, other.test');
		const row = within(table).getByRole('row', { name: /No local mailbox/ });
		const cells = within(row).getAllByRole('cell');
		expect(cells).toHaveLength(2);
		expect(cells[0]).toHaveTextContent(/^Reject$/);
		expect(cells[1]).toHaveTextContent(/^Relay to\s*mx\.example\.net$/);
		expect(screen.queryByRole('button')).toBeNull();
		await fireEvent.click(approval);
		expect(screen.queryByRole('table')).toBeNull();
		page.unmount();
		await tick();
		expect(network).not.toHaveBeenCalled();
	});

	it('withdraws a confirmed result on every change and clears old relay hosts', async () => {
		render(Page);
		await planSwitch();
		for (const change of [
			() => enter(en.domains, 'example.org'),
			() => enter(en.afterHost, 'another.test')
		]) {
			await fireEvent.click(screen.getByRole('checkbox'));
			expect(screen.getByRole('table')).toBeInTheDocument();
			await change();
			expect(screen.queryByRole('table')).toBeNull();
			expect(screen.getByRole('checkbox')).not.toBeChecked();
		}
		await fireEvent.click(screen.getByRole('checkbox'));
		await choose(en.after, 'ExternalRelay');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('textbox', { name: en.afterHost })).toHaveValue('');
		expect(screen.queryByRole('checkbox')).toBeNull();
		await enter(en.afterHost, 'another.test');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await choose(en.before, 'InternalRelay');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('textbox', { name: en.beforeHost })).toHaveValue('');
		await enter(en.beforeHost, 'previous.test');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
	});

	it('identifies duplicate lines and never leaves stale results after correction', async () => {
		render(Page);
		await planSwitch();
		await fireEvent.click(screen.getByRole('checkbox'));
		await enter(en.domains, 'Example.org\nEXAMPLE.ORG');
		expect(screen.getByRole('textbox', { name: en.domains })).toBeInvalid();
		expect(screen.getByRole('status')).toHaveTextContent('Line 2');
		expect(screen.getByRole('status')).toHaveTextContent(en.errors.duplicateDomain);
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		await enter(en.domains, 'Example.ORG\nother.test');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('preserves the draft and localizes the comparison when switching languages', async () => {
		render(Page);
		await planSwitch();
		for (const language of ['zh', 'de', 'en'] as const) {
			locale.set(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByRole('combobox', { name: labels.after })).toHaveValue('InternalRelay');
			expect(screen.getByRole('textbox', { name: labels.afterHost })).toHaveValue('MX.example.net');
			const approval = screen.getByRole('checkbox', { name: labels.approval });
			await fireEvent.click(approval);
			const table = screen.getByRole('table', { name: labels.preview });
			expect(within(table).getByRole('rowheader', { name: labels.scenario.outside })).toBeInTheDocument();
			await fireEvent.click(approval);
		}
	});
});
