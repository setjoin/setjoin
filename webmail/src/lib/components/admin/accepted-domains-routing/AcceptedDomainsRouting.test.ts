import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import AcceptedDomainsRouting from './AcceptedDomainsRouting.svelte';

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
	setLocale('en');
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

async function enter(name: string, value: string) {
	await fireEvent.input(screen.getByRole('textbox', { name }), { target: { value } });
}

async function choose(name: string, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
}

describe('Accepted domain routing preview', () => {
	it('shows the hit and miss columns for each example and rejects all unlisted domains', () => {
		render(AcceptedDomainsRouting);
		const matrix = within(screen.getByRole('table', { name: 'Coexistence routing matrix' }));
		expect(matrix.getAllByRole('columnheader').map(header => header.textContent)).toEqual([
			'Domain type', 'Local recipient', 'No local recipient'
		]);
		const rows = matrix.getAllByRole('row').slice(1);
		expect(rows.map(row => within(row).getAllByRole('cell').map(cell => cell.textContent))).toEqual([
			['Deliver locally', 'Reject unknown recipient'],
			['Deliver locally', 'Relay via the internal smart host'],
			['Relay via the outbound MX connector', 'Relay via the outbound MX connector'],
			['Reject unknown domain', 'Reject unknown domain']
		]);
		for (const kind of ['Authoritative', 'InternalRelay', 'ExternalRelay']) {
			expect(matrix.getByRole('rowheader', { name: new RegExp(kind) })).toBeVisible();
		}
	});

	it('updates one live result for example selections, directory outcomes and typed domains', async () => {
		render(AcceptedDomainsRouting);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Relay via the internal smart host');
		await fireEvent.click(screen.getByRole('button', { name: 'mail.example' }));
		expect(screen.getByLabelText('Recipient domain')).toHaveValue('mail.example');
		expect(status).toHaveTextContent('Reject unknown recipient');
		await choose('Directory result', 'hit');
		expect(status).toHaveTextContent('Deliver locally');
		await fireEvent.click(screen.getByRole('button', { name: 'partner.example' }));
		expect(status).toHaveTextContent('Relay via the outbound MX connector');
		await enter('Recipient domain', 'unlisted.example');
		expect(status).toHaveTextContent('Reject unknown domain');
		expect(status).not.toHaveTextContent('Hop');
		await enter('Recipient domain', 'SHARED.EXAMPLE.');
		expect(status).toHaveTextContent('Deliver locally');
		await choose('Directory result', 'unavailable');
		expect(status).toHaveTextContent('Defer delivery');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('removes the candidate when the trace becomes invalid, exhausted or cyclic', async () => {
		render(AcceptedDomainsRouting);
		const status = screen.getByRole('status');
		await enter('Received headers', '3');
		await enter('Relay hops', '3');
		await enter('Hop limit (1–128)', '4');
		expect(status).toHaveTextContent('Hop 4 of 4');
		await enter('Relay hops', '4');
		expect(status).toHaveTextContent('The next hop would exceed the limit');
		expect(status).not.toHaveTextContent('smart host');
		for (const value of ['', '-1', '1e0', '2.5']) {
			await enter('Relay hops', value);
			expect(status).toHaveTextContent('Please check the hop counts and limit');
			expect(screen.getByLabelText('Relay hops')).toHaveAttribute('aria-invalid', 'true');
		}
		await enter('Relay hops', '0');
		await enter('Hop limit (1–128)', '129');
		expect(status).toHaveTextContent('Please check the hop counts and limit');
		expect(screen.getByLabelText('Hop limit (1–128)')).toHaveAttribute('aria-invalid', 'true');
		await enter('Hop limit (1–128)', '4');
		await choose('Previous relay domain', 'shared.example');
		expect(status).toHaveTextContent('The route repeats a domain and connector');
		await choose('Previous relay domain', 'partner.example');
		expect(status).toHaveTextContent('Hop 4 of 4');
	});

	it('switches English, Chinese and German in place while retaining the probe', async () => {
		render(AcceptedDomainsRouting);
		const status = screen.getByRole('status');
		await enter('Recipient domain', 'partner.example');
		await enter('Relay hops', '6');
		await choose('Directory result', 'hit');
		setLocale('zh');
		await tick();
		expect(screen.getByText(/请您选择示例/)).toBeVisible();
		expect(screen.getByRole('table', { name: '共存路由矩阵' })).toBeVisible();
		expect(screen.getByLabelText('收件人域名')).toHaveValue('partner.example');
		expect(status).toHaveTextContent('通过出站 MX 连接器中继');
		expect(status).toHaveTextContent('第 7 跳，上限为 10 跳');
		setLocale('de');
		await tick();
		expect(screen.getByText(/Wählen Sie ein Beispiel/)).toBeVisible();
		expect(screen.getByLabelText('Verzeichnisergebnis')).toHaveValue('hit');
		expect(screen.getByLabelText('Relay-Hops')).toHaveValue('6');
		expect(status).toHaveTextContent('Über den ausgehenden MX-Connector weiterleiten');
		expect(status).toHaveTextContent('Hop 7 von 10');
		await enter('Empfängerdomäne', 'other.example');
		expect(status).toHaveTextContent('Nicht akzeptierte Domäne ablehnen');
		setLocale('en');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Reject unknown domain');
	});
});
