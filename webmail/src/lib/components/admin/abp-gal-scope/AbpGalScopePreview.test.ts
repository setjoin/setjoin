import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import AbpGalScopePreview from './AbpGalScopePreview.svelte';

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	try {
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});

async function choose(label: string, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name: label }), { target: { value } });
}

function expectVisibility(online: string, offline = online) {
	for (const protocol of ['LDAP', 'NSPI', 'EAS']) {
		expect(screen.getByText(protocol).nextElementSibling).toHaveTextContent(online);
	}
	expect(screen.getByText('OAB').nextElementSibling).toHaveTextContent(offline);
}

describe('GAL scope preview', () => {
	it('updates one live status as the requested policy and viewer change', async () => {
		render(AbpGalScopePreview);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('visible through all four protocols');
		expectVisibility('Visible');

		await choose('Requested GAL', 'B');
		expect(status).toHaveTextContent('Access denied. The request uses another address book policy.');
		expectVisibility('Denied');

		await choose('Viewer’s policy', 'B');
		expect(status).toHaveTextContent('visible through all four protocols');
		expectVisibility('Visible');

		await choose('Viewer’s policy', 'none');
		expect(status).toHaveTextContent('Please select a policy');
		expectVisibility('Denied');

		await choose('Viewer’s policy', 'A');
		await choose('Requested GAL', 'foreign');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('tenant boundary');
		expectVisibility('Denied');
	});

	it('isolates OAB publication and membership without bypassing the GAL', async () => {
		render(AbpGalScopePreview);
		const status = screen.getByRole('status');
		const alternate = screen.getByRole('checkbox', { name: /published under another policy/ });
		await fireEvent.click(alternate);
		expect(status).toHaveTextContent('publication does not match');
		expectVisibility('Visible', 'Denied');
		await fireEvent.click(alternate);
		expectVisibility('Visible');

		await choose('Sample recipient', 'galOnly');
		expect(status).toHaveTextContent('outside the offline address book');
		expectVisibility('Visible', 'Denied');

		await choose('Sample recipient', 'oabOnly');
		expect(status).toHaveTextContent('the recipient must belong to the assigned GAL');
		expectVisibility('Denied');

		for (const value of ['hidden', 'disabled']) {
			await choose('Sample recipient', value);
			expect(status).toHaveTextContent('hidden or disabled');
			expectVisibility('Denied');
		}
	});

	it('keeps the selection and denial in place across live locale changes', async () => {
		render(AbpGalScopePreview);
		const status = screen.getByRole('status');
		await choose('Requested GAL', 'B');

		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '全局地址列表 (GAL) 预览' })).toBeInTheDocument();
		expect(screen.getByLabelText('请求的 GAL')).toHaveValue('B');
		expect(status).toHaveTextContent('请求使用了其他通讯簿策略。');
		expectVisibility('拒绝访问');

		setLocale('de');
		await tick();
		expect(screen.getByLabelText('Angeforderte GAL')).toHaveValue('B');
		expect(status).toHaveTextContent('Die Anfrage verwendet eine andere Adressbuchrichtlinie.');
		expectVisibility('Verweigert');
		await choose('Richtlinie des Betrachters', 'B');
		expect(status).toHaveTextContent('über alle vier Protokolle sichtbar');
		expectVisibility('Sichtbar');

		setLocale('en');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByLabelText('Viewer’s policy')).toHaveValue('B');
		expectVisibility('Visible');
	});
});
