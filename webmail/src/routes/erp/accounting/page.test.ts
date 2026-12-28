import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const fetchSpy = vi.fn();

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('/erp/accounting', () => {
	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('rejects a truthy non-boolean flag', () => {
		const { container } = render(Page, { props: { data: { enabled: 'true' } } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('shows the chart, matching journal accounts and an open fiscal period when enabled', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('heading', { name: 'Chart of accounts' })).toBeInTheDocument();
		expect(screen.getByRole('table', { name: 'Journal voucher' })).toBeInTheDocument();
		for (const [index, code] of ['1001', '6001'].entries()) {
			expect(screen.getByText(code)).toBeInTheDocument();
			expect(screen.getByRole('textbox', { name: `Account ${index + 1}` })).toHaveValue(code);
		}
		expect(screen.getByRole('region', { name: 'Fiscal period' })).toHaveTextContent('2026-01');
		expect(screen.getByRole('button', { name: 'Start closing' })).toBeEnabled();
	});

	it('clears the page on disable and discards draft edits before re-enabling', async () => {
		const { container, rerender } = render(Page, { props: { data: { enabled: true } } });
		const account = screen.getByRole('textbox', { name: 'Account 1' });
		await fireEvent.input(account, { target: { value: '2002' } });
		expect(account).toHaveValue('2002');

		await rerender({ data: { enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data: { enabled: true } });
		expect(screen.getByRole('textbox', { name: 'Account 1' })).toHaveValue('1001');
	});
});
