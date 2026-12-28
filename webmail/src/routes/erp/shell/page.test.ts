import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const scope = { tenantId: 'tenant-a', companyId: 'north', subjectId: 'member' };
const snapshot: ErpShellSnapshot = {
	enabled: true,
	asOf: '2026-04-01T00:05:00Z',
	session: { ...scope, companyName: 'North', guest: false },
	bindings: [{ ...scope, role: 'sales', active: true }]
};

const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('/erp/shell', () => {
	it('renders nothing by default', () => {
		const { container } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it.each([undefined, false, 1, 'true'])('keeps the shell hidden for enabled=%s', (enabled) => {
		const { container } = render(Page, { props: { data: { enabled, snapshot } } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('mounts the gate without granting module access when the snapshot is missing', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('region', { name: 'ERP preview' })).toBeInTheDocument();
		expect(screen.queryByRole('navigation')).toBeNull();
	});

	it('previews permitted modules and clears all output when switched off', async () => {
		const { container, rerender } = render(Page, { props: { data: { enabled: true, snapshot } } });
		expect(screen.getByRole('navigation', { name: 'ERP modules' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Accounting' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		expect(screen.getByRole('status')).toHaveTextContent('Quotations and sales orders.');

		await rerender({ data: { enabled: false, snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});
});
