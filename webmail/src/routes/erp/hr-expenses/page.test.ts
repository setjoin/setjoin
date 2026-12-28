import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const fetchSpy = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', fetchSpy.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('/erp/hr-expenses', () => {
	it('renders nothing by default or for a truthy non-boolean flag', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data: { enabled: 'true' } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('mounts all three previews without granting access to missing data', () => {
		render(Page, { props: { data: { enabled: true } } });
		expect(screen.getByRole('region', { name: 'Employee directory' })).toBeVisible();
		expect(screen.getByRole('region', { name: 'Expense claim preview' })).toBeVisible();
		expect(screen.getByRole('region', { name: 'Project timesheet' })).toBeVisible();
		expect(screen.getByText('The directory is unavailable. Please try again later.')).toBeVisible();
		expect(screen.getByText('Expense claims are unavailable for this company.')).toBeVisible();
		expect(screen.getByText('No project is available.')).toBeVisible();
	});

	it('passes supplied data to the previews and discards drafts when disabled', async () => {
		const data = {
			enabled: true,
			snapshot: { scopeKey: 'session', employees: [] },
			context: {
				tenantId: 'tenant', companyId: 'company', requesterId: 'member',
				canSubmit: true, receipts: [], approvers: []
			},
			scope: {
				companyId: 'company', identityId: 'member', capabilityKey: 'grant', scopeKey: 'session'
			},
			project: { id: 'project', name: 'Planning', tasks: [] }
		};
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByText('There are no employees to display.')).toBeVisible();
		expect(screen.getByText('Planning')).toBeVisible();
		await fireEvent.input(screen.getByLabelText('Business purpose'), { target: { value: 'Travel' } });
		expect(screen.getByLabelText('Business purpose')).toHaveValue('Travel');

		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data });
		expect(screen.getByLabelText('Business purpose')).toHaveValue('');
	});
});
