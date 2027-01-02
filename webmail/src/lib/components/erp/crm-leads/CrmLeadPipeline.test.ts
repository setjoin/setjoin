import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import CrmLeadPipeline from './CrmLeadPipeline.svelte';
import type { CalendarFollowUp, PipelineRecord } from './pipeline';

const scope = {
	tenantId: 'tenant-a', companyId: 'company-a', userId: 1, authGeneration: 1, capabilityGeneration: 1
};
const record = {
	...scope, access: 'active', id: 'lead-a', title: 'Renewal', kind: 'lead', stage: 'new'
} satisfies PipelineRecord;
const followUp = {
	...scope, access: 'active', recordId: record.id, title: 'Review call',
	calendarId: 'calendar-a', eventId: 'event-a', startsAt: '2032-02-29T00:15:00.000Z'
} satisfies CalendarFollowUp;
const props = { enabled: true, scope, record, followUp };
const network = vi.fn<typeof fetch>();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function expectUtc(status: HTMLElement) {
	const date = new Intl.DateTimeFormat(localeCode(), {
		timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
	}).format(Date.parse(followUp.startsAt));
	const time = status.querySelector('time');
	expect(time).toHaveAttribute('datetime', followUp.startsAt);
	expect(time).toHaveTextContent(date);
	expect(time).toHaveTextContent('00:15 UTC');
}

describe('CRM lead pipeline preview', () => {
	it('renders nothing by default and withdraws all content when disabled', async () => {
		const { container, rerender } = render(CrmLeadPipeline, { props: { scope, record, followUp } });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByRole('region')).toHaveTextContent(record.title);
		await rerender({ enabled: false });
		expect(container.textContent).toBe('');
		expect(container.querySelector('time, select')).toBeNull();
		expect(container.innerHTML).not.toContain(followUp.startsAt);
	});

	it('announces invalid skips, qualification and loss without changing the current stage', async () => {
		render(CrmLeadPipeline, { props });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox', { name: 'Proposed stage' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('No changes will be saved.');
		expect(select).toHaveValue('new');
		await fireEvent.change(select, { target: { value: 'won' } });
		expect(select).toHaveAttribute('aria-invalid', 'true');
		expect(select).toHaveAccessibleDescription('Please select “Qualified” or “Lost” from this stage.');
		expect(status).toHaveTextContent('Please select “Qualified”');
		await fireEvent.change(select, { target: { value: 'qualified' } });
		expect(select).not.toHaveAttribute('aria-invalid', 'true');
		expect(status).toHaveTextContent('This lead would become a qualified opportunity.');
		await fireEvent.change(select, { target: { value: 'lost' } });
		expect(status).toHaveTextContent('The stage would change to “Lost”.');
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('region')).toHaveTextContent('Current stage · New');
		expect(status).toHaveTextContent(followUp.title);
		expectUtc(status);
	});

	it('keeps the draft and updates formal feedback, options and UTC dates in place', async () => {
		render(CrmLeadPipeline, { props });
		const region = screen.getByRole('region', { name: 'Sales pipeline' });
		const status = screen.getByRole('status');
		const select = screen.getByRole('combobox');
		expect(region).toHaveAttribute('lang', 'en');
		await fireEvent.change(select, { target: { value: 'proposal' } });
		for (const [language, label, option, feedback, calendar] of [
			['zh', '拟定阶段', '已提案', '请您重新选择', '日历跟进安排'],
			['de', 'Vorgeschlagene Phase', 'Angebot', 'Wählen Sie', 'Folgetermin im Kalender'],
			['en', 'Proposed stage', 'Proposal', 'Please select', 'Calendar follow-up']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('combobox', { name: label })).toBe(select);
			expect(select).toHaveValue('proposal');
			expect(select).toHaveDisplayValue(option);
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(feedback);
			expect(status).toHaveTextContent(calendar);
			expectUtc(status);
		}
	});

	it('withdraws stale snapshots and clears drafts on session changes and revocation', async () => {
		const { container, rerender } = render(CrmLeadPipeline, { props });
		const status = screen.getByRole('status');
		for (const change of [
			{ scope: { ...scope, companyId: 'company-b' } },
			{ scope: { ...scope, tenantId: 'tenant-b' } },
			{ scope: { ...scope, userId: 2 } },
			{ scope: { ...scope, authGeneration: 2 } },
			{ scope: { ...scope, capabilityGeneration: 2 } },
			{ record: { access: 'revoked' } },
			{ scope: null }
		] as const) {
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'qualified' } });
			await rerender({ ...props, ...change });
			expect(status).toHaveTextContent('This record is unavailable.');
			expect(screen.queryByRole('combobox')).toBeNull();
			for (const detail of [record.title, followUp.title, followUp.startsAt]) {
				expect(container.innerHTML).not.toContain(detail);
			}
			await rerender(props);
			expect(screen.getByRole('combobox')).toHaveValue('new');
			expect(status).toHaveTextContent('No changes will be saved.');
		}
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'lost' } });
		await rerender({ record: { ...record, id: 'lead-b', title: 'Expansion' } });
		expect(screen.getByRole('combobox')).toHaveValue('new');
		expect(status).toHaveTextContent('The linked follow-up is unavailable.');
		expect(container.innerHTML).not.toContain(followUp.title);
	});

	it.each([
		{ companyId: 'company-b' }, { tenantId: 'tenant-b' }, { userId: 2 },
		{ authGeneration: 2 }, { capabilityGeneration: 2 }
	])('resets a draft when a matching record arrives with the new scope %o', async change => {
		const { container, rerender } = render(CrmLeadPipeline, { props });
		const status = screen.getByRole('status');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'qualified' } });
		expect(status).toHaveTextContent('This lead would become a qualified opportunity.');

		const nextScope = { ...scope, ...change };
		await rerender({ scope: nextScope, record: { ...record, ...nextScope } });
		expect(screen.getByText(record.title)).toBeVisible();
		expect(screen.getByRole('combobox')).toHaveValue('new');
		expect(status).toHaveTextContent('No changes will be saved.');
		expect(status).toHaveTextContent('The linked follow-up is unavailable.');
		expect(container.innerHTML).not.toContain(followUp.title);
		expect(container.querySelector('time')).toBeNull();

		await rerender({ followUp: { ...followUp, ...nextScope } });
		expect(status).toHaveTextContent(followUp.title);
		expectUtc(status);
	});

	it('redacts an inaccessible Calendar binding while keeping the authorized record', async () => {
		const { container, rerender } = render(CrmLeadPipeline, { props });
		const status = screen.getByRole('status');
		expectUtc(status);
		const inaccessible: CalendarFollowUp[] = [
			{ access: 'revoked' },
			{ ...followUp, startsAt: '0000-01-01T00:00:00Z' },
			{ ...followUp, startsAt: '2031-02-29T00:15:00Z' }
		];
		for (const event of inaccessible) {
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'lost' } });
			await rerender({ followUp: event });
			expect(screen.getByText(record.title)).toBeVisible();
			expect(screen.getByRole('combobox')).toHaveValue('new');
			expect(status).toHaveTextContent('The linked follow-up is unavailable.');
			expect(container.querySelector('time')).toBeNull();
			if (event.access === 'active') expect(container.innerHTML).not.toContain(event.startsAt);
			for (const detail of [followUp.title, followUp.startsAt, followUp.calendarId, followUp.eventId]) {
				expect(container.innerHTML).not.toContain(detail);
			}
		}
		await rerender({ followUp: null });
		expect(status).toHaveTextContent('No follow-up is linked.');
	});

	it('renders titles as text and removes the selector for a closed opportunity', async () => {
		const opportunity = { ...record, title: '<em>Renewal</em>', kind: 'opportunity', stage: 'proposal' } as const;
		const { container, rerender } = render(CrmLeadPipeline, {
			props: { ...props, record: opportunity, followUp: { ...followUp, title: '<em>Call</em>' } }
		});
		expect(screen.getByText(opportunity.title)).toBeVisible();
		expect(screen.getByText('<em>Call</em>')).toBeVisible();
		expect(container.querySelector('em')).toBeNull();
		const status = screen.getByRole('status');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'won' } });
		expect(status).toHaveTextContent('The stage would change to “Won”.');
		await rerender({ record: { ...opportunity, stage: 'won' } });
		expect(status).toHaveTextContent('This record is closed.');
		expect(screen.queryByRole('combobox')).toBeNull();
	});
});
