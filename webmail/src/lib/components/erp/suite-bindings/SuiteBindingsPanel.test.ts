import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import SuiteBindingsPanel from './SuiteBindingsPanel.svelte';
import type { BindingChange, ErpRecord, SuiteReference } from './suiteBindings';

const record = {
	tenantId: 'tenant-a', companyId: 'company-a', recordId: 'purchase-24',
	access: 'granted', canManage: true,
} as const satisfies ErpRecord;
const mail = {
	...record, app: 'MailSet', itemId: 'message-7', label: 'Budget proposal',
	updatedAt: '2026-12-28T00:05:00Z', linked: true,
} as const satisfies SuiteReference;
const drive = {
	...mail, app: 'DriveSet', itemId: 'file-8', label: 'Supplier terms.pdf',
	updatedAt: '2026-12-27T22:45:00Z',
} as const satisfies SuiteReference;

const request = vi.fn<typeof fetch>();

beforeEach(() => {
	request.mockClear();
	vi.stubGlobal('fetch', request);
});

afterEach(() => {
	vi.unstubAllGlobals();
	setLocale('en');
	expect(request).not.toHaveBeenCalled();
});

describe('SuiteBindingsPanel', () => {
	it('renders nothing by default and clears the panel when disabled again', async () => {
		const props = { record, references: [mail] };
		const { container, rerender } = render(SuiteBindingsPanel, props);
		expect(container.childElementCount).toBe(0);
		await rerender({ ...props, enabled: true });
		expect(screen.getByText(mail.label)).toBeVisible();
		await rerender({ ...props, enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.innerHTML).not.toContain(mail.label);
	});

	it('requests only the scoped link or unlink and announces confirmed changes in place', async () => {
		const onChange = vi.fn<(change: BindingChange) => void>();
		const props = { enabled: true, record, onChange };
		const { rerender } = render(SuiteBindingsPanel, { ...props, references: [] });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('No items are linked');

		const apps = ['MailSet', 'DriveSet', 'CalendarSet', 'PdfSet', 'Approvals', 'ChatSet'] as const;
		const references = apps.map(app => ({ ...mail, app, label: `Entry from ${app}`, linked: false }));
		await rerender({ ...props, references });
		expect(status).toHaveTextContent('Linked (0) · Available (6)');
		for (const [index, row] of screen.getAllByRole('listitem').entries()) {
			const app = apps[index];
			expect(within(row).getByText(app)).toBeVisible();
			await fireEvent.click(within(row).getByRole('button', { name: `Link · ${app} · Entry from ${app}` }));
			expect(onChange).toHaveBeenNthCalledWith(index + 1, {
				action: 'link', app, itemId: mail.itemId, recordId: record.recordId,
			});
		}
		expect(onChange).toHaveBeenCalledTimes(6);
		expect(status).toHaveTextContent('Linked (0)');
		await rerender({ ...props, references: [mail] });
		expect(status).toHaveTextContent('Linked (1) · Available (0)');
		await fireEvent.click(screen.getByRole('button', { name: 'Unlink · MailSet · Budget proposal' }));
		expect(onChange).toHaveBeenLastCalledWith({
			action: 'unlink', app: 'MailSet', itemId: mail.itemId, recordId: record.recordId,
		});
	});

	it('replaces stale subjects, filenames, accessible names and timestamps with identical tombstones', async () => {
		const onChange = vi.fn();
		const props = { enabled: true, record, onChange };
		const { container, rerender } = render(SuiteBindingsPanel, { ...props, references: [mail, drive] });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Linked (2)');
		expect(screen.getByText(drive.label)).toBeVisible();
		const revoked = [mail, drive].map(item => ({
			...item, access: 'revoked' as const, subject: 'Old subject', filename: 'Old filename',
			author: 'Private author', preview: 'Hidden preview',
		}));

		await rerender({ ...props, references: [revoked[0], drive] });
		expect(status).toHaveTextContent('Linked (1) · Available (0) · Unavailable (1)');
		expect(container.innerHTML).not.toContain(mail.label);
		expect(container.innerHTML).not.toContain(mail.app);
		expect(container.innerHTML).not.toContain(mail.updatedAt);
		expect(screen.getByText(drive.label)).toBeVisible();

		await rerender({ ...props, references: revoked });
		expect(status).toHaveTextContent('Linked (0) · Available (0) · Unavailable (2)');
		expect(screen.getAllByText('Item unavailable')).toHaveLength(2);
		const [first, second] = screen.getAllByRole('listitem');
		expect(first.innerHTML).toBe(second.innerHTML);
		expect(container.querySelector('button, a, time, [aria-label], [title]')).toBeNull();
		for (const value of [
			record.tenantId, record.companyId, record.recordId, 'Old subject', 'Old filename',
			'Private author', 'Hidden preview', '00:05', '22:45',
			...revoked.flatMap(item => [item.label, item.app, item.itemId, item.updatedAt]),
		]) expect(container.innerHTML).not.toContain(value);
		expect(onChange).not.toHaveBeenCalled();
	});

	it('removes actions on loss of edit rights and hides all rows on record revocation', async () => {
		const props = { enabled: true, references: [mail, drive], onChange: vi.fn() };
		const { rerender, container } = render(SuiteBindingsPanel, { ...props, record });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await rerender({ ...props, record: { ...record, canManage: false } });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText(mail.label)).toBeVisible();
		await rerender({ ...props, record: { access: 'revoked' } });
		expect(status).toHaveTextContent('You cannot view references');
		expect(screen.queryByRole('list')).toBeNull();
		expect(container.innerHTML).not.toContain(mail.label);
		expect(container.innerHTML).not.toContain(drive.label);
		expect(props.onChange).not.toHaveBeenCalled();
	});

	it('switches language and UTC formatting in place, including after revocation', async () => {
		const props = { enabled: true, record, references: [mail, { access: 'revoked' } as const] };
		const { rerender, container } = render(SuiteBindingsPanel, props);
		const panel = screen.getByRole('region', { name: 'Suite references' });
		const status = screen.getByRole('status');
		const time = container.querySelector('time');
		expect(time).toHaveAttribute('datetime', mail.updatedAt);
		expect(screen.queryByRole('button')).toBeNull();
		for (const [language, heading, count, hidden] of [
			['en', 'Suite references', 'Linked (1)', 'Item unavailable'],
			['zh', '套件关联项目', '已关联 (1)', '项目不可用'],
			['de', 'Suite-Verknüpfungen', 'Verknüpft (1)', 'Eintrag nicht verfügbar'],
		] as const) {
			setLocale(language);
			await tick();
			expect(panel).toHaveAttribute('lang', language);
			expect(panel).toHaveAccessibleName(heading);
			expect(status).toHaveTextContent(count);
			expect(screen.getByText(hidden)).toBeVisible();
			const expected = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23',
			}).format(Date.parse(mail.updatedAt));
			expect(time?.textContent).toBe(`${expected} UTC`);
		}
		await rerender({ ...props, record: { access: 'revoked' } });
		expect(status).toHaveTextContent('Sie können');
		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('您无法查看');
		expect(container.innerHTML).not.toContain(mail.label);
	});
});
