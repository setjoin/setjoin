import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale, type Locale } from '$lib/i18n';
import SuiteBindingsPanel from './SuiteBindingsPanel.svelte';
import { suiteApps, type BindingChange, type ErpRecord, type SuiteApp, type SuiteReference } from './suiteBindings';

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

const appNames = {
	MailSet: { en: 'Mail', zh: '邮件', de: 'E-Mail' },
	DriveSet: { en: 'Drive', zh: '云盘', de: 'Drive' },
	Calendar: { en: 'Calendar', zh: '日历', de: 'Kalender' },
	PdfSet: { en: 'PDF', zh: 'PDF', de: 'PDF' },
	Approvals: { en: 'Approvals', zh: '流程', de: 'Genehmigungen' },
	Chat: { en: 'Chat', zh: '聊天', de: 'Chat' },
} satisfies Record<SuiteApp, Record<Locale, string>>;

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

		await rerender({ ...props, references: [{ ...mail, linked: false }] });
		await fireEvent.click(screen.getByRole('button', { name: 'Link · Mail · Budget proposal' }));
		expect(onChange).toHaveBeenCalledWith({
			action: 'link', app: 'MailSet', itemId: mail.itemId, recordId: record.recordId,
		});
		expect(status).toHaveTextContent('Linked (0) · Available (1)');
		await rerender({ ...props, references: [mail] });
		expect(status).toHaveTextContent('Linked (1) · Available (0)');
		await fireEvent.click(screen.getByRole('button', { name: 'Unlink · Mail · Budget proposal' }));
		expect(onChange).toHaveBeenCalledTimes(2);
		expect(onChange).toHaveBeenLastCalledWith({
			action: 'unlink', app: 'MailSet', itemId: mail.itemId, recordId: record.recordId,
		});
	});

	it.each([false, true])('localizes app and action names and preserves callback IDs (linked=%s)', async linked => {
		const onChange = vi.fn<(change: BindingChange) => void>();
		const references = suiteApps.map((app, index) => ({ ...mail, app, linked, label: `Entry ${index + 1}` }));
		render(SuiteBindingsPanel, { enabled: true, record, references, onChange });
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(suiteApps.length);
		expect(screen.getByRole('status')).toHaveTextContent(
			linked ? 'Linked (6) · Available (0)' : 'Linked (0) · Available (6)',
		);
		const firstAction = within(rows[0]).getByRole('button');

		for (const [language, link, unlink] of [
			['en', 'Link', 'Unlink'],
			['zh', '关联', '取消关联'],
			['de', 'Verknüpfen', 'Verknüpfung lösen'],
		] as const) {
			firstAction.focus();
			setLocale(language);
			await tick();
			expect(firstAction).toHaveFocus();
			expect(onChange).not.toHaveBeenCalled();
			const action = linked ? unlink : link;
			for (const [index, row] of rows.entries()) {
				const { app, label, itemId } = references[index];
				const name = appNames[app][language];
				expect(within(row).getByText(name)).toBeVisible();
				if (name !== app) expect(row).not.toHaveTextContent(app);
				const button = within(row).getByRole('button', { name: `${action} · ${name} · ${label}` });
				expect(button.textContent?.trim()).toBe(action);
				await fireEvent.click(button);
				expect(onChange).toHaveBeenNthCalledWith(index + 1, {
					action: linked ? 'unlink' : 'link', app, itemId, recordId: record.recordId,
				});
			}
			expect(onChange).toHaveBeenCalledTimes(suiteApps.length);
			onChange.mockClear();
		}
	});

	it.each([
		{ field: 'tenant', next: { ...record, tenantId: 'tenant-b' }, linked: true },
		{ field: 'company', next: { ...record, companyId: 'company-b' }, linked: true },
		{ field: 'record', next: { ...record, recordId: 'purchase-25' }, linked: true },
		{ field: 'action', next: record, linked: false },
	])('does not retarget an outstanding press after a $field change', async ({ next, linked }) => {
		const onChange = vi.fn<(change: BindingChange) => void>();
		const props = { enabled: true, record, references: [mail], onChange };
		const { rerender } = render(SuiteBindingsPanel, props);
		const pressed = screen.getByRole('button', { name: 'Unlink · Mail · Budget proposal' });
		await fireEvent.mouseDown(pressed);
		await rerender({ ...props, record: next, references: [{ ...mail, ...next, linked }] });
		expect(pressed).not.toBeInTheDocument();
		await fireEvent.click(pressed);
		expect(onChange).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', {
			name: `${linked ? 'Unlink' : 'Link'} · Mail · Budget proposal`,
		}));
		expect(onChange.mock.calls).toStrictEqual([[{
			action: linked ? 'unlink' : 'link', app: mail.app, itemId: mail.itemId, recordId: next.recordId,
		}]]);
	});

	it('moves focus only when the focused action disappears', async () => {
		const props = { enabled: true, record, onChange: vi.fn() };
		const { rerender } = render(SuiteBindingsPanel, { ...props, references: [mail, drive] });
		const unlink = screen.getByRole('button', { name: 'Unlink · Mail · Budget proposal' });
		unlink.focus();
		const available = { ...drive, linked: false };
		await rerender({ ...props, references: [mail, available] });
		expect(unlink).toHaveFocus();
		await rerender({ ...props, references: [{ ...mail, linked: false }, available] });
		expect(screen.getByRole('region')).toHaveFocus();
		expect(props.onChange).not.toHaveBeenCalled();
	});

	it('returns focus to the panel when a reused item changes scope or loses edit rights', async () => {
		const props = { enabled: true, onChange: vi.fn() };
		const { rerender } = render(SuiteBindingsPanel, { ...props, record, references: [mail] });
		const panel = screen.getByRole('region');
		for (const next of [
			{ ...record, companyId: 'company-b' },
			{ ...record, companyId: 'company-b', recordId: 'purchase-25' },
			{ ...record, companyId: 'company-b', recordId: 'purchase-25', canManage: false },
		]) {
			screen.getByRole('button').focus();
			await rerender({ ...props, record: next, references: [{ ...mail, ...next }] });
			expect(panel).toHaveFocus();
		}
		expect(screen.queryByRole('button')).toBeNull();
		expect(props.onChange).not.toHaveBeenCalled();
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
		expect(screen.queryByText(appNames.MailSet.en)).toBeNull();
		expect(container.innerHTML).not.toContain(mail.updatedAt);
		expect(screen.getByText(drive.label)).toBeVisible();

		await rerender({ ...props, references: revoked });
		expect(status).toHaveTextContent('Linked (0) · Available (0) · Unavailable (2)');
		expect(screen.getAllByText('Item unavailable')).toHaveLength(2);
		const [first, second] = screen.getAllByRole('listitem');
		expect(first.innerHTML).toBe(second.innerHTML);
		expect(screen.getByRole('list').querySelector('button, a, time, [aria-label], [title]')).toBeNull();
		for (const value of [
			record.tenantId, record.companyId, record.recordId, 'Old subject', 'Old filename',
			'Private author', 'Hidden preview', '00:05', '22:45', appNames.MailSet.en, appNames.DriveSet.en,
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
			expect(within(panel).getByRole('heading', { name: heading, level: 2 })).toBeVisible();
			expect(within(panel).getByText(appNames.MailSet[language])).toBeVisible();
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
