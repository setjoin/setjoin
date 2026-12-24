import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import * as i18n from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import type { EmailTemplate } from '$lib/types/jmap';

const emailTemplateList = vi.fn();
const emailTemplateSet = vi.fn();
const emailTemplateDelete = vi.fn();

vi.mock('$lib/jmap/emailTemplates', () => ({
	emailTemplateList: (...args: unknown[]) => emailTemplateList(...args),
	emailTemplateSet: (...args: unknown[]) => emailTemplateSet(...args),
	emailTemplateDelete: (...args: unknown[]) => emailTemplateDelete(...args),
}));

import TemplatesPage from './+page.svelte';

const TEMPLATES: EmailTemplate[] = [
	{
		id: 'tpl-101',
		name: 'Order confirmation',
		subject: 'Your order is confirmed',
		bodyHtml: '<p>Thanks for shopping with us.</p>',
	},
	{
		id: 'tpl-102',
		name: 'Delivery follow-up',
		subject: 'Your order is on its way',
		bodyHtml: '<p>Track your delivery from the link below.</p>',
	},
];

const DUPLICATE_NAME_TEMPLATES: EmailTemplate[] = [
	{
		id: 'tpl-201',
		name: 'Order confirmation',
		subject: 'Your order is confirmed',
		bodyHtml: '<p>Retail order confirmation.</p>',
	},
	{
		id: 'tpl-202',
		name: 'Order confirmation',
		subject: 'Your order has shipped',
		bodyHtml: '<p>Wholesale order confirmation.</p>',
	},
];

const LOCALES = ['en', 'zh', 'de'] as const;

function useLocale(next: (typeof LOCALES)[number]) {
	i18n.setLocale(next);
}

function cloneTemplates(templates: EmailTemplate[]): EmailTemplate[] {
	return templates.map((tpl) => ({ ...tpl }));
}

function templateRow(subject: string): HTMLElement {
	const row = screen.getByText(subject).closest('li');
	if (!row) throw new Error(`Missing template row for subject: ${subject}`);
	return row;
}

function deleteLabel(control: HTMLElement): string {
	const label = control.getAttribute('aria-label');
	if (!label) throw new Error('Delete control is missing an aria-label');
	return label;
}

function deleteConfirmButton(dialog: HTMLElement): HTMLElement {
	return within(dialog).getByRole('button', { name: /delete|remove/i });
}


describe('Templates settings page', () => {
	beforeEach(() => {
		useLocale('en');
		clearToasts();
		emailTemplateList.mockResolvedValue(cloneTemplates(TEMPLATES));
		emailTemplateSet.mockResolvedValue({ ...TEMPLATES[0] });
		emailTemplateDelete.mockResolvedValue({ deleted: true, id: 'tpl-102' });
	});

	afterEach(() => {
		useLocale('en');
		clearToasts();
		vi.resetAllMocks();
	});

	for (const locale of LOCALES) {
		it(`labels delete controls accessibly and uniquely (${locale})`, async () => {
			useLocale(locale);
			emailTemplateList.mockResolvedValue(cloneTemplates(DUPLICATE_NAME_TEMPLATES));
			render(TemplatesPage);

			await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-201')).toBeInTheDocument());

			const first = screen.getByTestId('tpl-delete-tpl-201');
			const second = screen.getByTestId('tpl-delete-tpl-202');
			expect(first).not.toBe(second);
			expect(
				within(templateRow(DUPLICATE_NAME_TEMPLATES[0].subject)).getByRole('button', {
					name: i18n.t('templates.edit'),
				})
			).toBeInTheDocument();

			const firstLabel = deleteLabel(first);
			const secondLabel = deleteLabel(second);
			expect(firstLabel).toContain(DUPLICATE_NAME_TEMPLATES[0].name);
			expect(secondLabel).toContain(DUPLICATE_NAME_TEMPLATES[1].name);
			expect(firstLabel).not.toBe(secondLabel);
			expect(first).toHaveAccessibleName(firstLabel);
			expect(second).toHaveAccessibleName(secondLabel);
			expect(templateRow(DUPLICATE_NAME_TEMPLATES[0].subject)).toHaveTextContent('tpl-201');
			expect(templateRow(DUPLICATE_NAME_TEMPLATES[1].subject)).toHaveTextContent('tpl-202');
			expect(firstLabel.trim()).not.toBe(DUPLICATE_NAME_TEMPLATES[0].name);
			expect(secondLabel.trim()).not.toBe(DUPLICATE_NAME_TEMPLATES[1].name);

			for (const button of [first, second]) {
				expect(button).toBeInstanceOf(HTMLButtonElement);
				expect(button.tabIndex).toBe(0);
				button.focus();
				expect(button).toHaveFocus();
			}
		});
	}

	it('shows an initial read error and waits for an explicit manual retry', async () => {
		emailTemplateList.mockRejectedValueOnce(new Error('offline'));
		render(TemplatesPage);

		const retry = await waitFor(() =>
			screen.getByRole('button', { name: /(retry|try again|reload)/i })
		);
		expect(emailTemplateList).toHaveBeenCalledTimes(1);
		expect(screen.queryByTestId('tpl-delete-tpl-101')).not.toBeInTheDocument();

		await fireEvent.click(retry);

		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		expect(emailTemplateList).toHaveBeenCalledTimes(2);
		expect(screen.getByText(TEMPLATES[1].name)).toBeInTheDocument();
	});

	it('hides the empty state while reloading after an initially empty load', async () => {
		let resolveReload!: (rows: EmailTemplate[]) => void;
		const reloadPending = new Promise<EmailTemplate[]>((resolve) => { resolveReload = resolve; });
		emailTemplateList.mockResolvedValueOnce([]).mockReturnValueOnce(reloadPending);
		emailTemplateSet.mockResolvedValueOnce(null);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByText(i18n.t('templates.empty'))).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), { target: { value: 'First template' } });
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() => expect(emailTemplateSet).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(emailTemplateList).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByText(i18n.t('templates.empty'))).not.toBeInTheDocument());

		resolveReload([
			{ id: 'tpl-301', name: 'First template', subject: 'Hello', bodyHtml: '<p>Hello</p>' },
		]);
		await waitFor(() => expect(screen.getByText('First template')).toBeInTheDocument());
		expect(screen.queryByText(i18n.t('templates.empty'))).not.toBeInTheDocument();
	});

	it('opens confirmation for the chosen record and cancel issues zero writes', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());

		const trigger = screen.getByTestId('tpl-delete-tpl-102');
		trigger.focus();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);

		await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument());
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(TEMPLATES[1].name);
		expect(emailTemplateDelete).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(emailTemplateDelete).not.toHaveBeenCalled();
		expect(emailTemplateSet).not.toHaveBeenCalled();
		await waitFor(() => expect(trigger).toHaveFocus());
	});

	it('deletes only the confirmed template and keeps the chosen record on rejection', async () => {
		emailTemplateDelete.mockRejectedValueOnce(new Error('delete failed'));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument());
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(TEMPLATES[1].name);

		await fireEvent.click(deleteConfirmButton(dialog));

		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledWith('tpl-102'));
		expect(emailTemplateDelete).toHaveBeenCalledTimes(1);
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument();
		expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument();
		expect(emailTemplateList).toHaveBeenCalledTimes(1);
		expect(toasts.find((item) => item.message === i18n.t('templates.deleted', { name: TEMPLATES[1].name }))).toBeUndefined();
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(TEMPLATES[1].name);
		expect(screen.getByRole('dialog')).toContainElement(alert);

		// A failed attempt keeps the dialog and the row, so retrying the confirmed action works.
		emailTemplateDelete.mockResolvedValueOnce({ deleted: true, id: 'tpl-102' });
		emailTemplateList.mockResolvedValueOnce(cloneTemplates([TEMPLATES[0]]));
		await fireEvent.click(deleteConfirmButton(screen.getByRole('dialog')));
		await waitFor(() => expect(screen.queryByTestId('tpl-delete-tpl-102')).not.toBeInTheDocument());
		expect(emailTemplateDelete).toHaveBeenCalledTimes(2);
		expect(emailTemplateList).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('removes the row and reports the deleted template only after the gateway confirms it', async () => {
		emailTemplateDelete.mockResolvedValueOnce({ deleted: true, id: 'tpl-102' });
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce(cloneTemplates([TEMPLATES[0]]));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(deleteConfirmButton(dialog));

		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledExactlyOnceWith('tpl-102'));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByTestId('tpl-delete-tpl-102')).not.toBeInTheDocument();
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument();
		expect(emailTemplateList).toHaveBeenCalledTimes(2);
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(
			toasts.find((item) => item.message === i18n.t('templates.deleted', { name: TEMPLATES[1].name }))
		).toBeDefined();
	});

	it.each([
		{ deleted: false, id: 'tpl-102' },
		{ deleted: true, id: 'tpl-101' },
	])('keeps the row and reports the named failure for an unconfirmed receipt (%j)', async (receipt) => {
		emailTemplateDelete.mockResolvedValueOnce(receipt);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(deleteConfirmButton(dialog));

		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledWith('tpl-102'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(TEMPLATES[1].name);
		expect(screen.getByRole('dialog')).toContainElement(alert);
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument();
		expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument();
		expect(emailTemplateList).toHaveBeenCalledTimes(1);
		expect(
			toasts.find((item) => item.message === i18n.t('templates.delete_failed', { name: TEMPLATES[1].name }))
		).toBeDefined();
		expect(
			toasts.find((item) => item.message === i18n.t('templates.deleted', { name: TEMPLATES[1].name }))
		).toBeUndefined();
	});

	it('confirms saving a template with its name and action (T34-6)', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Updated subject' },
		});
		emailTemplateSet.mockResolvedValueOnce({ ...TEMPLATES[0], subject: 'Updated subject' });
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));

		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Order confirmation' }))
			).toBeDefined()
		);
		const saved = i18n.t('templates.saved', { name: 'Order confirmation' });
		expect(saved).toContain('Order confirmation');
		expect(saved).toMatch(/saved/i);
		expect(toasts.find((item) => item.message === i18n.t('templates.title'))).toBeUndefined();
	});

	it('keeps the draft and names the template when saving fails (T34-6)', async () => {
		emailTemplateSet.mockRejectedValueOnce(new Error('upstream detail'));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Draft subject' },
		});
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(i18n.t('templates.save_failed', { name: 'Order confirmation' }));
		expect(alert).toHaveTextContent('Order confirmation');
		expect(alert).not.toHaveTextContent('upstream detail');
		expect(screen.getByTestId('tpl-save-btn')).toBeEnabled();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order confirmation');
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Draft subject');
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument();
	});

	it('does not toast a save after unmount while the post-save reload is pending', async () => {
		let resolveReload!: (rows: EmailTemplate[]) => void;
		const reloadPending = new Promise<EmailTemplate[]>((resolve) => { resolveReload = resolve; });
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockReturnValueOnce(reloadPending);
		emailTemplateSet.mockResolvedValueOnce({ ...TEMPLATES[0] });
		const { unmount } = render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() => expect(emailTemplateList).toHaveBeenCalledTimes(2));

		unmount();
		resolveReload(cloneTemplates(TEMPLATES));
		await new Promise((r) => setTimeout(r, 0));
		expect(
			toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Order confirmation' }))
		).toBeUndefined();
	});

	it('asks before replacing a dirty draft with another template', async () => {
		render(TemplatesPage);
		const edit = await screen.findAllByRole('button', { name: i18n.t('templates.edit') });
		await fireEvent.click(edit[0]);
		const name = screen.getByLabelText(i18n.t('templates.name'));
		await fireEvent.input(name, { target: { value: 'Revised confirmation' } });
		await fireEvent.click(edit[1]);
		const prompt = await screen.findByRole('dialog');
		await fireEvent.click(within(prompt).getByRole('button', { name: /stay|keep editing/i }));
		expect(name).toHaveValue('Revised confirmation');
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(emailTemplateDelete).not.toHaveBeenCalled();
	});
});
