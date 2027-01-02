import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import * as i18n from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import type { EmailTemplate } from '$lib/types/jmap';

const emailTemplateList = vi.fn();
const emailTemplateSet = vi.fn();
const emailTemplateDelete = vi.fn();

const nav = vi.hoisted(() => ({
	callbacks: [] as Array<(arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void>,
	beforeNavigate: vi.fn(),
	goto: vi.fn(),
}));

vi.mock('$lib/jmap/emailTemplates', () => ({
	emailTemplateList: (...args: unknown[]) => emailTemplateList(...args),
	emailTemplateSet: (...args: unknown[]) => emailTemplateSet(...args),
	emailTemplateDelete: (...args: unknown[]) => emailTemplateDelete(...args),
}));
vi.mock('$app/navigation', () => ({ beforeNavigate: nav.beforeNavigate, goto: nav.goto }));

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

function dispatchBeforeUnload(): Event {
	const event = new Event('beforeunload', { cancelable: true });
	window.dispatchEvent(event);
	return event;
}

describe('Templates settings page', () => {
	beforeEach(() => {
		useLocale('en');
		clearToasts();
		nav.callbacks.length = 0;
		nav.beforeNavigate.mockClear();
		nav.beforeNavigate.mockImplementation(
			(cb: (arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void) => {
				nav.callbacks.push(cb);
			}
		);
		nav.goto.mockClear();
		nav.goto.mockResolvedValue(undefined);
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

	it.each([
		{ id: '' }, { id: Number.MAX_SAFE_INTEGER + 1 }, { id: TEMPLATES[0].id }, { name: null }
	])('locks the previous rows through a malformed refresh and pending retry %#', async fields => {
		const retry = Promise.withResolvers<EmailTemplate[]>();
		emailTemplateList.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce([TEMPLATES[0], { ...TEMPLATES[1], ...fields }])
			.mockReturnValueOnce(retry.promise);
		render(TemplatesPage);
		const edit = await screen.findAllByRole('button', { name: i18n.t('templates.edit') });
		await fireEvent.click(edit[0]);
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(i18n.t('templates.load_failed'));
		const remove = screen.getByTestId('tpl-delete-tpl-102');
		expect(remove).toBeDisabled();
		expect(edit[1]).toBeDisabled();
		await fireEvent.click(within(alert).getByRole('button', { name: i18n.t('templates.retry') }));
		expect(remove).toBeDisabled();
		remove.removeAttribute('disabled');
		await fireEvent.click(remove);
		expect(screen.queryByRole('dialog')).toBeNull();
		retry.resolve(cloneTemplates(TEMPLATES));
		await waitFor(() => expect(edit[1]).toBeEnabled());
		expect(emailTemplateSet).toHaveBeenCalledOnce();
		expect(emailTemplateDelete).not.toHaveBeenCalled();
	});

	it('keeps a new draft but requires a successful name lookup before allowing replacement', async () => {
		const retry = Promise.withResolvers<EmailTemplate[]>();
		emailTemplateList.mockRejectedValueOnce(new Error('offline')).mockReturnValueOnce(retry.promise);
		render(TemplatesPage);
		const alert = await screen.findByRole('alert');
		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: TEMPLATES[0].name },
		});
		const save = screen.getByTestId('tpl-save-btn');
		expect(save).toBeDisabled();
		await fireEvent.click(within(alert).getByRole('button', { name: i18n.t('templates.retry') }));
		expect(save).toBeDisabled();
		save.removeAttribute('disabled');
		await fireEvent.click(save);
		save.setAttribute('disabled', '');
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);

		retry.resolve(cloneTemplates(TEMPLATES));
		await screen.findByTestId('tpl-delete-tpl-101');
		expect(save).toBeEnabled();
		await fireEvent.click(save);
		expect(await screen.findByRole('dialog', { name: i18n.t('templates.replace_title') })).toBeVisible();
		expect(emailTemplateSet).not.toHaveBeenCalled();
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

	it('warns before deleting the edited template with unsaved changes (T34)', async () => {
		emailTemplateDelete.mockResolvedValueOnce({ deleted: true, id: 'tpl-101' });
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce(cloneTemplates([TEMPLATES[1]]));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Unsaved subject' },
		});

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-101'));
		const discard = await screen.findByRole('dialog', { name: i18n.t('templates.unsaved_title') });
		expect(emailTemplateDelete).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog', { name: i18n.t('templates.delete') })).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Unsaved subject');

		await fireEvent.click(within(discard).getByRole('button', { name: i18n.t('templates.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Unsaved subject');
		expect(emailTemplateDelete).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-101'));
		const confirmDiscard = await screen.findByRole('dialog', { name: i18n.t('templates.unsaved_title') });
		await fireEvent.click(within(confirmDiscard).getByRole('button', { name: i18n.t('templates.discard') }));
		const deleteDialog = await screen.findByRole('dialog', { name: i18n.t('templates.delete') });
		expect(deleteDialog).toHaveTextContent(TEMPLATES[0].name);
		expect(emailTemplateDelete).not.toHaveBeenCalled();
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();

		await fireEvent.click(deleteConfirmButton(deleteDialog));
		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledWith('tpl-101'));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('keeps a dirty template draft when deleting a different template (T34)', async () => {
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce(cloneTemplates([TEMPLATES[0]]));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Unsaved subject' },
		});

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const deleteDialog = await screen.findByRole('dialog', { name: i18n.t('templates.delete') });
		expect(emailTemplateDelete).not.toHaveBeenCalled();
		await fireEvent.click(deleteConfirmButton(deleteDialog));

		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledWith('tpl-102'));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[0].name);
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Unsaved subject');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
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
		{ deleted: true, id: ['tpl-102'] },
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

	it('disables editor fields while saving and keeps a bypassed mid-save edit dirty with the created id', async () => {
		let resolveSave!: (row: EmailTemplate) => void;
		emailTemplateSet.mockReturnValueOnce(
			new Promise<EmailTemplate>((resolve) => {
				resolveSave = resolve;
			})
		);
		const created: EmailTemplate = {
			id: 'tpl-301',
			name: 'Created template',
			subject: 'Original subject',
			bodyHtml: '<p>Original body</p>',
		};
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce([...cloneTemplates(TEMPLATES), { ...created }]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-new-btn')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		const nameInput = screen.getByLabelText(i18n.t('templates.name')) as HTMLInputElement;
		const subjectInput = screen.getByLabelText(i18n.t('templates.subject')) as HTMLInputElement;
		const bodyInput = screen.getByLabelText(i18n.t('templates.body')) as HTMLTextAreaElement;
		await fireEvent.input(nameInput, { target: { value: 'Created template' } });
		await fireEvent.input(subjectInput, { target: { value: 'Original subject' } });
		await fireEvent.input(bodyInput, { target: { value: '<p>Original body</p>' } });
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() => expect(emailTemplateSet).toHaveBeenCalledTimes(1));
		expect(emailTemplateSet).toHaveBeenCalledWith(
			'Created template',
			'Original subject',
			'<p>Original body</p>'
		);

		const fieldset = nameInput.closest('fieldset');
		expect(fieldset).not.toBeNull();
		expect(fieldset).toBeDisabled();
		expect(nameInput).toBeDisabled();
		expect(subjectInput).toBeDisabled();
		expect(bodyInput).toBeDisabled();
		expect(screen.getByTestId('tpl-save-btn')).toBeDisabled();

		// Simulate a newer edit arriving after submission while the save is in flight.
		fieldset!.removeAttribute('disabled');
		await fireEvent.input(subjectInput, { target: { value: 'Newer subject' } });

		resolveSave(created);
		await waitFor(() => expect(emailTemplateList).toHaveBeenCalledTimes(2));
		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Created template' }))
			).toBeDefined()
		);

		// The newer draft survives, stays open and dirty.
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Created template');
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Newer subject');
		expect(screen.getByTestId('tpl-save-btn')).toBeEnabled();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);

		// The created id was adopted, so a follow-up save updates the row directly
		// instead of opening the duplicate-name replace prompt.
		clearToasts();
		emailTemplateSet.mockResolvedValueOnce({ ...created, subject: 'Newer subject' });
		emailTemplateList.mockResolvedValueOnce([
			...cloneTemplates(TEMPLATES),
			{ ...created, subject: 'Newer subject' },
		]);
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() => expect(emailTemplateSet).toHaveBeenCalledTimes(2));
		expect(emailTemplateSet).toHaveBeenLastCalledWith(
			'Created template',
			'Newer subject',
			'<p>Original body</p>'
		);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Created template' }))
			).toBeDefined()
		);
		await waitFor(() =>
			expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument()
		);
	});

	it('blocks a name-only save when two stored templates share the name', async () => {
		emailTemplateList.mockResolvedValueOnce(cloneTemplates(DUPLICATE_NAME_TEMPLATES));
		render(TemplatesPage);
		const edit = await screen.findAllByRole('button', { name: i18n.t('templates.edit') });
		await fireEvent.click(edit[0]);
		const subject = screen.getByLabelText(i18n.t('templates.subject'));
		await fireEvent.input(subject, { target: { value: 'Revised order' } });
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		expect(screen.getByRole('alert')).toHaveTextContent(
			i18n.t('templates.save_failed', { name: DUPLICATE_NAME_TEMPLATES[0].name })
		);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(subject).toHaveValue('Revised order');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
	});

	it('withdraws replacement if the draft changes during confirmation', async () => {
		render(TemplatesPage);
		await screen.findByTestId('tpl-delete-tpl-101');
		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: TEMPLATES[0].name },
		});
		const subject = screen.getByLabelText(i18n.t('templates.subject'));
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		const dialog = await screen.findByRole('dialog', { name: i18n.t('templates.replace_title') });
		await fireEvent.input(subject, { target: { value: 'Newer subject' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.replace') }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(subject).toHaveValue('Newer subject');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
	});

	it('asks before saving a duplicate template name and cancel keeps the draft without writing', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		const saveBtn = screen.getByTestId('tpl-save-btn');
		saveBtn.focus();
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Delivery follow-up' },
		});
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Draft replacement subject' },
		});

		await fireEvent.click(saveBtn);
		const dialog = await screen.findByRole('dialog', { name: i18n.t('templates.replace_title') });
		expect(dialog).toHaveTextContent(TEMPLATES[1].name);
		expect(dialog).toHaveTextContent(TEMPLATES[1].id);
		expect(emailTemplateSet).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.cancel') }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Delivery follow-up');
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Draft replacement subject');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
		await waitFor(() => expect(saveBtn).toHaveFocus());
	});

	it('confirms the duplicate-name overwrite with the submitted payload and succeeds', async () => {
		const replaced: EmailTemplate = {
			id: 'tpl-102',
			name: 'Delivery follow-up',
			subject: 'Replacement subject',
			bodyHtml: '<p>Replacement body</p>',
		};
		emailTemplateSet.mockResolvedValueOnce(replaced);
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce([cloneTemplates(TEMPLATES)[0], { ...replaced }]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: '  Delivery follow-up  ' },
		});
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Replacement subject' },
		});
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.body')), {
			target: { value: '<p>Replacement body</p>' },
		});

		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		const dialog = await screen.findByRole('dialog', { name: i18n.t('templates.replace_title') });
		expect(emailTemplateSet).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.replace') }));
		await waitFor(() => expect(emailTemplateSet).toHaveBeenCalledTimes(1));
		expect(emailTemplateSet).toHaveBeenCalledWith(
			'Delivery follow-up',
			'Replacement subject',
			'<p>Replacement body</p>'
		);
		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Delivery follow-up' }))
			).toBeDefined()
		);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();
		expect(screen.getByText('Replacement subject')).toBeInTheDocument();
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

	it('keeps the loaded list visible with a retry path when a post-save refresh fails', async () => {
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockRejectedValueOnce(new Error('refresh offline'));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Updated subject' },
		});
		emailTemplateSet.mockResolvedValueOnce({ ...TEMPLATES[0], subject: 'Updated subject' });
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(i18n.t('templates.load_failed'));
		expect(screen.getByText(TEMPLATES[0].name)).toBeInTheDocument();
		expect(screen.getByText(TEMPLATES[1].name)).toBeInTheDocument();
		expect(screen.queryByText(i18n.t('templates.empty'))).not.toBeInTheDocument();

		emailTemplateList.mockResolvedValueOnce(cloneTemplates(TEMPLATES));
		await fireEvent.click(within(alert).getByRole('button', { name: i18n.t('templates.retry') }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(screen.getByText(TEMPLATES[0].name)).toBeInTheDocument();
		expect(screen.getByText(TEMPLATES[1].name)).toBeInTheDocument();
		expect(emailTemplateList).toHaveBeenCalledTimes(3);
	});

	it('guards a dirty draft on New and keeps it until explicit discard', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-new-btn')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		const name = screen.getByLabelText(i18n.t('templates.name'));
		await fireEvent.input(name, { target: { value: 'Draft template' } });

		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(i18n.t('templates.unsaved_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Draft template');

		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: i18n.t('templates.discard') }));
		await waitFor(() => expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(''));
		// The fresh New draft is clean, so Cancel exits without another prompt.
		await fireEvent.click(screen.getByRole('button', { name: i18n.t('templates.cancel') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();
	});

	it('guards a dirty template switch and switches only after explicit discard', async () => {
		render(TemplatesPage);
		const edit = await screen.findAllByRole('button', { name: i18n.t('templates.edit') });
		await fireEvent.click(edit[0]);
		// A clean switch replaces the editor immediately without a dirty prompt.
		await fireEvent.click(edit[1]);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[1].name);
		await fireEvent.click(edit[0]);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[0].name);

		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Order draft' },
		});
		await fireEvent.click(edit[1]);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(i18n.t('templates.unsaved_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order draft');

		await fireEvent.click(edit[1]);
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: i18n.t('templates.discard') }));
		await waitFor(() =>
			expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[1].name)
		);
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue(TEMPLATES[1].subject);
		expect(emailTemplateSet).not.toHaveBeenCalled();
		expect(emailTemplateDelete).not.toHaveBeenCalled();
	});

	it('guards Cancel on a dirty template draft and exits immediately when clean', async () => {
		render(TemplatesPage);
		const edit = await screen.findAllByRole('button', { name: i18n.t('templates.edit') });
		await fireEvent.click(edit[0]);
		await fireEvent.click(screen.getByRole('button', { name: i18n.t('templates.cancel') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();

		await fireEvent.click(edit[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Order draft' },
		});
		await fireEvent.click(screen.getByRole('button', { name: i18n.t('templates.cancel') }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(i18n.t('templates.unsaved_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order draft');

		await fireEvent.click(screen.getByRole('button', { name: i18n.t('templates.cancel') }));
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: i18n.t('templates.discard') }));
		await waitFor(() =>
			expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument()
		);
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
	});

	it('guards dirty route navigation via beforeNavigate and resumes goto on explicit discard', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-new-btn')).toBeInTheDocument());
		expect(nav.callbacks).toHaveLength(1);

		const cleanCancel = vi.fn();
		nav.callbacks[0]({
			cancel: cleanCancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cleanCancel).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Order draft' },
		});

		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(i18n.t('common.unsaved_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('common.unsaved_stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(nav.goto).not.toHaveBeenCalled();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order draft');

		const cancelAgain = vi.fn();
		nav.callbacks[0]({
			cancel: cancelAgain,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancelAgain).toHaveBeenCalledTimes(1);
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: i18n.t('common.unsaved_leave') }));
		await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/settings'));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('prevents beforeunload while dirty and clears the guard after save or discard', async () => {
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);

		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Draft subject' },
		});
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);

		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: TEMPLATES[0].name }))
			).toBeDefined()
		);
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);

		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Second draft' },
		});
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
		await fireEvent.click(screen.getByRole('button', { name: i18n.t('templates.cancel') }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: i18n.t('templates.discard') }));
		await waitFor(() =>
			expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument()
		);
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
	});

	it('shows the renamed row via applySavedRow when the post-save refresh fails', async () => {
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockRejectedValueOnce(new Error('refresh offline'));
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Renamed confirmation' },
		});
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Renamed subject' },
		});
		const renamed: EmailTemplate = {
			...TEMPLATES[0],
			name: 'Renamed confirmation',
			subject: 'Renamed subject',
		};
		emailTemplateSet.mockResolvedValueOnce(renamed);
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(i18n.t('templates.load_failed'));
		expect(screen.getByText('Renamed confirmation')).toBeInTheDocument();
		expect(screen.getByText('Renamed subject')).toBeInTheDocument();
		expect(screen.queryByText(TEMPLATES[0].name)).not.toBeInTheDocument();
		expect(templateRow('Renamed subject')).toHaveTextContent('tpl-101');
		expect(screen.getByText(TEMPLATES[1].name)).toBeInTheDocument();

		emailTemplateList.mockResolvedValueOnce(cloneTemplates([renamed, TEMPLATES[1]]));
		await fireEvent.click(within(alert).getByRole('button', { name: i18n.t('templates.retry') }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(templateRow('Renamed subject')).toHaveTextContent('tpl-101');
		expect(screen.getByText(TEMPLATES[1].name)).toBeInTheDocument();
	});

	it('disables and guards new, edit, delete, cancel, and save while a save is pending', async () => {
		let resolveSave!: (row: EmailTemplate) => void;
		emailTemplateSet.mockReturnValueOnce(
			new Promise<EmailTemplate>((resolve) => {
				resolveSave = resolve;
			})
		);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-101')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('tpl-new-btn'));
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Slow template' },
		});
		await fireEvent.click(screen.getByTestId('tpl-save-btn'));
		await waitFor(() => expect(emailTemplateSet).toHaveBeenCalledTimes(1));

		const newBtn = screen.getByTestId('tpl-new-btn');
		const editBtns = screen.getAllByRole('button', { name: i18n.t('templates.edit') });
		const deleteBtns = [
			screen.getByTestId('tpl-delete-tpl-101'),
			screen.getByTestId('tpl-delete-tpl-102'),
		];
		const cancelBtn = screen.getByRole('button', { name: i18n.t('templates.cancel') });
		const saveBtn = screen.getByTestId('tpl-save-btn');
		for (const btn of [newBtn, ...editBtns, ...deleteBtns, cancelBtn, saveBtn]) {
			expect(btn).toBeDisabled();
		}

		// Guard the handlers too: even a direct invocation must do nothing.
		newBtn.removeAttribute('disabled');
		await fireEvent.click(newBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Slow template');
		editBtns[0].removeAttribute('disabled');
		await fireEvent.click(editBtns[0]);
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Slow template');
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		deleteBtns[0].removeAttribute('disabled');
		await fireEvent.click(deleteBtns[0]);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		saveBtn.removeAttribute('disabled');
		await fireEvent.click(saveBtn);
		expect(emailTemplateSet).toHaveBeenCalledTimes(1);
		cancelBtn.removeAttribute('disabled');
		await fireEvent.click(cancelBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Slow template');

		resolveSave({ id: 'tpl-301', name: 'Slow template', subject: '', bodyHtml: '' });
		await waitFor(() =>
			expect(
				toasts.find((item) => item.message === i18n.t('templates.saved', { name: 'Slow template' }))
			).toBeDefined()
		);
		await waitFor(() =>
			expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument()
		);
		await waitFor(() => expect(editBtns[1]).toBeEnabled());
		expect(screen.queryByTestId('tpl-save-btn')).not.toBeInTheDocument();
	});

	it('disables and guards mutation controls while deleting and during the post-delete refresh', async () => {
		let resolveDelete!: (receipt: unknown) => void;
		emailTemplateDelete.mockReturnValueOnce(
			new Promise((resolve) => {
				resolveDelete = resolve;
			})
		);
		let resolveRefresh!: (rows: EmailTemplate[]) => void;
		const refreshPending = new Promise<EmailTemplate[]>((resolve) => {
			resolveRefresh = resolve;
		});
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockReturnValueOnce(refreshPending);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.name')), {
			target: { value: 'Order draft' },
		});

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(deleteConfirmButton(dialog));
		await waitFor(() => expect(emailTemplateDelete).toHaveBeenCalledWith('tpl-102'));

		// While the delete write is in flight, every mutation control is disabled.
		expect(screen.getByTestId('tpl-new-btn')).toBeDisabled();
		expect(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]).toBeDisabled();
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeDisabled();
		expect(screen.getByTestId('tpl-save-btn')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: i18n.t('templates.cancel') })).toBeDisabled();
		expect(deleteConfirmButton(dialog)).toBeDisabled();

		const newBtn = screen.getByTestId('tpl-new-btn');
		const saveBtn = screen.getByTestId('tpl-save-btn');

		resolveDelete({ deleted: true, id: 'tpl-102' });
		await waitFor(() => expect(emailTemplateList).toHaveBeenCalledTimes(2));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByTestId('tpl-delete-tpl-102')).not.toBeInTheDocument();

		// The interlocks remain in place through the post-delete refresh window.
		expect(newBtn).toBeDisabled();
		expect(saveBtn).toBeDisabled();
		const cancelBtn = screen.getByRole('button', { name: i18n.t('templates.cancel') });
		expect(cancelBtn).toBeDisabled();
		expect(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]).toBeDisabled();
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeDisabled();

		// Handlers are guarded too: even a direct invocation must do nothing.
		newBtn.removeAttribute('disabled');
		await fireEvent.click(newBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order draft');
		saveBtn.removeAttribute('disabled');
		await fireEvent.click(saveBtn);
		expect(emailTemplateSet).not.toHaveBeenCalled();
		cancelBtn.removeAttribute('disabled');
		await fireEvent.click(cancelBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue('Order draft');

		resolveRefresh(cloneTemplates([TEMPLATES[0]]));
		await waitFor(() =>
			expect(screen.queryByText(TEMPLATES[1].name)).not.toBeInTheDocument()
		);
		await waitFor(() =>
			expect(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]).toBeEnabled()
		);
		expect(screen.getByTestId('tpl-delete-tpl-101')).toBeEnabled();
		await waitFor(() => expect(newBtn).toHaveFocus());
	});

	it('keeps a dirty template draft open with a warning when a refresh removes the edited template', async () => {
		emailTemplateDelete.mockResolvedValueOnce({ deleted: true, id: 'tpl-102' });
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockRejectedValueOnce(new Error('refresh offline'))
			.mockResolvedValueOnce([
				{
					id: 'tpl-103',
					name: 'Other template',
					subject: 'Other subject',
					bodyHtml: '<p>Other</p>',
				},
			]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		await fireEvent.input(screen.getByLabelText(i18n.t('templates.subject')), {
			target: { value: 'Unsaved subject' },
		});

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const deleteDialog = await screen.findByRole('dialog', { name: i18n.t('templates.delete') });
		await fireEvent.click(deleteConfirmButton(deleteDialog));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(i18n.t('templates.load_failed'));
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Unsaved subject');

		await fireEvent.click(within(alert).getByRole('button', { name: i18n.t('templates.retry') }));
		await waitFor(() => expect(screen.getByText('Other template')).toBeInTheDocument());
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[0].name);
		expect(screen.getByLabelText(i18n.t('templates.subject'))).toHaveValue('Unsaved subject');
		const notice = screen.getByText(i18n.t('templates.removed_while_editing'));
		expect(notice).toHaveAttribute('role', 'status');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
	});

	it('closes a clean template editor when a refresh removes the edited template', async () => {
		emailTemplateDelete.mockResolvedValueOnce({ deleted: true, id: 'tpl-102' });
		emailTemplateList
			.mockResolvedValueOnce(cloneTemplates(TEMPLATES))
			.mockResolvedValueOnce([
				{
					id: 'tpl-103',
					name: 'Other template',
					subject: 'Other subject',
					bodyHtml: '<p>Other</p>',
				},
			]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByTestId('tpl-delete-tpl-102')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: i18n.t('templates.edit') })[0]);
		expect(screen.getByLabelText(i18n.t('templates.name'))).toHaveValue(TEMPLATES[0].name);

		await fireEvent.click(screen.getByTestId('tpl-delete-tpl-102'));
		const deleteDialog = await screen.findByRole('dialog', { name: i18n.t('templates.delete') });
		await fireEvent.click(deleteConfirmButton(deleteDialog));

		await waitFor(() => expect(screen.getByText('Other template')).toBeInTheDocument());
		expect(screen.queryByLabelText(i18n.t('templates.name'))).not.toBeInTheDocument();
		expect(screen.queryByText(i18n.t('templates.removed_while_editing'))).not.toBeInTheDocument();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
	});

	it('owns the page with a single level-1 heading while loading and populated', async () => {
		emailTemplateList.mockResolvedValueOnce(cloneTemplates(TEMPLATES));
		render(TemplatesPage);
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: i18n.t('templates.title') })).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText(TEMPLATES[0].name)).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('keeps the level-1 heading in the empty state', async () => {
		emailTemplateList.mockResolvedValueOnce([]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByText(i18n.t('templates.empty'))).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: i18n.t('templates.title') })).toBeInTheDocument();
	});
});
