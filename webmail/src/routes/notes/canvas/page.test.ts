import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authGeneration, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import * as printWindow from '$lib/utils/printWindow';
import Page from './+page.svelte';
import Canvas from './Canvas.svelte';
import { copy } from './copy';

const { en } = copy;
const button = (name: string) => screen.getByRole('button', { name });
const edit = (name: string, value: string) =>
	fireEvent.input(screen.getByRole('textbox', { name }), { target: { value } });

async function addPage(body: string, taskId = '') {
	await edit(en.text, body);
	if (taskId) await edit(en.task, taskId);
	await fireEvent.click(button(en.add));
}

beforeEach(() => {
	// jsdom has no layout observer for the preview's width and height bindings.
	vi.stubGlobal('ResizeObserver', class {
		observe = vi.fn();
		unobserve = vi.fn();
		disconnect = vi.fn();
	});
	resetStores();
	sessionResolved.set(true);
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	resetStores();
	authGeneration.set(0);
	impersonating.set(false);
	sessionResolved.set(false);
	setLocale('en');
});

describe('/notes/canvas', () => {
	function openPage() {
		const email = 'member@test.local';
		return renderAsUser(Page, {}, { userId: 1, email, accountType: 'member' }, {
			username: email, effectiveCapabilities: { apps: { notes: true }, features: {} }
		});
	}

	function expectDenied() {
		expect(screen.getByRole('alert')).toHaveTextContent(en.denied);
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
	}

	it('waits for discovery before opening Notes for the matching member', async () => {
		sessionResolved.set(false);
		await openPage();
		expect(screen.getByRole('status')).toHaveTextContent(en.checking);
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('link', { name: en.back })).toHaveAttribute('href', '/notes');
		expect(screen.getByRole('textbox', { name: en.text })).toBeVisible();
	});

	it.each([
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest session', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['mismatched identity', () => jmapSession.update(s => s && { ...s, username: 'other@test.local' })],
		['missing Notes access', () => jmapSession.update(s => s && { ...s, effectiveCapabilities: undefined })]
	] as const)('withdraws private content on %s', async (_, revoke) => {
		await openPage();
		await addPage('Private draft');
		expect(screen.getByRole('region', { name: en.layout })).toHaveTextContent('Private draft');
		revoke();
		await tick();
		expectDenied();
		expect(screen.queryAllByText('Private draft')).toHaveLength(0);
	});

	it('rejects an already aborted login', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('discards the canvas on login abort and starts the next login empty', async () => {
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(active.signal);
		await openPage();
		await addPage('Previous login');
		expect(screen.getByText(en.added)).toBeVisible();
		active.abort();
		await tick();
		expectDenied();

		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.getByText(en.blank)).toBeVisible();
		expect(screen.queryAllByText('Previous login')).toHaveLength(0);
	});

	it.each([
		['en', 'Notes canvas', 'Quick capture', 'when you leave'],
		['zh', '笔记画布', '快速记录', '您离开后'],
		['de', 'Notizfläche', 'Schnellnotiz', 'Wenn Sie']
	] as const)('renders the %s canvas and localized preview notice', async (locale, title, capture, address) => {
		setLocale(locale);
		await openPage();
		expect(screen.getByRole('heading', { level: 1, name: title })).toBeVisible();
		expect(screen.getByRole('heading', { level: 2, name: capture })).toBeVisible();
		expect(screen.getByText(copy[locale].preview)).toHaveTextContent(address);
	});
});

describe('Canvas', () => {
	beforeEach(() => {
		render(Canvas, { labels: en });
	});

	it('reports invalid task IDs immediately and requires both fields to be valid before capture', async () => {
		const task = screen.getByRole('textbox', { name: en.task });
		const body = screen.getByRole('textbox', { name: en.text });
		await edit(en.task, 'task/7');
		expect(task).toHaveAccessibleDescription(en.invalidTask);
		expect(screen.queryByText(en.empty)).toBeNull();
		await fireEvent.click(button(en.add));
		expect(body).toHaveAccessibleDescription(en.empty);
		expect(task).toHaveAccessibleDescription(en.invalidTask);
		expect(screen.getByText(en.blank)).toBeVisible();

		await edit(en.text, 'Call Alex');
		await fireEvent.click(button(en.add));
		expect(screen.getByText(en.blank)).toBeVisible();
		expect(body).toHaveValue('Call Alex');
		await edit(en.task, 'task-7');
		expect(task).toHaveAccessibleDescription(en.taskHint);
		await fireEvent.click(button(en.add));
		expect(screen.getByText(en.added)).toHaveAttribute('role', 'status');
		const pages = screen.getByRole('region', { name: 'Pages (1)' });
		expect(pages).toHaveTextContent('Call Alex');
		expect(pages).toHaveTextContent('task-7');
		expect(body).toHaveValue('');
		expect(task).toHaveValue('');
	});

	it('keeps both competing edits as separate pages alongside the original', async () => {
		await addPage('Original');
		await fireEvent.click(screen.getByText(en.recovery));
		await edit(en.offline, 'Local edit');
		expect(button(en.preserve)).toBeDisabled();
		await edit(en.remote, 'Remote edit');
		expect(screen.getByText(en.conflict)).toBeVisible();
		await fireEvent.click(button(en.preserve));

		const pages = within(screen.getByRole('region', { name: 'Pages (3)' }));
		expect(pages.getByRole('button', { name: /Private note.*Original/ })).toHaveAttribute('aria-current', 'page');
		const preview = screen.getByRole('region', { name: en.layout });
		await fireEvent.click(pages.getByRole('button', { name: /Offline draft.*Local edit/ }));
		expect(preview).toHaveTextContent('Local edit');
		await fireEvent.click(pages.getByRole('button', { name: /Other device.*Remote edit/ }));
		expect(preview).toHaveTextContent('Remote edit');
	});

	it('requires fresh consent when the audience changes and excludes the private task', async () => {
		await addPage('Agenda', 'task-7');
		await fireEvent.click(button(en.share));
		const dialog = screen.getByRole('dialog', { name: en.share });
		const review = within(dialog);
		const target = review.getByRole('combobox', { name: en.target });
		const create = review.getByRole('button', { name: en.create });
		expect(create).toBeDisabled();
		await fireEvent.change(target, { target: { value: 'planning' } });
		expect(dialog).toHaveTextContent('Alex · Can edit');
		expect(dialog).toHaveTextContent('Sam · Can view');
		expect(dialog).toHaveTextContent('Agenda');
		expect(dialog).not.toHaveTextContent('task-7');
		expect(create).toBeDisabled();
		await fireEvent.click(review.getByRole('checkbox', { name: en.accept }));
		expect(create).toBeEnabled();

		await fireEvent.change(target, { target: { value: 'minutes' } });
		expect(dialog).toHaveTextContent('Kim · Can edit');
		expect(dialog).not.toHaveTextContent('Alex');
		const consent = review.getByRole('checkbox', { name: en.accept });
		expect(consent).not.toBeChecked();
		expect(create).toBeDisabled();
		await fireEvent.click(consent);
		await fireEvent.click(create);
		expect(dialog).not.toBeInTheDocument();
		expect(screen.getByText(en.copied)).toHaveAttribute('role', 'status');
		await fireEvent.click(screen.getByRole('button', { name: /Meeting notes.*Agenda/ }));
		expect(screen.getByRole('region', { name: en.layout })).toHaveTextContent('Agenda');
		expect(screen.queryByText('task-7')).toBeNull();
	});

	it('updates the print preview and prints only the selected page with the chosen dimensions', async () => {
		const print = vi.spyOn(printWindow, 'openPrintWindow').mockImplementation(() => undefined);
		const preview = screen.getByRole('region', { name: en.layout });
		expect(button(en.print)).toBeDisabled();
		expect(preview).toHaveTextContent('180 × 267 mm');
		await addPage('Other page');
		await addPage('Budget <draft>', 'task-7');
		await fireEvent.change(screen.getByRole('combobox', { name: en.paper }), { target: { value: 'letter' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: en.landscape }));
		expect(preview).toHaveTextContent('249.4 × 185.9 mm');
		expect(preview).toHaveTextContent('Budget <draft>');
		expect(print).not.toHaveBeenCalled();
		await fireEvent.click(button(en.print));
		expect(print).toHaveBeenCalledTimes(1);
		const [doc] = print.mock.calls[0];
		expect(doc).toContain('@page { size: 279.4mm 215.9mm; margin: 15mm; }');
		expect(doc).toContain('Budget &lt;draft&gt;');
		expect(doc).not.toContain('Other page');
		expect(doc).not.toContain('task-7');
	});
});
