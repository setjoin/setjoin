import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { impersonating } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';
import { formatBytes, PREVIEW_BYTES } from './policies';

function openPage(permissions = ['compliance.write']) {
	return renderAsUser(Page, {}, { isAdmin: true, accountType: 'member' }, {
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } }
	});
}

const fileInput = () => screen.getByLabelText(copy.en.file);
const selectFile = (file: File) => fireEvent.change(fileInput(), { target: { files: [file] } });
const dump = () => screen.queryByRole('region', { name: copy.en.bytes });

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	setLocale('en');
});

describe('DLP policy simulator', () => {
	it('withdraws the decision during collisions and recomputes after corrections', async () => {
		await openPage();
		const panel = within(screen.getByRole('region', { name: copy.en.heading }));
		const status = panel.getByRole('status');
		const first = panel.getByRole('textbox', { name: 'Priority · Rule 1' });
		const last = panel.getByRole('textbox', { name: 'Priority · Rule 4' });
		expect(status).toHaveTextContent('Quarantine · Rule 3');
		await fireEvent.input(last, { target: { value: '00' } });
		expect(first).toHaveAttribute('aria-invalid', 'true');
		expect(last).toHaveAccessibleDescription(copy.en.duplicatePriority);
		expect(status).toBeEmptyDOMElement();
		expect(panel.queryByRole('list')).toBeNull();

		await fireEvent.input(last, { target: { value: '' } });
		expect(last).toHaveAccessibleDescription(copy.en.invalidPriority);
		await fireEvent.input(last, { target: { value: '100' } });
		await fireEvent.click(panel.getByRole('checkbox', { name: copy.en.match(4) }));
		expect(status).toHaveTextContent('Block · Rule 4');
		await fireEvent.change(panel.getByRole('combobox', { name: 'Action · Rule 1' }), { target: { value: 'block' } });
		expect(status).toHaveTextContent('Block · Rule 1');
		await fireEvent.click(panel.getByRole('button', { name: copy.en.reset }));
		expect(status).toHaveTextContent('Quarantine · Rule 3');
		expect(last).toHaveValue('30');
	});

	it('retains the example across locale changes and uses formal address', async () => {
		await openPage();
		await fireEvent.click(screen.getByRole('checkbox', { name: copy.en.match(4) }));
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			const heading = screen.getByRole('heading', { level: 1, name: text.title });
			expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
			expect(screen.getByText(text.hint)).toHaveTextContent(language === 'zh' ? '您' : 'Sie');
			expect(screen.getByRole('checkbox', { name: text.match(4) })).toBeChecked();
			expect(screen.getByRole('region', { name: text.heading })).toHaveTextContent(text.actions.block);
		}
	});

	it('withholds both controls without the compliance grant', async () => {
		await openPage([]);
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.denied);
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByLabelText(copy.en.file)).toBeNull();
	});
});

describe('local quarantine preview', () => {
	it('keeps markup literal inside a single text-only pre and clears it on demand', async () => {
		const { container } = await openPage();
		const markup = '</pre><img><svg>';
		await selectFile(new File([markup], 'sample.eml', { type: 'text/html' }));
		const view = await screen.findByRole('region', { name: copy.en.bytes });
		expect(view.tagName).toBe('PRE');
		expect(view.children).toHaveLength(0);
		expect(view.textContent).toBe(formatBytes(new TextEncoder().encode(markup)));
		expect(view.textContent).toContain(markup);
		expect(container.querySelector('iframe, object, embed, img')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: copy.en.clear }));
		expect(dump()).toBeNull();
		expect(fileInput()).toHaveFocus();
	});

	it('bounds the read, announces truncation and retires bytes on a new session', async () => {
		await openPage();
		const file = new File([new Uint8Array(PREVIEW_BYTES + 1)], 'large.eml');
		const slice = vi.spyOn(file, 'slice');
		await selectFile(file);
		const view = await screen.findByRole('region', { name: copy.en.bytes });
		expect(slice).toHaveBeenCalledWith(0, PREVIEW_BYTES);
		expect(screen.getByText(copy.en.shown(PREVIEW_BYTES, file.size))).toBeVisible();
		expect(view.textContent?.split('\n')).toHaveLength(PREVIEW_BYTES / 16);
		expect(view.tabIndex).toBe(0);
		view.focus();
		expect(view).toHaveFocus();
		jmapSession.update(session => session);
		await tick();
		expect(dump()).toBeNull();
		expect(fileInput()).toHaveValue('');
	});

	it('discards a pending read on replacement and reports empty or unreadable files', async () => {
		await openPage();
		const abort = vi.spyOn(FileReader.prototype, 'abort');
		const read = vi.spyOn(FileReader.prototype, 'readAsArrayBuffer').mockImplementationOnce(() => {});
		await selectFile(new File(['pending'], 'pending.eml'));
		expect(screen.getByText(copy.en.reading)).toBeVisible();
		await selectFile(new File([], 'empty.eml'));
		expect(abort).toHaveBeenCalledOnce();
		expect(screen.getByText(copy.en.empty)).toBeVisible();
		read.mockImplementationOnce(() => { throw new Error(); });
		await selectFile(new File(['unreadable'], 'bad.eml'));
		expect(screen.getByText(copy.en.failed)).toBeVisible();
		expect(dump()).toBeNull();
		impersonating.set(true);
		await tick();
		expect(screen.queryByLabelText(copy.en.file)).toBeNull();
	});
});
