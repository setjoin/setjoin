import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale, t } from '$lib/i18n';
import { downloadBlob } from '$lib/utils/downloadBlob';
import Page from './+page.svelte';
import { copy } from './copy';

vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));

const { en } = copy;
const button = (name: string) => screen.getByRole('button', { name });
const choose = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.mocked(downloadBlob).mockReset();
	vi.unstubAllGlobals();
});

describe('audit log preview', () => {
	it('pages through immutable sample events and resets the page when the size or filters change', async () => {
		render(Page);
		const next = t('pagination.next_page');
		const previous = t('pagination.previous_page');
		expect(button(previous)).toBeDisabled();
		expect(screen.getByRole('region', { name: en.events })).toHaveAttribute('tabindex', '0');
		expect(screen.getByText('2026-06-18 14:32:08')).toHaveAttribute('datetime', '2026-06-18T14:32:08.000Z');
		await fireEvent.click(button(next));
		await fireEvent.click(button(next));
		expect(button(next)).toBeDisabled();
		expect(screen.getAllByRole('row')).toHaveLength(3);
		await choose(t('pagination.rows_per_page'), '10');
		expect(button(previous)).toBeDisabled();
		expect(screen.getAllByRole('row')).toHaveLength(11);
		await fireEvent.click(button(next));
		await choose(en.outcome, 'denied');
		expect(button(previous)).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('4');
		expect(within(screen.getByRole('table')).getAllByText(en.denied)).toHaveLength(4);

		await choose(en.action, 'reviewAccess');
		expect(screen.getByText(en.empty)).toBeInTheDocument();
		expect(screen.queryByRole('table')).toBeNull();
		expect(button(en.exportPage)).toBeDisabled();
		await fireEvent.click(button(en.reset));
		expect(screen.getByRole('status')).toHaveTextContent('12');
		expect(screen.getByText('112')).toBeInTheDocument();
	});

	it('preserves the filter and UTC display across all three languages', async () => {
		render(Page);
		await choose(en.action, 'signIn');
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const text = copy[language];
			const heading = screen.getByRole('heading', { level: 1, name: text.title });
			expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
			expect(screen.getByRole('combobox', { name: text.action })).toHaveValue('signIn');
			expect(screen.getByRole('table')).toHaveTextContent(text.signIn);
			expect(screen.getByText('2026-06-18 14:27:41')).toBeInTheDocument();
		}
	});

	it('cancels on Escape or explicit dismissal and restores focus without downloading', async () => {
		render(Page);
		const trigger = button(en.exportPage);
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: en.confirmTitle });
		expect(dialog).toHaveTextContent(en.details);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(button(en.cancel));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(downloadBlob).not.toHaveBeenCalled();
	});

	it('confirms exactly the filtered last page and never contacts a service', async () => {
		const network = vi.fn();
		vi.stubGlobal('fetch', network);
		render(Page);
		await choose(en.action, 'signIn');
		await fireEvent.click(button(t('pagination.next_page')));
		await fireEvent.click(button(en.exportPage));
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(en.scope.replace('{page}', '2').replace('{count}', '1'));
		expect(downloadBlob).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: en.download }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(downloadBlob).toHaveBeenCalledTimes(1);
		const [blob, filename] = vi.mocked(downloadBlob).mock.calls[0];
		expect(filename).toBe('audit-sample.json');
		expect(blob.type).toBe('application/json');
		const contents = await new Promise<string>((resolve, reject) => {
			const reader = new FileReader();
			reader.onload = () => resolve(String(reader.result));
			reader.onerror = () => reject(reader.error);
			reader.readAsText(blob);
		});
		expect(JSON.parse(contents)).toStrictEqual([{
			id: 101, occurredAt: '2026-06-17T21:32:48.000Z', actor: 'member',
			action: 'signIn', target: 'account', outcome: 'denied'
		}]);
		expect(network).not.toHaveBeenCalled();
	});

	it('reports a generic failure and requires a fresh confirmation for retry', async () => {
		vi.mocked(downloadBlob).mockImplementationOnce(() => { throw new Error('excluded'); });
		render(Page);
		await fireEvent.click(button(en.exportPage));
		await fireEvent.click(button(en.download));
		expect(screen.getByRole('alert')).toHaveTextContent(en.failed);
		expect(screen.queryByText('excluded')).toBeNull();
		await fireEvent.click(button(en.exportPage));
		expect(downloadBlob).toHaveBeenCalledTimes(1);
		await fireEvent.click(button(en.download));
		expect(downloadBlob).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});
});
