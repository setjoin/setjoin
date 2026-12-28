import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { copy } from './copy';
import { actions, type MailAction } from './policy';
import SensitivityBanner from './SensitivityBanner.svelte';

const template = {
	id: 'confirmation', name: 'Confirmation', signature: 'Team', fontFamily: 'Georgia, serif',
	html: '<h2>Received</h2><p>Thank you &amp; welcome</p>',
};
const button = (name: string) => screen.getByRole('button', { name });
const select = (name: string) => screen.getByRole('combobox', { name });

afterEach(() => setLocale('en'));

describe('sensitivity banner', () => {
	it('shows a read-only matrix without action handlers or a composer', () => {
		render(SensitivityBanner, { label: 'private', templates: [template] });
		const list = screen.getByRole('list', { name: copy.en.permissions });
		expect(within(list).getAllByRole('listitem')).toHaveLength(4);
		expect(within(list).getAllByText(copy.en.allowed)).toHaveLength(4);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('dispatches only permitted actions and revokes them on a label change', async () => {
		const onAction = vi.fn<(action: MailAction) => void>();
		const view = render(SensitivityBanner, {
			props: { label: 'normal', blocked: ['external-send', 'copy'], onAction },
		});
		for (const action of actions) {
			const control = button(copy.en.actions[action]);
			const blocked = action === 'external-send' || action === 'copy';
			expect(control).toHaveAccessibleDescription(blocked ? copy.en.blocked : copy.en.allowed);
			if (blocked) expect(control).toBeDisabled();
			else expect(control).toBeEnabled();
			await fireEvent.click(control);
		}
		expect(onAction.mock.calls).toStrictEqual([['forward'], ['print']]);
		onAction.mockClear();
		for (const label of ['restricted', 'unexpected']) {
			await view.rerender({ label });
			for (const action of actions) {
				const control = button(copy.en.actions[action]);
				expect(control).toBeDisabled();
				await fireEvent.click(control);
			}
			expect(onAction).not.toHaveBeenCalled();
		}
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unknown);
		expect(screen.queryByText('unexpected')).toBeNull();
	});

	it('updates localized labels and keeps the current selection', async () => {
		render(SensitivityBanner, { label: 'confidential', templates: [template], onApplyTemplate: vi.fn() });
		await fireEvent.change(select(copy.en.template), { target: { value: template.id } });
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const words = copy[language];
			expect(screen.getByRole('status')).toHaveTextContent(words.labels.confidential);
			expect(select(words.template)).toHaveValue(template.id);
			expect(select(words.font)).toHaveValue(template.fontFamily);
			expect(button(words.apply)).toBeEnabled();
		}
	});
});

describe('organization template selector', () => {
	it('previews escaped text and applies only the selected safe font on request', async () => {
		const onApplyTemplate = vi.fn();
		const source = { ...template, html: '<p>&lt;em&gt;Text&lt;/em&gt;</p>' };
		render(SensitivityBanner, { label: 'normal', templates: [source], onApplyTemplate });
		expect(screen.queryByRole('button', { name: copy.en.apply })).toBeNull();
		await fireEvent.change(select(copy.en.template), { target: { value: source.id } });
		const preview = screen.getByRole('region', { name: copy.en.preview });
		expect(preview).toHaveTextContent('<em>Text</em> Team');
		expect(preview.querySelector('em')).toBeNull();
		await fireEvent.change(select(copy.en.font), { target: { value: 'Arial, sans-serif' } });
		expect(onApplyTemplate).not.toHaveBeenCalled();
		await fireEvent.click(button(copy.en.apply));
		expect(onApplyTemplate.mock.calls).toStrictEqual([[{ ...source, fontFamily: 'Arial, sans-serif' }]]);
		expect(source.fontFamily).toBe('Georgia, serif');
	});

	it('rejects forged font choices and removes a selection revoked by the catalog', async () => {
		const onApplyTemplate = vi.fn();
		const bad = { ...template, id: 'bad', name: 'Unsafe', html: '<p onclick="run()">text</p>' };
		const view = render(SensitivityBanner, {
			props: { label: 'normal', templates: [bad, template], onApplyTemplate },
		});
		expect(screen.getByText(copy.en.rejected)).toBeVisible();
		expect(screen.queryByRole('option', { name: bad.name })).toBeNull();
		await fireEvent.change(select(copy.en.template), { target: { value: template.id } });
		await fireEvent.change(select(copy.en.font), { target: { value: 'url(x)' } });
		expect(button(copy.en.apply)).toBeDisabled();
		await fireEvent.click(button(copy.en.apply));
		await view.rerender({ templates: [bad] });
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('region', { name: copy.en.preview })).toBeNull();
		expect(screen.queryByRole('button', { name: copy.en.apply })).toBeNull();
		expect(onApplyTemplate).not.toHaveBeenCalled();
	});
});
