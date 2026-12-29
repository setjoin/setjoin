import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render } from '@testing-library/svelte/svelte5';
import SearchIntentRail from './SearchIntentRail.svelte';

const intent = {
	version: 1 as const,
	source: 'typed' as const,
	confidence: 'exact' as const,
	filters: [{ kind: 'keyword' as const, value: 'unread' as const }],
};

describe('SearchIntentRail', () => {
	it('keeps the filter editor open while the IME handles Enter or Escape', async () => {
		const onEdit = vi.fn();
		const view = render(SearchIntentRail, { intent, mailboxes: [], onEdit, onApply: vi.fn() });
		await fireEvent.click(view.container.querySelector('.sj-search-intent__label')!);
		const input = view.getByRole('textbox');
		await fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
		await fireEvent.keyDown(input, { key: 'Escape', keyCode: 229 });
		expect(onEdit).not.toHaveBeenCalled();
		expect(input).toBeInTheDocument();
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(onEdit).toHaveBeenCalledExactlyOnceWith('is:unread');
	});

	it('retires an unfinished filter edit when the search is cleared and restored', async () => {
		const onEdit = vi.fn();
		const view = render(SearchIntentRail, { intent, mailboxes: [], onEdit, onApply: vi.fn() });
		await fireEvent.click(view.container.querySelector('.sj-search-intent__label')!);
		await fireEvent.input(view.getByRole('textbox'), { target: { value: 'old query' } });
		await view.rerender({ intent: { ...intent, filters: [] } });
		await view.rerender({ intent });
		expect(view.queryByRole('textbox')).toBeNull();
		await fireEvent.click(view.container.querySelector('.sj-search-intent__label')!);
		expect(view.getByRole('textbox')).toHaveValue('is:unread');
		expect(onEdit).not.toHaveBeenCalled();
	});

	it('keeps zero-result broadening explicit and user-controlled', async () => {
		const onEdit = vi.fn();
		const { getByRole, getByLabelText } = render(SearchIntentRail, {
			intent, mailboxes: [], onEdit, onApply: vi.fn(), zeroResults: true,
		});
		expect(getByRole('status').textContent).toContain('will not broaden it automatically');
		await fireEvent.click(getByLabelText(/Remove filter/));
		expect(onEdit).toHaveBeenCalledWith('');
	});
});
