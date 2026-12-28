import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';

afterEach(() => setLocale('en'));

function button(name: string) {
	return screen.getByRole('button', { name });
}

it('keeps enablement separate from review and never blocks immediate disable during another review', async () => {
	render(Page);
	expect(button('Review · Meet')).toBeDisabled();
	await fireEvent.click(screen.getByRole('checkbox', { name: 'LiveKit' }));
	await fireEvent.click(button('Review · Meet'));
	expect(button('Review · Breakout rooms')).toBeDisabled();
	await fireEvent.click(button('Confirm and enable · Meet'));
	expect(button('Disable now · Meet')).toHaveFocus();

	await fireEvent.click(button('Review · Breakout rooms'));
	await fireEvent.click(button('Confirm and enable · Breakout rooms'));
	expect(button('Disable now · Meet')).toHaveAccessibleDescription(/Also turns off · Breakout rooms/);
	await fireEvent.click(button('Review · Notes'));
	expect(button('Confirm and enable · Notes')).toBeEnabled();
	await fireEvent.click(button('Disable now · Meet'));
	expect(button('Review · Breakout rooms')).toBeDisabled();
	expect(button('Review · Notes')).toBeEnabled();
	expect(screen.queryByRole('button', { name: /Confirm and enable/ })).toBeNull();
	expect(screen.getByRole('status')).toHaveTextContent('Turned off in the preview — Meet · Breakout rooms.');
});

it('discards a pending confirmation when availability changes, on cancel and on reset', async () => {
	render(Page);
	const provider = screen.getByRole('checkbox', { name: 'Collabora' });
	await fireEvent.click(provider);
	await fireEvent.click(button('Review · Online Office editing'));
	await fireEvent.click(provider);
	expect(button('Review · Online Office editing')).toBeDisabled();
	await fireEvent.click(provider);
	expect(screen.queryByRole('button', { name: /Confirm and enable/ })).toBeNull();
	await fireEvent.click(button('Review · Online Office editing'));
	await fireEvent.click(button('Cancel · Online Office editing'));
	expect(button('Review · Online Office editing')).toBeEnabled();
	await fireEvent.click(button('Review · Notes'));
	await fireEvent.click(button('Reset preview'));
	expect(provider).not.toBeChecked();
	expect(button('Review · Online Office editing')).toBeDisabled();
	expect(button('Review · Notes')).toBeEnabled();
});

it.each(['zh', 'de'] as const)('uses the formal %s confirmation and labels', async language => {
	setLocale(language);
	const text = copy[language];
	const { container } = render(Page);
	expect(container.firstElementChild).toHaveAttribute('lang', language);
	expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(text.title);
	await fireEvent.click(button(`${text.review} · ${text.names['feature.notes']}`));
	expect(screen.getByRole('group', { name: text.question(text.names['feature.notes']) }))
		.toHaveAccessibleName(language === 'zh' ? /您/ : /Sie/);
});
