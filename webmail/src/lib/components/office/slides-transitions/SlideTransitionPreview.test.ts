import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import SlideTransitionPreview from './SlideTransitionPreview.svelte';

const fetchSpy = vi.fn<typeof fetch>();
const status = () => screen.getByRole('status');
const category = () => screen.getByRole('combobox', { name: 'Transition category' });
const duration = () => screen.getByRole('spinbutton', { name: 'Duration (seconds)' });
const delay = () => screen.getByRole('spinbutton', { name: 'Delay after transition (seconds)' });
const auto = () => screen.getByRole('checkbox', { name: 'Advance automatically' });
const reduce = () => screen.getByRole('checkbox', { name: 'Reduce motion in preview' });
const play = () => screen.getByRole('button', { name: 'Play preview' });
const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('SlideTransitionPreview', () => {
	it('announces category, timing, play, completion and stop in the same live region', async () => {
		render(SlideTransitionPreview);
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('Subtle · Fade 1 s. Advance on click.');
		const stage = screen.getByRole('img', { name: 'Transition preview' });
		expect(stage).not.toHaveClass('playing');
		expect(screen.getAllByRole('option')).toHaveLength(4);
		await fireEvent.change(category(), { target: { value: 'dynamic' } });
		await input(duration(), '1.125');
		expect(live).toHaveTextContent('Dynamic · Pan 1.125 s.');
		expect(stage).toHaveAttribute('data-category', 'dynamic');
		expect(stage).toHaveAccessibleDescription(/Both slides move left/);
		expect(stage.style.getPropertyValue('--preview-duration')).toBe('1125ms');
		await fireEvent.click(play());
		expect(stage).toHaveClass('playing');
		expect(live).toHaveTextContent('Playing transition.');
		await fireEvent(stage, new Event('animationend'));
		expect(live).not.toHaveTextContent('Playing transition.');
		await fireEvent.click(play());
		await fireEvent.click(screen.getByRole('button', { name: 'Stop preview' }));
		expect(play()).toBeEnabled();
		expect(stage).not.toHaveClass('playing');
		expect(status()).toBe(live);
	});

	it('connects both errors to the inputs and ignores the delay only in manual mode', async () => {
		render(SlideTransitionPreview);
		const live = status();
		await fireEvent.click(auto());
		await input(delay(), '86400.001');
		await input(duration(), '');
		expect(duration()).toHaveAttribute('aria-invalid', 'true');
		expect(duration()).toHaveAccessibleDescription(/0.1 to 10 seconds/);
		expect(delay()).toHaveAttribute('aria-invalid', 'true');
		expect(delay()).toHaveAccessibleDescription(/0 to 86,400 seconds/);
		expect(live).toHaveTextContent(/0.1 to 10 seconds.*0 to 86,400 seconds/);
		expect(play()).toBeDisabled();
		await input(duration(), '0.1');
		expect(play()).toBeDisabled();
		await fireEvent.click(auto());
		expect(screen.getAllByRole('spinbutton')).toHaveLength(1);
		expect(live).toHaveTextContent('0.1 s. Advance on click.');
		expect(play()).toBeEnabled();
		await fireEvent.click(auto());
		expect(play()).toBeDisabled();
		await input(delay(), '0');
		expect(live).toHaveTextContent('Advance automatically after 0 s.');
		expect(play()).toBeEnabled();
		await fireEvent.click(play());
		await input(duration(), '10.001');
		expect(play()).toBeDisabled();
		expect(live).not.toHaveTextContent('Playing transition.');
		await input(duration(), '10');
		await input(delay(), '86400');
		expect(live).toHaveTextContent('10 s. Advance automatically after 86,400 s.');
		expect(play()).toBeEnabled();
	});

	it('honors system changes during playback and releases its listener on unmount', async () => {
		const media = {
			matches: true,
			addEventListener: vi.fn<(event: string, handler: () => void) => void>(),
			removeEventListener: vi.fn()
		};
		const matchMedia = vi.fn(() => media);
		vi.stubGlobal('matchMedia', matchMedia);
		const { unmount } = render(SlideTransitionPreview);
		const live = status();
		const stage = screen.getByRole('img');
		expect(matchMedia).toHaveBeenCalledWith('(prefers-reduced-motion: reduce)');
		expect(reduce()).toBeChecked();
		expect(reduce()).toBeDisabled();
		expect(stage).toHaveClass('still');
		expect(play()).toBeDisabled();
		expect(live).toHaveTextContent('Your system requests reduced motion.');
		const [event, refresh] = media.addEventListener.mock.calls[0];
		expect(event).toBe('change');
		media.matches = false;
		refresh();
		await tick();
		expect(reduce()).not.toBeChecked();
		await input(duration(), '2.5');
		await fireEvent.click(play());
		expect(stage).toHaveClass('playing');
		media.matches = true;
		refresh();
		await tick();
		expect(stage).toHaveClass('still');
		expect(stage).not.toHaveClass('playing');
		expect(live).toHaveTextContent('Static preview');
		expect(duration()).toHaveValue(2.5);
		expect(play()).toBeDisabled();
		unmount();
		expect(media.removeEventListener).toHaveBeenCalledWith('change', refresh);
	});

	it('allows a static comparison independently of the system setting', async () => {
		render(SlideTransitionPreview);
		await fireEvent.change(category(), { target: { value: 'exciting' } });
		await fireEvent.click(reduce());
		expect(status()).toHaveTextContent('Exciting · Curtains');
		expect(status()).toHaveTextContent('Static preview');
		expect(play()).toBeDisabled();
		await input(duration(), '0');
		expect(status()).toHaveTextContent('Static preview');
		expect(screen.getByRole('img')).toHaveAccessibleDescription(/from the center/);
		await input(duration(), '1');
		await fireEvent.click(reduce());
		expect(play()).toBeEnabled();
		expect(status()).not.toHaveTextContent('Static preview');
	});

	it('switches language without losing focus, draft values or validation feedback', async () => {
		render(SlideTransitionPreview);
		const live = status();
		const field = duration();
		await fireEvent.change(category(), { target: { value: 'morph' } });
		await fireEvent.click(auto());
		await input(delay(), '3.125');
		await input(field, '0');
		field.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '幻灯片切换' })).toBeVisible();
		expect(screen.getByRole('combobox', { name: '切换类别' })).toHaveDisplayValue('平滑 · 对象');
		expect(field).toHaveFocus();
		expect(field).toHaveAccessibleDescription(/请您输入/);
		expect(live).toHaveTextContent('请您输入');
		setLocale('de');
		await tick();
		expect(screen.getByRole('spinbutton', { name: 'Dauer (Sekunden)' })).toBe(field);
		expect(field).toHaveFocus();
		expect(live).toHaveTextContent('Geben Sie eine Dauer von 0,1 bis 10 Sekunden');
		await input(field, '1.5');
		expect(live).toHaveTextContent('Morphen · Objekte 1,5 s. Nach 3,125 s automatisch weiterschalten.');
		expect(screen.getByRole('button', { name: 'Vorschau starten' })).toBeEnabled();
		setLocale('en');
		await tick();
		expect(status()).toBe(live);
		expect(category()).toHaveValue('morph');
		expect(delay()).toHaveValue(3.125);
		expect(live).toHaveTextContent('Morph · Objects 1.5 s. Advance automatically after 3.125 s.');
	});
});
