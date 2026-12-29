import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale } from '$lib/i18n';
import { impersonating } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import * as slides from './copy';

const { copy } = slides;
const en = copy.en;
const open = (drive = true) => renderAsUser(Page, {}, { accountType: 'member' }, {
	effectiveCapabilities: { apps: { drive }, features: {} }
});
const button = (name: string) => screen.getByRole('button', { name });
const field = (name: string) => screen.getByRole('spinbutton', { name });
let output: HTMLIFrameElement | undefined;

async function openAudience() {
	output = document.createElement('iframe');
	document.body.append(output);
	const audience = output.contentWindow;
	if (!audience) throw new Error('iframe');
	const close = vi.spyOn(audience, 'close').mockImplementation(() => {});
	vi.spyOn(window, 'open').mockReturnValue(audience);
	await open();
	await fireEvent.click(button(en.open));
	return { audience, close };
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	impersonating.set(false);
});

afterEach(() => {
	cleanup();
	output?.remove();
	output = undefined;
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	setLocale('en');
});

describe('/office/slides/show', () => {
	it('does not start a rehearsal before discovery or without Drive', async () => {
		sessionResolved.set(false);
		await open(false);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(en.title);
		expect(screen.getByRole('status')).toHaveTextContent(en.checking);
		expect(screen.queryByRole('button')).toBeNull();
		sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(en.denied);
		expect(screen.queryByRole('article')).toBeNull();
	});

	it('keeps incomplete edits out of playback and preserves valid edits across locale and zoom changes', async () => {
		await open();
		const slider = screen.getByRole('slider', { name: en.timeline });
		expect(slider).toHaveAttribute('max', '22500');
		await fireEvent.input(field(en.start), { target: { value: '7000' } });
		expect(field(en.end)).toHaveAttribute('aria-invalid', 'true');
		expect(screen.getByText(en.trimError)).toBeVisible();
		expect(button(en.play)).toBeDisabled();
		expect(slider).toBeDisabled();
		await fireEvent.input(field(en.start), { target: { value: '2000' } });
		expect(slider).toHaveAttribute('max', '21500');
		const duration = field(en.transition + ' · ' + en.duration);
		await fireEvent.input(duration, { target: { value: '' } });
		expect(button(en.play)).toBeDisabled();
		await fireEvent.input(duration, { target: { value: '1000' } });
		expect(slider).toHaveAttribute('max', '22000');
		expect(button(en.play)).toBeEnabled();
		await fireEvent.click(button('3 · ' + en.chart));
		expect(slider).toHaveValue('14100');
		await switchLocale('de');
		await tick();
		await fireEvent.click(button(copy.de.back));
		expect(field(copy.de.start)).toHaveValue(2000);
		expect(field(copy.de.transition + ' · ' + copy.de.duration)).toHaveValue(1000);
		expect(slider).toHaveValue('0');
	});

	it('keeps notes absent when the second window is blocked', async () => {
		vi.spyOn(window, 'open').mockReturnValue(null);
		await open();
		await fireEvent.click(button(en.open));
		expect(screen.getByText(en.blocked)).toBeVisible();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(document.body).not.toHaveTextContent(en.routeNote);
	});

	it('keeps the playhead on same-slide zooms and returns after Previous skips a hidden slide', async () => {
		const deck = slides.sampleDeck(en);
		deck[1].hidden = true;
		vi.spyOn(slides, 'sampleDeck').mockReturnValue(deck);
		const { audience } = await openAudience();
		const stage = audience.document.body;
		const slider = screen.getByRole('slider', { name: en.timeline });
		expect(slider).toHaveAttribute('max', '15100');
		const chart = button('2 · ' + en.chart);
		await fireEvent.click(chart);
		expect(slider).toHaveValue('7200');
		await fireEvent.input(slider, { target: { value: '7500' } });
		await fireEvent.click(chart);
		expect(slider).toHaveValue('7500');
		expect(stage.textContent).toContain(en.chart);
		expect(stage.querySelector('article')?.style.opacity).toBe('0.5');

		await fireEvent.keyDown(stage, { key: 'ArrowLeft' });
		expect(slider).toHaveValue('0');
		expect(stage.textContent).toContain(en.route);
		await fireEvent.input(slider, { target: { value: '2000' } });
		expect(button(en.back)).toBeEnabled();
		await fireEvent.click(button(en.back));
		expect(button(en.back)).toBeDisabled();
		expect(slider).toHaveValue('2000');
		expect(screen.getByText(en.source + ' · 00:01.800')).toBeVisible();
	});

	it('mounts only public content in a separate document and ends the show on access loss', async () => {
		const { audience, close } = await openAudience();
		expect(audience.opener).toBeNull();
		expect(document.body).not.toHaveTextContent(en.routeNote);
		await fireEvent.click(screen.getByRole('checkbox', { name: en.privateScreen }));
		expect(screen.getByText(en.routeNote)).toBeVisible();
		const publicView = audience.document.body;
		expect(publicView.textContent).toContain(en.route);
		expect(publicView.textContent).not.toContain(en.routeNote);
		expect(publicView.querySelector('button, input, aside')).toBeNull();

		await fireEvent.keyDown(document.body, { key: 'ArrowRight' });
		expect(screen.getByText(en.tableNote)).toBeVisible();
		expect(publicView.querySelector('table')?.textContent).toContain(en.distance);
		expect(publicView.textContent).not.toContain(en.tableNote);
		expect(publicView.textContent).not.toContain(en.notes);

		await fireEvent.click(screen.getByText(en.remote));
		const remote = screen.getByText(en.remote).closest('details');
		if (!remote) throw new Error('details');
		await fireEvent.click(within(remote).getByRole('button', { name: en.next }));
		expect(within(remote).getByRole('article', { name: en.chart })).toBeVisible();
		expect(remote).not.toHaveTextContent(en.tableNote);
		expect(publicView.textContent).toContain(en.table);
		await fireEvent.click(within(remote).getByRole('button', { name: en.follow }));
		expect(within(remote).getByRole('article', { name: en.table })).toBeVisible();

		impersonating.set(true);
		await tick();
		expect(close).toHaveBeenCalledTimes(1);
		expect(publicView.textContent).toBe('');
		expect(document.body).not.toHaveTextContent(en.tableNote);
		expect(screen.getByRole('alert')).toHaveTextContent(en.denied);
	});
});
