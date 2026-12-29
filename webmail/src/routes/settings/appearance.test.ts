import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import { jmapSession } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import Page from './appearance/+page.svelte';
import * as tour from '$lib/onboarding/tour.svelte';

describe('appearance settings — replay tour', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		tour.consumeRequest();
	});

	afterEach(() => {
		tour.consumeRequest();
		jmapSession.set(null);
	});

	it('does not offer the inbox tour without mail', () => {
		jmapSession.set(null);
		render(Page);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/appearance.*density/i);
		expect(screen.queryByText('Replay welcome tour')).toBeNull();
	});

	it('replays the tour on navigation to /inbox', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { mail: true } } } as JmapSession);
		render(Page);
		await fireEvent.click(screen.getByText('Replay welcome tour'));
		await tick();
		expect(goto).toHaveBeenCalledWith('/inbox');
		expect(tour.tourRequest.pending).toBe(true);
		expect(tour.tourRequest.force).toBe(true);
	});

	it('captures the trigger before navigation and never recreates intent after shell exit', async () => {
		const navigation = Promise.withResolvers<void>();
		vi.mocked(goto).mockReturnValueOnce(navigation.promise);
		jmapSession.set({ effectiveCapabilities: { apps: { mail: true } } } as JmapSession);
		render(Page);
		const replay = screen.getByRole('button', { name: 'Replay welcome tour' });
		replay.focus();
		await fireEvent.click(replay);
		expect(tour.tourRequest.trigger).toBe(replay);
		tour.requestTour(false);
		expect(tour.tourRequest.force).toBe(true);
		tour.consumeRequest();
		navigation.resolve();
		await tick();
		expect(tour.tourRequest).toMatchObject({ pending: false, force: false, trigger: null });
	});

	it('retires a cancelled navigation without clearing a newer replay', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		vi.mocked(goto).mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		jmapSession.set({ effectiveCapabilities: { apps: { mail: true } } } as JmapSession);
		render(Page);
		const replay = screen.getByRole('button', { name: 'Replay welcome tour' });
		await fireEvent.click(replay);
		await fireEvent.click(replay);
		first.reject(new Error('superseded'));
		await tick();
		expect(tour.tourRequest.force).toBe(true);
		second.reject(new Error('cancelled'));
		await tick();
		expect(tour.tourRequest.pending).toBe(false);
	});
});
