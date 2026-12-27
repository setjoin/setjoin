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

	afterEach(() => jmapSession.set(null));

	it('does not offer the inbox tour without mail', () => {
		jmapSession.set(null);
		render(Page);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/appearance.*density/i);
		expect(screen.queryByText('Replay welcome tour')).toBeNull();
	});

	it('replays the tour: navigates to /inbox then requests the tour', async () => {
		jmapSession.set({ effectiveCapabilities: { apps: { mail: true } } } as JmapSession);
		render(Page);
		await fireEvent.click(screen.getByText('Replay welcome tour'));
		await tick(); // let the async handler's `await goto(...)` resolve
		expect(goto).toHaveBeenCalledWith('/inbox');
		expect(tour.tourRequest.pending).toBe(true);
		expect(tour.tourRequest.force).toBe(true);
	});
});
