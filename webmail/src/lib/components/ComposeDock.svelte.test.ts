import { describe, it, expect, beforeEach } from 'vitest';
import { render, fireEvent, screen } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { tick } from 'svelte';
import { composeStore } from '$lib/stores/compose';
import ComposeDock from './ComposeDock.svelte';

describe('ComposeDock — minimized-compose dock (QoL #18)', () => {
	beforeEach(() => composeStore.reset());

	it('renders nothing when no session is minimized', () => {
		composeStore.open(); // maximized, not minimized
		render(ComposeDock);
		expect(screen.queryByTestId('compose-dock')).toBeNull();
	});

	it('renders one bar per minimized session showing subject (recipient fallback)', async () => {
		const a = composeStore.open()!;
		const b = composeStore.open()!; // opening b minimized a
		composeStore.setMeta(a, { subject: 'Quarterly report' });
		composeStore.setMeta(b, { recipient: 'bob@x.test' });
		composeStore.minimize(b); // both minimized now
		render(ComposeDock);
		await tick();
		expect(screen.getByTestId('compose-dock')).toBeInTheDocument();
		expect(screen.getByText('Quarterly report')).toBeInTheDocument();
		expect(screen.getByText('bob@x.test')).toBeInTheDocument();
	});

	it('shows an autosave-error badge on a minimized draft that failed to save', async () => {
		const a = composeStore.open()!;
		composeStore.open(); // minimizes a
		composeStore.setMeta(a, { subject: 'Broken draft', saveError: true });
		render(ComposeDock);
		await tick();
		expect(screen.getByLabelText("Draft couldn't be saved")).toBeInTheDocument();
	});

	it('clicking a bar restores it (maximizes; the swap minimizes any current maximized)', async () => {
		const a = composeStore.open()!;
		composeStore.setMeta(a, { subject: 'Restore me' });
		composeStore.open(); // minimizes a, opens a second maximized
		composeStore.minimize(a); // ensure a is in the dock
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getByText('Restore me'));
		expect(get(composeStore).sessions.find((s) => s.id === a)!.minimized).toBe(false);
	});

	it('bar close button removes a session confirmed clean by its owner', async () => {
		const a = composeStore.open()!;
		composeStore.registerCloseRequest(a, () => composeStore.close(a));
		composeStore.open(); // minimizes a
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getByLabelText('Close'));
		expect(get(composeStore).sessions.some((s) => s.id === a)).toBe(false);
	});

	it('uses roving tabindex — exactly one bar button is in the tab order', async () => {
		composeStore.open();
		composeStore.open();
		composeStore.open(); // three sessions; two minimized
		render(ComposeDock);
		await tick();
		const bars = screen.getAllByTestId('compose-pill');
		expect(bars.length).toBeGreaterThanOrEqual(2);
		const inTabOrder = bars.filter((b) => b.getAttribute('tabindex') === '0');
		expect(inTabOrder).toHaveLength(1);
	});

	it('restores only the callback-protected minimized draft instead of discarding it', async () => {
		const protectedDraft = composeStore.open()!;
		const otherDraft = composeStore.open()!; // minimizes protectedDraft
		composeStore.minimize(otherDraft);
		composeStore.setMeta(protectedDraft, { subject: 'Unsaved protected draft' });
		composeStore.setMeta(otherDraft, { subject: 'Other minimized draft' });
		let closeRequests = 0;
		composeStore.registerCloseRequest(protectedDraft, () => {
			closeRequests += 1;
			composeStore.restore(protectedDraft);
		});
		render(ComposeDock);
		await tick();
		const closeButtons = screen.getAllByLabelText('Close');
		expect(closeButtons).toHaveLength(2);
		await fireEvent.click(closeButtons[0]!);
		const sessions = get(composeStore).sessions;
		expect(closeRequests).toBe(1);
		expect(sessions.some((s) => s.id === protectedDraft)).toBe(true);
		expect(sessions.some((s) => s.id === otherDraft)).toBe(true);
		expect(sessions.find((s) => s.id === protectedDraft)!.minimized).toBe(false);
		expect(sessions.find((s) => s.id === otherDraft)!.minimized).toBe(true);
	});

	it('still closes a clean minimized session while another session has a close-request callback', async () => {
		const protectedDraft = composeStore.open()!;
		const cleanDraft = composeStore.open()!; // minimizes protectedDraft
		composeStore.registerCloseRequest(cleanDraft, () => composeStore.close(cleanDraft));
		composeStore.minimize(cleanDraft);
		composeStore.setMeta(protectedDraft, { subject: 'Protected draft' });
		composeStore.setMeta(cleanDraft, { subject: 'Clean dock draft' });
		let protectedRequests = 0;
		composeStore.registerCloseRequest(protectedDraft, () => {
			protectedRequests += 1;
		});
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getAllByLabelText('Close')[1]!);
		const sessions = get(composeStore).sessions;
		expect(protectedRequests).toBe(0);
		expect(sessions.some((s) => s.id === cleanDraft)).toBe(false);
		expect(sessions.some((s) => s.id === protectedDraft)).toBe(true);
	});

	it('keeps the newer callback when a stale disposer is invoked', async () => {
		const draft = composeStore.open()!;
		composeStore.open(); // minimizes draft
		composeStore.setMeta(draft, { subject: 'Replaced close handler draft' });
		let staleRequests = 0;
		let liveRequests = 0;
		const disposeStale = composeStore.registerCloseRequest(draft, () => {
			staleRequests += 1;
		});
		composeStore.registerCloseRequest(draft, () => {
			liveRequests += 1;
			composeStore.restore(draft);
		});
		disposeStale();
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getByLabelText('Close'));
		const sessions = get(composeStore).sessions;
		expect(staleRequests).toBe(0);
		expect(liveRequests).toBe(1);
		expect(sessions.some((s) => s.id === draft)).toBe(true);
		expect(sessions.find((s) => s.id === draft)!.minimized).toBe(false);
	});

	it('restores without dropping the unverified draft when its owner unregisters', async () => {
		const draft = composeStore.open()!;
		composeStore.open(); // minimizes draft
		composeStore.setMeta(draft, { subject: 'Explicitly unregistered draft' });
		let closeRequests = 0;
		const dispose = composeStore.registerCloseRequest(draft, () => {
			closeRequests += 1;
		});
		dispose();
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getByLabelText('Close'));
		expect(closeRequests).toBe(0);
		expect(get(composeStore).sessions.find((s) => s.id === draft)).toMatchObject({
			subject: 'Explicitly unregistered draft', minimized: false
		});
		composeStore.close(draft);
		expect(get(composeStore).sessions.some((s) => s.id === draft)).toBe(false);
	});

	it('drops a close-request callback when its session is unconditionally cleaned up', async () => {
		const discardedDraft = composeStore.open()!;
		let staleRequests = 0;
		composeStore.registerCloseRequest(discardedDraft, () => {
			staleRequests += 1;
		});
		composeStore.close(discardedDraft);
		const cleanDraft = composeStore.open()!;
		composeStore.registerCloseRequest(cleanDraft, () => composeStore.close(cleanDraft));
		composeStore.open(); // minimizes cleanDraft
		composeStore.setMeta(cleanDraft, { subject: 'Fresh clean dock draft' });
		render(ComposeDock);
		await tick();
		await fireEvent.click(screen.getByLabelText('Close'));
		expect(staleRequests).toBe(0);
		expect(get(composeStore).sessions.some((s) => s.id === cleanDraft)).toBe(false);
	});
});
