import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MeetRecapViewer from './MeetRecapViewer.svelte';
import type { RecapAction, RecapSnapshot } from './recapGrants';

const scope = { organizationId: 1, meetingId: 2, memberId: 3 };
const snapshot = {
	...scope,
	session: 'active',
	legalHold: 'clear',
	retainUntilMs: 2000,
	grants: { playback: true, transcript: true, summary: true, export: true },
	summary: {
		citation: { kind: 'recording', sourceId: 712, versionId: 4 },
		excerpt: 'Summary marker',
	},
	transcript: {
		citation: { kind: 'transcript', sourceId: 813, versionId: 5 },
		excerpt: 'Transcript marker',
	},
} as const satisfies RecapSnapshot;

function setup() {
	const onRequest = vi.fn<(action: RecapAction) => void>();
	const result = render(MeetRecapViewer, { props: { scope, snapshot, onRequest } });
	return { ...result, onRequest };
}

function expectRedacted(container: HTMLElement) {
	expect(container.innerHTML).not.toMatch(/Summary marker|Transcript marker|712 ·|813 ·/);
	expect(screen.queryByRole('button')).toBeNull();
}

beforeEach(() => {
	vi.useFakeTimers();
	vi.setSystemTime(1000);
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
});

describe('Meet recap viewer', () => {
	it('renders cited text literally and keeps review guidance outside the excerpts', () => {
		const excerpt = '<img src=x> & notes';
		const { container } = render(MeetRecapViewer, {
			props: { scope, snapshot: { ...snapshot, transcript: { ...snapshot.transcript, excerpt } } },
		});
		expect(screen.getByRole('region', { name: 'Meeting recap' })).toHaveAttribute('lang', 'en');
		expect(screen.getByText(excerpt)).toHaveAttribute('dir', 'auto');
		expect(container.querySelector('img, audio, video, a')).toBeNull();
		expect(screen.getByText('Recording 712 · Version 4')).toBeVisible();
		expect(screen.getByText('Transcript 813 · Version 5')).toBeVisible();
		expect(screen.getByText(/check the generated summary/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('removes denied text and citations from the entire DOM without falling back to other grants', async () => {
		const { container, rerender, onRequest } = setup();
		const grants = { playback: true, export: false, summary: false, transcript: true };
		await rerender({ snapshot: { ...snapshot, grants } });
		expect(container.innerHTML).not.toMatch(/Summary marker|712 ·|generated summary/);
		expect(screen.getByText('Transcript marker')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Play recording' }));
		await rerender({ snapshot: { ...snapshot, grants: {
			playback: false, transcript: false, export: true, summary: true,
		} } });
		expect(container.innerHTML).not.toMatch(/Transcript marker|813 ·/);
		expect(screen.getByText('Summary marker')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Play recording' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Export transcript' }));
		expect(onRequest.mock.calls).toStrictEqual([['playback'], ['export']]);
		await rerender({ snapshot: { ...snapshot, grants: {
			playback: false, transcript: false, export: false, summary: false,
		} } });
		expectRedacted(container);
		expect(screen.getAllByText('No access')).toHaveLength(4);
	});

	it('drops stale data on viewer changes, missing responses and holds', async () => {
		const { container, rerender } = setup();
		await rerender({ scope: { ...scope, memberId: 9 } });
		expectRedacted(container);
		expect(screen.getByRole('status')).toHaveTextContent(/could not be verified/);
		await rerender({ scope, snapshot: null });
		expectRedacted(container);
		await rerender({ snapshot });
		const button = screen.getByRole('button', { name: 'Export transcript' });
		button.focus();
		await rerender({ snapshot: { ...snapshot, legalHold: 'active' } });
		expectRedacted(container);
		expect(screen.getByRole('status')).toHaveTextContent(/legal hold/);
		expect(screen.getByRole('heading', { name: 'Meeting recap' })).toHaveFocus();
	});

	it('expires at the new retention boundary even if the parent never updates again', async () => {
		const { container, rerender } = setup();
		await rerender({ snapshot: { ...snapshot, retainUntilMs: 1500 } });
		await vi.advanceTimersByTimeAsync(499);
		expect(screen.getByText('Transcript marker')).toBeVisible();
		await vi.advanceTimersByTimeAsync(1);
		expectRedacted(container);
		expect(screen.getByRole('status')).toHaveTextContent(/retention period/);
	});

	it('keeps an initially expired recap redacted after a clock rollback', async () => {
		vi.setSystemTime(5000);
		const { container, rerender } = setup();
		expectRedacted(container);
		vi.setSystemTime(1000);
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		expectRedacted(container);
		expect(screen.getByRole('status')).toHaveTextContent(/retention period/);

		await rerender({ snapshot: { ...snapshot, retainUntilMs: 3000 } });
		expectRedacted(container);
		await rerender({ snapshot: { ...snapshot, retainUntilMs: 6000 } });
		expect(screen.getByText('Transcript marker')).toBeVisible();
	});

	it('rechecks expiry after a timer fires during a clock rollback', async () => {
		const { container } = setup();
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		vi.setSystemTime(0);
		await vi.advanceTimersByTimeAsync(1000);
		expect(screen.getByText('Transcript marker')).toBeVisible();
		await vi.advanceTimersByTimeAsync(1000);
		expectRedacted(container);
	});

	it('redacts the recap on a negative clock at mount and before a request', async () => {
		vi.setSystemTime(-1);
		const { container, onRequest } = setup();
		expectRedacted(container);
		vi.setSystemTime(1000);
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		const button = screen.getByRole('button', { name: 'Play recording' });
		vi.setSystemTime(-1);
		await fireEvent.click(button);
		expect(onRequest).not.toHaveBeenCalled();
		expectRedacted(container);
	});

	it('rechecks the clock before dispatching when a timer is delayed', async () => {
		const { container, onRequest } = setup();
		const button = screen.getByRole('button', { name: 'Play recording' });
		vi.setSystemTime(snapshot.retainUntilMs);
		await fireEvent.click(button);
		expect(onRequest).not.toHaveBeenCalled();
		expectRedacted(container);
	});

	it('blocks repeat requests while pending and switches language without remounting', async () => {
		const { rerender, onRequest } = setup();
		const button = screen.getByRole('button', { name: 'Export transcript' });
		button.focus();
		await rerender({ pending: 'export' });
		expect(button).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(button);
		expect(onRequest).not.toHaveBeenCalled();
		await rerender({ pending: null });
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText(/Bitte prüfen Sie/)).toBeVisible();
		expect(button).toHaveAccessibleName('Transkript exportieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/请您/)).toBeVisible();
		expect(button).toHaveAccessibleName('导出转写文本');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRequest.mock.calls).toStrictEqual([['export']]);
	});
});
