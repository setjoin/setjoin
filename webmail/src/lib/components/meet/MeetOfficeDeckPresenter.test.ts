import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { MAX_PAGE_INDEX } from '$lib/meet/presentation';
import type { PresentationCheckpoint } from '$lib/meet/presentationCheckpoint';
import MeetOfficeDeckPresenter from './MeetOfficeDeckPresenter.svelte';
import presenterSource from './MeetOfficeDeckPresenter.svelte?raw';

type Props = ComponentProps<typeof MeetOfficeDeckPresenter>;
const epoch = { presentationId: 42, presenterGeneration: 3 };
const checkpoint: PresentationCheckpoint = {
	...epoch, status: 'ACTIVE', checkpointSeq: 12, pageIndex: 1,
	myParticipantId: 7, presenterParticipantId: 7, amPresenter: true,
	manifestGeneration: 1, manifestDigest: 'digest', driveNodeId: 4, driveVersionId: 9,
};

function setup(overrides: Partial<Props['presentation']> = {}, props: Partial<Props> = {}) {
	const presentation = {
		enabled: true, checkpoint, pageCount: 4, pageState: 'current', resyncing: false,
		pendingGrant: null, handoffReason: '', assertiveMessage: '',
		changePage: vi.fn(async (_index: number) => {}),
		grantPresenter: vi.fn(async (_participantId: number) => {}),
		end: vi.fn(async () => {}),
		...overrides,
	} satisfies Props['presentation'];
	const view = render(MeetOfficeDeckPresenter, {
		props: {
			presentation, presenterEpoch: epoch,
			handoffTargets: [
				{ participantId: 7, displayName: 'Self' },
				{ participantId: 8, displayName: 'Sam' },
			],
			...props,
		},
	});
	return { ...view, presentation };
}

const button = (name: string) => screen.getByRole('button', { name });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Meet Office deck controls', () => {
	it('overrides the shared icon button hover styles for disabled pages, including in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(presenterSource.split('<style>')[1].split('</style>')[0]);
		const disabled = (rules: CSSRuleList) => Array.from(rules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === ".pages :global(button.sj-iconbtn[aria-disabled='true'])");
		const normal = disabled(sheet.cssRules);
		expect(normal?.style.background).toBe('transparent');
		expect(normal?.style.color).toBe('var(--text-disabled)');
		const forced = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const contrast = forced && disabled(forced.cssRules);
		expect(contrast?.style.color).toMatch(/^GrayText$/i);
		expect(contrast?.style.borderColor).toMatch(/^GrayText$/i);
	});

	it('keeps the page and cue live regions tied to confirmed state', async () => {
		const { rerender, presentation } = setup();
		expect(screen.getByRole('region', { name: 'Presentation controls' })).toBeVisible();
		expect(screen.getByText('Native deck · Low bandwidth')).toBeVisible();
		expect(screen.getByText('Page 2 of 4')).toHaveAttribute('role', 'status');
		const badge = screen.getByText('Recording sync off').closest('[role="status"]');
		expect(badge).toHaveAttribute('aria-live', 'polite');
		expect(badge).toHaveAttribute('aria-atomic', 'true');
		await rerender({ recordingCue: { presentationId: 99, checkpointSeq: 12 } });
		expect(badge).toHaveTextContent('Recording sync unavailable');
		await rerender({ recordingCue: { presentationId: 42, checkpointSeq: 12 } });
		expect(badge).toHaveTextContent('Recording cues synced');
		await fireEvent.click(button('Next page'));
		expect(presentation.changePage).toHaveBeenCalledWith(2);
		expect(screen.getByText('Page 2 of 4')).toBeVisible();
		await rerender({ presentation: { ...presentation, checkpoint: { ...checkpoint, pageIndex: 2, checkpointSeq: 13 } } });
		expect(screen.getByText('Page 3 of 4')).toBeVisible();
		expect(badge).toHaveTextContent('Syncing recording cues');
		await rerender({ recordingCue: { presentationId: 42, checkpointSeq: 13 } });
		expect(badge).toHaveTextContent('Recording cues synced');
	});

	it.each(['synced', null])('rejects a cue without a checkpoint acknowledgment: %s', (recordingCue) => {
		setup({}, { recordingCue: recordingCue as unknown as Props['recordingCue'] });
		expect(screen.getByText('Recording sync unavailable')).toBeVisible();
		expect(screen.queryByText('Recording cues synced')).toBeNull();
	});

	it.each([NaN, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1])('reports malformed cue sequence %s as unavailable', (checkpointSeq) => {
		setup({}, { recordingCue: { presentationId: 42, checkpointSeq } });
		expect(screen.getByText('Recording sync unavailable')).toBeVisible();
	});

	it('keeps viewers read-only and hides the entire surface when disabled', async () => {
		const { rerender, presentation, container } = setup({
			checkpoint: { ...checkpoint, amPresenter: false, myParticipantId: 8 },
		}, { presenterEpoch: null });
		expect(screen.getByText('Page 2 of 4')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		await rerender({ presentation: { ...presentation, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it.each([
		{ amPresenter: false }, { presenterParticipantId: 8 }, { presenterGeneration: 4 },
		{ presentationId: 43 }, { myParticipantId: null, presenterParticipantId: null },
	])('rejects an invalidated presenter grant %o', (change) => {
		setup({ checkpoint: { ...checkpoint, ...change } });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Presenter changed');
	});

	it('scopes shortcuts to page buttons and preserves modified and unrelated keys', async () => {
		const { presentation } = setup();
		const next = button('Next page');
		for (const key of ['ArrowLeft', 'ArrowRight', 'PageUp', 'PageDown', 'Home', 'End']) {
			expect(await fireEvent.keyDown(next, { key })).toBe(false);
		}
		await fireEvent.keyDown(next, { key: 'ArrowLeft', altKey: true });
		await fireEvent.keyDown(next, { key: 'Tab' });
		await fireEvent.keyDown(button('Stop presenting'), { key: 'End' });
		await fireEvent.keyDown(document.body, { key: 'ArrowRight' });
		expect(vi.mocked(presentation.changePage).mock.calls).toEqual([[0], [2], [0], [2], [0], [3]]);
		expect(presentation.end).not.toHaveBeenCalled();
	});

	it('prevents stepping outside the manifest with clicks or shortcuts', async () => {
		const { presentation, rerender } = setup({ checkpoint: { ...checkpoint, pageIndex: 0 } });
		expect(button('Previous page')).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button('Previous page'));
		await fireEvent.keyDown(button('Next page'), { key: 'Home' });
		await rerender({ presentation: { ...presentation, checkpoint: { ...checkpoint, pageIndex: 3 } } });
		expect(button('Next page')).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button('Next page'));
		await fireEvent.keyDown(button('Previous page'), { key: 'ArrowRight' });
		expect(presentation.changePage).not.toHaveBeenCalled();
	});

	it.each([
		{ pageCount: 0 }, { pageCount: MAX_PAGE_INDEX + 2 }, { resyncing: true },
		{ pageState: 'stale' }, { pendingGrant: 8 }, { checkpoint: { ...checkpoint, status: 'DEGRADED' } },
	] as const)('blocks conflicting actions while unavailable %o', async (change) => {
		const { presentation } = setup(change);
		expect(button('Stop presenting')).toBeDisabled();
		await fireEvent.click(button('Stop presenting'));
		await fireEvent.click(button('Previous page'));
		await fireEvent.keyDown(button('Next page'), { key: 'End' });
		expect(presentation.changePage).not.toHaveBeenCalled();
		expect(presentation.end).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('hands off only to another participant and delegates stop once', async () => {
		const { presentation } = setup();
		await fireEvent.click(button('Hand off'));
		const dialog = screen.getByRole('dialog', { name: 'Hand off presenting' });
		expect(within(dialog).queryByText('Self')).toBeNull();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Sam' }));
		expect(presentation.grantPresenter).toHaveBeenCalledExactlyOnceWith(8);
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(button('Stop presenting'));
		expect(presentation.end).toHaveBeenCalledTimes(1);
	});

	it('withdraws ambiguous handoff controls when a second name claims the same participant ID', async () => {
		const { rerender, presentation } = setup();
		await fireEvent.click(button('Hand off'));
		expect(button('Sam')).toBeVisible();
		await rerender({ handoffTargets: [
			{ participantId: 8, displayName: 'Sam' },
			{ participantId: 8, displayName: 'Pat' },
		] });
		expect(screen.getByText(/No one is available/)).toBeVisible();
		expect(screen.queryByText(/Sam|Pat/)).toBeNull();
		expect(presentation.grantPresenter).not.toHaveBeenCalled();
	});

	it('names a handoff target with its participant ID when the display name is blank', async () => {
		const { presentation } = setup({}, { handoffTargets: [{ participantId: 8, displayName: '  \t ' }] });
		await fireEvent.click(button('Hand off'));
		await fireEvent.click(button('8'));
		expect(presentation.grantPresenter).toHaveBeenCalledExactlyOnceWith(8);
	});

	it('retires an open handoff when a new presenter epoch arrives', async () => {
		const { rerender, presentation } = setup();
		await fireEvent.click(button('Hand off'));
		expect(button('Sam')).toBeVisible();
		await rerender({ presentation: {
			...presentation, checkpoint: { ...checkpoint, presenterGeneration: 4 },
		} });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Presenter changed');
		await rerender({ presenterEpoch: { ...epoch, presenterGeneration: 4 } });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Hand off')).toBeEnabled();
		expect(presentation.grantPresenter).not.toHaveBeenCalled();
	});

	it('evicts the presenter and closes an open handoff on revocation', async () => {
		const { rerender, presentation } = setup();
		const alert = screen.getByRole('alert');
		await fireEvent.click(button('Hand off'));
		expect(screen.getByRole('dialog')).toBeVisible();
		await rerender({ revoked: true });
		expect(alert).toHaveTextContent('Presentation access was removed.');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		expect(presentation.grantPresenter).not.toHaveBeenCalled();
		expect(presentation.end).not.toHaveBeenCalled();
		await rerender({ revoked: false });
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({
			presentation: { ...presentation, checkpoint: null, assertiveMessage: 'Presentation access was removed.' },
		});
		expect(alert).toHaveTextContent('Presentation access was removed.');
	});

	it('handles a rejected adapter action and allows retry without advancing the confirmed page', async () => {
		const changePage = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private adapter detail')).mockResolvedValueOnce(undefined);
		setup({ changePage });
		await fireEvent.click(button('Next page'));
		expect(screen.getByRole('alert')).toHaveTextContent('The presentation is unavailable right now.');
		expect(document.body).not.toHaveTextContent('private adapter detail');
		expect(screen.getByText('Page 2 of 4')).toBeVisible();
		await fireEvent.click(button('Next page'));
		expect(changePage).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
	});

	it('suppresses duplicate submissions until the store settles', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const { presentation } = setup({ changePage: vi.fn(() => pending) });
		await fireEvent.click(button('Next page'));
		await fireEvent.click(button('Next page'));
		await fireEvent.keyDown(button('Previous page'), { key: 'Home' });
		expect(presentation.changePage).toHaveBeenCalledTimes(1);
		expect(button('Hand off')).toBeDisabled();
		finish();
		await pending;
		await tick();
		expect(button('Hand off')).toBeEnabled();
	});

	it('switches the controls, mode and cue together without remounting', async () => {
		setup({}, { recordingCue: { presentationId: 42, checkpointSeq: 12 } });
		const next = button('Next page');
		setLocale('zh');
		await tick();
		expect(button('下一页')).toBe(next);
		expect(screen.getByText('第 2 页，共 4 页')).toBeVisible();
		expect(screen.getByText('原生演示文稿 · 低带宽')).toBeVisible();
		expect(screen.getByText('录制标记已同步')).toBeVisible();
		setLocale('de');
		await tick();
		expect(button('Nächste Seite')).toBe(next);
		expect(screen.getByText('Seite 2 von 4')).toBeVisible();
		expect(screen.getByText('Native Präsentation · Geringe Bandbreite')).toBeVisible();
		expect(screen.getByText('Aufnahmemarken synchronisiert')).toBeVisible();
	});
});
