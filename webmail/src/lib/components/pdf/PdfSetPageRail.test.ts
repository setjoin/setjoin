import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { flushSync, tick } from 'svelte';
import { goto } from '$app/navigation';
import { setLocale } from '$lib/i18n';
import { createHistory } from '$lib/pdf/operations';
import type { PageCommand, PdfPages } from '$lib/pdf/types';
import { user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import PdfSetPage from '../../../routes/pdf/+page.svelte';
import PdfSetPageRail from './PdfSetPageRail.svelte';
import PdfSetToolbar from './PdfSetToolbar.svelte';

const email = 'member@example.test';

function session(pdf: boolean): JmapSession {
	const apps = { mail: false, pdf };
	return {
		username: email, accounts: {}, primaryAccounts: {}, capabilities: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '',
		effectiveCapabilities: { apps, features: {} }
	};
}

function openShell() {
	user.set({ email, isAdmin: false, hasMailbox: true, accountType: 'member' });
	jmapSession.set(session(true));
	sessionResolved.set(true);
	return render(PdfSetPage);
}

function railButtons() {
	return within(screen.getByRole('region', { name: 'Sample pages' })).getAllByRole('button');
}

// Dispatch synchronously so the next event can precede Svelte's DOM update.
function dispatchRailKey(button: HTMLElement, key: string, shiftKey = false) {
	const event = new KeyboardEvent('keydown', { key, shiftKey, bubbles: true, cancelable: true });
	button.dispatchEvent(event);
	expect(event.defaultPrevented).toBe(true);
}

function action(name: string) {
	return within(screen.getByRole('toolbar', { name: 'Page actions' })).getByRole('button', { name });
}

afterEach(() => {
	cleanup();
	setLocale('en');
	user.set(null);
	jmapSession.set(null);
	sessionResolved.set(false);
	vi.clearAllMocks();
});

describe('PdfSet Phase A', () => {
	it('names the sample shell and its rendering boundary without simulating a document', () => {
		const { container } = openShell();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('PdfSet / 合集 PDF');
		expect(screen.getByText(/Phase A/)).toBeVisible();
		expect(screen.getByText(/Phase B.*WASM.*#1521/)).toBeVisible();
		expect(container.querySelector('canvas, iframe, object, embed')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Unverified');
		expect(action('Undo')).toBeDisabled();
		expect(action('Redo')).toBeDisabled();
		expect(action('Move earlier')).toBeDisabled();
		expect(railButtons()[0]).toHaveAttribute('aria-current', 'page');
	});

	it('keeps the selected source page focused through keyboard moves, rotation and restoration', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(second).toHaveFocus();
		expect(second).toHaveAttribute('aria-current', 'page');
		expect(first).toHaveAttribute('tabindex', '-1');
		await fireEvent.keyDown(second, { key: 'ArrowUp', shiftKey: true });
		expect(railButtons()[0]).toBe(second);
		expect(second).toHaveFocus();
		expect(action('Move earlier')).toBeDisabled();
		await fireEvent.keyDown(second, { key: 'r' });
		expect(second).toHaveAccessibleName(/Source page 2.*90°/);
		await fireEvent.keyDown(second, { key: 'Delete' });
		expect(second).toHaveTextContent('Deleted');
		expect(action('Restore page')).toBeEnabled();
		await fireEvent.keyDown(second, { key: 'Delete', repeat: true });
		expect(second).toHaveTextContent('Deleted');
		await fireEvent.keyDown(second, { key: 'Delete' });
		expect(second).not.toHaveTextContent('Deleted');
		expect(second).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Unverified');
	});

	it('applies a same-turn Delete to the newly selected page before focus catches up', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown');
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(first).not.toHaveTextContent('Deleted');
		expect(second).toHaveTextContent('Deleted');
		expect(second).toHaveAttribute('aria-current', 'page');
		expect(second).toHaveFocus();
		await fireEvent.click(action('Undo'));
		expect(second).not.toHaveTextContent('Deleted');
		expect(action('Undo')).toBeDisabled();
	});

	it('applies a same-turn Delete to the moved page and undoes only that deletion', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(first).toHaveAttribute('aria-current', 'page');
		expect(first).toHaveTextContent('Deleted');
		expect(second).not.toHaveTextContent('Deleted');
		await fireEvent.click(action('Undo'));
		expect(railButtons()[1]).toBe(first);
		expect(first).not.toHaveTextContent('Deleted');
	});

	it('navigates from the new position before a keyboard move has rendered', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		dispatchRailKey(first, 'ArrowUp');
		await tick();
		expect(railButtons()[0]).toBe(second);
		expect(second).toHaveAttribute('aria-current', 'page');
		expect(second).toHaveFocus();
		expect(first).toHaveAttribute('tabindex', '-1');
	});

	it('does not reclaim focus after it leaves the rail during a move', async () => {
		openShell();
		const [first] = railButtons();
		const rotate = action('Rotate 90° clockwise');
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		rotate.focus();
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(rotate).toHaveFocus();
	});

	it('respects an explicit blur while arrow navigation is pending', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown');
		first.blur();
		await tick();
		expect(second).toHaveAttribute('aria-current', 'page');
		expect(document.body).toHaveFocus();
	});

	it('respects an explicit blur inside the keyboard move callback', async () => {
		const pages: PdfPages = [
			{ id: 'a', sourceIndex: 0, rotationDeg: 0, deleted: false },
			{ id: 'b', sourceIndex: 1, rotationDeg: 0, deleted: false }
		];
		const onCommand = vi.fn<(command: PageCommand, index: number) => void>(() => {
			railButtons()[0].blur();
		});
		const { rerender } = render(PdfSetPageRail, {
			pages, selectedId: 'a', onSelect: vi.fn(), onCommand
		});
		const [first] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		expect(onCommand).toHaveBeenCalledWith('moveLater', 0);
		await rerender({ pages: [pages[1], pages[0]] });
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(first).toHaveAttribute('aria-current', 'page');
		expect(document.body).toHaveFocus();
	});

	it('respects an explicit blur before a keyboard reorder renders', async () => {
		openShell();
		const [first] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		first.blur();
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(first).toHaveAttribute('aria-current', 'page');
		expect(document.body).toHaveFocus();
	});

	it('drops the pending Delete target on a null-target blur before reinsertion', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		dispatchRailKey(first, 'ArrowUp');
		first.dispatchEvent(new FocusEvent('blur', { relatedTarget: null }));
		first.dispatchEvent(new FocusEvent('focus'));
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(first).toHaveTextContent('Deleted');
		expect(second).not.toHaveTextContent('Deleted');
	});

	it('drops the pending Delete target on explicit blur after reinsertion but before tick', async () => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		dispatchRailKey(first, 'ArrowUp');
		flushSync();
		expect(railButtons()[1]).toBe(first);
		expect(second).toHaveAttribute('aria-current', 'page');
		first.focus();
		first.blur();
		first.focus();
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(first).toHaveTextContent('Deleted');
		expect(second).not.toHaveTextContent('Deleted');
		expect(first).toHaveFocus();
	});

	it.each([false, true])('targets Delete at the refocused page after reinsertion without a second blur (focusin stopped = %s)', async (stopFocusIn) => {
		openShell();
		const [first, second] = railButtons();
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		dispatchRailKey(first, 'ArrowUp');
		flushSync();
		expect(railButtons()[1]).toBe(first);
		expect(second).toHaveAttribute('aria-current', 'page');
		// Model focus returning after the browser dropped it during reinsertion.
		if (stopFocusIn) first.addEventListener('focusin', (event) => event.stopPropagation(), { once: true });
		first.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(first).toHaveTextContent('Deleted');
		expect(second).not.toHaveTextContent('Deleted');
	});

	it('does not reclaim focus after a toolbar control receives and releases it following reinsertion', async () => {
		openShell();
		const [first] = railButtons();
		const rotate = action('Rotate 90° clockwise');
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		flushSync();
		expect(railButtons()[1]).toBe(first);
		rotate.focus();
		expect(rotate).toHaveFocus();
		rotate.blur();
		await tick();
		expect(document.body).toHaveFocus();
	});

	it('does not reclaim focus when a toolbar control takes and releases it during a move', async () => {
		openShell();
		const [first] = railButtons();
		const rotate = action('Rotate 90° clockwise');
		first.focus();
		dispatchRailKey(first, 'ArrowDown', true);
		rotate.focus();
		rotate.blur();
		await tick();
		expect(railButtons()[1]).toBe(first);
		expect(document.body).toHaveFocus();
	});

	it('discards the pending keyboard target when focus leaves and returns before Delete', async () => {
		openShell();
		const [first, second] = railButtons();
		const rotate = action('Rotate 90° clockwise');
		first.focus();
		dispatchRailKey(first, 'ArrowDown');
		rotate.focus();
		first.focus();
		dispatchRailKey(first, 'Delete');
		await tick();
		expect(first).toHaveTextContent('Deleted');
		expect(second).not.toHaveTextContent('Deleted');
		expect(first).toHaveFocus();
	});

	it('keeps a single tab stop without claiming a selection when the selected page is absent', async () => {
		const onSelect = vi.fn();
		const { rerender } = render(PdfSetPageRail, {
			pages: [
				{ id: 'a', sourceIndex: 0, rotationDeg: 0, deleted: false },
				{ id: 'b', sourceIndex: 1, rotationDeg: 0, deleted: false }
			],
			selectedId: 'missing', onSelect, onCommand: vi.fn()
		});
		const [first, second] = railButtons();
		expect(first).toHaveAttribute('tabindex', '0');
		expect(second).toHaveAttribute('tabindex', '-1');
		expect(first).not.toHaveAttribute('aria-current');
		expect(second).not.toHaveAttribute('aria-current');
		expect(onSelect).not.toHaveBeenCalled();
		await rerender({ selectedId: 'b' });
		expect(first).toHaveAttribute('tabindex', '-1');
		expect(second).toHaveAttribute('tabindex', '0');
		expect(second).toHaveAttribute('aria-current', 'page');
	});

	it('shares history between the toolbar and keyboard, including after moving the last page', async () => {
		openShell();
		const last = railButtons()[3];
		await fireEvent.click(last);
		expect(action('Move later')).toBeDisabled();
		await fireEvent.click(action('Move earlier'));
		expect(railButtons()[2]).toBe(last);
		await fireEvent.click(action('Rotate 90° clockwise'));
		expect(last).toHaveTextContent('90°');
		await fireEvent.click(action('Delete page'));
		expect(last).toHaveTextContent('Deleted');
		await fireEvent.click(action('Restore page'));
		expect(last).not.toHaveTextContent('Deleted');
		await fireEvent.click(action('Undo'));
		expect(last).toHaveTextContent('Deleted');
		await fireEvent.click(action('Redo'));
		expect(last).not.toHaveTextContent('Deleted');
		await fireEvent.click(action('Undo'));
		await fireEvent.keyDown(last, { key: 'ArrowDown', shiftKey: true });
		expect(action('Redo')).toBeDisabled();
		expect(railButtons()[3]).toBe(last);
		expect(last).toHaveAttribute('aria-current', 'page');
		expect(last).toHaveTextContent('Deleted');
	});

	it('ignores moves outside the rail, browser shortcuts and composing keystrokes', async () => {
		const onCommand = vi.fn();
		const onSelect = vi.fn();
		render(PdfSetPageRail, {
			pages: [{ id: 'p', sourceIndex: 0, rotationDeg: 0, deleted: false }],
			selectedId: 'p', onSelect, onCommand
		});
		const [button] = railButtons();
		for (const key of ['ArrowUp', 'ArrowDown']) {
			await fireEvent.keyDown(button, { key, shiftKey: true });
			await fireEvent.keyDown(button, { key });
		}
		await fireEvent.keyDown(button, { key: 'r', ctrlKey: true });
		await fireEvent.keyDown(button, { key: 'R', metaKey: true });
		await fireEvent.keyDown(button, { key: 'Delete', isComposing: true });
		expect(onCommand).not.toHaveBeenCalled();
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('keeps selection and redo when a second toolbar event arrives before the DOM updates', async () => {
		openShell();
		const [first, second] = railButtons();
		await fireEvent.click(action('Move later'));
		expect(railButtons()[1]).toBe(first);
		const earlier = action('Move earlier');
		expect(earlier).toBeEnabled();
		// Undo returns the selected page to the first position in the same turn.
		action('Undo').click();
		earlier.click();
		await tick();
		expect(railButtons()[0]).toBe(first);
		expect(railButtons()[1]).toBe(second);
		expect(first).toHaveAttribute('aria-current', 'page');
		expect(action('Move earlier')).toBeDisabled();
		expect(action('Undo')).toBeDisabled();
		expect(action('Redo')).toBeEnabled();
		await fireEvent.click(action('Redo'));
		expect(railButtons()[1]).toBe(first);
		expect(first).toHaveAttribute('aria-current', 'page');
		await fireEvent.keyDown(first, { key: 'r' });
		expect(first).toHaveTextContent('90°');
		expect(second).toHaveAccessibleName(/Source page 2\s+0°/);
	});

	it('does not delete a page through a stale Restore button after same-turn Undo', async () => {
		openShell();
		const [first] = railButtons();
		await fireEvent.click(action('Delete page'));
		const restore = action('Restore page');
		action('Undo').click();
		restore.click();
		await tick();
		expect(first).not.toHaveTextContent('Deleted');
		expect(action('Undo')).toBeDisabled();
		expect(action('Redo')).toBeEnabled();
		await fireEvent.click(action('Redo'));
		expect(first).toHaveTextContent('Deleted');
		await fireEvent.click(action('Restore page'));
		expect(first).not.toHaveTextContent('Deleted');
	});

	it('leaves IME and canceled arrow keys out of thumbnail selection and history', async () => {
		openShell();
		const [first, second, third] = railButtons();
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		expect(second).toHaveFocus();

		expect(await fireEvent.keyDown(second, { key: 'ArrowRight', isComposing: false, keyCode: 229 })).toBe(true);
		const canceled = new KeyboardEvent('keydown', {
			key: 'ArrowUp', shiftKey: true, bubbles: true, cancelable: true
		});
		canceled.preventDefault();
		await fireEvent(second, canceled);
		expect(action('Undo')).toBeDisabled();
		expect(railButtons()[1]).toBe(second);
		expect(second).toHaveFocus();
		expect(second).toHaveAttribute('aria-current', 'page');

		await fireEvent.keyDown(second, { key: 'ArrowRight' });
		expect(third).toHaveFocus();
		expect(third).toHaveAttribute('aria-current', 'page');
	});

	it('updates localized labels in place without losing the selected page', async () => {
		openShell();
		const second = railButtons()[1];
		await fireEvent.click(second);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('toolbar', { name: '页面操作' })).toBeVisible();
		expect(second).toHaveAttribute('aria-current', 'page');
		expect(screen.getByRole('status')).toHaveTextContent('未验证');
		setLocale('de');
		await tick();
		expect(screen.getByRole('toolbar', { name: 'Seitenaktionen' })).toBeVisible();
		expect(second).toHaveAccessibleName(/Originalseite 2/);
	});

	it('hides the shell until the matching member has a grant and after revocation', async () => {
		user.set({ email, isAdmin: false, hasMailbox: true });
		render(PdfSetPage);
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(goto).not.toHaveBeenCalled();
		jmapSession.set({ ...session(true), username: 'other@example.test' });
		await tick();
		expect(screen.queryByRole('toolbar')).toBeNull();
		jmapSession.set({ ...session(true), isGuest: true });
		await tick();
		expect(screen.queryByRole('toolbar')).toBeNull();
		jmapSession.set(session(true));
		sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('toolbar')).toBeVisible();
		jmapSession.set(session(false));
		await tick();
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(goto).toHaveBeenCalledWith('/apps', { replaceState: true });
	});

	it('cannot turn an overlay into a verified badge even with zero counts', async () => {
		const audit = { passed: true, recoverableTextCount: 0, fauxRedactionCount: 0 };
		const { rerender } = render(PdfSetToolbar, {
			history: createHistory([]), index: 0, onCommand: vi.fn(),
			evidence: { method: 'true_burn' }
		});
		const badge = screen.getByRole('status');
		expect(badge).toHaveTextContent('Removal pending verification');
		expect(action('Delete page')).toBeDisabled();
		await rerender({ evidence: { method: 'true_burn', audit } });
		expect(badge).toHaveTextContent('Verified · No recoverable text');
		await rerender({ evidence: { method: 'overlay', audit } });
		expect(badge).toHaveTextContent('Rejected');
		expect(badge).not.toHaveTextContent('Verified');
		expect(badge).toHaveAttribute('data-redaction-status', 'rejected_faux_overlay');
	});
});
