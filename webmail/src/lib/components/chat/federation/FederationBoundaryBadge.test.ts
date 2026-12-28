import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import FederationBoundaryBadge from './FederationBoundaryBadge.svelte';

const boundary = {
	channelId: 17, state: 'shared', externalDomains: ['North.test', 'west.test', 'north.test'],
	canSendMessage: true, canShareFile: false,
} as const;

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('FederationBoundaryBadge', () => {
	it('names the external audience and describes the keyboard-accessible action with the warning', async () => {
		const onRequest = vi.fn();
		const action = { kind: 'message', onRequest } as const;
		const { rerender } = render(FederationBoundaryBadge, { channelId: 17, boundary, action });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Shared channel');
		const list = within(status).getByRole('list', { name: 'External organizations' });
		expect(within(list).getAllByRole('listitem').map(item => item.textContent)).toEqual([
			'north.test', 'west.test',
		]);
		const button = screen.getByRole('button', { name: 'Send message' });
		expect(button).toHaveAccessibleDescription(/external organizations.*Check the audience/);
		expect(button).toHaveAttribute('type', 'button');
		expect(button.tabIndex).toBe(0);
		await fireEvent.click(button);
		expect(onRequest).toHaveBeenCalledExactlyOnceWith(17);
		await rerender({ action: { ...action, pending: true } });
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button);
		expect(onRequest).toHaveBeenCalledTimes(1);
	});

	it('keeps the warning when a file request is unavailable and never borrows message permission', async () => {
		const onRequest = vi.fn();
		render(FederationBoundaryBadge, {
			channelId: 17, boundary, action: { kind: 'file', onRequest },
		});
		const button = screen.getByRole('button', { name: 'Share file' });
		expect(button).toBeDisabled();
		expect(button).toHaveAccessibleDescription(/external organizations.*can’t share files/);
		await fireEvent.click(button);
		expect(onRequest).not.toHaveBeenCalled();
	});

	it('blocks before loading, restores focus on revocation and hides stale domains on navigation', async () => {
		const onRequest = vi.fn();
		const action = { kind: 'message', onRequest } as const;
		const { rerender } = render(FederationBoundaryBadge, { channelId: 17, action });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		expect(status).toHaveTextContent('Sharing blocked');
		expect(status).toHaveTextContent('may include external organizations');
		expect(button).toBeDisabled();
		await rerender({ boundary });
		expect(button).toBeEnabled();
		button.focus();
		await rerender({ boundary: { ...boundary, state: 'revoked' } });
		expect(screen.getByRole('group', { name: 'Channel audience' })).toHaveFocus();
		expect(status).toHaveTextContent('no longer has access');
		expect(status).not.toHaveTextContent('north.test');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		await rerender({ channelId: 18, boundary });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('can’t verify');
		expect(screen.queryByRole('list')).toBeNull();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onRequest).not.toHaveBeenCalled();
	});

	it('updates formal warnings in place and adds no tab stop in status-only mode', async () => {
		const { rerender } = render(FederationBoundaryBadge, { channelId: 17, boundary });
		const status = screen.getByRole('status');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('group').tabIndex).toBe(-1);
		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('外部组织的成员可以看到您');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Mitglieder externer Organisationen');
		expect(status).toHaveTextContent('Prüfen Sie');
		await rerender({ boundary: { ...boundary, state: 'internal', externalDomains: [] } });
		expect(status).toHaveTextContent(/^Nur intern$/);
		expect(screen.queryByRole('list')).toBeNull();
	});
});
