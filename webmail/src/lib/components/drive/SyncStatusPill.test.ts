import { expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';
import SyncStatusPill from './SyncStatusPill.svelte';

const bridge = vi.hoisted(() => ({
	available: true,
	status: { paused: false, perSpace: [] as { state: string }[] },
	startPolling: vi.fn(),
	stopPolling: vi.fn(),
}));
vi.mock('$lib/drive/mirrorBridge.svelte', () => ({ mirrorBridge: bridge }));

it.each([false, true])('reports a policy block even when another space is syncing (%s)', syncing => {
	bridge.status.perSpace = [{ state: 'policy-blocked' }];
	if (syncing) bridge.status.perSpace.push({ state: 'syncing' });
	render(SyncStatusPill, { onclick: vi.fn() });
	expect(screen.getByRole('button', { name: t('drive.sync.pill.label') }))
		.toHaveTextContent(t('drive.sync.status.policyBlocked'));
});
