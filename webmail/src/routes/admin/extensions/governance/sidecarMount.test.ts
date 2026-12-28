import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import Page from './+page.svelte';
import { copy } from './copy';

afterEach(cleanup);

describe('governance sidecar controls', () => {
	it.each([
		['absent', {}],
		['false', { sidecarControlEnabled: false }],
		['a truthy string', { sidecarControlEnabled: 'true' as unknown as boolean }],
	] as const)('preserves governance alone when the flag is %s', (_, props) => {
		render(Page, props);
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.denied);
		expect(screen.getByRole('button', { name: copy.en.approve })).toBeEnabled();
		expect(screen.queryByRole('region', { name: 'Server sidecars' })).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
	});

	it('mounts a read-only panel on explicit opt-in and removes it when disabled', async () => {
		const { rerender } = render(Page, { sidecarControlEnabled: true });
		const panel = within(screen.getByRole('region', { name: 'Server sidecars' }));
		expect(panel.getByRole('switch', { name: 'Enable pdfcraft' })).toBeDisabled();
		const approve = screen.getByRole('button', { name: copy.en.approve });

		await rerender({ sidecarControlEnabled: false });
		expect(screen.queryByRole('region', { name: 'Server sidecars' })).toBeNull();
		expect(screen.getByRole('button', { name: copy.en.approve })).toBe(approve);
	});
});
