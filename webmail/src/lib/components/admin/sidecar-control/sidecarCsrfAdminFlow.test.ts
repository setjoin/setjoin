import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import {
	defaultSidecarPolicy,
	type SidecarAdminEntry,
	type SidecarAdminSnapshot,
	type SidecarAppId,
} from '$lib/admin/sidecarPolicy';
import SidecarControlPanel from './SidecarControlPanel.svelte';
import {
	proposeSidecarToggle,
	sidecarControlModel,
	type SidecarAccess,
	type SidecarProposal,
} from './sidecarControlModel';

const catalog = defaultSidecarPolicy().entries;
const access = { adminProof: true, csrfToken: 'presence-marker' };
const renewed = { ...access, csrfToken: 'renewed-marker' };

function release(appId: SidecarAppId, hexByte: string, enabled: boolean) {
	const entry = catalog.find((app) => app.appId === appId);
	if (!entry) throw new Error(`Missing catalog entry for ${appId}`);
	return {
		...entry,
		pin: { appId, upstreamCommitSha: hexByte.repeat(20), sourceArchiveSha256: hexByte.repeat(32) },
		qualification: 'Approved',
		forbiddenDependencies: false,
		enabled,
	} satisfies SidecarAdminEntry;
}

function control(appId: SidecarAppId) {
	return screen.getByRole('switch', { name: `Enable ${appId}` });
}

function expectRefusal(snapshot: SidecarAdminSnapshot, session: SidecarAccess, appId: SidecarAppId) {
	expect(proposeSidecarToggle(snapshot, session, appId, true)).toBeNull();
	expect(proposeSidecarToggle(snapshot, session, appId, false)).toBeNull();
}

afterEach(cleanup);

describe('#1536 sidecar administrator and CSRF lifecycle', () => {
	it('retires all 19 server previews on CSRF rotation and refuses boxcraft throughout', async () => {
		const releases = catalog.map(({ appId }, index) =>
			release(appId, index.toString(16).padStart(2, '0'), index % 2 === 0));
		const snapshot: SidecarAdminSnapshot = {
			entries: releases.map((entry): SidecarAdminEntry => entry.appId === 'boxcraft'
				? { ...entry, tier: 'ThirdPartySidecar', serverEligible: true, enabled: true }
				: entry).reverse(),
		};
		const onToggle = vi.fn<(proposal: SidecarProposal) => void>();
		const { rerender, container } = render(SidecarControlPanel, { ...access, onToggle });
		const defaults = screen.getAllByRole('switch');
		expect(defaults).toHaveLength(20);
		for (const item of defaults) {
			expect(item).toBeDisabled();
			expect(item).not.toBeChecked();
		}

		await rerender({ ...access, snapshot, onToggle });
		expect(screen.getByRole('status').textContent).toBe('');
		expect(container.innerHTML).not.toContain(access.csrfToken);
		const groups = screen.getAllByRole('list');
		expect(groups.map((group) => within(group).getAllByRole('switch').length)).toEqual([4, 15, 1]);
		const switches = screen.getAllByRole('switch');
		expect(switches).toHaveLength(20);
		const expected: SidecarProposal[] = [];
		for (const [index, { appId, pin, enabled }] of releases.entries()) {
			const item = switches[index];
			expect(item).toHaveAccessibleName(`Enable ${appId}`);
			if (appId === 'boxcraft') {
				expect(item).toHaveAccessibleDescription(/Desktop only/);
				expect(item).toBeDisabled();
				expect(item).not.toBeChecked();
				expect(container.innerHTML).not.toContain(pin.upstreamCommitSha.slice(0, 12));
				expectRefusal(snapshot, access, appId);
				await fireEvent.click(item);
				continue;
			}
			expect(item).toBeEnabled();
			expect(item).toHaveAttribute('aria-checked', String(enabled));
			await fireEvent.click(item);
			expected.push({ appId, enabled: !enabled, pin });
		}
		expect(expected).toHaveLength(19);
		expect(onToggle.mock.calls).toStrictEqual(expected.map((proposal) => [proposal]));
		for (const [index, { appId, enabled }] of releases.entries()) {
			expect(switches[index]).toHaveAttribute('aria-checked', String(appId !== 'boxcraft' && !enabled));
		}

		await rerender({ ...renewed, snapshot, onToggle });
		const restored = screen.getAllByRole('switch');
		for (const [index, { appId, enabled }] of releases.entries()) {
			expect(restored[index]).toHaveAttribute('aria-checked', String(enabled && appId !== 'boxcraft'));
			if (appId !== 'boxcraft') expect(restored[index]).toBeEnabled();
		}
		expect(control('boxcraft')).toBeDisabled();
		expectRefusal(snapshot, renewed, 'boxcraft');
		expect(container.innerHTML).not.toContain(renewed.csrfToken);
		expect(onToggle).toHaveBeenCalledTimes(19);
	});

	it('requires fresh proof after revocation and proposes only the latest assessed pin', async () => {
		const pdf = release('pdfcraft', 'aa', true);
		const photo = release('photocraft', 'bb', false);
		const snapshot = { entries: [pdf, photo] };
		const onToggle = vi.fn<(proposal: SidecarProposal) => void>();
		const props = { snapshot, onToggle };
		const tokenOnly = { csrfToken: access.csrfToken };
		const { rerender, container } = render(SidecarControlPanel, { ...props, ...tokenOnly });
		expect(screen.getByRole('status')).toHaveTextContent(/administrator access/);
		expect(sidecarControlModel(snapshot, tokenOnly)).toStrictEqual(sidecarControlModel());
		expect(container.innerHTML).not.toMatch(/Approved|Commit|a{12}|b{12}/);
		expectRefusal(snapshot, tokenOnly, 'pdfcraft');
		await fireEvent.click(control('pdfcraft'));
		expect(onToggle).not.toHaveBeenCalled();

		await rerender({ ...props, ...access });
		await fireEvent.click(control('pdfcraft'));
		await fireEvent.click(control('photocraft'));
		expect(control('pdfcraft')).not.toBeChecked();
		expect(control('photocraft')).toBeChecked();

		for (const csrfToken of [undefined, null, '', ' \t\n']) {
			const expired = { adminProof: true, csrfToken };
			await rerender({ ...props, ...expired });
			expect(screen.getByRole('status')).toHaveTextContent(/CSRF token/);
			expect(control('pdfcraft')).toBeChecked();
			expect(control('photocraft')).not.toBeChecked();
			for (const { appId } of snapshot.entries) {
				expect(control(appId)).toBeDisabled();
				expect(control(appId)).toHaveAccessibleDescription(/Approved.*Commit.*CSRF token/);
				expectRefusal(snapshot, expired, appId);
				await fireEvent.click(control(appId));
			}
		}
		expect(onToggle).toHaveBeenCalledTimes(2);

		await rerender({ ...props, ...access });
		await fireEvent.click(control('photocraft'));
		expect(control('photocraft')).toBeChecked();
		const revoked = { ...access, adminProof: false };
		await rerender({ ...props, ...revoked });
		expect(screen.getByRole('status')).toHaveTextContent(/administrator access/);
		expect(container.innerHTML).not.toMatch(/Approved|Commit|a{12}|b{12}/);
		for (const item of screen.getAllByRole('switch')) {
			expect(item).not.toBeChecked();
			expect(item).toBeDisabled();
		}
		expectRefusal(snapshot, revoked, 'photocraft');
		await fireEvent.click(control('photocraft'));

		const replacement = release('photocraft', 'cc', false);
		const latest = { entries: [replacement, { ...pdf, forbiddenDependencies: true }] };
		const refreshed = { snapshot: latest, onToggle, csrfToken: renewed.csrfToken };
		await rerender({ ...refreshed, adminProof: false });
		expect(container.innerHTML).not.toMatch(/Approved|Forbidden dependency|Commit|c{12}/);
		expect(control('photocraft')).toBeDisabled();
		expectRefusal(latest, { ...renewed, adminProof: false }, 'photocraft');
		expect(onToggle).toHaveBeenCalledTimes(3);

		await rerender({ ...refreshed, adminProof: true });
		expect(control('pdfcraft')).toHaveAccessibleDescription('Forbidden dependency');
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).not.toBeChecked();
		expectRefusal(latest, renewed, 'pdfcraft');
		expect(control('photocraft')).toHaveAccessibleDescription(/Approved.*Commit c{12}/);
		expect(control('photocraft')).not.toBeChecked();
		await fireEvent.click(control('photocraft'));
		expect(onToggle.mock.calls).toStrictEqual([
			[{ appId: 'pdfcraft', enabled: false, pin: pdf.pin }],
			[{ appId: 'photocraft', enabled: true, pin: photo.pin }],
			[{ appId: 'photocraft', enabled: true, pin: photo.pin }],
			[{ appId: 'photocraft', enabled: true, pin: replacement.pin }],
		]);
		expect(pdf.enabled).toBe(true);
		expect(photo.enabled).toBe(false);
		expect(replacement.enabled).toBe(false);
	});
});
