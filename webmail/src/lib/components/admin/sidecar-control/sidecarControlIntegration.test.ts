import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import {
	defaultSidecarPolicy,
	type SidecarAdminEntry,
	type SidecarAdminSnapshot,
	type SidecarAppId,
} from '$lib/admin/sidecarPolicy';
import SidecarControlPanel from './SidecarControlPanel.svelte';
import { proposeSidecarToggle, sidecarControlModel, type SidecarAccess } from './sidecarControlModel';

const access = { adminProof: true, csrfToken: 'presence-marker' };

function assessed(appId: SidecarAppId, hex: string, enabled: boolean) {
	const entry = defaultSidecarPolicy().entries.find((app) => app.appId === appId);
	if (!entry) throw new Error(`Missing catalog entry for ${appId}`);
	return {
		...entry,
		pin: { appId, upstreamCommitSha: hex.repeat(40), sourceArchiveSha256: hex.repeat(64) },
		forbiddenDependencies: false,
		qualification: 'Approved',
		enabled,
	} satisfies SidecarAdminEntry;
}

function control(appId: SidecarAppId) {
	return screen.getByRole('switch', { name: `Enable ${appId}` });
}

function expectNoProposal(snapshot: SidecarAdminSnapshot, session: SidecarAccess, appId: SidecarAppId) {
	for (const enabled of [true, false]) {
		expect(proposeSidecarToggle(snapshot, session, appId, enabled)).toBeNull();
	}
}

function expectAllOff() {
	const controls = screen.getAllByRole('switch');
	expect(controls).toHaveLength(20);
	for (const item of controls) {
		expect(item).toBeDisabled();
		expect(item).not.toBeChecked();
		expect(item).toHaveAttribute('aria-checked', 'false');
	}
}

afterEach(cleanup);

describe('sidecar control lifecycle', () => {
	it('starts off, reveals assessments only to admins and waits for CSRF before proposing a change', async () => {
		const onToggle = vi.fn();
		const { rerender } = render(SidecarControlPanel, { onToggle });
		expectAllOff();
		expect(screen.getByRole('status')).toHaveTextContent(/administrator access/);

		const pdf = assessed('pdfcraft', 'a', true);
		const photo = assessed('photocraft', 'b', false);
		const snapshot = { entries: [photo, pdf] };
		const props = { snapshot, onToggle };
		await rerender(props);
		expectAllOff();
		expect(screen.queryByText(/Approved/)).not.toBeInTheDocument();

		await rerender({ ...props, adminProof: true });
		expect(screen.getByRole('status')).toHaveTextContent(/CSRF token/);
		expect(control('pdfcraft')).toBeChecked();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/Approved.*Commit a{12}.*CSRF token/);
		expect(control('photocraft')).not.toBeChecked();
		expect(control('photocraft')).toHaveAccessibleDescription(/Approved.*Commit b{12}.*CSRF token/);
		for (const app of snapshot.entries) {
			expect(control(app.appId)).toBeDisabled();
			await fireEvent.click(control(app.appId));
			expectNoProposal(snapshot, { adminProof: true }, app.appId);
		}
		expect(onToggle).not.toHaveBeenCalled();

		await rerender({ ...props, ...access });
		expect(screen.getByRole('status').textContent).toBe('');
		expect(control('wordcraft')).toBeDisabled();
		expect(control('pdfcraft')).toBeEnabled();
		expect(control('photocraft')).toBeEnabled();
		await fireEvent.click(control('pdfcraft'));
		await fireEvent.click(control('photocraft'));
		expect(control('pdfcraft')).not.toBeChecked();
		expect(control('photocraft')).toBeChecked();
		expect(onToggle.mock.calls).toStrictEqual([
			[{ appId: 'pdfcraft', enabled: false, pin: pdf.pin }],
			[{ appId: 'photocraft', enabled: true, pin: photo.pin }],
		]);
		expect(pdf.enabled).toBe(true);
		expect(photo.enabled).toBe(false);
	});

	it('keeps boxcraft desktop-only alongside an approved server app despite a promoted snapshot', async () => {
		const box: SidecarAdminEntry = {
			...assessed('boxcraft', 'c', true), tier: 'ThirdPartySidecar', serverEligible: true,
		};
		const photo = assessed('photocraft', 'd', false);
		const snapshot = { entries: [box, photo] };
		const onToggle = vi.fn();
		const { container } = render(SidecarControlPanel, { ...access, snapshot, onToggle });
		expect(control('boxcraft')).toHaveAccessibleDescription(/Desktop only/);
		expect(control('boxcraft')).toBeDisabled();
		expect(control('boxcraft')).not.toBeChecked();
		expect(container.innerHTML).not.toContain('c'.repeat(12));
		expectNoProposal(snapshot, access, 'boxcraft');
		await fireEvent.click(control('boxcraft'));
		await fireEvent.click(control('photocraft'));
		expect(onToggle.mock.calls).toStrictEqual([[{ appId: 'photocraft', enabled: true, pin: photo.pin }]]);
	});

	it.each(['BSD-3-Clause', 'MIT', 'AGPL-3.0-only', 'MIT OR AGPL-3.0-only'])(
		'withdraws a preview when the host substitutes %s and uses the new pin after reapproval',
		async (license) => {
			const photo = assessed('photocraft', 'a', false);
			const onToggle = vi.fn();
			const props = { ...access, onToggle };
			const { rerender, container } = render(SidecarControlPanel, { ...props, snapshot: { entries: [photo] } });
			await fireEvent.click(control('photocraft'));
			expect(control('photocraft')).toBeChecked();

			const rejected = { entries: [{ ...photo, license, enabled: true }] };
			await rerender({ ...props, snapshot: rejected });
			expect(control('photocraft')).toHaveAccessibleDescription('License rejected');
			expect(control('photocraft')).toBeDisabled();
			expect(control('photocraft')).not.toBeChecked();
			expect(container.innerHTML).not.toContain(photo.pin.upstreamCommitSha.slice(0, 12));
			await fireEvent.click(control('photocraft'));
			expectNoProposal(rejected, access, 'photocraft');
			expect(onToggle).toHaveBeenCalledTimes(1);

			const replacement = assessed('photocraft', 'b', false);
			await rerender({ ...props, snapshot: { entries: [replacement] } });
			expect(control('photocraft')).toHaveAccessibleDescription(/Approved.*Commit b{12}/);
			expect(control('photocraft')).not.toBeChecked();
			await fireEvent.click(control('photocraft'));
			expect(onToggle.mock.calls).toStrictEqual([
				[{ appId: 'photocraft', enabled: true, pin: photo.pin }],
				[{ appId: 'photocraft', enabled: true, pin: replacement.pin }],
			]);
		},
	);

	it.each([null, '', ' \t\n'])('drops a preview but retains the authorized read with CSRF %j', async (csrfToken) => {
		const snapshot = { entries: [assessed('pdfcraft', 'a', true)] };
		const onToggle = vi.fn();
		const props = { ...access, snapshot, onToggle };
		const { rerender } = render(SidecarControlPanel, props);
		await fireEvent.click(control('pdfcraft'));
		expect(control('pdfcraft')).not.toBeChecked();

		const expired = { ...access, csrfToken };
		await rerender({ ...props, ...expired });
		expect(control('pdfcraft')).toBeChecked();
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/Approved.*Commit a{12}.*CSRF token/);
		expectNoProposal(snapshot, expired, 'pdfcraft');
		await fireEvent.click(control('pdfcraft'));
		expect(onToggle).toHaveBeenCalledTimes(1);
	});

	it('clears assessed metadata and previews on revocation and reads only the latest snapshot on return', async () => {
		const pdf = assessed('pdfcraft', 'a', true);
		const photo = assessed('photocraft', 'b', false);
		const rejected = { ...assessed('filmcraft', 'c', true), license: 'AGPL-3.0-only' };
		const snapshot = { entries: [pdf, photo, rejected] };
		const onToggle = vi.fn();
		const props = { ...access, snapshot, onToggle };
		const { rerender, container } = render(SidecarControlPanel, props);
		expect(control('pdfcraft')).toBeChecked();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/Approved.*Commit a{12}/);
		expect(control('filmcraft')).toHaveAccessibleDescription('License rejected');
		await fireEvent.click(control('photocraft'));
		expect(control('photocraft')).toBeChecked();
		expect(control('photocraft')).toHaveAccessibleDescription(/Approved.*Commit b{12}/);

		const revoked = { ...access, adminProof: false };
		await rerender({ ...props, ...revoked });
		expectAllOff();
		expect(screen.getByRole('status')).toHaveTextContent(/administrator access/);
		expect(container.innerHTML).not.toMatch(/Approved|License rejected|Commit|a{12}|b{12}/);
		const model = sidecarControlModel(snapshot, revoked);
		expect(model).toStrictEqual(sidecarControlModel());
		for (const { appId } of snapshot.entries) {
			expect(control(appId)).toHaveAccessibleDescription(/Release approval required.*administrator access/);
			expectNoProposal(snapshot, revoked, appId);
			await fireEvent.click(control(appId));
		}

		const latest = { entries: [assessed('photocraft', 'd', false)] };
		await rerender({ ...revoked, snapshot: latest, onToggle });
		expectAllOff();
		expect(container.innerHTML).not.toContain('d'.repeat(12));
		await rerender({ ...access, snapshot: latest, onToggle });
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).not.toBeChecked();
		expect(control('photocraft')).toBeEnabled();
		expect(control('photocraft')).not.toBeChecked();
		expect(control('photocraft')).toHaveAccessibleDescription(/Approved.*Commit d{12}/);
		expect(onToggle.mock.calls).toStrictEqual([[{ appId: 'photocraft', enabled: true, pin: photo.pin }]]);
	});
});
