import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { defaultSidecarPolicy, type SidecarAdminEntry, type SidecarAppId } from '$lib/admin/sidecarPolicy';
import { setLocale } from '$lib/i18n';
import SidecarControlPanel from './SidecarControlPanel.svelte';
import { proposeSidecarToggle, sidecarControlModel, type SidecarAccess } from './sidecarControlModel';

const access = { adminProof: true, csrfToken: 'presence-marker' };
const catalog = defaultSidecarPolicy().entries;

function approved(appId: SidecarAppId): SidecarAdminEntry {
	const entry = catalog.find((app) => app.appId === appId);
	if (!entry) throw new Error('Unknown test app');
	return {
		...entry,
		pin: { appId, upstreamCommitSha: 'a'.repeat(40), sourceArchiveSha256: 'b'.repeat(64) },
		forbiddenDependencies: false,
		qualification: 'Approved',
	};
}

const pdf = approved('pdfcraft');
const snapshot = { entries: [pdf] };

function control(appId: SidecarAppId) {
	return screen.getByRole('switch', { name: `Enable ${appId}` });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('sidecarControlModel', () => {
	it('keeps the registered tiers in catalog order with every switch off', () => {
		const { rows } = sidecarControlModel();
		expect(rows.map((row) => row.appId)).toEqual([
			'pdfcraft', 'wordcraft', 'gridcraft', 'deckcraft',
			'photocraft', 'filmcraft', 'lightcraft', 'vectorcraft', 'effectcraft',
			'cadcraft', 'figcraft', 'designcraft', 'soundcraft', 'texturecraft',
			'anicraft', 'materialcraft', 'loopcraft', 'stencilcraft', 'fontcraft', 'boxcraft',
		]);
		expect(rows.map((row) => row.tier)).toEqual([
			...Array(4).fill('CoreOfficeEngine'),
			...Array(15).fill('ThirdPartySidecar'),
			'OperatorDesktopOnly',
		]);
		expect(rows.every((row) => row.disabled && !row.enabled)).toBe(true);
	});

	it('allows exactly the 19 server apps with approved pins, without enabling any automatically', () => {
		const releases = { entries: catalog.map(({ appId }) => approved(appId)).reverse() };
		const { rows } = sidecarControlModel(releases, access);
		expect(rows.filter((row) => row.disabled).map((row) => row.appId)).toEqual(['boxcraft']);
		for (const row of rows) {
			expect(row.enabled).toBe(false);
			const proposal = proposeSidecarToggle(releases, access, row.appId, true);
			if (row.appId === 'boxcraft') expect(proposal).toBeNull();
			else expect(proposal).toEqual({ appId: row.appId, enabled: true, pin: approved(row.appId).pin });
		}
	});

	it.each([
		'MIT', 'Apache-2.0', 'Apache-2.0 OR MIT', 'MIT OR Apache-2.0 ', 'MIT AND Apache-2.0',
		'AGPL-3.0-only', 'MIT OR AGPL-3.0-only', 'GPL-3.0-only', 'L' + 'GPL-2.1-only', 'BSD-3-Clause', '',
	])('rejects a substituted app license %j even with host approval', (license) => {
		const changed = { entries: [{ ...pdf, license, enabled: true }] };
		expect(sidecarControlModel(changed, access).rows[0]).toMatchObject({
			enabled: false, disabled: true, verdict: 'BlockedLicense',
		});
		expect(proposeSidecarToggle(changed, access, pdf.appId, true)).toBeNull();
	});

	it.each(['tokencraft', 'othercraft', 'artcraft', '__proto__', 'constructor'])(
		'rejects an unregistered %s even with canonical license and matching pin',
		(id) => {
			const appId = id as SidecarAppId;
			const entry = { ...pdf, appId, repoName: `storytold/${appId}`, pin: pdf.pin && { ...pdf.pin, appId } };
			const altered = { entries: [entry] };
			const { rows } = sidecarControlModel(altered, access);
			expect(rows).toHaveLength(20);
			expect(rows.some((row) => row.appId === appId)).toBe(false);
			expect(proposeSidecarToggle(altered, access, appId, true)).toBeNull();
		},
	);

	it('blocks conflicting entries, missing evidence and substituted release metadata', () => {
		const changes: Partial<SidecarAdminEntry>[] = [
			{ repoName: 'other/pdfcraft' }, { tier: 'ThirdPartySidecar' }, { serverEligible: false },
			{ forbiddenDependencies: true }, { forbiddenDependencies: null },
			{ qualification: 'BlockedUnqualified' }, { qualification: 'BlockedLicense' },
			{ qualification: 'BlockedCloudDep' }, { qualification: 'BlockedMissingPin' },
			{ pin: null }, { pin: approved('wordcraft').pin },
			{ pin: pdf.pin && { ...pdf.pin, upstreamCommitSha: 'A'.repeat(40) } },
			{ pin: pdf.pin && { ...pdf.pin, sourceArchiveSha256: 'b'.repeat(63) } },
		];
		for (const change of changes) {
			const invalid = { ...pdf, ...change, enabled: true };
			for (const entries of [[invalid], [pdf, invalid], [invalid, pdf]]) {
				expect(sidecarControlModel({ entries }, access).rows[0]).toMatchObject({
					enabled: false, disabled: true,
				});
				expect(proposeSidecarToggle({ entries }, access, pdf.appId, true)).toBeNull();
			}
		}
	});

	it('requires explicit admin proof and a nonblank token for either direction', () => {
		for (const proof of [
			{}, { csrfToken: access.csrfToken }, { ...access, adminProof: false },
			{ ...access, adminProof: 'true' }, { adminProof: true },
			...['', ' \t\n', null, true, 1].map((csrfToken) => ({ adminProof: true, csrfToken })),
		]) {
			const invalid = proof as SidecarAccess;
			expect(sidecarControlModel(snapshot, invalid).rows[0].disabled).toBe(true);
			for (const enabled of [true, false]) {
				expect(proposeSidecarToggle(snapshot, invalid, pdf.appId, enabled)).toBeNull();
			}
		}
	});

	it('rejects malformed states and missing candidates at dispatch', () => {
		const malformed = 'false' as unknown as boolean;
		const invalid = { entries: [{ ...pdf, enabled: malformed }] };
		expect(sidecarControlModel(invalid, access).rows[0].disabled).toBe(true);
		expect(proposeSidecarToggle(invalid, access, pdf.appId, true)).toBeNull();
		expect(proposeSidecarToggle(snapshot, access, pdf.appId, malformed)).toBeNull();
		expect(proposeSidecarToggle(snapshot, access, 'wordcraft', true)).toBeNull();
	});
});

describe('SidecarControlPanel', () => {
	it('shows the license and explains all 20 default blocks, even with admin access', () => {
		render(SidecarControlPanel, access);
		expect(screen.getByRole('region', { name: 'Server sidecars' })).toBeInTheDocument();
		expect(screen.getByText('MIT OR Apache-2.0')).toBeInTheDocument();
		const switches = screen.getAllByRole('switch');
		expect(switches).toHaveLength(20);
		for (const item of switches) {
			expect(item).toBeDisabled();
			expect(item).not.toBeChecked();
			expect(item).toHaveAccessibleDescription();
		}
		expect(control('boxcraft')).toHaveAccessibleDescription(/cannot run on the server/);
	});

	it('keeps boxcraft visibly blocked even if a host tries to promote it', async () => {
		const onToggle = vi.fn();
		const promoted: SidecarAdminEntry = {
			...approved('boxcraft'), tier: 'ThirdPartySidecar', serverEligible: true, enabled: true,
		};
		const forged = { entries: [promoted] };
		render(SidecarControlPanel, { ...access, snapshot: forged, onToggle });
		const item = control('boxcraft');
		expect(item).toBeDisabled();
		expect(item).not.toBeChecked();
		expect(item).toHaveAccessibleDescription(/Desktop only/);
		await fireEvent.click(item);
		expect(onToggle).not.toHaveBeenCalled();
		expect(proposeSidecarToggle(forged, access, 'boxcraft', true)).toBeNull();
	});

	it('explains each missing session requirement and never forwards a blocked click', async () => {
		const onToggle = vi.fn();
		const { rerender } = render(SidecarControlPanel, { snapshot, onToggle });
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/administrator access/);
		await fireEvent.click(control('pdfcraft'));
		await rerender({ snapshot, onToggle, adminProof: true, csrfToken: ' ' });
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/CSRF token/);
		await fireEvent.click(control('pdfcraft'));
		expect(onToggle).not.toHaveBeenCalled();
	});

	it('previews both directions without leaking access data or modifying the snapshot', async () => {
		const onToggle = vi.fn();
		const { container } = render(SidecarControlPanel, { ...access, snapshot, onToggle });
		const item = control('pdfcraft');
		expect(item).toBeEnabled();
		expect(item).toHaveAccessibleDescription(/Commit a{12}/);
		expect(item).not.toBeChecked();
		expect(onToggle).not.toHaveBeenCalled();
		await fireEvent.click(item);
		expect(item).toBeChecked();
		expect(item).toHaveAttribute('aria-checked', 'true');
		expect(control('wordcraft')).not.toBeChecked();
		expect(snapshot.entries[0].enabled).toBe(false);
		await fireEvent.click(item);
		expect(item).not.toBeChecked();
		expect(onToggle.mock.calls).toEqual([
			[{ appId: 'pdfcraft', pin: pdf.pin, enabled: true }],
			[{ appId: 'pdfcraft', pin: pdf.pin, enabled: false }],
		]);
		expect(container.innerHTML).not.toContain(access.csrfToken);
	});

	it('restores the assessed state when the CSRF token expires', async () => {
		const onToggle = vi.fn();
		const current = { entries: [{ ...pdf, enabled: true }] };
		const props = { ...access, snapshot: current, onToggle };
		const { rerender } = render(SidecarControlPanel, props);
		expect(control('pdfcraft')).toBeChecked();
		await fireEvent.click(control('pdfcraft'));
		expect(control('pdfcraft')).not.toBeChecked();
		await rerender({ ...props, csrfToken: null });
		expect(control('pdfcraft')).toBeChecked();
		expect(control('pdfcraft')).toBeDisabled();
		expect(onToggle).toHaveBeenCalledTimes(1);
	});

	it('hides the assessed verdict, commit and enabled state when admin proof is revoked', async () => {
		const props = { ...access, snapshot: { entries: [{ ...pdf, enabled: true }] } };
		const { rerender } = render(SidecarControlPanel, props);
		expect(control('pdfcraft')).toBeChecked();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/Approved.*Commit a{12}/);

		await rerender({ ...props, adminProof: false });
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).not.toBeChecked();
		expect(control('pdfcraft')).toHaveAccessibleDescription(/Release approval required/);
		expect(screen.queryByText(/Approved/)).not.toBeInTheDocument();
		expect(screen.queryByText(/a{12}/)).not.toBeInTheDocument();
	});

	it('retires previews on revocation and reassessment, and localizes the new block', async () => {
		const onToggle = vi.fn();
		const props = { ...access, snapshot, onToggle };
		const { rerender } = render(SidecarControlPanel, props);
		await fireEvent.click(control('pdfcraft'));
		expect(control('pdfcraft')).toBeChecked();
		await rerender({ ...props, adminProof: false });
		expect(control('pdfcraft')).toBeDisabled();
		expect(control('pdfcraft')).not.toBeChecked();
		await rerender({ ...props, adminProof: true });
		await fireEvent.click(control('pdfcraft'));
		const rejected = { ...pdf, enabled: true, license: 'AGPL-3.0-only' };
		await rerender({ ...access, onToggle, snapshot: { entries: [rejected] } });
		const item = control('pdfcraft');
		expect(item).not.toBeChecked();
		expect(item).toBeDisabled();
		expect(item).toHaveAccessibleDescription('License rejected');
		setLocale('zh');
		await tick();
		expect(item).toHaveAccessibleDescription('许可证不符合要求');
		setLocale('de');
		await tick();
		expect(item).toHaveAccessibleName('Aktivieren pdfcraft');
		expect(onToggle).toHaveBeenCalledTimes(2);
	});
});
