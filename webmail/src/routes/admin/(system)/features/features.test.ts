import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';

const IMAP_DESC_EN = 'Allow mail clients to read and synchronize messages using IMAP.';
const SPF_DESC_EN = 'Check whether a sending server is authorized by the sender domain.';
const SMTP_SUBMISSION_DESC_EN = 'Allow authenticated mail clients to submit outgoing messages.';
const IMAP_DESC_DE = 'E-Mail-Clients das Lesen und Synchronisieren von Nachrichten über IMAP erlauben.';
const IMAP_DESC_ZH = '允许邮件客户端使用 IMAP 读取和同步邮件。';

const api = vi.hoisted(() => ({
	list: vi.fn(),
	switches: vi.fn(),
	set: vi.fn(),
	getSodMode: vi.fn(),
	setSodMode: vi.fn(),
	deleteUnknown: vi.fn(),
	setMode: vi.fn()
}));

vi.mock('$lib/admin/client', () => ({
	adminFeatureList: api.list,
		adminFeatureDeleteUnknown: api.deleteUnknown,
	adminFeatureRegistryModeSet: api.setMode
}));

vi.mock('$lib/admin/roles', () => ({
	adminGetSodMode: api.getSodMode,
	adminSetSodMode: api.setSodMode
}));

vi.mock('$lib/admin/switches', () => ({
	adminSwitchList: api.switches,
	adminSwitchSet: api.set
}));

import Page from './+page.svelte';

type TestToggle = {
	category: 'protocol' | 'workload' | 'security_policy';
	impact: string;
	sidecars: { name: string; status: string }[];
	key: string;
	enabled: boolean;
	storedEnabled: boolean | null;
	defaultEnabled: boolean;
	classification: 'known' | 'unknown';
	registryMode: 'observe' | 'enforce';
	gatewayEffective: boolean;
	gatewaySource: 'environment' | 'database' | 'default';
	authserverEffective: null;
	authserverSource: 'not_reported';
	changeMode: 'live' | 'disconnect-live-clients' | '';
	disableBehavior: 'immediate' | 'stop-admission-drain-existing' | '';
	dependencies: string[];
	confirmationRequired: boolean;
	description: string;
};

function toggle(overrides: Partial<TestToggle> & Pick<TestToggle, 'key'>): TestToggle {
	const { key, ...rest } = overrides;
	return {
		key,
		category: 'security_policy',
		impact: '',
		sidecars: [],
		enabled: false,
		storedEnabled: false,
		defaultEnabled: false,
		classification: 'known',
		registryMode: 'observe',
		gatewayEffective: false,
		gatewaySource: 'database',
		authserverEffective: null,
		authserverSource: 'not_reported',
		changeMode: '',
		disableBehavior: '',
		dependencies: [],
		confirmationRequired: false,
		description: '',
		...rest
	};
}

const baseRows: TestToggle[] = [
	toggle({
		key: 'feature.imap',
		category: 'protocol',
		enabled: true,
		storedEnabled: true,
		defaultEnabled: true,
		gatewayEffective: true,
		changeMode: 'disconnect-live-clients',
		disableBehavior: 'immediate',
		description: 'IMAP listener'
	}),
	toggle({
		key: 'feature.spf',
		defaultEnabled: true,
		description: 'Sender policy checks'
	})
];

const unknown = toggle({
	key: 'legacy.custom_flag',
	enabled: true,
	storedEnabled: true,
	defaultEnabled: true,
	classification: 'unknown',
	gatewayEffective: true,
	description: 'Out-of-band row'
});

let rows: TestToggle[];

function configSession(authorized = true) {
	return {
		username: 'operator@example.test', apiUrl: '/jmap', downloadUrl: '/download',
		uploadUrl: '/upload', eventSourceUrl: '/events', state: 'fixture',
		accounts: { a1: { name: 'operator@example.test', isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['system'], permissions: authorized ? ['system.config'] : [] }
			}
		}
	};
}

function allowConfig(authorized = true) {
	// A verified refresh returns the discovery document, not a methodResponses envelope.
	const session = configSession(authorized);
	jmapSession.set(session);
	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
		if (String(input) !== '/.well-known/jmap') throw new Error('Unexpected fixture request');
		return Response.json(session);
	}));
}

async function renderConfigured() {
	const result = await renderAsUser(Page, {}, { isAdmin: true });
	allowConfig();
	await screen.findByText(IMAP_DESC_EN);
	return result;
}

async function fillAuditReason(value = 'approved test change') {
	await fireEvent.input(screen.getByLabelText('Audit reason'), { target: { value } });
}

async function openRemoval() {
	await fireEvent.click(screen.getByRole('button', { name: `Remove unknown setting ${unknown.key}` }));
	await waitFor(() => expect(screen.getByLabelText(`Type ${unknown.key} to confirm`)).toHaveFocus());
	await fireEvent.input(screen.getByLabelText(`Type ${unknown.key} to confirm`), {
		target: { value: unknown.key }
	});
	await fillAuditReason('remove stale test row');
}

function tabbableElements(): HTMLElement[] {
	return Array.from(document.querySelectorAll<HTMLElement>(
		'a[href], button, input, select, textarea, summary, [tabindex]'
	)).filter((element) => {
		if (element.matches(':disabled')) return false;
		if (element.getAttribute('aria-disabled') === 'true') return false;
		if (element.tabIndex < 0) return false;
		if (element.closest('[hidden], [aria-hidden="true"]')) return false;
		return true;
	});
}

describe('admin feature registry UI', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		clearToasts();
		mockSessionLoad();
		rows = baseRows.map((row) => ({ ...row }));
		api.switches.mockImplementation(async () => rows.filter(row => row.classification === 'known').map(row => ({ ...row })));
		api.list.mockImplementation(async () => rows.map((row) => ({ ...row })));
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === key ? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled } : row
			);
		});
		api.setSodMode.mockImplementation(async (enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === 'dengbao.sod_mode'
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
			return { enabled };
		});
		api.getSodMode.mockResolvedValue({ enabled: false, violations: [] });
		api.deleteUnknown.mockImplementation(async (key: string) => {
			rows = rows.filter((row) => row.key !== key);
		});
		api.setMode.mockImplementation(async (mode: 'observe' | 'enforce') => {
			rows = rows.map((row) => ({ ...row, registryMode: mode }));
			return { mode, registryDigest: 'a'.repeat(64) };
		});
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		setLocale('en');
	});

	it('shows capability impact and dependency readiness within the correct governance panels', async () => {
		rows.push(toggle({
			key: 'feature.meet', category: 'workload', description: 'Meetings',
			impact: 'Meeting rooms are available in Webmail.',
			sidecars: [{ name: 'LiveKit', status: 'unavailable' }, { name: 'Valkey', status: 'unknown' }]
		}));
		await renderConfigured();
		expect(within(screen.getByRole('region', { name: 'Protocols' })).getByText(IMAP_DESC_EN)).toBeVisible();
		expect(within(screen.getByRole('region', { name: 'Security Policies' })).getByText(SPF_DESC_EN)).toBeVisible();
		const workloadsRegion = screen.getByRole('region', { name: 'Workloads' });
		const jump = within(screen.getByRole('navigation', { name: 'Switch categories' })).getByRole('link', { name: 'Workloads' });
		expect(document.getElementById(jump.getAttribute('href')!.slice(1))).toBe(workloadsRegion.querySelector('h2'));
		const workloads = within(workloadsRegion);
		expect(workloads.getByText('Meeting rooms are available in Webmail.')).toBeVisible();
		expect(workloads.getByText('LiveKit · Unavailable')).toBeVisible();
		expect(workloads.getByText('Valkey · Unknown')).toBeVisible();
	});

	it('shows optional workload maturity independently of switch state', async () => {
		function checkWorkloads(officeEnabled: boolean) {
			const workloads = within(screen.getByRole('region', { name: 'Workloads' }));
			const office = workloads.getByRole('switch', { name: 'Office Editing', checked: officeEnabled });
			const meet = workloads.getByRole('switch', { name: 'Meet', checked: false });
			const drive = workloads.getByRole('switch', { name: 'Drive', checked: true });
			const officeRow = office.closest<HTMLElement>('.sj-feature-row')!;
			const meetRow = meet.closest<HTMLElement>('.sj-feature-row')!;
			const driveRow = drive.closest<HTMLElement>('.sj-feature-row')!;
			const officeTarget = 'Optional · Targeting Beta';
			const meetTarget = 'Optional · Targeting Beta or Experimental';
			expect(within(officeRow).getByText(officeTarget)).toBeVisible();
			expect(within(meetRow).getByText(meetTarget)).toBeVisible();
			expect(office).toHaveAccessibleDescription(officeTarget);
			expect(meet).toHaveAccessibleDescription(meetTarget);
			expect(driveRow).not.toHaveTextContent(/optional|beta|experimental/i);
			expect(within(officeRow).getByText('Collabora · Ready')).toBeVisible();
			expect(within(meetRow).getByText('LiveKit · Unavailable')).toBeVisible();
			return { office, officeRow, meetRow, driveRow };
		}

		for (const officeEnabled of [false, true]) {
			rows = [
				...baseRows,
				toggle({
					key: 'feature.office_editing', category: 'workload',
					enabled: officeEnabled, storedEnabled: officeEnabled, gatewayEffective: officeEnabled,
					sidecars: [{ name: 'Collabora', status: 'ready' }]
				}),
				toggle({
					key: 'feature.meet', category: 'workload',
					sidecars: [{ name: 'LiveKit', status: 'unavailable' }]
				}),
				toggle({
					key: 'feature.drive', category: 'workload',
					enabled: true, storedEnabled: true, gatewayEffective: true, defaultEnabled: true
				})
			];
			const { unmount } = await renderConfigured();
			const { office, officeRow, meetRow, driveRow } = checkWorkloads(officeEnabled);
			for (const row of [officeRow, meetRow, driveRow]) {
				await fireEvent.click(within(row).getByText('Technical details'));
				expect(within(row).getByText(row === driveRow ? 'Default intent: on' : 'Default intent: off')).toBeVisible();
			}

			office.focus();
			await fireEvent.click(office);
			const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
			await waitFor(() => expect(screen.getByRole('switch', { name: 'Office Editing' })).toHaveFocus());
			checkWorkloads(officeEnabled);
			expect(api.set).not.toHaveBeenCalled();
			await unmount();
		}
	});

	it('uses a reasoned dialog for listener shutdown and verifies reloaded state', async () => {
		await renderConfigured();
		await fireEvent.click(screen.getByRole('switch', { name: 'IMAP' }));

		const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		expect(within(dialog).getByText('Disabling this listener disconnects active clients.')).toBeInTheDocument();
		expect(api.set).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable IMAP' }));
		expect(within(dialog).getByText('Enter an audit reason.')).toHaveAttribute('id');

		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable IMAP' }));
		await waitFor(() => expect(api.set).toHaveBeenCalledWith('feature.imap', false, 'approved test change'));
		await waitFor(() => expect(screen.getByRole('switch', { name: 'IMAP' })).not.toBeChecked());
	});

	it('routes SoD changes through the dedicated conflict-checking endpoint', async () => {
		rows = [
			...baseRows.map((row) => ({ ...row })),
			toggle({ key: 'dengbao.sod_mode', description: 'Separation of duties' })
		];
		await renderConfigured();
		await fireEvent.click(screen.getByRole('switch', { name: 'Dengbao SoD Mode' }));
		await fillAuditReason('validate SoD assignments');
		await fireEvent.click(screen.getByRole('button', { name: 'Enable Dengbao SoD Mode' }));

		await waitFor(() => expect(api.setSodMode).toHaveBeenCalledWith(true, 'validate SoD assignments'));
		expect(api.set).not.toHaveBeenCalledWith('dengbao.sod_mode', true, expect.anything());
		await waitFor(() =>
			expect(screen.getByRole('switch', { name: 'Dengbao SoD Mode' })).toBeChecked()
		);
	});

	it('keeps the SoD dialog open and surfaces assignment conflicts', async () => {
		rows = [
			...baseRows.map((row) => ({ ...row })),
			toggle({ key: 'dengbao.sod_mode', description: 'Separation of duties' })
		];
		api.getSodMode.mockResolvedValueOnce({
			enabled: false,
			violations: Array.from({ length: 9 }, (_, index) => ({
				violationType: 'role_conflict',
				subject: `role-${index}`,
				detail: 'conflicting permissions'
			}))
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('switch', { name: 'Dengbao SoD Mode' }));
		await fillAuditReason('validate SoD assignments');
		await fireEvent.click(screen.getByRole('button', { name: 'Enable Dengbao SoD Mode' }));

		expect(await screen.findByRole('alert')).toHaveTextContent('Resolve 9 conflicts before enabling.');
		expect(api.setSodMode).not.toHaveBeenCalled();
		expect(screen.getByRole('dialog', { name: 'Change feature setting?' })).toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'Dengbao SoD Mode' })).not.toBeChecked();
	});

	it('renders dependency, drain, and security warnings from API metadata', async () => {
		rows = [
			...baseRows.map((row) => ({ ...row })),
			toggle({
				key: 'feature.meet',
				description: 'Meet'
			}),
			toggle({
				key: 'feature.meet_recording',
				dependencies: ['feature.meet'],
				confirmationRequired: true,
				description: 'Meet recording'
			}),
			toggle({
				key: 'feature.federation',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: false,
				disableBehavior: 'stop-admission-drain-existing',
				description: 'Cross-organization federation'
			})
		];
		await renderConfigured();

		await fireEvent.click(screen.getByRole('switch', { name: 'Meet Recording' }));
		let dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		expect(within(dialog).getByText('Enable required settings first: feature.meet.')).toBeInTheDocument();
		expect(within(dialog).getByText('This change affects the organization security posture and requires explicit confirmation.')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getByRole('switch', { name: 'Federation' }));
		dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		expect(within(dialog).getByText('Disabling stops new admissions; already accepted work continues draining.')).toBeInTheDocument();
	});

	it('surfaces unknown rows first, blocks enforce, and removes by exact key plus reason', async () => {
		rows = [...baseRows.map((row) => ({ ...row })), { ...unknown }];
		await renderConfigured();

		expect(screen.getByText('1 unrecognized setting needs review before registry enforcement.')).toBeInTheDocument();
		expect(screen.getByText('Unregistered (report only)')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Enforce registered settings' })).toBeDisabled();
		expect(screen.getAllByText(unknown.key)).toHaveLength(1);
		expect(screen.getByText('Out-of-band row')).toBeVisible();
		const renderedRows = Array.from(document.querySelectorAll('.sj-feature-row'));
		expect(renderedRows.length).toBeGreaterThan(1);
		expect(renderedRows[0]).toHaveClass('sj-feature-row--unknown');
		expect(within(renderedRows[0] as HTMLElement).getByText(unknown.key)).toBeInTheDocument();
		const imapRow = screen.getByText(IMAP_DESC_EN).closest('.sj-feature-row');
		expect(within(imapRow as HTMLElement).getByText('Technical key: feature.imap')).toBeInTheDocument();
		expect(within(imapRow as HTMLElement).queryByText('feature.imap', { exact: true })).not.toBeInTheDocument();

		await openRemoval();
		await fireEvent.click(screen.getByRole('button', { name: 'Remove setting' }));
		await waitFor(() => expect(api.deleteUnknown).toHaveBeenCalledWith(unknown.key, 'remove stale test row'));
		await waitFor(() => expect(screen.queryByText(unknown.key)).not.toBeInTheDocument());
	});

	it('renders an enforced unknown row as ignored without an ineffective switch', async () => {
		rows = [
			{ ...unknown, registryMode: 'enforce' },
			...baseRows.map((row) => ({ ...row, registryMode: 'enforce' as const }))
		];
		await renderConfigured();

		expect(screen.getByText('Ignored')).toBeInTheDocument();
		expect(screen.getByText('1 unrecognized setting is ignored and may be removed.')).toBeInTheDocument();
		expect(screen.queryByRole('switch', { name: /legacy\.custom_flag/ })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: `Remove unknown setting ${unknown.key}` })).toBeEnabled();
	});

	it('preserves removal inputs when the row remains after a successful response', async () => {
		rows = [{ ...unknown }, ...baseRows.map((row) => ({ ...row }))];
		api.deleteUnknown.mockResolvedValue(undefined);
		await renderConfigured();
		await openRemoval();
		await fireEvent.click(screen.getByRole('button', { name: 'Remove setting' }));

		await screen.findByText('The setting is still present. Review the error and try again.');
		expect(screen.getByLabelText(`Type ${unknown.key} to confirm`)).toHaveValue(unknown.key);
		expect(screen.getByLabelText('Audit reason')).toHaveValue('remove stale test row');
		expect(screen.getByRole('button', { name: 'Remove setting' })).toBeEnabled();
	});

	it('offers retry verification after a reload failure and then accepts absence', async () => {
		rows = [{ ...unknown }, ...baseRows.map((row) => ({ ...row }))];
		api.deleteUnknown.mockResolvedValue(undefined);
		await renderConfigured();
		await openRemoval();
		api.list.mockRejectedValueOnce(new Error('network interrupted'));
		await fireEvent.click(screen.getByRole('button', { name: 'Remove setting' }));

		await screen.findByText(`Could not verify whether ${unknown.key} was removed.`);
		expect(screen.getByLabelText('Audit reason')).toHaveValue('remove stale test row');
		rows = baseRows.map((row) => ({ ...row }));
		api.list.mockImplementation(async () => rows.map((row) => ({ ...row })));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry verification' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove unrecognized setting?' })).not.toBeInTheDocument());
	});

	it('treats an ambiguous delete error as success when reconciliation proves absence', async () => {
		rows = [{ ...unknown }, ...baseRows.map((row) => ({ ...row }))];
		api.deleteUnknown.mockImplementation(async (key: string) => {
			rows = rows.filter((row) => row.key !== key);
			throw new Error('response lost');
		});
		await renderConfigured();
		await openRemoval();
		await fireEvent.click(screen.getByRole('button', { name: 'Remove setting' }));

		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove unrecognized setting?' })).not.toBeInTheDocument());
		expect(screen.queryByText('response lost')).not.toBeInTheDocument();
	});

	it('moves focus to a live fallback control after removal deletes the originating button', async () => {
		rows = [{ ...unknown }, ...baseRows.map((row) => ({ ...row }))];
		await renderConfigured();
		await openRemoval();
		const removedButton = screen.getByRole('button', { name: `Remove unknown setting ${unknown.key}` });
		await fireEvent.click(screen.getByRole('button', { name: 'Remove setting' }));

		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Remove unrecognized setting?' })).not.toBeInTheDocument());
		await waitFor(() => {
			const active = document.activeElement;
			expect(active).not.toBe(document.body);
			expect(active).toBeInstanceOf(HTMLElement);
			expect((active as HTMLElement).isConnected).toBe(true);
			expect(active).not.toBe(removedButton);
			expect(removedButton.isConnected).toBe(false);
		});
		const active = document.activeElement as HTMLElement;
		expect(active.matches('button, input, [role="switch"]')).toBe(true);
		expect(active.closest('.sj-feature-actions, .sj-review-toolbar, .sj-presets, .sj-registry-mode')).not.toBeNull();
	});

	it('never claims a registry mode before the reloaded server response matches', async () => {
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enforce registered settings' }));
		await fillAuditReason();
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));

		await waitFor(() => expect(api.setMode).toHaveBeenCalledWith('enforce', 'approved test change'));
		await waitFor(() => expect(screen.getByText('Return to observe mode')).toBeInTheDocument());

		api.setMode.mockResolvedValueOnce({ mode: 'enforce', registryDigest: 'a'.repeat(64) });
		rows = rows.map((row) => ({ ...row, registryMode: 'observe' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Return to observe mode' }));
		await fillAuditReason('rollback test');
		// Requesting observe when the authoritative state is already observe is a
		// no-op at the server, but the dialog still verifies the returned list.
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Registry mode' })).not.toBeInTheDocument());
	});

	it('keeps the mode dialog open when reload contradicts the requested mode', async () => {
		api.setMode.mockResolvedValue({ mode: 'enforce', registryDigest: 'a'.repeat(64) });
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enforce registered settings' }));
		await fillAuditReason();
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));

		await screen.findByText('The reloaded server state does not match the requested registry mode.');
		expect(screen.getByRole('dialog', { name: 'Registry mode' })).toBeInTheDocument();
		expect(screen.getByText('Observe')).toBeInTheDocument();
	});

	it('withholds a success claim when the confirmed change loses read-back permissions', async () => {
		await renderConfigured();
		const refresh = vi.fn(async () => Response.json(configSession(false)));
		vi.stubGlobal('fetch', refresh);
		await fireEvent.click(screen.getByRole('switch', { name: 'IMAP' }));
		await fillAuditReason();
		await fireEvent.click(screen.getByRole('button', { name: 'Disable IMAP' }));
		const notice = await screen.findByText(/configuration permission is no longer available/i);
		expect(notice).not.toHaveTextContent(/no changes were applied/i);
		expect(api.set).toHaveBeenCalledOnce();
		expect(refresh).toHaveBeenCalledOnce();
		await fireEvent.click(screen.getByRole('button', { name: 'Disable IMAP' }));
		expect(api.set).toHaveBeenCalledOnce();
	});

	it('reports a partially applied preset and preserves the audit dialog', async () => {
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			if (key === 'feature.spf') throw new Error('spf rejected');
			rows = rows.map((row) => row.key === key ? { ...row, storedEnabled: enabled } : row);
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enterprise' }));
		await fillAuditReason();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply (1 on, 0 off)' }));

		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/partially applied.*feature\.spf/));
		expect(screen.getByRole('dialog', { name: 'Apply Enterprise preset?' })).toBeInTheDocument();
	});

	it('drops already-confirmed keys from the preset preview after a partial failure so retry never rewrites them', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				defaultEnabled: true
			})
		];
		let spfAttempts = 0;
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			if (key === 'feature.spf' && spfAttempts === 0) {
				spfAttempts += 1;
				throw new Error('spf rejected');
			}
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enterprise' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Enterprise preset?' });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (2 on, 0 off)' }));

		await waitFor(() =>
			expect(within(dialog).getByRole('alert')).toHaveTextContent(/partially applied.*feature\.spf/)
		);
		expect(api.set).toHaveBeenCalledTimes(2);
		expect(api.set).toHaveBeenCalledWith('feature.imap', true, 'approved test change');
		expect(api.set).toHaveBeenCalledWith('feature.spf', true, 'approved test change');
		expect(within(dialog).getByText('Actions: Enable SPF')).toBeVisible();
		expect(within(dialog).getByText('Will enable (1)')).toBeVisible();
		expect(within(dialog).getByText('Unchanged (1)')).toBeVisible();
		expect(within(dialog).getAllByText('IMAP')).toHaveLength(1);
		expect(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' })).toBeEnabled();

		api.set.mockClear();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' }));

		await waitFor(() => expect(api.set).toHaveBeenCalledWith('feature.spf', true, 'approved test change'));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.set).toHaveBeenCalledTimes(1);
		expect(api.set).not.toHaveBeenCalledWith('feature.imap', true, expect.anything());
	});

	it('keeps the preset dialog open and retains a failed key even when reload shows it applied', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				defaultEnabled: true
			})
		];
		let spfReject = true;
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
			if (key === 'feature.spf' && spfReject) throw new Error('response lost');
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enterprise' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Enterprise preset?' });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (2 on, 0 off)' }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/partially applied.*feature\.spf/);
		expect(within(dialog).getByText('Actions: Enable SPF')).toBeVisible();
		expect(within(dialog).getByText('Will enable (1)')).toBeVisible();
		expect(within(dialog).getByText('Unchanged (1)')).toBeVisible();
		expect(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' })).toBeEnabled();
		expect(toasts.some((toast) => toast.message === 'Preset Enterprise applied.')).toBe(false);

		spfReject = false;
		api.set.mockClear();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.set).toHaveBeenCalledTimes(1);
		expect(api.set).toHaveBeenCalledWith('feature.spf', true, 'approved test change');
	});

	it.each(['missing', 'unknown', 'unconfirmed-default'] as const)(
		'withholds preset success and keeps the failed key when reload reports %s',
		async (outcome) => {
			rows = baseRows.map((row) => ({ ...row }));
			api.set.mockImplementation(async () => {
				if (outcome === 'missing') rows = rows.filter((row) => row.key !== 'feature.spf');
				if (outcome === 'unknown') {
					rows = rows.map((row) =>
						row.key === 'feature.spf' ? { ...row, classification: 'unknown' as const } : row
					);
				}
				if (outcome === 'unconfirmed-default') {
					rows = rows.map((row) =>
						row.key === 'feature.spf'
							? {
								...row,
								enabled: true,
								storedEnabled: null,
								defaultEnabled: true,
								gatewayEffective: true
							}
							: row
					);
				}
				throw new Error('spf rejected');
			});
			await renderConfigured();
			await fireEvent.click(screen.getByRole('button', { name: 'Enterprise' }));
			const dialog = screen.getByRole('dialog', { name: 'Apply Enterprise preset?' });
			await fillAuditReason();
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' }));

			expect(await within(dialog).findByRole('alert')).toHaveTextContent(/partially applied.*feature\.spf/);
			expect(within(dialog).getByText('Actions: Enable SPF')).toBeVisible();
			expect(within(dialog).getByText('Will enable (1)')).toBeVisible();
			expect(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' })).toBeEnabled();
			expect(toasts.some((toast) => toast.message === 'Preset Enterprise applied.')).toBe(false);
		}
	);

	it('never pulls unrelated keys changed outside the reviewed preview into a partial retry', async () => {
		rows = baseRows.map((row) => ({ ...row }));
		api.set.mockImplementation(async () => {
			rows = [
				...rows,
				toggle({
					key: 'feature.dlp',
					description: 'Data loss prevention',
					storedEnabled: false,
					defaultEnabled: false
				})
			];
			throw new Error('spf rejected');
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Enterprise' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Enterprise preset?' });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/partially applied.*feature\.spf/);
		expect(within(dialog).getByText('Actions: Enable SPF')).toBeVisible();
		expect(within(dialog).getByText('Will enable (1)')).toBeVisible();
		expect(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' })).toBeEnabled();
		expect(within(dialog).queryByText('DLP')).not.toBeInTheDocument();
		expect(within(dialog).queryByText('feature.dlp')).not.toBeInTheDocument();

		api.set.mockImplementationOnce(async (key: string, enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (1 on, 0 off)' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.set).toHaveBeenCalledTimes(2);
		expect(api.set).toHaveBeenLastCalledWith('feature.spf', true, 'approved test change');
		expect(api.set.mock.calls.some(([key]) => key === 'feature.dlp')).toBe(false);
	});

	it('drops confirmed keys from a stale preset preview so retry submits only the mismatched key', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: false,
				gatewayEffective: true
			})
		];
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			if (key === 'feature.spf') return;
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Minimal' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Minimal preset?' });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (0 on, 2 off)' }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent(
			'The reloaded server state does not match the preset for: feature.spf.'
		);
		expect(within(dialog).getByText('Actions: Disable SPF')).toBeVisible();
		expect(within(dialog).getByText('Will disable (1)')).toBeVisible();
		expect(within(dialog).getByText('Unchanged (1)')).toBeVisible();
		expect(within(dialog).getByRole('button', { name: 'Apply (0 on, 1 off)' })).toBeEnabled();

		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: enabled, gatewayEffective: enabled }
					: row
			);
		});
		api.set.mockClear();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (0 on, 1 off)' }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.set).toHaveBeenCalledTimes(1);
		expect(api.set).toHaveBeenCalledWith('feature.spf', false, 'approved test change');
		expect(api.set).not.toHaveBeenCalledWith('feature.imap', false, expect.anything());
	});

	it('gives the clickable feature label a 44px minimum touch target', async () => {
		await renderConfigured();
		const visibleName = screen.getByText('IMAP');
		expect(visibleName.tagName).toBe('LABEL');
		expect(visibleName).toHaveClass('sj-feature-label');
		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), '+page.svelte'),
			'utf-8'
		);
		const labelRule = src.match(/\.sj-feature-label\s*\{([^}]*)\}/s)?.[1] ?? '';
		expect(labelRule).toMatch(/display:\s*inline-flex/);
		expect(labelRule).toMatch(/align-items:\s*center/);
		expect(labelRule).toMatch(/min-height:\s*var\(--touch-target-min\)/);
		const spacing = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), '../../../../lib/theme/spacing.css'),
			'utf-8'
		);
		const tokenValue = spacing.match(/--touch-target-min:\s*([^;]+);/)?.[1].trim() ?? '';
		const pxMatch = tokenValue.match(/^(\d+(?:\.\d+)?)px$/);
		const remMatch = tokenValue.match(/^(\d+(?:\.\d+)?)rem$/);
		const tokenPx = pxMatch
			? Number(pxMatch[1])
			: remMatch
				? Number(remMatch[1]) * 16
				: Number.NaN;
		expect(tokenPx, `--touch-target-min resolves from "${tokenValue}"`).toBeGreaterThanOrEqual(44);
	});

	it('shows load failures and keeps controls disabled without permission', async () => {
		api.list.mockRejectedValueOnce(new Error('feature backend unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('feature backend unavailable'));
		expect(screen.getByRole('button', { name: 'Minimal' })).toBeDisabled();
	});

	it('renders ListSkeleton while features list loads', async () => {
		api.list.mockReturnValueOnce(new Promise(() => {}));
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(screen.getByRole('status', { name: 'Loading features…' }).getAttribute('aria-busy')).toBe('true');
	});
	it('offers a retry after the initial feature read fails and restores the verified switch state', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: false,
				gatewaySource: 'environment'
			})
		];
		api.list.mockRejectedValueOnce(new Error('feature backend unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig();

		expect(await screen.findByRole('alert')).toHaveTextContent('feature backend unavailable');
		expect(screen.getByRole('button', { name: 'Enforce registered settings' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Minimal' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enterprise' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'FullSecurity' })).toBeDisabled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));

		const switchControl = await screen.findByRole('switch', { name: 'IMAP' });
		expect(switchControl).toBeChecked();
		expect(screen.getByText(/\(environment\)/)).toBeVisible();
		expect(screen.getByRole('button', { name: 'Enforce registered settings' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Minimal' })).toBeEnabled();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('uses stable localized feature names for switches and folds known keys into details', async () => {
		const acronymCases: [string, string][] = [
			['feature.ad_sync', 'AD Sync'],
			['feature.dnssec', 'DNSSEC'],
			['feature.saml', 'SAML'],
			['feature.oidc', 'OIDC'],
			['feature.mdm', 'MDM'],
			['feature.require_mfa', 'Require MFA'],
			['feature.windows_sso_unlock', 'Windows SSO Unlock'],
			['feature.smime_verify', 'S/MIME Verify'],
			['feature.spam_ml_detectors', 'Spam ML Detectors'],
			['feature.mta_sts', 'MTA-STS'],
			['feature.tls_rpt', 'TLS-RPT'],
			['feature.smtp_submission', 'SMTP Submission'],
			['approval.rbac', 'Approval RBAC'],
			['rbac.jit', 'RBAC JIT'],
			['feature.captcha', 'CAPTCHA'],
			['feature.oidc_op', 'OIDC OP']
		];
		rows = acronymCases.map(([key]) => toggle({ key, description: `${key} description` }));
		await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig();
		await screen.findByRole('switch', { name: 'AD Sync' });

		for (const [key, label] of acronymCases) {
			const switchControl = screen.getByRole('switch', { name: label });
			expect(switchControl).toBeInTheDocument();
			expect(screen.getByText(label)).toBeVisible();
			const row = switchControl.closest('.sj-feature-row') as HTMLElement;
			expect(within(row).getByText(`Technical key: ${key}`)).toBeInTheDocument();
			expect(within(row).queryByText(key, { exact: true })).not.toBeInTheDocument();
			expect(within(row).queryByText(new RegExp(key.replace('.', '\\.') + '\\)'))).not.toBeInTheDocument();
		}
		expect(screen.queryByRole('switch', { name: /feature\./ })).not.toBeInTheDocument();
	});

	it('presents stored, effective and unknown states separately with an explicit difference reason', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: false,
				gatewaySource: 'environment'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				storedEnabled: null,
				defaultEnabled: true,
				gatewayEffective: true,
				gatewaySource: 'default'
			})
		];
		await renderConfigured();

		expect(screen.getByText('Stored: on')).toBeVisible();
		expect(screen.getByText('Stored: default (on)')).toBeVisible();
		expect(screen.getByText('Saved intent unknown; default fallback is on.')).toBeVisible();
		expect(screen.getByText('Gateway override: off (environment)')).toBeVisible();
		expect(screen.getByText('Effective source: Environment override')).toBeVisible();
		expect(screen.getByText('Saved and effective differ')).toBeVisible();
		expect(screen.getByText('Saved intent and effective state differ because the gateway source is Environment override.')).toBeVisible();
	});

	it('searches by name or key, filters differences, and exposes technical details on demand', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				storedEnabled: false,
				defaultEnabled: true,
				gatewayEffective: true,
				gatewaySource: 'environment'
			}),
			toggle({
				key: 'feature.smtp_submission',
				category: 'protocol',
				description: 'SMTP submission listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			}),
			toggle({
				key: 'feature.mta_sts',
				category: 'protocol',
				description: 'Enforce transport security policy',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			})
		];
		await renderConfigured();
		const search = screen.getByLabelText('Search features by name or key');

		await fireEvent.input(search, { target: { value: 'SMTP' } });
		expect(screen.getByText(SMTP_SUBMISSION_DESC_EN)).toBeVisible();
		expect(screen.queryByText(IMAP_DESC_EN)).not.toBeInTheDocument();
		expect(screen.queryByText(SPF_DESC_EN)).not.toBeInTheDocument();

		// Display-name-only query: "MTA-STS" matches ONLY featureDisplayName('feature.mta_sts'),
		// NOT key ("feature.mta_sts"), baseLabel ("mta_sts"), or raw description.
		await fireEvent.input(search, { target: { value: 'MTA-STS' } });
		expect(screen.getByText('MTA-STS')).toBeVisible();
		expect(screen.queryByText(SMTP_SUBMISSION_DESC_EN)).not.toBeInTheDocument();
		expect(screen.queryByText(IMAP_DESC_EN)).not.toBeInTheDocument();
		expect(screen.queryByText(SPF_DESC_EN)).not.toBeInTheDocument();

		await fireEvent.input(search, { target: { value: 'feature.imap' } });
		expect(screen.getByText(IMAP_DESC_EN)).toBeVisible();
		expect(screen.queryByText(SMTP_SUBMISSION_DESC_EN)).not.toBeInTheDocument();

		await fireEvent.input(search, { target: { value: 'no-such-feature' } });
		expect(screen.getByText('No features match the current filters.')).toBeVisible();

		await fireEvent.input(search, { target: { value: '' } });
		await fireEvent.click(screen.getByRole('switch', { name: 'Only show saved/effective differences' }));
		expect(screen.getByText(SPF_DESC_EN)).toBeVisible();
		expect(screen.queryByText(IMAP_DESC_EN)).not.toBeInTheDocument();
		expect(screen.queryByText(SMTP_SUBMISSION_DESC_EN)).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('switch', { name: 'Only show saved/effective differences' }));
		const imapRow = screen.getByText(IMAP_DESC_EN).closest('.sj-feature-row') as HTMLElement;
		expect(within(imapRow).getByText('Technical details')).toBeInTheDocument();
		expect(within(imapRow).getByText('Technical key: feature.imap')).toBeInTheDocument();
		expect(within(imapRow).getByText('Default intent: on')).toBeInTheDocument();
		expect(within(imapRow).queryByText('feature.imap', { exact: true })).not.toBeInTheDocument();
	});

	it('filters search and saved/effective differences across a long multi-category registry', async () => {
		rows = [
			toggle({
				key: 'legacy.qa_alpha',
				classification: 'unknown',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true,
				description: 'Quokka legacy alpha'
			}),
			toggle({
				key: 'legacy.qa_beta',
				classification: 'unknown',
				description: 'Quokka legacy beta'
			}),
			toggle({
				key: 'legacy.qa_gamma',
				classification: 'unknown',
				description: 'Unrelated legacy gamma'
			}),
			toggle({
				key: 'feature.qa_protocol_1',
				category: 'protocol',
				description: 'Quokka protocol one'
			}),
			toggle({
				key: 'feature.qa_protocol_2',
				category: 'protocol',
				description: 'Protocol two'
			}),
			toggle({
				key: 'feature.qa_protocol_3',
				category: 'protocol',
				description: 'Protocol three'
			}),
			toggle({
				key: 'feature.qa_workload_1',
				category: 'workload',
				description: 'Quokka workload one'
			}),
			toggle({
				key: 'feature.qa_workload_2',
				category: 'workload',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: false,
				gatewaySource: 'environment',
				description: 'Workload two'
			}),
			toggle({
				key: 'feature.qa_workload_3',
				category: 'workload',
				description: 'Workload three'
			}),
			toggle({
				key: 'feature.qa_workload_4',
				category: 'workload',
				description: 'Workload four'
			}),
			toggle({
				key: 'feature.qa_security_1',
				description: 'Quokka security one'
			}),
			toggle({
				key: 'feature.qa_security_2',
				description: 'Security two',
				defaultEnabled: true,
				gatewayEffective: true,
				gatewaySource: 'environment'
			}),
			toggle({
				key: 'feature.qa_security_3',
				description: 'Security three'
			})
		];
		expect(rows).toHaveLength(13);
		await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig();
		const search = await screen.findByLabelText('Search features by name or key');
		expect(screen.getByRole('region', { name: 'Unrecognized settings' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Protocols' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Workloads' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Security Policies' })).toBeInTheDocument();
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(13);

		await fireEvent.input(search, { target: { value: 'QUOKKA' } });
		for (const match of [
			'Quokka legacy alpha',
			'Quokka legacy beta',
			'Quokka protocol one',
			'Quokka workload one',
			'Quokka security one'
		]) {
			expect(screen.getByText(match)).toBeVisible();
		}
		for (const hidden of [
			'Unrelated legacy gamma',
			'Protocol two',
			'Workload two',
			'Security two'
		]) {
			expect(screen.queryByText(hidden)).not.toBeInTheDocument();
		}
		expect(screen.getByRole('region', { name: 'Unrecognized settings' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Protocols' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Workloads' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Security Policies' })).toBeInTheDocument();
		const categories = screen.getByRole('navigation', { name: 'Switch categories' });
		expect(within(categories).getAllByRole('link')).toHaveLength(4);
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(5);

		await fireEvent.input(search, { target: { value: 'feature.qa_protocol_2' } });
		expect(screen.getByText('Protocol two')).toBeVisible();
		expect(screen.queryByText('Quokka protocol one')).not.toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Unrecognized settings' })).not.toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Workloads' })).not.toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Security Policies' })).not.toBeInTheDocument();
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(1);

		await fireEvent.input(search, { target: { value: '' } });
		await fireEvent.click(screen.getByRole('switch', { name: 'Only show saved/effective differences' }));
		expect(screen.getByText('Workload two')).toBeVisible();
		expect(screen.getByText('Security two')).toBeVisible();
		expect(screen.getByRole('region', { name: 'Workloads' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Security Policies' })).toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Unrecognized settings' })).not.toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Protocols' })).not.toBeInTheDocument();
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(2);

		await fireEvent.input(search, { target: { value: 'quokka' } });
		expect(screen.getByText('No features match the current filters.')).toBeVisible();
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(0);

		await fireEvent.input(search, { target: { value: '' } });
		await fireEvent.click(screen.getByRole('switch', { name: 'Only show saved/effective differences' }));
		expect(screen.getByRole('region', { name: 'Unrecognized settings' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Protocols' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Workloads' })).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Security Policies' })).toBeInTheDocument();
		expect(document.querySelectorAll('.sj-feature-row')).toHaveLength(13);
	});

	it('expands and collapses technical details through the native details summary', async () => {
		await renderConfigured();
		const imapRow = screen.getByText(IMAP_DESC_EN).closest('.sj-feature-row') as HTMLElement;
		const details = imapRow.querySelector('details.sj-feature-tech') as HTMLDetailsElement | null;
		expect(details).not.toBeNull();
		expect(details!.open).toBe(false);
		const summary = within(imapRow).getByText('Technical details');
		expect(summary.tagName).toBe('SUMMARY');
		expect(summary.tabIndex).toBe(0);
		expect(tabbableElements()).toContain(summary);
		expect(within(imapRow).getByText('Technical key: feature.imap')).toBeInTheDocument();
		expect(within(imapRow).getByText('Default intent: on')).toBeInTheDocument();

		await fireEvent.click(summary);
		expect(details!.open).toBe(true);
		expect(details!.hasAttribute('open')).toBe(true);

		await fireEvent.click(summary);
		expect(details!.open).toBe(false);
		expect(details!.hasAttribute('open')).toBe(false);
		expect(api.set).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('excludes unknown saved state from the saved/effective differences filter', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				storedEnabled: false,
				defaultEnabled: true,
				gatewayEffective: true,
				gatewaySource: 'environment'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				storedEnabled: null,
				defaultEnabled: true,
				gatewayEffective: true,
				gatewaySource: 'default'
			}),
			toggle({
				key: 'feature.smtp_submission',
				category: 'protocol',
				description: 'SMTP submission listener',
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			})
		];
		await renderConfigured();
		await fireEvent.click(screen.getByRole('switch', { name: 'Only show saved/effective differences' }));

		expect(screen.getByText(IMAP_DESC_EN)).toBeVisible();
		expect(screen.getByText('Saved and effective differ')).toBeVisible();
		expect(screen.queryByText(SPF_DESC_EN)).not.toBeInTheDocument();
		expect(screen.queryByText('Saved intent unknown; default fallback is on.')).not.toBeInTheDocument();
		expect(screen.queryByText(SMTP_SUBMISSION_DESC_EN)).not.toBeInTheDocument();
	});

	it('toggles from the visible feature name with a clean, non-duplicated accessible name', async () => {
		await renderConfigured();
		const switchControl = screen.getByRole('switch', { name: 'IMAP' });
		const visibleName = screen.getByText('IMAP');
		expect(visibleName.tagName).toBe('LABEL');
		expect(visibleName).toHaveAttribute('for', switchControl.id);
		await fireEvent.click(visibleName);

		const dialog = await screen.findByRole('dialog', { name: 'Change feature setting?' });
		expect(within(dialog).getByRole('button', { name: 'Disable IMAP' })).toBeInTheDocument();
	});

	it('keeps a disabled feature name inert', async () => {
		api.list.mockRejectedValueOnce(new Error('feature backend unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig(false);
		await fireEvent.click(await screen.findByRole('button', { name: /retry/i }));
		await screen.findByText(IMAP_DESC_EN);
		const switchControl = screen.getByRole('switch', { name: 'IMAP' });
		expect(switchControl).toBeDisabled();
		expect(switchControl).toBeChecked();
		expect(tabbableElements()).not.toContain(switchControl);

		await fireEvent.click(screen.getByText('IMAP'));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(switchControl).toBeChecked();
	});

	it('updates known feature descriptions when the locale changes while preserving the fallback for unknown keys', async () => {
		rows = [...baseRows.map((row) => ({ ...row })), { ...unknown }];
		await renderConfigured();
		expect(screen.getByText(IMAP_DESC_EN)).toBeVisible();
		expect(screen.getByText('Out-of-band row')).toBeVisible();

		setLocale('de');
		await waitFor(() => expect(screen.getByText(IMAP_DESC_DE)).toBeVisible());
		expect(screen.queryByText(IMAP_DESC_EN)).not.toBeInTheDocument();
		expect(screen.getByText('Out-of-band row')).toBeVisible();

		setLocale('zh');
		await waitFor(() => expect(screen.getByText(IMAP_DESC_ZH)).toBeVisible());
		expect(screen.queryByText(IMAP_DESC_DE)).not.toBeInTheDocument();
		expect(screen.getByText('Out-of-band row')).toBeVisible();
	});

	it('previews preset direction, item impact, warnings and unknown intent; cancel writes nothing', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				impact: 'Disabling IMAP disconnects active mail clients.',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true,
				changeMode: 'disconnect-live-clients',
				disableBehavior: 'immediate'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				impact: 'Sender policy checks are enforced.',
				storedEnabled: false,
				defaultEnabled: true,
				gatewayEffective: false
			}),
			toggle({
				key: 'feature.dmarc',
				description: 'DMARC policy',
				impact: 'DMARC aggregate reports are generated.',
				storedEnabled: null,
				defaultEnabled: false,
				gatewayEffective: false,
				gatewaySource: 'default'
			})
		];
		await renderConfigured();

		const minimal = screen.getByRole('button', { name: 'Minimal' });
		minimal.focus();
		await fireEvent.click(minimal);
		let dialog = screen.getByRole('dialog', { name: 'Apply Minimal preset?' });
		expect(within(dialog).getByText('Will disable (1)')).toBeVisible();
		expect(within(dialog).getByText('Will enable (0)')).toBeVisible();
		expect(within(dialog).getByText('IMAP')).toBeVisible();
		expect(within(dialog).getByText('feature.imap')).toBeVisible();
		expect(within(dialog).getByText('Disabling IMAP disconnects active mail clients.')).toBeVisible();
		expect(within(dialog).getByText('Disabling this listener disconnects active clients.')).toBeVisible();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(api.set).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await waitFor(() => expect(minimal).toHaveFocus());

		const enterprise = screen.getByRole('button', { name: 'Enterprise' });
		await fireEvent.click(enterprise);
		dialog = screen.getByRole('dialog', { name: 'Apply Enterprise preset?' });
		expect(within(dialog).getByText('Will enable (2)')).toBeVisible();
		expect(within(dialog).getByText('Will disable (0)')).toBeVisible();
		expect(within(dialog).getByText('SPF')).toBeVisible();
		expect(within(dialog).getByText('Sender policy checks are enforced.')).toBeVisible();
		expect(within(dialog).getByText('DMARC')).toBeVisible();
		expect(within(dialog).getByText('DMARC aggregate reports are generated.')).toBeVisible();
		expect(within(dialog).getByText('Saved intent unknown; default fallback is off.')).toBeVisible();
		expect(within(dialog).getByRole('button', { name: 'Apply (2 on, 0 off)' })).toBeEnabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(api.set).not.toHaveBeenCalled();
	});

	it('submits the frozen preview changes even when the registry changes after opening', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true,
				changeMode: 'disconnect-live-clients',
				disableBehavior: 'immediate'
			}),
			toggle({
				key: 'feature.spf',
				description: 'Sender policy checks',
				storedEnabled: false,
				defaultEnabled: false,
				gatewayEffective: false
			})
		];
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Minimal' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Minimal preset?' });
		expect(within(dialog).getByRole('button', { name: 'Apply (0 on, 1 off)' })).toBeInTheDocument();
		// Change the authoritative rows and drive a real registry reload into the
		// mounted component while the preview dialog is open.
		rows = rows.map(row =>
			row.key === 'feature.imap'
				? { ...row, enabled: false, storedEnabled: false, gatewayEffective: false }
				: row
		);
		await fireEvent.click(screen.getByRole('switch', { name: 'SPF' }));
		const toggleDialog = await screen.findByRole('dialog', { name: 'Change feature setting?' });
		await fireEvent.input(within(toggleDialog).getByLabelText('Audit reason'), {
			target: { value: 'reload registry while preview is open' }
		});
		await fireEvent.click(within(toggleDialog).getByRole('button', { name: 'Enable SPF' }));
		await waitFor(() =>
			expect(screen.queryByRole('dialog', { name: 'Change feature setting?' })).not.toBeInTheDocument()
		);
		expect(screen.getByRole('switch', { name: 'SPF' })).toBeChecked();
		expect(screen.getByRole('switch', { name: 'IMAP' })).not.toBeChecked();

		// The preview remains frozen at the plan captured before the reload.
		const frozenSubmit = within(dialog).getByRole('button', { name: 'Apply (0 on, 1 off)' });
		await fireEvent.input(within(dialog).getByLabelText('Audit reason'), {
			target: { value: 'approved test change' }
		});
		await fireEvent.click(frozenSubmit);

		await waitFor(() =>
			expect(api.set.mock.calls).toEqual([
				['feature.spf', true, 'reload registry while preview is open'],
				['feature.imap', false, 'approved test change']
			])
		);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('keeps the preset dialog open when the reloaded state does not match the submitted plan', async () => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true
			})
		];
		api.set.mockResolvedValue(undefined);
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: 'Minimal' }));
		const dialog = screen.getByRole('dialog', { name: 'Apply Minimal preset?' });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply (0 on, 1 off)' }));

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'The reloaded server state does not match the preset for: feature.imap.'
		);
		expect(screen.getByRole('dialog', { name: 'Apply Minimal preset?' })).toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
	});

	it.each([
		{ label: 'enable', preset: 'Enterprise', initial: false, submit: 'Apply (1 on, 0 off)' },
		{ label: 'disable', preset: 'Minimal', initial: true, submit: 'Apply (0 on, 1 off)' }
	])('does not confirm a preset $label when reloaded stored intent stays unknown', async ({ preset, initial, submit }) => {
		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				description: 'IMAP listener',
				enabled: initial,
				storedEnabled: initial,
				defaultEnabled: initial,
				gatewayEffective: initial
			})
		];
		api.set.mockImplementation(async (key: string, enabled: boolean) => {
			rows = rows.map((row) =>
				row.key === key
					? { ...row, enabled, storedEnabled: null, defaultEnabled: enabled, gatewayEffective: enabled }
					: row
			);
		});
		await renderConfigured();
		await fireEvent.click(screen.getByRole('button', { name: preset }));
		const dialog = screen.getByRole('dialog', { name: `Apply ${preset} preset?` });
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: submit }));

		expect(await within(dialog).findByRole('alert')).toHaveTextContent(
			'The reloaded server state does not match the preset for: feature.imap.'
		);
		expect(screen.getByRole('dialog', { name: `Apply ${preset} preset?` })).toBeInTheDocument();
	});

	it('keeps the toggle dialog open when the reloaded state does not confirm the change', async () => {
		await renderConfigured();
		await fireEvent.click(screen.getByRole('switch', { name: 'IMAP' }));
		const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		api.set.mockResolvedValue(undefined);
		await fillAuditReason();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable IMAP' }));

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'The server response could not be verified. The displayed setting was not changed.'
		);
		expect(screen.getByRole('dialog', { name: 'Change feature setting?' })).toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
	});

	it('keeps the switch state unchanged across real keyboard tab stops and restores focus after cancel', async () => {
		await renderConfigured();
		const imap = screen.getByRole('switch', { name: 'IMAP' });
		const spf = screen.getByRole('switch', { name: 'SPF' });
		expect(imap).toHaveAttribute('type', 'checkbox');
		expect(imap.tabIndex).toBe(0);
		expect(imap).not.toBeDisabled();
		expect(imap).toHaveAttribute('aria-checked', 'true');
		expect(spf.tabIndex).toBe(0);
		expect(spf).not.toBeDisabled();
		expect(spf).toHaveAttribute('aria-checked', 'false');
		const tabbable = tabbableElements();
		const imapIndex = tabbable.indexOf(imap);
		const spfIndex = tabbable.indexOf(spf);
		expect(imapIndex).toBeGreaterThanOrEqual(0);
		expect(spfIndex).toBeGreaterThan(imapIndex);
		const nextAfterImap = tabbable[imapIndex + 1];
		expect(nextAfterImap).toBeDefined();
		expect(nextAfterImap).not.toBe(imap);

		imap.focus();
		expect(imap).toHaveFocus();
		expect(await fireEvent.keyDown(imap, { key: 'Tab' })).toBe(true);
		expect(api.set).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(imap).toBeChecked();

		// jsdom does not implement browser Tab traversal, so walk the real
		// focusable DOM order, assert Tab is never preventDefault'd, and verify
		// navigation never opens a confirmation or mutates switch state.
		nextAfterImap.focus();
		expect(nextAfterImap).toHaveFocus();
		expect(await fireEvent.keyDown(nextAfterImap, { key: 'Tab' })).toBe(true);
		for (const control of tabbable) {
			control.focus();
			expect(control).toHaveFocus();
			expect(await fireEvent.keyDown(control, { key: 'Tab' })).toBe(true);
		}
		expect(api.set).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
		expect(screen.getByRole('switch', { name: 'SPF' })).not.toBeChecked();

		await fireEvent.click(imap);
		const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.getByRole('switch', { name: 'IMAP' })).toHaveFocus());
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
	});

	it('falls back to a live control when the originating switch is disabled after permission loss', async () => {
		await renderConfigured();
		const imap = screen.getByRole('switch', { name: 'IMAP' });
		imap.focus();
		await fireEvent.click(imap);
		const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		jmapSession.set(configSession(false));
		await waitFor(() => expect(screen.getByRole('switch', { name: 'IMAP' })).toBeDisabled());
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Change feature setting?' })).not.toBeInTheDocument());

		await waitFor(() => {
			const active = document.activeElement as HTMLElement | null;
			expect(active).toBeInstanceOf(HTMLElement);
			expect(active).not.toBe(document.body);
			expect(active).not.toBe(document.documentElement);
			expect(active?.isConnected).toBe(true);
			expect(active).not.toBe(screen.getByRole('switch', { name: 'IMAP' }));
		});
		const active = document.activeElement as HTMLElement;
		expect(active.matches(':disabled')).toBe(false);
		expect(active.getAttribute('aria-disabled')).not.toBe('true');
		expect(active.closest('.sj-feature-actions, .sj-review-toolbar, .sj-presets, .sj-registry-mode')).not.toBeNull();
	});

	it('falls back to a live control when the originating switch is unmounted before the dialog closes', async () => {
		await renderConfigured();
		const imap = screen.getByRole('switch', { name: 'IMAP' });
		imap.focus();
		await fireEvent.click(imap);
		const dialog = screen.getByRole('dialog', { name: 'Change feature setting?' });
		await fireEvent.input(screen.getByLabelText('Search features by name or key'), {
			target: { value: 'SPF' },
		});
		await waitFor(() => expect(screen.queryByRole('switch', { name: 'IMAP' })).not.toBeInTheDocument());
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Change feature setting?' })).not.toBeInTheDocument());

		await waitFor(() => {
			const active = document.activeElement as HTMLElement | null;
			expect(active).toBeInstanceOf(HTMLElement);
			expect(active).not.toBe(document.body);
			expect(active).not.toBe(document.documentElement);
			expect(active?.isConnected).toBe(true);
			expect(active?.matches('button, input, [role="switch"]')).toBe(true);
		});
		const active = document.activeElement as HTMLElement;
		expect(active.matches(':disabled')).toBe(false);
		expect(active.getAttribute('aria-disabled')).not.toBe('true');
		expect(active.closest('.sj-feature-actions, .sj-review-toolbar, .sj-presets, .sj-registry-mode')).not.toBeNull();
	});

	it('stays readable but read-only after an initial failure when the operator has no config permission', async () => {
		api.list.mockRejectedValueOnce(new Error('feature backend unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig(false);

		expect(await screen.findByRole('alert')).toHaveTextContent('feature backend unavailable');
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));

		await screen.findByText(IMAP_DESC_EN);
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Minimal' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enterprise' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enforce registered settings' })).toBeDisabled();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('sets access_lost and closes pending dialogs when system.config is lost during a reload', async () => {
		rows = baseRows.map((row) => ({ ...row }));
		const result = await renderAsUser(Page, {}, { isAdmin: true }, {
			capabilities: configSession(true).capabilities
		});
		await screen.findByText(IMAP_DESC_EN);
		await fireEvent.click(screen.getByRole('switch', { name: 'IMAP' }));
		await screen.findByRole('dialog', { name: 'Change feature setting?' });

		let resolveSwitches!: (value: TestToggle[]) => void;
		let resolveList!: (value: TestToggle[]) => void;
		api.switches.mockImplementationOnce(
			() => new Promise<TestToggle[]>((resolve) => { resolveSwitches = resolve; })
		);
		api.list.mockImplementationOnce(
			() => new Promise<TestToggle[]>((resolve) => { resolveList = resolve; })
		);
		const reload = result.component.loadToggles();
		jmapSession.set(configSession(false));
		const staleUnknownKey = 'legacy.stale_after_access_loss';
		const staleUnknownDescription = 'Stale unknown row after access loss';
		rows = [
			...baseRows.map((row) => row.key === 'feature.imap'
				? {
					...row,
					enabled: false,
					storedEnabled: false,
					gatewayEffective: false,
					description: 'Stale after access loss'
				}
				: row),
			toggle({
				key: staleUnknownKey,
				classification: 'unknown',
				enabled: true,
				storedEnabled: true,
				defaultEnabled: true,
				gatewayEffective: true,
				description: staleUnknownDescription
			})
		];
		resolveSwitches(rows.filter((row) => row.classification === 'known'));
		resolveList(rows);

		await reload;
		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Configuration permission is no longer available. Check the current settings before another change.'
		);
		expect(screen.queryByRole('dialog', { name: 'Change feature setting?' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Minimal' })).toBeDisabled();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeDisabled();
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeChecked();
		expect(screen.queryByText('Stale after access loss')).not.toBeInTheDocument();
		expect(screen.queryByText(staleUnknownDescription)).not.toBeInTheDocument();
		expect(screen.queryByText(staleUnknownKey)).not.toBeInTheDocument();
		expect(screen.queryByText('1 unrecognized setting needs review before registry enforcement.')).not.toBeInTheDocument();
	});

	it('refreshes a verified read-only viewer registry instead of discarding the reload', async () => {
		const result = await renderAsUser(Page, {}, { isAdmin: true });
		allowConfig(false);
		await screen.findByText(IMAP_DESC_EN);
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeDisabled();

		rows = [
			toggle({
				key: 'feature.imap',
				category: 'protocol',
				enabled: false,
				storedEnabled: false,
				defaultEnabled: false,
				gatewayEffective: false,
				description: 'Refreshed IMAP description'
			})
		];
		await result.component.loadToggles();

		await waitFor(() => expect(screen.getByRole('switch', { name: 'IMAP' })).not.toBeChecked());
		expect(screen.getByRole('switch', { name: 'IMAP' })).toBeDisabled();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});
});
