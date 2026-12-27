import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { adminFetch } from '$lib/admin/client';
import { adminSwitchList, adminSwitchSet } from '$lib/admin/switches';
import { createMigrationAdmin, type MigrationAdminDeps } from './(mail)/migration/migrationAdmin.svelte';
import Features from './(system)/features/+page.svelte';
import Webhooks from './(system)/webhooks/+page.svelte';

vi.mock('$lib/admin/client', () => ({
	adminFeatureList: vi.fn(async () => []),
	adminFetch: vi.fn()
}));
vi.mock('$lib/admin/switches', () => ({ adminSwitchList: vi.fn(), adminSwitchSet: vi.fn() }));

const configSession = {
	capabilities: {
		'urn:setjoin:params:jmap:mail': {
			admin: { consoles: ['system'], permissions: ['system.config'] }
		}
	}
};

afterEach(() => {
	vi.resetAllMocks();
	resetStores();
});

it('#906 discards an earlier IMAP read after switching away and back to IMAP', async () => {
	const old = Promise.withResolvers<unknown>();
	const current = Promise.withResolvers<unknown>();
	const getSourceConfig = vi.fn<MigrationAdminDeps['getSourceConfig']>()
		.mockReturnValueOnce(old.promise)
		.mockResolvedValueOnce(null)
		.mockReturnValueOnce(current.promise);
	const admin = createMigrationAdmin({
		getSourceConfig, saveImap: vi.fn(), saveEws: vi.fn(), saveM365: vi.fn(),
		deleteSource: vi.fn(), readJobs: vi.fn(), startMigration: vi.fn()
	});

	const first = admin.loadSource();
	admin.switchSource('ews');
	admin.switchSource('imap');
	expect(getSourceConfig.mock.calls.map(([key]) => key)).toEqual(['imap', 'ews', 'imap']);

	// Simulate a transport that completes despite cancellation, before the new read settles.
	old.resolve({ host: 'old.example.test', port: 993, tls_mode: 'tls' });
	await first;
	expect(admin.sourceKey).toBe('imap');
	expect(admin.sourceRead.phase).toBe('loading');
	expect(admin.forms.imap.host).toBe('');

	current.resolve({ host: 'current.example.test', port: 993, tls_mode: 'tls' });
	await vi.waitFor(() => expect(admin.sourceRead.phase).toBe('loaded'));
	expect(admin.forms.imap.host).toBe('current.example.test');
});

it('#913 keeps SPF off when the server refuses to enable it', async () => {
	vi.mocked(adminSwitchList).mockResolvedValue([{
		key: 'feature.spf', category: 'security_policy', displayGroup: 'Security',
		description: 'Sender policy checks', impact: '', enabled: false, storedEnabled: false,
		defaultEnabled: true, gatewayEffective: false, gatewaySource: 'database',
		changeMode: 'live', disableBehavior: 'immediate', dependencies: [],
		confirmationRequired: false, sidecars: []
	}]);
	vi.mocked(adminSwitchSet).mockRejectedValueOnce(Object.assign(new Error('SPF change denied'), { status: 403 }));
	await renderAsUser(Features, {}, { isAdmin: true }, configSession);
	const toggle = await screen.findByRole('switch', { name: 'SPF' });
	expect(toggle).not.toBeChecked();
	await fireEvent.click(toggle);
	const dialog = within(screen.getByRole('dialog', { name: 'Change feature setting?' }));
	await fireEvent.input(dialog.getByLabelText('Audit reason'), { target: { value: 'Enable sender checks' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Enable SPF' }));

	expect(adminSwitchSet).toHaveBeenCalledExactlyOnceWith('feature.spf', true, 'Enable sender checks');
	expect(await dialog.findByRole('alert')).toHaveTextContent('SPF change denied');
	expect(screen.getByRole('switch', { name: 'SPF' })).not.toBeChecked();
	await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
	expect(screen.getByRole('switch', { name: 'SPF' })).not.toBeChecked();
});

it('#913 keeps a refused webhook draft out of the subscription list', async () => {
	const existing = 'https://hooks.example.test/off';
	const url = 'https://hooks.example.test/new';
	vi.mocked(adminFetch).mockImplementation(async (path, init) => {
		if (path === '/admin/webhooks/events' && !init) {
			return Response.json([{ type: 'user.created', category: 'admin', source: 'mailserver/auth' }]);
		}
		if (path === '/admin/webhooks' && !init) {
			return Response.json([{ id: 8, url: existing, eventTypes: [], isActive: false }]);
		}
		if (path === '/admin/webhooks' && init?.method === 'POST') {
			throw Object.assign(new Error('Admin access required'), { status: 403 });
		}
		throw new Error(`Unexpected request to ${path}`);
	});
	await renderAsUser(Webhooks, {}, { isAdmin: true }, configSession);
	await screen.findByText(existing);
	await fireEvent.click(screen.getByRole('button', { name: 'New webhook' }));
	const dialog = within(screen.getByRole('dialog', { name: 'New webhook' }));
	await fireEvent.input(dialog.getByLabelText('Destination URL'), { target: { value: url } });
	await fireEvent.click(await dialog.findByRole('button', { name: 'user.created' }));
	await fireEvent.click(dialog.getByRole('button', { name: 'Create' }));

	expect(await dialog.findByRole('alert')).toHaveTextContent('Admin access required');
	const writes = vi.mocked(adminFetch).mock.calls.filter(([, init]) => init?.method === 'POST');
	expect(writes).toHaveLength(1);
	expect(writes[0][0]).toBe('/admin/webhooks');
	expect(JSON.parse(String(writes[0][1]?.body))).toEqual({ url, eventTypes: ['user.created'] });
	expect(dialog.queryByText('Webhook created.')).not.toBeInTheDocument();
	expect(dialog.getByLabelText('Destination URL')).toHaveValue(url);
	const table = within(screen.getByRole('table'));
	expect(table.getAllByRole('row')).toHaveLength(2);
	expect(table.getByRole('row', { name: /hooks\.example\.test\/off/ })).toHaveTextContent('Off');
	expect(table.queryByText(url)).not.toBeInTheDocument();
});
