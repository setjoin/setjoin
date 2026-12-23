import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { user } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';
const { defaultsSpy } = vi.hoisted(() => ({ defaultsSpy: vi.fn() }));
vi.mock('$lib/admin/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/admin/client')>();
	return { ...actual, getGlobalSourceConfig: defaultsSpy };
});
const none = { projection: 'latest', status: 'none' } as const;
const projectionPath = '/auth/me/migration?projection=latest';
const testPath = '/auth/me/migration/test-imap';
const inertCredential = 'x'.repeat(8);
const httpJson = (body: unknown, status = 200): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
function imapDefaults(overrides: Record<string, unknown> = {}) {
	return { host: 'imap.default.test', port: 1993, tls_mode: 'tls', ...overrides };
}
let testReply: () => Promise<Response> = async () => httpJson({ success: true });
const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
	const url = String(input);
	if (url === projectionPath) return httpJson(none);
	if (url === testPath && init?.method === 'POST') return testReply();
	throw new Error('Unexpected migration request');
});
async function mountPage(admin: boolean) {
	sessionResolved.set(true);
	await renderAsUser(Page, {}, { isAdmin: admin, userId: 71, accountType: 'member' });
	expect(await screen.findByLabelText('IMAP server')).toBeVisible();
}
describe('migration optional provider defaults', () => {
	beforeEach(() => {
		resetStores();
		defaultsSpy.mockReset();
		defaultsSpy.mockResolvedValue(imapDefaults());
		fetchMock.mockClear();
		testReply = async () => httpJson({ success: true });
		vi.stubGlobal('fetch', fetchMock);
	});
	afterEach(() => { resetStores(); sessionResolved.set(false); vi.unstubAllGlobals(); });
	it('prefills only the EWS endpoint and username when a source is already configured', async () => {
		defaultsSpy.mockImplementation(async (source: string) => source === 'ews'
			? { serverURL: 'https://calendar.example.test/EWS/Exchange.asmx', username: 'member@example.test', password: 'not-for-reuse' }
			: null);
		await mountPage(true);
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByLabelText('Server URL')).toHaveValue('https://calendar.example.test/EWS/Exchange.asmx'));
		expect(screen.getByLabelText('Username')).toHaveValue('member@example.test');
		expect(screen.getByLabelText('Password')).toHaveValue('');
	});

	it('preserves an exact custom default port', async () => {
		await mountPage(true);
		expect(await screen.findByLabelText('Custom port')).toHaveValue('1993');
		expect(screen.getByLabelText('Port')).toHaveValue('other');
		expect(screen.getByLabelText('IMAP server')).toHaveValue('imap.default.test');
	});
	it('ignores late IMAP defaults after a field changes', async () => {
		let release: (value: unknown) => void = () => {};
		defaultsSpy.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; }));
		await mountPage(true);
		await waitFor(() => expect(defaultsSpy).toHaveBeenCalledTimes(1));
		await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'custom.example.test' } });
		release(imapDefaults());
		await Promise.resolve(); await Promise.resolve();
		expect(screen.getByLabelText('IMAP server')).toHaveValue('custom.example.test');
	});
	it.each(['plain', 'none', 'invalid'])('ignores an unusable %s mode entirely', async (mode) => {
		defaultsSpy.mockResolvedValue(imapDefaults({ tls_mode: mode }));
		await mountPage(true);
		const options = Array.from(screen.getByLabelText('Security').querySelectorAll('option'), (o) => o.value).sort();
		expect(options).toEqual(['starttls', 'tls']);
		expect(screen.getByLabelText('IMAP server')).toHaveValue('');
	});
	it('never requests defaults for a non-admin member', async () => {
		await mountPage(false);
		await Promise.resolve(); await Promise.resolve();
		expect(defaultsSpy).not.toHaveBeenCalled();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
	it('ignores defaults from an old actor after an exact actor switch', async () => {
		let releaseOld: (value: unknown) => void = () => {};
		defaultsSpy.mockImplementationOnce(() => new Promise((resolve) => { releaseOld = resolve; }));
		defaultsSpy.mockImplementationOnce(async () => imapDefaults({ host: 'new.default.test' }));
		await mountPage(true);
		await waitFor(() => expect(defaultsSpy).toHaveBeenCalledTimes(1));
		user.set({ email: 'second@example.test', userId: 72, accountType: 'member', isAdmin: true, hasMailbox: true });
		expect(await screen.findByDisplayValue('new.default.test')).toBeVisible();
		releaseOld(imapDefaults({ host: 'stale.default.test' }));
		await Promise.resolve(); await Promise.resolve();
		expect(screen.getByLabelText('IMAP server')).toHaveValue('new.default.test');
	});
	it('ignores late IMAP defaults after switching away and back', async () => {
		let releaseOld: (value: unknown) => void = () => {};
		let releaseNew: (value: unknown) => void = () => {};
		defaultsSpy.mockImplementationOnce(() => new Promise((resolve) => { releaseOld = resolve; }));
		defaultsSpy.mockResolvedValueOnce(null);
		defaultsSpy.mockImplementationOnce(() => new Promise((resolve) => { releaseNew = resolve; }));
		await mountPage(true);
		await waitFor(() => expect(defaultsSpy).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		releaseOld(imapDefaults({ host: 'stale.default.test' }));
		await Promise.resolve(); await Promise.resolve();
		await fireEvent.click(screen.getByRole('button', { name: 'IMAP' }));
		await waitFor(() => expect(defaultsSpy).toHaveBeenCalledTimes(3));
		expect(screen.getByLabelText('IMAP server')).toHaveValue('');
		releaseNew(imapDefaults({ host: 'fresh.default.test' }));
		expect(await screen.findByDisplayValue('fresh.default.test')).toBeVisible();
	});
	it('ignores a late connection test success after the session closes', async () => {
		let releaseTest: (value: Response) => void = () => {};
		testReply = () => new Promise((resolve) => { releaseTest = resolve; });
		await mountPage(false);
		await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'imap.example.test' } });
		await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: 'sample@example.test' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: inertCredential } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		user.set(null);
		expect(await screen.findByRole('alert')).toBeVisible();
		releaseTest(httpJson({ success: true }));
		await Promise.resolve(); await Promise.resolve();
		expect(screen.queryByText('Connection successful')).toBeNull();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
	});
});
