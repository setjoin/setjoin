import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { adminFetch } from '$lib/admin/client';
import { defaultSidecarPolicy } from '$lib/admin/sidecarPolicy';
import { jmapSession } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { copy } from './copy';
import Page from './+page.svelte';

vi.mock('$lib/admin/client', () => ({ adminFetch: vi.fn() }));

const api = vi.mocked(adminFetch);
const path = '/admin/domains/7/sidecars';
const pin = 'sha256:' + 'a1'.repeat(32);
const receipt = { state: 'enabled', digest: pin, revision: 1 };
const c = copy.en;

function snapshot(enabled = false) {
	const tiers = {
		CoreOfficeEngine: 'core_office_engine',
		ThirdPartySidecar: 'third_party_sidecar',
		OperatorDesktopOnly: 'operator_desktop_only',
	};
	return Response.json(defaultSidecarPolicy().entries.map(app => ({
		app_id: app.appId,
		repo: app.repoName,
		tier: tiers[app.tier],
		server_eligible: app.serverEligible,
		license: app.license,
		...(enabled && app.appId === 'pdfcraft'
			? { ...receipt, qualification_status: 'qualified' }
			: { state: 'disabled', digest: null, revision: 0, qualification_status: 'unqualified' }),
	})));
}

function mount(permissions = ['apps.manage']) {
	return renderAsUser(Page, {}, { isAdmin: true }, {
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions } } },
	});
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

async function openReview() {
	api.mockResolvedValueOnce(snapshot());
	await mount();
	await fireEvent.input(screen.getByLabelText(c.domain), { target: { value: '7' } });
	await fireEvent.click(button(c.load));
	await fireEvent.click(await screen.findByRole('button', { name: 'Enable pdfcraft' }));
	expect(screen.queryByRole('button', { name: 'Enable boxcraft' })).toBeNull();
	expect(button(c.review)).toBeDisabled();
	await fireEvent.input(screen.getByLabelText(c.pin), { target: { value: pin } });
	await fireEvent.input(screen.getByLabelText(c.reason), { target: { value: 'Change review' } });
	await fireEvent.click(button(c.review));
	expect(screen.getByText(pin)).toBeInTheDocument();
	expect(button(c.confirmEnable)).toBeDisabled();
	expect(api).toHaveBeenCalledTimes(1);
	expect(api).toHaveBeenCalledWith(path, expect.objectContaining({ signal: expect.any(AbortSignal) }));
	await fireEvent.click(screen.getByRole('checkbox', { name: c.acknowledge }));
	expect(button(c.confirmEnable)).toBeEnabled();
}

afterEach(() => {
	cleanup();
	resetStores();
	api.mockReset();
});

describe('sidecar admin route', () => {
	it('does not query the host or offer controls without apps.manage', async () => {
		await mount(['apps.view']);
		expect(screen.getByRole('alert')).toHaveTextContent(c.denied);
		expect(screen.queryByRole('button')).toBeNull();
		expect(api).not.toHaveBeenCalled();
	});

	it('shows only read-only defaults before a valid domain is loaded', async () => {
		await mount();
		expect(screen.getAllByText(c.disabled)).toHaveLength(20);
		expect(screen.queryByRole('button', { name: /^Enable / })).toBeNull();
		await fireEvent.input(screen.getByLabelText(c.domain), { target: { value: '07' } });
		expect(button(c.load)).toBeDisabled();
		expect(api).not.toHaveBeenCalled();
	});

	it('resets consent on edit and cancels without a write', async () => {
		await openReview();
		await fireEvent.click(button(c.back));
		await fireEvent.click(button(c.review));
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		expect(button(c.confirmEnable)).toBeDisabled();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api).toHaveBeenCalledTimes(1);
	});

	it('retires the review on session replacement, including identical grants', async () => {
		await openReview();
		jmapSession.update(session => session && { ...session });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByLabelText(c.domain)).toHaveValue('');
		expect(api).toHaveBeenCalledTimes(1);
	});

	it('sends only the confirmed revision and pin and checks the host again', async () => {
		await openReview();
		api.mockResolvedValueOnce(Response.json(receipt)).mockResolvedValueOnce(snapshot(true));
		await fireEvent.click(button(c.confirmEnable));
		expect(await screen.findByText(c.verified)).toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveTextContent(c.saved);
		expect(api).toHaveBeenCalledTimes(3);
		expect(api).toHaveBeenNthCalledWith(2, path + '/pdfcraft', expect.objectContaining({
			method: 'PUT', headers: { 'X-Audit-Reason': 'Change review' },
		}));
		expect(JSON.parse(String(api.mock.calls[1][1]?.body))).toStrictEqual({
			expected_revision: 0, state: 'enabled', digest: pin,
		});
		expect(api.mock.calls[2][0]).toBe(path);
		expect(button('Disable pdfcraft')).toBeEnabled();
	});

	it('does not claim success or replay a write after a revision conflict', async () => {
		await openReview();
		api.mockRejectedValueOnce({ status: 409 });
		await fireEvent.click(button(c.confirmEnable));
		expect(await screen.findByRole('alert')).toHaveTextContent(c.conflict);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button', { name: /^Enable / })).toBeNull();
		expect(api).toHaveBeenCalledTimes(2);
	});

	it('rejects a substituted runtime digest even on HTTP success', async () => {
		await openReview();
		api.mockResolvedValueOnce(Response.json({ ...receipt, digest: 'sha256:' + 'b'.repeat(64) }));
		await fireEvent.click(button(c.confirmEnable));
		expect(await screen.findByRole('alert')).toHaveTextContent(c.unknown);
		expect(screen.queryByText(c.verified)).toBeNull();
		expect(api).toHaveBeenCalledTimes(2);
	});
});
