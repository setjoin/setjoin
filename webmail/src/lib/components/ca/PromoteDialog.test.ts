import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { adminFetch } from '$lib/admin/client';
import { downloadBlob } from '$lib/utils/downloadBlob';
import PromoteDialog from './PromoteDialog.svelte';

vi.mock('$lib/admin/client', () => ({ adminFetch: vi.fn() }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));

const request = vi.mocked(adminFetch);
const download = vi.mocked(downloadBlob);
const user = { id: 1, address: 'user@example.test', is_admin: false };
const preview = {
	window: '7d', would_block_users: 2, would_block_admins: 0, self_locked_out: false,
	blocked_users: [user], admin_users: [], shown: 1, total: 2
};

function props() {
	return {
		open: true, policyId: 8, policyName: 'Review', actorAddress: 'operator@example.test',
		onClose: vi.fn(), onEnforced: vi.fn()
	};
}

function checkImpact(body: unknown) {
	request.mockResolvedValueOnce(new Response(JSON.stringify(body), { status: 409 }));
	screen.getByTestId('promote-check-impact').click();
}

function csvText(blob: Blob) {
	if (typeof blob.text === 'function') return blob.text();
	return new Promise<string>((resolve, reject) => {
		const reader = new FileReader();
		reader.onload = () => resolve(String(reader.result));
		reader.onerror = () => reject(reader.error);
		reader.readAsText(blob);
	});
}

describe('PromoteDialog CSV export', () => {
	beforeEach(() => {
		request.mockReset();
		download.mockReset();
	});

	// server/bins/setjoind/tests/common/problem_bytes.rs requires two fields on admin rows.
	// ca_policy_impact.sql caps the blocked sample at 200 and returns all admins separately.
	const sampledAdmin = { id: 1, address: 'admin@example.test' };
	const operator = { id: 201, address: 'operator@example.test' };
	const members = Array.from({ length: 199 }, (_, i) => ({
		id: i + 2, address: `user${String(i + 2).padStart(3, '0')}@example.test`, is_admin: false
	}));
	const conflict = {
		type: 'about:blank', title: 'Conflict', status: 409, instance: '',
		detail: 'policy would block users', code: 'policy_impact',
		window: '7d', would_block_users: 202, would_block_admins: 2, self_locked_out: true,
		shown: 200, total: 202, blocked_users: [{ ...sampledAdmin, is_admin: true }, ...members],
		admin_users: [sampledAdmin, operator]
	};

	it('warns about an off-sample admin and exports each admin once for a policy_impact 409', async () => {
		const callbacks = props();
		render(PromoteDialog, { props: callbacks });
		checkImpact(conflict);
		await screen.findByTestId('promote-danger-admins');
		expect(screen.getByTestId('promote-self-locked').textContent).toContain(operator.address);
		expect(screen.getAllByTestId('promote-admin-user')).toHaveLength(2);
		expect(screen.getAllByTestId('promote-blocked-user')).toHaveLength(199);
		screen.getByTestId('promote-csv').click();
		expect(download).toHaveBeenCalledTimes(1);
		expect(await csvText(download.mock.calls[0][0])).toBe(
			'id,address,is_admin\r\n1,"admin@example.test",true\r\n201,"operator@example.test",true\r\n' +
			members.map(({ id, address }) => `${id},"${address}",false\r\n`).join('')
		);
		screen.getByRole('checkbox').click();
		await tick();
		const confirm = screen.getByTestId('promote-confirm-btn') as HTMLButtonElement;
		expect(confirm.disabled).toBe(true);
		confirm.click();
		expect(request).toHaveBeenCalledTimes(1);
		expect(request).toHaveBeenCalledWith('/admin/conditional-access/policies/8/promote',
			expect.objectContaining({ body: JSON.stringify({ confirm: false }) }));
		expect(callbacks.onEnforced).not.toHaveBeenCalled();
	});

	it.each<[string, Record<string, unknown>]>([
		['false admin flag', { admin_users: [sampledAdmin, { ...operator, is_admin: false }] }],
		['null admin flag', { admin_users: [sampledAdmin, { ...operator, is_admin: null }] }],
		['string admin flag', { admin_users: [sampledAdmin, { ...operator, is_admin: 'true' }] }],
		['invalid admin ID', { admin_users: [sampledAdmin, { ...operator, id: 0 }] }],
		['blank admin address', { admin_users: [sampledAdmin, { ...operator, address: ' ' }] }],
		['duplicate admin', { admin_users: [sampledAdmin, sampledAdmin] }],
		['missing sample flag', { blocked_users: [sampledAdmin, ...members] }],
		['contradictory sample flag', { blocked_users: [{ ...sampledAdmin, is_admin: false }, ...members] }],
		['missing admin count', { would_block_admins: undefined }],
		['wrong admin count', { would_block_admins: 1 }],
		['more blocked events than distinct users', { would_block_users: 203 }]
	])('blocks export and promotion for %s', async (_reason, fields) => {
		const callbacks = props();
		render(PromoteDialog, { props: callbacks });
		checkImpact({ ...conflict, ...fields });
		await screen.findByTestId('promote-impact-error');
		expect(screen.queryByTestId('promote-csv')).toBeNull();
		const confirm = screen.getByTestId('promote-confirm-btn') as HTMLButtonElement;
		expect(confirm.disabled).toBe(true);
		confirm.click();
		expect(request).toHaveBeenCalledTimes(1);
		expect(callbacks.onEnforced).not.toHaveBeenCalled();
	});

	it('downloads the displayed rows once, admins first, without promoting or fetching again', async () => {
		const callbacks = props();
		render(PromoteDialog, { props: callbacks });
		expect(screen.queryByTestId('promote-csv')).toBeNull();
		const admin = { id: 2, address: '=1+1', is_admin: true };
		checkImpact({
			...preview, would_block_users: 4, total: 4, would_block_admins: 2, shown: 2,
			blocked_users: [{ ...user, address: 'É,"A"\r\nB@example.test' }, admin],
			admin_users: [admin, { ...admin, id: 3, address: 'admin@example.test' }]
		});
		const button = await screen.findByTestId('promote-csv');
		expect(button.textContent).toContain('(3)');
		expect(download).not.toHaveBeenCalled();
		button.click();
		expect(download).toHaveBeenCalledTimes(1);
		const [blob, filename] = download.mock.calls[0];
		expect(filename).toBe('policy-8-blocked-users-preview.csv');
		expect(blob.type).toBe('text/csv;charset=utf-8');
		expect(await csvText(blob)).toBe(
			'id,address,is_admin\r\n' +
			`2,"'=1+1",true\r\n` +
			'3,"admin@example.test",true\r\n' +
			'1,"É,""A""\r\nB@example.test",false\r\n'
		);
		expect(request).toHaveBeenCalledTimes(1);
		expect(request).toHaveBeenCalledWith('/admin/conditional-access/policies/8/promote',
			expect.objectContaining({ body: JSON.stringify({ confirm: false }) }));
		expect(callbacks.onEnforced).not.toHaveBeenCalled();
		expect(callbacks.onClose).not.toHaveBeenCalled();
		expect((screen.getByTestId('promote-confirm-btn') as HTMLButtonElement).disabled).toBe(true);
	});

	it('neutralizes formula prefixes and leading controls in non-admin addresses', async () => {
		const prefixes = ['=', '+', '-', '@', '\t', '\r', '\n', '  =', '＝', '＋', '－', '＠'];
		const users = prefixes.map((prefix, i) => ({ ...user, id: i + 1, address: prefix + 'value' }));
		const total = users.length + 1;
		render(PromoteDialog, { props: props() });
		checkImpact({ ...preview, would_block_users: total, total, shown: users.length, blocked_users: users });
		(await screen.findByTestId('promote-csv')).click();
		expect(download).toHaveBeenCalledTimes(1);
		expect(await csvText(download.mock.calls[0][0])).toBe(
			'id,address,is_admin\r\n' + users.map(({ id, address }) => `${id},"'${address}",false\r\n`).join('')
		);
	});

	it.each<[unknown, string]>([
		[{ ...preview, shown: 0, blocked_users: [] }, 'promote-overflow'],
		[{ ...preview, total: 1, would_block_users: 1 }, 'promote-user-list'],
		[{ ...preview, shown: 2 }, 'promote-impact-error']
	])('omits export for a preview with no rows, no overflow or invalid data (%j)', async (body, state) => {
		render(PromoteDialog, { props: props() });
		checkImpact(body);
		await screen.findByTestId(state);
		expect(screen.queryByTestId('promote-csv')).toBeNull();
		expect(download).not.toHaveBeenCalled();
	});

	it('blocks export once promotion consumes the preview, even if the response is lost', async () => {
		render(PromoteDialog, { props: props() });
		checkImpact(preview);
		const button = await screen.findByTestId('promote-csv') as HTMLButtonElement;
		screen.getByRole('checkbox').click();
		await tick();
		request.mockRejectedValueOnce(new Error('Response lost'));
		screen.getByTestId('promote-confirm-btn').click();
		button.click();
		await screen.findByTestId('promote-error');
		expect(button.disabled).toBe(true);
		expect(download).not.toHaveBeenCalled();
	});

	it('rejects a stale click when the policy changes before the dialog resets', async () => {
		const policy = writable(8);
		const selected = fromStore(policy);
		const dialog = mount(PromoteDialog, {
			target: document.body,
			props: { ...props(), get policyId() { return selected.current; } }
		});
		try {
			await tick();
			checkImpact(preview);
			const button = await screen.findByTestId('promote-csv');
			policy.set(9);
			button.click();
			await tick();
			expect(download).not.toHaveBeenCalled();
			expect(screen.queryByTestId('promote-csv')).toBeNull();
		} finally {
			await unmount(dialog);
		}
	});
});
