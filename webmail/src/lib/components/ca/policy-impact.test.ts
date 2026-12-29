import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { adminFetch } from '$lib/admin/client';
import { t } from '$lib/i18n';
import ImpactCard from './ImpactCard.svelte';
import PromoteDialog from './PromoteDialog.svelte';

vi.mock('$lib/admin/client', () => ({ adminFetch: vi.fn() }));

const request = vi.mocked(adminFetch);
beforeEach(() => { request.mockReset(); });

function response(body: unknown, status = 200) {
	return new Response(JSON.stringify(body), { status });
}

const impact = {
	window: '7d', window_has_data: true, matched: 5, would_block: 0,
	would_step_up: 1, distinct_users: 3, would_block_admins: 0
};

describe('ImpactCard evidence', () => {
	it('keeps the measured result when the same policy is refreshed', async () => {
		const policy = writable({ id: 8 });
		const selected = fromStore(policy);
		request.mockResolvedValueOnce(response(impact));
		const card = mount(ImpactCard, {
			target: document.body,
			props: { get policyId() { return selected.current.id; }, fetchData: true }
		});
		try {
			await screen.findByTestId('impact-zero-note');
			policy.set({ id: 8 });
			await tick();
			expect(request).toHaveBeenCalledTimes(1);
			expect(screen.getByTestId('impact-zero-note')).toBeTruthy();
			request.mockResolvedValueOnce(response({ ...impact, would_block: 1 }));
			policy.set({ id: 9 });
			await tick();
			await screen.findByTestId('impact-tiles');
			expect(request).toHaveBeenCalledTimes(2);
			expect(screen.queryByTestId('impact-zero-note')).toBeNull();
		} finally {
			await unmount(card);
		}
	});

	it('does not display a pending read as measured zero', async () => {
		request.mockResolvedValueOnce(response(impact, 202));
		render(ImpactCard, { props: { policyId: 8, fetchData: true } });
		expect(await screen.findByTestId('impact-error')).toBeTruthy();
		expect(screen.queryByTestId('impact-zero-note')).toBeNull();
	});

	it.each([
		{ matched: undefined }, { would_block: -1 }, { would_step_up: 0.5 },
		{ distinct_users: '3' }, { would_block_admins: 1 }, { window: '30d' }
	])('rejects invalid seven-day evidence %j', async (fields) => {
		request.mockResolvedValueOnce(response({ ...impact, ...fields }));
		render(ImpactCard, { props: { policyId: 8, fetchData: true } });
		expect(await screen.findByTestId('impact-error')).toBeTruthy();
		expect(screen.queryByTestId('impact-tiles')).toBeNull();
		expect(screen.getByTestId('impact-announce').textContent?.trim()).toBe('');
	});

	it('announces a measured zero only while the result is current and visible', async () => {
		const props = { policyId: 8, data: impact };
		const { rerender } = render(ImpactCard, { props });
		const announcement = screen.getByTestId('impact-announce');
		expect(screen.getByTestId('impact-zero-note')).toBeTruthy();
		expect(announcement.textContent?.trim()).toBeTruthy();
		await rerender({ ...props, loading: true });
		expect(announcement.textContent?.trim()).toBe('');
		await rerender({ ...props, loading: false, error: 'Failed' });
		expect(announcement.textContent?.trim()).toBe('');
		await rerender({ ...props, error: null, data: { ...impact, window_has_data: false } });
		expect(screen.getByTestId('impact-no-data')).toBeTruthy();
		expect(screen.queryByTestId('impact-zero-note')).toBeNull();
		expect(announcement.textContent?.trim()).toBe('');
	});
});

const preview = {
	window: '7d', would_block_users: 0, would_block_admins: 0, self_locked_out: false,
	blocked_users: [], admin_users: [], shown: 0, total: 0
};
const admin = { id: 1, address: 'admin@example.test', is_admin: true };
const danger = {
	...preview, would_block_users: 1, would_block_admins: 1, shown: 1, total: 1,
	blocked_users: [admin], admin_users: [admin]
};

function dialogProps() {
	return {
		open: true, policyId: 8, policyName: 'Review', actorAddress: 'operator@example.test',
		onClose: vi.fn(), onEnforced: vi.fn()
	};
}

function confirmButton() {
	return screen.getByTestId('promote-confirm-btn') as HTMLButtonElement;
}

it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])('does not request impact or promotion for policy %s', async (policyId) => {
	render(ImpactCard, { props: { policyId, fetchData: true } });
	render(PromoteDialog, { props: { ...dialogProps(), policyId } });
	screen.getByTestId('promote-check-impact').click();
	expect(await screen.findByTestId('impact-error')).toBeTruthy();
	expect(await screen.findByTestId('promote-impact-error')).toBeTruthy();
	expect(confirmButton().disabled).toBe(true);
	expect(request).not.toHaveBeenCalled();
});

describe('PromoteDialog impact gate', () => {
	it.each<[number, unknown]>([
		[200, { ...preview, window: '24h' }],
		[409, { ...danger, window: '30d' }],
		[200, { ...preview, would_block_users: -1, total: -1 }],
		[200, { ...preview, shown: 0.5 }],
		[200, { ...preview, would_block_admins: -1 }],
		[200, { ...preview, self_locked_out: true }],
		[200, { ...preview, total: 1 }],
		[200, danger],
		[202, preview],
		[409, preview],
		[409, { ...danger, blocked_users: [{ ...admin, address: 'other@example.test' }] }],
		[409, { ...danger, would_block_admins: 0, admin_users: [] }],
		[409, { ...danger, blocked_users: [{ id: 2, address: 'user@example.test', is_admin: false }] }],
		[409, { ...danger, blocked_users: [{ ...admin, is_admin: 'false' }] }],
		[409, { ...danger, shown: 2, total: 2, would_block_users: 2, blocked_users: [admin, admin] }]
	])('blocks inconsistent preview %i %j', async (status, body) => {
		request.mockResolvedValueOnce(response(body, status));
		render(PromoteDialog, { props: dialogProps() });
		expect(request).not.toHaveBeenCalled();
		screen.getByTestId('promote-check-impact').click();
		expect(await screen.findByTestId('promote-impact-error')).toBeTruthy();
		expect(screen.queryByTestId('promote-safe-banner')).toBeNull();
		expect(confirmButton().disabled).toBe(true);
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('cannot satisfy typed confirmation with an empty policy name', async () => {
		request.mockResolvedValueOnce(response(danger, 409));
		render(PromoteDialog, { props: { ...dialogProps(), policyName: '' } });
		screen.getByTestId('promote-check-impact').click();
		const ack = await screen.findByRole('checkbox');
		ack.click();
		await tick();
		expect((ack as HTMLInputElement).checked).toBe(true);
		expect(confirmButton().disabled).toBe(true);
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('does not enforce when Enter commits an IME composition in the confirmation field', async () => {
		request.mockResolvedValueOnce(response(danger, 409))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const props = dialogProps();
		render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		(await screen.findByRole('checkbox')).click();
		const input = screen.getByRole('textbox') as HTMLInputElement;
		input.value = props.policyName;
		input.dispatchEvent(new Event('input', { bubbles: true }));
		await tick();
		expect(confirmButton().disabled).toBe(false);

		const enter = { key: 'Enter', bubbles: true, cancelable: true };
		const composing = new KeyboardEvent('keydown', { ...enter, isComposing: true });
		input.dispatchEvent(composing);
		expect(composing.defaultPrevented).toBe(false);
		expect(request).toHaveBeenCalledTimes(1);

		input.dispatchEvent(new KeyboardEvent('keydown', enter));
		await tick();
		expect(request).toHaveBeenCalledTimes(2);
		expect(props.onEnforced).toHaveBeenCalledTimes(1);
	});

	it('requires a fresh check for a new policy and accepts a structured lockout preview', async () => {
		request.mockResolvedValueOnce(response(preview)).mockResolvedValueOnce(response(danger, 409));
		const props = dialogProps();
		const { rerender } = render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		await screen.findByTestId('promote-safe-banner');
		expect(confirmButton().disabled).toBe(false);
		await rerender({ ...props, policyId: 9 });
		expect(screen.getByTestId('promote-idle')).toBeTruthy();
		expect(confirmButton().disabled).toBe(true);
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(1);
		screen.getByTestId('promote-check-impact').click();
		expect(await screen.findByTestId('promote-danger-admins')).toBeTruthy();
		expect(screen.getByTestId('promote-admin-user').textContent).toContain(admin.address);
		expect(confirmButton().disabled).toBe(true);
		expect(request).toHaveBeenLastCalledWith('/admin/conditional-access/policies/9/promote',
			expect.objectContaining({ body: JSON.stringify({ confirm: false }) }));
	});

	it.each(['preview', 'submission', 'completion'])('guards %s when the policy changes before the reset effect runs', async (phase) => {
		let complete!: (res: Response) => void;
		const pending = new Promise<Response>((resolve) => { complete = resolve; });
		request.mockResolvedValueOnce(response(preview)).mockReturnValueOnce(pending);
		const props = dialogProps();
		const policy = writable(props.policyId);
		const selected = fromStore(policy);
		const dialog = mount(PromoteDialog, {
			target: document.body,
			props: { ...props, get policyId() { return selected.current; } }
		});
		try {
			await tick();
			const check = screen.getByTestId('promote-check-impact');
			if (phase === 'preview') {
				policy.set(9);
				check.click();
				await tick();
				expect(request).not.toHaveBeenCalled();
				expect(confirmButton().disabled).toBe(true);
				return;
			}
			check.click();
			await screen.findByTestId('promote-safe-banner');
			const confirm = confirmButton();
			expect(confirm.disabled).toBe(false);
			if (phase === 'submission') {
				policy.set(9);
				confirm.click();
				expect(request).toHaveBeenCalledTimes(1);
			} else {
				confirm.click();
				await tick();
				expect(request).toHaveBeenCalledTimes(2);
				complete(new Response(null, { status: 204 }));
				policy.set(9);
				await pending;
			}
			await tick();
			expect(props.onEnforced).not.toHaveBeenCalled();
			expect(screen.getByTestId('promote-idle')).toBeTruthy();
			expect(confirmButton().disabled).toBe(true);
		} finally {
			await unmount(dialog);
		}
	});

	it('shows the uncapped admin list even when the blocked user sample is empty', async () => {
		request.mockResolvedValueOnce(response({ ...danger, blocked_users: [], shown: 0 }, 409));
		render(PromoteDialog, { props: dialogProps() });
		expect(request).not.toHaveBeenCalled();
		screen.getByTestId('promote-check-impact').click();
		expect((await screen.findByTestId('promote-admin-user')).textContent).toContain(admin.address);
		expect(screen.queryByTestId('promote-overflow')).toBeNull();
		expect(confirmButton().disabled).toBe(true);
	});

	it('counts visible admins outside the sample without counting overlapping admins twice', async () => {
		request.mockResolvedValueOnce(response({
			...danger, would_block_users: 4, total: 4, would_block_admins: 2, shown: 2,
			admin_users: [admin, { ...admin, id: 2, address: 'second@example.test' }],
			blocked_users: [admin, { id: 3, address: 'user@example.test', is_admin: false }]
		}, 409));
		render(PromoteDialog, { props: dialogProps() });
		screen.getByTestId('promote-check-impact').click();
		const overflow = await screen.findByTestId('promote-overflow');
		expect(screen.getAllByTestId('promote-admin-user')).toHaveLength(2);
		expect(screen.getAllByTestId('promote-blocked-user')).toHaveLength(1);
		expect(overflow.textContent).toContain(t('admin.ca.promote.showing_n_of_total', { shown: '3', total: '4' }));
	});

	it.each([200, 202, 204])('consumes the preview once and distinguishes HTTP %i', async (status) => {
		request.mockResolvedValueOnce(response(preview)).mockResolvedValueOnce(new Response(null, { status }));
		const props = dialogProps();
		render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		await screen.findByTestId('promote-safe-banner');
		confirmButton().click();
		await tick();
		if (status === 202) {
			expect(await screen.findByTestId('promote-error')).toBeTruthy();
			expect(props.onEnforced).not.toHaveBeenCalled();
		} else {
			expect(props.onEnforced).toHaveBeenCalledTimes(1);
		}
		expect(confirmButton().disabled).toBe(true);
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('uses the first nonblank error string when a promotion is denied', async () => {
		request.mockResolvedValueOnce(response(preview)).mockImplementationOnce(async (_path, options) => {
			const { onError } = options as { onError: (res: Response) => Promise<string> };
			const denied = response({ hint: {}, detail: '   ', message: 'Policy denied' }, 403);
			throw new Error(await onError(denied));
		});
		const props = dialogProps();
		render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		await screen.findByTestId('promote-safe-banner');
		confirmButton().click();
		expect((await screen.findByTestId('promote-error')).textContent).toContain('Policy denied');
		expect(props.onEnforced).not.toHaveBeenCalled();
		expect(confirmButton().disabled).toBe(true);
	});

	it('requires a fresh preview after losing the promotion response', async () => {
		request.mockResolvedValueOnce(response(preview))
			.mockRejectedValueOnce(new Error('Response lost'))
			.mockResolvedValueOnce(response(danger, 409));
		const props = dialogProps();
		render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		await screen.findByTestId('promote-safe-banner');
		confirmButton().click();
		expect(await screen.findByTestId('promote-error')).toBeTruthy();
		expect(props.onEnforced).not.toHaveBeenCalled();
		expect(confirmButton().disabled).toBe(true);
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(2);
		screen.getByTestId('promote-check-impact').click();
		expect(await screen.findByTestId('promote-danger-admins')).toBeTruthy();
		expect(request).toHaveBeenLastCalledWith('/admin/conditional-access/policies/8/promote',
			expect.objectContaining({ body: JSON.stringify({ confirm: false }) }));
		expect(screen.queryByTestId('promote-error')).toBeNull();
		expect(confirmButton().disabled).toBe(true);
	});

	it('preserves typed confirmation and a pending promotion across same-policy refreshes', async () => {
		let complete!: (res: Response) => void;
		const pending = new Promise<Response>((resolve) => { complete = resolve; });
		request.mockResolvedValueOnce(response(danger, 409)).mockReturnValueOnce(pending);
		const props = dialogProps();
		const policy = writable({ name: props.policyName });
		const selected = fromStore(policy);
		const dialog = mount(PromoteDialog, {
			target: document.body,
			props: { ...props, get policyName() { return selected.current.name; } }
		});
		try {
			await tick();
			screen.getByTestId('promote-check-impact').click();
			(await screen.findByRole('checkbox')).click();
			const input = screen.getByRole('textbox') as HTMLInputElement;
			input.value = props.policyName;
			input.dispatchEvent(new Event('input', { bubbles: true }));
			policy.set({ name: props.policyName });
			await tick();
			expect(confirmButton().disabled).toBe(false);
			confirmButton().click();
			policy.set({ name: props.policyName });
			await tick();
			expect(confirmButton().disabled).toBe(true);
			expect((screen.getByTestId('promote-cancel') as HTMLButtonElement).disabled).toBe(true);
			complete(new Response(null, { status: 204 }));
			await pending;
			await tick();
			expect(props.onEnforced).toHaveBeenCalledTimes(1);
			expect(request).toHaveBeenCalledTimes(2);
		} finally {
			await unmount(dialog);
		}
	});

	it('does not apply a late promotion completion to a different actor', async () => {
		let complete!: (res: Response) => void;
		const pending = new Promise<Response>((resolve) => { complete = resolve; });
		request.mockResolvedValueOnce(response(preview)).mockReturnValueOnce(pending);
		const props = dialogProps();
		const { rerender } = render(PromoteDialog, { props });
		screen.getByTestId('promote-check-impact').click();
		await screen.findByTestId('promote-safe-banner');
		confirmButton().click();
		expect(request).toHaveBeenCalledTimes(2);
		await rerender({ ...props, actorAddress: 'other@example.test' });
		complete(new Response(null, { status: 204 }));
		await pending;
		await tick();
		expect(props.onEnforced).not.toHaveBeenCalled();
		expect(screen.getByTestId('promote-idle')).toBeTruthy();
		expect(confirmButton().disabled).toBe(true);
	});
});
