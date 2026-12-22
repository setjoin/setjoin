import { describe, it, expect, vi, beforeEach, beforeAll, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { clearToasts, Toast } from '$lib/components/ui';
import { stubFetchRoutes } from '$lib/test-utils';
import { formatDateTime, setLocale } from '$lib/i18n';
import type { MyRole } from '$lib/admin/client';

const NOW = Date.now();

const ROLES: MyRole[] = [
	// standing (always-on)
	{ roleGroupId: 1, name: 'Auditor', eligible: false, activatedUntil: null, expiresAt: null, policy: { maxDurationMinutes: 480, requireJustification: false } },
	// eligible · dormant
	{ roleGroupId: 2, name: 'Super Admin', eligible: true, activatedUntil: null, expiresAt: null, policy: { maxDurationMinutes: 60, requireJustification: true } },
	// active (well over the 5-min band)
	{ roleGroupId: 3, name: 'Compliance Admin', eligible: true, activatedUntil: new Date(NOW + 45 * 60_000).toISOString(), expiresAt: null, policy: { maxDurationMinutes: 120, requireJustification: false } },
	// expiring (≤5 min)
	{ roleGroupId: 4, name: 'Help Desk', eligible: true, activatedUntil: new Date(NOW + 3 * 60_000).toISOString(), expiresAt: null, policy: { maxDurationMinutes: 60, requireJustification: false } },
];

describe('My roles surface', () => {
	let MyRolesPage: typeof import('./+page.svelte').default;

	beforeAll(async () => {
		MyRolesPage = (await import('./+page.svelte')).default;
	}, 30_000);

	beforeEach(() => vi.restoreAllMocks());
	afterEach(() => {
		cleanup();
		clearToasts();
		setLocale('en');
		vi.unstubAllGlobals();
	});

	async function activateSuperAdmin() {
		const row = await screen.findByRole('listitem');
		await fireEvent.click(within(row).getByRole('button', { name: /Activate/ }));
		const dialog = await screen.findByRole('dialog', { name: 'Activate Super Admin' });
		await fireEvent.input(within(dialog).getByRole('textbox'), { target: { value: 'Scheduled review' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Activate' }));
	}

	it('renders the four states with the right status', async () => {
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, ROLES]]);
		const { container } = render(MyRolesPage);
		await screen.findByText('Auditor');

		// One pill per state, with the dot+icon+label classes.
		expect(container.querySelectorAll('.jit-status--standing').length).toBe(1);
		expect(container.querySelectorAll('.jit-status--dormant').length).toBe(1);
		expect(container.querySelectorAll('.jit-status--active').length).toBe(1);
		expect(container.querySelectorAll('.jit-status--expiring').length).toBe(1);

		const text = container.textContent ?? '';
		expect(text).toMatch(/Standing/);
		expect(text).toMatch(/Eligible · dormant/);
		expect(text).toMatch(/min left/); // active + expiring share the countdown label

		// The dormant role carries the concept tooltip trigger; standing/active do not.
		expect(container.querySelectorAll('.jit-info').length).toBe(1);

		// Polite live region exists for the countdown announcement.
		expect(container.querySelector('[aria-live="polite"]')).not.toBeNull();
	});

	it('does not deny standing access in the live summary or the activation banner', async () => {
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, ROLES.slice(0, 2)]]);
		render(MyRolesPage);
		expect(await screen.findByText('Auditor')).toBeVisible();
		expect(screen.getByText('Standing')).toBeVisible();
		expect(screen.getByText('Eligible · dormant')).toBeVisible();
		expect(screen.queryByText(/No admin roles active|You hold no active admin powers/)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Activate a role' })).not.toBeInTheDocument();
	});

	it('waits for the initial read and only reports an empty result after a successful retry', async () => {
		let fail!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { fail = resolve; });
		const read = vi.fn().mockReturnValueOnce(pending).mockResolvedValueOnce([]);
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, read]]);
		render(MyRolesPage);
		const empty = 'You have no admin role assignments yet.';
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByText(empty)).not.toBeInTheDocument();
		fail(new Response(null, { status: 500 }));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByText(empty)).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(empty)).toBeVisible();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /Activate/ })).not.toBeInTheDocument();
	});

	it.each([
		[403, /permission to view your roles/i],
		[404, /feature disabled/i],
		[503, /service temporarily unavailable/i]
	] as const)('keeps HTTP %i distinct from no assignments', async (status, message) => {
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, new Response(null, { status })]]);
		render(MyRolesPage);
		expect(await screen.findByText(message)).toBeVisible();
		expect(screen.queryByText('You have no admin role assignments yet.')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /Activate/ })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
	});

	it('retains a pending receipt on the page after the dialog closes without confirming access', async () => {
		const request = vi.fn().mockResolvedValue(new Response(
			JSON.stringify({ status: 'pending_approval', pendingApproval: true }), { status: 202 }
		));
		const read = vi.fn().mockResolvedValue([ROLES[1]]);
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, read], [/\/api\/admin\/me\/roles\/2\/activate$/, request]]);
		render(Toast);
		render(MyRolesPage);
		await activateSuperAdmin();
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText(/Super Admin.*pending approval/i)).toBeVisible();
		expect(await screen.findByText('Eligible · dormant')).toBeVisible();
		expect(screen.queryByText(/Super Admin activated|Active ·/)).not.toBeInTheDocument();
		expect(read).toHaveBeenCalledTimes(2);
		expect(request).toHaveBeenCalledOnce();
	});

	it('keeps the pending receipt through a slow read and a temporary failure, but clears it on denial', async () => {
		let finish!: (response: Response) => void;
		const delayed = new Promise<Response>((resolve) => { finish = resolve; });
		const read = vi.fn()
			.mockResolvedValueOnce([ROLES[1]])
			.mockReturnValueOnce(delayed)
			.mockResolvedValueOnce(new Response(null, { status: 403 }))
			.mockResolvedValueOnce([ROLES[1]]);
		const submit = vi.fn().mockResolvedValue(new Response(
			JSON.stringify({ status: 'pending_approval', pendingApproval: true }), { status: 202 }
		));
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, read], [/\/api\/admin\/me\/roles\/2\/activate$/, submit]]);
		render(MyRolesPage);
		await activateSuperAdmin();
		await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
		const receipt = /Super Admin.*pending approval/i;
		expect(screen.getByText(receipt)).toBeVisible();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		finish(new Response(null, { status: 503 }));
		expect(await screen.findByText(/service temporarily unavailable/i)).toBeVisible();
		expect(screen.getByText(receipt)).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/permission to view your roles/i)).toBeVisible();
		expect(screen.queryByText(receipt)).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Super Admin')).toBeVisible();
		expect(screen.queryByText(receipt)).not.toBeInTheDocument();
		expect(submit).toHaveBeenCalledOnce();
	});

	it('shows the actual activated window and allows the active assignment to be ended', async () => {
		const until = new Date(Date.now() + 32 * 60_000).toISOString();
		const active = { ...ROLES[1], activatedUntil: until };
		const read = vi.fn().mockResolvedValueOnce([ROLES[1]]).mockResolvedValueOnce([active]).mockResolvedValue([ROLES[1]]);
		stubFetchRoutes([
			[/\/api\/admin\/me\/roles$/, read],
			[/\/api\/admin\/me\/roles\/2\/activate$/, { activatedUntil: until }],
			[/\/api\/admin\/me\/roles\/2\/deactivate$/, {}]
		]);
		render(Toast);
		render(MyRolesPage);
		await activateSuperAdmin();
		expect(await screen.findByText(/Super Admin activated/i)).toBeVisible();
		const end = await screen.findByRole('button', { name: /Deactivate/ });
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent(/Active · \d+ min left/);
		expect(row.querySelector('time')).toHaveAttribute('datetime', until);
		await fireEvent.click(end);
		expect(await screen.findByText('Eligible · dormant')).toBeVisible();
		expect(screen.queryByText(/window ended/)).not.toBeInTheDocument();
	});

	it('keeps a refused request in the dialog with its reason and no activation receipt', async () => {
		stubFetchRoutes([
			[/\/api\/admin\/me\/roles$/, [ROLES[1]]],
			[/\/api\/admin\/me\/roles\/2\/activate$/, new Response(
				JSON.stringify({ detail: 'Role no longer eligible' }), { status: 400 }
			)]
		]);
		render(Toast);
		render(MyRolesPage);
		await activateSuperAdmin();
		expect(await screen.findByText('Role no longer eligible')).toBeVisible();
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(screen.getByRole('textbox')).toHaveValue('Scheduled review');
		expect(screen.queryByText(/Super Admin activated/)).not.toBeInTheDocument();
	});

	it('never presents a malformed activation or grant as active or actionable', async () => {
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, [
			{ ...ROLES[2], activatedUntil: 'bad date' },
			{ ...ROLES[1], expiresAt: 'bad date' },
		]]]);
		render(MyRolesPage);
		expect(await screen.findByText('Compliance Admin')).toBeVisible();
		for (const row of screen.getAllByRole('listitem')) {
			expect(row).toHaveTextContent(/unavailable/i);
			expect(row).not.toHaveTextContent(/NaN|Invalid Date/);
			expect(within(row).queryByRole('button', { name: /Activate|Deactivate|Extend/ })).not.toBeInTheDocument();
		}
	});

	it('keeps the active role visible after a failed deactivation without sending duplicate requests', async () => {
		let finish!: (response: Response) => void;
		const delayed = new Promise<Response>((resolve) => { finish = resolve; });
		const stop = vi.fn().mockReturnValue(delayed);
		stubFetchRoutes([
			[/\/api\/admin\/me\/roles$/, [ROLES[2]]],
			[/\/api\/admin\/me\/roles\/3\/deactivate$/, stop]
		]);
		render(MyRolesPage);
		const end = await screen.findByRole('button', { name: /Deactivate/ });
		end.click();
		end.click();
		await waitFor(() => expect(end).toBeDisabled());
		finish(new Response(null, { status: 503 }));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.getByRole('listitem')).toHaveTextContent('Compliance Admin');
		expect(screen.queryByText('You have no admin role assignments yet.')).not.toBeInTheDocument();
		expect(stop).toHaveBeenCalledOnce();
	});

	it('exposes each full name and local expiry when several long role names need narrow-screen wrapping', async () => {
		setLocale('de');
		const windows = [18, 44].map((minutes, i) => ({
			...ROLES[2], roleGroupId: 20 + i, name: 'Berechtigungsprüfung'.repeat(8) + i,
			activatedUntil: new Date(Date.now() + minutes * 60_000).toISOString(),
		}));
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, windows]]);
		render(MyRolesPage);
		const rows = await screen.findAllByRole('listitem');
		expect(rows).toHaveLength(2);
		for (const [i, role] of windows.entries()) {
			expect(rows[i]).toHaveTextContent(role.name);
			const time = rows[i].querySelector('time');
			expect(time).toHaveAttribute('datetime', role.activatedUntil);
			expect(time?.textContent).toContain(formatDateTime(role.activatedUntil));
		}
	});
});
