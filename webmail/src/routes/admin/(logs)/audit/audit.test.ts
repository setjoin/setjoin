// webmail/src/routes/admin/(logs)/audit/audit.test.ts
// Task 8: verify-integrity view — TDD (RED → GREEN)
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeNavigate, goto } from '$app/navigation';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';

// ── module mocks (hoisted — same pattern as welcomeForm.svelte.test.ts) ──
const mockFetchAuditLog = vi.fn();
const mockExportAuditCSV = vi.fn();
const mockVerifyAuditChain = vi.fn();
const mockGetAuditPolicy = vi.fn();
const mockPutAuditPolicy = vi.fn();

vi.mock('$lib/admin/client', () => ({
	fetchAuditLog: (...a: unknown[]) => mockFetchAuditLog(...a),
	exportAuditCSV: (...a: unknown[]) => mockExportAuditCSV(...a),
	verifyAuditChain: (...a: unknown[]) => mockVerifyAuditChain(...a),
	getAuditPolicy: (...a: unknown[]) => mockGetAuditPolicy(...a),
	putAuditPolicy: (...a: unknown[]) => mockPutAuditPolicy(...a),
	// Passthrough for any other named exports the component might import
}));

import AuditPage from './+page.svelte';

// ── helpers ───────────────────────────────────────────────────────────

function makeAuditItem(id: number) {
	return {
		id,
		occurredAt: `2026-06-24T10:00:${String(id % 60).padStart(2, '0')}Z`,
		userId: 1,
		userEmail: 'admin@test.local',
		ip: '127.0.0.1',
		action: 'user.create',
		targetType: 'user',
		targetId: id,
		notes: `note ${id}`,
	};
}

function setAuditItems(items: ReturnType<typeof makeAuditItem>[]) {
	mockFetchAuditLog.mockResolvedValue({ items, total: items.length });
}

function verdict(item: ReturnType<typeof makeAuditItem>, valid = true) {
	return { id: item.id, valid, occurredAt: item.occurredAt, action: item.action };
}

function chainFor(items: ReturnType<typeof makeAuditItem>[], invalidIds: readonly number[] = []) {
	return items.map(item => verdict(item, !invalidIds.includes(item.id)));
}

function grantAuditAccess(permissions: string[] = ['audit.read', 'audit.export']) {
	const userId = 11;
	const email = 'reviewer-' + userId + '@example.test';
	user.set({ userId, email, accountType: 'member', isAdmin: true, hasMailbox: true });
	authenticated.set(true);
	authInitializing.set(false);
	jmapSession.set({
		username: email, state: 'fixture', accounts: {}, primaryAccounts: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['logs'], permissions } } }
	});
	sessionResolved.set(true);
}

async function mountAudit(permissions?: string[]) {
	grantAuditAccess(permissions);
	return render(AuditPage);
}

async function clickVerify() {
	const button = screen.getByRole('button', { name: /verify integrity/i });
	await waitFor(() => expect(button).toBeEnabled());
	await fireEvent.click(button);
}

afterEach(() => {
	cleanup();
	resetStores();
	sessionResolved.set(false);
});

// ── tests ──────────────────────────────────────────────────────────────

describe('Audit page — verify integrity', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		setLocale('en');
		mockExportAuditCSV.mockResolvedValue(new Blob(['csv'], { type: 'text/csv' }));
		mockGetAuditPolicy.mockResolvedValue({ level: 'lean', reasonRequiredAreas: [] });
		mockPutAuditPolicy.mockResolvedValue(undefined);
		mockVerifyAuditChain.mockResolvedValue({ chain: [] });
	});

	it('shows Verify integrity button when log has entries', async () => {
		setAuditItems([makeAuditItem(10), makeAuditItem(11)]);
		await mountAudit();
		await waitFor(() => {
			expect(screen.getByRole('button', { name: /verify integrity/i })).toBeEnabled();
		});
	});

	it('disables Verify integrity button when log is empty', async () => {
		setAuditItems([]);
		await mountAudit();
		expect(await screen.findByText(/no audit entries/i)).toBeVisible();
		await waitFor(() => {
			const btn = screen.getByRole('button', { name: /verify integrity/i });
			expect(btn).toBeDisabled();
		});
		expect(mockVerifyAuditChain).not.toHaveBeenCalled();
	});

	it('clicking Verify requests the displayed min/max id-range and reports no records as incomplete', async () => {
		const items = [makeAuditItem(5), makeAuditItem(8), makeAuditItem(12)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: [] });

		await mountAudit();
		await clickVerify();

		await waitFor(() => {
			expect(mockVerifyAuditChain).toHaveBeenCalledWith(5, 12); // min(id)=5, max(id)=12
		});
		await waitFor(() => expect(screen.getByText(/no verification records were returned/i)).toBeVisible());
		expect(screen.queryByText(/chain intact/i)).toBeNull();
	});

	it('shows Verifying spinner text while in-flight and renders the result only after resolution', async () => {
		const items = [makeAuditItem(1), makeAuditItem(2)];
		setAuditItems(items);
		let resolveVerify!: (v: object) => void;
		mockVerifyAuditChain.mockReturnValue(new Promise((res) => { resolveVerify = res; }));

		await mountAudit();
		await clickVerify();

		await waitFor(() => {
			expect(screen.getByText(/verifying rows 1.*2/i)).toBeVisible();
		});
		expect(screen.queryByText(/chain intact/i)).toBeNull();

		resolveVerify({ chain: chainFor(items) });
		await waitFor(() => {
			expect(screen.getByText(/chain intact.*rows 1.*2.*verified/i)).toBeVisible();
		});
		expect(screen.getAllByLabelText(/^valid$/i)).toHaveLength(2);
	});

	it('complete contiguous inclusive range — shows verified success banner and valid labels', async () => {
		const items = [makeAuditItem(3), makeAuditItem(4)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: chainFor(items) });

		await mountAudit();
		await clickVerify();

		await waitFor(() => {
			expect(screen.getByText(/chain intact.*rows 3.*4.*verified/i)).toBeVisible();
		});
		expect(screen.queryByText(/tamper detected|verification incomplete/i)).toBeNull();
		// ✓ labels (aria-label="valid") present for each row
		const validLabels = screen.getAllByLabelText(/^valid$/i);
		expect(validLabels.length).toBe(2);
		expect(screen.queryByLabelText(/^invalid$/i)).toBeNull();
	});

	it('tamper result — danger banner names the first broken row', async () => {
		const items = [makeAuditItem(20), makeAuditItem(21), makeAuditItem(22)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: chainFor(items, [21, 22]) });

		await mountAudit();
		await clickVerify();

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent(/tamper detected/i);
			expect(screen.getByRole('alert')).toHaveTextContent(/chain breaks at row 21/i);
		});
		expect(screen.getByLabelText(/^valid$/i)).toBeInTheDocument();
		expect(screen.getAllByLabelText(/^invalid$/i)).toHaveLength(2);
	});

	it('tamper result — banner has aria-live="assertive"', async () => {
		const items = [makeAuditItem(30), makeAuditItem(31)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: chainFor(items, [31]) });

		await mountAudit();
		await clickVerify();

		await waitFor(() => expect(screen.getByText(/chain breaks at row 31/i)).toBeVisible());
		const banner = screen.getByRole('alert');
		expect(banner.getAttribute('aria-live')).toBe('assertive');
	});

	it('tamper result — Export evidence button is present', async () => {
		const items = [makeAuditItem(40), makeAuditItem(41)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: chainFor(items, [41]) });

		await mountAudit();
		await clickVerify();

		await waitFor(() => {
			expect(screen.getByText(/chain breaks at row 41/i)).toBeVisible();
			expect(screen.getByRole('button', { name: /export evidence/i })).toBeEnabled();
		});
	});

	it('tamper result — INVALID aria-labels on broken rows', async () => {
		const items = [makeAuditItem(50), makeAuditItem(51)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: chainFor(items, [51]) });

		await mountAudit();
		await clickVerify();

		await waitFor(() => expect(screen.getByText(/chain breaks at row 51/i)).toBeVisible());
		expect(screen.getByLabelText(/^valid$/i)).toBeInTheDocument();
		expect(screen.getByLabelText(/^invalid$/i)).toBeInTheDocument();
	});

	it('verify uses id-range not filters — calls with min/max id of loaded rows', async () => {
		// Non-contiguous ids to prove we use min/max not count/offset
		const items = [makeAuditItem(100), makeAuditItem(200), makeAuditItem(300)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: [] });

		await mountAudit();
		await clickVerify();

		await waitFor(() => expect(mockVerifyAuditChain).toHaveBeenCalledWith(100, 300));
		await waitFor(() => expect(screen.getByText(/no verification records were returned/i)).toBeVisible());
		expect(screen.queryByText(/chain intact/i)).toBeNull();
	});

	it('reports incomplete verification when the returned chain has a gap', async () => {
		const items = [makeAuditItem(5), makeAuditItem(6), makeAuditItem(7)];
		setAuditItems(items);
		mockVerifyAuditChain.mockResolvedValue({ chain: [verdict(items[0]), verdict(items[2])] });

		await mountAudit();
		await clickVerify();

		await waitFor(() => expect(mockVerifyAuditChain).toHaveBeenCalledWith(5, 7));
		await waitFor(() => expect(screen.getByText(/full coverage could not be confirmed/i)).toBeVisible());
		expect(screen.queryByText(/chain intact/i)).toBeNull();
		expect(screen.queryByText(/tamper detected/i)).toBeNull();
		expect(screen.getByRole('table')).toBeVisible();
	});
});

describe('Audit page — restricted states', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		setLocale('en');
		mockExportAuditCSV.mockResolvedValue(new Blob(['csv'], { type: 'text/csv' }));
		mockGetAuditPolicy.mockResolvedValue({ level: 'lean', reasonRequiredAreas: [] });
		mockPutAuditPolicy.mockResolvedValue(undefined);
		mockVerifyAuditChain.mockResolvedValue({ chain: [] });
	});

	it('explains the missing export grant and keeps the read-only list visible', async () => {
		const items = [makeAuditItem(7)];
		setAuditItems(items);
		await mountAudit(['audit.read']);
		await screen.findByText('note 7');
		const note = screen.getByText(/export csv requires audit.export/i);
		const exportButton = screen.getByRole('button', { name: /^export csv$/i });
		expect(exportButton).toBeDisabled();
		expect(note).toBeVisible();
		expect(exportButton).toHaveAttribute('aria-describedby', note.id);
		expect(screen.getByRole('row', { name: /note 7/ })).toBeVisible();
	});

	it('renders a restricted state and reads neither the list nor the policy without audit.read', async () => {
		await mountAudit(['security.write']);
		await tick();
		expect(screen.getByText(/audit read access is required/i)).toBeVisible();
		expect(screen.queryByText(/no audit entries/i)).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(mockFetchAuditLog).not.toHaveBeenCalled();
		expect(mockGetAuditPolicy).not.toHaveBeenCalled();
	});
});

// ── Policy editor tests (Task 9) ──────────────────────────────────────────────

describe('Audit page — policy editor', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		setLocale('en');
		mockExportAuditCSV.mockResolvedValue(new Blob(['csv'], { type: 'text/csv' }));
		mockVerifyAuditChain.mockResolvedValue({ chain: [] });
		setAuditItems([makeAuditItem(1)]);
		// Default: lean policy, no reason-required areas
		mockGetAuditPolicy.mockResolvedValue({ level: 'lean', reasonRequiredAreas: [] });
		mockPutAuditPolicy.mockResolvedValue(undefined);
	});

	it('renders the policy editor card', async () => {
		await mountAudit();
		await waitFor(() => {
			expect(screen.getByText(/audit policy/i)).toBeInTheDocument();
		});
	});

	it('shows the prominent reassurance line', async () => {
		await mountAudit();
		await waitFor(() => {
			expect(screen.getByText(/lean still logs/i)).toBeInTheDocument();
		});
	});

	it('shows lean and full level controls', async () => {
		await mountAudit();
		await waitFor(() => {
			expect(screen.getByRole('radio', { name: /lean/i })).toBeInTheDocument();
			expect(screen.getByRole('radio', { name: /full/i })).toBeInTheDocument();
		});
	});

	it('Save button is disabled when policy is unmodified (not dirty)', async () => {
		await mountAudit();
		await waitFor(() => screen.getByText(/audit policy/i));
		// The save button should not be present / disabled when policy matches server
		const saves = screen.queryAllByRole('button', { name: /save/i });
		// Either absent or disabled
		for (const save of saves) {
			expect(save).toBeDisabled();
		}
	});

	it('switching level to full makes policy dirty and enables Save', async () => {
		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /full/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /full/i }));

		await waitFor(() => {
			const saveBtn = screen.getByRole('button', { name: /save/i });
			expect(saveBtn).not.toBeDisabled();
		});
	});

	it('raising from lean to full saves directly (no confirm dialog)', async () => {
		// lean → full is a coverage raise, should save without a dialog
		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /full/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /full/i }));
		await waitFor(() => screen.getByRole('button', { name: /save/i }));
		await fireEvent.click(screen.getByRole('button', { name: /save/i }));

		await waitFor(() => {
			expect(mockPutAuditPolicy).toHaveBeenCalledWith({
				level: 'full',
				reasonRequiredAreas: [],
				reason: '',
			});
		});
		// No confirm dialog should appear
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('lowering from full to lean opens a confirm dialog with a required reason', async () => {
		mockGetAuditPolicy.mockResolvedValue({ level: 'full', reasonRequiredAreas: [] });

		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /lean/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /lean/i }));
		await waitFor(() => screen.getByRole('button', { name: /save/i }));
		await fireEvent.click(screen.getByRole('button', { name: /save/i }));

		await waitFor(() => {
			expect(screen.getByRole('dialog')).toBeInTheDocument();
			// Reason field must be present in the dialog
			expect(screen.getByLabelText(/reason/i)).toBeInTheDocument();
		});
	});

	it('confirm dialog: submit disabled while reason is empty', async () => {
		mockGetAuditPolicy.mockResolvedValue({ level: 'full', reasonRequiredAreas: [] });

		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /lean/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /lean/i }));
		await waitFor(() => screen.getByRole('button', { name: /save/i }));
		await fireEvent.click(screen.getByRole('button', { name: /save/i }));

		await waitFor(() => screen.getByRole('dialog'));

		// "Confirm" / "Save" submit inside dialog is disabled because reason is empty
		const confirmBtns = screen.getAllByRole('button', { name: /confirm|apply/i });
		for (const b of confirmBtns) {
			expect(b).toBeDisabled();
		}
	});

	it('confirm dialog: providing a reason enables submit and calls putAuditPolicy', async () => {
		mockGetAuditPolicy.mockResolvedValue({ level: 'full', reasonRequiredAreas: [] });

		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /lean/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /lean/i }));
		await waitFor(() => screen.getByRole('button', { name: /save/i }));
		await fireEvent.click(screen.getByRole('button', { name: /save/i }));

		await waitFor(() => screen.getByRole('dialog'));

		const reasonField = screen.getByLabelText(/reason/i);
		await fireEvent.input(reasonField, { target: { value: 'reducing verbosity per ops request' } });

		const confirmBtn = screen.getByRole('button', { name: /confirm|apply/i });
		expect(confirmBtn).not.toBeDisabled();
		await fireEvent.click(confirmBtn);

		await waitFor(() => {
			expect(mockPutAuditPolicy).toHaveBeenCalledWith({
				level: 'lean',
				reasonRequiredAreas: [],
				reason: 'reducing verbosity per ops request',
			});
		});
	});

	it('guards dirty audit policy changes with useUnsavedGuard Dialog', async () => {
		mockGetAuditPolicy.mockResolvedValue({ level: 'full', reasonRequiredAreas: [] });
		await mountAudit();
		await waitFor(() => screen.getByRole('radio', { name: /lean/i }));

		await fireEvent.click(screen.getByRole('radio', { name: /lean/i }));
		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');

		const cancel = vi.fn();
		navCb!({ cancel, to: { url: new URL('/admin/system', window.location.origin) }, type: 'link' });
		expect(cancel).toHaveBeenCalledTimes(1);

		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/admin/system'));
	});
});
