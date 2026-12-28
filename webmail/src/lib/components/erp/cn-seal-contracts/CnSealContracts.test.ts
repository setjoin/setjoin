import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import CnSealContracts from './CnSealContracts.svelte';
import { fixture, tombstone } from './sealLedger.fixtures';
import type { SealPreview } from './sealLedger';

const { context, snapshot, entry, usage } = fixture();
const props = { enabled: true, companyContext: context, snapshot };
const fetchSpy = vi.fn();
const status = () => screen.getByRole('status');
const select = () => screen.getByRole('combobox');
const note = () => screen.getByRole('textbox');
const preview = () => screen.getByRole('button', { name: 'Preview entry' });

async function edit() {
	await fireEvent.change(select(), { target: { value: entry.id } });
	await fireEvent.input(note(), { target: { value: '  Reviewed locally  ' } });
}

function expectBlankDraft() {
	expect(select()).toHaveValue('');
	expect(note()).toHaveValue('');
	expect(note()).toBeDisabled();
	expect(preview()).toBeDisabled();
}

describe('CN seal ledger preview', () => {
	beforeEach(() => {
		setLocale('en');
		vi.stubGlobal('fetch', fetchSpy.mockClear());
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		setLocale('en');
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('renders nothing by default and distinguishes an empty ledger from denied access', async () => {
		const view = render(CnSealContracts, { companyContext: context, snapshot });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ ...props, snapshot: { ...snapshot, entries: [] } });
		expect(status()).toHaveTextContent('No seal requests for this company.');
		await view.rerender({ ...props, snapshot: tombstone });
		expect(status()).toHaveTextContent('Record unavailable');
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('announces validation and sends the exact selected signed version before clearing', async () => {
		const onPreview = vi.fn<(value: SealPreview) => void>();
		render(CnSealContracts, { ...props, onPreview });
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('Please select a signed contract');
		expectBlankDraft();
		await fireEvent.change(select(), { target: { value: entry.id } });
		expect(live).toHaveTextContent('Please enter a review note.');
		await fireEvent.input(note(), { target: { value: '   ' } });
		expect(preview()).toBeDisabled();
		await fireEvent.input(note(), { target: { value: '  Reviewed locally  ' } });
		expect(live).toHaveTextContent('Ready for review');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			contractId: entry.id, approvalId: entry.approval.id, sealId: entry.seal.id,
			pdfSetReceiptId: entry.pdfSet.id, driveVersionId: entry.driveVersion.id,
			signedSha256: entry.pdfSet.signedSha256, note: 'Reviewed locally'
		});
		expect(live).toHaveTextContent('Preview prepared. The ledger is unchanged.');
		expectBlankDraft();
		expect(screen.getByText('Reviewed locally')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Close preview' }));
		expect(screen.queryByText('Reviewed locally')).toBeNull();
	});

	it('shows the recorded operator and signed digest without offering a second use', () => {
		render(CnSealContracts, { ...props, snapshot: { ...snapshot, entries: [{ ...entry, usage }] } });
		const region = screen.getByRole('region');
		expect(region).toHaveTextContent('Seal use recorded');
		expect(region).toHaveTextContent(usage.operator);
		expect(region).toHaveTextContent(entry.pdfSet.signedSha256);
		expect(region).toHaveTextContent(entry.seal.custodian);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps revoked rows opaque alongside visible rows and clears the completed preview', async () => {
		const view = render(CnSealContracts, props);
		await edit();
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('Preview prepared');
		const remaining = {
			...entry, id: 'contract-b', number: 'CN-0043', counterparty: 'Example Logistics',
			approval: { ...entry.approval, contractId: 'contract-b', id: 'approval-b' },
			pdfSet: null, driveVersion: null
		};
		await view.rerender({
			...props,
			snapshot: { ...snapshot, entries: [{ ...entry, driveVersion: tombstone }, remaining] }
		});
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(screen.getByText('Record unavailable')).toBeInTheDocument();
		expect(screen.getByText('Approved, awaiting signature')).toBeInTheDocument();
		expect(view.container).not.toHaveTextContent(entry.number);
		expect(view.container).not.toHaveTextContent('Reviewed locally');
		expect(view.container).not.toHaveTextContent(entry.pdfSet.signedSha256);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('withholds unverified evidence and removes all metadata on linked revocation', async () => {
		const view = render(CnSealContracts, props);
		await edit();
		await view.rerender({
			...props, snapshot: { ...snapshot, entries: [{ ...entry, pdfSet: tombstone }] }
		});
		expect(status()).toHaveTextContent('Record unavailable');
		for (const value of [
			entry.id, entry.number, entry.counterparty, entry.seal.name, entry.purpose, entry.approval.id,
			entry.driveVersion.id, entry.pdfSet.signedSha256, 'Reviewed locally'
		]) expect(view.container.innerHTML).not.toContain(value);
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender(props);
		expectBlankDraft();
		const changed = { ...entry, pdfSet: { ...entry.pdfSet, verified: false } };
		await view.rerender({ ...props, snapshot: { ...snapshot, entries: [changed] } });
		expect(screen.getByText(/Check the approval/)).toBeInTheDocument();
		expect(view.container).not.toHaveTextContent(entry.pdfSet.signedSha256);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('drops drafts on company and identity changes even when contract IDs repeat', async () => {
		const view = render(CnSealContracts, props);
		await edit();
		const other = fixture('company-b');
		await view.rerender({ ...props, companyContext: other.context });
		expect(status()).toHaveTextContent('Record unavailable');
		expect(view.container).not.toHaveTextContent(entry.number);
		await view.rerender({ enabled: true, companyContext: other.context, snapshot: other.snapshot });
		expectBlankDraft();
		await edit();
		const next = fixture('company-b', 'reviewer-b');
		await view.rerender({ enabled: true, companyContext: next.context, snapshot: next.snapshot });
		expectBlankDraft();
		await edit();
		await view.rerender(props);
		expectBlankDraft();
	});

	it('clears drafts after a capability downgrade, revocation or gate closure', async () => {
		const view = render(CnSealContracts, props);
		await edit();
		await view.rerender({ ...props, companyContext: { ...context, capability: 'read' } });
		expect(status()).toHaveTextContent('read-only');
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender(props);
		expectBlankDraft();
		await edit();
		await view.rerender({ ...props, companyContext: { ...context, capability: 'revoked' } });
		expect(status()).toHaveTextContent('Record unavailable');
		expect(view.container).not.toHaveTextContent(entry.counterparty);
		await view.rerender(props);
		expectBlankDraft();
		await edit();
		await view.rerender({ ...props, enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender(props);
		expectBlankDraft();
	});

	it('switches localized headings, status and UTC dates in place without losing input', async () => {
		render(CnSealContracts, props);
		const region = screen.getByRole('region', { name: 'Corporate seal ledger and electronic contracts' });
		expect(region).toHaveAttribute('lang', 'en');
		await edit();
		for (const [language, title, ready] of [
			['zh', '用印台账与电子合同', '待核对'],
			['de', 'Siegelbuch und elektronische Verträge', 'Bereit zur Prüfung']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(screen.getByRole('heading', { level: 2, name: title })).toBeInTheDocument();
			expect(status()).toHaveTextContent(ready);
			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(entry.pdfSet.signedAt);
			expect(region).toHaveTextContent(`${date} UTC`);
			expect(note()).toHaveValue('  Reviewed locally  ');
			expect(select()).toHaveValue(entry.id);
		}
	});

	it('preserves a failed draft for retry and ignores late completion after revocation', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onPreview = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private details'))
			.mockReturnValueOnce(pending);
		const view = render(CnSealContracts, { ...props, onPreview });
		await edit();
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('Please try again');
		expect(view.container).not.toHaveTextContent('private details');
		expect(note()).toHaveValue('  Reviewed locally  ');
		await fireEvent.click(preview());
		expect(preview()).toBeDisabled();
		expect(status()).toHaveTextContent('Preparing preview');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(2);
		await view.rerender({ ...props, snapshot: tombstone, onPreview });
		await view.rerender({ ...props, onPreview });
		finish();
		await pending;
		await tick();
		expectBlankDraft();
		expect(status()).toHaveTextContent('Please select');
		expect(view.container).not.toHaveTextContent('Reviewed locally');
	});
});
