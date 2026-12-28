import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import CnSealContracts from './CnSealContracts.svelte';
import { copy } from './copy';
import { fixture } from './sealLedger.fixtures';
import type { SealContract, SealPreview } from './sealLedger';

const ui = copy.zh;
const { enabled, context, snapshot, entry, usage } = fixture();
const { approval, pdfSet, driveVersion } = entry;
const status = () => screen.getByRole('status');
const select = () => screen.getByRole('combobox', { name: ui.contract });
const note = () => screen.getByRole('textbox', { name: ui.note });
const preview = () => screen.getByRole('button', { name: ui.preview });

function props(...entries: SealContract[]) {
	return { enabled, companyContext: context, snapshot: { ...snapshot, entries } };
}

async function choose(value: string) {
	await fireEvent.change(select(), { target: { value } });
}

async function writeNote(value: string) {
	await fireEvent.input(note(), { target: { value } });
}

describe('CN seal and electronic contract review (#1989)', () => {
	beforeEach(() => setLocale('zh'));

	afterEach(() => {
		cleanup();
		setLocale('en');
	});

	it('opens review only after signing and closes it when the host records use', async () => {
		const unsigned = { ...entry, pdfSet: null, driveVersion: null };
		const onPreview = vi.fn<(value: SealPreview) => void>();
		const view = render(CnSealContracts, {
			...props({ ...unsigned, approval: { ...approval, decision: 'pending', approvedAt: null } }),
			onPreview
		});
		expect(screen.getByRole('listitem')).toHaveTextContent(ui.pending);
		expect(status()).toHaveTextContent(ui.noEligible);
		expect(screen.queryByRole('combobox')).toBeNull();

		await view.rerender({ ...props(unsigned), onPreview });
		expect(screen.getByRole('listitem')).toHaveTextContent(ui.unsigned);
		expect(screen.queryByRole('combobox')).toBeNull();

		// The three events can share one timestamp when the host batches updates.
		const signed = { ...entry, approval: { ...approval, approvedAt: pdfSet.signedAt } };
		await view.rerender({ ...props(signed), onPreview });
		expect(screen.getByRole('listitem')).toHaveTextContent(ui.ready);
		await choose(entry.id);
		await writeNote('核对完成');
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent(ui.done);
		expect(screen.getByText('核对完成')).toBeInTheDocument();
		expect(screen.getByRole('listitem')).toHaveTextContent(ui.ready);

		const recorded = { ...signed, usage: { ...usage, recordedAt: pdfSet.signedAt } };
		await view.rerender({ ...props(recorded), onPreview });
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent(ui.recorded);
		expect(row).toHaveTextContent(usage.operator);
		expect(row).toHaveTextContent(driveVersion.sha256);
		expect(status()).toHaveTextContent(ui.noEligible);
		expect(screen.queryByText('核对完成')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('hides a foreign row with a reused ID and blocks review if both rows become visible', async () => {
		const foreign = fixture('company-b').entry;
		const other = { ...foreign, number: 'CN-0099', counterparty: 'Other Trading' };
		const onPreview = vi.fn<(value: SealPreview) => void>();
		const view = render(CnSealContracts, { ...props(other, entry), onPreview });
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(screen.getByText(ui.unavailable)).toBeInTheDocument();
		expect(view.container).not.toHaveTextContent(other.counterparty);
		expect(screen.getAllByRole('option')).toHaveLength(2);
		await choose(entry.id);
		await writeNote('待确认');
		expect(preview()).toBeEnabled();

		const duplicate = { ...entry, number: other.number, counterparty: other.counterparty };
		await view.rerender({ ...props(duplicate, entry), onPreview });
		expect(status()).toHaveTextContent(ui.unavailable);
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ ...props(entry), onPreview });
		expect(select()).toHaveValue('');
		expect(note()).toHaveValue('');
		expect(onPreview).not.toHaveBeenCalled();
	});

	it.each<[string, Partial<SealContract>]>([
		['fractional byte count', {
			pdfSet: { ...pdfSet, signedBytes: 1.5 }, driveVersion: { ...driveVersion, byteLength: 1.5 }
		}],
		['imprecise byte count', {
			pdfSet: { ...pdfSet, signedBytes: 2 ** 53 }, driveVersion: { ...driveVersion, byteLength: 2 ** 53 }
		}],
		['approval at epoch zero', { approval: { ...approval, approvedAt: 0 } }],
		['fractional signing time', { pdfSet: { ...pdfSet, signedAt: pdfSet.signedAt + 0.5 } }],
		['out-of-range recording time', { usage: { ...usage, recordedAt: 8_640_000_000_000_001 } }],
		['denied approval with signed evidence', {
			approval: { ...approval, decision: 'rejected', approvedAt: null }
		}]
	])('withholds evidence for %s', (_, changes) => {
		render(CnSealContracts, props({ ...entry, ...changes }));
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent(entry.number);
		expect(row).toHaveTextContent(ui.mismatch);
		expect(row).not.toHaveTextContent(pdfSet.signer);
		expect(row).not.toHaveTextContent(driveVersion.id);
		expect(row).not.toHaveTextContent(pdfSet.signedSha256);
		expect(status()).toHaveTextContent(ui.noEligible);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('clears the first draft and accepts exactly 240 characters for the second contract', async () => {
		const digest = 'c'.repeat(64);
		const second = {
			...entry, id: 'contract-b', number: 'CN-0043',
			seal: { ...entry.seal, id: 'seal-b' },
			approval: { ...approval, id: 'approval-b', contractId: 'contract-b', sealId: 'seal-b' },
			pdfSet: { ...pdfSet, id: 'receipt-b', approvalId: 'approval-b', signedSha256: digest },
			driveVersion: { ...driveVersion, id: 'version-b', sha256: digest }
		} satisfies SealContract;
		const onPreview = vi.fn<(value: SealPreview) => void>();
		render(CnSealContracts, { ...props(entry, second), onPreview });
		await choose(entry.id);
		await writeNote('仅供第一份合同');
		expect(preview()).toBeEnabled();
		await choose(second.id);
		expect(note()).toHaveValue('');
		expect(note()).toHaveAttribute('maxlength', '240');
		expect(preview()).toBeDisabled();

		const limit = '核对'.repeat(120);
		await writeNote(limit + ' ');
		expect(note()).toHaveValue(limit + ' ');
		expect(status()).toHaveTextContent(ui.enterNote);
		expect(preview()).toBeDisabled();
		await writeNote(limit);
		await fireEvent.click(preview());
		expect(onPreview.mock.calls).toStrictEqual([[{
			contractId: second.id, sealId: second.seal.id, approvalId: second.approval.id,
			pdfSetReceiptId: second.pdfSet.id, driveVersionId: second.driveVersion.id,
			signedSha256: digest, note: limit
		}]]);
		expect(status()).toHaveTextContent(ui.done);
		expect(screen.getByText(limit)).toBeInTheDocument();
	});

	it('ignores an old preview while a replacement version of the same contract is busy', async () => {
		let finishOld!: () => void;
		let finishNew!: () => void;
		const oldPreview = new Promise<void>((resolve) => { finishOld = resolve; });
		const newPreview = new Promise<void>((resolve) => { finishNew = resolve; });
		const onPreview = vi.fn<(value: SealPreview) => Promise<void>>()
			.mockReturnValueOnce(oldPreview)
			.mockReturnValueOnce(newPreview);
		const view = render(CnSealContracts, { ...props(entry), onPreview });
		await choose(entry.id);
		await writeNote('旧版本');
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent(ui.busy);

		const digest = 'd'.repeat(64);
		const replacement = {
			...entry,
			pdfSet: { ...pdfSet, id: 'receipt-new', signedSha256: digest },
			driveVersion: { ...driveVersion, id: 'version-new', sha256: digest }
		};
		await view.rerender({ ...props(replacement), onPreview });
		expect(select()).toHaveValue('');
		expect(note()).toHaveValue('');
		await choose(entry.id);
		await writeNote('新版本');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(2);
		finishOld();
		await oldPreview;
		await tick();
		expect(status()).toHaveTextContent(ui.busy);
		expect(note()).toHaveValue('新版本');
		expect(preview()).toBeDisabled();
		expect(view.container).not.toHaveTextContent(pdfSet.signedSha256);

		finishNew();
		await newPreview;
		await tick();
		expect(status()).toHaveTextContent(ui.done);
		expect(screen.getByText('新版本')).toBeInTheDocument();
		expect(screen.getAllByText(digest)).toHaveLength(2);
	});
});
