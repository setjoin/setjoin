import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import MonthlyReportDraftRunner from './MonthlyReportDraftRunner.svelte';

type Options = ComponentProps<typeof MonthlyReportDraftRunner>;
type Receipt = Awaited<ReturnType<Options['onGenerate']>>;
type Verification = Awaited<ReturnType<Options['onVerify']>>;

const request = { runId: 'report-may-v3', folderId: 'finance-drafts' };
const saved: Receipt = { ...request, outcome: 'saved', draftId: 'draft-1', fileName: 'May.pdf' };
const missing: Verification = { ...request, outcome: 'missing' };
const generate = () => screen.getByRole('button', { name: 'Generate Draft' });
const verify = () => screen.getByRole('button', { name: 'Verify draft' });
const announcement = () => screen.getByRole('status');
const timeline = () => screen.getByRole('list', { name: 'Run timeline' });

function mount(overrides: Partial<Options> = {}) {
	const onGenerate = vi.fn<Options['onGenerate']>().mockResolvedValue(saved);
	const onVerify = vi.fn<Options['onVerify']>().mockResolvedValue(saved);
	const view = render(MonthlyReportDraftRunner, {
		runId: request.runId,
		workbookName: 'May.xlsx',
		formulaErrors: 0,
		approver: 'Alex',
		draftFolder: { id: request.folderId, name: 'Finance drafts' },
		interrupted: false,
		onGenerate,
		onVerify,
		...overrides
	});
	return { ...view, onGenerate, onVerify };
}

afterEach(cleanup);

describe('Monthly report PDF draft', () => {
	it('waits for an explicit action even when all checks pass', () => {
		const { onGenerate, onVerify } = mount();
		const checks = screen.getByRole('list', { name: /Workbook checks/ });
		expect(within(checks).getAllByRole('listitem')).toHaveLength(3);
		expect(checks).toHaveTextContent('Alex');
		expect(checks).toHaveTextContent('Finance drafts');
		expect(announcement()).toHaveAttribute('aria-live', 'polite');
		expect(announcement()).toHaveTextContent('Ready to generate');
		expect(generate()).toBeEnabled();
		expect(generate()).toHaveAccessibleDescription(/Nothing is sent/);
		expect(onGenerate).not.toHaveBeenCalled();
		expect(onVerify).not.toHaveBeenCalled();
	});

	it.each([
		{ formulaErrors: 2 }, { formulaErrors: null }, { formulaErrors: -1 },
		{ approver: '  ' }, { approver: null }, { draftFolder: null },
		{ draftFolder: { id: ' ', name: 'Drafts' } }, { draftFolder: { id: 'a', name: '' } },
		{ workbookName: ' ' }, { runId: '' }
	])('blocks generation with incomplete inputs %o', async invalid => {
		const { onGenerate } = mount(invalid);
		expect(generate()).toBeDisabled();
		await fireEvent.click(generate());
		expect(onGenerate).not.toHaveBeenCalled();
	});

	it('rechecks live approval without starting a run on approval changes', async () => {
		const { rerender, onGenerate } = mount();
		await rerender({ approver: null });
		expect(generate()).toBeDisabled();
		await rerender({ approver: 'Sam' });
		expect(generate()).toBeEnabled();
		expect(onGenerate).not.toHaveBeenCalled();
	});

	it('submits once, announces progress and leaves the saved draft locked', async () => {
		const { onGenerate, onVerify } = mount();
		const pending = Promise.withResolvers<Receipt>();
		onGenerate.mockReturnValueOnce(pending.promise);
		const trigger = generate();
		trigger.focus();
		trigger.click();
		trigger.click();
		await tick();
		expect(trigger).toBeDisabled();
		expect(announcement()).toHaveFocus();
		expect(announcement()).toHaveTextContent('Generating');
		expect(onGenerate).toHaveBeenCalledExactlyOnceWith(request);
		pending.resolve(saved);
		await pending.promise;
		await tick();
		expect(announcement()).toHaveTextContent('Saved May.pdf. Nothing was sent.');
		expect(generate()).toBeDisabled();
		expect(within(timeline()).getAllByRole('listitem').map(item => item.textContent)).toEqual([
			'Generating the PDF draft…', 'Saved May.pdf. Nothing was sent.'
		]);
		expect(onVerify).not.toHaveBeenCalled();
	});

	it('resumes after a remount by verifying an existing PDF without rewriting it', async () => {
		const first = mount();
		first.onGenerate.mockRejectedValueOnce(new Error('private diagnostic'));
		await fireEvent.click(generate());
		expect(announcement()).toHaveTextContent('A draft may already exist');
		expect(screen.queryByText(/private diagnostic/)).toBeNull();
		expect(generate()).toBeDisabled();
		first.unmount();

		const { onGenerate, onVerify } = mount({ interrupted: true });
		expect(generate()).toBeDisabled();
		expect(onVerify).not.toHaveBeenCalled();
		const pending = Promise.withResolvers<Verification>();
		onVerify.mockReturnValueOnce(pending.promise);
		const trigger = verify();
		trigger.click();
		trigger.click();
		await tick();
		expect(trigger).toBeDisabled();
		expect(onVerify).toHaveBeenCalledExactlyOnceWith(request);
		pending.resolve(saved);
		await pending.promise;
		await tick();
		expect(announcement()).toHaveTextContent('Verified May.pdf');
		expect(generate()).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Verify draft' })).toBeNull();
		expect(onGenerate).not.toHaveBeenCalled();
	});

	it('keeps a pending and completed run locked across checklist refreshes', async () => {
		const { onGenerate, rerender } = mount();
		const pending = Promise.withResolvers<Receipt>();
		onGenerate.mockReturnValueOnce(pending.promise);
		await fireEvent.click(generate());
		await rerender({ formulaErrors: 1 });
		await rerender({ formulaErrors: 0 });
		expect(screen.getByRole('button', { name: 'Generating…' })).toBeDisabled();
		pending.resolve(saved);
		await pending.promise;
		await tick();
		await rerender({ approver: 'Sam' });
		expect(announcement()).toHaveTextContent('Saved May.pdf');
		expect(generate()).toBeDisabled();
		expect(onGenerate).toHaveBeenCalledExactlyOnceWith(request);
	});

	it('requires verification when generation returns a receipt for another run', async () => {
		const { onGenerate, onVerify } = mount();
		onGenerate.mockResolvedValueOnce({ ...saved, runId: 'other', fileName: 'Other.pdf' });
		await fireEvent.click(generate());
		expect(announcement()).toHaveTextContent('does not match');
		expect(timeline()).not.toHaveTextContent('Other.pdf');
		expect(generate()).toBeDisabled();
		expect(verify()).toBeEnabled();
		expect(onVerify).not.toHaveBeenCalled();
	});

	it('requires another click and current sign-off after confirming a missing draft', async () => {
		const { rerender, onGenerate, onVerify } = mount({ interrupted: true, approver: null });
		onVerify.mockResolvedValueOnce(missing);
		await fireEvent.click(verify());
		expect(announcement()).toHaveTextContent('No draft was found');
		expect(generate()).toBeDisabled();
		await rerender({ approver: 'Sam' });
		expect(generate()).toBeEnabled();
		expect(onGenerate).not.toHaveBeenCalled();
		await fireEvent.click(generate());
		expect(onGenerate).toHaveBeenCalledExactlyOnceWith(request);
		expect(generate()).toBeDisabled();
	});

	it('requires another verification when a new interruption follows a missing draft', async () => {
		const { rerender, onGenerate, onVerify } = mount({ interrupted: true });
		onVerify.mockResolvedValueOnce(missing);
		await fireEvent.click(verify());
		expect(generate()).toBeEnabled();
		await rerender({ interrupted: false });
		await rerender({ interrupted: true });
		expect(generate()).toBeDisabled();
		await fireEvent.click(generate());
		expect(onGenerate).not.toHaveBeenCalled();
		await fireEvent.click(verify());
		expect(onVerify).toHaveBeenCalledTimes(2);
		expect(announcement()).toHaveTextContent('Verified May.pdf');
		expect(generate()).toBeDisabled();
	});

	it('discards a missing reply when a newer interruption arrives during verification', async () => {
		const { rerender, onGenerate, onVerify } = mount({ interrupted: true });
		const pending = Promise.withResolvers<Verification>();
		onVerify.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(missing);
		await fireEvent.click(verify());
		await rerender({ interrupted: false });
		await rerender({ interrupted: true });
		expect(screen.getByRole('button', { name: 'Verifying…' })).toBeDisabled();
		pending.resolve(missing);
		await pending.promise;
		await tick();
		expect(timeline()).not.toHaveTextContent('No draft was found');
		expect(generate()).toBeDisabled();
		await fireEvent.click(verify());
		expect(onVerify.mock.calls).toEqual([[request], [request]]);
		expect(generate()).toBeEnabled();
		expect(onGenerate).not.toHaveBeenCalled();
	});

	it('keeps an uncertain write blocked through a failed check and retries the same run', async () => {
		const { onGenerate, onVerify } = mount();
		onGenerate.mockRejectedValueOnce(new Error('interrupted'));
		onVerify.mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce(missing);
		generate().focus();
		await fireEvent.click(generate());
		expect(verify()).toHaveFocus();
		await fireEvent.click(verify());
		expect(announcement()).toHaveTextContent('Verification failed');
		expect(generate()).toBeDisabled();
		await fireEvent.click(verify());
		expect(generate()).toHaveFocus();
		expect(onGenerate).toHaveBeenCalledTimes(1);
		await fireEvent.click(generate());
		expect(onGenerate.mock.calls).toEqual([[request], [request]]);
		expect(announcement()).toHaveTextContent('Saved May.pdf');
	});

	it.each([
		{ ...missing, runId: 'other' }, { ...saved, folderId: 'other' },
		{ ...request, outcome: 'conflict' }, { ...saved, fileName: 'May.xlsx' }, { ...saved, draftId: '' }
	] satisfies Verification[])('keeps conflicting evidence blocked %o', async result => {
		const { onGenerate, onVerify } = mount({ interrupted: true });
		onVerify.mockResolvedValueOnce(result);
		await fireEvent.click(verify());
		expect(generate()).toBeDisabled();
		expect(verify()).toBeEnabled();
		expect(announcement()).not.toHaveTextContent('Verified');
		expect(onGenerate).not.toHaveBeenCalled();
	});

	it('rejects a coerced or control-bearing PDF name on generation and verification', async () => {
		const { onGenerate, onVerify } = mount();
		const malformed = { ...saved };
		Reflect.set(malformed, 'fileName', ['May.pdf']);
		onGenerate.mockResolvedValueOnce(malformed);
		await fireEvent.click(generate());
		expect(announcement()).toHaveTextContent('Could not confirm a single PDF');
		expect(generate()).toBeDisabled();
		onVerify.mockResolvedValueOnce({ ...saved, fileName: 'May\u0000.pdf' });
		await fireEvent.click(verify());
		expect(verify()).toBeEnabled();
		expect(generate()).toBeDisabled();
		expect(announcement()).toHaveTextContent('Could not confirm a single PDF');
		await fireEvent.click(verify());
		expect(announcement()).toHaveTextContent('Verified May.pdf');
		expect(onGenerate).toHaveBeenCalledOnce();
	});

	it('keeps verification and a missing-draft retry bound to the original folder', async () => {
		const { rerender, onGenerate, onVerify } = mount();
		const original = { id: request.folderId, name: 'Finance drafts' };
		const other = { id: 'other-drafts', name: 'Other drafts' };
		onGenerate.mockRejectedValueOnce(new Error('interrupted'));
		onVerify.mockResolvedValueOnce(missing);
		await fireEvent.click(generate());
		await rerender({ draftFolder: other });
		expect(verify()).toBeDisabled();
		await fireEvent.click(verify());
		expect(onVerify).not.toHaveBeenCalled();

		await rerender({ draftFolder: original });
		await fireEvent.click(verify());
		expect(onVerify).toHaveBeenCalledExactlyOnceWith(request);
		expect(generate()).toBeEnabled();
		await rerender({ draftFolder: other });
		expect(announcement()).toHaveTextContent('Restore the original draft folder');
		expect(generate()).toBeDisabled();
		await fireEvent.click(generate());
		expect(onGenerate).toHaveBeenCalledExactlyOnceWith(request);

		await rerender({ draftFolder: other, runId: 'other-run' });
		expect(generate()).toBeEnabled();
	});

	it('requires a fresh verification when the folder disappears before a missing reply', async () => {
		const { rerender, onGenerate, onVerify } = mount({ interrupted: true });
		const pending = Promise.withResolvers<Verification>();
		const originalReceipt = { ...saved };
		onVerify.mockReturnValueOnce(pending.promise);

		await fireEvent.click(verify());
		expect(onVerify).toHaveBeenCalledExactlyOnceWith(request);
		await rerender({ draftFolder: null });
		pending.resolve(missing);
		await pending.promise;
		await tick();

		expect(timeline()).toHaveTextContent('does not match');
		expect(timeline()).not.toHaveTextContent('No draft was found');
		expect(announcement()).toHaveTextContent('Restore the original workbook and draft folder to verify.');
		expect(verify()).toBeDisabled();
		expect(generate()).toBeDisabled();

		await rerender({ draftFolder: { id: request.folderId, name: 'Finance drafts' } });
		expect(announcement()).toHaveTextContent('does not match');
		expect(verify()).toBeEnabled();
		expect(generate()).toBeDisabled();
		await fireEvent.click(generate());
		expect(onGenerate).not.toHaveBeenCalled();
		expect(onVerify).toHaveBeenCalledTimes(1);

		await fireEvent.click(verify());
		expect(onVerify.mock.calls).toEqual([[request], [request]]);
		expect(announcement()).toHaveTextContent('Verified May.pdf. Nothing was sent.');
		expect(screen.queryByRole('button', { name: 'Verify draft' })).toBeNull();
		expect(generate()).toBeDisabled();
		expect(onGenerate).not.toHaveBeenCalled();
		expect(saved).toEqual(originalReceipt);
	});

	it('collapses recovery on Escape and returns focus without unlocking generation', async () => {
		const { onVerify } = mount({ interrupted: true });
		const toggle = screen.getByRole('button', { name: 'Resume interrupted run' });
		verify().focus();
		await fireEvent.keyDown(verify(), { key: 'Escape' });
		expect(toggle).toHaveFocus();
		expect(toggle).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('button', { name: 'Verify draft' })).toBeNull();
		expect(generate()).toBeDisabled();
		await fireEvent.click(toggle);
		expect(verify()).toBeEnabled();
		expect(onVerify).not.toHaveBeenCalled();
	});

	it('discards a late receipt when the workbook changes', async () => {
		const { onGenerate, rerender } = mount();
		const pending = Promise.withResolvers<Receipt>();
		onGenerate.mockReturnValueOnce(pending.promise);
		await fireEvent.click(generate());
		await rerender({ runId: 'report-june-v1', workbookName: 'June.xlsx', interrupted: true });
		pending.resolve(saved);
		await pending.promise;
		await tick();
		expect(timeline()).not.toHaveTextContent('May.pdf');
		expect(generate()).toBeDisabled();
		expect(verify()).toBeEnabled();
	});
});
