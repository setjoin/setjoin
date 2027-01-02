import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import PdfRedactionAuditGate from './PdfRedactionAuditGate.svelte';
import { redactionAuditModel, type RedactionAudit } from './redactionAuditModel';

const currentRevision = 'copy-7';
const clean = {
	revision: currentRevision,
	status: 'completed',
	method: 'true_burn',
	passed: true,
	fauxRedactionCount: 0,
	recoverableTextCount: 0
} as const satisfies RedactionAudit;

const blocked = [
	{ status: 'missing', audit: undefined, message: 'Run the redaction audit' },
	{ status: 'missing', audit: null, message: 'Run the redaction audit' },
	{ status: 'errored', audit: { ...clean, status: 'errored' }, message: 'failed to finish' },
	{ status: 'in_progress', audit: { ...clean, status: 'in_progress' }, message: 'Wait for' },
	{ status: 'stale', audit: { ...clean, revision: 'copy-6' }, message: 'copy has changed' },
	{ status: 'invalid', audit: { ...clean, fauxRedactionCount: -1 }, message: 'invalid' },
	{ status: 'invalid', audit: { ...clean, fauxRedactionCount: 0.5 }, message: 'invalid' },
	{ status: 'faux', audit: { ...clean, fauxRedactionCount: 1 }, message: 'faux redactions' },
	{ status: 'rejected', audit: { ...clean, passed: false }, message: 'permanent removal' },
	{ status: 'rejected', audit: { ...clean, method: 'overlay' }, message: 'permanent removal' },
	{ status: 'rejected', audit: { ...clean, visualOnly: true }, message: 'permanent removal' },
	{ status: 'rejected', audit: { ...clean, recoverableTextCount: 1 }, message: 'permanent removal' }
] as const;

afterEach(cleanup);

describe('redactionAuditModel', () => {
	it('admits a passing burn with both counts zero for this exact revision', () => {
		expect(redactionAuditModel({ currentRevision, audit: clean })).toEqual({
			canSave: true, status: 'verified', revision: currentRevision
		});
	});

	it.each(blocked)('blocks $status evidence ($audit)', ({ audit, status }) => {
		expect(redactionAuditModel({ currentRevision, audit })).toEqual({ canSave: false, status });
	});

	it.each([
		-1, 0.01, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1,
		'0', false, null, undefined, {}, []
	])('rejects malformed counts on either field (case %#, %o)', (value) => {
		for (const key of ['fauxRedactionCount', 'recoverableTextCount']) {
			const audit = { ...clean, [key]: value };
			expect(redactionAuditModel({ currentRevision, audit })).toEqual({
				canSave: false, status: 'invalid'
			});
		}
	});

	it('never treats matching absent or blank revisions as proof, or normalizes a mismatch', () => {
		for (const revision of ['', '  ', null, undefined, 0]) {
			const input = { currentRevision, audit: { ...clean } };
			Reflect.set(input, 'currentRevision', revision);
			Reflect.set(input.audit, 'revision', revision);
			expect(redactionAuditModel(input).canSave).toBe(false);
		}
		for (const revision of ['COPY-7', 'copy-7 ', 'copy-8']) {
			expect(redactionAuditModel({ currentRevision, audit: { ...clean, revision } }).canSave)
				.toBe(false);
		}
	});

	it('requires explicit completion, boolean success and all fields of the receipt', () => {
		for (const key of Object.keys(clean)) {
			const audit = { ...clean };
			Reflect.deleteProperty(audit, key);
			expect(redactionAuditModel({ currentRevision, audit }).canSave).toBe(false);
		}
		for (const change of [{ status: 'unknown' }, { passed: 1 }, { passed: 'true' }, { visualOnly: 0 }]) {
			const audit = { ...clean };
			Object.assign(audit, change);
			expect(redactionAuditModel({ currentRevision, audit }).canSave).toBe(false);
		}
	});

	it('rejects inherited or computed evidence without invoking getters', () => {
		const inherited = { ...clean };
		Reflect.deleteProperty(inherited, 'fauxRedactionCount');
		Object.setPrototypeOf(inherited, { fauxRedactionCount: 0 });
		const computed = Object.defineProperty({ ...clean }, 'passed', {
			get() { throw new Error('Unexpected audit getter'); }
		});
		for (const audit of [inherited, computed]) {
			expect(redactionAuditModel({ currentRevision, audit }).canSave).toBe(false);
		}
	});
});

function setup(audit?: RedactionAudit | null) {
	const onSave = vi.fn<(revision: string) => void | Promise<void>>();
	const view = render(PdfRedactionAuditGate, { props: { currentRevision, audit, onSave } });
	const button = screen.getByRole('button', { name: 'Save redacted copy' });
	return { ...view, button, onSave };
}

describe('PdfRedactionAuditGate', () => {
	it.each(blocked)('announces and prevents $status saves ($audit)', async ({ audit, message }) => {
		const { button, onSave } = setup(audit);
		const alert = screen.getByRole('alert');
		expect(alert).toHaveAttribute('aria-live', 'assertive');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toHaveTextContent('Save blocked');
		expect(alert).toHaveTextContent(message);
		expect(button).toHaveAccessibleDescription(/Save blocked/);
		expect(button).toBeDisabled();
		button.focus();
		expect(button).not.toHaveFocus();
		for (const key of ['Enter', ' ']) {
			await fireEvent.keyDown(button, { key });
			await fireEvent.keyUp(button, { key });
		}
		await fireEvent.click(button);
		expect(onSave).not.toHaveBeenCalled();
	});

	it.each(['Enter', ' '])('uses native button activation for %j exactly once', async (key) => {
		const { button, onSave } = setup(clean);
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toBeEnabled();
		button.focus();
		expect(button).toHaveFocus();
		// jsdom does not synthesize the native click after an unhandled key.
		expect(await fireEvent.keyDown(button, { key })).toBe(true);
		if (key === ' ') expect(await fireEvent.keyUp(button, { key })).toBe(true);
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledExactlyOnceWith(currentRevision);
	});

	it('revokes an approval on edit, ignores late evidence and requires a new clean audit', async () => {
		const { button, rerender, onSave } = setup();
		const alert = screen.getByRole('alert');
		const status = screen.getByRole('status');
		expect(button).toBeDisabled();
		await rerender({ audit: clean });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Audit passed');
		expect(alert).toHaveTextContent(/^$/);
		expect(button).toHaveAccessibleDescription(/Audit passed/);
		expect(button).toBeEnabled();

		const revision = 'copy-8';
		await rerender({ currentRevision: revision });
		expect(alert).toHaveTextContent('copy has changed');
		expect(status).toHaveTextContent(/^$/);
		await fireEvent.click(button);
		await rerender({ audit: { revision, status: 'in_progress' } });
		expect(button).toBeDisabled();
		await rerender({ audit: { ...clean } });
		expect(button).toBeDisabled();
		expect(onSave).not.toHaveBeenCalled();

		await rerender({ audit: { ...clean, revision } });
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledExactlyOnceWith(revision);
		await rerender({ audit: null });
		expect(button).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('Run the redaction audit');
	});

	it('blocks duplicate submissions and never reopens saving on a stale completion', async () => {
		const { button, onSave, rerender } = setup(clean);
		let finish!: () => void;
		onSave.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Saving');
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledTimes(1);
		await rerender({ currentRevision: 'copy-8' });
		finish();
		await tick();
		expect(button).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('copy has changed');
	});

	it('keeps a newly audited revision waiting without announcing the previous save as its own', async () => {
		const { button, onSave, rerender } = setup(clean);
		let fail!: (error: Error) => void;
		onSave.mockReturnValueOnce(new Promise<void>((_, reject) => { fail = reject; }));
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledExactlyOnceWith(currentRevision);
		expect(button).toHaveAccessibleDescription(/Saving the redacted copy/);

		const revision = 'copy-8';
		await rerender({ currentRevision: revision, audit: { ...clean, revision } });
		expect(button).toBeDisabled();
		expect(button).toHaveAccessibleDescription(/Waiting for the previous save/);
		expect(screen.getByRole('status')).not.toHaveTextContent('Saving the redacted copy');
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledOnce();

		fail(new Error('Previous save failed'));
		await waitFor(() => expect(button).toBeEnabled());
		expect(screen.getByRole('alert')).toHaveTextContent(/^$/);
		expect(button).not.toHaveAccessibleDescription(/Waiting/);
		await fireEvent.click(button);
		expect(onSave).toHaveBeenNthCalledWith(2, revision);
	});

	it('announces save failures without exposing details and permits a verified retry', async () => {
		const { button, onSave } = setup(clean);
		onSave.mockRejectedValueOnce(new Error('backend detail'));
		await fireEvent.click(button);
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Could not save');
		expect(alert).not.toHaveTextContent('backend detail');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(alert).toHaveTextContent(/^$/);
	});
});
