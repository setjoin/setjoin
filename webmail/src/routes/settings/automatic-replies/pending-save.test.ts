import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';

afterEach(() => vi.unstubAllGlobals());

it.each([false, true])('requires a new duration after disabling undated replies (changed while saving: %s)', async changed => {
	const pending = Promise.withResolvers<Response>();
	const request = vi.fn().mockResolvedValueOnce(Response.json({
		enabled: true, subject: 'Original', body_internal: 'Back Monday', body_internal_html: '',
		body_external: '', body_external_html: '', external_audience: 'none',
		start_date: null, end_date: null
	})).mockReturnValueOnce(pending.promise);
	vi.stubGlobal('fetch', request);
	render(Page);
	const toggle = await screen.findByRole('switch');
	const duration = screen.getByLabelText(/how long/i);
	const save = screen.getByTestId('ar-save');
	expect(duration).toHaveValue('indefinite');
	await fireEvent.click(toggle);
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(2));
	if (changed) {
		await fireEvent.change(duration, { target: { value: 'range' } });
		await fireEvent.change(duration, { target: { value: 'indefinite' } });
	}
	pending.resolve(Response.json({ status: 'saved' }));
	await waitFor(() => expect(save).toBeEnabled());
	expect(duration).toHaveValue(changed ? 'indefinite' : '');
	expect(window.dispatchEvent(new Event('beforeunload', { cancelable: true }))).toBe(!changed);
	await fireEvent.click(toggle);
	if (changed) expect(save).toBeEnabled();
	else expect(save).toBeDisabled();
	expect(request).toHaveBeenCalledTimes(2);
});

it('guards a reverted subject until the pending automatic reply update is refused', async () => {
	const pending = Promise.withResolvers<Response>();
	const request = vi.fn().mockResolvedValueOnce(Response.json({
		enabled: true, subject: 'Original', body_internal: 'Back Monday', body_internal_html: '',
		body_external: '', body_external_html: '', external_audience: 'none',
		start_date: null, end_date: null
	})).mockReturnValueOnce(pending.promise);
	vi.stubGlobal('fetch', request);
	render(Page);
	const subject = await screen.findByLabelText('Subject');
	const unload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
	expect(unload()).toBe(true);
	await fireEvent.input(subject, { target: { value: 'Submitted' } });
	await fireEvent.click(screen.getByTestId('ar-save'));
	await waitFor(() => expect(request).toHaveBeenCalledWith(
		'/api/user/automatic-replies', expect.objectContaining({ method: 'PUT' })
	));
	await fireEvent.input(subject, { target: { value: 'Original' } });
	expect(unload()).toBe(false);

	pending.resolve(Response.json({ detail: 'Update refused' }, { status: 400 }));
	expect(await screen.findByRole('alert')).toHaveTextContent('Update refused');
	expect(subject).toHaveValue('Original');
	expect(unload()).toBe(true);
});
