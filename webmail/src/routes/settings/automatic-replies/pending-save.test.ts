import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';

afterEach(() => vi.unstubAllGlobals());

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
