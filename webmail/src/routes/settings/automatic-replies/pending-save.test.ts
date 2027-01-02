import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';

afterEach(() => vi.unstubAllGlobals());

it('preserves unchanged reply HTML and retires it against the submitted text after a save', async () => {
	const rich = {
		enabled: true, subject: 'Away', body_internal: 'Back Monday', body_internal_html: '<b>Back Monday</b>',
		body_external: 'Out of office', body_external_html: '<p>Out of office</p>', external_audience: 'contacts',
		start_date: null, end_date: null
	};
	const pending = Promise.withResolvers<Response>();
	const request = vi.fn().mockResolvedValueOnce(Response.json(rich))
		.mockReturnValueOnce(pending.promise).mockImplementation(() => Promise.resolve(Response.json({ status: 'saved' })));
	vi.stubGlobal('fetch', request);
	render(Page);
	const subject = await screen.findByLabelText('Subject');
	const internal = screen.getByLabelText('Reply to people inside my organization');
	const external = screen.getByLabelText('Reply to external senders');
	const save = screen.getByTestId('ar-save');
	await fireEvent.input(subject, { target: { value: 'Vacation' } });
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(2));
	expect(JSON.parse(request.mock.calls[1][1].body)).toEqual({ ...rich, subject: 'Vacation' });

	await fireEvent.input(internal, { target: { value: 'Back Tuesday' } });
	pending.resolve(Response.json({ status: 'saved' }));
	await waitFor(() => expect(save).toBeEnabled());
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
	expect(JSON.parse(request.mock.calls[2][1].body)).toMatchObject({
		body_internal: 'Back Tuesday', body_internal_html: '', body_external_html: rich.body_external_html
	});
	await waitFor(() => expect(save).toBeEnabled());
	await fireEvent.input(internal, { target: { value: rich.body_internal } });
	await fireEvent.input(external, { target: { value: 'Unavailable' } });
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(4));
	expect(JSON.parse(request.mock.calls[3][1].body)).toMatchObject({
		body_internal_html: '', body_external: 'Unavailable', body_external_html: ''
	});
});

it('does not restore hidden external HTML after opting out during a pending save', async () => {
	const pending = Promise.withResolvers<Response>();
	const request = vi.fn().mockResolvedValueOnce(Response.json({
		enabled: true, subject: 'Away', body_internal: 'Back Monday', body_internal_html: '',
		body_external: 'Public', body_external_html: '<b>Public</b>', external_audience: 'contacts',
		start_date: null, end_date: null
	})).mockReturnValueOnce(pending.promise).mockResolvedValueOnce(Response.json({ status: 'saved' }));
	vi.stubGlobal('fetch', request);
	render(Page);
	const audience = await screen.findByLabelText('Reply to people outside my organization');
	const save = screen.getByTestId('ar-save');
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(2));
	await fireEvent.change(audience, { target: { value: 'none' } });
	await fireEvent.change(audience, { target: { value: 'contacts' } });
	await fireEvent.input(screen.getByLabelText('Reply to external senders'), { target: { value: 'Public' } });
	pending.resolve(Response.json({ status: 'saved' }));
	await waitFor(() => expect(save).toBeEnabled());
	const unload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
	expect(unload()).toBe(false);
	await fireEvent.click(save);
	await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
	expect(JSON.parse(request.mock.calls[2][1].body)).toMatchObject({
		external_audience: 'contacts', body_external: 'Public', body_external_html: ''
	});
	await waitFor(() => expect(save).toBeEnabled());
	expect(unload()).toBe(true);
});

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
