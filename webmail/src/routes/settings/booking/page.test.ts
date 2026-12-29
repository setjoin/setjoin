import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';
import BookingSettingsPage from './+page.svelte';

const { listBookingPages, upsertBookingPage, deleteBookingPage, BookingFeatureOffError } = vi.hoisted(() => {
	class BookingFeatureOffError extends Error {}
	return {
		listBookingPages: vi.fn(),
		upsertBookingPage: vi.fn(async () => ({ id: '1' })),
		deleteBookingPage: vi.fn(async () => {}),
		BookingFeatureOffError
	};
});

vi.mock('$lib/api/booking', () => ({
	listBookingPages,
	upsertBookingPage,
	deleteBookingPage,
	BookingFeatureOffError
}));

const SAMPLE_PAGE = {
	id: '1',
	slug: 'jane-30',
	title: '30 min chat',
	description: '',
	durationMinutes: 30,
	bufferMinutes: 0,
	maxPerDay: 8,
	minNoticeMinutes: 120,
	maxAdvanceDays: 60,
	availability: [{ dow: 1, start: '09:00', end: '17:00' }],
	questions: [],
	timezone: 'UTC',
	enabled: true
};

describe('/settings/booking (feature #6 owner settings)', () => {
	beforeEach(() => vi.clearAllMocks());
	afterEach(() => vi.unstubAllGlobals());

	it('shows the feature-off notice when the list call 404s (toggle disabled)', async () => {
		listBookingPages.mockRejectedValue(new BookingFeatureOffError('off'));
		render(BookingSettingsPage);
		await waitFor(() => {
			expect(screen.getByText('Booking pages are disabled by your administrator.')).toBeTruthy();
		});
	});

	it('shows an empty state with no pages', async () => {
		listBookingPages.mockResolvedValue([]);
		render(BookingSettingsPage);
		await waitFor(() => {
			expect(screen.getByText('You have no booking pages yet.')).toBeTruthy();
		});
	});

	it('lists an existing page', async () => {
		listBookingPages.mockResolvedValue([SAMPLE_PAGE]);
		render(BookingSettingsPage);
		await waitFor(() => expect(screen.getByText('30 min chat')).toBeTruthy());
		expect(screen.getByText('/book/jane-30')).toBeTruthy();
	});

	it('creating a page submits PUT with the typed slug/title', async () => {
		listBookingPages.mockResolvedValue([]);
		render(BookingSettingsPage);
		await waitFor(() => expect(screen.getByText('You have no booking pages yet.')).toBeTruthy());

		await fireEvent.click(screen.getByText('New booking page'));
		const titleInput = screen.getByLabelText('Page title') as HTMLInputElement;
		const slugInput = screen.getByLabelText('Link name') as HTMLInputElement;
		await fireEvent.input(titleInput, { target: { value: 'Intro call' } });
		await fireEvent.input(slugInput, { target: { value: 'intro-call' } });

		const saveButtons = screen.getAllByText('Save');
		await fireEvent.click(saveButtons[saveButtons.length - 1]);

		await waitFor(() => expect(upsertBookingPage).toHaveBeenCalledTimes(1));
		const call = upsertBookingPage.mock.calls[0] as unknown as [{ slug: string; title: string }];
		const payload = call[0];
		expect(payload.slug).toBe('intro-call');
		expect(payload.title).toBe('Intro call');
	});

	it('confirms deleting a booking page via localized Dialog instead of window.confirm', async () => {
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('window.confirm must not be called');
		});
		listBookingPages.mockResolvedValue([SAMPLE_PAGE]);
		render(BookingSettingsPage);
		await waitFor(() => expect(screen.getByText('30 min chat')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Delete page' }));
		const cancelDialog = await screen.findByRole('dialog');
		expect(cancelDialog).toHaveTextContent('/book/jane-30');
		await fireEvent.click(within(cancelDialog).getByRole('button', { name: 'Cancel' }));
		expect(deleteBookingPage).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Delete page' }));
		const confirmDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Delete page' }));
		await waitFor(() => expect(deleteBookingPage).toHaveBeenCalledWith('1'));
		expect(confirmSpy).not.toHaveBeenCalled();
	});
});

describe('booking availability and save feedback (#897)', () => {
	const zone = 'Europe/Berlin';
	const existing = { ...SAMPLE_PAGE, timezone: zone };
	const button = (name: string) => screen.getByRole('button', { name });
	const field = (name: RegExp) => screen.getByLabelText(name);
	const edit = async () => {
		render(BookingSettingsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
	};

	beforeEach(() => {
		vi.clearAllMocks();
		listBookingPages.mockReset().mockResolvedValue([existing]);
		upsertBookingPage.mockReset().mockResolvedValue({ id: '1' });
	});
	afterEach(() => vi.unstubAllGlobals());

	it('defaults new schedules to the browser zone but preserves the original zone and clocks on edit', async () => {
		render(BookingSettingsPage);
		await screen.findByText(existing.title);
		expect(document.body).toHaveTextContent(zone);
		await fireEvent.click(button('New booking page'));
		expect(document.body).toHaveTextContent(Intl.DateTimeFormat().resolvedOptions().timeZone);
		await fireEvent.click(button('Cancel'));
		await fireEvent.click(button('Edit'));
		expect(document.body).toHaveTextContent(zone);
		await fireEvent.click(screen.getByRole('switch', { name: 'Tuesday' }));
		await fireEvent.input(field(/Monday.*start time/i), { target: { value: '09:15' } });
		await fireEvent.input(field(/Tuesday.*end time/i), { target: { value: '16:45' } });
		const availability = [
			{ dow: 1, start: '09:15', end: '17:00' },
			{ dow: 2, start: '09:00', end: '16:45' },
		];
		listBookingPages.mockResolvedValueOnce([{ ...existing, availability }]);
		await fireEvent.submit(button('Save').closest('form')!);
		await waitFor(() => expect(upsertBookingPage).toHaveBeenCalledWith(expect.objectContaining({ timezone: zone, availability })));
		expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		expect(field(/Monday.*start time/i)).toHaveValue('09:15');
		expect(field(/Tuesday.*end time/i)).toHaveValue('16:45');
		expect(document.body).toHaveTextContent(zone);
	});

	it.each([
		{ control: /Monday.*start time/i, value: '', error: /Monday.*start time/i },
		{ control: /Monday.*end time/i, value: '', error: /Monday.*end time/i },
		{ control: /Monday.*end time/i, value: '09:00', error: /Monday.*different/i },
		{ control: /Monday.*end time/i, value: '08:45', error: /Monday.*later/i },
	])('blocks the invalid enabled interval and focuses the right field ($control, $value)', async ({ control, value, error }) => {
		await edit();
		const input = field(control);
		await fireEvent.input(input, { target: { value } });
		await fireEvent.click(button('Save'));
		expect(upsertBookingPage).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent(error);
		expect(input).toHaveFocus();
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(input).toHaveAccessibleDescription(error);
		await fireEvent.click(screen.getByRole('switch', { name: 'Monday' }));
		await fireEvent.click(button('Save'));
		expect(upsertBookingPage).toHaveBeenCalledWith(expect.objectContaining({ availability: [] }));
	});

	it('keeps questions added in the same clock tick independently removable', async () => {
		await edit();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(1800000000000);
		try {
			await fireEvent.click(button(t('booking.settings.addQuestion')));
			await fireEvent.click(button(t('booking.settings.addQuestion')));
		} finally {
			clock.mockRestore();
		}
		const labels = screen.getAllByLabelText(t('booking.settings.questionLabel'));
		expect(labels).toHaveLength(2);
		await fireEvent.input(labels[1], { target: { value: 'Topic' } });
		await fireEvent.click(screen.getAllByRole('button', { name: t('common.remove') })[0]);
		expect(screen.getByLabelText(t('booking.settings.questionLabel'))).toHaveValue('Topic');
		await fireEvent.click(button('Save'));
		expect(upsertBookingPage).toHaveBeenCalledWith(expect.objectContaining({
			questions: [expect.objectContaining({ label: 'Topic' })]
		}));
	});

	it('keeps every existing window of the same weekday in an unchanged schedule', async () => {
		const availability = [
			{ dow: 1, start: '09:00', end: '11:00' },
			{ dow: 1, start: '14:00', end: '16:00' },
		];
		listBookingPages.mockResolvedValueOnce([{ ...existing, availability }]);
		await edit();
		await fireEvent.input(screen.getByLabelText('Page title'), { target: { value: 'Renamed page' } });
		await fireEvent.click(button('Save'));
		expect(upsertBookingPage).toHaveBeenCalledWith(expect.objectContaining({ availability }));
	});

	it('keeps the rejected draft open for correction without reloading or losing its weekday changes', async () => {
		upsertBookingPage.mockRejectedValueOnce(Object.assign(new Error('Invalid fields'), { status: 400 }));
		await edit();
		const slug = screen.getByLabelText('Link name');
		await fireEvent.input(slug, { target: { value: 'invalid slug' } });
		await fireEvent.input(field(/Monday.*end time/i), { target: { value: '16:00' } });
		await fireEvent.click(button('Save'));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(slug).toHaveValue('invalid slug');
		expect(field(/Monday.*end time/i)).toHaveValue('16:00');
		expect(screen.getByRole('status')).not.toHaveTextContent('Saved');
		expect(listBookingPages).toHaveBeenCalledOnce();
		await fireEvent.input(slug, { target: { value: 'valid-slug' } });
		await fireEvent.click(button('Save'));
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/));
		expect(upsertBookingPage).toHaveBeenCalledTimes(2);
	});

	it('keeps an uncertain save locked during a read-only check and never replays it', async () => {
		upsertBookingPage.mockRejectedValueOnce(Object.assign(new Error('outcome unknown'), { status: 503 }));
		await edit();
		const title = screen.getByLabelText('Page title');
		await fireEvent.input(title, { target: { value: 'Retained draft' } });
		await fireEvent.click(button('Save'));
		const check = await screen.findByRole('button', { name: 'Check saved pages' });
		expect(title).toHaveValue('Retained draft');
		expect(button('Save')).toBeDisabled();
		expect(screen.getByRole('status')).not.toHaveTextContent('Saved');
		const pending = Promise.withResolvers<Array<typeof existing>>();
		listBookingPages.mockReturnValueOnce(pending.promise);
		try {
			await fireEvent.click(check);
			await fireEvent.submit(button('Save').closest('form')!);
			expect(upsertBookingPage).toHaveBeenCalledOnce();
			expect(listBookingPages).toHaveBeenCalledTimes(2);
			pending.resolve([existing]);
			await waitFor(() => expect(check).toBeEnabled());
			expect(title).toHaveValue('Retained draft');
			expect(screen.getByRole('status')).not.toHaveTextContent('Saved');
			expect(button('Save')).toBeDisabled();
			await fireEvent.click(button(t('booking.settings.editAfterCheck')));
			const tuesday = screen.getByRole('switch', { name: 'Tuesday' });
			await fireEvent.click(tuesday);
			await fireEvent.input(field(/Tuesday.*end time/i), { target: { value: '16:45' } });
			await fireEvent.click(tuesday);
			expect(button('Save')).toBeDisabled();
			await fireEvent.submit(button('Save').closest('form')!);
			expect(upsertBookingPage).toHaveBeenCalledOnce();
			await fireEvent.input(field(/Monday.*end time/i), { target: { value: '16:45' } });
			expect(button('Save')).toBeEnabled();
		} finally {
			pending.resolve([]);
		}
	});

	it('retries only the list after a committed save and failed refresh', async () => {
		listBookingPages.mockResolvedValueOnce([existing]).mockRejectedValueOnce(new Error('offline'));
		await edit();
		await fireEvent.click(button('Save'));
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/);
		expect(screen.queryByLabelText('Page title')).toBeNull();
		await fireEvent.click(retry);
		await screen.findByText(existing.title);
		expect(listBookingPages).toHaveBeenCalledTimes(3);
		expect(upsertBookingPage).toHaveBeenCalledOnce();
	});

	it.each(['unavailable', 'denied'])('shows a selectable complete address if copying is %s', async (mode) => {
		const writeText = vi.fn().mockRejectedValue(new Error('denied'));
		vi.stubGlobal('navigator', { ...navigator, clipboard: mode === 'denied' ? { writeText } : undefined });
		render(BookingSettingsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Copy public link' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not copy/i);
		const url = location.origin + '/book/' + existing.slug;
		const manual = screen.getByDisplayValue(url) as HTMLInputElement;
		expect(manual).toHaveAttribute('readonly');
		manual.select();
		expect(manual.selectionEnd).toBe(url.length);
		expect(screen.getByRole('status')).not.toHaveTextContent(/copied/i);
	});

	it('reports copied only after the full address is accepted and ignores an older clipboard reply', async () => {
		const pending = Promise.withResolvers<void>();
		const writeText = vi.fn(() => pending.promise);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
		render(BookingSettingsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Copy public link' }));
		expect(writeText).toHaveBeenCalledWith(location.origin + '/book/' + existing.slug);
		expect(screen.getByRole('status')).not.toHaveTextContent(/copied/i);
		pending.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/link copied/i));
		const second = Promise.withResolvers<void>();
		writeText.mockReturnValueOnce(second.promise);
		await fireEvent.click(button('Copy public link'));
		await fireEvent.click(button('Edit'));
		await fireEvent.click(button('Save'));
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/));
		second.resolve();
		await second.promise;
		expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/);
	});
});
