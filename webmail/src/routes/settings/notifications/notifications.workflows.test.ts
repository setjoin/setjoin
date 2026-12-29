import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeNavigate } from '$app/navigation';
import { setLocale } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import { logger } from '$lib/logger';

const push = vi.hoisted(() => ({
	permissionState: vi.fn(),
	readStatus: vi.fn(),
	enable: vi.fn()
}));
vi.mock('$lib/push/subscribe', () => ({
	permissionState: push.permissionState,
	readPushStatus: push.readStatus,
	enablePushNotifications: push.enable,
}));

import Page from './+page.svelte';

const initial = {
	push_enabled: true,
	push_sound: 'chime',
	stop_push_when_desktop_online: false,
	dnd_start: '22:00',
	dnd_end: '07:00',
	dnd_days: 2,
	mail_notifications: 'important',
	calendar_reminders: true,
	task_reminders: false,
};

function response(data: unknown, ok = true): Response {
	return { ok, json: async () => data } as Response;
}

describe('notification settings workflows', () => {
	beforeEach(() => {
		clearToasts();
		push.permissionState.mockReset().mockReturnValue('not-asked');
		push.readStatus.mockReset().mockImplementation(async () => ({
			permission: push.permissionState(),
			subscribed: false
		}));
		push.enable.mockReset();
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		clearToasts();
		setLocale('en');
	});

	it('loads the global preference, edits every field, toggles day bits, and saves bounded JSON', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response({ preferences: [{ ...initial, device_fingerprint: 'device' }, initial] }))
			.mockResolvedValueOnce(response({}));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await waitFor(() => expect(screen.getByLabelText('Notification sound')).toHaveValue('chime'));
		expect(screen.getByText('Mon')).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByText('Sun')).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(screen.getByText('Sun'));
		await fireEvent.click(screen.getByText('Tue'));
		await fireEvent.click(screen.getByText('Mon'));
		await fireEvent.change(screen.getByLabelText('Notification sound'), { target: { value: 'silent' } });
		await fireEvent.change(screen.getByLabelText('Notify me about'), { target: { value: 'off' } });
		await fireEvent.input(screen.getByLabelText('Start time'), { target: { value: '' } });
		await fireEvent.input(screen.getByLabelText('End time'), { target: { value: '06:30' } });
		await fireEvent.click(screen.getByText('Enable push notifications'));
		await fireEvent.click(screen.getByText('Calendar event reminders'));
		await fireEvent.click(screen.getByText('Task due date reminders'));
		await fireEvent.click(screen.getByText('Save'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		const request = fetchMock.mock.calls[1][1] as RequestInit;
		expect(request.method).toBe('PUT');
		expect(JSON.parse(String(request.body))).toEqual({ preferences: {
			push_enabled: false,
			push_sound: 'silent',
			stop_push_when_desktop_online: false,
			dnd_start: null,
			dnd_end: '06:30',
			dnd_days: 5,
			mail_notifications: 'off',
			calendar_reminders: false,
			task_reminders: true,
		} });
	});

	it('restores the last persisted values on cancel', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [initial] })));
		render(Page);
		await waitFor(() => expect(screen.getByLabelText('Notification sound')).toHaveValue('chime'));
		await fireEvent.change(screen.getByLabelText('Notification sound'), { target: { value: 'ping' } });
		await fireEvent.click(screen.getByText('Sun'));
		await fireEvent.click(screen.getByText('Cancel'));
		expect(screen.getByLabelText('Notification sound')).toHaveValue('chime');
		expect(screen.getByText('Sun')).not.toHaveClass('sj-chip-active');
	});

	it('surfaces load, HTTP-save, malformed-save, and network-save failures', async () => {
		vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
		const first = render(Page);
		await waitFor(() =>
			expect(screen.getByText('Could not load your notification preferences. Try again.')).toBeInTheDocument()
		);
		first.unmount();

		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response({ preferences: [initial] }))
			.mockResolvedValueOnce(response({ error: 'policy denied' }, false));
		vi.stubGlobal('fetch', fetchMock);
		const second = render(Page);
		await waitFor(() => expect(screen.getByText('Save')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Save'));
		await waitFor(() => expect(screen.getByText('policy denied')).toBeInTheDocument());
		second.unmount();

		const badJson = { ok: false, json: vi.fn().mockRejectedValue(new Error('bad json')) } as unknown as Response;
		vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(response({ preferences: [] })).mockResolvedValueOnce(badJson));
		render(Page);
		await waitFor(() => expect(screen.getByText('Save')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Save'));
		await waitFor(() =>
			expect(
				screen.getByText('Could not save your notification preferences. Try again.')
			).toBeInTheDocument()
		);
	});

	it('enables browser push only from the explicit button and handles denial and failure', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [] })));
		push.enable.mockResolvedValueOnce('granted');
		const first = render(Page);
		await waitFor(() => expect(screen.getByText('Enable mail notifications')).toBeInTheDocument());
		expect(push.enable).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByText('Enable mail notifications'));
		await waitFor(() => expect(screen.getByText('Notifications are enabled on this device.')).toBeInTheDocument());
		first.unmount();

		push.enable.mockResolvedValueOnce('denied');
		const second = render(Page);
		await waitFor(() => expect(screen.getByText('Enable mail notifications')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Enable mail notifications'));
		await waitFor(() => expect(screen.getByText(/Notifications are blocked/)).toBeInTheDocument());
		second.unmount();

		push.enable.mockRejectedValueOnce(new Error('subscribe failed'));
		render(Page);
		await waitFor(() => expect(screen.getByText('Enable mail notifications')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Enable mail notifications'));
		await waitFor(() =>
			expect(toasts.some((toast) => /Couldn.t enable notifications/i.test(toast.message))).toBe(true)
		);
	});

	it('restores the page defaults on cancel when no preference has been saved yet', async () => {
		const fetchMock = vi.fn().mockResolvedValue(response({ preferences: [] }));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('default')
		);

		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'silent' },
		});
		await fireEvent.change(screen.getByLabelText('Notify me about'), {
			target: { value: 'off' },
		});
		await fireEvent.click(screen.getByText('Sun'));
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(screen.getByText('Sun')).not.toHaveClass('sj-chip-active');

		// First-time cancel returns to the defaults the page opened with, not a no-op.
		await fireEvent.click(screen.getByTestId('notif-cancel'));
		expect(screen.getByLabelText('Notification sound')).toHaveValue('default');
		expect(screen.getByLabelText('Notify me about')).toHaveValue('all');
		expect(screen.getByText('Sun')).toHaveClass('sj-chip-active');
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('blocks the form after a failed load and loads the saved preference through retry', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(response({ error: 'load failed' }, false))
			.mockResolvedValueOnce(response({ preferences: [initial] }));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);

		// A read failure must not masquerade as loaded defaults.
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		expect(screen.queryByLabelText('Notification sound')).toBeNull();
		expect(screen.queryByTestId('notif-save')).toBeNull();
		expect(screen.queryByText('Unsaved changes')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(
			fetchMock.mock.calls.every(
				(call) => ((call[1] as RequestInit | undefined)?.method ?? 'GET') === 'GET'
			)
		).toBe(true);
	});

	it('keeps the error state without default values when a retry also fails', async () => {
		const fetchMock = vi.fn().mockResolvedValue(response({ error: 'still down' }, false));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		expect(await screen.findByRole('alert')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		await waitFor(() =>
			expect(screen.getByRole('button', { name: 'Retry' })).not.toBeDisabled()
		);
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(screen.queryByLabelText('Notification sound')).toBeNull();
		expect(screen.queryByTestId('notif-save')).toBeNull();
	});

	it('ignores a load response that finishes decoding after unmount', async () => {
		const body = Promise.withResolvers<unknown>();
		let jsonStarted = false;
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => ({
				ok: true,
				status: 200,
				json: () => {
					jsonStarted = true;
					return body.promise;
				}
			}) as unknown as Response)
		);
		const errorSpy = vi.spyOn(logger, 'error');
		try {
			const { unmount } = render(Page);
			await waitFor(() => expect(jsonStarted).toBe(true));
			unmount();
			body.resolve({ preferences: 'malformed' });
			await new Promise((resolve) => setTimeout(resolve, 0));
			expect(errorSpy).not.toHaveBeenCalled();
		} finally {
			errorSpy.mockRestore();
		}
	});

	it('ignores a malformed load body that rejects after unmount', async () => {
		const body = Promise.withResolvers<unknown>();
		let jsonStarted = false;
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => ({
				ok: true,
				status: 200,
				json: () => {
					jsonStarted = true;
					return body.promise;
				}
			}) as unknown as Response)
		);
		const errorSpy = vi.spyOn(logger, 'error');
		try {
			const { unmount } = render(Page);
			await waitFor(() => expect(jsonStarted).toBe(true));
			unmount();
			body.reject(new SyntaxError('bad json'));
			await new Promise((resolve) => setTimeout(resolve, 0));
			expect(errorSpy).not.toHaveBeenCalled();
		} finally {
			errorSpy.mockRestore();
		}
	});

	it('submits once, confirms only the submitted version, and keeps later edits unsaved', async () => {
		let resolvePut!: (value: Response) => void;
		const pendingPut = new Promise<Response>((resolve) => {
			resolvePut = resolve;
		});
		const putBodies: Array<{ preferences: Record<string, unknown> }> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					return Promise.resolve(response({ preferences: [initial] }));
				}
				putBodies.push(JSON.parse(String(opts?.body)));
				return pendingPut;
			})
		);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'silent' },
		});
		await fireEvent.change(screen.getByLabelText('Notify me about'), {
			target: { value: 'off' },
		});

		// Three synchronous clicks must produce exactly one submission.
		const saveButton = screen.getByTestId('notif-save') as HTMLButtonElement;
		saveButton.click();
		saveButton.click();
		saveButton.click();
		await waitFor(() => expect(putBodies).toHaveLength(1));
		await waitFor(() => expect(saveButton).toBeDisabled());
		expect(putBodies[0].preferences).toMatchObject({
			push_sound: 'silent',
			mail_notifications: 'off',
		});

		// Edits made while the PUT is in flight are not folded into the submitted version.
		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: initial.push_sound },
		});
		await fireEvent.change(screen.getByLabelText('Notify me about'), {
			target: { value: initial.mail_notifications },
		});
		expect(window.dispatchEvent(new Event('beforeunload', { cancelable: true }))).toBe(false);
		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'ping' },
		});
		await fireEvent.change(screen.getByLabelText('Notify me about'), {
			target: { value: 'all' },
		});
		resolvePut(response({}));
		await waitFor(() => expect(screen.getByTestId('notif-save')).not.toBeDisabled());
		expect(putBodies).toHaveLength(1);
		expect(screen.getByLabelText('Notification sound')).toHaveValue('ping');
		expect(screen.getByLabelText('Notify me about')).toHaveValue('all');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();

		// The later edits still guard navigation.
		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');
		const cancel = vi.fn();
		navCb!({
			cancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stay on page' }));

		// Cancel restores the confirmed submission, never the unsubmitted edits.
		await fireEvent.click(screen.getByTestId('notif-cancel'));
		expect(screen.getByLabelText('Notification sound')).toHaveValue('silent');
		expect(screen.getByLabelText('Notify me about')).toHaveValue('off');
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		expect(putBodies).toHaveLength(1);
	});

	it('keeps the form and retries after a save failure', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(response({ preferences: [initial] }))
			.mockResolvedValueOnce(response({ error: 'policy denied' }, false))
			.mockResolvedValueOnce(response({}));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'silent' },
		});

		await fireEvent.click(screen.getByTestId('notif-save'));
		await waitFor(() => expect(screen.getByText('policy denied')).toBeInTheDocument());
		expect(screen.getByLabelText('Notification sound')).toHaveValue('silent');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(screen.getByTestId('notif-save')).not.toBeDisabled();

		await fireEvent.click(screen.getByTestId('notif-save'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		expect(screen.getByLabelText('Notification sound')).toHaveValue('silent');

		// The retry confirmed silent, so cancel keeps silent.
		await fireEvent.click(screen.getByTestId('notif-cancel'));
		expect(screen.getByLabelText('Notification sound')).toHaveValue('silent');
	});

	it('localizes sound, mail-scope, and weekday labels for the active locale', async () => {
		const cases = [
			{
				locale: 'de',
				sounds: ['Standard', 'Glocke', 'Ping', 'Stumm'],
				scopes: ['Alle Nachrichten', 'Nur wichtige', 'Aus'],
				monday: 'Montag',
				daysGroup: 'Tage',
			},
			{
				locale: 'zh',
				sounds: ['默认', '铃声', '提示音', '静音'],
				scopes: ['所有邮件', '仅重要邮件', '关闭'],
				monday: '星期一',
				daysGroup: '星期',
			},
		] as const;

		for (const entry of cases) {
			setLocale(entry.locale);
			vi.stubGlobal(
				'fetch',
				vi.fn().mockResolvedValue(response({ preferences: [initial] }))
			);
			const { unmount } = render(Page);
			await waitFor(() => expect(screen.getAllByRole('combobox')).toHaveLength(2));
			const combos = screen.getAllByRole('combobox') as HTMLSelectElement[];
			expect(Array.from(combos[0].options).map((o) => o.textContent)).toEqual([
				...entry.sounds,
			]);
			expect(Array.from(combos[1].options).map((o) => o.textContent)).toEqual([
				...entry.scopes,
			]);
			expect(screen.getByRole('button', { name: entry.monday })).toHaveAttribute(
				'aria-pressed',
				'true'
			);
			expect(screen.getByRole('group', { name: entry.daysGroup })).toBeInTheDocument();
			unmount();
		}
	});

	it.each([
		{ label: 'unknown mail scope', data: { preferences: [{ ...initial, mail_notifications: 'other' }] } },
		{ label: 'negative mask', data: { preferences: [{ ...initial, dnd_days: -1 }] } },
		{ label: 'eighth day', data: { preferences: [{ ...initial, dnd_days: 128 }] } },
		{ label: 'invalid hour', data: { preferences: [{ ...initial, dnd_start: '24:00' }] } },
		{ label: 'invalid minute', data: { preferences: [{ ...initial, dnd_end: '07:60' }] } },
		{ label: 'invalid second', data: { preferences: [{ ...initial, dnd_end: '07:30:60' }] } },
		{ label: 'time suffix', data: { preferences: [{ ...initial, dnd_start: '22:00junk' }] } },
		{ label: 'missing list', data: {} },
		{ label: 'non-array list', data: { preferences: 'bad' } },
		{ label: 'incomplete row', data: { preferences: [{ push_enabled: true }] } },
	])('blocks the form after a malformed $label response without PUT', async ({ data }) => {
		const fetchMock = vi.fn().mockResolvedValueOnce(response(data));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not load your notification preferences. Try again.'
		);
		expect(screen.queryByLabelText('Notification sound')).toBeNull();
		expect(screen.queryByTestId('notif-save')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('blocks a malformed JSON load response and recovers through retry', async () => {
		const badJson = {
			ok: true,
			status: 200,
			json: async () => {
				throw new SyntaxError('bad json');
			}
		} as unknown as Response;
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(badJson)
			.mockResolvedValueOnce(response({ preferences: [initial] }));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not load your notification preferences. Try again.'
		);
		expect(screen.queryByLabelText('Notification sound')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('uses a localized authored message when a save failure has no error body', async () => {
		setLocale('zh');
		const badJson = { ok: false, status: 500, json: async () => { throw new SyntaxError('bad'); } } as unknown as Response;
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValueOnce(response({ preferences: [initial] })).mockResolvedValueOnce(badJson)
		);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('通知声音')).toHaveValue('chime')
		);
		await fireEvent.click(screen.getByTestId('notif-save'));
		expect(await screen.findByRole('alert')).toHaveTextContent(
			'无法保存您的通知设置。请重试。'
		);
	});

	it('prefers the RFC 9457 detail over the legacy error field on save failure', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(response({ preferences: [initial] }))
			.mockResolvedValueOnce(response({ detail: 'problem detail', error: 'legacy error' }, false));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		await fireEvent.click(screen.getByTestId('notif-save'));
		expect(await screen.findByRole('alert')).toHaveTextContent('problem detail');
		expect(screen.queryByText('legacy error')).toBeNull();
	});

	it('normalizes server microsecond DND times to minute inputs and saves minute values', async () => {
		const wire = {
			...initial,
			dnd_start: '22:00:00.010000',
			dnd_end: '07:30:00.000000',
		};
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(response({ preferences: [wire] }))
			.mockResolvedValueOnce(response({}));
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Start time')).toHaveValue('22:00')
		);
		expect(screen.getByLabelText('End time')).toHaveValue('07:30');
		expect(screen.getByLabelText('Notification sound')).toHaveValue('chime');

		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'silent' }
		});
		await fireEvent.click(screen.getByTestId('notif-save'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		const request = fetchMock.mock.calls[1][1] as RequestInit;
		expect(JSON.parse(String(request.body)).preferences).toMatchObject({
			dnd_start: '22:00',
			dnd_end: '07:30',
		});
	});

	it('separates account preference from browser denial and says the device cannot receive', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [initial] })));
		push.permissionState.mockReturnValue('denied');
		push.readStatus.mockResolvedValue({ permission: 'denied', subscribed: false });
		render(Page);

		await waitFor(() =>
			expect(screen.getByText(/Notifications are blocked/)).toBeInTheDocument()
		);
		expect(screen.getByText('Account notifications are on.')).toBeInTheDocument();
		expect(screen.getByText("This device can't receive mail notifications.")).toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'Enable push notifications' })).toBeChecked();
		expect(screen.queryByText('Notifications are enabled on this device.')).toBeNull();
	});

	it('reports a subscribed device as unable to receive while the account switch is off', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(response({ preferences: [{ ...initial, push_enabled: false }] }))
		);
		push.permissionState.mockReturnValue('granted');
		push.readStatus.mockResolvedValue({ permission: 'granted', subscribed: true, registered: true });
		render(Page);

		await waitFor(() =>
			expect(screen.getByText('Notifications are enabled on this device.')).toBeInTheDocument()
		);
		expect(screen.getByText('Account notifications are off.')).toBeInTheDocument();
		expect(screen.getByText("This device can't receive mail notifications.")).toBeInTheDocument();
		expect(screen.getByRole('switch', { name: 'Enable push notifications' })).not.toBeChecked();
	});

	it('keeps the device status on the saved preference until the account edit succeeds', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [initial] })));
		push.permissionState.mockReturnValue('granted');
		push.readStatus.mockResolvedValue({ permission: 'granted', subscribed: true, registered: true });
		render(Page);
		await fireEvent.click(await screen.findByRole('switch', { name: 'Enable push notifications' }));
		expect(screen.getByTestId('push-receive-state')).toHaveTextContent('can receive');
		await fireEvent.click(screen.getByTestId('notif-save'));
		await waitFor(() => expect(screen.getByTestId('push-receive-state')).toHaveTextContent("can't receive"));
	});

	it('keeps registration retry available after a failed upload leaves a browser subscription', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [initial] })));
		push.permissionState.mockReturnValue('granted');
		push.readStatus.mockResolvedValueOnce({ permission: 'granted', subscribed: false })
			.mockResolvedValue({ permission: 'granted', subscribed: true, registered: false });
		push.enable.mockRejectedValueOnce(new Error('registration failed')).mockResolvedValueOnce('granted');
		render(Page);
		await fireEvent.click(await screen.findByText('Enable mail notifications'));
		expect(await screen.findByText(/server registration is unconfirmed/)).toBeVisible();
		await fireEvent.focus(window);
		expect(screen.queryByText(/This device can receive/)).toBeNull();
		expect(screen.queryByText('Notifications are enabled on this device.')).toBeNull();
		await fireEvent.click(screen.getByText('Enable mail notifications'));
		expect(await screen.findByText(/This device can receive/)).toBeVisible();
	});

	it('submits push enable once, announces the result, and moves focus to the status', async () => {
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ preferences: [initial] })));
		const pending = Promise.withResolvers<'granted'>();
		push.enable.mockReturnValueOnce(pending.promise);
		render(Page);
		const enable = await screen.findByRole('button', { name: 'Enable mail notifications' });
		enable.click();
		enable.click();
		enable.click();
		expect(push.enable).toHaveBeenCalledTimes(1);

		pending.resolve('granted');
		await waitFor(() =>
			expect(screen.getByText('Notifications are enabled on this device.')).toBeInTheDocument()
		);
		expect(screen.getByText('This device can receive mail notifications.')).toBeInTheDocument();
		const status = screen.getByTestId('push-device-state');
		expect(status).toHaveAttribute('role', 'status');
		expect(status).toHaveFocus();
	});

	it('aborts an in-flight save on unmount and does not show a stale success toast', async () => {
		const pending = Promise.withResolvers<Response>();
		let putSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					return Promise.resolve(response({ preferences: [initial] }));
				}
				putSignal = opts?.signal;
				return pending.promise;
			})
		);
		const { unmount } = render(Page);
		await waitFor(() =>
			expect(screen.getByLabelText('Notification sound')).toHaveValue('chime')
		);
		await fireEvent.change(screen.getByLabelText('Notification sound'), {
			target: { value: 'silent' }
		});
		await fireEvent.click(screen.getByTestId('notif-save'));
		await waitFor(() => expect(putSignal).toBeTruthy());
		unmount();
		expect(putSignal?.aborted).toBe(true);
		pending.resolve(response({}));
		await Promise.resolve();
		expect(toasts.some((toast) => toast.message === 'Saved')).toBe(false);
	});
});
