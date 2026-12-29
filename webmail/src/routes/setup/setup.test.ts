import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { setLocale } from '$lib/i18n';
import SetupPage from './+page.svelte';

describe('setup readiness page', () => {
	const originalLocation = window.location;

	beforeEach(() => {
		vi.useFakeTimers();
	});

	afterEach(() => {
		vi.useRealTimers();
		vi.unstubAllGlobals();
		Object.defineProperty(window, 'location', {
			value: originalLocation,
			writable: true,
			configurable: true,
		});
	});

	it('keeps local instructions and readiness in the active language without resubmitting setup', async () => {
		const read = vi.fn(async () => Response.json({ initialized: false }));
		vi.stubGlobal('fetch', read);
		const { container } = render(SetupPage);
		try {
			await vi.advanceTimersByTimeAsync(0);
			const commands = () => Array.from(container.querySelectorAll('code'), (el) => el.textContent);
			const original = commands();
			expect(original).toHaveLength(2);
			expect(original[0]).toMatch(/^mailctl bootstrap-admin --email /);
			expect(original[1]).toBe('mailctl restore');
			expect(screen.getByText(/replace.*address/i)).toBeVisible();
			for (const [lang, waiting, replace] of [['zh', /等待/, /替换/], ['de', /wart/i, /ersetzen/i]] as const) {
				setLocale(lang);
				await vi.advanceTimersByTimeAsync(0);
				expect(screen.getByRole('status')).toHaveTextContent(waiting);
				expect(screen.getByText(replace)).toBeVisible();
				expect(commands()).toEqual(original);
				expect(container.querySelector('button,input,form')).toBeNull();
			}
			expect(read).toHaveBeenCalledTimes(1);
		} finally {
			setLocale('en');
		}
	});

	it('renders waiting state when initialized is false and polls again', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: async () => ({ initialized: false }),
				text: async () => '',
			})
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: async () => ({ initialized: false }),
				text: async () => '',
			});
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByText('Waiting for local setup to complete')).toBeInTheDocument();
		expect(fetchMock).toHaveBeenCalledTimes(1);

		await vi.advanceTimersByTimeAsync(2000);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('redirects to the login page when initialized is true without rescheduling', async () => {
		const replace = vi.fn();
		Object.defineProperty(window, 'location', {
			value: { host: 'localhost', origin: 'http://localhost', href: 'http://localhost/setup', replace },
			writable: true,
			configurable: true,
		});
		const fetchMock = vi.fn().mockResolvedValueOnce({
			ok: true,
			status: 200,
			json: async () => ({ initialized: true }),
			text: async () => '',
		});
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(replace).toHaveBeenCalledWith('/');

		await vi.advanceTimersByTimeAsync(5000);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('returns to the login page when the previously open setup endpoint retires', async () => {
		const replace = vi.fn();
		Object.defineProperty(window, 'location', {
			value: { host: 'localhost', origin: 'http://localhost', href: 'http://localhost/setup', replace },
			writable: true,
			configurable: true,
		});
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(Response.json({ initialized: false }))
			.mockResolvedValueOnce(new Response('Not Found', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for local setup to complete');
		expect(replace).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(2000);
		expect(replace).toHaveBeenCalledExactlyOnceWith('/');
		await vi.advanceTimersByTimeAsync(5000);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('retries a blocked redirect after the open setup endpoint retires', async () => {
		const replace = vi.fn().mockImplementationOnce(() => {
			throw new DOMException('Navigation blocked', 'SecurityError');
		});
		Object.defineProperty(window, 'location', {
			value: { host: 'localhost', origin: 'http://localhost', href: 'http://localhost/setup', replace },
			writable: true,
			configurable: true,
		});
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(Response.json({ initialized: false }))
			.mockResolvedValueOnce(new Response('Not Found', { status: 404 }))
			.mockResolvedValueOnce(new Response('Not Found', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for local setup');
		expect(replace).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(2000);
		expect(replace).toHaveBeenCalledExactlyOnceWith('/');
		expect(screen.getByRole('status')).toHaveTextContent('temporarily unavailable');

		await vi.advanceTimersByTimeAsync(1999);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(replace).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(replace.mock.calls).toEqual([['/'], ['/']]);
		await vi.advanceTimersByTimeAsync(5000);
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(replace).toHaveBeenCalledTimes(2);
	});

	it.each([404, 503])('keeps polling on an initial %i', async (code) => {
		const replace = vi.fn();
		Object.defineProperty(window, 'location', {
			value: { host: 'localhost', origin: 'http://localhost', href: 'http://localhost/setup', replace },
			writable: true,
			configurable: true,
		});
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(new Response('Unavailable', { status: code }))
			.mockResolvedValueOnce(Response.json({ initialized: false }))
			.mockResolvedValueOnce(new Response('Unavailable', { status: 503 }));
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByRole('status')).toHaveTextContent('temporarily unavailable');
		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for local setup');
		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByRole('status')).toHaveTextContent('temporarily unavailable');
		expect(replace).not.toHaveBeenCalled();
	});

	it('shows unavailable state on 401/503 without triggering a login redirect', async () => {
		const replace = vi.fn();
		const locationMock = {
			host: 'localhost',
			origin: 'http://localhost',
			href: 'http://localhost/setup',
			replace,
		};
		Object.defineProperty(window, 'location', {
			value: locationMock,
			writable: true,
			configurable: true,
		});
		const fetchMock = vi.fn().mockResolvedValueOnce({
			ok: false,
			status: 401,
			json: async () => ({}),
			text: async () => '',
		});
		vi.stubGlobal('fetch', fetchMock);

		render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByText('The server status endpoint is temporarily unavailable')).toBeInTheDocument();
		expect(locationMock.href).toBe('http://localhost/setup');
		expect(replace).not.toHaveBeenCalled();
	});

	it('aborts in-flight probe and clears timer on unmount', async () => {
		let capturedSignal: AbortSignal | undefined;
		const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
			capturedSignal = init?.signal ?? undefined;
			return new Promise<Response>(() => {});
		});
		vi.stubGlobal('fetch', fetchMock);

		const { unmount } = render(SetupPage);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(capturedSignal?.aborted).toBe(false);

		unmount();
		expect(capturedSignal?.aborted).toBe(true);
		await vi.advanceTimersByTimeAsync(5000);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});
