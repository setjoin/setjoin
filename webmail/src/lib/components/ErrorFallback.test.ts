import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import ErrorFallback from './ErrorFallback.svelte';
import * as deferredViews from './deferredViews';
import { ProblemError } from '$lib/http';
import { setLocale } from '$lib/i18n';

const writeTextMock = vi.fn().mockResolvedValue(undefined);

beforeEach(() => {
	writeTextMock.mockClear();
	Object.defineProperty(navigator, 'clipboard', {
		value: { writeText: writeTextMock },
		configurable: true,
	});
});

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('ErrorFallback', () => {
	it('renders themed localized fallback and triggers onRetry on Retry click', async () => {
		const onRetry = vi.fn();
		const load = vi.spyOn(deferredViews, 'loadErrorDetails');
		render(ErrorFallback, {
			error: new Error('boom'),
			onRetry,
		});

		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(load).not.toHaveBeenCalled();
		expect(screen.getByText('Something went wrong in this view')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(onRetry).toHaveBeenCalledTimes(1);
	});

	it('keeps recovery immediate and only the safe reference available if the disclosure cannot load', async () => {
		const onRetry = vi.fn();
		const load = vi.spyOn(deferredViews, 'loadErrorDetails').mockRejectedValueOnce(new Error('private URL'));
		const { container } = render(ErrorFallback, {
			error: { requestId: 'req-offline', message: 'private message', status: 503, code: 'BZ080' },
			onRetry,
			showInboxLink: true,
		});
		const retry = screen.getByRole('button', { name: 'Retry' });
		expect(screen.getByRole('link', { name: 'Go to Inbox' })).toHaveAttribute('href', '/inbox');
		retry.focus();
		const summary = await screen.findByText('Error details');
		expect(load).toHaveBeenCalledOnce();
		expect(retry).toHaveFocus();
		await fireEvent.click(summary);
		expect(screen.getByText('x-request-id: req-offline')).toBeVisible();
		expect(container.textContent).not.toMatch(/private|503|BZ080/);
		await fireEvent.click(retry);
		expect(onRetry).toHaveBeenCalledOnce();
	});

	it('localizes headings, buttons, and details in zh and de', async () => {
		setLocale('zh');
		const { unmount } = render(ErrorFallback, {
			error: Object.assign(new Error('err'), { requestId: 'req-zh-1' }),
			onRetry: vi.fn(),
			showInboxLink: true,
		});
		expect(screen.getByText('此视图出现问题')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: '重试' })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: '前往收件箱' })).toHaveAttribute('href', '/inbox');
		expect(await screen.findByText('错误详情')).toBeInTheDocument();
		unmount();

		setLocale('de');
		render(ErrorFallback, {
			error: Object.assign(new Error('err'), { requestId: 'req-de-1' }),
			onRetry: vi.fn(),
			showInboxLink: true,
		});
		expect(screen.getByText('In dieser Ansicht ist ein Fehler aufgetreten')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Erneut versuchen' })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Zum Posteingang' })).toHaveAttribute('href', '/inbox');
		expect(await screen.findByText('Fehlerdetails')).toBeInTheDocument();
	});

	it('renders optional Go to Inbox link with custom href/label when provided', () => {
		render(ErrorFallback, {
			error: new Error('err'),
			showInboxLink: true,
			inboxHref: '/',
			inboxLabel: 'Back to sign in',
		});

		const link = screen.getByRole('link', { name: 'Back to sign in' });
		expect(link).toHaveAttribute('href', '/');
	});

	it('collapses error details by default, shows x-request-id only on user surface, and copies safely', async () => {
		const err = new ProblemError({
			status: 503,
			code: 'BZ140',
			detail: 'SELECT * FROM legal_hold_items WHERE hold = true',
			requestId: 'req-user-42',
			extensions: { legalHold: true, holdId: 9 },
		});

		const { container } = render(ErrorFallback, {
			error: err,
			surface: 'user',
			onRetry: vi.fn(),
		});

		const summary = await screen.findByText('Error details');
		const detailsEl = container.querySelector('details');
		expect(detailsEl).not.toBeNull();
		expect(detailsEl!.open).toBe(false);

		await fireEvent.click(summary);
		expect(detailsEl!.open).toBe(true);
		expect(detailsEl!.textContent).toContain('req-user-42');
		expect(detailsEl!.textContent).not.toContain('503');
		expect(detailsEl!.textContent).not.toContain('BZ140');
		expect(container.textContent).not.toContain('SELECT');
		expect(container.textContent).not.toContain('legal_hold');
		expect(container.textContent).not.toContain('legalHold');

		await fireEvent.click(screen.getByRole('button', { name: 'Copy error details' }));
		expect(writeTextMock).toHaveBeenCalledWith('x-request-id: req-user-42');
		expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
	});

	it('includes status and BZ* code in collapsible copy details ONLY when surface === "admin"', async () => {
		const err = new ProblemError({
			status: 503,
			code: 'BZ080',
			detail: 'Downstream error',
			requestId: 'req-admin-99',
			extensions: { legalHold: true, sql: 'DROP TABLE x' },
		});
		err.stack = 'Error: Downstream error\n    at adminFetch (client.ts:12:3)';

		const { container } = render(ErrorFallback, {
			error: err,
			surface: 'admin',
			onRetry: vi.fn(),
		});

		const summary = await screen.findByText('Error details');
		const detailsEl = container.querySelector('details');
		expect(detailsEl).not.toBeNull();
		await fireEvent.click(summary);

		expect(detailsEl!.textContent).toContain('req-admin-99');
		expect(detailsEl!.textContent).toContain('503');
		expect(detailsEl!.textContent).toContain('BZ080');
		expect(container.textContent).not.toContain('client.ts');
		expect(container.textContent).not.toContain('DROP TABLE');
		expect(container.textContent).not.toContain('legalHold');

		await fireEvent.click(screen.getByRole('button', { name: 'Copy error details' }));
		expect(writeTextMock).toHaveBeenCalledWith(
			'x-request-id: req-admin-99\nstatus: 503\ncode: BZ080'
		);
	});

	it('never exposes raw stack traces, SQL, or legal-hold tipping-off state even when error has no requestId', () => {
		const err = new Error(
			'SELECT id FROM messages WHERE legal_hold = true\n    at secretFn (db.ts:99:1)'
		);
		err.stack = 'Error: ...\n    at secretFn (db.ts:99:1)';

		const { container } = render(ErrorFallback, {
			error: err,
			onRetry: vi.fn(),
		});

		expect(container.textContent).not.toContain('SELECT');
		expect(container.textContent).not.toContain('legal_hold');
		expect(container.textContent).not.toContain('db.ts');
		expect(container.textContent).not.toContain('secretFn');
	});

	it('follows token-only design contract (no raw hex, no blur/backdrop-filter/scale)', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/ErrorFallback.svelte'),
			'utf-8'
		);
		const styleMatch = src.match(/<style>([\s\S]*?)<\/style>/);
		const css = styleMatch ? styleMatch[1] : '';
		expect(css).not.toMatch(/#[0-9a-fA-F]{3,8}/);
		expect(css).not.toMatch(/backdrop-filter/);
		expect(css).not.toMatch(/blur\(/);
		expect(css).not.toMatch(/transform:\s*scale/);
	});
});
