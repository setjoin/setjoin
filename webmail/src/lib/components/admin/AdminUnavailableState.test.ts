import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import AdminUnavailableState from './AdminUnavailableState.svelte';
import { ProblemError } from '$lib/http';
import { setLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';

const writeTextMock = vi.fn().mockResolvedValue(undefined);

function setAdminPermissions(permissions: string[]) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['system'], permissions },
			},
		},
	} as never);
}

beforeEach(() => {
	resetStores();
	setLocale('en');
	writeTextMock.mockClear();
	Object.defineProperty(navigator, 'clipboard', {
		value: { writeText: writeTextMock },
		configurable: true,
	});
});

afterEach(() => {
	setLocale('en');
	resetStores();
});

describe('AdminUnavailableState', () => {
	it('renders Feature-OFF explanation and links to /admin/features when admin has system.config', () => {
		setAdminPermissions(['system.config']);
		const err = Object.assign(new Error('Request failed (404)'), {
			status: 404,
			requestId: 'req-off-1',
		});

		const { container } = render(AdminUnavailableState, {
			error: err,
			onRetry: vi.fn(),
		});

		expect(screen.getByRole('status')).toBeInTheDocument();
		expect(screen.getByText('Feature disabled')).toBeInTheDocument();
		expect(screen.getByText(/backing feature toggle is turned off/i)).toBeInTheDocument();
		const link = screen.getByRole('link', { name: 'Open Feature Registry' });
		expect(link).toHaveAttribute('href', '/admin/features');
		expect(container.textContent).not.toContain('Request failed (404)');
		expect(container.textContent).not.toContain('An error occurred');
	});

	it('hides the Feature Registry link and shows admin-contact note when lacking system.config', () => {
		setAdminPermissions(['guests.view']);
		const err = Object.assign(new Error('Request failed (404)'), { status: 404 });

		render(AdminUnavailableState, { error: err });

		expect(screen.getByText('Feature disabled')).toBeInTheDocument();
		expect(screen.queryByRole('link', { name: 'Open Feature Registry' })).not.toBeInTheDocument();
		expect(screen.getByText(/Ask an administrator with Feature Registry access/i)).toBeInTheDocument();
	});

	it('renders Service-Unavailable (503) with Retry and collapsible copyable technical details', async () => {
		const onRetry = vi.fn();
		const err = new ProblemError({
			status: 503,
			code: 'BZ080',
			detail: 'SELECT * FROM secrets\n    at internalFn (db.ts:44)',
			requestId: 'req-503-xyz',
		});

		const { container } = render(AdminUnavailableState, {
			error: err,
			onRetry,
		});

		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(screen.getByText('Service temporarily unavailable')).toBeInTheDocument();
		expect(container.textContent).not.toContain('Request failed (503)');
		expect(container.textContent).not.toContain('An error occurred');
		expect(container.textContent).not.toContain('SELECT');
		expect(container.textContent).not.toContain('db.ts');

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(onRetry).toHaveBeenCalledTimes(1);

		const detailsEl = container.querySelector('details');
		expect(detailsEl).not.toBeNull();
		expect(detailsEl!.open).toBe(false);

		await fireEvent.click(screen.getByText('Error details'));
		expect(detailsEl!.open).toBe(true);
		expect(detailsEl!.textContent).toContain('req-503-xyz');
		expect(detailsEl!.textContent).toContain('503');
		expect(detailsEl!.textContent).toContain('BZ080');

		await fireEvent.click(screen.getByRole('button', { name: 'Copy error details' }));
		expect(writeTextMock).toHaveBeenCalledWith(
			'x-request-id: req-503-xyz\nstatus: 503\ncode: BZ080'
		);
		expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
	});

	it('localizes Feature-OFF and Service-Unavailable copy in zh and de', () => {
		setAdminPermissions(['system.config']);
		setLocale('zh');
		const { unmount } = render(AdminUnavailableState, {
			error: Object.assign(new Error('Request failed (404)'), { status: 404 }),
		});
		expect(screen.getByText('功能已关闭')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: '打开功能开关' })).toHaveAttribute('href', '/admin/features');
		unmount();

		setLocale('de');
		render(AdminUnavailableState, {
			error: Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-de-503' }),
			onRetry: vi.fn(),
		});
		expect(screen.getByText('Dienst vorübergehend nicht verfügbar')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Erneut versuchen' })).toBeInTheDocument();
		expect(screen.getByText('Fehlerdetails')).toBeInTheDocument();
	});

	it('follows token-only CSS contract (no raw hex, no blur/backdrop-filter/scale, no raw px spacing)', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/admin/AdminUnavailableState.svelte'),
			'utf-8'
		);
		const styleMatch = src.match(/<style>([\s\S]*?)<\/style>/);
		const css = styleMatch ? styleMatch[1] : '';
		expect(css).not.toMatch(/#[0-9a-fA-F]{3,8}/);
		expect(css).not.toMatch(/backdrop-filter/);
		expect(css).not.toMatch(/blur\(/);
		expect(css).not.toMatch(/transform:\s*scale/);
		expect(css).not.toMatch(/\b(gap|padding|margin)\s*:[^;]*\b[2-9]\d*px/);
	});
});
