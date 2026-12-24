import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { adminSystemVersion } from '$lib/admin/client';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

vi.mock('$lib/admin/client', () => ({ adminSystemVersion: vi.fn() }));

function versionPayload(status: 'current' | 'update_available' | 'stale' | 'unknown', stagedVersion: string | null = null) {
	return {
		version: '2027.1.0', stagedVersion,
		advisory: {
			status,
			latestVersion: status === 'unknown' ? null : status === 'current' ? '2027.1.0' : '2027.2.0',
			publishedAt: null, expiresAt: null,
		},
	};
}

describe('read-only server version', () => {
	afterEach(() => {
		setLocale('en');
		vi.useRealTimers();
		vi.resetAllMocks();
	});

	it.each([
		['current', 'Up to date', null],
		['update_available', 'Update available', null],
		['stale', 'Advisory expired', null],
		['unknown', 'Update status unknown', '2027.2.0'],
	] as const)('shows %s independently of staging', async (status, label, stagedVersion) => {
		vi.mocked(adminSystemVersion).mockResolvedValue(versionPayload(status, stagedVersion));
		const { container } = render(Page);
		expect(await screen.findByText(label)).toBeVisible();
		expect(adminSystemVersion).toHaveBeenCalledOnce();
		expect(container.querySelector('button, form, input, a')).toBeNull();
		expect(screen.queryByText(/install the new package/) !== null).toBe(status === 'update_available');
		expect(screen.queryByText(/setjoinctl upgrade/) !== null).toBe(Boolean(stagedVersion));
	});

	it('does not imply a current version on a failed read and records the check time', async () => {
		vi.mocked(adminSystemVersion).mockRejectedValue(new Error('Offline'));
		const { container } = render(Page);
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		expect(screen.queryByText('Up to date')).toBeNull();
		expect(container.querySelector('[data-release-checked-at]')).toHaveTextContent(/last checked/i);
		expect(container.querySelector('[data-release-data-at]')).toBeNull();
	});

	it('retries a failed server version check in place', async () => {
		vi.mocked(adminSystemVersion)
			.mockRejectedValueOnce(new Error('Offline'))
			.mockResolvedValueOnce(versionPayload('update_available'));
		render(Page);
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		const retry = await screen.findByRole('button', { name: /retry|try again|check|refresh|reload/i });
		retry.click();
		expect(await screen.findByText('Update available')).toBeVisible();
		expect(adminSystemVersion).toHaveBeenCalledTimes(2);
		expect(screen.queryByText('Server version unavailable')).toBeNull();
	});

	it('localizes release times, keeps the machine-readable ISO value, and states the read-only scope', async () => {
		setLocale('zh');
		vi.mocked(adminSystemVersion).mockResolvedValue({
			version: '2027.1.0', stagedVersion: null,
			advisory: {
				status: 'current', latestVersion: '2027.1.0',
				publishedAt: '2026-12-01T08:30:00Z', expiresAt: '2027-01-01T00:00:00Z',
			},
		});
		const { container } = render(Page);
		expect(await screen.findByText('已是最新版本')).toBeVisible();
		const times = container.querySelectorAll('time');
		expect(times).toHaveLength(2);
		expect(times[0].getAttribute('datetime')).toBe('2026-12-01T08:30:00Z');
		expect(times[0].textContent).not.toBe('2026-12-01T08:30:00Z');
		expect(times[0].textContent).toMatch(/\d+月.*(周|星期)/);
		expect(times[1].getAttribute('datetime')).toBe('2027-01-01T00:00:00Z');
		expect(times[1].textContent).not.toBe('2027-01-01T00:00:00Z');
		expect(times[1].textContent).toMatch(/\d+月.*(周|星期)/);
		expect(container.querySelector('[data-release-scope]')).toHaveTextContent('只读');
		expect(container.querySelector('button, form, input, a')).toBeNull();
	});

	it('explains an unknown status only with known information and never claims it is unconfigured', async () => {
		vi.mocked(adminSystemVersion).mockResolvedValue(versionPayload('unknown'));
		const { container } = render(Page);
		expect(await screen.findByText('Update status unknown')).toBeVisible();
		const note = container.querySelector('[data-release-unknown-reason]');
		expect(note).toBeTruthy();
		expect(note?.textContent).toMatch(/did not report a reason/i);
		expect(document.body.textContent).not.toMatch(/not configured|unconfigured/i);
		expect(screen.queryByText(/install the new package/)).toBeNull();
		expect(screen.queryByText(/setjoinctl upgrade/)).toBeNull();
	});

	it('keeps the last successful version when a recheck fails, shows both times, and recovers on retry', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-12-23T10:00:00Z'));
		vi.mocked(adminSystemVersion)
			.mockResolvedValueOnce(versionPayload('update_available'))
			.mockRejectedValueOnce(new Error('Offline'))
			.mockResolvedValueOnce(versionPayload('current'));
		const { container } = render(Page);
		expect(await screen.findByText('Update available')).toBeVisible();
		const firstChecked = container.querySelector('[data-release-checked-at]')?.textContent ?? '';
		expect(firstChecked).toMatch(/last checked/i);
		expect(container.querySelector('[data-release-data-at]')?.textContent).toMatch(/data from/i);

		vi.setSystemTime(new Date('2026-12-23T10:05:00Z'));
		document.dispatchEvent(new Event('visibilitychange'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/could not refresh the server version/i);
		expect(screen.getByText('Update available')).toBeVisible();
		expect(container.querySelector('[data-release-checked-at]')?.textContent).not.toBe(firstChecked);
		expect(container.querySelector('[data-release-data-at]')?.textContent).toMatch(/data from/i);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Up to date')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(adminSystemVersion).toHaveBeenCalledTimes(3);
	});

	it('rejects a malformed version payload and keeps the last confirmed version on refresh', async () => {
		vi.mocked(adminSystemVersion)
			.mockResolvedValueOnce(versionPayload('update_available'))
			.mockResolvedValueOnce({
				version: '2027.1.0',
				stagedVersion: null,
				advisory: null,
			} as never);
		const { container } = render(Page);
		expect(await screen.findByText('Update available')).toBeVisible();
		const dataBefore = container.querySelector('[data-release-data-at]')?.textContent;
		expect(dataBefore).toMatch(/data from/i);

		document.dispatchEvent(new Event('visibilitychange'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/could not refresh the server version/i);
		expect(screen.getByText('Update available')).toBeVisible();
		expect(container.querySelector('[data-release-data-at]')?.textContent).toBe(dataBefore);
	});

	it('treats an initial payload without a valid version and advisory as unavailable', async () => {
		vi.mocked(adminSystemVersion).mockResolvedValue({
			version: '',
			stagedVersion: null,
			advisory: null,
		} as never);
		const { container } = render(Page);
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		expect(container.querySelector('[data-server-version]')).toHaveAttribute(
			'data-server-version-state',
			'refresh-failed'
		);
	});
});
