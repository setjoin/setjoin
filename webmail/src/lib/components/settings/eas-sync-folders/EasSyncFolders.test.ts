import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import EasSyncFolders from './EasSyncFolders.svelte';
import type { EasSyncSnapshot } from './validateEasSync';

const snapshot = {
	revoked: false,
	folderSync: { deviceToServer: 1234, serverToDevice: 18 },
	mail: { deviceToServer: 25, serverToDevice: '18446744073709551615' },
	calendar: { deviceToServer: 0, serverToDevice: 42 },
	contacts: { deviceToServer: 56, serverToDevice: 57 }
} satisfies EasSyncSnapshot;

const network = vi.fn();
beforeEach(() => {
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('Exchange ActiveSync settings', () => {
	it('shows only the four scoped watermarks in each direction, without device metadata', () => {
		const report = { ...snapshot, deviceId: 'hidden-device', folderName: 'hidden-folder' };
		const { container } = render(EasSyncFolders, { props: { snapshot: report } });
		expect(screen.getByRole('region', { name: 'Exchange ActiveSync' })).toHaveAttribute('lang', 'en');
		const table = screen.getByRole('table', { name: 'Two-way sync' });
		expect(within(table).getAllByRole('columnheader').map(cell => cell.textContent))
			.toEqual(['Category', 'Device to server', 'Server to device']);
		expect(within(table).getAllByRole('rowheader').map(cell => cell.textContent))
			.toEqual(['Folders (FolderSync)', 'Mail', 'Calendar', 'Contacts']);
		expect(within(table).getAllByRole('cell').map(cell => cell.textContent)).toEqual([
			'1,234', '18', '25', '18,446,744,073,709,551,615', 'Pending', '42', '56', '57'
		]);
		expect(container.innerHTML).not.toMatch(/hidden-device|hidden-folder/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates one polite live region and removes stale checkpoints on revocation', async () => {
		const { rerender } = render(EasSyncFolders, { props: { snapshot: null } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Status unavailable');
		expect(screen.queryByRole('table')).toBeNull();

		const pending = { deviceToServer: '0', serverToDevice: 0 };
		await rerender({ snapshot: {
			revoked: false, folderSync: pending, mail: pending, calendar: pending, contacts: pending
		} });
		expect(status).toHaveTextContent('0 of 8 watermarks confirmed.');
		expect(screen.getAllByRole('cell', { name: 'Pending' })).toHaveLength(8);

		await rerender({ snapshot });
		expect(status).toHaveTextContent('7 of 8 watermarks confirmed.');
		await rerender({ snapshot: { ...snapshot, calendar: { deviceToServer: 43, serverToDevice: 44 } } });
		expect(status).toHaveTextContent('8 of 8 watermarks confirmed.');
		expect(screen.getByRole('row', { name: 'Calendar 43 44' })).toBeVisible();

		await rerender({ snapshot: { ...snapshot, revoked: true } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Sync stopped');
		expect(status).toHaveTextContent('Access for your device was revoked.');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByText('1,234')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('replaces a valid report with unavailable status for one invalid watermark', async () => {
		const { rerender } = render(EasSyncFolders, { props: { snapshot } });
		const status = screen.getByRole('status');
		await rerender({ snapshot: { ...snapshot, mail: { ...snapshot.mail, deviceToServer: -1 } } });
		expect(status).toHaveTextContent('Status unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ snapshot });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('7 of 8 watermarks confirmed.');
	});

	it('switches labels, numbers and stop notices in place across all three locales', async () => {
		const { rerender } = render(EasSyncFolders, { props: { snapshot } });
		const status = screen.getByRole('status');
		const region = screen.getByRole('region');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('7 von 8 Synchronisationsständen bestätigt.');
		expect(screen.getByRole('columnheader', { name: 'Vom Gerät zum Server' })).toBeVisible();
		expect(screen.getByRole('cell', { name: '1.234' })).toBeVisible();
		expect(screen.getByRole('rowheader', { name: 'Kontakte' })).toBeVisible();

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('已确认 7 个同步水位，共 8 个。');
		expect(screen.getByRole('columnheader', { name: '从服务器到设备' })).toBeVisible();
		expect(screen.getByRole('rowheader', { name: '文件夹（FolderSync）' })).toBeVisible();
		expect(screen.getByRole('cell', { name: '待确认' })).toBeVisible();
		await rerender({ snapshot: { revoked: true } });
		expect(status).toHaveTextContent('您所用设备的访问权限已被撤销');

		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Der Zugriff für Ihr Gerät wurde widerrufen.');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ snapshot: null });
		expect(status).toHaveTextContent('Bitte prüfen Sie');
		setLocale('en');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Please check your sync status again later.');
	});
});
