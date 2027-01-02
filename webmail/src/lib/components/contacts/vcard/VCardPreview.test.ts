import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import VCardPreview from './VCardPreview.svelte';

const vCardText = [
	'BEGIN:VCARD', 'VERSION:4.0', 'FN:<img src=x> Lee & Co.', 'EMAIL:lee@example.test',
	'PHOTO;MEDIATYPE=image/png:https://images.example.test/lee.png',
	'NOTE:private note', 'ADR:;;private street;;;;', 'END:VCARD', ''
].join('\r\n');
const location = { address: 'A&B #7', coordinates: { latitude: 42, longitude: -8 } };
const config = {
	enabled: true,
	allowedHosts: ['maps.example.test'],
	template: 'https://maps.example.test/search?q={address}'
};
const mapContext = { config, online: true, serviceAvailable: true };

function show(overrides: Partial<ComponentProps<typeof VCardPreview>> = {}) {
	const onCopy = vi.fn<(wire: string) => Promise<void>>().mockResolvedValue(undefined);
	const onDownload = vi.fn<(wire: string) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(VCardPreview, {
		vCardText, mimeType: 'text/vcard', location, onCopy, onDownload, ...overrides
	});
	return { ...view, onCopy, onDownload };
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

describe('VCardPreview', () => {
	beforeEach(() => {
		setLocale('en');
		vi.spyOn(window, 'open').mockReturnValue(null);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		setLocale('en');
	});

	it('renders literal text without resources and exchanges only the regenerated card', async () => {
		const { onCopy, onDownload } = show();
		const preview = screen.getByRole('region', { name: 'vCard preview' });
		expect(within(preview).getByRole('heading', { name: '<img src=x> Lee & Co.' })).toBeVisible();
		expect(preview).toHaveTextContent('lee@example.test');
		expect(preview).not.toHaveTextContent(/private note|private street/);
		expect(preview.querySelector('img, a, iframe, object, script')).toBeNull();
		const wire = [
			'BEGIN:VCARD', 'VERSION:4.0', 'FN:<img src=x> Lee & Co.', 'N:;;;;',
			'PHOTO:https://images.example.test/lee.png', 'EMAIL:lee@example.test', 'END:VCARD', ''
		].join('\r\n');
		await fireEvent.click(button('Copy vCard'));
		expect(onCopy).toHaveBeenCalledExactlyOnceWith(wire);
		expect(screen.getByRole('status')).toHaveTextContent('vCard copied.');
		await fireEvent.click(button('Download vCard'));
		expect(onDownload).toHaveBeenCalledExactlyOnceWith(wire);
		expect(screen.getByRole('status')).toHaveTextContent('Download requested.');
	});

	it.each(['--0229', '20000229'])('omits a private leap-day birthday %s on copy, download and reopen', async (birthday) => {
		const source = ['BEGIN:VCARD', 'VERSION:4.0', 'FN:Lee', 'BDAY:' + birthday, 'END:VCARD', ''].join('\r\n');
		const { onCopy, onDownload, rerender } = show({ vCardText: source });
		const notice = 'Private, unsupported or repeated fields were left out.';
		expect(screen.getByText(notice)).toBeVisible();
		expect(screen.getByRole('region', { name: 'vCard preview' })).not.toHaveTextContent(birthday);
		await fireEvent.click(button('Copy vCard'));
		await fireEvent.click(button('Download vCard'));
		const wire = ['BEGIN:VCARD', 'VERSION:4.0', 'FN:Lee', 'N:;;;;', 'END:VCARD', ''].join('\r\n');
		expect(onCopy).toHaveBeenCalledExactlyOnceWith(wire);
		expect(onDownload).toHaveBeenCalledExactlyOnceWith(wire);
		await rerender({ vCardText: wire });
		expect(screen.getByRole('heading', { name: 'Lee' })).toBeVisible();
		expect(screen.queryByText(notice)).toBeNull();
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it('removes preview, map and export controls when input becomes invalid', async () => {
		const { rerender } = show({ mapContext });
		await fireEvent.click(button('View map'));
		await rerender({ vCardText: 'FN:invalid' });
		expect(screen.getByRole('alert')).toHaveTextContent('Choose another card.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText(location.address)).toBeNull();
		expect(window.open).not.toHaveBeenCalled();
	});

	it('blocks duplicate submissions and ignores an old export after selection changes', async () => {
		const { onCopy, onDownload, rerender } = show();
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		onCopy.mockReturnValueOnce(request);
		await fireEvent.click(button('Copy vCard'));
		expect(button('Copy vCard')).toBeDisabled();
		await rerender({ mapContext });
		expect(button('View map')).toBeDisabled();
		await rerender({ location: { address: 'Another street' } });
		expect(button('Copy vCard')).toBeDisabled();
		await fireEvent.click(button('Copy vCard'));
		expect(onCopy).toHaveBeenCalledTimes(1);
		expect(button('Download vCard')).toBeDisabled();
		await fireEvent.click(button('Download vCard'));
		expect(onDownload).not.toHaveBeenCalled();
		await rerender({ vCardText: vCardText.replace('Lee', 'Lin') });
		expect(button('Copy vCard')).toBeEnabled();
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status').textContent).toBe('');
		onDownload.mockRejectedValueOnce(new Error('sensitive details'));
		await fireEvent.click(button('Download vCard'));
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Please try again.'));
		expect(screen.queryByText(/sensitive details/)).toBeNull();
		expect(button('Download vCard')).toBeEnabled();
	});

	it('keeps a pending export across equivalent MIME types until the card becomes unsupported', async () => {
		const { onCopy, onDownload, rerender } = show();
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		onDownload.mockReturnValueOnce(request);
		await fireEvent.click(button('Download vCard'));
		for (const mimeType of ['TEXT/VCARD', 'text/vcard; charset=UTF-8']) {
			await rerender({ mimeType });
			expect(button('Download vCard')).toBeDisabled();
			expect(button('Copy vCard')).toBeDisabled();
			await fireEvent.click(button('Download vCard'));
			await fireEvent.click(button('Copy vCard'));
		}
		expect(onDownload).toHaveBeenCalledTimes(1);
		expect(onCopy).not.toHaveBeenCalled();
		await rerender({ mimeType: 'text/html' });
		expect(screen.getByRole('alert')).toHaveTextContent('Unsupported file type.');
		await rerender({ mimeType: 'text/vcard' });
		expect(button('Download vCard')).toBeEnabled();
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it('ignores a pending address copy after the postal selection changes', async () => {
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		const writeText = vi.fn<(text: string) => Promise<void>>().mockReturnValueOnce(request);
		vi.stubGlobal('navigator', { clipboard: { writeText }, onLine: true });
		const { rerender } = show();
		await fireEvent.click(button('Copy address'));
		expect(writeText).toHaveBeenCalledExactlyOnceWith(location.address);
		expect(button('Copy address')).toBeDisabled();
		await rerender({ location: { address: 'Another street' } });
		expect(button('Copy address')).toBeEnabled();
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it('offers local copy only by default and uses formal localized guidance', async () => {
		const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
		vi.stubGlobal('navigator', { clipboard: { writeText }, onLine: true });
		const { onCopy } = show();
		expect(screen.queryByRole('button', { name: 'View map' })).toBeNull();
		await fireEvent.click(button('Copy address'));
		expect(writeText).toHaveBeenCalledExactlyOnceWith(location.address);
		expect(onCopy).not.toHaveBeenCalled();
		expect(window.open).not.toHaveBeenCalled();
		setLocale('zh');
		await tick();
		expect(screen.getByText(/您仍可复制地址/)).toBeVisible();
		expect(button('复制地址')).toBeEnabled();
		setLocale('de');
		await tick();
		expect(screen.getByText(/Sie können die Adresse/)).toBeVisible();
		expect(button('Adresse kopieren')).toBeEnabled();
	});

	it('requires fresh confirmation and never puts the location or URL in the dialog', async () => {
		show({ mapContext });
		const trigger = button('View map');
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Open external map?' });
		expect(dialog).toHaveTextContent('postal address to maps.example.test');
		expect(dialog).not.toHaveTextContent(/A&B|https:|lee@example|42/);
		expect(document.querySelector('a[href]')).toBeNull();
		await fireEvent.click(button('Cancel'));
		expect(trigger).toHaveFocus();
		expect(window.open).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://maps.example.test/search?q=A%26B%20%237', '_blank', 'noopener,noreferrer'
		);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('keeps the same map confirmation across unrelated props and equivalent MIME types', async () => {
		const { rerender } = show({ mapContext });
		await fireEvent.click(button('View map'));
		const dialog = screen.getByRole('dialog');
		await rerender({ onCopy: vi.fn() });
		expect(screen.getByRole('dialog')).toBe(dialog);
		await rerender({ mimeType: 'TEXT/VCARD; charset=UTF-8' });
		expect(screen.getByRole('dialog')).toBe(dialog);
		expect(window.open).not.toHaveBeenCalled();
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://maps.example.test/search?q=A%26B%20%237', '_blank', 'noopener,noreferrer'
		);
	});

	it('shares only coordinates when required and rechecks browser connectivity', async () => {
		const template = 'https://maps.example.test/?point={lat},{lon}';
		show({ mapContext: { ...mapContext, config: { ...config, template } } });
		await fireEvent.click(button('View map'));
		expect(screen.getByRole('dialog')).toHaveTextContent('coordinates to maps.example.test');
		vi.spyOn(navigator, 'onLine', 'get').mockReturnValueOnce(false);
		await fireEvent.click(button('Open map'));
		expect(window.open).not.toHaveBeenCalled();
		await fireEvent.click(button('View map'));
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://maps.example.test/?point=42,-8', '_blank', 'noopener,noreferrer'
		);
	});

	it.each([
		{ location: { address: 'Another street' } },
		{ vCardText: vCardText.replace('Lee', 'Lin') },
		{ mimeType: 'text/html' },
		{ mapContext: { ...mapContext, serviceAvailable: false } },
		{ mapContext: { ...mapContext, config: { ...config, allowedHosts: [] } } },
		{ mapContext: { ...mapContext, config: { ...config, template: 'https://maps.example.test/?q={address}' } } }
	])('expires consent on a selection or policy change %#', async (change) => {
		const { rerender } = show({ mapContext });
		await fireEvent.click(button('View map'));
		expect(button('Open map')).toBeVisible();
		await rerender(change);
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ location, mapContext, vCardText, mimeType: 'text/vcard' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(window.open).not.toHaveBeenCalled();
	});
});
