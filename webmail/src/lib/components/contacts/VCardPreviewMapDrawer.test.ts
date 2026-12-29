import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import VCardPreviewMapDrawer from './VCardPreviewMapDrawer.svelte';

const contact = {
	id: 'contact-1',
	displayName: 'Ada Wong',
	company: 'Orchard Press',
	jobTitle: 'Editor',
	emails: [
		{ type: 'work', address: 'ada@example.org' },
		{ type: 'home', address: 'aw@example.org' },
	],
	phones: [
		{ type: 'work', number: '+1 202 555 0100' },
		{ type: 'home', number: '+1 202 555 0101' },
	],
	postalAddresses: ['1 Oak Road', '2 A&B Lane #3, Zürich'],
};
const vCardText = 'BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Wong\r\nNOTE:<img src=x>\r\nEND:VCARD\r\n';
const mapProviderUrl = 'https://maps.example.org/find?lang=en&q=old';

function show(overrides: Partial<ComponentProps<typeof VCardPreviewMapDrawer>> = {}) {
	const onClose = vi.fn();
	const onCopy = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
	const onDownload = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(VCardPreviewMapDrawer, {
		contact, vCardText, onClose, onCopy, onDownload, ...overrides,
	});
	return { ...view, onClose, onCopy, onDownload };
}

function button(name: string | RegExp) {
	return screen.getByRole('button', { name });
}

describe('VCardPreviewMapDrawer', () => {
	beforeEach(() => {
		setLocale('en');
		vi.spyOn(window, 'open').mockReturnValue(null);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		setLocale('en');
	});

	it('presents contact details and the exact original text without interpreting markup', () => {
		show();
		const drawer = screen.getByRole('dialog', { name: 'vCard preview' });
		expect(within(drawer).getByRole('heading', { name: contact.displayName })).toBeVisible();
		expect(drawer).toHaveTextContent('Editor · Orchard Press');
		for (const email of contact.emails) expect(drawer).toHaveTextContent(email.address);
		for (const phone of contact.phones) expect(drawer).toHaveTextContent(phone.number);
		for (const address of contact.postalAddresses) expect(drawer).toHaveTextContent(address);
		expect(drawer.querySelector('pre')?.textContent).toBe(vCardText);
		expect(drawer.querySelector('img, a, iframe')).toBeNull();
	});

	it.each([
		[' \u200B\u200D\u2060\uFE0F ', 'Ada', 'Wong', 'Ada Wong'],
		['\u200B', '\u2060', 'Wong', 'Wong'],
		['\u200B', '\u200D', '\uFE0F', 'Unnamed contact'],
		[' علی\u200Cرضا ', 'Ada', 'Wong', 'علی\u200Cرضا'],
	])('skips invisible name fields and preserves joiners in visible names %#', (displayName, firstName, lastName, expected) => {
		show({ contact: { ...contact, displayName, firstName, lastName } });
		expect(screen.getByRole('heading', { name: expected }).textContent).toBe(expected);
	});

	it('keeps directory aliases out of maps and disables empty exports', () => {
		const { onCopy, onDownload } = show({
			contact: {
				id: 'directory-1', firstName: 'Ada', lastName: 'Wong', email: 'ada@example.org',
				addresses: [{ email: 'alias@example.org', type: 'alias', isPrimary: false }],
				postalAddresses: ['  '],
			},
			vCardText: '  ', mapProviderUrl,
		});
		expect(screen.getByRole('heading', { name: contact.displayName })).toBeVisible();
		expect(screen.getByText('ada@example.org')).toBeVisible();
		expect(screen.queryByRole('button', { name: /View map/ })).toBeNull();
		expect(screen.getByText('No vCard available.')).toBeVisible();
		expect(button('Copy vCard')).toBeDisabled();
		expect(button('Download vCard')).toBeDisabled();
		expect(onCopy).not.toHaveBeenCalled();
		expect(onDownload).not.toHaveBeenCalled();
	});

	it('skips malformed email and phone entries and falls back to the primary email', async () => {
		const email = 'primary@example.org';
		const { rerender } = show({
			contact: {
				...contact, email,
				emails: [null, { address: 123 }, contact.emails[0]] as unknown as typeof contact.emails,
				phones: [null, { number: 456 }, contact.phones[0]] as unknown as typeof contact.phones,
			},
		});
		expect(screen.getByText(contact.emails[0].address)).toBeVisible();
		expect(screen.getByText(contact.phones[0].number)).toBeVisible();
		expect(screen.queryByText(email)).toBeNull();
		expect(screen.queryByText(/^(123|456)$/)).toBeNull();
		await rerender({
			contact: {
				...contact, email,
				emails: [null] as unknown as typeof contact.emails,
				phones: 'invalid' as unknown as typeof contact.phones,
			},
		});
		expect(screen.getByText(email)).toBeVisible();
		expect(screen.queryByText(contact.phones[0].number)).toBeNull();
		expect(button('Copy vCard')).toBeEnabled();
	});

	it.each([
		null, { text: vCardText }, ' \u200B\r\n\u200D\u2060\uFE0F', '\u0000\r\n\u001B\u007F',
		vCardText.replace('Ada', 'A\uD840da'), vCardText.replace('Ada', 'A\uDC00da'),
	])(
		'keeps contact details but disables exports for malformed or invisible card text %#', async (value) => {
			const { onCopy, onDownload } = show({ vCardText: value as unknown as string });
			expect(screen.getByRole('heading', { name: contact.displayName })).toBeVisible();
			expect(screen.getByText('No vCard available.')).toBeVisible();
			expect(button('Copy vCard')).toBeDisabled();
			expect(button('Download vCard')).toBeDisabled();
			await fireEvent.click(button('Copy vCard'));
			await fireEvent.click(button('Download vCard'));
			expect(onCopy).not.toHaveBeenCalled();
			expect(onDownload).not.toHaveBeenCalled();
		}
	);

	it('copies and downloads the unmodified vCard and announces each result', async () => {
		const text = vCardText.replace('Ada', '\uD840\uDC00');
		const { onCopy, onDownload } = show({ vCardText: text });
		await fireEvent.click(button('Copy vCard'));
		expect(onCopy).toHaveBeenCalledWith(text);
		expect(screen.getByRole('status')).toHaveTextContent('vCard copied.');
		await fireEvent.click(button('Download vCard'));
		expect(onDownload).toHaveBeenCalledWith(text);
		expect(screen.getByRole('status')).toHaveTextContent('Download requested.');
		expect(window.open).not.toHaveBeenCalled();
	});

	it('blocks duplicate exports, reports a safe error and allows retry', async () => {
		const { onCopy, onDownload } = show();
		let fail!: (reason: Error) => void;
		onCopy.mockReturnValueOnce(new Promise<void>((_, reject) => { fail = reject; }));
		await fireEvent.click(button('Copy vCard'));
		expect(button('Copy vCard')).toBeDisabled();
		expect(button('Download vCard')).toBeDisabled();
		await fireEvent.click(button('Download vCard'));
		expect(onDownload).not.toHaveBeenCalled();
		fail(new Error('private failure details'));
		await waitFor(() => {
			expect(screen.getByRole('status')).toHaveTextContent('Couldn’t export this vCard. Try again.');
		});
		expect(screen.queryByText(/private failure/)).toBeNull();
		await fireEvent.click(button('Copy vCard'));
		expect(onCopy).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toHaveTextContent('vCard copied.');
	});

	it('ignores completion of an export from the previous contact', async () => {
		const { onDownload, rerender } = show();
		let finish!: () => void;
		const download = new Promise<void>((resolve) => { finish = resolve; });
		onDownload.mockReturnValueOnce(download);
		await fireEvent.click(button('Download vCard'));
		await rerender({ contact: { id: 'another' }, vCardText: 'FN:Another' });
		expect(button('Download vCard')).toBeEnabled();
		finish();
		await download;
		await tick();
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it.each(['success', 'failure'])('ignores late copy %s after reopening the same card', async (outcome) => {
		const { onCopy, onDownload, rerender } = show();
		let settleCopy!: () => void;
		const copy = new Promise<void>((resolve, reject) => {
			settleCopy = outcome === 'success' ? resolve : () => reject(new Error('Copy failed'));
		});
		let finishDownload!: () => void;
		const download = new Promise<void>((resolve) => { finishDownload = resolve; });
		onCopy.mockReturnValueOnce(copy);
		onDownload.mockReturnValueOnce(download);
		await fireEvent.click(button('Copy vCard'));
		expect(onCopy).toHaveBeenCalledExactlyOnceWith(vCardText);
		await rerender({ open: false });
		await rerender({ open: true });
		await fireEvent.click(button('Download vCard'));
		expect(onDownload).toHaveBeenCalledExactlyOnceWith(vCardText);

		settleCopy();
		await Promise.allSettled([copy]);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Preparing download…');
		expect(button('Copy vCard')).toBeDisabled();
		expect(button('Download vCard')).toBeDisabled();
		finishDownload();
		await download;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Download requested.');
		expect(button('Copy vCard')).toBeEnabled();
	});

	it('keeps the export lock through a refresh of the same contact and card', async () => {
		const { onCopy, onDownload, rerender } = show();
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		onCopy.mockReturnValueOnce(request);
		await fireEvent.click(button('Copy vCard'));
		await rerender({ contact: { ...contact, jobTitle: 'Publisher' } });
		expect(screen.getByText('Publisher · Orchard Press')).toBeVisible();
		expect(button('Copy vCard')).toBeDisabled();
		expect(button('Download vCard')).toBeDisabled();
		await fireEvent.click(button('Copy vCard'));
		await fireEvent.click(button('Download vCard'));
		expect(onCopy).toHaveBeenCalledExactlyOnceWith(vCardText);
		expect(onDownload).not.toHaveBeenCalled();
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('vCard copied.');
		expect(button('Download vCard')).toBeEnabled();
	});

	it('updates the drawer and provider guidance when the locale changes', async () => {
		show();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('dialog', { name: 'vCard 预览' })).toBeVisible();
		expect(button(/查看地图 — 1 Oak Road/)).toHaveAccessibleDescription(/HTTPS 地图服务/);
		setLocale('de');
		await tick();
		expect(button('vCard kopieren')).toBeEnabled();
	});

	it.each([
		undefined, null, '', '  ', 'http://maps.example.org', '//maps.example.org',
		'javascript:void(0)', 'data:text/plain,map', 'https:maps.example.org', 'https:///maps.example.org',
		'https://', 'https://bad host', 'https://user@maps.example.org', 'https://maps.example.org:bad',
		'https://maps..example.org', 'https://maps%2E.example.org',
		'https://*.example.org', 'https://%2A.example.org', 'https://-maps.example.org', 'https://maps-.example.org',
		'https://' + 'a'.repeat(64) + '.example.org', 'https://' + ('a'.repeat(63) + '.').repeat(4) + 'org',
		'https://@maps.example.org', 'https://maps.example.org/find\u0000', 'https://maps.example.org/\uD800',
		'https://maps.example.org/find%ZZ?lang=en', 'https://maps.example.org/find#view%',
		'https://maps.example.org/find?region=%ZZ', 'https://maps.example.org/find?region=%C3',
	])('disables maps for an absent or invalid provider (%s)', async (endpoint) => {
		show({ mapProviderUrl: endpoint });
		const launch = button(/View map — 1 Oak Road/);
		expect(launch).toBeDisabled();
		expect(launch).toHaveAccessibleDescription(/HTTPS map provider/);
		await fireEvent.click(launch);
		expect(screen.getAllByRole('dialog')).toHaveLength(1);
		expect(window.open).not.toHaveBeenCalled();
	});

	it('revokes consent when a malformed provider would coerce to the approved URL', async () => {
		const { rerender } = show({ mapProviderUrl });
		await fireEvent.click(button(/View map — 1 Oak Road/));
		expect(button('Open map')).toBeVisible();
		await rerender({ mapProviderUrl: [mapProviderUrl] as unknown as string });
		expect(screen.queryByRole('button', { name: 'Open map' })).toBeNull();
		expect(button(/View map — 1 Oak Road/)).toBeDisabled();
		expect(window.open).not.toHaveBeenCalled();
	});

	it('confirms and opens the same normalized internationalized provider host', async () => {
		show({ mapProviderUrl: 'https://bücher.example.org/find' });
		await fireEvent.click(button(/View map — 1 Oak Road/));
		expect(screen.getByRole('dialog', { name: 'Share this address?' })).toHaveTextContent('xn--bcher-kva.example.org');
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://xn--bcher-kva.example.org/find?q=1+Oak+Road', '_blank', 'noopener,noreferrer',
		);
	});

	it('preserves encoded provider values when replacing the address query', async () => {
		show({ mapProviderUrl: 'https://maps.example.org/find%20place?region=Z%C3%BCrich%26West&q=old' });
		await fireEvent.click(button(/View map — 1 Oak Road/));
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://maps.example.org/find%20place?region=Z%C3%BCrich%26West&q=1+Oak+Road', '_blank', 'noopener,noreferrer',
		);
	});

	it('keeps the card available without map actions for a scalar postal list', () => {
		show({
			contact: { ...contact, postalAddresses: '1 Oak Road' as unknown as string[] },
			mapProviderUrl,
		});
		expect(screen.getByRole('heading', { name: contact.displayName })).toBeVisible();
		expect(button('Copy vCard')).toBeEnabled();
		expect(screen.queryByRole('button', { name: /View map/ })).toBeNull();
	});

	it('excludes malformed postal entries and preserves a valid multiline selection', async () => {
		const address = '1 Oak Road\nZürich';
		const postalAddresses = ['A\u0000B', '\uD800', '\u202Eroad', '\uFFFD', '\u200B', 'a'.repeat(1025), address];
		show({ contact: { ...contact, postalAddresses }, mapProviderUrl });
		expect(screen.getAllByRole('button', { name: /View map/ })).toHaveLength(1);
		await fireEvent.click(button(/View map — 1 Oak Road/));
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledExactlyOnceWith(
			'https://maps.example.org/find?lang=en&q=1+Oak+Road%0AZ%C3%BCrich', '_blank', 'noopener,noreferrer',
		);
	});

	it('rechecks connectivity on confirmation and lets the user retry a failed launch', async () => {
		show({ mapProviderUrl });
		await fireEvent.click(button(/View map — 1 Oak Road/));
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		await fireEvent.click(button('Open map'));
		expect(window.open).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t open the map.');
		online.mockReturnValue(true);
		vi.mocked(window.open).mockImplementationOnce(() => { throw new Error('private details'); });
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t open the map.');
		expect(screen.queryByText(/private details/)).toBeNull();
		await fireEvent.click(button('Open map'));
		expect(window.open).toHaveBeenCalledTimes(2);
		expect(window.open).toHaveBeenLastCalledWith(
			'https://maps.example.org/find?lang=en&q=1+Oak+Road', '_blank', 'noopener,noreferrer',
		);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Open map' })).toBeNull();
	});

	it('shares only the selected address after confirmation and requires fresh consent each time', async () => {
		show({ mapProviderUrl });
		const launch = button(/View map — 2 A&B/);
		await fireEvent.click(launch);
		const prompt = screen.getByRole('dialog', { name: 'Share this address?' });
		expect(prompt).toHaveTextContent('maps.example.org');
		expect(prompt).toHaveTextContent(contact.postalAddresses[1]);
		expect(prompt).not.toHaveTextContent(contact.postalAddresses[0]);
		expect(document.querySelector('a[href], iframe, img')).toBeNull();
		expect(window.open).not.toHaveBeenCalled();
		await fireEvent.click(within(prompt).getByRole('button', { name: 'Open map' }));
		expect(window.open).toHaveBeenCalledTimes(1);
		expect(window.open).toHaveBeenCalledWith(
			'https://maps.example.org/find?lang=en&q=2+A%26B+Lane+%233%2C+Z%C3%BCrich',
			'_blank', 'noopener,noreferrer',
		);
		expect(screen.getAllByRole('dialog')).toHaveLength(1);
		await fireEvent.click(launch);
		await fireEvent.click(button('Cancel'));
		expect(screen.getAllByRole('dialog')).toHaveLength(1);
		expect(window.open).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ mapProviderUrl: 'https://other.example.org' },
		{ mapProviderUrl: null },
		{ contact: { ...contact, id: 'another' } },
		{ contact: { ...contact, postalAddresses: ['Other address'] } },
		{ open: false },
	])('revokes pending consent when the selection or configuration changes (%#)', async (change) => {
		const { rerender } = show({ mapProviderUrl });
		await fireEvent.click(button(/View map — 1 Oak Road/));
		expect(button('Open map')).toBeVisible();
		await rerender(change);
		expect(screen.queryByRole('button', { name: 'Open map' })).toBeNull();
		await rerender({ open: true, contact, mapProviderUrl });
		expect(screen.getAllByRole('dialog')).toHaveLength(1);
		expect(window.open).not.toHaveBeenCalled();
	});

	it('wraps focus, cancels only the top layer on Escape and restores both triggers', async () => {
		const opener = document.createElement('button');
		document.body.appendChild(opener);
		try {
			opener.focus();
			const { onClose, rerender } = show({ mapProviderUrl });
			expect(screen.getByRole('dialog')).toHaveFocus();
			await fireEvent.keyDown(document, { key: 'Tab', shiftKey: true });
			expect(button('Download vCard')).toHaveFocus();
			await fireEvent.keyDown(document, { key: 'Tab' });
			expect(button('Close')).toHaveFocus();
			const launch = button(/View map — 1 Oak Road/);
			launch.focus();
			await fireEvent.click(launch);
			expect(screen.getByRole('dialog', { name: 'Share this address?' })).toHaveFocus();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(launch).toHaveFocus();
			expect(onClose).not.toHaveBeenCalled();
			expect(window.open).not.toHaveBeenCalled();
			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(onClose).toHaveBeenCalledTimes(1);
			await rerender({ open: false });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(opener).toHaveFocus();
		} finally {
			opener.remove();
		}
	});
});
