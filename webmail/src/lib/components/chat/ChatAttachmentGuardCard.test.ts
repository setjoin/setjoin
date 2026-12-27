import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ChatAttachmentGuardCard from './ChatAttachmentGuardCard.svelte';

function attachment() {
	return {
		filename: 'Quarterly report.pdf',
		sizeBytes: 2560,
		sha256: '0123456789abcdef'.repeat(4),
		scanState: 'clean' as const,
		canAccess: true,
		revoked: false,
		onPreview: vi.fn<() => void>(),
		onDownload: vi.fn<() => void>(),
	};
}

function actions() {
	return {
		preview: screen.getByRole('button', { name: 'Preview attachment' }),
		download: screen.getByRole('button', { name: 'Download' }),
	};
}

afterEach(cleanup);

describe('ChatAttachmentGuardCard', () => {
	it('shows only the short digest and dispatches each authorized action separately', async () => {
		const file = attachment();
		const { container } = render(ChatAttachmentGuardCard, file);
		expect(screen.getByRole('article', { name: file.filename })).toBeInTheDocument();
		expect(screen.getByText('2.5 KB')).toBeInTheDocument();
		expect(screen.getByText('SHA-256 0123456789ab')).toBeInTheDocument();
		expect(container.innerHTML).not.toContain(file.sha256);
		expect(screen.getByRole('status')).toHaveTextContent('Malware scan clean');
		const { preview, download } = actions();
		expect(preview).toBeEnabled();
		expect(download).toBeEnabled();
		expect(download).toHaveAccessibleDescription('Quarterly report.pdf Malware scan clean');
		await fireEvent.click(preview);
		expect(file.onPreview).toHaveBeenCalledTimes(1);
		expect(file.onDownload).not.toHaveBeenCalled();
		await fireEvent.click(download);
		expect(file.onDownload).toHaveBeenCalledTimes(1);
		expect(file.onPreview).toHaveBeenCalledTimes(1);
	});

	it('renders the filename as text and avoids displaying a malformed digest', () => {
		const filename = '<b>draft</b>.txt';
		const { container } = render(ChatAttachmentGuardCard, {
			...attachment(), filename, sizeBytes: 0, sha256: 'invalid-digest',
		});
		expect(screen.getByText(filename)).toBeInTheDocument();
		expect(screen.getByText('0 B')).toBeInTheDocument();
		expect(screen.getByText('SHA-256 —')).toBeInTheDocument();
		expect(container.innerHTML).not.toContain('invalid-digest');
	});

	it.each([
		['scanning', 'Scanning for malware'],
		['quarantined', 'Quarantined'],
		['blocked', 'Blocked'],
		['unavailable', 'Scan unavailable'],
	] as const)('blocks both actions while %s even if disabled is removed', async (scanState, label) => {
		const file = attachment();
		render(ChatAttachmentGuardCard, { ...file, scanState });
		expect(screen.getByRole('status')).toHaveTextContent(label);
		for (const button of Object.values(actions())) {
			expect(button).toBeDisabled();
			// Exercise the callback guard independently of native disabled behavior.
			button.removeAttribute('disabled');
			await fireEvent.click(button);
		}
		expect(file.onPreview).not.toHaveBeenCalled();
		expect(file.onDownload).not.toHaveBeenCalled();
	});

	it('suspends both actions during a rescan without stealing focus from another card', async () => {
		render(ChatAttachmentGuardCard, attachment());
		const other = actions().download;
		other.focus();
		const file = attachment();
		const { rerender, container } = render(ChatAttachmentGuardCard, { ...file, filename: 'notes.txt' });
		await rerender({ scanState: 'scanning' });
		const buttons = container.querySelectorAll('button');
		expect(buttons).toHaveLength(2);
		for (const button of buttons) expect(button).toBeDisabled();
		expect(other).toHaveFocus();
		await rerender({ scanState: 'clean' });
		for (const button of buttons) expect(button).toBeEnabled();
		expect(other).toHaveFocus();
	});

	it('requires current permission even after a clean result and restores focus on access loss', async () => {
		const file = attachment();
		const { rerender } = render(ChatAttachmentGuardCard, { ...file, scanState: 'scanning' });
		const status = screen.getByRole('status');
		const { preview, download } = actions();
		await rerender({ scanState: 'clean', canAccess: false });
		expect(status).toHaveTextContent('Access denied');
		expect(preview).toBeDisabled();
		expect(download).toBeDisabled();
		await rerender({ canAccess: true });
		expect(status).not.toHaveTextContent('Access denied');
		expect(preview).toBeEnabled();
		expect(download).toBeEnabled();
		preview.focus();
		await rerender({ canAccess: false });
		expect(screen.getByRole('article')).toHaveFocus();
		expect(preview).toBeDisabled();
		expect(download).toBeDisabled();
		await fireEvent.click(preview);
		await fireEvent.click(download);
		expect(file.onPreview).not.toHaveBeenCalled();
		expect(file.onDownload).not.toHaveBeenCalled();
	});

	it('returns focus to the card on Escape without triggering either action', async () => {
		const file = attachment();
		render(ChatAttachmentGuardCard, file);
		for (const button of Object.values(actions())) {
			button.focus();
			await fireEvent.keyDown(button, { key: 'Escape' });
			expect(screen.getByRole('article')).toHaveFocus();
		}
		expect(file.onPreview).not.toHaveBeenCalled();
		expect(file.onDownload).not.toHaveBeenCalled();
	});

	it('replaces all content on revocation and keeps the live region and focus intact', async () => {
		const file = attachment();
		const { rerender, container } = render(ChatAttachmentGuardCard, file);
		const status = screen.getByRole('status');
		const { preview, download } = actions();
		download.focus();
		await rerender({ revoked: true });
		expect(screen.getByRole('article', { name: 'Access revoked' })).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Access revoked');
		expect(container).toHaveTextContent(/^Access revoked$/);
		expect(container.innerHTML).not.toContain(file.filename);
		expect(container.innerHTML).not.toContain(file.sha256.slice(0, 12));
		expect(screen.queryByRole('button', { hidden: true })).toBeNull();
		await fireEvent.click(preview);
		await fireEvent.click(download);
		expect(file.onPreview).not.toHaveBeenCalled();
		expect(file.onDownload).not.toHaveBeenCalled();
	});

	it('starts redacted and ignores incoming metadata and scan changes while revoked', async () => {
		const { rerender, container } = render(ChatAttachmentGuardCard, { ...attachment(), revoked: true });
		expect(container).toHaveTextContent(/^Access revoked$/);
		await rerender({ filename: 'replacement.pdf', scanState: 'blocked', sizeBytes: 0 });
		expect(container).toHaveTextContent(/^Access revoked$/);
		expect(container.innerHTML).not.toContain('replacement.pdf');
		expect(container.querySelector('button, a, code, svg')).toBeNull();
	});
});
