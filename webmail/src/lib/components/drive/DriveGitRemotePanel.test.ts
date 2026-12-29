import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitRemotePanel from './DriveGitRemotePanel.svelte';
import panelSource from './DriveGitRemotePanel.svelte?raw';

const remoteUrl = 'https://git.example.org/team/design.git';
const props = {
	enabled: true,
	remoteUrl,
	tokenScope: 'read',
	lfs: { totalBytes: 4096, uniqueBytes: 1024 },
	branches: [
		{ name: 'main', protected: true },
		{ name: 'topic/layout', protected: false },
	],
} satisfies ComponentProps<typeof DriveGitRemotePanel>;

function clipboard() {
	const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
	vi.stubGlobal('navigator', { clipboard: { writeText } });
	return writeText;
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

afterEach(() => {
	vi.unstubAllGlobals();
	setLocale('en');
});

describe('DriveGitRemotePanel', () => {
	it('hides repository data and disables copying by default and after revocation', async () => {
		const writeText = clipboard();
		const { container, rerender } = render(DriveGitRemotePanel, { ...props, enabled: undefined });
		expect(screen.getByRole('status')).toHaveTextContent('Git access is disabled.');
		expect(container.innerHTML).not.toContain(remoteUrl);
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender({ enabled: true });
		expect(button('Copy HTTPS URL')).toBeEnabled();
		await rerender({ enabled: false });
		expect(container.innerHTML).not.toContain(remoteUrl);
		expect(container.textContent).not.toMatch(/topic\/layout|SHA-256|Read only/);
		await fireEvent.click(screen.getByRole('button'));
		expect(writeText).not.toHaveBeenCalled();
	});

	it.each([
		'http://git.example.org/team/design.git',
		'https://user@git.example.org/team/design.git',
		`${remoteUrl}?signature=private`,
		`${remoteUrl}#private`,
		`${remoteUrl}/%0Aprivate`,
		`${remoteUrl}/../private`,
		`${remoteUrl};echo private`,
		`${remoteUrl}\nprivate`,
		'https://git..example.org/team/design.git',
		'https://git.example.org:0/team/design.git',
		'https://git.example.org:99999/team/design.git',
	])('rejects invalid URL %s without echoing it', (url) => {
		const { container } = render(DriveGitRemotePanel, { ...props, remoteUrl: url, ghCompatible: true });
		expect(screen.getByRole('status')).toHaveTextContent('No valid HTTPS remote');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(container.innerHTML).not.toMatch(/git\.example\.org|private|git clone|gh repo/);
	});

	it('copies exactly the selected public URL or command and gates the gh command separately', async () => {
		const writeText = clipboard();
		const { rerender } = render(DriveGitRemotePanel, props);
		expect(screen.getByText(remoteUrl)).toBeVisible();
		expect(screen.getByText(`git clone ${remoteUrl}`)).toBeVisible();
		expect(screen.queryByText(/gh repo clone/)).toBeNull();
		await fireEvent.click(button('Copy HTTPS URL'));
		expect(screen.getByRole('status')).toHaveTextContent('Copied to clipboard.');
		await fireEvent.click(button('Copy Git command'));
		await rerender({ ghCompatible: true });
		expect(screen.getByText(`gh repo clone ${remoteUrl}`)).toBeVisible();
		await fireEvent.click(button('Copy gh command'));
		expect(writeText.mock.calls).toEqual([[remoteUrl], [`git clone ${remoteUrl}`], [`gh repo clone ${remoteUrl}`]]);
	});

	it('offers manual copy on failure without displaying error details and allows retry', async () => {
		const writeText = clipboard().mockRejectedValueOnce(new Error('private diagnostic'));
		const { container } = render(DriveGitRemotePanel, props);
		await fireEvent.click(button('Copy HTTPS URL'));
		expect(screen.getByRole('status')).toHaveTextContent('copy it manually');
		expect(container.innerHTML).not.toContain('private diagnostic');
		await fireEvent.click(button('Copy HTTPS URL'));
		expect(screen.getByRole('status')).toHaveTextContent('Copied to clipboard.');
		expect(writeText).toHaveBeenCalledTimes(2);
	});

	it('blocks concurrent copies and ignores completion for a previous remote', async () => {
		const pending = Promise.withResolvers<void>();
		const writeText = clipboard().mockReturnValueOnce(pending.promise);
		const { rerender } = render(DriveGitRemotePanel, props);
		await fireEvent.click(button('Copy Git command'));
		expect(screen.getByRole('status')).toHaveTextContent('Copying');
		expect(button('Copy HTTPS URL')).toBeDisabled();
		await fireEvent.click(button('Copy HTTPS URL'));
		expect(writeText).toHaveBeenCalledTimes(1);
		await rerender({ remoteUrl: 'https://git.example.org/team/notes.git' });
		expect(button('Copy HTTPS URL')).toBeEnabled();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it('keeps unrecognized metadata out of the DOM and clipboard when scope is missing', async () => {
		const writeText = clipboard();
		const data = { ...props, tokenScope: undefined, token: 'private-marker' };
		const { container } = render(DriveGitRemotePanel, data);
		expect(screen.getByText('Unavailable')).toBeVisible();
		expect(container.innerHTML).not.toContain(data.token);
		await fireEvent.click(button('Copy Git command'));
		expect(writeText).toHaveBeenCalledExactlyOnceWith(`git clone ${remoteUrl}`);
	});

	it('allows scope and protection badges to wrap and grow when text is enlarged', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const badge = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === 'section :global(.badge)');
		expect(badge?.style.height).toBe('auto');
		expect(badge?.style.whiteSpace).toBe('normal');
		expect(badge?.style.overflowWrap).toBe('anywhere');
		expect(badge?.style.paddingBlock).toBe('var(--space-0-5)');
	});

	it('describes branch protection and token permissions in text', async () => {
		const { rerender } = render(DriveGitRemotePanel, props);
		const list = screen.getByRole('list', { name: 'Branch protection' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent('main Protected');
		expect(rows[1]).toHaveTextContent('topic/layout Unprotected');
		expect(screen.getByText('Read only')).toBeVisible();
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ tokenScope: 'read-write', branches: [] });
		expect(screen.getByText('Read and write')).toBeVisible();
		expect(screen.getByText('No branches yet.')).toBeVisible();
		await rerender({ tokenScope: 'none' });
		expect(screen.getByText('No access')).toBeVisible();
	});

	it.each([
		{ reason: 'non-array', value: { length: 0 } },
		{ reason: 'missing row', value: [props.branches[0], null] },
		{ reason: 'blank name', value: [{ name: ' ', protected: true }] },
		{ reason: 'duplicate name', value: [...props.branches, { name: 'main', protected: false }] },
		{ reason: 'trailing space', value: [...props.branches, { name: 'main ', protected: false }] },
		{ reason: 'invisible separator', value: [...props.branches, { name: 'ma\u200bin', protected: false }] },
		{ reason: 'unpaired surrogate', value: [{ name: 'main\ud800', protected: true }] },
		{ reason: 'non-boolean protection', value: [{ name: 'main', protected: 'false' }] }
	])('withdraws branch protection for $reason without disabling the remote', async ({ value }) => {
		const { rerender } = render(DriveGitRemotePanel, props);
		await rerender({ branches: value as unknown as typeof props.branches });
		expect(screen.queryByRole('list', { name: 'Branch protection' })).toBeNull();
		expect(screen.getByText('Unavailable')).toBeVisible();
		expect(screen.queryByText('No branches yet.')).toBeNull();
		expect(button('Copy HTTPS URL')).toBeEnabled();
	});

	it('calculates savings from distinct SHA-256 bytes and handles an empty store', async () => {
		const { rerender } = render(DriveGitRemotePanel, props);
		expect(screen.getByRole('heading', { name: 'Git LFS · SHA-256 deduplication' })).toBeVisible();
		expect(screen.getAllByRole('definition').map((item) => item.textContent))
			.toEqual(['4.0 KB', '1.0 KB', '3.0 KB (75%)']);
		await rerender({ lfs: { totalBytes: 0, uniqueBytes: 0 } });
		expect(screen.getByText('0 B (0%)')).toBeVisible();
	});

	it.each([
		undefined,
		{ totalBytes: 10, uniqueBytes: 11 },
		{ totalBytes: 10, uniqueBytes: -1 },
		{ totalBytes: Number.NaN, uniqueBytes: 1 },
		{ totalBytes: Number.MAX_SAFE_INTEGER + 1, uniqueBytes: 1 },
	])('does not invent savings from missing or invalid counts (%j)', (lfs) => {
		render(DriveGitRemotePanel, { ...props, lfs });
		expect(screen.getByText('Unavailable')).toBeVisible();
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it('switches labels, percentages and live feedback in place', async () => {
		clipboard();
		render(DriveGitRemotePanel, props);
		await fireEvent.click(button('Copy HTTPS URL'));
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 远程仓库' })).toHaveAttribute('lang', 'zh');
		expect(button('复制 Git 命令')).toBeEnabled();
		expect(screen.getByText('只读')).toBeVisible();
		expect(screen.getByText('已保护')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('已复制到剪贴板。');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git-Remote' })).toHaveAttribute('lang', 'de');
		expect(button('HTTPS-URL kopieren')).toBeEnabled();
		expect(screen.getByText('Nur lesen')).toBeVisible();
		expect(screen.getByText('Ungeschützt')).toBeVisible();
		expect(screen.getByText('3.0 KB (75 %)')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('In die Zwischenablage kopiert.');
	});
});
