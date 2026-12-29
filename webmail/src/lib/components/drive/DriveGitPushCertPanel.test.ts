import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import panelSource from './DriveGitPushCertPanel.svelte?raw';
import DriveGitPushCertPanel, { type DriveGitPushCertReceipt } from './DriveGitPushCertPanel.svelte';

const receipt: DriveGitPushCertReceipt = {
	refName: 'refs/heads/main',
	certificateOid: '0123456789abcdef'.repeat(4),
	signer: 'Morgan',
	signature: 'verified',
	nonce: 'fresh',
	protectedRef: 'allowed',
};

afterEach(() => setLocale('en'));

describe('DriveGitPushCertPanel', () => {
	it('keeps wrapped actions padded and preserves focus and status dots in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === 'header :global(.sj-btn)');
		expect(button?.style).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		const forced = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const styles = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === 'strong::before')?.style.border)
			.toBe('1px solid canvastext');
		for (const selector of ['h2:focus', 'header :global(.sj-btn:focus-visible)']) {
			const focus = styles.find(rule => rule.selectorText.split(', ').includes(selector));
			expect(focus?.style).toMatchObject({ outline: 'var(--space-0-5) solid Highlight', boxShadow: 'none' });
		}
	});

	it('shows only short certificate IDs, including when two pushes share a prefix', () => {
		const other = {
			...receipt,
			certificateOid: '0123456789ab' + 'e'.repeat(28),
			refName: 'refs/heads/topic/layout',
			protectedRef: 'unprotected',
			rawNonce: 'private-challenge',
			rawCertificate: 'private-payload',
		} as const;
		const { container } = render(DriveGitPushCertPanel, { receipts: [receipt, other] });
		const list = screen.getByRole('list', { name: 'Signed Git pushes' });
		const [main, topic] = within(list).getAllByRole('listitem');
		expect(within(main).getByRole('heading', { name: receipt.refName })).toBeVisible();
		expect(main).toHaveTextContent('Protected branch · Allowed');
		expect(within(main).getAllByRole('definition').map(node => node.textContent))
			.toEqual(['0123456789ab', 'Morgan', 'Verified', 'Fresh']);
		expect(topic).toHaveTextContent('Unprotected branch');
		expect(within(topic).getByText('0123456789ab')).toBeVisible();
		expect(container.innerHTML).not.toMatch(/0123456789ab[c-e]|private-/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps the signature result distinct from replay and protected branch rejection', () => {
		render(DriveGitPushCertPanel, {
			receipts: [receipt, { ...receipt, nonce: 'replayed', protectedRef: 'rejected' }],
		});
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[1]).toHaveTextContent('Verified');
		expect(rows[1]).toHaveTextContent('Replay detected');
		expect(rows[1]).toHaveTextContent('Protected branch · Rejected');
		expect(rows[1]).not.toHaveTextContent('Allowed');
	});

	it.each([
		['verified', 'replayed', 'Replay detected'],
		['verified', 'missing', 'Missing'],
		['verified', 'invalid', 'Invalid'],
		['verified', 'unavailable', 'Unavailable'],
		['invalid', 'fresh', 'Invalid'],
		['unsigned', 'fresh', 'Unsigned'],
		['unavailable', 'fresh', 'Unavailable'],
	] as const)('withholds approval for signature %s and nonce %s', (signature, nonce, reason) => {
		render(DriveGitPushCertPanel, { receipts: [{ ...receipt, signature, nonce }] });
		const row = screen.getByRole('listitem');
		expect(row).toHaveTextContent(reason);
		expect(row).toHaveTextContent('Branch protection unverified');
		expect(row).not.toHaveTextContent('Allowed');
	});

	it('does not infer protection from a valid signature and a fresh nonce', () => {
		render(DriveGitPushCertPanel, { receipts: [{ ...receipt, protectedRef: 'unavailable', signer: null }] });
		expect(screen.getByText('Branch protection unverified')).toBeVisible();
		expect(screen.getByText('Unavailable')).toBeVisible();
		expect(screen.queryByText(/Allowed|Unprotected/)).toBeNull();
	});

	it('isolates untrusted text, strips control characters and avoids approving a changed ref', () => {
		const { container } = render(DriveGitPushCertPanel, { receipts: [{
			...receipt,
			refName: 'refs/heads/\u202eفرع\u2069\u0000',
			signer: '\u061c李\u0085<img>\u200f\n',
		}] });
		const fields = container.querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(fields, node => node.textContent)).toEqual(['refs/heads/فرع', '0123456789ab', '李<img>']);
		expect(container.querySelector('img')).toBeNull();
		expect(container.textContent).not.toMatch(/[\p{Bidi_Control}\p{Cc}]/u);
		expect(screen.queryByText(/Allowed/)).toBeNull();
	});

	it.each([
		'HEAD', '@', 'refs/heads/main', 'refs/tags/release', 'topic\u00a0name', 'topic\u3000name',
		'main\u202f', 'topic\u0085name', 'topic\u2028name', 'topic\u2029name'
	])('withdraws the entire page for a reserved or whitespace-containing branch %#', branch => {
		render(DriveGitPushCertPanel, {
			receipts: [receipt, { ...receipt, refName: 'refs/heads/' + branch }], onRefresh: vi.fn()
		});
		expect(screen.getByRole('status')).toHaveTextContent('Push certificate receipts are unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps ordinary Unicode branch names with embedded @ and HEAD', () => {
		const refName = 'refs/heads/版本/HEAD@team🚀';
		render(DriveGitPushCertPanel, { receipts: [{ ...receipt, refName }] });
		expect(screen.getByRole('heading', { name: refName })).toBeVisible();
		expect(screen.getByRole('listitem')).toHaveTextContent('Protected branch · Allowed');
	});

	it.each([
		{ reason: 'non-array', value: { length: 0 } },
		{ reason: 'missing receipt', value: [receipt, null] },
		{ reason: 'oversized page', value: Array(257).fill(receipt) },
		{ reason: 'empty branch', value: [{ ...receipt, refName: 'refs/heads/\u2066' }] },
		{ reason: 'tag', value: [{ ...receipt, refName: 'refs/tags/release' }] },
		{ reason: 'invalid ref component', value: [{ ...receipt, refName: 'refs/heads/topic/../main' }] },
		{ reason: 'lock file suffix', value: [{ ...receipt, refName: 'refs/heads/main.lock' }] },
		{ reason: 'unpaired high surrogate', value: [{ ...receipt, refName: 'refs/heads/main\ud800' }] },
		{ reason: 'unpaired low surrogate', value: [{ ...receipt, refName: 'refs/heads/main\udc00' }] },
		{ reason: 'ref over the byte limit', value: [{ ...receipt, refName: 'refs/heads/' + '分'.repeat(1400) }] },
		{ reason: 'short ID', value: [{ ...receipt, certificateOid: '0123456789ab' }] },
		{ reason: 'zero ID', value: [{ ...receipt, certificateOid: '0'.repeat(40) }] },
		{ reason: 'non-hex ID', value: [{ ...receipt, certificateOid: 'p'.repeat(64) }] },
		{ reason: 'unknown signature', value: [{ ...receipt, signature: 'private-result' }] },
		{ reason: 'unknown nonce', value: [{ ...receipt, nonce: 'private-nonce' }] },
		{ reason: 'missing verdict', value: [{ ...receipt, protectedRef: undefined }] },
	])('withdraws the page on $reason', async ({ value }) => {
		const { container, rerender } = render(DriveGitPushCertPanel, { receipts: [receipt] });
		await rerender({ receipts: value as unknown as DriveGitPushCertReceipt[] });
		expect(screen.getByRole('status')).toHaveTextContent('Push certificate receipts are unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Morgan|private-|Allowed|0123456789ab/);
	});

	it('distinguishes empty from unavailable and moves focus before access is withdrawn', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(DriveGitPushCertPanel, { receipts: [], onRefresh });
		expect(screen.getByRole('status')).toHaveTextContent('No push certificates yet.');
		await rerender({ receipts: [receipt] });
		screen.getByRole('button', { name: 'Refresh receipts' }).focus();
		await rerender({ receipts: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.innerHTML).not.toContain(receipt.refName);
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('keeps focus inside the panel when the callback disappears without stealing outside focus', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(DriveGitPushCertPanel, { receipts: [receipt], onRefresh });
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(screen.getByRole('heading', { name: 'Signed Git pushes' })).toHaveFocus();
		await rerender({ onRefresh });
		const outside = document.createElement('button');
		document.body.append(outside);
		try {
			outside.focus();
			await rerender({ receipts: null });
			expect(outside).toHaveFocus();
		} finally {
			outside.remove();
		}
	});

	it('moves focus before disabling refresh, blocks duplicate calls and ignores a stale rejection', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(DriveGitPushCertPanel, { receipts: [receipt], onRefresh });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(screen.getByRole('heading', { name: 'Signed Git pushes' })).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing receipts');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		await rerender({ receipts: [] });
		pending.reject(new Error('old failure'));
		await tick();
		expect(screen.getByRole('button')).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('No push certificates yet.');
	});

	it('localizes live results and retry feedback without leaking callback errors', async () => {
		const onRefresh = vi.fn<() => Promise<void>>().mockRejectedValueOnce(new Error('private-failure'))
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitPushCertPanel, {
			receipts: [{ ...receipt, nonce: 'replayed', protectedRef: 'rejected' }], onRefresh,
		});
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private-failure');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '已签名的 Git 推送' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('检测到重放')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('请您重试');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Signierte Git-Pushes' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Geschützter Branch · Abgelehnt')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Versuchen Sie es erneut.');
		await fireEvent.click(screen.getByRole('button', { name: 'Prüfbelege aktualisieren' }));
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});
});
