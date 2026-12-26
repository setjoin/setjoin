import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitTagGpgPanel, { type DriveGitTagGpgReport } from './DriveGitTagGpgPanel.svelte';
import source from './DriveGitTagGpgPanel.svelte?raw';

const report: DriveGitTagGpgReport = {
	signedAnnotatedTagsRequired: true,
	immutableReleaseTags: true,
	lockedTags: 1234,
	expiredSignerRefusals: 7,
	revokedSignerRefusals: 3,
};

afterEach(() => setLocale('en'));

describe('DriveGitTagGpgPanel', () => {
	it('keeps one scoped status outside the counts when access changes', async () => {
		const { rerender, container } = render(DriveGitTagGpgPanel, { report: null, onRefresh: vi.fn() });
		const panel = screen.getByRole('region', { name: 'Git release tag policy' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Release tag policy is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.querySelector('dl')).toBeNull();

		await rerender({ report });
		expect(status.textContent?.trim()).toBe(
			'Release tags must be annotated and signed with GPG. Once published, release tags cannot be changed or deleted.',
		);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Locked release tags', 'Refusals due to expired signing keys', 'Refusals due to revoked signing keys',
		]);
		expect(Array.from(panel.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['1,234', '7', '3']);
		const button = within(panel).getByRole('button', { name: 'Refresh policy' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');

		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl')).toBeNull();
		expect(button).not.toBeInTheDocument();
	});

	it.each([ [false, true], [true, false], [false, false] ])(
		'reports signing (%s) and immutability (%s) independently of existing locks',
		(signedAnnotatedTagsRequired, immutableReleaseTags) => {
			render(DriveGitTagGpgPanel, { report: { ...report, signedAnnotatedTagsRequired, immutableReleaseTags } });
			const status = screen.getByRole('status');
			expect(status).toHaveTextContent(signedAnnotatedTagsRequired
				? 'must be annotated and signed with GPG' : 'GPG-signed annotated tags are not required');
			expect(status).toHaveTextContent(immutableReleaseTags
				? 'cannot be changed or deleted' : 'not automatically locked');
			expect(screen.getAllByRole('definition')[0]).toHaveTextContent('1,234');
			expect(screen.queryByRole('button')).toBeNull();
		},
	);

	it('normalizes negative zero and never projects signer data or diagnostics', () => {
		const snapshot = {
			...report, lockedTags: -0, expiredSignerRefusals: -0, revokedSignerRefusals: -0,
			signerEmail: 'private-signer@example.invalid', publicKey: 'private-key-marker',
			diagnostic: '\u202e\u0000<img>private-detail\u2069\u2028\u2029',
		};
		const { container } = render(DriveGitTagGpgPanel, { report: snapshot });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0']);
		expect(container.innerHTML).not.toMatch(/private-|@|<img|[\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(container.innerHTML).not.toContain('\u0000');
	});

	it.each([
		{ issue: 'array with named properties', input: Object.assign([], report) },
		{ issue: 'inherited flags', input: Object.create(report) as unknown },
		{ issue: 'missing counts', input: { signedAnnotatedTagsRequired: true, immutableReleaseTags: true } },
		{ issue: 'spoofed flag', input: { ...report, signedAnnotatedTagsRequired: 'tr\u202eue' } },
		{ issue: 'non-boolean lock', input: { ...report, immutableReleaseTags: 1 } },
		{ issue: 'negative locks', input: { ...report, lockedTags: -1 } },
		{ issue: 'unsafe integer', input: { ...report, lockedTags: Number.MAX_SAFE_INTEGER + 1 } },
		{ issue: 'fractional count', input: { ...report, expiredSignerRefusals: 0.5 } },
		{ issue: 'string count', input: { ...report, revokedSignerRefusals: '0' } },
		{ issue: 'infinite count', input: { ...report, expiredSignerRefusals: Infinity } },
		{ issue: 'NaN count', input: { ...report, revokedSignerRefusals: NaN } },
	])('withdraws all evidence and actions for $issue', async ({ input }) => {
		const { rerender } = render(DriveGitTagGpgPanel, { report, onRefresh: vi.fn() });
		await rerender({ report: input as DriveGitTagGpgReport });
		expect(screen.getByRole('status')).toHaveTextContent(/^Release tag policy is unavailable\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('retains focus, prevents duplicate requests and permits retry without exposing errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitTagGpgPanel, { report, onRefresh });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing policy');
		expect(status).toHaveTextContent('must be annotated');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		pending.reject(new Error('private-diagnostic'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		await waitFor(() => expect(status).not.toHaveTextContent(/try again|Refreshing/));
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(button).not.toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it('fences late success and failure across callback and report replacements', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitTagGpgPanel, { report, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ onRefresh: () => second.promise });
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(status).toHaveTextContent('Refreshing policy');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report, immutableReleaseTags: false } });
		second.reject(new Error('stale'));
		await expect(second.promise).rejects.toThrow('stale');
		await tick();
		expect(status).toHaveTextContent('not automatically locked');
		expect(status).not.toHaveTextContent(/try again|Refreshing/);
		expect(button).not.toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'false');
	});

	it('moves focus only when removing this panel’s focused button, including during refresh', async () => {
		const pending = Promise.withResolvers<void>();
		const first = render(DriveGitTagGpgPanel, { report, onRefresh: vi.fn() });
		const second = render(DriveGitTagGpgPanel, { report, onRefresh: () => pending.promise });
		const panel = within(second.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading');
		expect(panel.getByRole('status').id).not.toBe(within(first.container).getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender({ onRefresh: undefined });
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(connectedAtBlur).toEqual([]);
		await second.rerender({ report: null });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(heading).toHaveFocus();
		await second.rerender({ report });
		pending.reject(new Error('withdrawn'));
		await expect(pending.promise).rejects.toThrow('withdrawn');
		await tick();
		expect(panel.getByRole('status')).not.toHaveTextContent(/try again|Refreshing/);
		const replacement = panel.getByRole('button');
		replacement.addEventListener('blur', () => connectedAtBlur.push(replacement.isConnected));
		replacement.focus();
		await second.rerender({ onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true, true]);
		expect(heading).toHaveFocus();
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('localizes both refusal reasons, counts and formal recovery copy after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-failure'); };
		render(DriveGitTagGpgPanel, { report, onRefresh });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 发布标签策略' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status').textContent).toContain('附注标签。发布标签一经发布');
		expect(screen.getByRole('status').textContent).not.toContain('。 ');
		expect(screen.getByRole('status')).toHaveTextContent('请您重试');
		expect(screen.getByText(/密钥过期/)).toBeVisible();
		expect(screen.getByText(/密钥被吊销/)).toBeVisible();
		expect(button).toHaveAccessibleName('刷新策略');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Richtlinie für Git-Release-Tags' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status').textContent).toContain('signiert sein. Nach der Veröffentlichung');
		expect(screen.getByRole('status')).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByText(/abgelaufener Signaturschlüssel/)).toBeVisible();
		expect(screen.getByText(/widerrufener Signaturschlüssel/)).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Richtlinie aktualisieren');
		expect(button).toHaveFocus();
	});
});

describe('DriveGitTagGpgPanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.tag-gpg :global(button.sj-btn)';
	const hover = ".tag-gpg :global(button.sj-btn:not([aria-disabled='true']):hover)";

	function media(query: string) {
		const rule = Array.from(sheet.cssRules).find((item): item is CSSMediaRule =>
			item instanceof CSSMediaRule && item.conditionText === query);
		if (!rule) throw new Error('Missing media query ' + query);
		return rule.cssRules;
	}

	function style(rules: CSSRuleList, selector: string) {
		const normalize = (value: string) => value.replaceAll('"', "'");
		const rule = Array.from(rules).find((item): item is CSSStyleRule =>
			item instanceof CSSStyleRule && normalize(item.selectorText).split(/,\s*/).includes(normalize(selector)));
		if (!rule) throw new Error('Missing selector ' + selector);
		return rule.style;
	}

	it('allows narrow layouts, wraps labels and lifts both mobile target dimensions', () => {
		const panel = style(sheet.cssRules, '.tag-gpg');
		expect(panel.minWidth).toMatch(/^0(px)?$/);
		expect(panel.gridTemplateColumns).toBe('minmax(0, 1fr)');
		const control = style(sheet.cssRules, button);
		expect(control.height).toBe('auto');
		expect(control.whiteSpace).toBe('normal');
		expect(control.paddingBlock).toBe('var(--space-1)');
		expect(control.overflowWrap).toBe('anywhere');
		expect(control.borderColor).toBe('var(--text-caption)');
		expect(style(sheet.cssRules, hover).borderColor).toBe('var(--text-primary)');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch.minWidth).toBe('var(--touch-target-min)');
		expect(touch.minHeight).toBe('var(--touch-target-min)');
	});

	it.each(['', ':hover', ':active'])('keeps disabled%s styling distinct in both color modes', state => {
		const selector = `.tag-gpg :global(button.sj-btn[aria-disabled='true']${state})`;
		if (!state) expect(style(sheet.cssRules, selector)).toMatchObject({ cursor: 'wait', opacity: '' });
		const disabled = style(media('(forced-colors: none)'), selector);
		expect(disabled.opacity).toBe('0.5');
		expect(disabled.background).toBe('var(--surface-card)');
		expect(disabled.borderColor).toBe('var(--border-default)');
		const forced = style(media('(forced-colors: active)'), selector);
		expect(forced.opacity).toBe('');
		expect(forced.color).toMatch(/^GrayText$/i);
		expect(forced.borderColor).toMatch(/^GrayText$/i);
	});

	it('retains system borders, hover and focus in forced colors', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		for (const selector of ['h2:focus', '.tag-gpg :global(button.sj-btn:focus-visible)']) {
			expect(style(regular, selector).boxShadow).toBe('var(--focus-ring)');
			expect(style(forced, selector).outline).toMatch(/^2px solid Highlight$/i);
			expect(style(forced, selector).boxShadow).toBe('none');
		}
		expect(style(forced, button).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(forced, hover).borderColor).toMatch(/^Highlight$/i);
		expect(style(forced, 'dt').color).toMatch(/^CanvasText$/i);
		expect(style(sheet.cssRules, '.tag-gpg-dot').verticalAlign).toBe('middle');
		expect(style(forced, '.tag-gpg-dot').border).toMatch(/^1px solid CanvasText$/i);
	});
});
