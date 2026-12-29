<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button } from '$lib/components/ui';
	import { formatNumber, locale, type Locale } from '$lib/i18n';
	import { formatBytes } from '$lib/utils/display';

	interface Props {
		/** Effective capability for this repository, supplied by the host. */
		enabled?: boolean;
		/** Public clone URL only. Authentication stays in the Git credential helper. */
		remoteUrl?: string;
		/** Native Git over HTTPS alone does not imply GitHub CLI support. */
		ghCompatible?: boolean;
		tokenScope?: 'read' | 'read-write' | 'none';
		/** Bytes across all pointers and across distinct SHA-256 objects, respectively. */
		lfs?: { totalBytes: number; uniqueBytes: number };
		branches?: readonly { name: string; protected: boolean }[];
	}

	let { enabled = false, remoteUrl, ghCompatible = false, tokenScope, lfs, branches }: Props = $props();
	const uid = $props.id();
	const copy = {
		en: {
			title: 'Git remote', off: 'Git access is disabled.', invalid: 'No valid HTTPS remote is available.',
			url: 'Copy HTTPS URL', git: 'Copy Git command', gh: 'Copy gh command',
			pending: 'Copying…', copied: 'Copied to clipboard.', failed: 'Copy failed. Select the text and copy it manually.',
			scope: 'Token scope', read: 'Read only', write: 'Read and write', none: 'No access',
			dedup: 'Git LFS · SHA-256 deduplication', total: 'Total size', unique: 'Unique data', saved: 'Space saved',
			protection: 'Branch protection', protected: 'Protected', open: 'Unprotected',
			empty: 'No branches yet.', unknown: 'Unavailable',
		},
		zh: {
			title: 'Git 远程仓库', off: 'Git 访问已停用。', invalid: '没有可用的 HTTPS 远程仓库地址。',
			url: '复制 HTTPS 地址', git: '复制 Git 命令', gh: '复制 gh 命令',
			pending: '正在复制…', copied: '已复制到剪贴板。', failed: '复制失败。请选择文本并手动复制。',
			scope: '令牌权限', read: '只读', write: '读写', none: '无访问权限',
			dedup: 'Git LFS · SHA-256 去重', total: '总大小', unique: '去重后大小', saved: '节省空间',
			protection: '分支保护', protected: '已保护', open: '未保护',
			empty: '暂无分支。', unknown: '暂无数据',
		},
		de: {
			title: 'Git-Remote', off: 'Der Git-Zugriff ist deaktiviert.', invalid: 'Keine gültige HTTPS-Adresse verfügbar.',
			url: 'HTTPS-URL kopieren', git: 'Git-Befehl kopieren', gh: 'gh-Befehl kopieren',
			pending: 'Wird kopiert…', copied: 'In die Zwischenablage kopiert.', failed: 'Kopieren fehlgeschlagen. Text auswählen und manuell kopieren.',
			scope: 'Token-Berechtigung', read: 'Nur lesen', write: 'Lesen und schreiben', none: 'Kein Zugriff',
			dedup: 'Git LFS · SHA-256-Deduplizierung', total: 'Gesamtgröße', unique: 'Nach Deduplizierung', saved: 'Eingespart',
			protection: 'Branch-Schutz', protected: 'Geschützt', open: 'Ungeschützt',
			empty: 'Noch keine Branches.', unknown: 'Nicht verfügbar',
		},
	} satisfies Record<Locale, Record<string, string>>;
	const labels = $derived(copy[$locale]);

	// Check the original spelling before URL normalization. Only plain repository
	// paths are safe to paste into a shell. Reject userinfo, escapes and signed URLs.
	function isPublicRemote(value?: string): value is string {
		if (typeof value !== 'string') return false;
		const match = /^https:\/\/([a-z0-9.-]+)(?::[1-9]\d{0,4})?((?:\/[\w.~-]+)+)$/i.exec(value);
		if (!match || !URL.canParse(value)) return false;
		const [, host, path] = match;
		return host.length <= 253
			&& host.split('.').every((part) => part.length > 0 && part.length <= 63 && !part.startsWith('-') && !part.endsWith('-'))
			&& !path.split('/').some((part) => part === '.' || part === '..');
	}

	function validBranches(rows: Props['branches']): rows is NonNullable<Props['branches']> {
		if (!Array.isArray(rows)) return false;
		for (const branch of rows) {
			if (typeof branch?.name !== 'string' || !branch.name || /[\p{White_Space}\p{Cc}\p{Cf}\p{Cs}]/u.test(branch.name)
				|| typeof branch.protected !== 'boolean') return false;
		}
		return new SvelteSet(rows.map(branch => branch.name)).size === rows.length;
	}

	const branchList = $derived(validBranches(branches) ? branches : null);
	const remote = $derived(enabled === true && isPublicRemote(remoteUrl)
		? { url: remoteUrl, gh: ghCompatible === true }
		: null);
	const scope = $derived(tokenScope === 'read' ? labels.read
		: tokenScope === 'read-write' ? labels.write : tokenScope === 'none' ? labels.none : labels.unknown);
	const savings = $derived.by(() => {
		if (!lfs) return null;
		const { totalBytes, uniqueBytes } = lfs;
		if (!Number.isSafeInteger(totalBytes) || !Number.isSafeInteger(uniqueBytes)
			|| uniqueBytes < 0 || uniqueBytes > totalBytes) return null;
		const saved = totalBytes - uniqueBytes;
		const percent = formatNumber(totalBytes ? saved / totalBytes : 0, 'percent');
		return [
			{ label: labels.total, value: formatBytes(totalBytes) },
			{ label: labels.unique, value: formatBytes(uniqueBytes) },
			{ label: labels.saved, value: `${formatBytes(saved)} (${percent})` },
		];
	});

	// A late clipboard result belongs only to the remote that started the write.
	let feedback = $state.raw<{
		target: NonNullable<typeof remote>;
		message: 'pending' | 'copied' | 'failed';
	} | null>(null);
	const status = $derived(feedback?.target === remote ? feedback.message : null);

	async function copyText(text: string) {
		const target = remote;
		if (!target || status === 'pending') return;
		feedback = { target, message: 'pending' };
		try {
			await navigator.clipboard.writeText(text);
			if (remote === target) feedback = { target, message: 'copied' };
		} catch {
			if (remote === target) feedback = { target, message: 'failed' };
		}
	}
</script>

{#snippet line(text: string, action: string)}
	<div class="line">
		<code dir="ltr">{text}</code>
		<Button variant="secondary" disabled={status === 'pending'} onclick={() => void copyText(text)}>{action}</Button>
	</div>
{/snippet}

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header>
		<h2 id="{uid}-title">{labels.title}</h2>
		{#if remote}
			<div class="scope">{labels.scope} <Badge variant="info" dot label={scope} /></div>
		{/if}
	</header>
	{#if !remote}
		<div class="line">
			<p role="status">{enabled === true ? labels.invalid : labels.off}</p>
			<Button variant="secondary" disabled>{labels.url}</Button>
		</div>
	{:else}
		<div class="commands">
			{@render line(remote.url, labels.url)}
			{@render line(`git clone ${remote.url}`, labels.git)}
			{#if remote.gh}
				{@render line(`gh repo clone ${remote.url}`, labels.gh)}
			{/if}
			<p role="status" class:error={status === 'failed'}>{status ? labels[status] : ''}</p>
		</div>

		<div class="details">
			<div>
				<h3>{labels.dedup}</h3>
				{#if savings}
					<dl>
						{#each savings as metric (metric.label)}
							<div><dt>{metric.label}</dt><dd>{metric.value}</dd></div>
						{/each}
					</dl>
				{:else}
					<p>{labels.unknown}</p>
				{/if}
			</div>
			<div>
				<h3 id="{uid}-branches">{labels.protection}</h3>
				{#if branchList?.length}
					<ul aria-labelledby="{uid}-branches">
						{#each branchList as branch (branch.name)}
							<li>
								<code><bdi>{branch.name}</bdi></code>
								<Badge dot variant={branch.protected ? 'success' : 'warning'}
									label={branch.protected ? labels.protected : labels.open} />
							</li>
						{/each}
					</ul>
				{:else}
					<p>{branchList ? labels.empty : labels.unknown}</p>
				{/if}
			</div>
		</div>
	{/if}
</section>

<style>
	section {
		display: grid;
		gap: var(--space-4);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p, dl, dd, ul {
		margin: 0;
	}
	h2, h3 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	h3 {
		font-size: var(--text-md);
		margin-bottom: var(--space-2);
	}
	header, .scope, .line, dl div, li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.commands, dl, ul {
		display: grid;
		gap: var(--space-2);
		padding: 0;
	}
	code {
		font-family: var(--font-mono);
		font-size: inherit;
	}
	.line code {
		flex: 1 1 28ch;
		padding: var(--space-2);
		background: var(--surface-page);
		border-radius: var(--radius-sm);
		user-select: all;
	}
	.details {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 32ch), 1fr));
		gap: var(--space-4);
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
	}
	dt, p, .scope {
		color: var(--text-secondary);
	}
	dd {
		font-variant-numeric: tabular-nums;
	}
	dl div:last-child dd {
		font-weight: var(--weight-semibold);
	}
	.error {
		color: var(--danger-fg);
	}
	section :global(.badge) {
		font-size: var(--text-sm);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-0-5);
	}

	@media (pointer: coarse), (max-width: 767px) {
		section :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section, .details, .line code {
			border: 1px solid ButtonBorder;
		}
	}
</style>
