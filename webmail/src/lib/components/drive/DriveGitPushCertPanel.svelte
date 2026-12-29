<svelte:options runes={true} />

<script module lang="ts">
	/** One server decision per ref update. Never pass raw certificates, keys or nonces. */
	export interface DriveGitPushCertReceipt {
		refName: string;
		certificateOid: string;
		/** Public display name resolved by the verifier. */
		signer?: string | null;
		signature: 'verified' | 'invalid' | 'unsigned' | 'unavailable';
		nonce: 'fresh' | 'replayed' | 'missing' | 'invalid' | 'unavailable';
		protectedRef: 'allowed' | 'rejected' | 'unprotected' | 'unavailable';
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, type Locale } from '$lib/i18n';

	let {
		receipts,
		onRefresh,
	}: {
		/** One page of up to 256 receipts. Null withdraws the entire view. */
		receipts: readonly DriveGitPushCertReceipt[] | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = {
		en: {
			title: 'Signed Git pushes', refresh: 'Refresh receipts', pending: 'Refreshing receipts…',
			failed: 'Could not refresh receipts. Please try again.',
			empty: 'No push certificates yet.', unavailable: 'Push certificate receipts are unavailable.',
			oid: 'Certificate ID', signer: 'Signer', unknown: 'Unavailable',
			signature: 'Signature', verified: 'Verified', invalid: 'Invalid', unsigned: 'Unsigned',
			nonce: 'Nonce', fresh: 'Fresh', replayed: 'Replay detected', missing: 'Missing',
			allowed: 'Protected branch · Allowed', rejected: 'Protected branch · Rejected',
			unprotected: 'Unprotected branch', unchecked: 'Branch protection unverified',
		},
		zh: {
			title: '已签名的 Git 推送', refresh: '刷新回执', pending: '正在刷新回执…',
			failed: '无法刷新回执，请您重试。',
			empty: '暂无推送证书。', unavailable: '推送证书回执暂不可用。',
			oid: '证书 ID', signer: '签名者', unknown: '不可用',
			signature: '签名', verified: '验证通过', invalid: '无效', unsigned: '未签名',
			nonce: '一次性随机数', fresh: '首次使用', replayed: '检测到重放', missing: '缺失',
			allowed: '受保护分支 · 已允许', rejected: '受保护分支 · 已拒绝',
			unprotected: '未受保护的分支', unchecked: '分支保护未验证',
		},
		de: {
			title: 'Signierte Git-Pushes', refresh: 'Prüfbelege aktualisieren', pending: 'Prüfbelege werden aktualisiert…',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.',
			empty: 'Noch keine Push-Zertifikate.', unavailable: 'Prüfbelege für Push-Zertifikate sind nicht verfügbar.',
			oid: 'Zertifikats-ID', signer: 'Unterzeichner', unknown: 'Nicht verfügbar',
			signature: 'Signatur', verified: 'Verifiziert', invalid: 'Ungültig', unsigned: 'Nicht signiert',
			nonce: 'Nonce', fresh: 'Erstmals verwendet', replayed: 'Wiederverwendung erkannt', missing: 'Fehlt',
			allowed: 'Geschützter Branch · Erlaubt', rejected: 'Geschützter Branch · Abgelehnt',
			unprotected: 'Ungeschützter Branch', unchecked: 'Branch-Schutz nicht verifiziert',
		},
	} satisfies Record<Locale, Record<string, string>>;
	const labels = $derived(copy[$locale]);

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
	}

	// Match the Drive Git wire limits before showing a branch policy decision.
	function validBranch(value: string): string | null {
		// Reject whitespace before cleaning can trim or strip it from the ref.
		if (/[\p{White_Space}\p{Cs}\uFEFF]/u.test(value)) return null;
		const ref = clean(value);
		const prefix = 'refs/heads/';
		if (!ref.startsWith(prefix) || new TextEncoder().encode(ref).length > 4096) return null;
		const branch = ref.slice(prefix.length);
		return branch !== 'HEAD' && branch !== '@' && !branch.startsWith('refs/')
			&& !ref.endsWith('.') && !ref.includes('..') && !ref.includes('@{')
			&& !/[~^:?*[\\]/u.test(ref)
			&& ref.split('/').every(part =>
				part.length > 0 && !part.startsWith('.') && !part.startsWith('-') && !part.endsWith('.lock'))
			? ref : null;
	}

	function project(receipt: DriveGitPushCertReceipt) {
		if (!receipt) return null;
		const { refName, certificateOid, signer, signature, nonce, protectedRef } = receipt;
		if (typeof refName !== 'string' || refName.length > 4096
			|| typeof certificateOid !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(certificateOid)
			|| /^0+$/.test(certificateOid)
			|| (signer != null && (typeof signer !== 'string' || signer.length > 256))
			|| !['verified', 'invalid', 'unsigned', 'unavailable'].includes(signature)
			|| !['fresh', 'replayed', 'missing', 'invalid', 'unavailable'].includes(nonce)
			|| !['allowed', 'rejected', 'unprotected', 'unavailable'].includes(protectedRef)) return null;

		const ref = validBranch(refName);
		if (!ref) return null;

		// A cleaned name may identify a different branch. Never infer approval from partial evidence.
		const consistent = signature === 'verified' && nonce === 'fresh';
		const verdict = ref !== refName || protectedRef === 'unavailable' || (protectedRef === 'allowed' && !consistent)
			? 'unchecked' : protectedRef;
		return {
			ref, oid: certificateOid.slice(0, 12), signer: signer ? clean(signer) : '',
			signature: signature === 'unavailable' ? 'unknown' : signature,
			nonce: nonce === 'unavailable' ? 'unknown' : nonce,
			verdict,
		} as const;
	}

	const rows = $derived.by(() => {
		if (!Array.isArray(receipts) || receipts.length > 256) return null;
		const result = [];
		for (const receipt of receipts) {
			const row = project(receipt);
			if (!row) return null;
			result.push(row);
		}
		return result;
	});

	// A late callback can only update the page that requested it.
	class Refresh {
		status = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(rows && typeof onRefresh === 'function' ? new Refresh() : null);
	async function reload() {
		const current = refresh;
		if (!current || current.status === 'pending' || !onRefresh) return;
		current.status = 'pending';
		try {
			await onRefresh();
			current.status = null;
		} catch {
			current.status = 'failed';
		}
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if ((!refresh || refresh.status === 'pending') && header?.contains(document.activeElement)) {
			heading.focus();
		}
	});
</script>

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header bind:this={header}>
		<h2 bind:this={heading} tabindex="-1" id="{uid}-title">{labels.title}</h2>
		{#if refresh}
			<Button variant="secondary" disabled={refresh.status === 'pending'} onclick={() => void reload()}>
				{labels.refresh}
			</Button>
		{/if}
	</header>
	<div role="status">
		{#if !rows}
			{labels.unavailable}
		{:else if refresh?.status}
			{labels[refresh.status]}
		{:else if !rows.length}
			{labels.empty}
		{/if}
	</div>
	{#if rows?.length}
		<ul aria-labelledby="{uid}-title">
			{#each rows as row (row)}
				<li>
					<div class="push-cert-summary">
						<h3><bdi dir="auto">{row.ref}</bdi></h3>
						<strong data-verdict={row.verdict}>{labels[row.verdict]}</strong>
					</div>
					<dl>
						<div>
							<dt>{labels.oid}</dt>
							<dd><code><bdi dir="auto">{row.oid}</bdi></code></dd>
						</div>
						<div>
							<dt>{labels.signer}</dt>
							<dd>{#if row.signer}<bdi dir="auto">{row.signer}</bdi>{:else}{labels.unknown}{/if}</dd>
						</div>
						<div><dt>{labels.signature}</dt><dd>{labels[row.signature]}</dd></div>
						<div><dt>{labels.nonce}</dt><dd>{labels[row.nonce]}</dd></div>
					</dl>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	section {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .push-cert-summary {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, ul, dl, dd {
		margin: 0;
	}
	h2, h3, strong {
		font-weight: var(--weight-semibold);
	}
	h2 {
		font-size: var(--text-lg);
	}
	h3 {
		font-size: var(--text-md);
	}
	code, h3 {
		font-family: var(--font-mono);
	}
	code {
		font-size: inherit;
	}
	ul {
		padding: 0;
		list-style: none;
	}
	li {
		margin-top: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 16ch), 1fr));
		gap: var(--space-2);
	}
	dl, [role='status']:not(:empty) {
		margin-top: var(--space-2);
	}
	dt, [role='status'] {
		color: var(--text-secondary);
	}
	strong::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	[data-verdict='allowed'] {
		color: var(--success-fg);
	}
	[data-verdict='rejected'] {
		color: var(--danger-fg);
	}
	header :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, header :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, li, header :global(.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		strong::before { border: 1px solid CanvasText; }
		header :global(.sj-btn:disabled) {
			border-color: GrayText;
			color: GrayText;
			opacity: 1;
		}
		h2:focus, header :global(.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
