<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	/** Host projection of a Drive audit decision. Never pass raw refs or actor identities. */
	export interface DriveGitReflogEntry {
		sequence: number;
		atUnixSecs: number;
		/** Drive role code or "system". No display name or user ID. */
		actorRole: string;
		/** Null when the branch policy was not evaluated, including tag operations. */
		protectedBranch: boolean | null;
		refDigest?: string | null;
		oldOid: string | null;
		newOid: string | null;
		/** Map all other audit errors to refused, without exposing diagnostics. */
		decision: 'createBranch' | 'fastForward' | 'forcePush' | 'deleteBranch' | 'createSignedTag'
			| 'nonFastForward' | 'protectedDeletion' | 'refused';
	}

	const en = {
		title: 'Git reflog', hint: 'You can review approvals and refusals here. Entries are append-only.',
		unavailable: 'Git reflog unavailable.', empty: 'No Git events yet.',
		filter: 'Protected branch refusals only', noMatches: 'No protected branch refusals.', shown: 'Events shown',
		role: 'Actor role', owner: 'Owner', manager: 'Manager', editor: 'Editor', viewer: 'Viewer', system: 'System',
		ref: 'Ref digest', old: 'Previous OID', proposed: 'Proposed OID', protected: 'Protected branch',
		approved: 'Approved', refused: 'Refused', blocked: 'Refused by branch protection',
		createBranch: 'Create branch', fastForward: 'Fast-forward', forcePush: 'Force push',
		deleteBranch: 'Delete branch', createSignedTag: 'Create signed tag',
		nonFastForward: 'Non-fast-forward push', protectedDeletion: 'Branch deletion',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 引用日志', hint: '您可以在此查看获批和被拒绝的操作。日志仅可追加。',
			unavailable: 'Git 引用日志暂不可用。', empty: '暂无 Git 事件。',
			filter: '仅显示因分支保护而被拒绝的操作', noMatches: '没有因分支保护而被拒绝的操作。', shown: '显示的事件数',
			role: '操作人角色', owner: '所有者', manager: '管理者', editor: '编辑者', viewer: '查看者', system: '系统',
			ref: '引用摘要', old: '原 OID', proposed: '拟更新的 OID', protected: '受保护的分支',
			approved: '已批准', refused: '已拒绝', blocked: '因分支保护而被拒绝',
			createBranch: '创建分支', fastForward: '快进更新', forcePush: '强制推送',
			deleteBranch: '删除分支', createSignedTag: '创建签名标签',
			nonFastForward: '非快进推送', protectedDeletion: '删除分支',
		},
		de: {
			title: 'Git-Reflog', hint: 'Hier sehen Sie Genehmigungen und Ablehnungen. Das Protokoll lässt sich nur ergänzen.',
			unavailable: 'Das Git-Reflog ist nicht verfügbar.', empty: 'Noch keine Git-Ereignisse.',
			filter: 'Nur Ablehnungen durch den Branch-Schutz', noMatches: 'Keine Ablehnungen durch den Branch-Schutz.',
			shown: 'Angezeigte Ereignisse',
			role: 'Rolle der handelnden Person', owner: 'Eigentümer', manager: 'Verwalter',
			editor: 'Bearbeiter', viewer: 'Betrachter', system: 'System',
			ref: 'Referenzprüfsumme', old: 'Bisherige OID', proposed: 'Vorgeschlagene OID', protected: 'Geschützter Branch',
			approved: 'Genehmigt', refused: 'Abgelehnt', blocked: 'Durch Branch-Schutz abgelehnt',
			createBranch: 'Branch erstellen', fastForward: 'Fast-Forward', forcePush: 'Force-Push',
			deleteBranch: 'Branch löschen', createSignedTag: 'Signiertes Tag erstellen',
			nonFastForward: 'Push ohne Fast-Forward', protectedDeletion: 'Branch löschen',
		},
	} satisfies Record<Locale, typeof en>;

	const roles = ['owner', 'manager', 'editor', 'viewer', 'system'] as const;
	function actorRole(value: string) {
		if (typeof value !== 'string' || value.length > 64) return null;
		const clean = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
		return roles.find(role => role === clean) ?? null;
	}

	function validHex(value: string) {
		return typeof value === 'string' && value.length === 64 && /^[0-9a-f]+$/.test(value);
	}

	function validOid(value: string | null) {
		return value === null || (validHex(value) && !/^0+$/.test(value));
	}

	function validDecision({ decision, oldOid, newOid, protectedBranch }: DriveGitReflogEntry) {
		const moved = oldOid !== null && newOid !== null && oldOid !== newOid;
		switch (decision) {
			case 'createBranch': return protectedBranch !== null && oldOid === null && newOid !== null;
			case 'createSignedTag': return protectedBranch === null && oldOid === null && newOid !== null;
			case 'deleteBranch': return protectedBranch === false && oldOid !== null && newOid === null;
			case 'protectedDeletion': return protectedBranch === true && oldOid !== null && newOid === null;
			case 'fastForward': return protectedBranch !== null && moved;
			case 'forcePush': return protectedBranch === false && moved;
			case 'nonFastForward': return protectedBranch === true && moved;
			case 'refused': return true;
			default: return false;
		}
	}

	function mask(value?: string | null) {
		return value ? value.slice(0, 8) + '…' : null;
	}

	function project(entry: DriveGitReflogEntry) {
		const { sequence, atUnixSecs, decision, protectedBranch, refDigest, oldOid, newOid } = entry;
		const role = actorRole(entry.actorRole);
		// Keep the UTC year within the four digits used in the visible timestamp.
		if (!role || !Number.isSafeInteger(atUnixSecs) || atUnixSecs < 0 || atUnixSecs > 253_402_300_799
			|| (protectedBranch !== null && typeof protectedBranch !== 'boolean')
			|| (refDigest != null && !validHex(refDigest))
			|| !validOid(oldOid) || !validOid(newOid) || !validDecision(entry)) return null;

		const instant = new SvelteDate(atUnixSecs * 1000).toISOString();
		const blocked = decision === 'nonFastForward' || decision === 'protectedDeletion';
		return {
			sequence, role, decision, protectedBranch, blocked,
			instant, utc: instant.slice(0, 19).replace('T', ' ') + ' UTC',
			ref: mask(refDigest), old: mask(oldOid), proposed: mask(newOid),
		};
	}

	function ledger(entries: readonly DriveGitReflogEntry[] | null) {
		if (!Array.isArray(entries) || entries.length > 4096) return null;
		const rows = [];
		let previous = 0;
		// Retention may leave gaps. Never reorder evidence or silently drop invalid rows.
		for (const entry of entries) {
			if (!Number.isSafeInteger(entry?.sequence) || entry.sequence <= previous) return null;
			const row = project(entry);
			if (!row) return null;
			rows.push(row);
			previous = row.sequence;
		}
		return rows;
	}
</script>

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { entries = null }: { entries?: readonly DriveGitReflogEntry[] | null } = $props();
	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(ledger(entries));
	let onlyBlocked = $state(false);
	const visible = $derived(onlyBlocked ? rows?.filter(row => row.blocked) : rows);
</script>

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header>
		<h2 id="{uid}-title">{text.title}</h2>
		<Button variant="secondary" aria-pressed={onlyBlocked} aria-disabled={!rows}
			onclick={() => { if (rows) onlyBlocked = !onlyBlocked; }}>
			{text.filter}
		</Button>
	</header>
	<p>{text.hint}</p>
	<p role="status">
		{#if !rows}{text.unavailable}
		{:else if !rows.length}{text.empty}
		{:else if !visible?.length}{text.noMatches}
		{:else}{text.shown} · {number.format(visible.length)}
		{/if}
	</p>
	{#if visible?.length}
		<ol aria-labelledby="{uid}-title">
			{#each visible as row (row.sequence)}
				<li>
					<div class="event">
						<strong>#{row.sequence}</strong>
						{#if row.decision !== 'refused'}<strong>{text[row.decision]}</strong>{/if}
						{#if row.blocked}
							<Badge dot variant="danger" label={text.blocked} />
						{:else}
							{#if row.protectedBranch}<span>{text.protected}</span>{/if}
							{#if row.decision === 'refused'}
								<Badge dot variant="danger" label={text.refused} />
							{:else}
								<Badge dot variant="success" label={text.approved} />
							{/if}
						{/if}
						<time datetime={row.instant} dir="ltr">{row.utc}</time>
					</div>
					<dl>
						<div><dt>{text.role}</dt><dd><bdi dir="auto">{text[row.role]}</bdi></dd></div>
						{#if row.ref}<div><dt>{text.ref}</dt><dd><code><bdi dir="auto">{row.ref}</bdi></code></dd></div>{/if}
						{#if row.old}<div><dt>{text.old}</dt><dd><code><bdi dir="auto">{row.old}</bdi></code></dd></div>{/if}
						{#if row.proposed}<div><dt>{text.proposed}</dt><dd><code><bdi dir="auto">{row.proposed}</bdi></code></dd></div>{/if}
					</dl>
				</li>
			{/each}
		</ol>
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
		font-variant-numeric: tabular-nums;
	}
	h2, p, ol, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	header, .event, dl, dl div {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	header {
		justify-content: space-between;
	}
	p, time, dt {
		color: var(--text-secondary);
	}
	p, dl {
		margin-top: var(--space-2);
	}
	ol {
		padding: 0;
		list-style: none;
	}
	li {
		margin-top: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-subtle);
	}
	time {
		margin-inline-start: auto;
	}
	dl {
		column-gap: var(--space-4);
	}
	code {
		font-family: var(--font-mono);
		font-size: inherit;
	}
	section :global(.badge), header :global(.sj-btn) {
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
		font-size: var(--text-sm);
		padding-block: var(--space-0-5);
	}
	header :global(.sj-btn) {
		min-height: var(--control-height);
	}
	header :global(.sj-btn[aria-pressed="true"]) {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
		font-weight: var(--weight-semibold);
	}
	header :global(.sj-btn[aria-disabled="true"]) {
		cursor: not-allowed;
		color: var(--text-caption);
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		header :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, li, header :global(.sj-btn), section :global(.badge) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		section, time, p, dt {
			color: CanvasText;
		}
		header :global(.sj-btn[aria-pressed="true"]) {
			forced-color-adjust: none;
			background: Highlight;
			color: HighlightText;
		}
		header :global(.sj-btn[aria-disabled="true"]) {
			background: Canvas;
			color: GrayText;
			border-color: GrayText;
		}
		header :global(.sj-btn:focus-visible) {
			outline: 2px solid CanvasText;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
