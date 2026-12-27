<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const holdTypes = ['LitigationHold', 'InPlaceHold'] as const;
	const folders = ['Deletions', 'Versions', 'Purges', 'DiscoveryHolds'] as const;
	const tagTypes = ['DPT', 'RPT', 'Personal'] as const;
	const tagActions = [
		'MoveToArchive', 'DeleteAndAllowRecovery', 'PermanentlyDelete', 'MarkAsPastRetentionLimit'
	] as const;

	export interface RetentionPolicyTag {
		id: string;
		name: string;
		type: (typeof tagTypes)[number];
		action: (typeof tagActions)[number];
		/** A disabled tag has no retention period. */
		retentionDays: number | null;
	}

	export type HoldStatus = Partial<Record<(typeof holdTypes)[number], boolean>>;

	export interface RecoverableItems {
		/** The four subfolders share one quota. */
		quotaBytes: number;
		folderBytes: Record<(typeof folders)[number], number>;
	}

	const messages = {
		en: {
			title: 'Retention and holds', holds: 'Mailbox holds',
			LitigationHold: 'Litigation hold', InPlaceHold: 'In-Place Hold',
			active: 'Active', inactive: 'Inactive', unknown: 'Unknown',
			blocked: 'Permanent deletion is blocked for items under an active hold.',
			tags: 'MRM retention policy tags', empty: 'No retention tags assigned.',
			unavailable: 'Data unavailable', disabled: 'Disabled',
			DPT: 'Default policy tag for items without a folder or personal tag.',
			RPT: 'Retention policy tag for a default folder, unless a personal tag applies.',
			Personal: 'Personal tag applied by the user. It takes precedence over folder and default tags.',
			MoveToArchive: 'Move to archive', DeleteAndAllowRecovery: 'Delete and allow recovery',
			PermanentlyDelete: 'Permanently delete', MarkAsPastRetentionLimit: 'Mark as past retention limit',
			items: 'Recoverable Items', quota: 'Shared quota', full: 'Quota reached', over: 'Quota exceeded',
			Deletions: 'Deletions', Versions: 'Versions', Purges: 'Purges', DiscoveryHolds: 'DiscoveryHolds',
			share: 'Share of quota'
		},
		zh: {
			title: '保留策略与保留状态', holds: '邮箱保留状态',
			LitigationHold: '诉讼保留', InPlaceHold: '就地保留',
			active: '已启用', inactive: '未启用', unknown: '未知',
			blocked: '保留生效期间，禁止永久删除受保留的项目。',
			tags: 'MRM 保留策略标记', empty: '未分配保留标记。',
			unavailable: '数据不可用', disabled: '已禁用',
			DPT: '默认策略标记，适用于没有文件夹标记或个人标记的项目。',
			RPT: '默认文件夹的保留策略标记，适用于没有个人标记的项目。',
			Personal: '用户指定的个人标记，优先于文件夹标记和默认标记。',
			MoveToArchive: '移至存档', DeleteAndAllowRecovery: '删除并允许恢复',
			PermanentlyDelete: '永久删除', MarkAsPastRetentionLimit: '标记为已超过保留期限',
			items: '可恢复的项目', quota: '共享配额', full: '已达到配额上限', over: '已超出配额',
			Deletions: '已删除项目', Versions: '历史版本', Purges: '已清除项目', DiscoveryHolds: '电子数据展示保留',
			share: '占配额的比例'
		},
		de: {
			title: 'Aufbewahrung und Sperren', holds: 'Postfachsperren',
			LitigationHold: 'Beweissicherungsverfahren', InPlaceHold: 'In-Situ-Speicher',
			active: 'Aktiv', inactive: 'Inaktiv', unknown: 'Unbekannt',
			blocked: 'Für Elemente unter einer aktiven Sperre ist das endgültige Löschen blockiert.',
			tags: 'MRM-Aufbewahrungstags', empty: 'Keine Aufbewahrungstags zugewiesen.',
			unavailable: 'Daten nicht verfügbar', disabled: 'Deaktiviert',
			DPT: 'Standardrichtlinientag für Elemente ohne Ordner- oder persönliches Tag.',
			RPT: 'Aufbewahrungsrichtlinientag für einen Standardordner, sofern kein persönliches Tag gilt.',
			Personal: 'Persönliches Tag des Benutzers. Es hat Vorrang vor Ordner- und Standardtags.',
			MoveToArchive: 'Ins Archiv verschieben', DeleteAndAllowRecovery: 'Löschen und Wiederherstellung zulassen',
			PermanentlyDelete: 'Endgültig löschen', MarkAsPastRetentionLimit: 'Als abgelaufen markieren',
			items: 'Wiederherstellbare Elemente', quota: 'Gemeinsames Kontingent',
			full: 'Kontingent erreicht', over: 'Kontingent überschritten',
			Deletions: 'Löschungen', Versions: 'Versionen', Purges: 'Endgültige Löschungen',
			DiscoveryHolds: 'eDiscovery-Sperren', share: 'Anteil am Kontingent'
		}
	} satisfies Record<Locale, Record<string, string>>;

	function validTags(tags?: readonly RetentionPolicyTag[] | null): tags is readonly RetentionPolicyTag[] {
		if (!Array.isArray(tags)) return false;
		for (const tag of tags) {
			if (typeof tag?.id !== 'string' || !tag.id.trim()
				|| typeof tag.name !== 'string' || !tag.name.trim()
				|| !tagTypes.includes(tag.type) || !tagActions.includes(tag.action)) return false;
		}
		return new Set(tags.map(tag => tag.id)).size === tags.length;
	}

	function validBytes(value: number | undefined): value is number {
		return value !== undefined && Number.isSafeInteger(value) && value >= 0;
	}

	function usage(items?: RecoverableItems | null) {
		if (!items || !validBytes(items.quotaBytes) || items.quotaBytes === 0) return;
		let used = 0;
		for (const folder of folders) {
			const bytes = items.folderBytes?.[folder];
			if (!validBytes(bytes)) return;
			used += bytes;
		}
		if (Number.isSafeInteger(used)) return { used, limit: items.quotaBytes };
	}

	function navigate(event: KeyboardEvent & { currentTarget: HTMLElement }) {
		if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.isComposing) return;
		const current = event.currentTarget;
		const rows = current.closest('section')?.querySelectorAll<HTMLElement>('summary');
		if (!rows) return;
		const index = Array.from(rows).indexOf(current);
		let target: number;
		switch (event.key) {
			case 'ArrowUp': target = Math.max(0, index - 1); break;
			case 'ArrowDown': target = Math.min(rows.length - 1, index + 1); break;
			case 'Home': target = 0; break;
			case 'End': target = rows.length - 1; break;
			default: return;
		}
		event.preventDefault();
		rows[target]?.focus();
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { locale, localeCode } from '$lib/i18n';

	// The parent supplies the authorized mailbox snapshot, including scoped holds.
	let { tags, holds, recoverableItems }: {
		tags?: readonly RetentionPolicyTag[] | null;
		holds?: HoldStatus | null;
		recoverableItems?: RecoverableItems | null;
	} = $props();

	const uid = $props.id();
	const copy = $derived({
		...messages[$locale],
		number: new Intl.NumberFormat(localeCode(), { maximumFractionDigits: 2 }),
		days: new Intl.NumberFormat(localeCode(), { style: 'unit', unit: 'day', unitDisplay: 'long' }),
		percent: new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 1 })
	});
	const quota = $derived(usage(recoverableItems));
	const blocked = $derived(holdTypes.some((type) => holds?.[type] === true));

	function size(bytes: number) {
		const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
		let index = 0;
		while (bytes >= 1024 && index < units.length - 1) {
			bytes /= 1024;
			index++;
		}
		return `${copy.number.format(bytes)} ${units[index]}`;
	}
</script>

<section class="card panel" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	<section aria-labelledby="{uid}-holds">
		<h3 id="{uid}-holds">{copy.holds}</h3>
		<div role="status" aria-atomic="true">
			<ul>
				{#each holdTypes as type (type)}
					{@const active = holds?.[type]}
					<li class:locked={active === true}>
						{#if active === true}<Icon name="Lock" size={16} strokeWidth={1.75} aria-hidden="true" />{/if}
						{copy[type]}
						<strong>{active === true ? copy.active : active === false ? copy.inactive : copy.unknown}</strong>
					</li>
				{/each}
			</ul>
			{#if blocked}<p class="warning">{copy.blocked}</p>{/if}
		</div>
	</section>

	<section aria-labelledby="{uid}-tags">
		<h3 id="{uid}-tags">{copy.tags}</h3>
		{#if validTags(tags)}
			{#each tags as tag (tag.id)}
				<details>
					<summary onkeydown={navigate}>
						<span class="kind" lang="en">{tag.type}</span>
						<bdi>{tag.name}</bdi>
						{#if tag.retentionDays === null}
							<span>{copy.disabled}</span>
						{:else if Number.isSafeInteger(tag.retentionDays) && tag.retentionDays > 0}
							<span>{copy[tag.action]}</span>
							<strong>{copy.days.format(tag.retentionDays)}</strong>
						{:else}
							<span>{copy.unavailable}</span>
						{/if}
					</summary>
					<p>{copy[tag.type]}</p>
				</details>
			{:else}
				<p>{copy.empty}</p>
			{/each}
		{:else}
			<p role="status">{copy.unavailable}</p>
		{/if}
	</section>

	<section aria-labelledby="{uid}-items">
		<h3 id="{uid}-items">{copy.items}</h3>
		{#if quota}
			{@const total = `${size(quota.used)} / ${size(quota.limit)}`}
			<div class="line">
				<span>{copy.quota}</span>
				<strong>{total}</strong>
				<span>{copy.percent.format(quota.used / quota.limit)}</span>
			</div>
			<meter aria-label={copy.quota} min="0" max={quota.limit}
				value={String(Math.min(quota.used, quota.limit))} aria-valuetext={total}></meter>
			{#if quota.used >= quota.limit}
				<strong role="status" class="limit">{quota.used > quota.limit ? copy.over : copy.full}</strong>
			{/if}
		{:else}
			<p role="status">{copy.unavailable}</p>
		{/if}
		{#each folders as folder (folder)}
			{@const bytes = recoverableItems?.folderBytes?.[folder]}
			<details>
				<summary onkeydown={navigate}>
					<bdi>{copy[folder]}</bdi>
					<strong>{validBytes(bytes) ? size(bytes) : copy.unavailable}</strong>
				</summary>
				{#if quota && validBytes(bytes)}
					{@const share = copy.percent.format(bytes / quota.limit)}
					<p>{copy.share} · {share}</p>
					<meter aria-label="{copy[folder]} · {copy.share}" min="0" max={quota.limit}
						value={String(Math.min(bytes, quota.limit))} aria-valuetext={share}></meter>
				{:else}
					<p>{copy.share} · {copy.unavailable}</p>
				{/if}
			</details>
		{/each}
	</section>
</section>

<style>
	.panel, .panel section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	.panel {
		gap: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	.panel section { border-top: 1px solid var(--border-default); padding-top: var(--space-4); }
	h2, h3, p, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	p, li, summary, .line { font-size: var(--text-sm); }
	p { color: var(--text-secondary); }
	ul, li, summary, .line { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	ul { list-style: none; padding: 0; }
	li, .kind {
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		padding: var(--space-1) var(--space-2);
	}
	.locked { background: var(--warning-bg); }
	.warning { margin-top: var(--space-2); color: var(--text-primary); }
	.limit { color: var(--danger-fg); }
	.kind { color: var(--accent-fg-on-subtle); background: var(--accent-subtle); }
	details { border: 1px solid var(--border-default); border-radius: var(--radius-md); }
	summary {
		cursor: pointer;
		padding: var(--space-2);
		min-height: var(--row-height);
		transition: background-color var(--duration-fast) var(--ease-out);
	}
	summary::-webkit-details-marker { display: none; }
	summary::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border: solid currentcolor;
		border-width: 0 2px 2px 0;
		transform: rotate(-45deg);
	}
	details[open] summary::before { transform: rotate(45deg); }
	summary:hover { background: var(--surface-hover); }
	summary:active { background: var(--surface-selected); }
	summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	bdi { font-weight: var(--weight-semibold); flex: 1 1 16ch; }
	details p { padding: var(--space-2); }
	.line strong { margin-inline-start: auto; }
	meter { width: 100%; height: var(--space-4); }

	@media (pointer: coarse), (max-width: 767px) {
		summary { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.panel, details, li, .kind { border: 1px solid ButtonBorder; }
		.locked { border-color: Highlight; }
		summary:focus-visible { outline-color: Highlight; }
	}
</style>
