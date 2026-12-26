<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	export type PublicFolderTarget =
		| { kind: 'mailbox'; mailbox: string; tag: string }
		| { kind: 'drive'; space: string };

	export interface PublicFolderMapping {
		/** Opaque, case-sensitive source key within the current inventory. */
		folderId: string;
		path: string;
		itemCount: number;
		unmappedAclCount: number;
		/** Preflight owns hierarchy checks. A blocked folder may have no placement. */
		hierarchyError: 'cycle' | 'orphan' | null;
		target: PublicFolderTarget | null;
	}

	const messages = {
		en: {
			title: 'Exchange public folder mappings',
			unavailable: 'Public folder mappings are unavailable.',
			invalid: 'Mapping data is incomplete or invalid. Check the source inventory.',
			duplicate: 'Duplicate folder IDs. Resolve the duplicates before review.',
			empty: 'No public folders to review.',
			source: 'Public folder', target: 'Setjoin target', items: 'Items', permissions: 'Permissions',
			mailbox: 'Shared mailbox', tag: 'Tag', drive: 'Drive space',
			cycle: 'Blocked by a cycle in the folder hierarchy.',
			orphan: 'Orphaned folder. The parent folder is missing.',
			clear: 'No unmapped permissions', unmapped: 'Unmapped ACL entries',
			owner: 'Owner review required', review: 'Review permissions'
		},
		zh: {
			title: 'Exchange 公用文件夹映射',
			unavailable: '公用文件夹映射暂不可用。',
			invalid: '映射数据不完整或无效。请检查源清单。',
			duplicate: '文件夹 ID 重复。请先解决冲突再审核。',
			empty: '没有需要审核的公用文件夹。',
			source: '公用文件夹', target: 'Setjoin 目标', items: '项目数', permissions: '权限',
			mailbox: '共享邮箱', tag: '标签', drive: '云盘空间',
			cycle: '文件夹层次结构中存在循环，无法映射。',
			orphan: '缺少父文件夹，无法映射。',
			clear: '没有未映射的权限', unmapped: '未映射的 ACL 条目数',
			owner: '需所有者审核', review: '审核权限'
		},
		de: {
			title: 'Zuordnung öffentlicher Exchange-Ordner',
			unavailable: 'Die Ordnerzuordnungen sind nicht verfügbar.',
			invalid: 'Die Zuordnungsdaten sind unvollständig oder ungültig. Prüfen Sie das Quellinventar.',
			duplicate: 'Doppelte Ordner-IDs. Beheben Sie die Duplikate vor der Prüfung.',
			empty: 'Keine öffentlichen Ordner zu prüfen.',
			source: 'Öffentlicher Ordner', target: 'Setjoin-Ziel', items: 'Elemente', permissions: 'Berechtigungen',
			mailbox: 'Freigegebenes Postfach', tag: 'Tag', drive: 'Drive-Bereich',
			cycle: 'Zuordnung durch einen Zyklus in der Ordnerstruktur blockiert.',
			orphan: 'Verwaister Ordner. Der übergeordnete Ordner fehlt.',
			clear: 'Keine offenen Berechtigungen', unmapped: 'Nicht zugeordnete ACL-Einträge',
			owner: 'Prüfung durch Eigentümer erforderlich', review: 'Berechtigungen prüfen'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const MAX_ROWS = 1000;
	const MAX_FIELD_CHARS = 512;

	function hasText(value: unknown): value is string {
		return typeof value === 'string' && value.length <= MAX_FIELD_CHARS
			&& value.trim().length > 0 && !/[\p{Cc}\p{Bidi_Control}]/u.test(value);
	}

	function validCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function validRow(row: PublicFolderMapping) {
		if (!hasText(row?.folderId) || row.folderId !== row.folderId.trim() || !hasText(row.path)
			|| !validCount(row.itemCount) || !validCount(row.unmappedAclCount)) return false;
		const { hierarchyError, target } = row;
		if (hierarchyError !== null && hierarchyError !== 'cycle' && hierarchyError !== 'orphan') return false;
		if (target === null) return hierarchyError !== null;
		if (target?.kind === 'mailbox') return hasText(target.mailbox) && hasText(target.tag);
		return target?.kind === 'drive' && hasText(target.space);
	}

	function validate(rows: readonly PublicFolderMapping[] | null) {
		if (!Array.isArray(rows)) return 'unavailable';
		if (rows.length > MAX_ROWS) return 'invalid';
		const ids: string[] = [];
		for (const row of rows) {
			if (!validRow(row)) return 'invalid';
			ids.push(row.folderId);
		}
		if (new Set(ids).size !== rows.length) return 'duplicate';
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { mappings, onReviewAcl }: {
		mappings: readonly PublicFolderMapping[] | null;
		/** Open the owner's review. Only a new snapshot can clear a warning. */
		onReviewAcl?: (folderId: string) => void;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], number: new Intl.NumberFormat(localeCode()) });
	const problem = $derived(validate(mappings));
</script>

<section class="card panel" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	{#if problem}
		<p role="alert">{copy[problem]}</p>
	{:else if !mappings?.length}
		<p role="status">{copy.empty}</p>
	{:else}
		<!-- Keep the table keyboard-scrollable on narrow screens. -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="scroll" role="region" aria-labelledby="{uid}-title" tabindex="0">
			<table class="data-table" aria-labelledby="{uid}-title">
				<thead>
					<tr>
						<th scope="col">{copy.source}</th>
						<th scope="col">{copy.target}</th>
						<th scope="col" class="count">{copy.items}</th>
						<th scope="col">{copy.permissions}</th>
					</tr>
				</thead>
				<tbody>
					{#each mappings as row, index (row.folderId)}
						<tr class:blocked={row.hierarchyError !== null}>
							<th scope="row" id="{uid}-source-{index}">
								<bdi dir="auto">{row.path}</bdi>
								<code><bdi dir="auto">{row.folderId}</bdi></code>
							</th>
							<td>
								{#if row.hierarchyError}
									<strong>{copy[row.hierarchyError]}</strong>
								{:else if row.target?.kind === 'mailbox'}
									<div>{copy.mailbox} <bdi dir="auto">{row.target.mailbox}</bdi></div>
									<div>{copy.tag} <bdi dir="auto">{row.target.tag}</bdi></div>
								{:else if row.target?.kind === 'drive'}
									{copy.drive} <bdi dir="auto">{row.target.space}</bdi>
								{/if}
							</td>
							<td class="count">{copy.number.format(row.itemCount)}</td>
							<td>
								{#if row.unmappedAclCount > 0}
									<div class="review">
										<span class="warning">{copy.owner}</span>
										<span id="{uid}-acl-{index}">{copy.unmapped} {copy.number.format(row.unmappedAclCount)}</span>
										{#if !row.hierarchyError && typeof onReviewAcl === 'function'}
											<Button variant="secondary" aria-labelledby="{uid}-review-{index} {uid}-source-{index}"
												aria-describedby="{uid}-acl-{index}" onclick={() => onReviewAcl?.(row.folderId)}>
												<span id="{uid}-review-{index}">{copy.review}</span>
											</Button>
										{/if}
									</div>
								{:else}
									{copy.clear}
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<style>
	.panel {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2 { margin: 0 0 var(--space-3); font-size: var(--text-xl); }
	p { margin: 0; }
	.scroll { overflow-x: auto; }
	table { min-width: var(--dialog-width-wide); table-layout: fixed; }
	.data-table th {
		white-space: normal;
		text-transform: none;
		letter-spacing: normal;
		line-height: var(--leading-normal);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.data-table th[scope="row"], td bdi {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}
	code { display: block; font: var(--text-sm)/var(--leading-normal) var(--font-mono); }
	.data-table .count { text-align: end; width: 16%; font-variant-numeric: tabular-nums; }
	.data-table .blocked > * { background: var(--danger-bg); }
	.blocked strong, [role="alert"] { color: var(--danger-fg); }
	.review { display: grid; justify-items: start; gap: var(--space-1); padding-block: var(--space-2); }
	.warning {
		display: flex;
		align-items: center;
		gap: var(--badge-gap);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
		font-weight: var(--weight-medium);
	}
	.warning::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--warning-fg);
	}
	.review :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
	}

	@media (forced-colors: none) {
		.scroll:focus-visible, .review :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.review :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.panel, .warning, [role="alert"], .data-table th, .data-table td, .review :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
		}
		.warning::before { border: 1px solid CanvasText; }
		.scroll:focus-visible, .review :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
