<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card } from '$lib/components/ui';
	import { locale, localeCode, t, type Locale } from '$lib/i18n';
	import {
		validateSuiteBindings,
		type BindingChange, type ErpRecord, type SuiteApp, type SuiteReference, type VisibleReference,
	} from './suiteBindings';

	let {
		enabled = false, record = null, references = [], onChange,
	}: {
		enabled?: boolean;
		record?: ErpRecord | null;
		references?: readonly SuiteReference[];
		/** The host rechecks both grants and supplies the confirmed snapshot. */
		onChange?: (change: BindingChange) => void;
	} = $props();

	const labels = {
		en: {
			title: 'Suite references', empty: 'No items are linked to this ERP record.',
			denied: 'You cannot view references for this ERP record.',
			hidden: 'Item unavailable', linked: 'Linked', available: 'Available', unavailable: 'Unavailable',
			updated: 'Updated', link: 'Link', unlink: 'Unlink',
		},
		zh: {
			title: '套件关联项目', empty: '此 ERP 记录尚未关联任何项目。',
			denied: '您无法查看此 ERP 记录的关联项目。',
			hidden: '项目不可用', linked: '已关联', available: '可关联', unavailable: '不可用',
			updated: '更新时间', link: '关联', unlink: '取消关联',
		},
		de: {
			title: 'Suite-Verknüpfungen', empty: 'Mit diesem ERP-Datensatz sind keine Einträge verknüpft.',
			denied: 'Sie können die Verknüpfungen dieses ERP-Datensatzes nicht einsehen.',
			hidden: 'Eintrag nicht verfügbar', linked: 'Verknüpft', available: 'Verfügbar', unavailable: 'Nicht verfügbar',
			updated: 'Aktualisiert', link: 'Verknüpfen', unlink: 'Verknüpfung lösen',
		},
	} satisfies Record<Locale, Record<string, string>>;

	const copy = $derived({
		...labels[$locale],
		apps: {
			MailSet: t('app.mail'),
			DriveSet: t('app.drive'),
			Calendar: t('app.calendar'),
			PdfSet: t('suite.app.pdf.short'),
			Approvals: t('app.approvals'),
			Chat: t('app.chat'),
		} satisfies Record<SuiteApp, string>,
		number: new Intl.NumberFormat(localeCode()),
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23',
		}),
	});
	const view = $derived(validateSuiteBindings(enabled, record, references));
	const editable = $derived(view.kind === 'ready' && view.canManage && typeof onChange === 'function');
	const editScope = $derived(editable && record?.access === 'granted'
		? JSON.stringify([record.tenantId, record.companyId, record.recordId])
		: null);
	let panel = $state<HTMLElement>();
	let focusedAction = $state<string>();

	// A press must not finish on another record or on the opposite action.
	function actionKey(row: VisibleReference) {
		return JSON.stringify([editScope, row.app, row.itemId, row.linked]);
	}

	// Move focus before the scoped action disappears.
	$effect.pre(() => {
		if (focusedAction === undefined) return;
		if (view.kind === 'ready' && view.rows.some(row =>
			row.kind === 'visible' && actionKey(row) === focusedAction
		)) return;
		if (panel?.contains(document.activeElement)) panel.focus();
	});

	const status = $derived.by(() => {
		if (view.kind !== 'ready') return copy.denied;
		if (!view.rows.length) return copy.empty;
		let linked = 0;
		let unavailable = 0;
		for (const row of view.rows) {
			if (row.kind === 'tombstone') unavailable++;
			else if (row.linked) linked++;
		}
		const available = view.rows.length - linked - unavailable;
		return [
			`${copy.linked} (${copy.number.format(linked)})`,
			`${copy.available} (${copy.number.format(available)})`,
			`${copy.unavailable} (${copy.number.format(unavailable)})`,
		].join(' · ');
	});

	function requestChange(row: VisibleReference) {
		if (!editable || record?.access !== 'granted' || view.kind !== 'ready' || !view.rows.includes(row)) return;
		onChange?.({
			recordId: record.recordId, app: row.app, itemId: row.itemId,
			action: row.linked ? 'unlink' : 'link',
		});
	}
</script>

{#if view.kind !== 'off'}
	<section lang={$locale} aria-label={copy.title} bind:this={panel} tabindex="-1">
		<Card title={copy.title}>
			<p role="status" aria-live="polite" aria-atomic="true">{status}</p>
			{#if view.kind === 'ready' && view.rows.length}
				<ul>
					{#each view.rows as row, index (row.kind === 'visible' ? actionKey(row) : index)}
						<li>
							{#if row.kind === 'tombstone'}
								<span class="unavailable">{copy.hidden}</span>
							{:else}
								{@const appLabel = copy.apps[row.app]}
								<div class="details">
									<bdi>{row.label}</bdi>
									<div class="metadata">
										<span>{appLabel}</span>
										<span>{copy.updated} <time datetime={row.updatedAt}>{copy.date.format(Date.parse(row.updatedAt))} UTC</time></span>
									</div>
								</div>
								<div
									class="actions"
									onfocusin={() => { focusedAction = actionKey(row); }}
									onfocusout={() => { focusedAction = undefined; }}
								>
									{#if row.linked}
										<Badge variant="success" dot label={copy.linked} />
									{:else if !editable}
										<span>{copy.available}</span>
									{/if}
									{#if editable}
										{@const action = row.linked ? copy.unlink : copy.link}
										<Button
											variant={row.linked ? 'ghost' : 'secondary'}
											aria-label={`${action} · ${appLabel} · ${row.label}`}
											onclick={() => requestChange(row)}
										>{action}</Button>
									{/if}
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	p, ul {
		margin: 0;
	}
	p {
		font-variant-numeric: tabular-nums;
	}
	p, .metadata, .unavailable {
		color: var(--text-secondary);
	}
	ul {
		margin-block-start: var(--space-3);
		padding: 0;
		list-style: none;
	}
	li, .actions, .metadata {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
	}
	li {
		padding-block: var(--list-item-py);
		border-block-start: thin solid var(--border-subtle);
	}
	.details {
		flex: 1 1 var(--menu-min-width);
		min-inline-size: 0;
	}
	bdi {
		font-size: var(--text-md);
		font-weight: var(--weight-medium);
	}
	.actions {
		margin-inline-start: auto;
	}
</style>
