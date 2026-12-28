<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { copy } from '../dpv-summary/copy';
	import { dpvModel, type DpvFlags } from './dpvModel';

	interface Props extends DpvFlags {
		featureEnabled?: boolean;
		busy?: boolean;
		/** Supply only authorized actions. The parent owns confirmed flags and pending writes. */
		onDpvChange?: (next: boolean) => void;
		onDelete?: () => void;
	}

	let { featureEnabled = false, dpv, legalHold, worm, busy = false, onDpvChange, onDelete }: Props = $props();

	const statusId = $props.id();
	const text = $derived(copy[$locale]);
	const model = $derived(dpvModel({ dpv, legalHold, worm }, !!onDpvChange));
</script>

{#if featureEnabled === true}
	<div class="protection" role="group" lang={$locale} aria-label={text.title} aria-busy={busy}>
		<div id={statusId} role="status" aria-live="polite" aria-atomic="true">
			<dl>
				{#each model.rows as row (row.source)}
					{@const active = row.state === 'active' || row.state === 'reported'}
					<div class="flag">
						<dt>{text[row.source]}{row.source === 'tagged' ? ' (DPV)' : ''}</dt>
						<dd>
							<Badge
								variant={active ? (row.source === 'tagged' ? 'accent' : 'warning') : 'neutral'}
								dot={active}
								label={text[row.state]}
							/>
						</dd>
					</div>
				{/each}
			</dl>
			<p>{text[model.outcome]}</p>
		</div>
		<div class="actions">
			{#if model.canToggle}
				<Button
					variant="secondary"
					disabled={busy}
					aria-describedby={statusId}
					onclick={() => onDpvChange?.(!dpv)}
				>
					{t(dpv ? 'drive.protection.remove' : 'drive.protection.add')}
				</Button>
			{/if}
			<Button
				variant="danger"
				disabled={busy || model.deleteBlocked || !onDelete}
				aria-describedby={statusId}
				onclick={() => onDelete?.()}
			>
				{t('common.delete')}
			</Button>
		</div>
	</div>
{/if}

<style>
	.protection, [role="status"] {
		display: grid;
		gap: var(--space-2);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	dl, dd, p {
		margin: 0;
	}

	dl, .flag, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	dl {
		column-gap: var(--space-4);
		color: var(--text-primary);
	}

	.flag {
		gap: var(--space-1);
	}
</style>
