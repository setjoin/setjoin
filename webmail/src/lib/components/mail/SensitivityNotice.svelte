<svelte:options runes={true} />
<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import { localeCode, t } from '$lib/i18n';
	import type { RecipientAuthorization, SensitivityPolicy } from '$lib/mail/sensitivity';

	let { policy, refusal, id }: {
		policy: SensitivityPolicy;
		refusal?: { authorization: RecipientAuthorization } | null;
		id?: string;
	} = $props();

	const actionKeys = { forward: 'inbox.forward', download: 'inbox.download', print: 'triage.print' };
</script>

{#if policy.kind === 'enforceable'}
	{@const list = new Intl.ListFormat(localeCode()).format(policy.blocked.map((action) => t(actionKeys[action])))}
	<div {id} class="notice restricted" role={refusal ? 'alert' : 'status'}>
		<Badge dot variant={refusal ? 'danger' : 'warning'}
			label={refusal ? t('sensitivity.refused') : t('sensitivity.restricted')} />
		<strong>{refusal ? t('sensitivity.requested', { list }) : t('sensitivity.blocked', { list })}</strong>
		{#if refusal}
			<span>{t('sensitivity.unavailable')}</span>
			{#if refusal.authorization !== 'authorized'}
				<span>{refusal.authorization === 'unauthorized' ? t('sensitivity.denied') : t('sensitivity.unknown')}</span>
			{/if}
		{/if}
		<span>{t('sensitivity.disclaimer')}</span>
	</div>
{:else if policy.label !== 'normal'}
	<div {id} class="notice" role="status">
		<Badge dot variant="info" label={t(`sensitivity.${policy.label}`)} />
		<span>{t('sensitivity.advisory')}</span>
	</div>
{/if}

<style>
	.notice {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-2);
		padding: var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-inline-start: var(--space-1) solid var(--info-solid);
		border-radius: var(--radius-sm);
		overflow-wrap: anywhere;
	}
	.restricted { border-inline-start-color: var(--warning-solid); }
	.notice[role="alert"] { border-inline-start-color: var(--danger-solid); }

	@media (forced-colors: active) {
		.notice { border-color: CanvasText; }
	}
</style>
