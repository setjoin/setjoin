<svelte:options runes={true} />

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import { locale as appLocale, type Locale } from '$lib/i18n';
	import { pdfAdmissionState, type PdfAdmissionVersion } from './admission';
	import { copy } from './copy';

	let { version, locale }: {
		version?: PdfAdmissionVersion | null;
		locale?: Locale;
	} = $props();

	const uid = $props.id();
	const language = $derived(locale ?? $appLocale);
	const labels = $derived(copy[language]);
	const checks = $derived(pdfAdmissionState(version));
	const admissionTone = { SafeEditable: 'success', ReadOnly: 'info', Rejected: 'danger' } as const;
	const auditTone = {
		none: 'warning',
		pending_true_burn: 'warning',
		verified_zero_text: 'success',
		rejected_faux_overlay: 'danger'
	} as const;
</script>

<section lang={language} aria-labelledby="{uid}-title">
	<div role="status" aria-atomic="true" data-admission={checks.admission}>
		<div class="row">
			<h2 id="{uid}-title">{labels.title}</h2>
			<Badge dot variant={admissionTone[checks.admission]} label={labels.admission[checks.admission]} />
		</div>
		{#if checks.admission === 'Rejected'}
			<p>{labels.rejected}</p>
		{:else}
			{#if checks.envelope}
				<div class="row detail" data-envelope={checks.envelope}>
					<strong>{labels.signed}</strong>
					{#if checks.envelope === 'preserved'}
						<Badge dot variant="success" label={labels.encrypted} />
					{:else}
						<Badge dot variant="warning" label={labels.redaction.none} />
					{/if}
				</div>
				<p>{labels[checks.envelope]}</p>
			{/if}
			<div class="row detail" data-redaction-status={checks.redaction}>
				<strong>{labels.audit}</strong>
				<Badge dot variant={auditTone[checks.redaction]} label={labels.redaction[checks.redaction]} />
			</div>
			<p>{checks.admission === 'ReadOnly' ? labels.readOnly
				: checks.copyGatePassed ? labels.passed : labels.blocked}</p>
		{/if}
	</div>
</section>

<style>
	section {
		padding: var(--space-3);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}

	.detail {
		margin-top: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}

	h2 {
		margin: 0;
		font-size: var(--text-md);
	}

	p {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	@media (forced-colors: active) {
		section, .detail { border-color: ButtonBorder; }
	}
</style>
