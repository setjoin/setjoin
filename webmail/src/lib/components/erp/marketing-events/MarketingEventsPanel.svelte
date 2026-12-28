<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		validateSelection,
		visibleCampaign,
		type Campaign,
		type Preview,
		type PreviewContext,
		type Scoped
	} from './marketingEvents';

	interface Props {
		enabled?: boolean;
		session?: PreviewContext;
		snapshot?: Scoped<Campaign>;
		/** Optional host preview only. Never enqueue mail or reserve a seat here. */
		onpreview?: (preview: Preview) => void | Promise<void>;
	}

	let { enabled = false, session, snapshot, onpreview }: Props = $props();
	const uid = $props.id();
	const statusId = `marketing-status-${uid}`;
	let contactId = $state('');
	let pending = $state(false);
	let failed = $state(false);
	let result = $state<Preview | null>(null);

	const labels = $derived(copy[$locale]);
	const campaign = $derived(enabled === true ? visibleCampaign(session, snapshot) : null);
	const selection = $derived(validateSelection(campaign, contactId));
	const options = $derived([
		{ value: '', label: labels.choose },
		...Array.from(campaign?.contacts.values() ?? [], (contact) => ({
			value: contact.id, label: contact.displayName
		}))
	]);
	const start = $derived.by(() => {
		// localeCode reads the store synchronously. Subscribe for live switches too.
		void $locale;
		if (!campaign) return '';
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(Date.parse(campaign.event.start));
	});

	function clearResult() {
		result = null;
		failed = false;
	}

	$effect.pre(() => {
		// Each validated projection belongs to exactly one session and capability.
		void campaign;
		contactId = '';
		pending = false;
		clearResult();
	});

	async function preview(request: Preview | null | undefined) {
		const source = campaign;
		if (!source || !request || pending) return;
		pending = true;
		clearResult();
		try {
			await onpreview?.({ ...request });
			if (campaign !== source) return;
			result = request;
			contactId = '';
		} catch {
			if (campaign === source) failed = true;
		} finally {
			if (campaign === source) pending = false;
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		{#if campaign}
			<Card title={labels.title}>
				<div class="panel">
					<p>{labels.preview}</p>
					{#if campaign.contacts.size}
						<Select
							label={labels.contact}
							aria-describedby={statusId}
							{options}
							bind:value={contactId}
							onchange={clearResult}
							disabled={pending}
						/>
						<div class="row">
							<div class="details">
								<h3>{labels.invitation}</h3>
								<strong>{campaign.mail.subject}</strong>
							</div>
							<Button
								variant="secondary"
								aria-describedby={statusId}
								disabled={pending || !selection?.invitation}
								onclick={() => void preview(selection?.invitation)}
							>{labels.invite}</Button>
						</div>
						<div class="row">
							<div class="details">
								<h3>{labels.registration}</h3>
								<strong>{campaign.event.title}</strong>
								<p><time datetime={campaign.event.start}>{start} UTC</time></p>
								<p>{labels.seats} <strong>{campaign.event.seatsRemaining}</strong></p>
								<p>{labels.independent}</p>
							</div>
							<Button
								aria-describedby={statusId}
								disabled={pending || !selection?.registration}
								onclick={() => void preview(selection?.registration)}
							>{labels.register}</Button>
						</div>
					{/if}
				</div>
			</Card>
		{/if}
		<p id={statusId} role="status" aria-live="polite" aria-atomic="true" class:failed>
			{#if !campaign}
				{labels.unavailable}
			{:else if !campaign.contacts.size}
				{labels.empty}
			{:else if pending}
				{labels.pending}
			{:else if failed}
				{labels.failed}
			{:else if result}
				{labels[result.kind]} <strong>{campaign.contacts.get(result.contactId)?.displayName}</strong>
				<span class="summary">{result.kind === 'MailSet' ? campaign.mail.subject : campaign.event.title}</span>
			{:else if selection}
				{labels[selection.consent]}
				{#if selection.blocked}{labels[selection.blocked]}{/if}
			{:else}
				{labels.prompt}
			{/if}
		</p>
	</section>
{/if}

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.panel,
	.details {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-inline-size: 0;
	}

	.details {
		gap: var(--space-1);
		flex: 1 1 60%;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
		align-items: center;
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-subtle);
	}

	p,
	h3 {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	h3,
	strong {
		font-weight: var(--weight-semibold);
	}

	time {
		font-variant-numeric: tabular-nums;
	}

	.summary {
		display: block;
		color: var(--text-primary);
	}

	.failed {
		color: var(--danger-fg);
	}
</style>
