<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Textarea } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { adminConsoles, adminPermissions, authGeneration, hasPermission } from '$lib/stores/auth';
	import { discoveryRevision } from '$lib/stores/session';
	import { copy } from './copy';
	import { platformSnapshot, recoveryPoint, restoreProof } from './recoveryStatus';

	const labels = $derived(copy[$locale]);
	const canReview = $derived($adminConsoles.includes('system') && hasPermission($adminPermissions, 'backup.read'));
	const time = $derived(new Intl.DateTimeFormat($locale, {
		dateStyle: 'medium', timeStyle: 'long', hourCycle: 'h23'
	}));

	let pointText = $state('');
	let proofText = $state('');
	let provider = $state('');
	let snapshotId = $state('');
	let now = $state(Date.now());

	const point = $derived(recoveryPoint(pointText, now));
	const proof = $derived(restoreProof(proofText, point, now));
	const snapshot = $derived(platformSnapshot({ provider, snapshotId }));

	function clearReview() {
		pointText = '';
		proofText = '';
		provider = '';
		snapshotId = '';
	}

	let generation = $state(-1);
	let revision = $state(-1);
	$effect.pre(() => {
		if (generation !== $authGeneration || revision !== $discoveryRevision || !canReview) {
			generation = $authGeneration;
			revision = $discoveryRevision;
			clearReview();
		}
	});

	function refreshTime() {
		now = Date.now();
	}

	// Recheck at expiry even when an operator leaves the page open.
	$effect(() => {
		if (point.status !== 'created' && proof.status !== 'proven') return;
		const delay = point.status === 'created' ? Math.min(point.expiresAt - now, 60_000) : 60_000;
		const timer = setTimeout(refreshTime, delay);
		return () => clearTimeout(timer);
	});

	const rows = $derived([
		{
			id: 'point', title: labels.pointTitle, status: labels.point[point.status],
			positive: point.status === 'created',
			warning: point.status === 'stale' || point.status === 'invalid',
			times: 'id' in point ? [
				{ label: labels.createdAt, value: point.createdAt },
				{ label: labels.expiresAt, value: point.expiresAt }
			] : []
		},
		{
			id: 'restore', title: labels.restoreTitle, status: labels.restore[proof.status],
			positive: proof.status === 'proven',
			warning: proof.status !== 'proven' && proof.status !== 'unproven',
			times: 'provedAt' in proof ? [{ label: labels.provedAt, value: proof.provedAt }] : []
		},
		{
			id: 'snapshot', title: labels.snapshotTitle, status: labels.snapshot[snapshot],
			positive: snapshot === 'providerVerified', warning: snapshot === 'incomplete',
			times: []
		}
	]);
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<svelte:window onfocus={refreshTime} />

<section class="recovery" lang={$locale} aria-labelledby="recovery-title">
	<header>
		<h1 id="recovery-title">{labels.title}</h1>
		{#if canReview}
			<Button variant="secondary" onclick={clearReview}>{labels.clear}</Button>
		{/if}
	</header>
	{#if !canReview}
		<p role="status">{labels.access}</p>
	{:else}
		<p>{labels.intro}</p>
		<div role="status" aria-live="polite" aria-atomic="true">
			<div class="upgrade" class:hold={point.status !== 'created'}>
				<h2>{labels.upgradeTitle}</h2>
				<p>{labels.upgrade[point.status]}</p>
			</div>
			<dl>
				{#each rows as row (row.id)}
					<div class="evidence">
						<dt>{row.title}</dt>
						<dd>
							<strong class:positive={row.positive} class:warning={row.warning}>
								{row.status}
							</strong>
							{#each row.times as timestamp (timestamp.label)}
								<span>{timestamp.label} {time.format(timestamp.value)}</span>
							{/each}
						</dd>
					</div>
				{/each}
			</dl>
		</div>

		<Card title={labels.receipts}>
			<div class="fields">
				<Textarea
					label={labels.pointInput}
					hint={labels.pointHelp}
					error={point.status === 'invalid' ? labels.pointError : ''}
					maxlength={4096}
					bind:value={pointText}
					oninput={refreshTime}
				/>
				<Textarea
					label={labels.restoreInput}
					hint={labels.restoreHelp}
					error={proof.status === 'invalid' ? labels.restoreError : proof.status === 'unmatched' ? labels.mismatch : ''}
					maxlength={4096}
					bind:value={proofText}
					oninput={refreshTime}
				/>
			</div>
		</Card>

		<Card title={labels.attestation}>
			<p id="snapshot-help">{labels.snapshotHelp}</p>
			<div class="fields">
				<Input label={labels.provider} bind:value={provider} aria-describedby="snapshot-help" autocomplete="off" />
				<Input label={labels.snapshotId} bind:value={snapshotId} aria-describedby="snapshot-help" autocomplete="off" mono />
			</div>
		</Card>
	{/if}
</section>

<style>
	.recovery {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	header,
	dd {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}

	header {
		justify-content: space-between;
	}

	h1,
	h2,
	p,
	dl,
	dd {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
	}

	h2 {
		font-size: var(--text-lg);
	}

	p,
	dd span {
		color: var(--text-secondary);
	}

	.upgrade {
		padding: var(--space-3) var(--space-4);
		border-inline-start: var(--space-1) solid var(--accent);
		background: var(--surface-card);
	}

	.hold {
		border-color: var(--warning-solid);
		background: var(--warning-bg);
	}

	.evidence,
	.fields {
		display: grid;
		gap: var(--space-2) var(--space-4);
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 30ch), 1fr));
	}

	.evidence {
		align-items: baseline;
		padding-block: var(--space-3);
		border-bottom: 1px solid var(--border-default);
	}

	dd span {
		font-size: var(--text-sm);
	}

	strong::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}

	.positive::before {
		background: var(--success-solid);
	}

	.warning::before {
		background: var(--warning-solid);
	}

	#snapshot-help {
		margin-bottom: var(--space-3);
	}

	@media (forced-colors: active) {
		.upgrade,
		.evidence {
			border-color: currentcolor;
		}
	}
</style>
