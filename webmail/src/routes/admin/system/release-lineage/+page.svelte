<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { adminSystemVersion } from '$lib/admin/client';
	import { classifyAdminUnavailable } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Badge, Button, Card, ListSkeleton } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { authGeneration } from '$lib/stores/auth';
	import { copy } from './copy';
	import { releaseLineage } from './releaseLineage';

	const labels = $derived(copy[$locale]);
	const channels = $derived([
		{ id: 'community', name: labels.community, policy: labels.communityPolicy },
		{ id: 'enterprise', name: labels.enterprise, policy: labels.enterprisePolicy }
	]);
	const dates = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'short', hour12: false
		});
	});
	let revision = $state(0);

	function refresh() {
		revision += 1;
	}

	async function readRelease() {
		const release = releaseLineage(await adminSystemVersion());
		if (!release) throw new Error();
		return { ...release, checkedAt: new SvelteDate().toISOString() };
	}
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<article lang={$locale} aria-labelledby="lineage-title">
	<header>
		<h1 id="lineage-title">{labels.title}</h1>
		<p>{labels.scope}</p>
	</header>

	{#key `${$authGeneration}-${revision}`}
		{#await readRelease()}
			<ListSkeleton rows={4} variant="table" label={labels.loading} />
		{:then release}
			{@const advisory = release.advisory}
			<Card>
				<div class="summary">
					<h2>{labels.advisory}</h2>
					<span role="status">
						<Badge
							dot
							variant={advisory.status === 'current' ? 'success'
								: advisory.status === 'stale' ? 'warning'
								: advisory.status === 'update_available' ? 'info' : 'neutral'}
							label={labels.status[advisory.status]}
						/>
					</span>
				</div>
				{#if advisory.status === 'unknown' || advisory.status === 'stale'}
					<p>{labels[advisory.status]}</p>
				{/if}
				<dl>
					<dt>{labels.running}</dt>
					<dd><code>{release.version}</code></dd>
					<dt>{labels.staged}</dt>
					<dd>
						{#if release.stagedVersion}
							<code>{release.stagedVersion}</code>
						{:else}
							{labels.none}
						{/if}
					</dd>
					<dt>{labels.digest}</dt>
					<dd>
						{#if release.stagedManifestSha256}
							<code>{release.stagedManifestSha256}</code>
						{:else}
							{release.stagedVersion ? labels.unreported : labels.notApplicable}
						{/if}
					</dd>
					{#if advisory.latestVersion}
						<dt>{labels.latest}</dt>
						<dd><code>{advisory.latestVersion}</code></dd>
					{/if}
					{#if advisory.publishedAt && advisory.expiresAt}
						<dt>{labels.published}</dt>
						<dd><time datetime={advisory.publishedAt}>{dates.format(Date.parse(advisory.publishedAt))}</time></dd>
						<dt>{labels.expires}</dt>
						<dd><time datetime={advisory.expiresAt}>{dates.format(Date.parse(advisory.expiresAt))}</time></dd>
					{/if}
					<dt>{labels.checked}</dt>
					<dd><time datetime={release.checkedAt}>{dates.format(Date.parse(release.checkedAt))}</time></dd>
				</dl>
				<Button variant="secondary" onclick={refresh}>{labels.refresh}</Button>
			</Card>
		{:catch error}
			{@const kind = classifyAdminUnavailable(error)}
			{#if kind}
				<AdminUnavailableState {kind} onRetry={refresh} />
			{:else}
				<div class="summary" role="alert">
					<strong>{labels.unavailable}</strong>
					<Button variant="secondary" onclick={refresh}>{labels.retry}</Button>
				</div>
			{/if}
		{/await}
	{/key}

	<section aria-labelledby="release-channels">
		<h2 id="release-channels">{labels.channels}</h2>
		<p>{labels.lineage}</p>
		<dl>
			{#each channels as channel (channel.id)}
				<dt>{channel.name}</dt>
				<dd>{channel.policy}</dd>
			{/each}
		</dl>
	</section>

	<section aria-labelledby="entitlement-expiry">
		<h2 id="entitlement-expiry">{labels.expiry}</h2>
		<p>{labels.afterGrace}</p>
		<p>{labels.continuity}</p>
	</section>
</article>

<style>
	article {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-6);
		color: var(--text-primary);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h1,
	h2,
	dd {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		line-height: var(--leading-tight);
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	p {
		max-width: 75ch;
		margin: var(--space-2) 0 0;
		color: var(--text-secondary);
	}

	.summary {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
	}

	dl {
		display: grid;
		grid-template-columns: fit-content(40%) minmax(0, 1fr);
		gap: var(--space-3) var(--space-5);
		margin: var(--space-4) 0;
	}

	dt {
		color: var(--text-secondary);
		font-weight: var(--weight-medium);
	}

	code {
		font-family: var(--font-mono);
	}

	section dl {
		max-width: 75ch;
		margin-bottom: 0;
	}

	@media (width <= 40em) {
		dl {
			grid-template-columns: minmax(0, 1fr);
			gap: var(--space-1);
		}

		dd + dt {
			margin-top: var(--space-2);
		}
	}
</style>
