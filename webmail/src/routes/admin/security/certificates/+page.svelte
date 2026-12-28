<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { preview, snapshot, type CertificateFinding, type CrlFinding } from './preview';

	const labels = $derived(copy[$locale]);
	const date = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		});
	});
	const filters = ['all', 'review', 'denied', 'clear'] as const;
	const options = $derived(filters.map(value => ({ value, label: labels[value] })));
	let filter = $state('all');
	const visible = $derived(preview.filter(chain => filter === 'all' || chain.status === filter));
</script>

<svelte:head>
	<title>{labels.title} · {labels.preview}</title>
</svelte:head>

{#snippet findings(issues: readonly (CertificateFinding | CrlFinding)[], fallback: string)}
	<dd class="findings">
		{#each issues as issue (issue)}
			<strong>{labels[issue]}</strong>
		{:else}
			{fallback}
		{/each}
	</dd>
{/snippet}

<section class="certificates" lang={$locale} aria-labelledby="certificates-title">
	<header>
		<div class="heading">
			<h1 id="certificates-title">{labels.title}</h1>
			<Badge variant="info" label={labels.preview} />
		</div>
		<p>{labels.intro}</p>
		<p>{labels.policy}</p>
	</header>

	<div class="filters">
		<Select label={labels.filter} {options} bind:value={filter} />
		<p role="status" aria-atomic="true">{labels.showing} {visible.length} / {preview.length}</p>
		<p class="snapshot">{labels.snapshot} <bdi>{date.format(snapshot)}</bdi></p>
	</div>

	<div class="chains">
		{#each visible as chain (chain.purpose)}
			<article aria-labelledby="chain-{chain.purpose}">
				<div class="heading">
					<h2 id="chain-{chain.purpose}">{labels[chain.purpose]}</h2>
					<Badge
						dot
						variant={chain.status === 'denied' ? 'danger' : chain.status === 'review' ? 'warning' : 'success'}
						label={labels[chain.status]}
					/>
				</div>
				{#if chain.status === 'denied'}
					<p class="denial">{labels.crossTenant}</p>
				{:else}
					<dl>
						{#each chain.path as cert, depth (cert)}
							<div class="evidence">
								<dt>{depth === 0 ? labels.leaf : labels.intermediate}</dt>
								<dd>
									<span class="key">{labels.rsa} {cert.rsaBits}</span>
									{#if cert.expiresAt !== null}
										<span>{labels.expires} {date.format(cert.expiresAt)}</span>
									{/if}
								</dd>
								{@render findings(cert.findings, labels.pinned)}
							</div>
						{/each}
						<div class="evidence">
							<dt>{labels.crl}</dt>
							<dd>
								{#if chain.crl.window}
									<span>{labels.thisUpdate} {date.format(chain.crl.window.thisUpdate)}</span>
									<span>{labels.nextUpdate} {date.format(chain.crl.window.nextUpdate)}</span>
								{/if}
							</dd>
							{@render findings(chain.crl.findings, labels.current)}
						</div>
					</dl>
				{/if}
			</article>
		{/each}
	</div>
</section>

<style>
	.certificates {
		container-type: inline-size;
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h1, h2, p, dl, dd {
		margin: 0;
	}

	.heading, .filters, dd {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
	}

	h1, h2 {
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
	}

	h1 {
		font-size: var(--text-2xl);
	}

	h2 {
		font-size: var(--text-lg);
	}

	header p {
		max-width: 80ch;
		margin-top: var(--space-1);
		color: var(--text-secondary);
	}

	.filters {
		margin-block: var(--space-5) var(--space-3);
		align-items: end;
		gap: var(--space-2) var(--space-4);
	}

	.filters p, dd {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
	}

	.filters p {
		padding-block: var(--space-1);
	}

	.snapshot {
		margin-inline-start: auto;
	}

	.chains {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}

	article {
		padding: var(--space-4);
	}

	article + article {
		border-top: 1px solid var(--border-default);
	}

	.evidence {
		display: grid;
		grid-template-columns: 2fr 5fr 3fr;
		gap: var(--space-1) var(--space-4);
		align-items: baseline;
		padding-block: var(--space-2);
	}

	.evidence + .evidence {
		border-top: 1px solid var(--border-subtle);
	}

	dt {
		font-weight: var(--weight-medium);
	}

	.key {
		font-family: var(--font-mono);
	}

	.findings {
		justify-content: end;
		text-align: end;
	}

	strong, .denial {
		color: var(--danger-fg);
		font-weight: var(--weight-semibold);
	}

	.denial {
		margin-top: var(--space-2);
	}

	@container (width < 78ch) {
		.evidence {
			grid-template-columns: minmax(0, 1fr);
		}

		.findings {
			justify-content: start;
			text-align: start;
		}

		.snapshot {
			margin-inline-start: 0;
		}
	}

	@media (forced-colors: active) {
		.chains, article + article, .evidence + .evidence {
			border-color: ButtonBorder;
		}

		strong, .denial {
			color: CanvasText;
		}
	}
</style>
