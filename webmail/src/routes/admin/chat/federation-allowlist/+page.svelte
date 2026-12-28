<svelte:options runes={true} />

<script lang="ts">
	import { Button, Radio, Select, Switch } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { evaluatePreview, initialPreview, organizations, roomStates } from './preview';

	const sides = ['hub', 'member'] as const;
	const anchors = sides.map(side => {
		const { domain, fingerprint } = organizations[side];
		return {
			value: fingerprint,
			label: `${domain} · ${fingerprint.slice(0, 6)}…${fingerprint.slice(-6)}`
		};
	});

	let preview = $state(initialPreview());
	const labels = $derived(copy[$locale]);
	const result = $derived(evaluatePreview(preview));
	const options = $derived([{ value: '', label: labels.none }, ...anchors]);
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<div class="preview" lang={$locale}>
	<header>
		<h1>{labels.title}</h1>
		<Button variant="secondary" onclick={() => { preview = initialPreview(); }}>
			{labels.reset}
		</Button>
	</header>
	<p>{labels.intro}</p>

	<section aria-labelledby="allowlist-heading">
		<div class="summary">
			<Switch label={labels.enable} bind:checked={preview.enabled} />
			<div role="status" aria-atomic="true" class:ready={result.trust === 'ready'}>
				<strong>{labels.trust[result.trust]}</strong>
			</div>
		</div>

		<h2 id="allowlist-heading">{labels.allowlist}</h2>
		<p>{labels.anchorHint}</p>
		{#each sides as side (side)}
			{@const peer = organizations[side === 'hub' ? 'member' : 'hub']}
			{@const pin = result.pins[side]}
			<div class="approval" role="group" aria-label={organizations[side].domain}>
				<div>
					<div><strong>{organizations[side].domain}</strong> · {labels.roles[side]}</div>
					<Switch label={labels.allow(peer.domain)} bind:checked={preview[side].optedIn} />
				</div>
				<Select
					label={labels.anchor(peer.domain)}
					{options}
					bind:value={preview[side].peerPin}
					aria-describedby="pin-{side}"
					aria-invalid={pin === 'invalid' || pin === 'mismatch'}
				/>
				<span id="pin-{side}" role="status" class:ready={pin === 'match'}
					class:error={pin === 'invalid' || pin === 'mismatch'}>
					{labels.pin[pin]}
				</span>
			</div>
		{/each}
	</section>

	<section aria-labelledby="room-heading">
		<h2 id="room-heading">{labels.room(organizations.member.domain)}</h2>
		<div class="scenarios" role="radiogroup" aria-label={labels.scenario}>
			{#each roomStates as state (state)}
				<Radio
					name="room-state"
					value={state}
					label={labels.state[state]}
					checked={preview.room === state}
					onchange={() => { preview.room = state; }}
				/>
			{/each}
		</div>
		<div role="status" aria-atomic="true">
			<div class="banner" class:parked={result.room === 'parked'} class:revoked={result.room === 'revoked'}>
				<strong>{labels.state[result.room]}</strong>
				<p>{labels.banner[result.room]}</p>
			</div>
			<dl>
				<div>
					<dt>{labels.send}</dt>
					<dd class:ready={result.memberCanSend}>{result.memberCanSend ? labels.allowed : labels.blocked}</dd>
				</div>
				<div>
					<dt>{labels.receive}</dt>
					<dd class:ready={result.memberCanReceive}>{result.memberCanReceive ? labels.allowed : labels.blocked}</dd>
				</div>
			</dl>
		</div>
	</section>
</div>

<style>
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	header, .summary, .scenarios, dl, dl > div {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
	}

	header, .summary {
		justify-content: space-between;
	}

	h1, h2, p, dl, dd {
		margin: 0;
	}

	h1, h2, strong, dd {
		font-weight: var(--weight-semibold);
	}

	h1 {
		font-size: var(--text-2xl);
		line-height: var(--leading-tight);
	}

	h2 {
		font-size: var(--text-lg);
	}

	p {
		max-width: 75ch;
		color: var(--text-secondary);
	}

	section {
		container-type: inline-size;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.summary {
		padding-bottom: var(--space-3);
		margin-bottom: var(--space-2);
		border-bottom: 1px solid var(--border-default);
	}

	.approval {
		display: grid;
		grid-template-columns: 1fr 1.25fr 0.75fr;
		align-items: center;
		gap: var(--space-2) var(--space-4);
		padding-top: var(--space-3);
		margin-top: var(--space-2);
		border-top: 1px solid var(--border-default);
	}

	.approval > div {
		display: grid;
		min-width: 0;
	}

	.approval span {
		font-size: var(--text-sm);
	}

	.preview :global(.sj-switch), .scenarios :global(.radio) {
		min-height: var(--touch-target-min);
	}

	.ready {
		color: var(--success-fg);
	}

	.error {
		color: var(--danger-fg);
	}

	.banner {
		padding: var(--space-3);
		background: var(--info-bg);
		color: var(--info-fg);
		border-radius: var(--radius-sm);
	}

	.banner p {
		color: inherit;
		margin-top: var(--space-1);
	}

	.parked {
		background: var(--warning-bg);
		color: var(--warning-fg);
	}

	.revoked {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}

	dl {
		margin-top: var(--space-3);
	}

	dl > div {
		gap: var(--space-2);
	}

	@container (width < 82ch) {
		.approval {
			grid-template-columns: minmax(0, 1fr);
		}
	}

	@media (forced-colors: active) {
		section, .banner {
			border: 1px solid currentcolor;
		}
	}
</style>
