<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import { authenticated, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { copy } from './copy';
	import { examples, preview, sampleReview, type Example } from './outline';

	const id = $props.id();
	const labels = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived.by(() => {
		const session = $jmapSession;
		const caps = session?.effectiveCapabilities;
		const apps = caps?.apps;
		return $authenticated && $sessionResolved && !$impersonating && !$isGuestSession
			&& $user?.accountType === 'member' && !!session
			&& (session.isGuest === undefined || session.isGuest === false)
			&& Object.hasOwn(session, 'effectiveCapabilities') && !!caps && Object.hasOwn(caps, 'apps')
			&& !!apps && Object.hasOwn(apps, 'drive') && apps.drive === true
			&& $effectiveCaps.enabledApps.includes('drive');
	});

	const versions = ['base', 'left', 'right'] as const;
	let example = $state<Example>('overlap');
	const review = $derived(sampleReview(example, labels.sample));
	const result = $derived(preview(review));

	let root: HTMLDivElement;
	let title: HTMLHeadingElement;
	$effect.pre(() => {
		if ((checking || !allowed) && root?.contains(document.activeElement)) title.focus();
	});
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<div class="outline" lang={$locale} bind:this={root}>
	<header>
		<div>
			<h1 bind:this={title} tabindex="-1">{labels.title}</h1>
			{#if !checking && allowed}
				<p>{labels.intro}</p>
			{/if}
		</div>
		{#if !checking && allowed}
			<label class="sj-filter-field" for="{id}-example">
				{labels.example}
				<select class="input" id="{id}-example" bind:value={example}>
					{#each examples as option (option)}
						<option value={option}>{labels.examples[option]}</option>
					{/each}
				</select>
			</label>
		{/if}
	</header>

	<div role="status" aria-atomic="true">
		{#if checking}
			<p>{labels.checking}</p>
		{:else if !allowed}
			<p class="problem">{labels.denied}</p>
		{:else if result.state === 'blocked'}
			<p class="problem"><strong>{labels.blocked}</strong> {labels.issues[result.issue]}</p>
		{:else}
			<p class="summary" class:problem={result.conflicts > 0}>
				{#if result.conflicts}
					{labels.conflicts} <strong>{result.conflicts}</strong>
				{:else}
					{labels.clear}
				{/if}
				{#if result.outline.some(node => node.skippedLevel)}{labels.skipped}{/if}
			</p>
		{/if}
	</div>

	{#if !checking && allowed && result.state === 'compared'}
		<div class="workspace">
			<div class="index">
				<nav aria-labelledby="{id}-toc">
					<h2 id="{id}-toc">{labels.toc}</h2>
					<ol>
						{#each result.outline as node (node.anchor)}
							<li style:padding-inline-start={'calc(var(--space-3) * ' + node.depth + ')'}>
								<a href="#{id}-{node.anchor}">
									<span>
										{node.text}
										<small>{labels.level} {node.level}
											{#if node.skippedLevel}<strong>{labels.gap}</strong>{/if}
										</small>
									</span>
									<small>{labels.page} {node.page}</small>
								</a>
							</li>
						{/each}
					</ol>
				</nav>
				<section aria-labelledby="{id}-refs">
					<h2 id="{id}-refs">{labels.references}</h2>
					<ol>
						{#each result.refs.notes as note (note.kind + note.id)}
							<li class="reference">
								{labels[note.kind]} {note.number}
								<small>{labels.noteId} {note.id}</small>
							</li>
						{/each}
					</ol>
					<h3>{labels.citations}</h3>
					<ol>
						{#each result.refs.citations as citation, index (index)}
							<li class="reference">
								<span>[{citation.number}]</span> {labels.source} {citation.key}
							</li>
						{/each}
					</ol>
				</section>
			</div>

			<section class="comparison" aria-labelledby="{id}-preview">
				<h2 id="{id}-preview">{labels.merge}</h2>
				{#each result.rows as row (row.id)}
					{#if row.heading}
						<h3 id="{id}-{row.heading.anchor}" tabindex="-1">{row.heading.text}</h3>
					{/if}
					{#if row.outcome !== 'base'}
						<div class="change" class:conflict={row.outcome === 'conflict'}>
							<strong>{labels.outcomes[row.outcome]}</strong>
							<dl>
								{#each versions as version (version)}
									<div class:changed={row[version] !== row.base}>
										<dt>{labels[version]} {review[version].revision}</dt>
										<dd>{row[version]}</dd>
									</div>
								{/each}
							</dl>
						</div>
					{:else if !row.heading}
						<p>{row.base}</p>
					{/if}
				{/each}
			</section>
		</div>
	{/if}
</div>

<style>
	.outline {
		container-type: inline-size;
		width: 100%;
		height: 100%;
		min-width: 0;
		max-width: 120ch;
		margin-inline: auto;
		overflow: auto;
		padding: var(--space-5);
		color: var(--text-primary);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	header, .reference, a {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
	}
	header {
		align-items: end;
		flex-wrap: wrap;
		gap: var(--space-4);
		margin-block-end: var(--space-4);
	}
	h1, h2, h3, p, ol, dl, dd { margin: 0; }
	h1 { font-size: var(--text-2xl); letter-spacing: var(--tracking-heading); }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); margin-block: var(--space-4) var(--space-2); }
	header p { color: var(--text-secondary); margin-block-start: var(--space-1); }
	select.input { border-color: var(--text-caption); }
	select.input:hover { border-color: var(--border-active); }
	.summary, .problem {
		padding: var(--space-2) var(--space-3);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
	}
	.summary::before, .problem::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
		margin-inline-end: var(--space-2);
		vertical-align: middle;
	}
	.problem { color: var(--danger-fg); border-color: currentcolor; }
	.workspace {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2.4fr);
		gap: var(--space-6);
		margin-block-start: var(--space-5);
	}
	.index section {
		margin-block-start: var(--space-4);
		padding-block-start: var(--space-4);
		border-block-start: 1px solid var(--border-default);
	}
	ol { padding: 0; list-style: none; margin-block-start: var(--space-2); }
	.reference { padding-block: var(--space-1); }
	.reference span { color: var(--text-secondary); font-family: var(--font-mono); }
	a {
		min-height: var(--touch-target-min);
		padding: var(--space-1) var(--space-2);
		text-decoration: none;
	}
	a:hover { background: var(--surface-hover); text-decoration: underline; }
	a:active { background: var(--surface-active); }
	a:focus-visible, h1:focus, h3:focus {
		outline: var(--space-0-5) solid var(--link);
		outline-offset: var(--space-0-5);
	}
	small, dt { display: block; font-size: var(--text-sm); color: var(--text-secondary); }
	a > small { flex-shrink: 0; }
	small strong { display: block; color: var(--warning-fg); }
	.comparison { min-width: 0; }
	.comparison h3 { scroll-margin-block: var(--space-4); }
	.comparison h3:target { text-decoration: underline; }
	.change {
		padding: var(--space-3);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.change > strong { font-size: var(--text-sm); color: var(--text-secondary); }
	.conflict { border-color: var(--danger-fg); }
	.conflict > strong { color: var(--danger-fg); }
	dl {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: var(--space-2);
		margin-block-start: var(--space-2);
	}
	dl > div { padding: var(--space-2); }
	dt { font-weight: var(--weight-medium); }
	dd { margin-block-start: var(--space-1); }
	.changed { background: var(--accent-subtle); }
	.changed dt { color: var(--accent-fg-on-subtle); }
	.conflict .changed { background: var(--danger-bg); }
	.conflict dt { color: var(--text-primary); }

	@container (max-width: 720px) {
		.workspace { grid-template-columns: minmax(0, 1fr); }
		.index { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-4); }
		.index section { margin: 0; padding: 0; border: 0; }
	}

	@container (max-width: 480px) {
		.index, dl { grid-template-columns: minmax(0, 1fr); }
		label { width: 100%; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		select.input { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		a:focus-visible, h1:focus, h3:focus { outline-color: Highlight; }
		.changed { border: 1px solid currentcolor; }
		.summary::before, .problem::before { border: 1px solid currentcolor; }
	}
</style>
