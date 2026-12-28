<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { Badge, Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { authInitializing, impersonating, user } from '$lib/stores/auth';
	import { effectiveCaps, jmapSession, sessionResolved } from '$lib/stores/session';
	import { bindMailScope, type MailScope } from '../../(mail)/mailScope';
	import { copy } from './copy';
	import {
		example, failureModes, previewPolicy, reviewPolicy, scopes, type Policy, type Review
	} from './journaling';

	const id = $props.id();
	const limits = ['warning', 'critical'] as const;
	const text = $derived(copy[$locale]);
	let access = $state.raw<MailScope | null>();
	const checking = $derived(access === undefined || $authInitializing || !$sessionResolved);
	const apps = $derived($jmapSession?.effectiveCapabilities?.apps);
	const allowed = $derived(!checking && $user?.isAdmin === true && $user.accountType === 'member'
		&& !$impersonating && !!$user.email.trim() && $jmapSession?.username === $user.email
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && !Array.isArray(apps) && Object.hasOwn(apps, 'mail') && $effectiveCaps.enabledApps.includes('mail')
		&& access?.can('compliance.write'));
	let heading: HTMLHeadingElement;
	let workspace: HTMLDivElement | undefined = $state();

	$effect.pre(() => {
		if (!allowed && workspace?.contains(document.activeElement)) heading.focus();
	});

	let baseline = $state.raw<Readonly<Policy>>(example);
	let draft = $state<Policy>({ ...example });
	let depth = $state('0');
	let confirmed = $state.raw<Review>();
	const review = $derived(reviewPolicy(baseline, draft, depth));
	const errors = $derived(review.errors);
	const candidate = $derived(previewPolicy(review, confirmed));

	function revert() {
		draft = { ...baseline };
		confirmed = undefined;
	}

	onMount(() => bindMailScope(current => {
		access = current;
		baseline = example;
		depth = '0';
		revert();
	}));

	function compare() {
		if (!allowed || !candidate) return;
		baseline = candidate;
		confirmed = undefined;
	}
</script>

<svelte:head>
	<title>{text.title}</title>
</svelte:head>

<div class="journaling" lang={$locale}>
	<header>
		<h1 bind:this={heading} tabindex="-1">{text.title}</h1>
		{#if checking}
			<p role="status">{text.checking}</p>
		{:else if !allowed}
			<p role="alert">{text.denied}</p>
		{:else}
			<p>{text.intro}</p>
		{/if}
	</header>

	{#if allowed}
		<div class="workspace" bind:this={workspace}>
			<div class="editor">
				<section aria-labelledby="{id}-rule">
					<h2 id="{id}-rule">{text.rule}</h2>
					<div class="pair">
						<div class="field">
							<Select label={text.scope} bind:value={draft.scope} aria-describedby="{id}-scope"
								options={scopes.map(value => ({ value, label: text.scopes[value] }))} />
							<p id="{id}-scope">{text.scopeHint[draft.scope]}</p>
						</div>
						<Input label={text.group} bind:value={draft.group} inputmode="numeric"
							autocomplete="off" hint={text.groupHint} error={errors.group ? text.groupError : undefined} />
						<Input label={text.target} bind:value={draft.target} inputmode="email" required
							autocomplete="off" spellcheck={false} autocapitalize="none" mono
							error={errors.target ? text.mailboxError : undefined} />
						<Input label={text.alternate} bind:value={draft.alternate} inputmode="email" required
							autocomplete="off" spellcheck={false} autocapitalize="none" mono
							error={errors.alternate ? text.mailboxError : errors.duplicate ? text.duplicate : undefined} />
					</div>
					<p>{text.verification}</p>
				</section>

				<section aria-labelledby="{id}-queue">
					<div class="row">
						<h2 id="{id}-queue">{text.queue}</h2>
						<div role="status" aria-atomic="true">
							<Badge dot variant={review.queue === 'critical' ? 'danger'
								: review.queue === 'below' ? 'info' : 'warning'} label={text.level[review.queue]} />
						</div>
					</div>
					<div class="counts">
						<Input label={text.depth} bind:value={depth} inputmode="numeric" required
							error={errors.depth ? text.countError : undefined} />
						{#each limits as key (key)}
							<Input label={text[key]} bind:value={draft[key]} inputmode="numeric" required
								aria-invalid={errors.thresholds} aria-describedby={errors.thresholds ? id + '-limits' : undefined} />
						{/each}
					</div>
					{#if errors.thresholds}
						<p role="alert" id="{id}-limits">{text.limitError}</p>
					{/if}
					<p>{text.retention}</p>
				</section>

				<section aria-labelledby="{id}-review">
					<h2 id="{id}-review">{text.review}</h2>
					<Select label={text.mode} bind:value={draft.mode} aria-describedby="{id}-delivery"
						options={failureModes.map(value => ({ value, label: text.modes[value] }))} />
					<div id="{id}-delivery" role="status" aria-atomic="true">
						<strong>{text.delivery[review.delivery]}</strong>
						<p>{text.safety}</p>
					</div>
					{#if review.reasons.length}
						<div class="changes">
							<ul>
								{#each review.reasons as reason (reason)}
									<li>{text.reasons[reason]}</li>
								{/each}
							</ul>
							<Checkbox label={text.consent} checked={confirmed === review}
								onchange={event => { confirmed = event.currentTarget.checked ? review : undefined; }} />
						</div>
					{/if}
					<div class="row">
						<Button onclick={compare} disabled={!candidate}>{text.apply}</Button>
						<Button variant="secondary" onclick={revert} disabled={!review.changed}>{text.reset}</Button>
					</div>
					<p role="status">{#if baseline !== example && !review.changed}{text.updated}{/if}</p>
				</section>
			</div>

			<section aria-labelledby="{id}-baseline">
				<h2 id="{id}-baseline">{text.baseline}</h2>
				<dl>
					<div><dt>{text.scope}</dt><dd>{text.scopes[baseline.scope]}</dd></div>
					<div><dt>{text.group}</dt><dd>{baseline.group || text.everyone}</dd></div>
					<div><dt>{text.target}</dt><dd><bdi>{baseline.target}</bdi></dd></div>
					<div><dt>{text.alternate}</dt><dd><bdi>{baseline.alternate}</bdi></dd></div>
					<div><dt>{text.thresholds}</dt><dd>{baseline.warning} / {baseline.critical}</dd></div>
					<div><dt>{text.mode}</dt><dd>{text.modes[baseline.mode]}</dd></div>
				</dl>
			</section>
		</div>
	{/if}
</div>

<style>
	.journaling {
		container-type: inline-size;
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h1, h2, p, ul, dl, dd { margin: 0; }
	h1 { font-size: var(--text-2xl); }
	h1:focus { box-shadow: var(--focus-ring); }
	h2 { font-size: var(--text-lg); }
	p, dt { color: var(--text-secondary); font-size: var(--text-sm); }
	p[role="alert"] { color: var(--danger-fg); }
	header { margin-block-end: var(--space-4); }

	.workspace, .editor, section, .pair, .counts, .field, dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-items: start;
		gap: var(--space-3);
	}

	.workspace { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); }
	.pair { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.counts { grid-template-columns: repeat(3, minmax(0, 1fr)); }
	.field { gap: var(--field-stack-gap); }

	section {
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.changes {
		background: var(--warning-bg);
		color: var(--warning-fg);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		padding: var(--space-3);
	}

	ul {
		padding-inline-start: var(--space-4);
		margin-block-end: var(--space-2);
	}

	@container (width < 52rem) {
		.workspace { grid-template-columns: minmax(0, 1fr); }
	}

	@container (width < 34rem) {
		.pair, .counts { grid-template-columns: minmax(0, 1fr); }
	}

	@media (forced-colors: active) {
		section, .changes { border: 1px solid ButtonBorder; }
		h1:focus { outline: var(--space-0-5) solid Highlight; }
	}
</style>
