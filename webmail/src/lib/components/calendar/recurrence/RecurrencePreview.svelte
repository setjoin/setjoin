<svelte:options runes={true} />

<script lang="ts">
	import { formatDate, locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		previewDelegate,
		previewRecurrence,
		type DelegateScope,
		type RecurrenceOverride,
		type Series
	} from './preview';

	let { series, overrides, delegate }: {
		series: Series;
		overrides: readonly RecurrenceOverride[];
		delegate?: DelegateScope | null;
	} = $props();

	const labels = $derived(copy[$locale]);
	const preview = $derived(previewRecurrence(series, overrides));
	const needsReview = $derived(
		preview.exceptions.filter(row => row.duplicate || row.match !== 'matched').length
	);
	const scope = $derived(previewDelegate(series.calendarId, delegate));
	const displayStart = $derived.by(() => {
		void $locale;
		const options = {
			year: 'numeric', month: 'short', day: 'numeric', hourCycle: 'h23',
			hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'shortOffset'
		} as const;
		const seconds = new Intl.DateTimeFormat(localeCode(), options);
		const milliseconds = new Intl.DateTimeFormat(localeCode(), { ...options, fractionalSecondDigits: 3 });
		return (value: string) => {
			if (value.length === 10) return formatDate(value);
			const instant = Date.parse(value);
			return (instant % 1000 ? milliseconds : seconds).format(instant);
		};
	});
</script>

{#snippet startTime(value: string)}
	<time datetime={value}>{displayStart(value)}</time>
{/snippet}

<section lang={$locale} aria-label={labels.title}>
	<h2>{labels.title}</h2>
	<dl>
		<div>
			<dt>{labels.uid}</dt>
			<dd>
				{#if preview.uid}
					<code><bdi>{preview.uid}</bdi></code>
				{:else}
					<strong class="issue">{labels.missingUid}</strong>
				{/if}
			</dd>
		</div>
		{#if series.recurrenceRule}
			<div>
				<dt>{labels.rule}</dt>
				<dd><code><bdi>{series.recurrenceRule}</bdi></code></dd>
			</div>
		{/if}
	</dl>
	<p role="status" aria-atomic="true">
		{#if preview.state === 'unsupported'}
			{labels.unsupported}
		{:else}
			{labels.checked} <strong>{preview.occurrenceCount}</strong>
			{#if preview.state === 'limited'}{labels.limited}{/if}
		{/if}
		{#if needsReview}
			<strong class="review">{labels.review} {needsReview}</strong>
		{/if}
	</p>

	<h3>{labels.exceptions} <span>{preview.exceptions.length}</span></h3>
	{#if preview.exceptions.length}
		<ul aria-label={labels.exceptions}>
			{#each preview.exceptions as exception (exception.index)}
				<li>
					<span>{labels.original}</span>
					{#if exception.original}
						{@render startTime(exception.original)}
					{/if}
					<code><bdi>{exception.recurrenceId || labels.missingId}</bdi></code>
					{#if exception.cancelled}
						<strong>{labels.cancelled}</strong>
					{:else if exception.movedTo}
						<strong>{labels.moved} {@render startTime(exception.movedTo)}</strong>
					{:else}
						<strong>{labels.changed}</strong>
					{/if}
					{#if exception.duplicate}
						<strong class="issue">{labels.duplicate}</strong>
					{/if}
					{#if exception.match !== 'matched'}
						<strong class:issue={exception.match === 'orphan'}>{labels[exception.match]}</strong>
					{/if}
				</li>
			{/each}
		</ul>
	{:else}
		<p>{labels.none}</p>
	{/if}

	<h3>{labels.access}</h3>
	{#if scope}
		<dl aria-label={labels.access}>
			<div>
				<dt>{labels.calendar}</dt>
				<dd><bdi>{scope.calendarId}</bdi></dd>
			</div>
			<div>
				<dt>{labels.person}</dt>
				<dd><bdi>{scope.email}</bdi></dd>
			</div>
			<div>
				<dt>{labels.role}</dt>
				<dd>{labels[scope.role]}</dd>
			</div>
			<div>
				<dt>{labels.privateEvents}</dt>
				<dd>{scope.canViewPrivate ? labels.allowed : labels.denied}</dd>
			</div>
			<div>
				<dt>{labels.respond}</dt>
				<dd>{scope.canRespondOnBehalf ? labels.allowed : labels.denied}</dd>
			</div>
		</dl>
		<p>{labels.hint}</p>
	{:else}
		<p>{scope === null ? labels.noDelegate : labels.unknown}</p>
	{/if}
</section>

<style>
	section {
		display: grid;
		gap: var(--space-2);
		min-inline-size: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h2,
	h3,
	dl,
	dd,
	p,
	ul {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
	}

	h3 {
		margin-block-start: var(--space-2);
		font-size: var(--text-md);
	}

	h2,
	h3,
	strong {
		font-weight: var(--weight-semibold);
	}

	dl,
	ul {
		display: grid;
		gap: var(--space-1);
	}

	dl > div,
	li {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-1) var(--space-3);
	}

	dt {
		flex: 1 1 20ch;
	}

	dd {
		flex: 2 1 26ch;
	}

	dt,
	p,
	span {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	code {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}

	li strong {
		flex-basis: 100%;
	}

	.review {
		display: block;
	}

	.issue {
		color: var(--danger-fg);
	}
</style>
