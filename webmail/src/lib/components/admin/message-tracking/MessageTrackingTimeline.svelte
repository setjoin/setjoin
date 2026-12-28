<svelte:options runes={true} />

<script module lang="ts">
	import { formatNumber, type Locale } from '$lib/i18n';
	import type { TrackingKind } from './messageTracking';

	interface Copy {
		title: string;
		recipient: string;
		all: string;
		empty: string;
		unavailable: string;
		recipients: (count: number) => string;
		events: (count: number) => string;
		labels: Record<TrackingKind, string>;
	}

	const messages: Record<Locale, Copy> = {
		en: {
			title: 'Message tracking',
			recipient: 'Recipient',
			all: 'All recipients',
			empty: 'No tracking events were found for this message.',
			unavailable: 'Tracking is unavailable. Please check the message and try again.',
			recipients: n => n === 1 ? '1 recipient' : `${formatNumber(n)} recipients`,
			events: n => n === 1 ? '1 event' : `${formatNumber(n)} events`,
			labels: {
				receive: 'Received', submit: 'Submitted', expand: 'Distribution group expanded',
				redirect: 'Redirected', retry: 'Delivery retried', deliver: 'Delivered', fail: 'Delivery failed'
			}
		},
		zh: {
			title: '邮件跟踪',
			recipient: '收件人',
			all: '所有收件人',
			empty: '未找到此邮件的跟踪事件。',
			unavailable: '暂时无法跟踪此邮件。请您核对邮件后重试。',
			recipients: n => `${formatNumber(n)} 位收件人`,
			events: n => `${formatNumber(n)} 个事件`,
			labels: {
				receive: '已接收', submit: '已提交', expand: '已展开通讯组',
				redirect: '已重定向', retry: '已重试投递', deliver: '已送达', fail: '投递失败'
			}
		},
		de: {
			title: 'Nachrichtenverfolgung',
			recipient: 'Empfänger',
			all: 'Alle Empfänger',
			empty: 'Für diese Nachricht liegen keine Ereignisse vor.',
			unavailable: 'Die Nachverfolgung ist nicht verfügbar. Bitte prüfen Sie die Nachricht und versuchen Sie es erneut.',
			recipients: n => `${formatNumber(n)} Empfänger`,
			events: n => n === 1 ? '1 Ereignis' : `${formatNumber(n)} Ereignisse`,
			labels: {
				receive: 'Empfangen', submit: 'Übermittelt', expand: 'Verteilergruppe aufgelöst',
				redirect: 'Umgeleitet', retry: 'Zustellung erneut versucht', deliver: 'Zugestellt', fail: 'Zustellung fehlgeschlagen'
			}
		}
	};

	const tones = {
		receive: 'info', submit: 'info', expand: 'info', redirect: 'info',
		retry: 'warning', deliver: 'success', fail: 'danger'
	} as const;
</script>

<script lang="ts">
	import { Badge, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { validateMessageTracking, type MessageTrackingEvent } from './messageTracking';

	let { tenantId, messageId, events }: {
		tenantId: string;
		messageId: string;
		events: readonly MessageTrackingEvent[] | null;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const display = $derived({
		lang: $locale,
		time: new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23', timeZone: 'UTC'
		})
	});

	const timelines = $derived(validateMessageTracking(tenantId, messageId, events));
	const groups = $derived(timelines ?? []);
	const options = $derived([{ value: '', label: copy.all }, ...groups.map(group => group.recipient)]);

	// A selection belongs to one continuous tenant/message scope, even for shared addresses.
	let selection = $state('');
	let lastScope = '';
	$effect.pre(() => {
		const key = JSON.stringify([tenantId, messageId]);
		if (key !== lastScope) {
			lastScope = key;
			selection = '';
		}
	});
	const selected = $derived(selection
		? groups.find(group => group.recipient === selection)
		: undefined);
	const visible = $derived(selected ? [selected] : groups);
	const count = $derived(visible.reduce((sum, group) => sum + group.events.length, 0));
	const latest = $derived(visible.length === 1 ? visible[0].events.at(-1) : undefined);
	const summary = $derived([
		selected?.recipient ?? copy.recipients(visible.length),
		copy.events(count),
		latest && copy.labels[latest.kind]
	].filter(Boolean).join(' · '));
</script>

<section lang={display.lang} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{copy.title}</h2>
		{#if groups.length > 1}
			<div class="filter">
				<Select label={copy.recipient} {options} value={selected?.recipient ?? ''}
					onchange={event => { selection = event.currentTarget.value; }} />
			</div>
		{/if}
	</header>

	<p role="status" aria-live="polite" aria-atomic="true">
		{#if !timelines}
			{copy.unavailable}
		{:else if !count}
			{copy.empty}
		{:else}
			<bdi>{summary}</bdi>
		{/if}
	</p>

	{#each visible as group (group.recipient)}
		{@const last = group.events[group.events.length - 1]}
		<div class="timeline">
			<div class="summary">
				<h3><bdi>{group.recipient}</bdi></h3>
				<Badge dot variant={tones[last.kind]} label={copy.labels[last.kind]} />
			</div>
			<ol aria-label={group.recipient}>
				{#each group.events as entry (entry)}
					<li>
						<span>{copy.labels[entry.kind]}</span>
						<time datetime={entry.timestamp}>{display.time.format(entry.time)} UTC</time>
					</li>
				{/each}
			</ol>
		</div>
	{/each}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		color: var(--text-primary);
		background: var(--surface-card);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .summary, li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, h3, p, ol { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	.filter {
		min-width: 0;
		max-width: 100%;
	}
	p, time { color: var(--text-secondary); }
	.timeline {
		border-block-start: var(--space-0-5) solid var(--border-subtle);
		padding-block-start: var(--space-3);
	}
	ol {
		list-style: none;
		padding: 0;
		margin-block-start: var(--space-2);
	}
	li {
		position: relative;
		min-height: var(--row-height);
		padding: var(--space-1) 0 var(--space-1) var(--space-5);
	}
	li::before, li::after {
		content: '';
		position: absolute;
		background: var(--border-default);
	}
	li::before {
		inset-inline-start: calc((var(--space-2) - var(--space-0-5)) / 2);
		inset-block: 0;
		width: var(--space-0-5);
	}
	li:first-child::before { inset-block-start: 50%; }
	li:last-child::before { inset-block-end: 50%; }
	li::after {
		inset-inline-start: 0;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--border-strong);
	}
	li:last-child::after { background: var(--accent); }
	time { font-variant-numeric: tabular-nums; }
</style>
