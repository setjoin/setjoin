<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Display-only policy and counts. Supply a resource label, never event data. */
	export interface ResourceBookingLimits {
		readonly resourceName: string;
		readonly horizonDays: number;
		readonly maxDurationMinutes: number;
		readonly setupMinutes: number;
		readonly teardownMinutes: number;
		readonly refusedOverrides: number;
	}

	export interface CalResourceBookReport {
		readonly resources: readonly ResourceBookingLimits[];
	}

	const fields = ['resourceName', 'horizonDays', 'maxDurationMinutes', 'setupMinutes',
		'teardownMinutes', 'refusedOverrides'] as const;

	function inRange(n: number, min: number, max: number) {
		return Number.isSafeInteger(n) && n >= min && n <= max;
	}

	function formatNumber(formatter: Intl.NumberFormat, n: number) {
		return formatter.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	function snapshot(report: CalResourceBookReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report) || !Object.hasOwn(report, 'resources')) return null;
		const { resources } = report;
		if (!Array.isArray(resources) || resources.length > 256) return null;

		const rows: ResourceBookingLimits[] = [];
		for (let i = 0; i < resources.length; i++) {
			if (!Object.hasOwn(resources, i)) return null;
			const row: ResourceBookingLimits = resources[i];
			if (!row || typeof row !== 'object' || Array.isArray(row) || !fields.every(key => Object.hasOwn(row, key))) return null;

			const { resourceName, horizonDays, maxDurationMinutes, setupMinutes, teardownMinutes, refusedOverrides } = row;
			// Match the calendar resource_auto_accept and room_equipment_buffer policy bounds.
			if (typeof resourceName !== 'string' || resourceName.length > 512 ||
				!inRange(horizonDays, 0, 1080) || !inRange(maxDurationMinutes, 1, 2_147_483_647) ||
				!inRange(setupMinutes, 0, 1440) || !inRange(teardownMinutes, 0, 1440) ||
				!inRange(refusedOverrides, 0, Number.MAX_SAFE_INTEGER)) return null;

			const name = resourceName.replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\u2028\u2029]/gu, '').trim();
			if (!name || /[@＠]/u.test(name)) return null;
			rows.push({ resourceName: name, horizonDays, maxDurationMinutes, setupMinutes, teardownMinutes, refusedOverrides });
		}
		return rows;
	}

	const en = {
		title: 'Room and resource booking limits',
		horizon: 'Maximum advance booking', duration: 'Maximum duration',
		gap: 'Minimum gap between bookings', setup: 'Setup', teardown: 'Cleanup',
		refused: 'Denied requests to override booking limits',
		unavailable: 'Booking limits are unavailable.', empty: 'No resources to display.',
		guidance: 'Please allow time for cleanup and setup between bookings.',
		noGap: 'No gap is required between bookings.',
		refresh: 'Refresh limits', pending: 'Refreshing booking limits…', failed: 'Refresh failed. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: '会议室和资源预订限制',
			horizon: '最长可提前预订时间', duration: '最长预订时长',
			gap: '两次预订之间的最短间隔', setup: '布置', teardown: '清理',
			refused: '被拒绝的例外预订申请数',
			unavailable: '暂时无法获取预订限制。', empty: '暂无可显示的资源。',
			guidance: '请您在两次预订之间预留清理和布置时间。',
			noGap: '两次预订之间无需预留间隔。',
			refresh: '刷新预订限制', pending: '正在刷新预订限制…', failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Buchungsgrenzen für Räume und Ressourcen',
			horizon: 'Maximale Vorbuchungsfrist', duration: 'Maximale Buchungsdauer',
			gap: 'Mindestabstand zwischen Buchungen', setup: 'Aufbau', teardown: 'Abbau',
			refused: 'Abgelehnte Ausnahmeanträge',
			unavailable: 'Die Buchungsgrenzen sind nicht verfügbar.', empty: 'Keine Ressourcen anzuzeigen.',
			guidance: 'Bitte planen Sie zwischen Buchungen Zeit für Abbau und Aufbau ein.',
			noGap: 'Zwischen Buchungen ist kein Abstand erforderlich.',
			refresh: 'Buchungsgrenzen aktualisieren', pending: 'Buchungsgrenzen werden aktualisiert…',
			failed: 'Aktualisierung fehlgeschlagen. Bitte versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		report: CalResourceBookReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const currentReport = $derived(report);
	const refreshHandler = $derived(onRefresh);
	const rows = $derived(snapshot(currentReport));
	const format = $derived.by(() => {
		void $locale;
		const language = localeCode();
		const days = new Intl.NumberFormat(language, { style: 'unit', unit: 'day', unitDisplay: 'long' });
		const minutes = new Intl.NumberFormat(language, { style: 'unit', unit: 'minute' });
		const count = new Intl.NumberFormat(language);
		return {
			days: (n: number) => formatNumber(days, n),
			minutes: (n: number) => formatNumber(minutes, n),
			count: (n: number) => formatNumber(count, n)
		};
	});

	// Each report and callback pair owns its feedback, including late completions.
	const action = $derived.by(() => {
		if (!rows || typeof refreshHandler !== 'function') return null;
		const feedback = $state({ pending: false, failed: false });
		return { handler: refreshHandler, feedback };
	});
	const pending = $derived(action?.feedback.pending ?? false);
	const status = $derived.by(() => {
		if (!rows) return text.unavailable;
		if (pending) return text.pending;
		if (action?.feedback.failed) return text.failed;
		if (!rows.length) return text.empty;
		return rows.some(row => row.setupMinutes || row.teardownMinutes) ? text.guidance : text.noGap;
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		const active = document.activeElement;
		if (!action && active instanceof HTMLButtonElement && header?.contains(active)) heading.focus();
	});

	async function refresh() {
		if (!action || action.feedback.pending) return;
		const { handler, feedback } = action;
		feedback.pending = true;
		feedback.failed = false;
		try {
			await handler();
		} catch {
			feedback.failed = true;
		} finally {
			feedback.pending = false;
		}
	}
</script>

<section class="resource-book" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">
			<Icon name="CalendarClock" size={16} strokeWidth={1.75} aria-hidden="true" />
			{text.title}
		</h2>
		{#if action}
			<Button variant="secondary" aria-describedby="{uid}-status" aria-disabled={pending}
				aria-busy={pending} onclick={() => void refresh()}>
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:booking-warning={!rows || action?.feedback.failed}>{status}</p>
	{#if rows?.length}
		<ul>
			{#each rows as row, index (row)}
				<li>
					<h3 id="{uid}-resource-{index}"><bdi dir="auto">{row.resourceName}</bdi></h3>
					<dl aria-labelledby="{uid}-resource-{index}">
						<div>
							<dt>{text.horizon}</dt>
							<dd><bdi dir="auto">{format.days(row.horizonDays)}</bdi></dd>
						</div>
						<div>
							<dt>{text.duration}</dt>
							<dd><bdi dir="auto">{format.minutes(row.maxDurationMinutes)}</bdi></dd>
						</div>
						<div>
							<dt>{text.gap}</dt>
							<dd>
								<bdi dir="auto">{format.minutes(row.teardownMinutes + row.setupMinutes)}</bdi>
								<span>{text.teardown} <bdi dir="auto">{format.minutes(row.teardownMinutes)}</bdi>
									· {text.setup} <bdi dir="auto">{format.minutes(row.setupMinutes)}</bdi></span>
							</dd>
						</div>
						<div>
							<dt>{text.refused}</dt>
							<dd class:booking-refused={row.refusedOverrides > 0}><bdi dir="auto">{format.count(row.refusedOverrides)}</bdi></dd>
						</div>
					</dl>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	.resource-book {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, p, ul, dl, dd { margin: 0; }
	h2, h3, dd { font-weight: var(--weight-semibold); }
	h2 { font-size: var(--text-lg); min-width: 0; }
	h2 :global(svg) { vertical-align: middle; margin-inline-end: var(--space-1); }
	h3, dd { font-size: var(--text-md); }
	p, dt, dd span { color: var(--text-secondary); }
	p::before, .booking-refused::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.booking-warning::before, .booking-refused::before { background: var(--warning-solid); }
	ul { padding: 0; list-style: none; }
	li { padding-top: var(--space-3); border-top: 1px solid var(--border-default); }
	li + li { margin-top: var(--space-3); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 18ch), 1fr));
		gap: var(--space-3);
		margin-top: var(--space-2);
	}
	dd span { display: block; font-size: var(--text-sm); font-weight: var(--weight-regular); }
	.resource-book :global(button.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.resource-book :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.resource-book :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.resource-book :global(button.sj-btn) { border-color: var(--text-caption); }
		.resource-book :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: var(--text-primary);
		}
		.resource-book :global(button.sj-btn[aria-disabled='true']),
		.resource-book :global(button.sj-btn[aria-disabled='true']:hover),
		.resource-book :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .resource-book :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.resource-book, .resource-book :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.resource-book, p, dt, dd span { color: CanvasText; }
		li { border-color: CanvasText; }
		p::before, .booking-refused::before { border: 1px solid CanvasText; }
		.resource-book :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: Highlight;
		}
		.resource-book :global(button.sj-btn[aria-disabled='true']),
		.resource-book :global(button.sj-btn[aria-disabled='true']:hover),
		.resource-book :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .resource-book :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
