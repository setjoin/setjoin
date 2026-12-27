<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'attendeeCapDenials', 'valarmCapDenials', 'rruleCapDenials',
		'malformedLineFoldBlocks', 'malformedCrlfBlocks',
		'organizerSpoofRejections', 'unsafeAttachUriRefusals'
	] as const;

	/** Authorized counts by reason. Multiple checks can apply to the same invitation. */
	export type CalendarInviteIcsReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: CalendarInviteIcsReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// An earlier getter may remove a later field. Never enumerate invitation data.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Blocked iCalendar invitations (text/calendar)',
		attendeeCapDenials: { label: 'Too many attendees', warning: 'Attendee limit exceeded.' },
		valarmCapDenials: { label: 'Too many alarms (VALARM)', warning: 'VALARM limit exceeded.' },
		rruleCapDenials: { label: 'Recurrence limit exceeded (RRULE)', warning: 'RRULE limit exceeded.' },
		malformedLineFoldBlocks: { label: 'Malformed line folding', warning: 'Invalid line folding blocked.' },
		malformedCrlfBlocks: { label: 'Malformed line endings (CRLF)', warning: 'Invalid CRLF endings blocked.' },
		organizerSpoofRejections: { label: 'Organizer spoofing', warning: 'Organizer spoofing rejected.' },
		unsafeAttachUriRefusals: { label: 'Unsafe attachment URIs (ATTACH)', warning: 'Unsafe ATTACH URIs refused.' },
		quiet: 'No blocked invitations reported.',
		unavailable: 'The invitation report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};

	const messages = {
		en,
		zh: {
			title: '已拦截的 iCalendar 邀请（text/calendar）',
			attendeeCapDenials: { label: '参会人数超限', warning: '参会人数超出上限。' },
			valarmCapDenials: { label: '提醒数量超限（VALARM）', warning: '提醒（VALARM）超出上限。' },
			rruleCapDenials: { label: '重复规则超限（RRULE）', warning: '重复规则（RRULE）超出上限。' },
			malformedLineFoldBlocks: { label: '折行格式错误', warning: '已拦截折行格式错误的邀请。' },
			malformedCrlfBlocks: { label: '换行符（CRLF）错误', warning: '已拦截换行符（CRLF）错误的邀请。' },
			organizerSpoofRejections: { label: '冒用组织者身份', warning: '已拒绝冒用组织者身份的邀请。' },
			unsafeAttachUriRefusals: { label: '不安全的附件 URI（ATTACH）', warning: '已拒绝不安全的 ATTACH URI。' },
			quiet: '暂无邀请被拦截的记录。',
			unavailable: '暂时无法获取邀请报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Blockierte iCalendar-Einladungen (text/calendar)',
			attendeeCapDenials: { label: 'Zu viele Teilnehmer', warning: 'Teilnehmerlimit überschritten.' },
			valarmCapDenials: { label: 'Zu viele Erinnerungen (VALARM)', warning: 'VALARM-Limit überschritten.' },
			rruleCapDenials: { label: 'Wiederholungslimit überschritten (RRULE)', warning: 'RRULE-Limit überschritten.' },
			malformedLineFoldBlocks: { label: 'Fehlerhafte Zeilenfaltung', warning: 'Fehlerhafte Zeilenfaltung blockiert.' },
			malformedCrlfBlocks: { label: 'Ungültige Zeilenenden (CRLF)', warning: 'Ungültige CRLF-Zeilenenden blockiert.' },
			organizerSpoofRejections: { label: 'Gefälschte Organisatorangaben', warning: 'Gefälschte Organisatorangaben abgelehnt.' },
			unsafeAttachUriRefusals: { label: 'Unsichere Anhangs-URIs (ATTACH)', warning: 'Unsichere ATTACH-URIs abgelehnt.' },
			quiet: 'Keine blockierten Einladungen gemeldet.',
			unavailable: 'Der Einladungsbericht ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Pass null to withdraw counts and refresh. */
		report: CalendarInviteIcsReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const findings = $derived(rows?.filter(row => row.count > 0).map(row => copy[row.key].warning) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			const { run } = current;
			await run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="calendar-invite-ics" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!rows || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.calendar-invite-ics {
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
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.calendar-invite-ics :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.calendar-invite-ics :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.calendar-invite-ics :global(button.sj-btn) { border-color: var(--text-caption); }
		.calendar-invite-ics :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']),
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']:hover),
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .calendar-invite-ics :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.calendar-invite-ics, .calendar-invite-ics :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.calendar-invite-ics, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.calendar-invite-ics :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']),
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']:hover),
		.calendar-invite-ics :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .calendar-invite-ics :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
