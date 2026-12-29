<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const descriptions = { BusyOnly: 'busy', Limited: 'limited', Full: 'full', Private: 'private' } as const;
	export type FreeBusyLevel = keyof typeof descriptions;
	const levels = Object.keys(descriptions) as FreeBusyLevel[];

	/** Display snapshot only. Private describes event redaction, never a grant. */
	export interface CalendarFreeBusyPolicy {
		readonly calendarName?: string;
		readonly level: FreeBusyLevel;
		readonly allowedDomains: readonly string[];
		readonly blockedDomains: readonly string[];
	}

	type Action = () => void | Promise<void>;

	function domains(values: readonly string[]) {
		const names = new SvelteSet<string>();
		for (const value of values) {
			// Never repair a malformed rule into a different, apparently trusted domain.
			if (typeof value !== 'string' || value.length > 254 || /[^a-zA-Z0-9.-]/.test(value)) return null;
			const name = value.replace(/\.$/, '').toLowerCase();
			if (name.length > 253 || !name.includes('.') || /^[0-9.]+$/.test(name)) return null;
			if (!name.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) return null;
			names.add(name);
		}
		return names;
	}

	function snapshot(policy: CalendarFreeBusyPolicy | null) {
		if (!policy || !levels.includes(policy.level)) return null;
		const { calendarName = '', allowedDomains, blockedDomains } = policy;
		if (typeof calendarName !== 'string' || calendarName.length > 512
			|| !Array.isArray(allowedDomains) || !Array.isArray(blockedDomains)
			|| allowedDomains.length + blockedDomains.length > 256) return null;

		const allowed = domains(allowedDomains);
		const blocked = domains(blockedDomains);
		if (!allowed || !blocked) return null;
		return {
			level: policy.level,
			name: calendarName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim(),
			allowed: [...allowed].filter(name => !blocked.has(name)),
			blocked: [...blocked]
		};
	}

	const en = {
		title: 'Free/busy sharing',
		unavailable: 'Your calendar sharing policy is unavailable.',
		limit: 'The highest sharing level for external viewers is “Limited details”. Each subdomain needs its own entry.',
		current: 'Current',
		BusyOnly: 'Busy only',
		busy: 'Others see only when you are busy.',
		Limited: 'Limited details',
		limited: 'Event titles and locations are also visible.',
		Full: 'Full details',
		full: 'Delegates with full access can also see attendees and notes.',
		Private: 'Private events',
		private: 'External viewers see only busy times. Delegates need full access and permission to read private events.',
		allowed: 'Allowed domains',
		blocked: 'Blocked domains',
		noneAllowed: 'No domains are allowed. External sharing is off.',
		noneBlocked: 'No domains are explicitly blocked.',
		edit: 'Edit sharing policy',
		retry: 'Try again',
		failed: 'The request failed. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: '忙闲信息共享',
			unavailable: '暂时无法获取您的日历共享策略。',
			limit: '您最多可以向允许的域名共享有限详情。子域名需要单独列出。',
			current: '当前设置',
			BusyOnly: '仅显示忙碌时段',
			busy: '其他人只能看到您的忙碌时段。',
			Limited: '有限详情',
			limited: '其他人还可以看到日程标题和地点。',
			Full: '完整详情',
			full: '拥有完整访问权限的代理人还可以看到参与者和备注。',
			Private: '私人日程',
			private: '外部用户只能看到忙碌时段。代理人需要同时拥有完整访问权限和私人日程读取权限。',
			allowed: '允许的域名',
			blocked: '阻止的域名',
			noneAllowed: '未允许任何域名，已关闭外部共享。',
			noneBlocked: '未明确阻止任何域名。',
			edit: '编辑共享策略',
			retry: '重试',
			failed: '请求失败，请重试。'
		},
		de: {
			title: 'Freigabe von Frei/Gebucht-Zeiten',
			unavailable: 'Die Freigaberichtlinie für Ihren Kalender ist nicht verfügbar.',
			limit: 'Sie können für die zugelassenen Domains höchstens eingeschränkte Details freigeben. Subdomains benötigen jeweils einen eigenen Eintrag.',
			current: 'Aktuell',
			BusyOnly: 'Nur Belegtzeiten',
			busy: 'Andere sehen nur, wann Sie beschäftigt sind.',
			Limited: 'Eingeschränkte Details',
			limited: 'Auch Titel und Ort der Termine sind sichtbar.',
			Full: 'Alle Details',
			full: 'Stellvertretungen mit Vollzugriff sehen auch Teilnehmende und Notizen.',
			Private: 'Private Termine',
			private: 'Externe sehen nur Belegtzeiten. Stellvertretungen benötigen Vollzugriff und eine Leseberechtigung für private Termine.',
			allowed: 'Zugelassene Domains',
			blocked: 'Gesperrte Domains',
			noneAllowed: 'Keine Domains zugelassen. Die externe Freigabe ist deaktiviert.',
			noneBlocked: 'Keine Domains ausdrücklich gesperrt.',
			edit: 'Freigaberichtlinie bearbeiten',
			retry: 'Erneut versuchen',
			failed: 'Die Anfrage ist fehlgeschlagen. Bitte versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { policy, onEdit, onRetry }: {
		policy: CalendarFreeBusyPolicy | null;
		/** The parent owns editing, authorization and refreshed snapshots. */
		onEdit?: Action;
		onRetry?: Action;
	} = $props();

	const text = $derived(copy[$locale]);
	const currentPolicy = $derived(policy);
	const editHandler = $derived(onEdit);
	const retryHandler = $derived(onRetry);
	const view = $derived(snapshot(currentPolicy));
	// Keep feedback with its snapshot so late results cannot affect a replacement.
	const action = $derived.by(() => {
		const handler = view ? editHandler : retryHandler;
		if (typeof handler !== 'function') return null;
		const status = $state({ pending: false, failed: false });
		return { handler, status };
	});
	let panel: HTMLElement;

	$effect.pre(() => {
		const kind = action && (view ? 'edit' : 'retry');
		const focused = document.activeElement;
		if (focused instanceof HTMLButtonElement && panel?.contains(focused)
			&& focused.dataset.action !== kind) panel.focus();
	});

	async function request() {
		if (!action || action.status.pending) return;
		const { handler, status } = action;
		status.pending = true;
		status.failed = false;
		try {
			await handler();
		} catch {
			status.failed = true;
		} finally {
			status.pending = false;
		}
	}
</script>

<section aria-label={text.title} lang={$locale} bind:this={panel} tabindex="-1">
	<Card title={text.title}>
		<div class="body">
			{#if view}
				{#if view.name}<h3><bdi dir="auto">{view.name}</bdi></h3>{/if}
				<p>{text.limit}</p>
				<dl>
					{#each levels as level (level)}
						<div class:current={level === view.level}>
							<dt>
								{text[level]}
								{#if level === view.level}<span>{text.current}</span>{/if}
							</dt>
							<dd>{text[descriptions[level]]}</dd>
						</div>
					{/each}
				</dl>
				{#each ['allowed', 'blocked'] as group (group)}
					{@const allowed = group === 'allowed'}
					{@const names = allowed ? view.allowed : view.blocked}
					{@const title = allowed ? text.allowed : text.blocked}
					<div>
						<h3>{title}</h3>
						{#if names.length}
							<ul aria-label={title} class:allowed>
								{#each names as name (name)}
									<li><bdi dir="auto">{name}</bdi></li>
								{/each}
							</ul>
						{:else}
							<p>{allowed ? text.noneAllowed : text.noneBlocked}</p>
						{/if}
					</div>
				{/each}
			{:else}
				<p role="status">{text.unavailable}</p>
			{/if}
			{#if action}
				<Button variant="secondary" data-action={view ? 'edit' : 'retry'}
					aria-disabled={action.status.pending} aria-busy={action.status.pending} onclick={() => void request()}>
					{view ? text.edit : text.retry}
				</Button>
				{#if action.status.failed}<p role="alert">{text.failed}</p>{/if}
			{/if}
		</div>
	</Card>
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.body, dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	dl, dd, p, h3, ul { margin: 0; }
	p, dd { color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
	h3, dt {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
	}
	dl {
		gap: var(--space-1);
		padding-block: var(--space-2);
		border-block: 1px solid var(--border-default);
	}
	dl > div {
		padding: var(--space-2);
		border-inline-start: var(--space-1) solid transparent;
	}
	.current {
		background: var(--surface-selected);
		border-color: var(--accent);
	}
	dt, ul {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dt span { color: var(--accent-fg-on-subtle); }
	ul {
		list-style: none;
		padding: 0;
		margin-top: var(--space-1);
	}
	li {
		min-width: 0;
		padding: var(--space-1) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-full);
		background: var(--danger-bg);
	}
	.allowed li { background: var(--success-bg); }
	.body :global(button) {
		justify-self: start;
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
	}
	.body :global(button[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.body :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.body :global(button[aria-disabled='true'][aria-busy='true']) {
			color: var(--text-secondary);
			background: var(--surface-disabled);
			border-color: var(--border-disabled);
		}
		section:focus-visible, .body :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		dl, li, .body :global(button) { border-color: ButtonBorder; box-shadow: none; }
		.current { border-color: Highlight; }
		dt span, p, dd, li, [role="alert"] { color: CanvasText; }
		.body :global(button[aria-disabled='true']) { color: GrayText; border-color: GrayText; }
		section:focus-visible, .body :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
