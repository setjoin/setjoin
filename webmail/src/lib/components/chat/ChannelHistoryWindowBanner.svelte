<svelte:options runes={true} />

<script lang="ts">
	import { locale, localeCode } from '$lib/i18n';

	let {
		joinedAt, visibleFrom, hiddenPriorCount, ownerCount, memberCount, guestCount,
		canManageMembers = false, onManageMembers, revoked = false,
	}: {
		joinedAt: string;
		visibleFrom: string;
		hiddenPriorCount: number;
		ownerCount: number;
		memberCount: number;
		guestCount: number;
		canManageMembers?: boolean;
		onManageMembers?: () => void;
		revoked?: boolean;
	} = $props();

	const labels = {
		en: {
			title: 'Private channel history',
			reason: 'To protect members’ privacy, messages sent before you joined are hidden.',
			joined: 'You joined', visible: 'History visible from', hidden: 'Earlier messages hidden',
			owners: 'Owners', members: 'Members', guests: 'Guests', manage: 'Manage members',
			unavailable: 'Unavailable',
		},
		zh: {
			title: '私密频道历史记录',
			reason: '为保护成员隐私，你加入频道前发送的消息已隐藏。',
			joined: '加入时间', visible: '可见消息起始时间', hidden: '已隐藏的早期消息',
			owners: '所有者', members: '成员', guests: '访客', manage: '管理成员',
			unavailable: '暂无数据',
		},
		de: {
			title: 'Verlauf des privaten Kanals',
			reason: 'Zum Schutz der Privatsphäre der Mitglieder sind Nachrichten vor Ihrem Beitritt ausgeblendet.',
			joined: 'Ihr Beitritt', visible: 'Verlauf sichtbar ab', hidden: 'Ausgeblendete Nachrichten',
			owners: 'Inhaber', members: 'Mitglieder', guests: 'Gäste', manage: 'Mitglieder verwalten',
			unavailable: 'Nicht verfügbar',
		},
	};
	const copy = $derived({
		...labels[$locale],
		count: new Intl.NumberFormat(localeCode()),
		timestamp: new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'long', hourCycle: 'h23',
		}),
	});
	const headingId = $props.id();
	const showManage = $derived(!revoked && canManageMembers && typeof onManageMembers === 'function');
	let banner = $state<HTMLElement>();
	let manageButton = $state<HTMLButtonElement>();

	function manageMembers() {
		if (showManage) onManageMembers?.();
	}

	function handleKey(event: KeyboardEvent) {
		if (event.key !== 'Escape') return;
		event.preventDefault();
		event.stopPropagation();
		banner?.focus();
	}

	// Keep focus in the channel when the focused action loses its permission.
	$effect.pre(() => {
		if (!revoked && !showManage && manageButton === document.activeElement) banner?.focus();
	});
</script>

{#snippet timestamp(value: string)}
	{@const instant = Date.parse(value)}
	{#if Number.isFinite(instant)}
		<time datetime={value}>{copy.timestamp.format(instant)}</time>
	{:else}
		{copy.unavailable}
	{/if}
{/snippet}

{#if !revoked}
	<section bind:this={banner} aria-labelledby={headingId} tabindex="-1">
		<h2 id={headingId}>
			<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24"
				fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
				<rect x="4" y="10" width="16" height="11" rx="2" />
				<path d="M7 10V7a5 5 0 0 1 10 0v3M12 14v3" />
			</svg>
			{copy.title}
		</h2>
		<p>{copy.reason}</p>
		<div role="status" aria-live="polite" aria-atomic="true">
			<dl>
				<div><dt>{copy.joined}</dt><dd>{@render timestamp(joinedAt)}</dd></div>
				<div><dt>{copy.visible}</dt><dd>{@render timestamp(visibleFrom)}</dd></div>
				<div><dt>{copy.hidden}</dt><dd>{copy.count.format(hiddenPriorCount)}</dd></div>
			</dl>
		</div>
		<footer>
			<dl>
				<div><dt>{copy.owners}</dt><dd>{copy.count.format(ownerCount)}</dd></div>
				<div><dt>{copy.members}</dt><dd>{copy.count.format(memberCount)}</dd></div>
				<div><dt>{copy.guests}</dt><dd>{copy.count.format(guestCount)}</dd></div>
			</dl>
			{#if showManage}
				<button bind:this={manageButton} type="button" onclick={manageMembers} onkeydown={handleKey}>
					{copy.manage}
				</button>
			{/if}
		</footer>
	</section>
{/if}

<style>
	section {
		display: grid;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2, footer, dl, footer dl div {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	h2 { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	svg { color: var(--text-accent); flex: none; }
	p { color: var(--text-secondary); }
	dt { color: var(--text-caption); }
	dd { font-weight: var(--weight-medium); font-variant-numeric: tabular-nums; }
	dl, footer { flex-wrap: wrap; column-gap: var(--space-4); }
	footer {
		justify-content: space-between;
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-2);
	}
	footer dl div { gap: var(--space-1); }
	button {
		min-height: var(--control-height);
		padding: var(--space-1) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: transparent;
		color: var(--text-accent);
		font: inherit;
		font-weight: var(--weight-medium);
		cursor: pointer;
	}
	button:hover { background: var(--surface-hover); }
	button:active { background: var(--surface-selected); }
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (max-width: 767px), (pointer: coarse) {
		button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section, button { border-color: ButtonBorder; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
