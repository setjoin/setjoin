<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	/** Deadlines are Unix milliseconds supplied by the parent. Only explicit activity renews them. */
	export type NotesSectionLock = {
		id: string;
		idleTtlSeconds: number;
	} & (
		| { locked: true; retryAtMs?: number | null; relockAtMs?: never }
		| { locked: false; relockAtMs: number; title: string; retryAtMs?: never }
	);

	type Command = (sectionId: string) => void | Promise<void>;

	// Limit the panel to one bounded snapshot. Time limits match section_password_lock.rs.
	function validSections(list: readonly NotesSectionLock[] | null, now: number): list is readonly NotesSectionLock[] {
		if (!Array.isArray(list) || list.length > 500) return false;
		const ids = new SvelteSet<string>();
		for (const section of list) {
			if (typeof section?.id !== 'string' || !/^[a-zA-Z0-9._:-]{1,128}$/.test(section.id)
				|| ids.has(section.id) || typeof section.locked !== 'boolean') return false;
			ids.add(section.id);
			const { idleTtlSeconds, retryAtMs, relockAtMs } = section;
			if (!Number.isSafeInteger(idleTtlSeconds) || idleTtlSeconds < 1 || idleTtlSeconds > 86_400) return false;
			if (section.locked) {
				if (relockAtMs != null || (retryAtMs != null && (!Number.isSafeInteger(retryAtMs)
					|| retryAtMs <= 0 || retryAtMs - now > 300_000))) return false;
			} else if (retryAtMs != null || !Number.isSafeInteger(relockAtMs)
				|| relockAtMs <= 0 || relockAtMs - now > idleTtlSeconds * 1000) return false;
		}
		return true;
	}

	function cleanTitle(value: string) {
		if (typeof value !== 'string' || value.length > 400 || [...value].length > 200) return '';
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
	}

	const en = {
		title: 'Password-protected sections', unavailable: 'Section lock status is unavailable.',
		empty: 'No password-protected sections.', section: 'Section', locked: 'Locked', open: 'Unlocked',
		lock: 'Lock now', unlock: 'Unlock', idle: 'Idle timeout', remaining: 'Locks in', retry: 'Try again in',
		busy: 'Request in progress…', failed: 'Could not confirm the request. Check the lock status and try again.',
		hour: 'h', minute: 'min', second: 's'
	};
	const copy = {
		en,
		zh: {
			title: '受密码保护的分区', unavailable: '无法获取分区锁定状态。',
			empty: '没有受密码保护的分区。', section: '分区', locked: '已锁定', open: '已解锁',
			lock: '立即锁定', unlock: '解锁', idle: '空闲锁定时限', remaining: '距离自动锁定', retry: '距离下次尝试',
			busy: '正在处理请求…', failed: '无法确认请求结果。请您检查锁定状态后重试。',
			hour: '小时', minute: '分钟', second: '秒'
		},
		de: {
			title: 'Passwortgeschützte Abschnitte', unavailable: 'Der Sperrstatus der Abschnitte ist nicht verfügbar.',
			empty: 'Keine passwortgeschützten Abschnitte.', section: 'Abschnitt', locked: 'Gesperrt', open: 'Entsperrt',
			lock: 'Jetzt sperren', unlock: 'Entsperren', idle: 'Sperre bei Inaktivität nach',
			remaining: 'Sperre in', retry: 'Nächster Versuch in', busy: 'Anfrage wird bearbeitet…',
			failed: 'Anfrage nicht bestätigt. Prüfen Sie den Sperrstatus und versuchen Sie es erneut.',
			hour: 'Std.', minute: 'Min.', second: 'Sek.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	// The parent owns the password prompt, verification, expiry enforcement and fresh metadata.
	let { sections, onUnlock, onLock }: {
		sections: readonly NotesSectionLock[] | null;
		onUnlock?: Command;
		onLock?: Command;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;
	let focusedId: string | undefined;
	const start = Date.now();
	const mark = performance.now();
	let now = $state(start);

	function duration(seconds: number) {
		const parts = [];
		if (seconds >= 3600) parts.push(Math.floor(seconds / 3600) + ' ' + text.hour);
		const minutes = Math.floor(seconds / 60) % 60;
		if (minutes) parts.push(minutes + ' ' + text.minute);
		if (seconds % 60) parts.push(seconds % 60 + ' ' + text.second);
		return parts.join(' ');
	}

	function makeRow(section: NotesSectionLock) {
		const row = $state({
			id: section.id,
			deadline: section.locked ? section.retryAtMs ?? 0 : section.relockAtMs,
			locked: section.locked,
			failedWhileLocked: null as boolean | null
		});
		return row;
	}
	type Row = ReturnType<typeof makeRow>;
	const rows = $derived(validSections(sections, Date.now()) ? sections.map(makeRow) : null);
	const pending = new SvelteMap<string, { locked: boolean }>();

	function refreshTime() {
		// Suspension can delay a tick, and turning the clock back must never revive a title.
		now = Math.max(now, Date.now(), start + Math.floor(performance.now() - mark));
	}

	$effect.pre(() => {
		const current = rows;
		const active = document.activeElement;
		if (active && panel?.contains(active) && active !== heading
			&& !current?.some(row => row.id === focusedId)) heading.focus();
		untrack(refreshTime);
	});

	// Retire attempts on both server transitions and local expiry, even if the ID stays.
	$effect.pre(() => {
		for (const [id, attempt] of pending) {
			const row = rows?.find(item => item.id === id);
			if (!row || isLocked(row) !== attempt.locked) pending.delete(id);
		}
	});

	function isLocked(row: Row) {
		return row.locked || row.deadline <= now;
	}

	// One timer for the panel. Wake at the earliest expiry even for fractional seconds.
	$effect(() => {
		let delay = Infinity;
		for (const row of rows ?? []) {
			if (row.deadline > now) delay = Math.min(delay, row.deadline - now, 1000);
		}
		if (!Number.isFinite(delay)) return;
		const timer = setTimeout(refreshTime, delay);
		return () => clearTimeout(timer);
	});

	async function request(row: Row, locked: boolean) {
		refreshTime();
		if (!rows?.includes(row) || pending.get(row.id)?.locked === locked
			|| (row.locked && row.deadline > now) || locked !== isLocked(row)) return;
		const command = locked ? onUnlock : onLock;
		if (typeof command !== 'function') return;
		const attempt = { locked };
		pending.set(row.id, attempt);
		row.failedWhileLocked = null;
		try {
			await command(row.id);
		} catch {
			const current = rows?.find(item => item.id === row.id);
			if (current && pending.get(row.id) === attempt && isLocked(current) === locked) {
				current.failedWhileLocked = locked;
			}
		} finally {
			if (pending.get(row.id) === attempt) pending.delete(row.id);
		}
	}
</script>

<svelte:window onpageshow={refreshTime} />
<svelte:document onvisibilitychange={refreshTime} />

<section bind:this={panel} aria-labelledby="{uid}-heading" lang={$locale}>
	<h2 bind:this={heading} id="{uid}-heading" tabindex="-1">{text.title}</h2>
	{#if !rows || !sections}
		<p role="status">{text.unavailable}</p>
	{:else if rows.length === 0}
		<p role="status">{text.empty}</p>
	{:else}
		<ul>
			{#each rows as row, i (row.id)}
				{@const section = sections[i]}
				{@const locked = isLocked(row)}
				{@const cooling = row.locked && row.deadline > now}
				{@const busy = pending.get(row.id)?.locked === locked}
				{@const label = !locked && !section.locked ? cleanTitle(section.title) : ''}
				{@const action = locked ? text.unlock : text.lock}
				{@const disabled = busy || cooling || typeof (locked ? onUnlock : onLock) !== 'function'}
				<li>
					<div class="details">
						<h3 id="{uid}-name-{i}"><bdi dir="auto">{label || text.section + ' ' + (i + 1)}</bdi></h3>
						<p class="status" class:locked role="status">
							{locked ? text.locked : text.open}
							{#if busy} · {text.busy}{/if}
						</p>
						<p id="{uid}-timing-{i}">
							{text.idle} {duration(section.idleTtlSeconds)}
							{#if row.deadline > now}
								<span role="timer"> · {cooling ? text.retry : text.remaining} {duration(Math.ceil((row.deadline - now) / 1000))}</span>
							{/if}
						</p>
						{#if row.failedWhileLocked === locked}<p role="alert">{text.failed}</p>{/if}
					</div>
					<Button variant="secondary" id="{uid}-action-{i}"
						aria-labelledby="{uid}-action-{i} {uid}-name-{i}" aria-describedby="{uid}-timing-{i}"
						aria-disabled={disabled} onfocus={() => { focusedId = row.id; }}
						onclick={disabled ? undefined : () => void request(row, locked)}>
						{action}
					</Button>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	section {
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-4);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); margin-bottom: var(--space-2); }
	h3 { font-size: var(--text-md); }
	ul { list-style: none; padding: 0; }
	li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	li:last-child { padding-bottom: 0; }
	.details { min-width: 0; display: grid; gap: var(--space-1); }
	p { font-size: var(--text-sm); color: var(--text-secondary); font-variant-numeric: tabular-nums; }
	.status { color: var(--text-primary); font-weight: var(--weight-medium); }
	.status::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: var(--success-solid);
	}
	.locked::before { background: var(--text-caption); }
	[role="alert"] { color: var(--danger-fg); }
	li :global(.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
	}
	li :global(.sj-btn[aria-disabled="true"]) {
		cursor: not-allowed;
		color: var(--text-caption);
		background: var(--surface-card);
	}

	@media (pointer: coarse), (max-width: 767px) {
		li :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, li :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, li, li :global(.sj-btn) { border-color: ButtonBorder; box-shadow: none; }
		.status::before { forced-color-adjust: none; background: CanvasText; }
		li :global(.sj-btn[aria-disabled="true"]) { color: GrayText; border-color: GrayText; }
		h2:focus-visible, li :global(.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
