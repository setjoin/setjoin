<svelte:options runes={true} />

<script lang="ts" module>
	import type { Breakout, BreakoutAssignee } from '$lib/meet/api';
	import { SvelteSet } from 'svelte/reactivity';

	/** One session per mount. The parent supplies authorized snapshots, including timer ticks. */
	export type BreakoutRoomsState = {
		readonly isHost: boolean;
		readonly rooms: readonly (Pick<Breakout, 'breakoutId' | 'idx' | 'title'> & {
			readonly assignees?: readonly BreakoutAssignee[];
		})[];
	} & (
		| { phase: 'Draft' | 'Open' | 'Closed'; remainingSeconds?: never }
		| { phase: 'Closing'; remainingSeconds: number }
	);

	// Match recording::breakout_room_plan before rendering keyed rows or enabling actions.
	const maxSeconds = 300;
	const maxBytes = 512;

	function validLabel(value: string): boolean {
		return typeof value === 'string' && value.length <= 512 && value.trim().length > 0;
	}

	function validate(snapshot: BreakoutRoomsState | null): BreakoutRoomsState | null {
		if (!snapshot || typeof snapshot.isHost !== 'boolean') return null;
		const { phase, remainingSeconds, rooms } = snapshot;
		if (phase === 'Closing') {
			if (!Number.isInteger(remainingSeconds) || remainingSeconds < 0 || remainingSeconds > maxSeconds) return null;
		} else if (!['Draft', 'Open', 'Closed'].includes(phase) || remainingSeconds !== undefined) {
			return null;
		}
		if (!Array.isArray(rooms) || rooms.length > 20 || (!rooms.length && phase !== 'Closed')) return null;
		const ids = new SvelteSet<number>();
		const slots = new SvelteSet<number>();
		const identities = new SvelteSet<string>();
		for (const room of rooms) {
			if (!room || !Number.isSafeInteger(room.breakoutId) || room.breakoutId <= 0 || ids.has(room.breakoutId)
				|| !Number.isInteger(room.idx) || room.idx < 1 || room.idx > 20 || slots.has(room.idx)
				|| (room.title !== null && !validLabel(room.title))) return null;
			ids.add(room.breakoutId);
			slots.add(room.idx);
			if (room.assignees === undefined) continue;
			if (!Array.isArray(room.assignees) || room.assignees.length > 100
				|| identities.size + room.assignees.length > 500) return null;
			for (const person of room.assignees) {
				if (!person || !validLabel(person.identity) || person.identity.trim() !== person.identity
					|| identities.has(person.identity) || !validLabel(person.displayName)) return null;
				identities.add(person.identity);
			}
		}
		return snapshot;
	}

	function validMessage(text: string): boolean {
		return text.length <= maxBytes && text.trim().length > 0
			&& !/[\p{Cc}\p{Cs}<>\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(text)
			&& new TextEncoder().encode(text).length <= maxBytes;
	}

	function countdown(seconds: number): string {
		const pad = (n: number) => String(n).padStart(2, '0');
		return pad(Math.floor(seconds / 60)) + ':' + pad(seconds % 60);
	}
</script>

<script lang="ts">
	import { Button, Input } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	type Action = () => void | Promise<void>;
	interface Props {
		state: BreakoutRoomsState | null;
		onOpen?: Action;
		onBroadcast?: (message: string) => void | Promise<void>;
		onRecall?: (seconds: number) => void | Promise<void>;
		/** Immediate close corresponds to recall with a zero delay while Open. */
		onClose?: Action;
	}

	let { state: snapshot, onOpen, onBroadcast, onRecall, onClose }: Props = $props();
	const id = $props.id();
	const copy = $derived({
		en: {
			Draft: 'Draft', Open: 'Open', Closing: 'Closing', Closed: 'Closed',
			unavailable: 'Breakout rooms unavailable', hostOnly: 'Only the host can manage rooms.',
			empty: 'No participants', remaining: 'Time until return to the main room',
			message: 'Message to all rooms', broadcast: 'Broadcast',
			invalid: 'Enter plain text without angle brackets or control characters, up to 512 bytes.',
			delay: 'Return delay in seconds', range: 'Enter a whole number from 0 to 300.',
			recall: 'Recall everyone', close: 'Close rooms now',
			failed: 'Could not complete the action. Try again.',
		},
		zh: {
			Draft: '草稿', Open: '已开启', Closing: '正在关闭', Closed: '已关闭',
			unavailable: '分组讨论室不可用', hostOnly: '只有主持人可以管理分组讨论室。',
			empty: '暂无参会者', remaining: '距离返回主会场还有',
			message: '发送给所有分组的消息', broadcast: '广播',
			invalid: '请输入不含尖括号或控制字符的纯文本，最多 512 字节。',
			delay: '返回倒计时（秒）', range: '请输入 0 到 300 之间的整数。',
			recall: '召回所有人', close: '立即关闭所有分组',
			failed: '操作失败，请重试。',
		},
		de: {
			Draft: 'Entwurf', Open: 'Geöffnet', Closing: 'Wird geschlossen', Closed: 'Geschlossen',
			unavailable: 'Gruppenräume nicht verfügbar', hostOnly: 'Nur der Host kann die Räume verwalten.',
			empty: 'Keine Teilnehmenden', remaining: 'Zeit bis zur Rückkehr in den Hauptraum',
			message: 'Nachricht an alle Räume', broadcast: 'An alle senden',
			invalid: 'Nur Klartext ohne spitze Klammern oder Steuerzeichen eingeben, maximal 512 Byte.',
			delay: 'Zeit bis zur Rückkehr in Sekunden', range: 'Eine ganze Zahl von 0 bis 300 eingeben.',
			recall: 'Alle zurückrufen', close: 'Räume sofort schließen',
			failed: 'Aktion fehlgeschlagen. Bitte erneut versuchen.',
		},
	}[$locale]);

	const session = $derived(validate(snapshot));
	const hostPhase = $derived(session?.isHost ? session.phase : null);
	let message = $state('');
	let delay = $state('30');
	let pending = $state<symbol | null>(null);
	let failed = $state(false);
	const canOpen = $derived(hostPhase === 'Draft' && !pending && typeof onOpen === 'function');
	const active = $derived(hostPhase === 'Open' && !pending);
	const canWrite = $derived(active && typeof onBroadcast === 'function');
	const canRecall = $derived(active && typeof onRecall === 'function');
	const canClose = $derived(active && typeof onClose === 'function');
	const messageValid = $derived(validMessage(message));
	const validDelay = $derived(/^\d{1,3}$/.test(delay) && Number(delay) <= maxSeconds);

	// Discard host drafts and detach outstanding replies on phase changes or loss of access.
	$effect.pre(() => {
		if (hostPhase !== 'Open') {
			message = '';
			delay = '30';
		}
		pending = null;
		failed = false;
	});

	function broadcast() {
		if (!canWrite || !messageValid || !onBroadcast) return;
		const send = onBroadcast;
		void run(() => send(message.trim()), true);
	}

	function recall() {
		if (!canRecall || !validDelay || !onRecall) return;
		const send = onRecall;
		void run(() => send(Number(delay)));
	}

	async function run(action: Action, clearMessage = false) {
		if (pending) return;
		const request = Symbol();
		pending = request;
		failed = false;
		try {
			await action();
			if (pending === request && clearMessage) message = '';
		} catch {
			if (pending === request) failed = true;
		} finally {
			if (pending === request) pending = null;
		}
	}
</script>

<section aria-labelledby={id}>
	<header>
		<h2 id={id}>{t('meet.breakouts.title')}</h2>
		<span role="status" class:live={session?.phase === 'Open'} class:closing={session?.phase === 'Closing'}>
			{session ? copy[session.phase] : copy.unavailable}
		</span>
	</header>
	{#if session}
		{#if session.phase === 'Closing'}
			<div class="countdown">
				<span id="{id}-remaining">{copy.remaining}</span>
				<strong role="timer" aria-labelledby="{id}-remaining">{countdown(session.remainingSeconds)}</strong>
			</div>
		{/if}
		{#if !session.isHost}<p>{copy.hostOnly}</p>{/if}
		<div class="controls" aria-busy={pending !== null}>
			<Button variant={canOpen ? 'primary' : 'secondary'} disabled={!canOpen}
				onclick={() => { if (canOpen && onOpen) void run(onOpen); }}>
				{t('meet.breakouts.open')}
			</Button>
			<Button variant="secondary" disabled={!canClose} onclick={() => { if (canClose && onClose) void run(onClose); }}>
				{copy.close}
			</Button>
			{#if session.phase === 'Open'}
				<Input label={copy.message} bind:value={message} disabled={!canWrite} maxlength={maxBytes}
					error={message && !messageValid ? copy.invalid : undefined} />
			{/if}
			<Button variant="secondary" disabled={!canWrite || !messageValid} onclick={broadcast}>
				{copy.broadcast}
			</Button>
			{#if session.phase === 'Open'}
				<Input label={copy.delay} type="number" min={0} max={maxSeconds} step={1} bind:value={delay}
					disabled={!canRecall} error={!validDelay ? copy.range : undefined} />
			{/if}
			<Button variant="secondary" disabled={!canRecall || !validDelay} onclick={recall}>
				{copy.recall}
			</Button>
		</div>
		{#if failed}<p role="alert">{copy.failed}</p>{/if}
		{#if session.rooms.length}
			<ul aria-labelledby={id}>
				{#each session.rooms as room (room.breakoutId)}
					<li>
						<h3><bdi>{room.title ?? t('meet.breakouts.defaultName', { n: room.idx })}</bdi></h3>
						{#if session.isHost && session.phase !== 'Closed' && room.assignees}
							<div class="people">
								{#each room.assignees as person, index (person.identity)}
									{#if index > 0}{$locale === 'zh' ? '、' : ', '}{/if}<bdi>{person.displayName}</bdi>
								{:else}
									{copy.empty}
								{/each}
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .countdown, .controls {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		justify-content: space-between;
	}
	h2, h3, p, ul { margin: 0; }
	h2, h3 { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	h2, strong { font-size: var(--text-lg); }
	strong { font-variant-numeric: tabular-nums; }
	[role='status']::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-1);
		background: currentcolor;
		vertical-align: middle;
	}
	.live { color: var(--success-fg); }
	.closing { color: var(--warning-fg); }
	[role='alert'] { color: var(--danger-fg); }
	ul { padding: 0; list-style: none; }
	li {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-subtle);
	}
	.people { color: var(--text-secondary); }
	.controls :global(.sj-field) { flex-basis: 100%; min-width: 0; }
	.controls :global(button) {
		flex: 1 1 auto;
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
	}
	.controls :global(:is(button, input):focus-visible) { box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		.controls :global(button), .controls :global(input) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.controls :global(input:enabled:not([aria-invalid='true'], :focus-visible)),
		.controls :global(button:enabled:not(.sj-btn--primary, :focus-visible)) {
			border-color: var(--text-caption);
		}
	}

	@media (forced-colors: active) {
		section { border: 1px solid ButtonBorder; }
		[role='status']::before { border: 1px solid CanvasText; }
		li { border-color: CanvasText; }
		.controls :global(:is(button, input):disabled) { color: GrayText; border-color: GrayText; }
		.controls :global(:is(button, input):focus-visible) {
			box-shadow: none;
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
