<svelte:options runes={true} />

<script lang="ts" module>
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';
	import type { Breakout } from '$lib/meet/api';

	/** The parent supplies authorized ticks and a fresh ID for each committed room set. */
	export type BreakoutTimerSession = {
		readonly sessionId: string;
		readonly isHost: boolean;
		readonly rooms: readonly Pick<Breakout, 'breakoutId' | 'idx' | 'title'>[];
	} & (
		| { phase: 'Ready' | 'Returned'; remainingSeconds?: never }
		| { phase: 'Running' | 'Grace'; remainingSeconds: number }
	);

	// Meet's breakout_timer_guard owns time, transitions and command authorization.
	const maxDuration = 4 * 60 * 60;
	const maxGrace = 300;
	const maxBytes = 1024;
	const maxChars = 512;
	const unsafeText = /[\p{Cc}\p{Cs}\p{Bidi_Control}\u200b\u2028-\u2029\u206a-\u206f\ufeff]/gu;

	function clean(text: string): string {
		return text.replace(unsafeText, '').trim();
	}

	function validate(value: BreakoutTimerSession | null): BreakoutTimerSession | null {
		if (!value || typeof value.isHost !== 'boolean') return null;
		const { sessionId, rooms, phase, remainingSeconds } = value;
		if (typeof sessionId !== 'string' || !sessionId || sessionId.length > 128 || clean(sessionId) !== sessionId) return null;
		if (phase === 'Running' || phase === 'Grace') {
			const max = phase === 'Running' ? maxDuration : maxGrace;
			if (!Number.isInteger(remainingSeconds) || remainingSeconds < 1 || remainingSeconds > max) return null;
		} else if ((phase !== 'Ready' && phase !== 'Returned') || remainingSeconds !== undefined) return null;

		if (!Array.isArray(rooms) || rooms.length > 20 || (!rooms.length && phase !== 'Returned')) return null;
		const ids = new SvelteSet<number>();
		const slots = new SvelteSet<number>();
		for (const room of rooms) {
			if (!room || !Number.isSafeInteger(room.breakoutId) || room.breakoutId < 1 || ids.has(room.breakoutId)
				|| !Number.isInteger(room.idx) || room.idx < 1 || room.idx > 20 || slots.has(room.idx)
				|| (room.title !== null && (typeof room.title !== 'string' || room.title.length > 512 || !clean(room.title)))) return null;
			ids.add(room.breakoutId);
			slots.add(room.idx);
		}
		return value;
	}

	function countdown(seconds: number): string {
		const pad = (n: number) => String(n).padStart(2, '0');
		const hours = Math.floor(seconds / 3600);
		return (hours ? pad(hours) + ':' : '') + pad(Math.floor(seconds / 60) % 60) + ':' + pad(seconds % 60);
	}

	const en = {
		Ready: 'Ready to start', Running: 'Time remaining', Grace: 'Time until return to the main room',
		Returned: 'Timer ended', unavailable: 'Breakout timer unavailable', waiting: 'Waiting for an update',
		hostOnly: 'Only the host can manage the timer and send messages.',
		duration: 'Duration in seconds', grace: 'Grace period in seconds', start: 'Start timer',
		durationRange: 'Enter a whole number from 1 to 14400.', graceRange: 'Enter a whole number from 0 to 300.',
		message: 'Message to all rooms', broadcast: 'Broadcast', sent: 'Message sent',
		hint: 'Up to 512 characters and 1024 bytes. Use plain text without angle brackets or control characters.',
		invalid: 'Enter a plain text message without angle brackets or control characters.',
		tooLong: 'Shorten your message to 512 characters and 1024 bytes or fewer.',
		close: 'Close all rooms', question: 'Close all breakout rooms?',
		consequence: 'If you close all rooms, everyone will return to the main room after the grace period.',
		busy: 'Sending request…', failed: 'The request failed. Please try again.',
	};
	const copy = {
		en,
		zh: {
			Ready: '计时器已就绪', Running: '剩余时间', Grace: '距离返回主会场还有',
			Returned: '计时已结束', unavailable: '分组计时器不可用', waiting: '正在等待更新',
			hostOnly: '只有主持人可以管理计时器和发送消息。',
			duration: '讨论时长（秒）', grace: '宽限期（秒）', start: '开始计时',
			durationRange: '请输入 1 到 14400 之间的整数。', graceRange: '请输入 0 到 300 之间的整数。',
			message: '发送给所有分组的消息', broadcast: '广播', sent: '消息已发送',
			hint: '请使用纯文本，不能包含尖括号或控制字符，最多 512 个字符且不超过 1024 字节。',
			invalid: '请输入不含尖括号或控制字符的纯文本消息。',
			tooLong: '请将您的消息缩短至 512 个字符以内，且不超过 1024 字节。',
			close: '关闭所有分组讨论室', question: '您确定要关闭所有分组讨论室吗？',
			consequence: '您关闭所有分组讨论室后，所有人将在宽限期结束时返回主会场。',
			busy: '正在发送请求…', failed: '请求失败，请您重试。',
		},
		de: {
			Ready: 'Startbereit', Running: 'Verbleibende Zeit', Grace: 'Zeit bis zur Rückkehr in den Hauptraum',
			Returned: 'Timer abgelaufen', unavailable: 'Timer für Gruppenräume nicht verfügbar', waiting: 'Aktualisierung ausstehend',
			hostOnly: 'Nur der Host kann den Timer steuern und Nachrichten senden.',
			duration: 'Dauer in Sekunden', grace: 'Übergangszeit in Sekunden', start: 'Timer starten',
			durationRange: 'Geben Sie eine ganze Zahl von 1 bis 14400 ein.', graceRange: 'Geben Sie eine ganze Zahl von 0 bis 300 ein.',
			message: 'Nachricht an alle Räume', broadcast: 'An alle senden', sent: 'Nachricht gesendet',
			hint: 'Verwenden Sie Klartext ohne spitze Klammern oder Steuerzeichen. Maximal 512 Zeichen und 1024 Byte.',
			invalid: 'Geben Sie eine Nachricht ohne spitze Klammern oder Steuerzeichen ein.',
			tooLong: 'Kürzen Sie Ihre Nachricht auf höchstens 512 Zeichen und 1024 Byte.',
			close: 'Alle Räume schließen', question: 'Möchten Sie alle Gruppenräume schließen?',
			consequence: 'Wenn Sie alle Räume schließen, kehren alle nach der Übergangszeit in den Hauptraum zurück.',
			busy: 'Anfrage wird gesendet…', failed: 'Die Anfrage ist fehlgeschlagen. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Dialog, Input } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	type Result = void | Promise<void>;
	interface Props {
		session: BreakoutTimerSession | null;
		onStart?: (durationSeconds: number, graceSeconds: number) => Result;
		onBroadcast?: (message: string) => Result;
		onCloseAll?: () => Result;
	}

	let { session, onStart, onBroadcast, onCloseAll }: Props = $props();
	const id = $props.id();
	const labels = $derived(copy[$locale]);

	const current = $derived(validate(session));
	const phase = $derived(current?.phase);
	const seconds = $derived(current?.remainingSeconds);
	const sessionId = $derived(current?.sessionId);
	let remaining = $derived(seconds ?? 0);
	let deadline = 0;

	// Interpolate between ticks without accumulating drift or issuing a local return.
	$effect.pre(() => {
		// A fresh snapshot resets the deadline even when the supplied seconds are unchanged.
		void current;
		if (!sessionId || !phase || seconds === undefined) return;
		remaining = seconds;
		deadline = performance.now() + seconds * 1000;
		const timer = setInterval(() => {
			remaining = Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
			if (!remaining) clearInterval(timer);
		}, 1000);
		return () => clearInterval(timer);
	});

	const expired = $derived(seconds !== undefined && remaining === 0);
	const hostPhase = $derived(current?.isHost && !expired ? phase : null);
	const scope = $derived(current && hostPhase
		? JSON.stringify([sessionId, hostPhase, current.rooms.map(room => room.breakoutId).sort()])
		: null);
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;
	let duration = $state('600');
	let grace = $state('30');
	let message = $state('');
	let confirming = $state(false);
	const callbacks = $derived({ onStart, onBroadcast, onCloseAll });
	type Action = keyof typeof callbacks;
	let request = $state.raw<{
		action: Action;
		handler: Props[Action];
		status: 'pending' | 'sent' | 'waiting' | 'failed';
	} | null>(null);
	const feedback = $derived(request?.status);
	const pending = $derived(feedback === 'pending');
	const locked = $derived(pending || feedback === 'waiting');
	const validDuration = $derived(/^\d{1,5}$/.test(duration) && Number(duration) >= 1 && Number(duration) <= maxDuration);
	const validGrace = $derived(/^\d{1,3}$/.test(grace) && Number(grace) <= maxGrace);
	const messageError = $derived.by(() => {
		if (message.length > maxBytes || Array.from(message).length > maxChars
			|| new TextEncoder().encode(message).length > maxBytes) return labels.tooLong;
		if (!message.trim() || /[<>]/u.test(message) || message.replace(unsafeText, '') !== message) return labels.invalid;
		return undefined;
	});

	// Keep edits and in-flight guards across ordinary ticks, never across room sets or access changes.
	$effect.pre(() => {
		void scope;
		confirming = false;
		message = '';
		duration = '600';
		grace = '30';
		request = null;
	});

	$effect.pre(() => {
		if (request && callbacks[request.action] !== request.handler) request = null;
	});

	$effect.pre(() => {
		void scope;
		if (typeof onCloseAll !== 'function') confirming = false;
		if (typeof onBroadcast !== 'function') message = '';
		void onStart;
		// Only rescue focus when a removed control or dialog would leave it on the body.
		if (panel?.contains(document.activeElement)) {
			void tick().then(() => {
				if (heading?.isConnected && document.activeElement === document.body) heading.focus();
			});
		}
	});

	async function run(action: Action, send: () => Result) {
		if (locked) return;
		const started = { action, handler: callbacks[action], status: 'pending' } as const;
		request = started;
		try {
			await send();
			if (request !== started) return;
			if (action === 'onBroadcast') {
				if (panel?.querySelector('[data-broadcast]') === document.activeElement) {
					panel.querySelector<HTMLInputElement>('[data-message]')?.focus();
				}
				message = '';
			}
			request = { ...started, status: action === 'onBroadcast' ? 'sent' : 'waiting' };
		} catch {
			if (request === started) request = { ...started, status: 'failed' };
		}
	}

	function start() {
		const send = onStart;
		if (hostPhase !== 'Ready' || !validDuration || !validGrace || typeof send !== 'function') return;
		void run('onStart', () => send(Number(duration), Number(grace)));
	}

	function broadcast() {
		const send = onBroadcast;
		if (hostPhase !== 'Running' || performance.now() >= deadline || confirming || messageError || typeof send !== 'function') return;
		void run('onBroadcast', () => send(message.trim()));
	}

	function closeAll() {
		if (!confirming || locked || hostPhase !== 'Running' || performance.now() >= deadline || typeof onCloseAll !== 'function') return;
		confirming = false;
		void run('onCloseAll', onCloseAll);
	}
</script>

<section bind:this={panel} lang={$locale} aria-labelledby={id}>
	<h2 bind:this={heading} tabindex="-1" id={id}>{t('meet.breakouts.title')}</h2>
	<div class="clock">
		<span id="{id}-status" role="status" class:live={phase === 'Running' && !expired}>
			{phase ? expired ? labels.waiting : labels[phase] : labels.unavailable}
		</span>
		{#if seconds !== undefined}
			<strong role="timer" aria-labelledby="{id}-status">{countdown(remaining)}</strong>
		{/if}
	</div>
	{#if current}
		{#if !current.isHost}<p>{labels.hostOnly}</p>{/if}
		<div class="controls" aria-busy={pending}>
			{#if hostPhase === 'Ready' && typeof onStart === 'function'}
				<Input label={labels.duration} type="number" min={1} max={maxDuration} step={1} bind:value={duration}
					readonly={locked} error={validDuration ? undefined : labels.durationRange} />
				<Input label={labels.grace} type="number" min={0} max={maxGrace} step={1} bind:value={grace}
					readonly={locked} error={validGrace ? undefined : labels.graceRange} />
				<Button disabled={!validDuration || !validGrace} aria-disabled={locked || undefined} onclick={start}>{labels.start}</Button>
			{:else if hostPhase === 'Running'}
				{#if typeof onBroadcast === 'function'}
					<Input data-message label={labels.message} bind:value={message} dir="auto" maxlength={maxBytes} readonly={locked}
						hint={labels.hint} error={message ? messageError : undefined}
						oninput={() => { if (!locked) request = null; }} />
					<Button data-broadcast disabled={!!messageError} aria-disabled={locked || undefined} onclick={broadcast}>{labels.broadcast}</Button>
				{/if}
				{#if typeof onCloseAll === 'function'}
					<Button variant="secondary" aria-haspopup="dialog" aria-disabled={locked}
						onclick={() => { if (!locked && performance.now() < deadline) confirming = true; }}>{labels.close}</Button>
					<Dialog open={confirming} title={labels.question} onClose={() => { confirming = false; }}>
						<p>{labels.consequence}</p>
						{#snippet footer()}
							<Button variant="secondary" onclick={() => { confirming = false; }}>{t('common.cancel')}</Button>
							<Button variant="danger" onclick={closeAll}>{labels.close}</Button>
						{/snippet}
					</Dialog>
				{/if}
			{/if}
		</div>
		{#if feedback === 'failed'}
			<p role="alert">{labels.failed}</p>
		{/if}
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if feedback === 'pending'}{labels.busy}{:else if feedback && feedback !== 'failed'}{labels[feedback]}{/if}
	</p>
	{#if current?.rooms.length}
		<ul aria-labelledby={id}>
			{#each current.rooms as room (room.breakoutId)}
				<li><bdi dir="auto">{room.title === null ? t('meet.breakouts.defaultName', { n: room.idx }) : clean(room.title)}</bdi></li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	section, .controls {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	section {
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	.clock {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	.clock [role='status']::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-1);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.live { color: var(--success-fg); }
	strong { font-size: var(--text-2xl); font-variant-numeric: tabular-nums; }
	p { color: var(--text-secondary); }
	[role='alert'] { color: var(--danger-fg); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--space-2); border-block-start: 1px solid var(--border-subtle); }
	.controls:empty { display: none; }
	p[role='status']:empty { position: absolute; }
	.controls :global(.sj-dialog__footer) { flex-wrap: wrap; }
	.controls :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.controls :global(button[aria-disabled='true']) { opacity: 0.5; cursor: not-allowed; }

	@media (pointer: coarse), (max-width: 767px) {
		.controls :global(:is(button, input)) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.controls :global(.sj-btn--primary[aria-disabled='true']:hover) { background: var(--accent); }
		.controls :global(.sj-btn--secondary[aria-disabled='true']:hover) {
			background: var(--surface-card);
			border-color: var(--text-caption);
		}
		.controls :global(input:not([aria-invalid='true'], :focus-visible)),
		.controls :global(.sj-btn--secondary:enabled:not(:focus-visible)) { border-color: var(--text-caption); }
		h2:focus-visible, .controls :global(:is(button, input):focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, .controls :global(.sj-dialog) { border: 1px solid ButtonBorder; box-shadow: none; }
		li { border-block-start-color: ButtonBorder; }
		.clock [role='status']::before { border: 1px solid CanvasText; }
		.controls :global(:is(button, input)) { border-color: ButtonBorder; box-shadow: none; }
		.controls :global(button:is(:disabled, [aria-disabled='true'])),
		.controls :global(button[aria-disabled='true']:hover) {
			forced-color-adjust: auto;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, .controls :global(:is(button, input, .sj-dialog):focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
