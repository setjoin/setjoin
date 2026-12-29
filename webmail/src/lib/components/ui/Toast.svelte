<svelte:options runes={true} />

<script lang="ts" module>
	import { SvelteSet } from 'svelte/reactivity';

	const pendingActions = new SvelteSet<number>();
</script>

<script lang="ts">
	import { getContext } from 'svelte';
	import { toasts, showToast, dismissToast, pauseToast, resumeToast, TOAST_HOST_CONTEXT } from './toasts.svelte';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';

	let { host = false }: { host?: boolean } = $props();
	const rootHostPresent = getContext<boolean | undefined>(TOAST_HOST_CONTEXT) !== undefined;
	let politeToasts = $derived(toasts.filter((item) => item.variant !== 'danger'));
	let assertiveToasts = $derived(toasts.filter((item) => item.variant === 'danger'));

	function releasePausesOnDestroy(_node: HTMLElement, id: number) {
		return {
			destroy() {
				resumeToast(id, 'hover');
				resumeToast(id, 'focus');
			}
		};
	}

	function actionErrorMessage(err: unknown): string {
		if (err instanceof Error || typeof err === 'string') {
			const parsed = parseError(err).message.trim();
			if (parsed) return parsed;
		} else if (err instanceof DOMException && err.name === 'AbortError') {
			return parseError(err).message;
		}
		return t('toast.action_failed');
	}

	async function runAction(id: number, onAction?: () => void | Promise<void>) {
		if (!onAction || pendingActions.has(id)) return;
		pendingActions.add(id);
		pauseToast(id, 'action');
		try {
			await onAction();
			dismissToast(id);
		} catch (err) {
			resumeToast(id, 'action');
			showToast(actionErrorMessage(err), { variant: 'danger' });
		} finally {
			pendingActions.delete(id);
		}
	}
</script>

{#snippet toastCard(toast: (typeof toasts)[number])}
	<div
		class="sj-toast"
		use:releasePausesOnDestroy={toast.id}
		class:sj-toast--success={toast.variant === 'success'}
		class:sj-toast--danger={toast.variant === 'danger'}
		role={toast.variant === 'danger' ? 'alert' : 'status'}
		onmouseenter={() => pauseToast(toast.id, 'hover')}
		onmouseleave={() => resumeToast(toast.id, 'hover')}
		onfocusin={() => pauseToast(toast.id, 'focus')}
		onfocusout={() => resumeToast(toast.id, 'focus')}
	>
		<span class="sj-toast__msg">{toast.message}</span>
		{#if toast.actionLabel}
			<button
				type="button"
				class="sj-toast__action"
				disabled={pendingActions.has(toast.id)}
				aria-busy={pendingActions.has(toast.id)}
				onclick={() => runAction(toast.id, toast.onAction)}
			>
				{toast.actionLabel}
			</button>
		{/if}
		<button
			type="button"
			class="sj-toast__x"
			aria-label={t('common.dismiss')}
			onclick={() => dismissToast(toast.id)}
		>
			<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
				<path d="M18 6 6 18M6 6l12 12" />
			</svg>
		</button>
	</div>
{/snippet}

{#if host || !rootHostPresent}
	<div class="sj-toast-stack">
		<div class="sj-toast-region" aria-live="polite" aria-atomic="false">
			{#each politeToasts as toast (toast.id)}
				{@render toastCard(toast)}
			{/each}
		</div>
		<div class="sj-toast-region" aria-live="assertive" aria-atomic="false">
			{#each assertiveToasts as toast (toast.id)}
				{@render toastCard(toast)}
			{/each}
		</div>
	</div>
{/if}

<style>
	.sj-toast-stack {
		position: fixed;
		left: var(--sj-toast-left-inset, var(--space-4));
		right: var(--space-4);
		bottom: var(--space-4);
		z-index: 1100;
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		max-width: calc(100vw - var(--sj-toast-left-inset, var(--space-4)) - var(--space-4));
		pointer-events: none;
	}
	.sj-toast-region {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
		max-width: 100%;
	}
	.sj-toast-region:not(:empty) + .sj-toast-region:not(:empty) {
		margin-top: var(--space-2);
	}
	.sj-toast {
		display: inline-flex;
		align-items: center;
		gap: calc(var(--space-3) + var(--space-0-5));
		min-height: var(--control-height-lg);
		max-width: 100%;
		box-sizing: border-box;
		padding: var(--space-2) var(--space-2) var(--space-2) calc(var(--space-3) + var(--space-0-5));
		background: var(--surface-inverse);
		color: var(--text-inverse);
		border-radius: var(--radius-md);
		box-shadow: var(--shadow-lg);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		pointer-events: auto;
		animation: sj-toast-in var(--duration-base) var(--ease-out);
	}
	.sj-toast__msg {
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.sj-toast__action {
		border: none;
		background: transparent;
		color: var(--indigo-300);
		cursor: pointer;
		flex: none;
		font-family: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
	}
	.sj-toast__action:hover {
		background: rgb(255, 255, 255, 0.14);
		color: var(--indigo-200);
	}
	.sj-toast__action:disabled {
		cursor: wait;
		opacity: 0.7;
	}
	.sj-toast__action:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-toast__x {
		border: none;
		background: transparent;
		color: var(--text-inverse);
		cursor: pointer;
		flex: none;
		width: var(--space-6);
		height: var(--space-6);
		border-radius: var(--radius-sm);
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 0;
	}
	.sj-toast__x:hover {
		background: rgb(255, 255, 255, 0.14);
		color: var(--text-inverse);
	}
	.sj-toast__x:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-toast--success {
		background: var(--success-bg);
		color: var(--success-fg);
	}
	.sj-toast--success .sj-toast__action,
	.sj-toast--success .sj-toast__x {
		color: var(--success-fg);
	}
	.sj-toast--success .sj-toast__action:hover,
	.sj-toast--success .sj-toast__x:hover {
		background: color-mix(in srgb, var(--success-fg) 12%, transparent);
		color: var(--success-fg);
	}
	.sj-toast--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.sj-toast--danger .sj-toast__action,
	.sj-toast--danger .sj-toast__x {
		color: var(--danger-fg);
	}
	.sj-toast--danger .sj-toast__action:hover,
	.sj-toast--danger .sj-toast__x:hover {
		background: color-mix(in srgb, var(--danger-fg) 12%, transparent);
		color: var(--danger-fg);
	}

	@keyframes sj-toast-in {
		from { opacity: 0; transform: translateY(8px); }
		to { opacity: 1; transform: none; }
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-toast {
			animation: none;
		}
	}

	@media (pointer: coarse) {
		.sj-toast__action,
		.sj-toast__x {
			min-width: calc(var(--control-height-lg) + var(--space-1));
			min-height: calc(var(--control-height-lg) + var(--space-1));
		}
	}

	@media (forced-colors: active) {
		.sj-toast {
			border: 1px solid ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.sj-toast__action,
		.sj-toast__x {
			border: 1px solid ButtonBorder;
			background: ButtonFace;
			color: ButtonText;
		}
		.sj-toast__action:focus-visible,
		.sj-toast__x:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.sj-toast__action:disabled {
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>
