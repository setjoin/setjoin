<svelte:options runes={true} />

<script lang="ts">
	let {
		size = 20,
		label = 'Loading'
	}: {
		size?: 16 | 20 | 28;
		label?: string;
	} = $props();
</script>

<span class="sj-spinner sj-spinner--{size}" role="status" aria-label={label}></span>

<style>
	.sj-spinner {
		display: inline-block;
		flex: none;
		border: 2px solid var(--border-default);
		border-top-color: var(--accent);
		border-radius: var(--radius-full);
		animation: sj-spin 0.8s linear infinite;
	}
	.sj-spinner--16 {
		width: var(--space-4);
		height: var(--space-4);
	}
	.sj-spinner--20 {
		width: var(--space-5);
		height: var(--space-5);
	}
	.sj-spinner--28 {
		width: calc(var(--space-6) + var(--space-1));
		height: calc(var(--space-6) + var(--space-1));
	}

	@keyframes sj-spin {
		to { transform: rotate(360deg); }
	}

	@keyframes sj-pulse {
		0%, 100% { opacity: 1; }
		50% { opacity: 0.35; }
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-spinner {
			animation: sj-pulse 1.6s ease-in-out infinite;
		}
	}

	@media (forced-colors: active) {
		.sj-spinner {
			forced-color-adjust: none;
			border-color: ButtonBorder;
			border-top-color: Highlight;
		}
	}
</style>
