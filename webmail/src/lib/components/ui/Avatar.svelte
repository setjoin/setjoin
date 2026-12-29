<svelte:options runes={true} />

<script lang="ts">
	import { AVATAR_HUES, avatarHue, avatarInitials } from './avatarHash';
	import { LOCAL_PRESENCE_META, resolveLocalPresence, type LocalPresence } from './presence';
	import PresenceBadge from './PresenceBadge.svelte';
	import { t } from '$lib/i18n';

	interface Props {
		name?: string;
		src?: string;
		size?: 'sm' | 'md' | 'lg' | 'xl';
		presence?: LocalPresence | null;
		federated?: boolean;
		external?: boolean;
	}

	let {
		name = '',
		src = '',
		size = 'md',
		presence = null,
		federated = false,
		external = false,
	}: Props = $props();

	const SIZES = { sm: 24, md: 32, lg: 40, xl: 64 } as const;

	const px = $derived(SIZES[size]);
	// The src sink accepts ONLY same-origin root-relative paths — every current
	// producer builds /api/blobs/… URLs. Any other shape (absolute URL,
	// protocol-relative host, blob:/data:/javascript: scheme, bare id) falls
	// back to the initials avatar so a future caller cannot introduce a remote
	// or scheme-smuggled image source.
	// URL parsing treats backslashes as separators and drops tabs and line breaks.
	const safeSrc = $derived(/^\/(?![\\/])/.test(src) && !/[\t\r\n]/.test(src) ? src : '');
	const bg = $derived(safeSrc ? 'var(--surface-sunken)' : avatarHue(name));
	const effectivePresence = $derived(resolveLocalPresence({ presence, federated, external }));
	const statusLabel = $derived(
		effectivePresence ? t(LOCAL_PRESENCE_META[effectivePresence].i18nKey) : '',
	);
	const accessibleLabel = $derived(
		effectivePresence ? (name ? `${name}, ${statusLabel}` : statusLabel) : undefined,
	);
</script>

<span
	class="avatar"
	class:avatar--indigo={bg === AVATAR_HUES[7]}
	title={name}
	role={accessibleLabel ? 'img' : undefined}
	aria-label={accessibleLabel}
	style="width: {px}px; height: {px}px; font-size: {Math.round(px * 0.38)}px; background: {bg};"
>
	<span class="avatar__circle">
		{#if safeSrc}
			<img src={safeSrc} alt={name} />
		{:else}
			{avatarInitials(name)}
		{/if}
	</span>
	{#if effectivePresence}
		<PresenceBadge presence={effectivePresence} {size} />
	{/if}
</span>

<style>
	.avatar {
		position: relative;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		flex: none;
		border-radius: var(--radius-full);
		font-family: var(--font-sans);
		font-weight: var(--weight-semibold);
		color: var(--avatar-initials);
		user-select: none;
	}
	.avatar--indigo {
		color: var(--text-inverse);
	}
	.avatar__circle {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 100%;
		height: 100%;
		border-radius: var(--radius-full);
		overflow: hidden;
	}
	.avatar img {
		width: 100%;
		height: 100%;
		object-fit: cover;
	}

	@media (forced-colors: active) {
		.avatar {
			border: 1px solid ButtonBorder;
			color: CanvasText;
		}
		.avatar__circle {
			border: 1px solid CanvasText;
		}
	}
</style>
