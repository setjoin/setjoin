<svelte:options runes={true} />

<script lang="ts">
	// ParticipantTile — Meet B1 Task 16. Renders ONE participant (local or
	// remote — both extend livekit-client's Participant, so this component
	// doesn't care which). Design #4: a 3-state connection-quality dot;
	// design #8: a "Guest" Badge on every `g:`-identity tile (the display
	// name is guest-chosen and spoofable — the badge, not the name, is the
	// authority a viewer can trust).
	import { ConnectionQuality, Track, type Participant } from 'livekit-client';
	import { Avatar, Badge, Tooltip, type LocalPresence } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { isExternalParticipant } from '$lib/meet/participantAttributes';
	import { attachMedia, videoFor } from '$lib/meet/playback';

	let {
		participant,
		isLocal = false,
		mediaRevision = 0,
		screenTrack,
		quality = ConnectionQuality.Unknown,
		raisedHand = false,
		presence = null,
	}: {
		participant: Participant;
		isLocal?: boolean;
		mediaRevision?: number | null;
		screenTrack?: Track;
		quality?: ConnectionQuality;
		raisedHand?: boolean;
		presence?: LocalPresence | null;
	} = $props();

	let isGuest = $derived(participant.identity.startsWith('g:'));
	let isExternal = $derived(!isGuest && isExternalParticipant(participant));
	let displayName = $derived(isLocal ? t('meet.tile.you') : participant.name || participant.identity);
	let micOn = $derived(mediaRevision !== null && participant.isMicrophoneEnabled);
	let videoTrack = $derived.by(() => {
		if (mediaRevision === null) return;
		if (!isLocal && screenTrack) return screenTrack;
		if (participant.isCameraEnabled) return videoFor(participant, Track.Source.Camera, isLocal);
	});

	function connectionQualityClass(value: ConnectionQuality): 'poor' | 'good' | 'excellent' | 'unknown' {
		switch (value) {
			case ConnectionQuality.Poor:
				return 'poor';
			case ConnectionQuality.Good:
				return 'good';
			case ConnectionQuality.Excellent:
				return 'excellent';
			default:
				return 'unknown';
		}
	}

	let qualityClass = $derived(connectionQualityClass(quality));
	let qualityLabel = $derived(t(`meet.tile.quality.${qualityClass}`));
</script>

<div class="ptile" data-testid={`tile-${participant.identity}`} class:ptile--self={isLocal}>
	{#if videoTrack}
		<video autoplay playsinline muted={isLocal} class="ptile__video"
			class:ptile__video--mirror={isLocal}
			class:ptile__video--screen={!isLocal && !!screenTrack}
			{@attach (element) => attachMedia(element, videoTrack)}
		></video>
	{:else}
		<div class="ptile__avatar-wrap">
			<Avatar
				name={displayName}
				size="lg"
				presence={!isGuest && !isExternal ? presence : null}
				external={isGuest || isExternal}
			/>
		</div>
	{/if}
	<div class="ptile__footer">
		<span class="ptile__name">{displayName}</span>
		{#if !micOn}
			<span class="ptile__mute-badge" aria-label={t('meet.controls.micOff')}>
				<Icon name="MicOff" size={12} />
			</span>
		{/if}
		{#if isGuest}
			<Badge variant="info" label={t('meet.tile.guest')} />
		{:else if isExternal}
			<Badge variant="info" label={t('meet.tile.external')} />
		{/if}
		{#if raisedHand}
			<span class="ptile__hand" aria-label={t('meet.controls.raiseHand')}>
				<Icon name="Hand" size={12} />
			</span>
		{/if}
	</div>

	<Tooltip text={qualityLabel} class="ptile__quality-wrap">
		<span class="ptile__quality ptile__quality--{qualityClass}" role="img" aria-label={qualityLabel}
		></span>
	</Tooltip>
</div>

<style>
	.ptile {
		position: relative;
		display: flex;
		align-items: center;
		justify-content: center;
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
		overflow: hidden;
		aspect-ratio: 16 / 9;
	}
	.ptile__video {
		width: 100%;
		height: 100%;
		object-fit: cover;
	}
	.ptile__video--mirror {
		transform: scaleX(-1);
	}
	.ptile__video--screen {
		object-fit: contain;
	}
	.ptile__avatar-wrap {
		display: flex;
	}
	.ptile__footer {
		position: absolute;
		left: var(--space-2);
		bottom: var(--space-2);
		display: flex;
		align-items: center;
		gap: var(--space-1);
		background: rgb(0, 0, 0, 0.5);
		color: #ffffff;
		border-radius: var(--radius-sm);
		padding: 2px var(--space-2);
		font-size: var(--text-xs);
		max-width: calc(100% - var(--space-4));
	}
	.ptile__name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.ptile__mute-badge,
	.ptile__hand {
		display: inline-flex;
		flex: none;
	}
	:global(.ptile__quality-wrap) {
		position: absolute;
		top: var(--space-2);
		right: var(--space-2);
	}
	.ptile__quality {
		display: block;
		width: 8px;
		height: 8px;
		border-radius: 50%;
	}
	.ptile__quality--excellent,
	.ptile__quality--good {
		background: var(--success-solid);
	}
	.ptile__quality--poor {
		background: var(--danger-solid);
	}
	.ptile__quality--unknown {
		background: var(--gray-400);
	}
</style>
