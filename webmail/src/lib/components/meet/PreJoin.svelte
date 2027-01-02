<svelte:options runes={true} />

<script lang="ts">
	// PreJoin — Meet B1 Task 16, design #1: the three device states are the
	// spec, not an implementer choice. getUserMedia is attempted once on
	// mount; its failure mode decides which of the three states renders.
	// The codec probe (Task 15's pickVideoCodec, ≤1.5s, never trusts
	// getCapabilities()) runs in parallel and NEVER blocks the Join button —
	// clicking mid-probe joins with whatever `codec` currently holds (the
	// safe vp8 default until the probe resolves).
	import { onMount, onDestroy } from 'svelte';
	import { Room, LocalVideoTrack } from 'livekit-client';
	import { pickVideoCodec, type MeetCodec } from '$lib/meet/codecProbe';
	import type { PreJoinChoice } from '$lib/meet/room.svelte';
	import { attachMedia } from '$lib/meet/playback';
	import { isBlurAvailable, loadBlurPref, saveBlurPref, setBlur } from '$lib/meet/blur';
	import { Button, Select, Spinner } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';

	let { onJoin, joining = false }: { onJoin: (choice: PreJoinChoice) => void; joining?: boolean } = $props();

	const PREFS_KEY = 'meet.devicePrefs';
	interface StoredPrefs {
		micOn: boolean;
		camOn: boolean;
		audioDeviceId: string | null;
		videoDeviceId: string | null;
	}
	function loadPrefs(): StoredPrefs {
		try {
			const raw = localStorage.getItem(PREFS_KEY);
			if (raw) {
				const saved: Partial<StoredPrefs> | null = JSON.parse(raw);
				if (saved && typeof saved.micOn === 'boolean' && typeof saved.camOn === 'boolean'
					&& (saved.audioDeviceId === null || typeof saved.audioDeviceId === 'string')
					&& (saved.videoDeviceId === null || typeof saved.videoDeviceId === 'string')) {
					const { micOn, camOn, audioDeviceId, videoDeviceId } = saved;
					return { micOn, camOn, audioDeviceId, videoDeviceId };
				}
			}
		} catch {
			/* ignore corrupt/absent storage — defaults below */
		}
		// design #11: mic and camera default MUTED.
		return { micOn: false, camOn: false, audioDeviceId: null, videoDeviceId: null };
	}
	function savePrefs(p: StoredPrefs): void {
		try {
			localStorage.setItem(PREFS_KEY, JSON.stringify(p));
		} catch {
			/* localStorage unavailable (private mode quota) — prefs just don't persist */
		}
	}

	const prefs = loadPrefs();
	let micOn = $state(prefs.micOn);
	let camOn = $state(prefs.camOn);
	let audioDeviceId = $state<string | null>(prefs.audioDeviceId);
	let videoDeviceId = $state<string | null>(prefs.videoDeviceId);

	type DeviceState = 'checking' | 'granted' | 'denied' | 'nodevice';
	let deviceState = $state<DeviceState>('checking');
	const controlsDisabled = $derived(joining || deviceState !== 'granted');
	let audioInputs = $state<MediaDeviceInfo[]>([]);
	let videoInputs = $state<MediaDeviceInfo[]>([]);
	let previewStream = $state<MediaStream | null>(null);
	let videoEl = $state<HTMLVideoElement | undefined>();

	let codec = $state<MeetCodec>('vp8');
	let probing = $state(true);
	let codecLabel = $derived.by(() => {
		if (probing) return t('meet.prejoin.checkingVideo');
		if (codec === 'av1') return t('meet.prejoin.codecAv1');
		if (codec === 'vp9') return t('meet.prejoin.codecVp9');
		return t('meet.prejoin.codecVp8');
	});

	// Task 16b: background blur — hidden entirely (never a broken switch)
	// unless the codec probe landed on vp9/av1 AND the browser supports the
	// background-processor stack (blur.ts's own gate). The preview track is
	// wrapped in a LiveKit LocalVideoTrack ONLY in that case (rung, not the
	// default path) so the un-gated common case keeps the plain
	// srcObject preview untouched.
	let blurOn = $state(loadBlurPref());
	let blurSupported = $derived(isBlurAvailable(codec));
	let localVideoTrack = $state<LocalVideoTrack | null>(null);
	let pendingBlur = $state.raw<LocalVideoTrack | null>(null);
	const joinDisabled = $derived(joining || pendingBlur !== null);
	let previewGeneration = 0;
	let blurGeneration = 0;
	let disposed = false;

	function releaseBlur(track: LocalVideoTrack | null) {
		if (!track) return;
		void setBlur(track, false);
	}

	async function refreshBlurPreview(): Promise<void> {
		const generation = ++blurGeneration;
		pendingBlur = null;
		releaseBlur(localVideoTrack);
		localVideoTrack = null;
		if (!blurSupported) return;
		try {
			const rawTrack = previewStream?.getVideoTracks()[0];
			if (!rawTrack) return;
			const lvt = new LocalVideoTrack(rawTrack);
			if (blurOn) pendingBlur = lvt;
			const applied = !blurOn || await setBlur(lvt, true);
			if (generation !== blurGeneration) {
				releaseBlur(lvt);
				return;
			}
			if (!applied) blurOn = false;
			localVideoTrack = lvt;
		} catch {
			// Blur wrapping must never regress the core device-permission flow
			// (called from inside acquirePreview()'s own try/catch — this inner
			// guard keeps a LocalVideoTrack/processor problem from being
			// mistaken for a camera/mic permission failure). The plain
			// srcObject path (videoEl's $effect, when localVideoTrack is null)
			// keeps the preview working regardless.
			if (generation === blurGeneration) blurOn = false;
		} finally {
			if (generation === blurGeneration) pendingBlur = null;
		}
	}

	async function toggleBlur(): Promise<void> {
		const track = localVideoTrack;
		if (controlsDisabled || !track || pendingBlur === track) return;
		const requested = !blurOn;
		pendingBlur = track;
		try {
			const ok = await setBlur(track, requested).catch(() => false);
			if (track !== localVideoTrack) {
				releaseBlur(track);
				return;
			}
			if (ok) blurOn = requested;
			saveBlurPref(blurOn);
		} finally {
			if (pendingBlur === track) pendingBlur = null;
		}
	}

	function applyTrackEnabled(): void {
		if (!previewStream) return;
		for (const tr of previewStream.getAudioTracks()) tr.enabled = micOn;
		for (const tr of previewStream.getVideoTracks()) tr.enabled = camOn;
	}

	// Keeps the <video> element in sync however camOn/previewStream/blur
	// change — including the case where the element itself only mounts once
	// deviceState flips to 'granted' (bind:this resolves a tick after acquirePreview()
	// sets previewStream, so assigning inside acquirePreview() directly would race it).
	// blurSupported sessions render via the LocalVideoTrack wrapper (so the
	// processor's output, if any, actually reaches the element); everyone
	// else keeps the plain srcObject path untouched.
	$effect(() => {
		if (!videoEl) return;
		if (camOn && localVideoTrack) {
			return attachMedia(videoEl, localVideoTrack);
		} else if (camOn && previewStream) {
			videoEl.srcObject = previewStream;
		} else {
			videoEl.srcObject = null;
		}
	});

	function stopPreview(): void {
		previewGeneration++;
		blurGeneration++;
		pendingBlur = null;
		releaseBlur(localVideoTrack);
		localVideoTrack = null;
		previewStream?.getTracks().forEach((tr) => tr.stop());
		previewStream = null;
	}

	/** Requests BOTH tracks once, regardless of the mic/cam default-muted
	 *  prefs (design #11) — deviceState must reflect real permission/device
	 *  reality even for a user who starts fully muted, and re-toggling later
	 *  just flips `track.enabled` (no repeat permission prompt). Called on
	 *  mount and whenever the user picks a different device (device-specific
	 *  constraints do need a fresh acquisition). */
	async function acquirePreview(): Promise<void> {
		stopPreview();
		const generation = previewGeneration;
		try {
			const stream = await navigator.mediaDevices.getUserMedia({
				audio: audioDeviceId ? { deviceId: { exact: audioDeviceId } } : true,
				video: videoDeviceId ? { deviceId: { exact: videoDeviceId } } : true,
			});
			// A permission prompt may resolve after exit, join or device change.
			if (generation !== previewGeneration) {
				for (const track of stream.getTracks()) track.stop();
				return;
			}
			previewStream = stream;
			deviceState = 'granted';
			applyTrackEnabled();
			await refreshBlurPreview();
		} catch (err) {
			if (generation !== previewGeneration) return;
			const name = err instanceof Error ? err.name : '';
			deviceState = name === 'NotAllowedError' || name === 'PermissionDeniedError' ? 'denied' : 'nodevice';
		}
	}

	async function loadDevices(generation: number): Promise<void> {
		if (generation !== previewGeneration || deviceState !== 'granted') return;
		try {
			const audio = await Room.getLocalDevices('audioinput', false);
			if (generation !== previewGeneration) return;
			const video = await Room.getLocalDevices('videoinput', false);
			if (generation !== previewGeneration) return;
			audioInputs = audio;
			videoInputs = video;
		} catch {
			if (generation !== previewGeneration) return;
			audioInputs = [];
			videoInputs = [];
		}
	}

	onMount(() => {
		const acquired = acquirePreview();
		const generation = previewGeneration;
		void acquired.then(() => loadDevices(generation));
		void pickVideoCodec().then((c) => {
			if (disposed) return;
			codec = c;
			probing = false;
			// blurSupported depends on codec, which only just resolved — the
			// preview may already be running on the plain srcObject path.
			void refreshBlurPreview();
		});
	});

	onDestroy(() => {
		disposed = true;
		stopPreview();
	});

	function toggleMic(): void {
		micOn = !micOn;
		applyTrackEnabled();
	}
	function toggleCam(): void {
		camOn = !camOn;
		applyTrackEnabled();
	}

	function join(): void {
		if (joinDisabled) return;
		savePrefs({ micOn, camOn, audioDeviceId, videoDeviceId });
		stopPreview();
		onJoin({ micOn, camOn, codec, audioDeviceId, videoDeviceId, blurEnabled: blurOn });
	}

	/** design #1: receive-only is ALWAYS possible, from either failure state. */
	function joinReceiveOnly(): void {
		micOn = false;
		camOn = false;
		savePrefs({ micOn, camOn, audioDeviceId, videoDeviceId });
		stopPreview();
		onJoin({ micOn: false, camOn: false, codec, audioDeviceId: null, videoDeviceId: null, blurEnabled: blurOn });
	}
</script>

<div class="prejoin">
	<div class="prejoin__preview" data-testid="prejoin-preview">
		{#if camOn && deviceState === 'granted' && previewStream}
			<video bind:this={videoEl} autoplay muted playsinline class="prejoin__video"></video>
		{:else}
			<div class="prejoin__preview-placeholder">
				<Icon name="VideoOff" size={28} />
			</div>
		{/if}
	</div>

	{#if deviceState === 'denied'}
		<div class="prejoin__notice" role="alert">
			<p>{t('meet.prejoin.deniedTitle')}</p>
			<p class="prejoin__notice-hint">{t('meet.prejoin.deniedHint')}</p>
			<Button variant="secondary" onclick={joinReceiveOnly} disabled={joining}>{t('meet.prejoin.joinReceiveOnly')}</Button>
		</div>
	{:else if deviceState === 'nodevice'}
		<div class="prejoin__notice" role="alert">
			<p>{t('meet.prejoin.nodeviceTitle')}</p>
			<Button variant="secondary" onclick={joinReceiveOnly} disabled={joining}>{t('meet.prejoin.joinReceiveOnly')}</Button>
		</div>
	{/if}

	<div class="prejoin__controls">
		<Button
			variant={micOn ? 'secondary' : 'ghost'}
			aria-pressed={micOn}
			onclick={toggleMic}
			disabled={controlsDisabled}
		>
			<Icon name={micOn ? 'Mic' : 'MicOff'} size={16} />
			{micOn ? t('meet.controls.micOn') : t('meet.controls.micOff')}
		</Button>
		<Button
			variant={camOn ? 'secondary' : 'ghost'}
			aria-pressed={camOn}
			onclick={toggleCam}
			disabled={controlsDisabled}
		>
			<Icon name={camOn ? 'Video' : 'VideoOff'} size={16} />
			{camOn ? t('meet.controls.camOn') : t('meet.controls.camOff')}
		</Button>
		{#if blurSupported}
			<Button
				variant={blurOn ? 'secondary' : 'ghost'}
				aria-pressed={blurOn}
				onclick={toggleBlur}
				disabled={controlsDisabled || !localVideoTrack || pendingBlur === localVideoTrack}
			>
				<Icon name="Sparkles" size={16} />
				{blurOn ? t('meet.prejoin.blurOn') : t('meet.prejoin.blurOff')}
			</Button>
		{/if}
	</div>

	{#if deviceState === 'granted' && (audioInputs.length > 1 || videoInputs.length > 1)}
		<div class="prejoin__devices">
			{#if audioInputs.length > 1}
				<Select
					label={t('meet.prejoin.microphone')}
					disabled={joining}
					value={audioDeviceId ?? ''}
					options={audioInputs.map((d, i) => ({ value: d.deviceId, label: d.label || `Microphone ${i + 1}` }))}
					onchange={(e) => {
						if (joining) return;
						audioDeviceId = (e.currentTarget as HTMLSelectElement).value || null;
						void acquirePreview();
					}}
				/>
			{/if}
			{#if videoInputs.length > 1}
				<Select
					label={t('meet.prejoin.camera')}
					disabled={joining}
					value={videoDeviceId ?? ''}
					options={videoInputs.map((d, i) => ({ value: d.deviceId, label: d.label || `Camera ${i + 1}` }))}
					onchange={(e) => {
						if (joining) return;
						videoDeviceId = (e.currentTarget as HTMLSelectElement).value || null;
						void acquirePreview();
					}}
				/>
			{/if}
		</div>
	{/if}

	<div class="prejoin__codec" data-testid="prejoin-codec">
		{#if probing}<Spinner size={16} />{/if}
		<span>{codecLabel}</span>
	</div>

	<Button variant="primary" size="lg" onclick={join} disabled={joinDisabled}>
		{joining ? t('common.loading') : t('meet.prejoin.join')}
	</Button>
</div>

<style>
	.prejoin {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		align-items: stretch;
		max-width: min(100%, var(--dialog-width));
		min-width: 0;
		margin: 0 auto;
	}
	.prejoin__preview {
		aspect-ratio: 16 / 9;
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
		overflow: hidden;
		display: flex;
		align-items: center;
		justify-content: center;
	}
	.prejoin__video {
		width: 100%;
		height: 100%;
		object-fit: cover;
		transform: scaleX(-1); /* self-preview is mirrored, same as the in-room self-tile */
	}
	.prejoin__preview-placeholder {
		color: var(--text-caption);
	}
	.prejoin__notice {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--warning-bg);
		color: var(--warning-fg);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
	}
	.prejoin__notice-hint {
		font-size: var(--text-xs);
		opacity: 0.9;
	}
	.prejoin__controls {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		justify-content: center;
	}
	.prejoin__devices {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.prejoin__codec {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		justify-content: center;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.prejoin :global(.sj-btn) {
		white-space: normal;
		overflow-wrap: anywhere;
		height: auto;
		min-height: var(--control-height);
	}
	.prejoin :global(.sj-btn--lg) {
		min-height: var(--control-height-lg);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.prejoin :global(.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}
</style>
