<svelte:options runes={true} />

<!-- A verification link completes the double opt-in. A cancellation link
     opens review only. Neither landing has a booking-details read API. -->

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { page } from '$app/state';
	import { Card, Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { TransportError } from '$lib/errors';
	import {
		confirmBooking, cancelBooking, BookingSlotGoneError, BookingTokenInvalidError, BookingNotFoundError
	} from '$lib/api/publicBooking';

	const phases = {
		confirming: ['booking.public.confirmTitle', 'booking.public.confirming'],
		confirmed: ['booking.public.confirmedTitle', 'booking.public.confirmed'],
		cancelReady: ['booking.public.reviewTitle', 'booking.public.notCancelled'],
		cancelling: ['booking.public.cancellingTitle', 'booking.public.cancelling'],
		cancelled: ['booking.public.cancelledTitle', 'booking.public.cancelled'],
		invalid: ['booking.public.invalidTitle', 'booking.public.tokenInvalid'],
		unusable: ['booking.public.invalidTitle', 'booking.public.invalidHelp'],
		unavailable: ['booking.public.unavailableTitle', 'booking.public.unavailable'],
		slotGone: ['booking.public.slotUnavailableTitle', 'booking.public.slotUnavailable'],
		unknown: ['booking.public.unknownTitle', 'booking.public.linkUnknown']
	} as const;
	type Status = keyof typeof phases;
	let status = $state<Status>('confirming');
	let cancelToken = $state('');
	let reviewing = $state(false);
	const cancelButtonId = $props.id();
	const title = $derived(t(reviewing ? 'booking.public.reviewTitle' : phases[status][0]));
	let request = 0;

	function failure(error: unknown): Status {
		if (error instanceof BookingTokenInvalidError) return 'invalid';
		if (error instanceof BookingSlotGoneError) return 'slotGone';
		const code = (error as TransportError | null)?.status;
		if (error instanceof BookingNotFoundError || code === 404 || code === 409) return 'unusable';
		return code && code >= 400 && code < 500 && code !== 408 ? 'unavailable' : 'unknown';
	}

	const verify = $derived(page.url.searchParams.getAll('token'));
	const cancel = $derived(page.url.searchParams.getAll('cancel'));
	const single = $derived(verify.length + cancel.length === 1);
	const verification = $derived(single ? verify[0] : undefined);
	const cancellation = $derived(single ? cancel[0] : undefined);

	$effect(() => {
		if (verify.length || cancel.length) history.replaceState(history.state, '', location.pathname);
	});

	// SvelteKit reuses the page between links. Only a changed operation or
	// token starts a new flow, so unrelated URL updates cannot replay a POST.
	$effect(() => {
		const token = verification;
		const target = cancellation;
		const id = ++request;
		reviewing = false;
		cancelToken = '';
		if (target?.trim()) {
			cancelToken = target;
			status = 'cancelReady';
			reviewing = true;
		} else if (token?.trim()) {
			status = 'confirming';
			untrack(() => void verifyBooking(token, id));
		} else {
			status = 'invalid';
		}
		return () => { request++; };
	});

	async function verifyBooking(token: string, id: number) {
		try {
			const result = await confirmBooking(token);
			if (id !== request) return;
			cancelToken = result.cancelToken ?? '';
			status = 'confirmed';
		} catch (error) {
			if (id === request) status = failure(error);
		}
	}

	async function dismissReview() {
		reviewing = false;
		// A direct email landing has no previously focused trigger to restore.
		await tick();
		document.getElementById(cancelButtonId)?.focus();
	}

	async function cancelNow() {
		if (!reviewing || !cancelToken) return;
		const target = cancelToken;
		const id = request;
		reviewing = false;
		cancelToken = '';
		status = 'cancelling';
		try {
			await cancelBooking(target);
			if (id === request) status = 'cancelled';
		} catch (error) {
			if (id === request) status = failure(error);
		}
	}
</script>

<svelte:head>
	<title>{title} · setjoin</title>
	<meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="sj-confirm-page">
	<div class="sj-confirm-inner">
		<Card>
			<h1>{title}</h1>
			<div role="status" aria-live="polite" aria-atomic="true">
				<p>{t(phases[status][1])}</p>
				{#if status === 'invalid'}
					<p>{t('booking.public.invalidHelp')}</p>
				{:else if status === 'confirmed' && !cancelToken}
					<p>{t('booking.public.noCancel')}</p>
				{/if}
			</div>
			{#if cancelToken}
				<Button id={cancelButtonId} variant="secondary" aria-haspopup="dialog" onclick={() => (reviewing = true)}>
					{t('booking.public.cancelBooking')}
				</Button>
			{/if}
		</Card>
	</div>
	<Dialog open={reviewing} title={t('booking.public.reviewTitle')} onClose={dismissReview}>
		<p>{t(status === 'confirmed' ? 'booking.public.reviewConfirmed' : 'booking.public.reviewEmail')}</p>
		<p>{t('booking.public.cancelConsequence')}</p>
		{#snippet footer()}
			<Button variant="secondary" onclick={dismissReview}>{t('booking.public.goBack')}</Button>
			<Button variant="danger" onclick={cancelNow}>{t('booking.public.confirmCancel')}</Button>
		{/snippet}
	</Dialog>
</div>

<style>
	.sj-confirm-page {
		min-height: 100vh;
		display: flex;
		align-items: center;
		justify-content: center;
		background: var(--surface-page);
	}
	.sj-confirm-inner {
		max-width: var(--dialog-width);
		width: 100%;
		padding: var(--space-4);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	.sj-confirm-inner h1 {
		margin: 0;
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.sj-confirm-page :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}
	.sj-confirm-page :global(.sj-dialog__footer .sj-btn) {
		white-space: normal;
		overflow-wrap: anywhere;
		height: auto;
		min-height: var(--control-height);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-confirm-page :global(.sj-dialog__footer .sj-btn),
		.sj-confirm-page :global(.sj-dialog__close) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}
</style>
