<svelte:options runes={true} />

<!--
	/book/confirm — the PUBLIC email-verification + cancel landing (feature #6).
	?token=<verify token> completes the double opt-in (creates the calendar
	event + sends the iTIP invite server-side). A cancellation link opens a
	review step before any cancellation. Standalone: no app shell, no session/JMAP
	fetch. The raw cancel token is only ever seen here (from the confirm
	response) or via a link the booker saved — nothing else on this surface
	exposes it (see internal/booking/public.go's handleConfirm).
-->

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { page } from '$app/state';
	import { Card, Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { confirmBooking, cancelBooking } from '$lib/api/publicBooking';

	type Status = 'confirming' | 'confirmed' | 'cancelReady' | 'cancelling' | 'cancelled' | 'invalid';
	let status = $state<Status>('confirming');
	let cancelToken = $state('');
	let reviewing = $state(false);
	const cancelButtonId = $props.id();

	onMount(async () => {
		const verifyToken = page.url.searchParams.get('token');
		const cancelParam = page.url.searchParams.get('cancel');

		if (cancelParam) {
			cancelToken = cancelParam;
			status = 'cancelReady';
			reviewing = true;
			return;
		}

		if (!verifyToken) {
			status = 'invalid';
			return;
		}
		try {
			const result = await confirmBooking(verifyToken);
			cancelToken = result.cancelToken ?? '';
			status = 'confirmed';
		} catch {
			status = 'invalid';
		}
	});

	async function dismissReview() {
		reviewing = false;
		// A direct email landing has no previously focused trigger to restore.
		await tick();
		document.getElementById(cancelButtonId)?.focus();
	}

	async function cancelNow() {
		if (!reviewing || !cancelToken) return;
		const target = cancelToken;
		reviewing = false;
		cancelToken = '';
		status = 'cancelling';
		try {
			await cancelBooking(target);
			status = 'cancelled';
		} catch {
			status = 'invalid';
		}
	}
</script>

<svelte:head><title>{t('booking.public.pickSlot')} · setjoin</title></svelte:head>

<div class="sj-confirm-page">
	<div class="sj-confirm-inner">
		<Card>
			<div role="status" aria-live="polite">
				{#if status === 'confirming'}
					<p>{t('booking.public.confirming')}</p>
				{:else if status === 'cancelling'}
					<p>{t('booking.public.cancelling')}</p>
				{:else if status === 'confirmed' || status === 'cancelReady'}
					<p class="sj-confirm-ok">{t(status === 'confirmed' ? 'booking.public.confirmed' : 'booking.public.notCancelled')}</p>
					{#if cancelToken}
						<Button id={cancelButtonId} variant="secondary" aria-haspopup="dialog" onclick={() => (reviewing = true)}>
							{t('booking.public.cancelBooking')}
						</Button>
					{/if}
				{:else if status === 'cancelled'}
					<p>{t('booking.public.cancelled')}</p>
				{:else}
					<p class="sj-confirm-error">{t('booking.public.tokenInvalid')}</p>
				{/if}
			</div>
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
		max-width: 420px;
		width: 100%;
		padding: 16px;
	}
	.sj-confirm-ok {
		color: var(--text-primary);
		font-weight: 500;
	}
	.sj-confirm-error {
		color: var(--danger-fg);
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
