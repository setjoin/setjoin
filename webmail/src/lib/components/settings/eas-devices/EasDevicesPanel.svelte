<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick, untrack } from 'svelte';
	import { Badge, Button, Dialog, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { messages } from './copy';
	import {
		canSubmit, confirmationWord, openWipePanel, posture,
		type EasDevice, type RequestWipe, type WipeResult
	} from './partnership';

	let { devices, onRequestWipe }: {
		/** Replace on scope or grant changes. Null withdraws the entire list. */
		devices: readonly EasDevice[] | null;
		onRequestWipe?: RequestWipe;
	} = $props();

	const uid = $props.id();
	const confirmationId = `${uid}-confirmation`;
	const copy = $derived(messages[$locale]);
	const { reconcile, transition } = openWipePanel();
	let model = $state.raw(untrack(() => reconcile(devices)));
	let canRequest = $state(untrack(() => typeof onRequestWipe === 'function'));
	let prevKey: RequestWipe | undefined;
	let controller: AbortController | undefined;
	let heading: HTMLHeadingElement;
	const reviewing = $derived(model.flow.phase === 'confirming' ? model.flow : null);

	function syncDevices() {
		const current = devices;
		const request = onRequestWipe;
		const previous = untrack(() => model);
		const next = reconcile(current, previous, prevKey === request);
		prevKey = request;
		canRequest = typeof request === 'function';
		model = next;
		if (next.flow === previous.flow) return;
		controller?.abort();
		controller = undefined;
		if (previous.flow.phase === 'confirming') void restoreFocus();
	}

	$effect.pre(syncDevices);
	onDestroy(() => controller?.abort());

	async function restoreFocus() {
		await tick();
		// The dialog trap restores its opener unless that action has disappeared.
		if (document.activeElement === document.body) heading?.focus();
	}

	function review(device: EasDevice) {
		if (canRequest) model = transition(model, { type: 'review', device });
	}

	function cancel() {
		model = transition(model, { type: 'cancel' });
	}

	async function submit() {
		// The host can replace the grant or handler before the pending pre-effect runs.
		syncDevices();
		const send = prevKey;
		if (typeof send !== 'function' || !canSubmit(model)) return;
		// A reset can change the field without dispatching an input event.
		const field = document.getElementById(confirmationId);
		model = transition(model, { type: 'input', value: field instanceof HTMLInputElement ? field.value : '' });
		model = transition(model, { type: 'submit' });
		const request = model.flow;
		if (request.phase !== 'sending') return;

		const { deviceId, enrollmentId } = request.device;
		controller = new AbortController();
		const { signal } = controller;
		void restoreFocus();
		let result: WipeResult | 'uncertain';
		try {
			result = await send({ deviceId, enrollmentId }, signal);
		} catch {
			result = 'uncertain';
		}
		if (signal.aborted) return;
		// A queued result can run before the pre-effect retires a replaced request.
		syncDevices();
		if (signal.aborted) return;
		controller = undefined;
		model = transition(model, { type: 'result', request, result });
	}
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
	{#if !model.rows?.length}
		<p role="status" aria-live="polite" aria-atomic="true">{model.rows ? copy.empty : copy.unavailable}</p>
	{:else}
		<ul>
			{#each model.rows as device, i (device.enrollmentId)}
				{@const view = posture(model, device)}
				<li>
					<div class="summary">
						<h3 id="{uid}-device-{i}"><bdi dir="ltr">{device.deviceId}</bdi></h3>
						{#if canRequest && view.eligible}
							<Button variant="secondary" aria-haspopup="dialog"
								aria-labelledby="{uid}-review-{i} {uid}-device-{i}"
								disabled={model.flow.phase === 'sending'}
								onclick={(event) => {
									event.currentTarget.focus();
									review(device);
								}}
							><span id="{uid}-review-{i}">{copy.review}</span></Button>
						{/if}
					</div>
					<div role="status" aria-live="polite" aria-atomic="true" aria-labelledby="{uid}-device-{i}">
						<dl>
							<div>
								<dt>{copy.partnership}</dt>
								<dd class:danger={view.closed || view.partnership === 'uncertain'}>{copy[view.partnership]}</dd>
							</div>
							<div>
								<dt>{copy.policy}</dt>
								<dd>
									<Badge dot label={copy[view.policy]}
										variant={view.policy === 'compliant' ? 'success' : view.policy === 'inactive' ? 'danger' : 'warning'} />
								</dd>
							</div>
						</dl>
						{#if view.closed}
							{#if view.partnership === 'wipeAcknowledged'}<p>{copy.receipt}</p>{/if}
							<p>{copy.closed}</p>
						{:else if view.local && view.local !== 'sending'}
							<p class:danger={view.local === 'rejected'}>{copy[view.local]}</p>
						{:else if view.local !== 'sending' && !view.fenced && (!canRequest || !view.eligible)}
							<p>{copy.readOnly}</p>
						{/if}
					</div>
				</li>
			{/each}
		</ul>
	{/if}

	{#if reviewing}
		{@const draft = reviewing}
		<Dialog open title={copy.dialog} onClose={cancel}>
			{#snippet children()}
				<!-- The reducer must receive the actual input and recheck it at submit time. -->
				<p class="warning" id="{uid}-warning">{copy.warning(draft.device.deviceId)}</p>
				<Input id={confirmationId} mono label={copy.instruction(confirmationWord(draft.device))}
					aria-describedby="{uid}-warning" autocomplete="off" autocapitalize="off" spellcheck={false}
					value={draft.typed}
					oninput={(event) => {
						model = transition(model, { type: 'input', value: event.currentTarget.value });
					}} />
			{/snippet}
			{#snippet footer()}
				<div class="actions">
					<Button variant="secondary" onclick={cancel}>{copy.cancel}</Button>
					<Button variant="danger" disabled={!canSubmit(model)} onclick={() => void submit()}>
						{copy.submit}
					</Button>
				</div>
			{/snippet}
		</Dialog>
	{/if}
</section>

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		letter-spacing: var(--tracking-heading);
	}
	h3 {
		font-family: var(--font-mono);
		font-size: var(--text-md);
	}
	h2, h3 {
		font-weight: var(--weight-semibold);
	}
	ul {
		padding: 0;
		list-style: none;
	}
	li {
		padding-block: var(--space-4);
	}
	li + li {
		border-block-start: thin solid var(--border-default);
	}
	.summary, .actions, dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: center;
	}
	.summary {
		justify-content: space-between;
	}
	.actions {
		justify-content: flex-end;
	}
	dl {
		align-items: flex-start;
		column-gap: var(--space-8);
		margin-block-start: var(--space-2);
	}
	dt, p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	dd {
		font-weight: var(--weight-medium);
	}
	dd :global(.badge) {
		height: auto;
		font-size: var(--text-sm);
		white-space: normal;
	}
	p {
		margin-block-start: var(--space-2);
	}
	.danger {
		color: var(--danger-fg);
	}
	.warning {
		margin: 0 0 var(--space-4);
		color: var(--text-primary);
	}
</style>
