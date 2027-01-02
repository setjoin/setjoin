<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button, Dialog, Textarea } from '$lib/components/ui';
	import {
		evaluateDlpOverridePolicy, type DlpOverrideInput, type DlpOverrideRequest
	} from '$lib/mail/dlpOverridePolicy';

	interface Finding {
		readonly id: string;
		readonly policy: string;
		/** A safe description, without the matched message content. */
		readonly description: string;
		readonly severity: 'low' | 'medium' | 'high' | 'critical';
		readonly hardBlock?: boolean;
	}

	let { open, input, findings, readOnly = false, onConfirm, onCancel }: {
		open: boolean;
		input: DlpOverrideInput;
		findings: readonly Finding[];
		readOnly?: boolean;
		/** Request independent review only. This callback never grants permission to send. */
		onConfirm: (request: DlpOverrideRequest, policyRevision: number) => void | Promise<void>;
		onCancel: () => void;
	} = $props();

	const minimum = 10;
	const maximum = 500;
	const severity = {
		low: { label: 'Low', variant: 'info' },
		medium: { label: 'Medium', variant: 'warning' },
		high: { label: 'High', variant: 'danger' },
		critical: { label: 'Critical', variant: 'danger' }
	} as const;

	function validFindings(rows: readonly Finding[]) {
		if (!Array.isArray(rows)) return false;
		const ids = new SvelteSet<string>();
		for (const row of rows) {
			if (typeof row?.id !== 'string' || !row.id.trim() || ids.has(row.id)
				|| typeof row.policy !== 'string' || !row.policy.trim()
				|| typeof row.description !== 'string' || !row.description.trim()
				|| typeof row.severity !== 'string' || !Object.hasOwn(severity, row.severity)
				|| (row.hardBlock !== undefined && typeof row.hardBlock !== 'boolean')) return false;
			ids.add(row.id);
		}
		return true;
	}

	let justification = $state('');
	let touched = $state(false);
	let submitState = $state<'idle' | 'pending' | 'submitted' | 'failed'>('idle');
	function reviewRestriction(rows: readonly Finding[]) {
		const decision = evaluateDlpOverridePolicy(input);
		if (decision.reason === 'policy-disabled' || rows.some(finding => finding.hardBlock)) {
			return 'Hard block. Policy does not allow an override.';
		}
		if (readOnly) return 'Read-only. You cannot request an override.';
		if (!rows.length || decision.reason === 'invalid-request') {
			return 'The policy findings or submission are unavailable.';
		}
		if (input.review) {
			switch (input.review.status) {
				case 'revoked': return 'The override was revoked.';
				case 'denied': return 'The override request was denied.';
				case 'pending': return 'An override request is awaiting review.';
				case 'approved': return decision.outcome === 'candidate'
					? 'Review complete. Sending remains blocked.'
					: 'The approval is no longer valid for this submission.';
			}
		}
		const reviewer = input.policy?.authorizedReviewerId;
		if (!reviewer || !Number.isSafeInteger(reviewer) || reviewer < 1 || reviewer === input.request.requesterId) {
			return 'A separate authorized DLP reviewer is required.';
		}
		return '';
	}

	// Replacing the submission, reviewer or policy invalidates even an in-flight response.
	function reviewContext() {
		const rows = validFindings(findings) ? findings : [];
		const restriction = reviewRestriction(rows);
		const draftKey = open && !restriction ? JSON.stringify([
			input.request.requestId, input.request.requesterId, input.request.submissionFingerprint,
			input.policy?.revision, input.policy?.authorizedReviewerId
		]) : null;
		return { rows, restriction, draftKey };
	}
	let context = $derived(reviewContext());
	const { rows, restriction, draftKey } = $derived(context);
	let previous: string | null = null;
	let generation = 0;
	function clearDraft() {
		generation += 1;
		justification = '';
		touched = false;
		submitState = 'idle';
	}
	$effect.pre(() => {
		if (previous !== draftKey) {
			previous = draftKey;
			clearDraft();
		}
	});

	const trimmed = $derived(justification.trim());
	const error = $derived(!trimmed ? 'Enter a justification.'
		: trimmed.length < minimum ? `Use at least ${minimum} characters after trimming spaces.`
		: justification.length > maximum ? `Use at most ${maximum} characters.` : '');
	const busy = $derived(submitState === 'pending');
	const locked = $derived(!draftKey || busy || submitState === 'submitted');

	function cancel() {
		if (busy) return;
		clearDraft();
		onCancel();
	}

	async function requestReview() {
		if (locked || error) return;
		const current = reviewContext();
		if (current.draftKey !== draftKey || !input.policy) {
			context = current;
			return;
		}
		const attempt = generation;
		submitState = 'pending';
		try {
			await onConfirm({ ...input.request, justification: trimmed }, input.policy.revision);
			if (attempt !== generation) return;
			justification = '';
			touched = false;
			submitState = 'submitted';
		} catch {
			if (attempt === generation) submitState = 'failed';
		}
	}
</script>

<Dialog {open} title="Data loss prevention" onClose={busy ? undefined : cancel} focusableBody={locked}>
	{#snippet children()}
		<div class="review" aria-busy={busy}>
			<div class="notice">
				<strong>Sending blocked</strong>
				<p role="status" aria-live="polite" aria-atomic="true">
					{#if restriction}
						{restriction}
					{:else if busy}
						Requesting review…
					{:else if submitState === 'submitted'}
						Review requested. The message has not been sent.
					{:else}
						An authorized reviewer must assess your request. Requesting review keeps this message blocked.
					{/if}
				</p>
			</div>
			{#if rows.length}
				<ul aria-label="Policy findings">
					{#each rows as finding (finding.id)}
						<li>
							<div class="policy">
								<strong dir="auto">{finding.policy}</strong>
								<Badge dot variant={severity[finding.severity].variant} label={severity[finding.severity].label} />
							</div>
							<p dir="auto">{finding.description}</p>
						</li>
					{/each}
				</ul>
			{/if}
			{#if !restriction && submitState !== 'submitted'}
				<Textarea label="Business justification" required rows={4} maxlength={maximum}
					bind:value={justification} disabled={busy} oninput={() => { touched = true; }}
					error={touched ? error : ''}
					hint={`Explain why an exception is needed. ${justification.length} of ${maximum} characters, minimum ${minimum}.`} />
			{/if}
			{#if submitState === 'failed'}
				<p class="error" role="alert">Could not request review. Check your justification and try again.</p>
			{/if}
		</div>
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" disabled={busy} onclick={cancel}>
			{submitState === 'submitted' ? 'Done' : 'Cancel'}
		</Button>
		<Button variant="primary" disabled={locked || Boolean(error)} onclick={() => void requestReview()}>
			Request override
		</Button>
	{/snippet}
</Dialog>

<style>
	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
	}
	p, ul { margin: 0; }
	.notice {
		padding: var(--space-3);
		border: 1px solid transparent;
		border-inline-start: var(--space-1) solid var(--danger-solid);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	ul { padding: 0; list-style: none; }
	li + li {
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		margin-top: var(--space-3);
	}
	.policy {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		color: var(--text-primary);
	}
	p { margin-top: var(--space-1); }
	.error { color: var(--danger-fg); }

	@media (forced-colors: active) {
		.notice { border-color: ButtonBorder; }
	}
</style>
