<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';

	type Request = { runId: string; folderId: string };
	type Receipt = Request & { outcome: 'saved'; draftId: string; fileName: string };
	type Verification = Receipt | (Request & { outcome: 'missing' | 'conflict' });

	interface RunnerOptions {
		/** Stable across retries and reloads, scoped to the owner, workbook revision and destination. */
		runId: string;
		workbookName: string;
		formulaErrors: number | null;
		approver: string | null;
		draftFolder: { id: string; name: string } | null;
		/** Restored from the host's durable run record, including writes without a receipt. */
		interrupted: boolean;
		/** Checkpoint before writing, recheck approval and save idempotently by runId. */
		onGenerate: (request: Request) => Promise<Receipt>;
		/** Read only. Report missing only when there is no saved or pending write. */
		onVerify: (request: Request) => Promise<Verification>;
	}

	let {
		runId, workbookName, formulaErrors, approver, draftFolder, interrupted, onGenerate, onVerify
	}: RunnerOptions = $props();

	type Phase = 'idle' | 'generating' | 'interrupted' | 'verifying' | 'uncertain'
		| 'conflict' | 'missing' | 'complete';

	class Run {
		phase = $state<Phase>('idle');
		destination = $state<string>();
		history = $state<string[]>([]);
		expanded = $state(true);
		verificationStale = false;
		readonly id: string;
		constructor(id: string) {
			this.id = id;
		}

		record(next: Phase, message: string) {
			this.phase = next;
			this.history.push(message);
		}
	}

	const uid = $props.id();
	// Compare the primitive key first so refreshing other inputs cannot reset a run.
	const identity = $derived(runId);
	const run = $derived(new Run(identity));
	const folderId = $derived(draftFolder?.id ?? '');
	const changedFolder = $derived(run.destination !== undefined && run.destination !== folderId);
	const hasFolder = $derived(!changedFolder && Boolean(folderId.trim() && draftFolder?.name.trim()));
	const hasSource = $derived(Boolean(runId.trim() && workbookName.trim()));
	const checks = $derived([
		{
			label: 'Formula errors', passed: formulaErrors === 0,
			value: formulaErrors !== null && Number.isSafeInteger(formulaErrors) && formulaErrors >= 0
				? String(formulaErrors) : 'Unknown'
		},
		{ label: 'Approver sign-off', passed: Boolean(approver?.trim()), value: approver?.trim() || 'Required' },
		{ label: 'Draft folder', passed: hasFolder, value: hasFolder ? draftFolder?.name : 'Required' }
	]);
	const passed = $derived(checks.filter(check => check.passed).length);
	const ready = $derived(hasSource && passed === checks.length);
	const recovering = $derived(['interrupted', 'verifying', 'uncertain', 'conflict'].includes(run.phase)
		|| (run.phase === 'idle' && interrupted));
	const canGenerate = $derived(ready && !recovering && (run.phase === 'idle' || run.phase === 'missing'));
	const canVerify = $derived(recovering && run.phase !== 'verifying' && hasSource && hasFolder);
	const guidance = $derived(!hasSource ? 'Workbook details are unavailable.'
		: ready ? 'Ready to generate one PDF draft.' : 'Complete the workbook checks to generate a draft.');
	const status = $derived.by(() => {
		if (run.phase === 'idle') return interrupted ? 'Run interrupted. Verify the draft folder.' : guidance;
		const latest = run.history[run.history.length - 1];
		if (changedFolder && !recovering) return 'Restore the original draft folder for this run.';
		if (run.phase === 'missing') return `${latest} ${guidance}`;
		if (recovering && (!hasSource || !hasFolder)) return 'Restore the original workbook and draft folder to verify.';
		return latest;
	});

	let toggle = $state<HTMLButtonElement>();
	let announcement = $state<HTMLParagraphElement>();
	let generate = $state<HTMLButtonElement>();
	let verify = $state<HTMLButtonElement>();

	let prevKey: Run | undefined;
	$effect.pre(() => {
		const key = interrupted ? run : undefined;
		if (key && key !== prevKey && run.phase === 'verifying') run.verificationStale = true;
		if (key && key !== prevKey && (run.phase === 'idle' || run.phase === 'missing')) {
			run.record('interrupted', 'Run interrupted. Verify the draft folder before trying again.');
		}
		prevKey = key;
		if (run.phase === 'interrupted' && hasFolder) run.destination ??= folderId;
	});

	function collapse(event: KeyboardEvent) {
		if (event.key !== 'Escape' || !run.expanded) return;
		event.preventDefault();
		event.stopPropagation();
		run.expanded = false;
		toggle?.focus();
	}

	async function perform(action: 'generate' | 'verify') {
		const checking = action === 'verify';
		if (checking ? !canVerify : !canGenerate) return;
		const current = run;
		current.destination ??= folderId;
		const request = { runId, folderId };
		if (checking) current.verificationStale = false;
		if (document.activeElement === (checking ? verify : generate)) announcement?.focus();
		if (checking) current.record('verifying', 'Checking for an existing PDF draft…');
		else current.record('generating', 'Generating the PDF draft…');

		try {
			const result = checking ? await onVerify(request) : await onGenerate(request);
			if (run !== current) return;
			if (result.runId !== current.id || result.folderId !== request.folderId || folderId !== request.folderId) {
				current.record('conflict', 'The result does not match this run and folder. Check the original destination.');
			} else if (result.outcome === 'saved' && typeof result.draftId === 'string' && result.draftId.trim()
				&& typeof result.fileName === 'string' && /^[^/\\\p{Cc}]+\.pdf$/iu.test(result.fileName)) {
				current.record('complete', `${checking ? 'Verified' : 'Saved'} ${result.fileName}. Nothing was sent.`);
			} else if (checking && result.outcome === 'missing' && !current.verificationStale) {
				current.record('missing', 'No draft was found.');
			} else {
				current.record('conflict', 'Could not confirm a single PDF. Review the draft folder and verify again.');
			}
		} catch {
			if (run !== current) return;
			current.record('uncertain', checking
				? 'Verification failed. Check the folder again before retrying.'
				: 'Generation was interrupted. A draft may already exist.');
		}

		if (current.phase === 'uncertain' || current.phase === 'conflict') current.expanded = true;
		await tick();
		if (run !== current || document.activeElement !== announcement) return;
		if (canGenerate) generate?.focus();
		else if (canVerify && current.expanded) verify?.focus();
	}
</script>

<section class="runner" aria-labelledby="{uid}-title">
	<header>
		<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none"
			stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
			<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6M8 13h8M8 17h5" />
		</svg>
		<div>
			<h2 id="{uid}-title">Monthly report PDF draft</h2>
			<p>{workbookName.trim() || 'Workbook unavailable'}</p>
		</div>
	</header>

	<div class="columns">
		<div>
			<h3 id="{uid}-checks">Workbook checks <span>{passed} of {checks.length} passed</span></h3>
			<ul aria-labelledby="{uid}-checks">
				{#each checks as check (check.label)}
					<li class:passed={check.passed}>
						<svg aria-hidden="true" width="18" height="18" viewBox="0 0 20 20" fill="none"
							stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
							<circle cx="10" cy="10" r="8" />
							<path d={check.passed ? 'M6 10l3 3 5-6' : 'M10 6v5m0 3h.01'} />
						</svg>
						{check.label}
						<strong>{check.value}</strong>
					</li>
				{/each}
			</ul>
		</div>
		<div>
			<h3 id="{uid}-timeline">Run timeline</h3>
			<ol aria-labelledby="{uid}-timeline">
				{#each run.history as entry, index (index)}
					<li aria-current={index === run.history.length - 1 ? 'step' : undefined}>{entry}</li>
				{:else}
					<li aria-current="step">{interrupted ? 'Interrupted' : 'Awaiting generation'}</li>
				{/each}
			</ol>
		</div>
	</div>

	<p role="status" aria-live="polite" aria-atomic="true" tabindex="-1" bind:this={announcement}>
		{status}
	</p>
	{#if recovering}
		<section class="recovery" aria-labelledby="{uid}-recovery">
			<h3 id="{uid}-recovery">
				<button type="button" bind:this={toggle} aria-expanded={run.expanded}
					aria-controls="{uid}-details" onkeydown={collapse} onclick={() => run.expanded = !run.expanded}>
					<svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none"
						stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
						<path d={run.expanded ? 'M3 6l5 5 5-5' : 'M6 3l5 5-5 5'} />
					</svg>
					Resume interrupted run
				</button>
			</h3>
			<div id="{uid}-details" hidden={!run.expanded}>
				<p id="{uid}-help">Verify the original folder first. If the PDF is missing, you can generate it again.</p>
				<button type="button" class="primary" bind:this={verify} aria-describedby="{uid}-help"
					disabled={!canVerify} onkeydown={collapse} onclick={() => void perform('verify')}>
					{run.phase === 'verifying' ? 'Verifying…' : 'Verify draft'}
				</button>
			</div>
		</section>
	{/if}
	<footer>
		<p id="{uid}-scope">Saves one PDF in the draft folder. Nothing is sent.</p>
		<button type="button" class="primary" bind:this={generate} disabled={!canGenerate}
			aria-describedby="{uid}-scope" onclick={() => void perform('generate')}>
			{run.phase === 'generating' ? 'Generating…' : 'Generate Draft'}
		</button>
	</footer>
</section>

<style>
	.runner {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	h2, h3, p, ul, ol { margin: 0; padding: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	p, h3 span, ol { color: var(--text-secondary); }
	h3 span { font-size: var(--text-sm); font-weight: var(--weight-regular); }
	header, footer, h3, li, button {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	footer, h3 { flex-wrap: wrap; justify-content: space-between; }
	footer { border-top: 1px solid var(--border-default); padding-top: var(--space-3); }
	svg { flex: none; color: var(--text-accent); }
	.columns {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 32ch), 1fr));
		gap: var(--space-6);
	}
	ul, ol { margin-top: var(--space-2); list-style: none; }
	li { min-height: var(--row-height); }
	ul li { flex-wrap: wrap; border-bottom: 1px solid var(--border-subtle); }
	strong { margin-inline-start: auto; }
	li svg { color: var(--warning-fg); }
	.passed svg { color: var(--success-fg); }
	ol li::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	[aria-current], [role="status"] { color: var(--text-primary); font-weight: var(--weight-medium); }
	[aria-current]::before { background: var(--accent); }
	.recovery {
		padding: var(--space-3);
		background: var(--surface-page);
		border: 1px solid var(--border-default);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		border-radius: var(--radius-md);
	}
	.recovery p { margin-block: var(--space-2) var(--space-3); }
	button {
		min-height: var(--control-height);
		padding: var(--space-1) var(--space-3);
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		color: inherit;
		background: transparent;
		font: inherit;
		cursor: pointer;
	}
	button:hover:enabled { background: var(--surface-hover); }
	button:active:enabled { background: var(--surface-pressed); }
	.primary { background: var(--accent); color: var(--text-inverse); }
	.primary:hover:enabled { background: var(--accent-solid-hover); }
	.primary:active:enabled { background: var(--accent-solid-active); }
	button:disabled { cursor: not-allowed; opacity: 0.5; }
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.runner, .recovery, button { border-color: ButtonBorder; }
		button:disabled { opacity: 1; color: GrayText; border-color: GrayText; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		ol li::before { border: 1px solid CanvasText; }
	}
</style>
