<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import { Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { impersonating, user } from '$lib/stores/auth';
	import { bindMailScope, type MailScope } from '../../(mail)/mailScope';
	import { copy } from './copy';
	import { ACTION_ORDER, PREVIEW_BYTES, evaluatePolicies, formatBytes, type Action } from './policies';

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const options = $derived(ACTION_ORDER.map(value => ({ value, label: text.actions[value] })));

	function example() {
		const actions: Action[] = ['allow', 'audit', 'quarantine', 'block'];
		return actions.map((action, index) => ({
			id: index + 1, priority: String(index * 10), action, matched: action !== 'block'
		}));
	}

	let rules = $state(example());
	const result = $derived(evaluatePolicies(rules.map(rule => ({
		...rule, priority: /^\d+$/.test(rule.priority) ? Number(rule.priority) : NaN
	}))));

	let scope = $state.raw<MailScope | null>();
	let fileInput = $state<HTMLInputElement>();
	let reader: FileReader | undefined;
	let preview = $state.raw<{ dump: string; total: number } | 'reading' | 'failed' | 'empty' | null>(null);

	function discardRead() {
		const previous = reader;
		reader = undefined;
		previous?.abort();
		preview = null;
	}

	function clearPreview() {
		discardRead();
		if (fileInput) fileInput.value = '';
	}

	function enableKeyboardScroll(node: HTMLPreElement) {
		// Keep the named byte dump reachable for native arrow and page scrolling.
		node.tabIndex = 0;
	}

	onMount(() => {
		const stop = bindMailScope(current => {
			clearPreview();
			rules = example();
			scope = current?.can('compliance.write') && get(user)?.isAdmin && !get(impersonating)
				? current : null;
		});
		return () => {
			stop();
			discardRead();
		};
	});

	function inspect(file: File | undefined) {
		discardRead();
		const owner = scope;
		if (!file || !owner?.stillCurrent()) return;
		if (!file.size) {
			preview = 'empty';
			return;
		}
		const request = new FileReader();
		reader = request;
		preview = 'reading';
		const length = Math.min(file.size, PREVIEW_BYTES);
		request.onloadend = () => {
			if (reader !== request || !owner.stillCurrent()) return;
			reader = undefined;
			const buffer = request.result;
			preview = !request.error && buffer !== null && typeof buffer !== 'string' && buffer.byteLength === length
				? { dump: formatBytes(new Uint8Array(buffer)), total: file.size }
				: 'failed';
		};
		try {
			request.readAsArrayBuffer(file.slice(0, length));
		} catch {
			reader = undefined;
			preview = 'failed';
		}
	}
</script>

<div class="policies" lang={$locale}>
	<h1>{text.title}</h1>
	{#if scope === null}
		<p role="alert">{text.denied}</p>
	{:else if scope}
		<section aria-labelledby="{uid}-order">
			<header>
				<h2 id="{uid}-order">{text.heading}</h2>
				<Button variant="secondary" onclick={() => { rules = example(); }}>{text.reset}</Button>
			</header>
			<p>{text.hint}</p>
			<div class="simulation">
				<div>
					{#each rules as rule (rule.id)}
						{@const invalid = !result.ok && result.ids.includes(rule.id) ? result.error : null}
						<div class="rule">
							<Checkbox label={text.match(rule.id)} bind:checked={rule.matched} />
							<Input label={text.priority} aria-label="{text.priority} · {text.rule(rule.id)}"
								inputmode="numeric" bind:value={rule.priority}
								aria-invalid={!!invalid && invalid !== 'invalidRule'}
								aria-describedby={invalid && invalid !== 'invalidRule' ? uid + '-error' : undefined} />
							<Select label={text.action} aria-label="{text.action} · {text.rule(rule.id)}"
								aria-invalid={invalid === 'invalidRule'}
								aria-describedby={invalid === 'invalidRule' ? uid + '-error' : undefined}
								{options} bind:value={rule.action} />
						</div>
					{/each}
				</div>
				<div class="decision">
					<h3>{text.result}</h3>
					<div>
						<p role="status" aria-atomic="true">
							{#if result.ok}
								{#if result.winner}
									<strong>{text.actions[result.winner.action]}</strong> · {text.rule(result.winner.id)}
								{:else}
									{text.noMatch}
								{/if}
							{/if}
						</p>
						<p id="{uid}-error" role="alert">{#if !result.ok}{text[result.error]}{/if}</p>
					</div>
					{#if result.ok && result.ordered.length}
						<ol aria-label={text.heading}>
							{#each result.ordered as policy (policy.id)}
								<li>{text.rule(policy.id)} · {text.actions[policy.action]} · {text.priority} {policy.priority}</li>
							{/each}
						</ol>
					{/if}
					<p>{text.order}</p>
					<p class="order">{options.map(option => option.label).join(' > ')}</p>
				</div>
			</div>
		</section>

		<section aria-labelledby="{uid}-forensics">
			<h2 id="{uid}-forensics">{text.forensics}</h2>
			<p id="{uid}-hint">{text.fileHint}</p>
			<div class="picker">
				<label for="{uid}-file">{text.file}</label>
				<input id="{uid}-file" type="file" bind:this={fileInput} aria-describedby="{uid}-hint"
					onchange={event => inspect(event.currentTarget.files?.[0])} />
				{#if preview}
					<Button variant="secondary" onclick={() => { clearPreview(); fileInput?.focus(); }}>
						{text.clear}
					</Button>
				{/if}
			</div>
			<p role="status" aria-atomic="true">
				{#if typeof preview === 'string'}
					{text[preview]}
				{:else if preview}
					{preview.total > PREVIEW_BYTES ? text.shown(PREVIEW_BYTES, preview.total) : text.size(preview.total)}
				{/if}
			</p>
			{#if preview && typeof preview !== 'string'}
				<pre role="region" aria-label={text.bytes} dir="ltr" {@attach enableKeyboardScroll}>{preview.dump}</pre>
			{/if}
		</section>
	{/if}
</div>

<style>
	.policies, section, .decision {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-3);
		min-width: 0;
	}

	.policies {
		max-width: 120ch;
		gap: var(--space-5);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h1, h2, h3, p, ol, pre {
		margin: 0;
	}

	h1 { font-size: var(--text-2xl); }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	p { color: var(--text-secondary); }
	p[role="alert"] { color: var(--danger-fg); }

	section {
		padding-block-start: var(--space-4);
		border-block-start: 1px solid var(--border-default);
	}

	header, .picker {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
	}

	header { justify-content: space-between; }

	.simulation {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 46ch), 1fr));
		gap: var(--space-5);
	}

	.rule {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 0.65fr) minmax(0, 1.25fr);
		align-items: end;
		gap: var(--space-3);
		padding-block: var(--space-2);
	}

	.rule :global(.sj-check) { min-height: var(--control-height); }
	.rule :global(.sj-field), .rule :global(.sj-select-wrap) { min-width: 0; }

	.decision, pre {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}

	strong {
		font-size: var(--text-xl);
		color: var(--accent-fg-on-subtle);
	}

	ol {
		padding-inline-start: var(--space-5);
		line-height: var(--leading-relaxed);
	}

	.order {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.picker input {
		max-width: 100%;
		min-width: 0;
		font: inherit;
	}

	pre {
		overflow: auto;
		max-height: 40vh;
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		white-space: pre;
		overflow-wrap: normal;
	}

	pre:focus-visible, .picker input:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (width <= 48em), (pointer: coarse) {
		.rule :global(.sj-check), .rule :global(.sj-input), .rule :global(.sj-select),
		.policies :global(.sj-btn), .picker input::file-selector-button {
			min-height: var(--touch-target-min);
		}
	}

	@media (width <= 30em) {
		.rule { grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); }
		.rule :global(.sj-check) { grid-column: 1 / -1; }
	}

	@media (forced-colors: active) {
		pre, .decision { border-color: currentcolor; }

		pre:focus-visible, .picker input:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
