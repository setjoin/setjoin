<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { page } from '$app/state';
	import { locale, t } from '$lib/i18n';
	import { Button, Card } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { QuickCommands, quickCommandAccess, type QuickCommand } from '$lib/stores/quickCommands.svelte';
	import { messages } from './copy';

	let { current }: { current: () => boolean } = $props();
	const copy = $derived(messages[$locale]);
	const access = $derived(page.url.searchParams.get('mbx') ? null : $quickCommandAccess);
	const preferences = $derived(access ? createPreferences(access) : null);
	let controls = $state<HTMLDivElement>();

	function createPreferences(scope: NonNullable<typeof access>) {
		return new QuickCommands(scope.key, () => current() && scope === access ? scope.allowed : []);
	}

	function label(id: QuickCommand) {
		return t(id === 'compose' ? 'compose.title' : `app.${id}`);
	}

	async function change(prefs: QuickCommands, id: QuickCommand, action: 'pin' | 'unpin' | 'up' | 'down') {
		if (!current() || prefs !== preferences) return;
		if (action === 'pin') prefs.pin(id);
		else if (action === 'unpin') prefs.unpin(id);
		else prefs.move(id, action === 'up' ? -1 : 1);

		await tick();
		if (!current() || prefs !== preferences || !controls) return;
		const row = controls.querySelector<HTMLElement>(`[data-command="${id}"]`);
		const preferred = action === 'pin' ? 'unpin' : action;
		const button = row?.querySelector<HTMLButtonElement>(`[data-action="${preferred}"]:enabled`)
			?? row?.querySelector<HTMLButtonElement>('button:enabled');
		button?.focus();
	}
</script>

{#each preferences ? [preferences] : [] as prefs (prefs)}
	<Card title={copy.pins}>
		<div class="commands" bind:this={controls}>
			<p>{copy.pinsHint}</p>
			{#if prefs.unsaved}
				<p role="alert">{copy.pinsFailed}</p>
			{/if}
			<ol aria-label={copy.pins} aria-live="polite">
				{#each prefs.pinned as id, index (id)}
					{@const name = label(id)}
					<li data-command={id}>
						<span>{index + 1}</span>
						<strong>{name}</strong>
						<div class="buttons">
							<Button variant="ghost" size="sm" aria-label={copy.up(name)} data-action="up"
								disabled={index === 0} onclick={() => change(prefs, id, 'up')}>
								<Icon name="ChevronUp" size={16} />
							</Button>
							<Button variant="ghost" size="sm" aria-label={copy.down(name)} data-action="down"
								disabled={index === prefs.pinned.length - 1} onclick={() => change(prefs, id, 'down')}>
								<Icon name="ChevronDown" size={16} />
							</Button>
							<Button variant="ghost" size="sm" data-action="unpin" onclick={() => change(prefs, id, 'unpin')}>
								{copy.unpin(name)}
							</Button>
						</div>
					</li>
				{/each}
			</ol>
			{#if !prefs.pinned.length}
				<p>{copy.pinsEmpty}</p>
			{/if}
			<div class="buttons">
				{#each prefs.available as id (id)}
					<span data-command={id}>
						<Button variant="secondary" size="sm" onclick={() => change(prefs, id, 'pin')}>
							<Icon name="Pin" size={14} />{copy.pin(label(id))}
						</Button>
					</span>
				{/each}
			</div>
			<Button variant="ghost" size="sm" onclick={() => {
				if (current() && preferences === prefs) prefs.reset();
			}}>{copy.reset}</Button>
		</div>
	</Card>
{/each}

<style>
	.commands {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	p, ol { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); }
	ol { width: 100%; padding: 0; }
	li, .buttons {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	li { border-bottom: 1px solid var(--border-subtle); padding-block: var(--space-1); }
	li span { min-width: var(--space-5); font-variant-numeric: tabular-nums; }
	strong { flex: 1; color: var(--text-primary); font-weight: var(--weight-medium); }
	.buttons:empty, ol:empty { display: none; }
</style>
