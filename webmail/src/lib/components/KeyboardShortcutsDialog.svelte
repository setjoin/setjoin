<svelte:options runes={true} />

<script lang="ts">
	import { Dialog } from '$lib/components/ui';
	import { tomorrowMorning } from '$lib/stores/tagHelpers';
	import { t } from '$lib/i18n';
	import {
		SHORTCUT_CATEGORIES,
		formatShortcutParts,
		isApplePlatform,
		shortcutsForCategory,
		type ShortcutCategory,
	} from '$lib/shortcuts/registry';
	import { user } from '$lib/stores/auth';
	import { jmapSession } from '$lib/stores/session';
	import type { AppId } from '$lib/types/jmap';

	interface Props {
		open: boolean;
		onclose?: () => void;
		guest?: boolean;
		enabledApps?: AppId[];
		apple?: boolean;
	}

	let {
		open = false,
		onclose,
		guest = false,
		enabledApps,
		apple = isApplePlatform(),
	}: Props = $props();

	const uid = $props.id();

	let guestSession = $derived(guest || $user?.accountType === 'guest' || $jmapSession?.isGuest === true);

	let visibleCategories = $derived.by((): ShortcutCategory[] => {
		return SHORTCUT_CATEGORIES.filter((cat) => {
			if (cat === 'global') return true;
			if (cat === 'mail') {
				if (guestSession) return false;
				return enabledApps ? enabledApps.includes('mail') : true;
			}
			if (cat === 'meet') {
				return enabledApps ? enabledApps.includes('meet') : true;
			}
			return true;
		});
	});
</script>

<Dialog {open} title={t('shortcuts.title')} wide focusableBody onClose={() => onclose?.()}>
	<p class="shortcuts-intro">{t('shortcuts.subtitle')}</p>
	<div class="shortcuts-grid">
		{#each visibleCategories as category (category)}
			{@const headingId = `${uid}-cat-${category}`}
			<section class="shortcuts-section" aria-labelledby={headingId}>
				<h3 id={headingId} class="shortcuts-heading">{t(`shortcuts.category.${category}`)}</h3>
				<dl class="shortcuts-list">
					{#each shortcutsForCategory(category) as item (item.id)}
						<div class="shortcut-row">
							<dt class="shortcut-label">{t(item.labelKey)}{#if item.id === 'mail.snooze'} · {tomorrowMorning().getHours()}:00{/if}</dt>
							<dd class="shortcut-keys">
								{#each formatShortcutParts(item, apple) as keyCap, i (`${item.id}-${i}`)}
									<kbd class="shortcut-kbd">{keyCap}</kbd>
								{/each}
							</dd>
						</div>
					{/each}
				</dl>
			</section>
		{/each}
	</div>
</Dialog>

<style>
	.shortcuts-intro {
		margin: 0 0 var(--space-4);
		color: var(--text-caption);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	.shortcuts-grid {
		display: flex;
		flex-direction: column;
		gap: var(--space-5);
	}

	.shortcuts-section {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.shortcuts-heading {
		margin: 0;
		padding-bottom: var(--space-1);
		border-bottom: 1px solid var(--border-subtle);
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-caption);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
	}

	.shortcuts-list {
		margin: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.shortcut-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-1) 0;
	}

	.shortcut-label {
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	.shortcut-keys {
		margin: 0;
		display: flex;
		align-items: center;
		gap: var(--space-1);
		flex-shrink: 0;
	}

	.shortcut-kbd {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: var(--space-6);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-default);
		background: var(--surface-sunken);
		color: var(--text-secondary);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		line-height: 1.2;
	}
</style>
