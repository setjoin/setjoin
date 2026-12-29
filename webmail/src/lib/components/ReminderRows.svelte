<svelte:options runes={true} />

<script lang="ts">
	import { Button, IconButton } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import type { RemindersStore } from '$lib/stores/reminders.svelte';
	import type { Reminder } from '$lib/jmap/client';

	let { store, reminderKey }: {
		store: RemindersStore;
		reminderKey: (reminder: Reminder) => string;
	} = $props();

	function iconFor(sourceType: Reminder['sourceType']): 'CalendarClock' | 'SquareCheck' | 'Flag' | 'BellRing' {
		switch (sourceType) {
			case 'event': return 'CalendarClock';
			case 'task': return 'SquareCheck';
			case 'flag': return 'Flag';
			default: return 'BellRing';
		}
	}
</script>

<header class="rw-header">
	<h2 class="rw-title">{t('reminders.title')}</h2>
	<Button variant="ghost" size="sm" onclick={() => store.dismissAll()}>{t('reminders.dismissAll')}</Button>
</header>
<ul class="rw-list">
	{#each store.list as r (reminderKey(r))}
		<li class="rw-item">
			<div class="rw-icon"><Icon name={iconFor(r.sourceType)} size={16} /></div>
			<div class="rw-body">
				<!-- TEXT only — reminder title/body are user/shared-calendar-controlled; never {@html}. -->
				<div class="rw-item-title">{r.title}</div>
				{#if r.body}<div class="rw-item-desc">{r.body}</div>{/if}
				<div class="rw-actions">
					<Button variant="ghost" size="sm" aria-label={`${t('reminders.snooze.5m')} — ${r.title}`} onclick={() => store.snooze(r.id, '5m')}>{t('reminders.snooze.5m')}</Button>
					<Button variant="ghost" size="sm" aria-label={`${t('reminders.snooze.1h')} — ${r.title}`} onclick={() => store.snooze(r.id, '1h')}>{t('reminders.snooze.1h')}</Button>
					<Button variant="ghost" size="sm" aria-label={`${t('reminders.snooze.tomorrow')} — ${r.title}`} onclick={() => store.snooze(r.id, 'tomorrow')}>{t('reminders.snooze.tomorrow')}</Button>
				</div>
			</div>
			<IconButton label={`${t('reminders.dismiss')} — ${r.title}`} variant="ghost" size="sm" onclick={() => store.dismiss(r.id)}>
				<Icon name="X" size={14} />
			</IconButton>
		</li>
	{/each}
</ul>
