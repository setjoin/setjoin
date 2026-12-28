<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Sharing preview',
		hint: 'This example uses a sample event. Your sharing settings stay unchanged.',
		defaults: 'By default, viewers see only Free, Busy, Tentative or Out of office (OOF).',
		level: 'Preview visibility',
		BusyOnly: 'Availability only',
		Limited: 'Limited details',
		Full: 'Full details',
		warnLimited: 'Limited details would reveal the subject and location to authorized people in your organization.',
		warnFull: 'Full details would reveal the subject, location and attendee list to authorized people in your organization.',
		confirm: 'Show sample details',
		local: 'People in your organization with detail access',
		restricted: 'People outside your organization or without detail access',
		Free: 'Free', Busy: 'Busy', Tentative: 'Tentative', OOF: 'Out of office',
		subject: 'Project review', location: 'Room A', attendees: ['Alex', 'Sam']
	};
	const copy = {
		en,
		zh: {
			title: '共享预览',
			hint: '此预览使用示例日程。您的共享设置不会更改。',
			defaults: '默认情况下，查看者只能看到空闲、忙碌、暂定或外出（OOF）。',
			level: '预览可见范围',
			BusyOnly: '仅显示忙闲状态',
			Limited: '有限详情',
			Full: '完整详情',
			warnLimited: '共享有限详情会让组织内获授权的人员看到日程主题和地点。',
			warnFull: '共享完整详情会让组织内获授权的人员看到日程主题、地点和参与者名单。',
			confirm: '显示示例详情',
			local: '组织内有权查看详情的人员',
			restricted: '组织外或无权查看详情的人员',
			Free: '空闲', Busy: '忙碌', Tentative: '暂定', OOF: '外出',
			subject: '项目评审', location: '会议室 A', attendees: ['小林', '小陈']
		},
		de: {
			title: 'Freigabevorschau',
			hint: 'Die Vorschau verwendet einen Beispieltermin. Ihre Freigabeeinstellungen bleiben unverändert.',
			defaults: 'Standardmäßig sehen andere nur Frei, Gebucht, Mit Vorbehalt oder Abwesend (OOF).',
			level: 'Sichtbarkeit in der Vorschau',
			BusyOnly: 'Nur Verfügbarkeit',
			Limited: 'Eingeschränkte Details',
			Full: 'Alle Details',
			warnLimited: 'Mit eingeschränkten Details sehen berechtigte Personen in Ihrer Organisation Betreff und Ort.',
			warnFull: 'Mit allen Details sehen berechtigte Personen in Ihrer Organisation Betreff, Ort und die Teilnehmerliste.',
			confirm: 'Beispieldetails anzeigen',
			local: 'Personen in Ihrer Organisation mit Zugriff auf Details',
			restricted: 'Externe Personen oder Personen ohne Zugriff auf Details',
			Free: 'Frei', Busy: 'Gebucht', Tentative: 'Mit Vorbehalt', OOF: 'Abwesend',
			subject: 'Projektbesprechung', location: 'Raum A', attendees: ['Alex', 'Sam']
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { projectFreeBusy, requestVisibility, type VisibilityPreview } from '$lib/calendar/freeBusyPrivacy';
	import { Button, Card, Select } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	const id = $props.id();
	const text = $derived(copy[$locale]);
	let preview = $state.raw<VisibilityPreview>({ current: 'BusyOnly', pending: null });
	const sample = $derived({
		status: 'Busy', privacy: 'public',
		subject: text.subject, location: text.location, attendees: text.attendees
	} as const);
	// Both viewers are fictional. A selection never changes either viewer's grant.
	const examples = $derived([
		{ label: text.local, slot: projectFreeBusy(sample, preview.current, { sameTenant: true, grant: 'Full' }) },
		{ label: text.restricted, slot: projectFreeBusy(sample, preview.current, { sameTenant: false, grant: 'None' }) }
	]);

	function choose(value: string) {
		preview = requestVisibility(preview.current, value);
	}

	function finish(confirmed: boolean) {
		if (!preview.pending) return;
		preview = { current: confirmed ? preview.pending : preview.current, pending: null };
		document.getElementById(id)?.focus();
	}
</script>

<div class="preview">
	<Card title={text.title}>
		<div class="body">
			<p>{text.hint}</p>
			<p>{text.defaults}</p>
			<Select {id} label={text.level} bind:value={() => preview.pending ?? preview.current, choose}
				options={[
					{ value: 'BusyOnly', label: text.BusyOnly },
					{ value: 'Limited', label: text.Limited },
					{ value: 'Full', label: text.Full }
				]} />
			{#if preview.pending}
				<div class="warning">
					<p role="alert" id="{id}-warning">
						{preview.pending === 'Full' ? text.warnFull : text.warnLimited}
					</p>
					<div class="actions">
						<Button variant="secondary" onclick={() => finish(false)}>{t('common.cancel')}</Button>
						<Button aria-describedby="{id}-warning" onclick={() => finish(true)}>{text.confirm}</Button>
					</div>
				</div>
			{/if}
			<dl aria-live="polite" aria-atomic="true">
				{#each examples as { label, slot } (label)}
					{#if slot}
						{@const fields = [text[slot.status], slot.subject, slot.location, slot.attendees?.join(', ')]}
						<div>
							<dt>{label}</dt>
							<dd><bdi dir="auto">{fields.filter(Boolean).join(' · ')}</bdi></dd>
						</div>
					{/if}
				{/each}
			</dl>
		</div>
	</Card>
</div>

<style>
	.preview { margin-block-start: var(--space-3); }
	.body {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
	}
	p, dl, dd { margin: 0; }
	p, dd { color: var(--text-secondary); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 28ch), 1fr));
		gap: var(--space-3);
	}
	dt { font-weight: var(--weight-semibold); }
	.warning {
		padding: var(--space-3);
		background: var(--warning-bg);
		border-inline-start: var(--space-1) solid var(--warning-solid);
	}
	.warning p { color: var(--text-primary); }
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-block-start: var(--space-2);
	}
	.actions :global(button) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.body :global(select), .actions :global(button) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.warning { border-color: Highlight; }
		p, dd, .warning p { color: CanvasText; }
	}
</style>
