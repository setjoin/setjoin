<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Sidecar allowlist',
		preview: 'All apps default to off. Changes here only preview the policy and do not start apps.',
		tier: 'App tier',
		all: 'All tiers',
		CoreOfficeEngine: 'Core Office engine',
		ThirdPartySidecar: 'Third-party sidecar',
		OperatorDesktopOnly: 'Operator desktop only',
		apps: 'Apps shown',
		enable: 'Enable',
		commit: 'Commit',
		missing: 'No artifact pin',
		Approved: 'Approved',
		BlockedLicense: 'License blocked',
		BlockedCloudDep: 'Dependency blocked',
		BlockedMissingPin: 'Invalid pin',
		BlockedUnqualified: 'Unqualified',
		license: 'The app must declare MIT OR Apache-2.0.',
		dependency: 'Remove cloud, unlicensed or other forbidden dependencies.',
		pin: 'Verify the 40-digit commit SHA and 64-digit archive SHA-256. Use lowercase hex.',
		qualification: 'This release needs server approval and a clean dependency review.',
		desktop: 'Desktop apps cannot run on the server.',
	};
	const messages = {
		en,
		zh: {
			title: '边车应用允许列表',
			preview: '所有应用默认关闭。此处的更改仅用于预览策略，不会启动应用。',
			tier: '应用类别',
			all: '所有类别',
			CoreOfficeEngine: '核心办公引擎',
			ThirdPartySidecar: '第三方边车应用',
			OperatorDesktopOnly: '仅限运维人员桌面',
			apps: '显示的应用数',
			enable: '启用',
			commit: '提交',
			missing: '未锁定构件版本',
			Approved: '已批准',
			BlockedLicense: '许可证不符合要求',
			BlockedCloudDep: '依赖项不符合要求',
			BlockedMissingPin: '版本锁定信息无效',
			BlockedUnqualified: '未通过审核',
			license: '应用必须声明 MIT OR Apache-2.0 许可证。',
			dependency: '请移除云服务、未经许可或其他禁用的依赖项。',
			pin: '请核对应用的 40 位提交 SHA 和 64 位存档 SHA-256。请使用小写十六进制。',
			qualification: '此版本需要服务器批准并通过依赖项审核。',
			desktop: '桌面应用无法在服务器上运行。',
		},
		de: {
			title: 'Zugelassene Sidecars',
			preview: 'Alle Apps sind standardmäßig aus. Änderungen dienen nur der Vorschau und starten keine Apps.',
			tier: 'App-Kategorie',
			all: 'Alle Kategorien',
			CoreOfficeEngine: 'Office-Kernmodul',
			ThirdPartySidecar: 'Drittanbieter-Sidecar',
			OperatorDesktopOnly: 'Nur für den Betreiber-Desktop',
			apps: 'Angezeigte Apps',
			enable: 'Aktivieren',
			commit: 'Commit',
			missing: 'Keine Version festgelegt',
			Approved: 'Genehmigt',
			BlockedLicense: 'Lizenz gesperrt',
			BlockedCloudDep: 'Abhängigkeit gesperrt',
			BlockedMissingPin: 'Ungültige Prüfsumme',
			BlockedUnqualified: 'Nicht qualifiziert',
			license: 'Die App muss MIT OR Apache-2.0 angeben.',
			dependency: 'Entfernen Sie Cloud-Dienste, nicht lizenzierte oder andere verbotene Abhängigkeiten.',
			pin: 'Prüfen Sie die 40-stellige Commit-SHA und die 64-stellige SHA-256 des Archivs. Verwenden Sie kleine Hexadezimalbuchstaben.',
			qualification: 'Diese Version benötigt eine Serverfreigabe und geprüfte Abhängigkeiten.',
			desktop: 'Desktop-Apps können nicht auf dem Server ausgeführt werden.',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Badge, Select, Switch } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import {
		defaultSidecarPolicy,
		validateSidecar,
		type SidecarAdminEntry,
		type SidecarAdminSnapshot,
		type QualificationVerdict,
	} from '$lib/admin/sidecarPolicy';

	let {
		snapshot = defaultSidecarPolicy(),
		onToggle,
	}: {
		snapshot?: SidecarAdminSnapshot;
		onToggle?: (proposal: SidecarAdminEntry) => void;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const options = $derived([
		{ value: 'all', label: copy.all },
		{ value: 'CoreOfficeEngine', label: copy.CoreOfficeEngine },
		{ value: 'ThirdPartySidecar', label: copy.ThirdPartySidecar },
		{ value: 'OperatorDesktopOnly', label: copy.OperatorDesktopOnly },
	]);
	const reasons = $derived({
		Approved: '',
		BlockedLicense: copy.license,
		BlockedCloudDep: copy.dependency,
		BlockedMissingPin: copy.pin,
		BlockedUnqualified: copy.qualification,
	} satisfies Record<QualificationVerdict, string>);

	let tier = $state('all');
	// Replacing the host snapshot retires previews, including previous approvals.
	let entries = $derived(snapshot.entries);
	const visible = $derived(entries.filter((entry) => tier === 'all' || entry.tier === tier));

	function pinSummary(value: string): string {
		return typeof value === 'string' && value ? value.slice(0, 12) : '—';
	}

	function toggle(entry: SidecarAdminEntry, enabled: boolean) {
		if (!entries.includes(entry) || validateSidecar(entry) !== 'Approved') return;
		const proposal = { ...entry, enabled };
		entries = entries.map((item) => item === entry ? proposal : item);
		onToggle?.(proposal);
	}
</script>

<section class="sidecar-policy" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	<p>{copy.preview}</p>
	<div class="filters">
		<Select label={copy.tier} {options} bind:value={tier} />
		<span role="status" aria-atomic="true">{copy.apps} · {visible.length}</span>
	</div>
	<ul>
		{#each visible as entry (entry.appId)}
			{@const verdict = validateSidecar(entry)}
			{@const approved = verdict === 'Approved'}
			{@const reasonId = `${uid}-${entry.appId}-reason`}
			<li>
				<div class="identity">
					<strong>{entry.appId}</strong>
					<span>{copy[entry.tier]}</span>
					<span>{entry.license}</span>
				</div>
				<div class="assessment">
					<Badge dot variant={approved ? 'success' : 'warning'} label={copy[verdict]} />
					{#if !approved}
						<p id={reasonId}>
							{entry.tier === 'OperatorDesktopOnly' ? copy.desktop : reasons[verdict]}
						</p>
					{/if}
				</div>
				<div class="pins">
					{#if entry.pin}
						<span>{copy.commit} <code>{pinSummary(entry.pin.upstreamCommitSha)}</code></span>
						<span>SHA-256 <code>{pinSummary(entry.pin.sourceArchiveSha256)}</code></span>
					{:else}
						{copy.missing}
					{/if}
				</div>
				<Switch
					aria-label="{copy.enable} {entry.appId}"
					aria-describedby={approved ? undefined : reasonId}
					checked={approved && entry.enabled === true}
					disabled={!approved}
					onchange={(event) => toggle(entry, event.currentTarget.checked)}
				/>
			</li>
		{/each}
	</ul>
</section>

<style>
	.sidecar-policy {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
		container-type: inline-size;
	}
	h2, p, ul {
		margin: 0;
	}
	h2, strong {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}
	h2 {
		font-size: var(--text-lg);
		margin-bottom: var(--space-1);
	}
	.filters {
		display: flex;
		flex-wrap: wrap;
		align-items: end;
		gap: var(--space-3);
		margin: var(--space-4) 0;
	}
	.filters span {
		line-height: var(--control-height);
	}
	ul {
		padding: 0;
		list-style: none;
	}
	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr) minmax(0, 1fr) auto;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3) 0;
		border-top: 1px solid var(--border-default);
	}
	.identity, .assessment, .pins {
		display: flex;
		flex-direction: column;
		align-items: start;
		gap: var(--space-1);
	}
	code {
		font-family: var(--font-mono);
	}

	@container (max-width: 44rem) {
		li {
			grid-template-columns: minmax(0, 1fr) auto;
			gap: var(--space-2);
		}
		.assessment, .pins {
			grid-column: 1 / -1;
		}
		li :global(.sj-switch) {
			grid-area: 1 / 2;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		li :global(.sj-switch) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			justify-content: center;
		}
		.filters :global(.sj-select) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		li {
			border-color: CanvasText;
		}
	}
</style>
