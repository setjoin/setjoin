<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const tiers = ['CoreOfficeEngine', 'ThirdPartySidecar', 'OperatorDesktopOnly'] as const;
	const en = {
		title: 'Server sidecars',
		preview: 'All apps default to off. Switches propose changes without starting apps.',
		license: 'Required license',
		adminRequired: 'Read only. Verify administrator access to make changes.',
		csrfRequired: 'Read only. Refresh your session to obtain a CSRF token.',
		CoreOfficeEngine: 'Core Office engines',
		ThirdPartySidecar: 'Third-party sidecars',
		OperatorDesktopOnly: 'Operator desktop only',
		desktopOnly: 'Desktop only. This app cannot run on the server.',
		Approved: 'Approved',
		commit: 'Commit',
		BlockedLicense: 'License rejected',
		BlockedCloudDep: 'Forbidden dependency',
		BlockedMissingPin: 'Missing or invalid release pin',
		BlockedUnqualified: 'Release approval required',
		enable: 'Enable',
		on: 'On',
		off: 'Off',
	};
	const messages = {
		en,
		zh: {
			title: '服务器边车应用',
			preview: '所有应用默认关闭。切换开关仅提出更改建议，不会启动应用。',
			license: '所需许可证',
			adminRequired: '当前为只读模式。请验证管理员权限后再进行更改。',
			csrfRequired: '当前为只读模式。请刷新会话以获取 CSRF 令牌。',
			CoreOfficeEngine: '核心办公引擎',
			ThirdPartySidecar: '第三方边车应用',
			OperatorDesktopOnly: '仅限运维人员桌面',
			desktopOnly: '仅限桌面使用，无法在服务器上运行。',
			Approved: '已批准',
			commit: '提交',
			BlockedLicense: '许可证不符合要求',
			BlockedCloudDep: '包含禁用的依赖项',
			BlockedMissingPin: '缺少版本锁定信息或信息无效',
			BlockedUnqualified: '版本需经批准',
			enable: '启用',
			on: '开启',
			off: '关闭',
		},
		de: {
			title: 'Server-Sidecars',
			preview: 'Alle Apps sind standardmäßig aus. Die Schalter schlagen Änderungen vor und starten keine Apps.',
			license: 'Erforderliche Lizenz',
			adminRequired: 'Nur Lesezugriff. Bestätigen Sie Ihre Administratorrechte, um Änderungen vorzunehmen.',
			csrfRequired: 'Nur Lesezugriff. Aktualisieren Sie Ihre Sitzung, um ein CSRF-Token zu erhalten.',
			CoreOfficeEngine: 'Office-Kernmodule',
			ThirdPartySidecar: 'Drittanbieter-Sidecars',
			OperatorDesktopOnly: 'Nur für den Betreiber-Desktop',
			desktopOnly: 'Nur für den Desktop. Diese App kann nicht auf dem Server laufen.',
			Approved: 'Genehmigt',
			commit: 'Commit',
			BlockedLicense: 'Lizenz abgelehnt',
			BlockedCloudDep: 'Verbotene Abhängigkeit',
			BlockedMissingPin: 'Versionsbindung fehlt oder ist ungültig',
			BlockedUnqualified: 'Versionsfreigabe erforderlich',
			enable: 'Aktivieren',
			on: 'Ein',
			off: 'Aus',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { SIDECAR_LICENSE, type SidecarAdminSnapshot, type SidecarAppId } from '$lib/admin/sidecarPolicy';
	import { Switch } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import {
		proposeSidecarToggle,
		sidecarControlModel,
		type SidecarAccess,
		type SidecarProposal,
	} from './sidecarControlModel';

	let {
		snapshot = { entries: [] },
		adminProof,
		csrfToken,
		onToggle,
	}: SidecarAccess & {
		snapshot?: SidecarAdminSnapshot;
		onToggle?: (proposal: SidecarProposal) => void;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const model = $derived(sidecarControlModel(snapshot, { adminProof, csrfToken }));
	// A new assessment or session retires all local previews.
	let rows = $derived(model.rows);

	function toggle(appId: SidecarAppId, enabled: boolean) {
		const proposal = proposeSidecarToggle(snapshot, { adminProof, csrfToken }, appId, enabled);
		if (!proposal) return;
		rows = rows.map((row) => row.appId === appId ? { ...row, enabled } : row);
		onToggle?.(proposal);
	}
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	<p>{copy.preview}</p>
	<p>{copy.license} · <code>{SIDECAR_LICENSE}</code></p>
	<p id="{uid}-access" role="status">{model.blocked ? copy[model.blocked] : ''}</p>

	{#each tiers as tier (tier)}
		{@const group = rows.filter((row) => row.tier === tier)}
		<h3 id="{uid}-{tier}">{copy[tier]} <span>{group.length}</span></h3>
		<ul aria-labelledby="{uid}-{tier}">
			{#each group as row (row.appId)}
				{@const reason = `${uid}-${row.appId}-reason`}
				<li>
					<code>{row.appId}</code>
					<span id={reason} class:desktop={row.verdict === 'desktopOnly'}>
						{copy[row.verdict]}
						{#if row.commit}
							· {copy.commit} <code>{row.commit.slice(0, 12)}</code>
						{/if}
					</span>
					<div class="control">
						<span aria-hidden="true">{row.enabled ? copy.on : copy.off}</span>
						<Switch
							aria-label="{copy.enable} {row.appId}"
							aria-describedby={model.blocked ? `${reason} ${uid}-access` : reason}
							checked={row.enabled}
							disabled={row.disabled}
							onchange={(event) => toggle(row.appId, event.currentTarget.checked)}
						/>
					</div>
				</li>
			{/each}
		</ul>
	{/each}
</section>

<style>
	section {
		container-type: inline-size;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul {
		margin: 0;
	}
	h2, h3, .desktop {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}
	h2 {
		font-size: var(--text-lg);
		margin-bottom: var(--space-1);
	}
	h3 {
		font-size: var(--text-md);
		margin: var(--space-5) 0 var(--space-1);
	}
	h3 span {
		margin-inline-start: var(--space-2);
		color: var(--text-caption);
	}
	p[role="status"]:not(:empty) {
		margin-top: var(--space-2);
		color: var(--warning-fg);
	}
	ul {
		list-style: none;
		padding: 0;
	}
	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr) auto;
		align-items: center;
		column-gap: var(--space-3);
		min-height: var(--row-height);
		padding: var(--space-1) 0;
		border-top: 1px solid var(--border-default);
	}
	code {
		color: var(--text-primary);
		font-family: var(--font-mono);
	}
	.control {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}

	@container (max-width: 34rem) {
		li {
			grid-template-columns: minmax(0, 1fr) auto;
			padding: var(--space-2) 0;
		}
		.control {
			grid-area: 1 / 2 / 3;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.control :global(.sj-switch) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			justify-content: center;
		}
	}

	@media (forced-colors: active) {
		li {
			border-color: CanvasText;
		}
	}
</style>
