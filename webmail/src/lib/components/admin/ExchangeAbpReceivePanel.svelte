<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	export interface AddressBookPolicy {
		id: string;
		name: string;
		gal: string;
		oab: string;
		roomList: string;
		addressLists: readonly string[];
	}

	export interface ReceiveConnector {
		name: string;
		/** IPv4:port or [IPv6]:port, including wildcard addresses. */
		bindings: readonly string[];
		maxMessageSizeMiB: number;
		maxRecipients: number;
		authMechanisms: readonly string[];
	}

	export interface MailboxQuota {
		issueWarningMiB: number;
		prohibitSendMiB: number;
		prohibitSendReceiveMiB: number;
	}

	const messages = {
		en: {
			title: 'Exchange mail policies',
			abp: 'Address book policy (ABP)',
			unassigned: 'No ABP assigned. Directory details are hidden until a policy is assigned.',
			unresolved: 'The assigned ABP is missing, ambiguous or incomplete. Directory details are hidden.',
			gal: 'Global address list (GAL)', oab: 'Offline address book (OAB)',
			rooms: 'Room list', lists: 'Address lists',
			connectors: 'Receive connectors', noConnectors: 'No receive connector data available.',
			bindings: 'IP bindings', size: 'Max message size', recipients: 'Max recipients',
			auth: 'Authentication mechanisms', invalid: 'Invalid or missing',
			checkConnector: 'Check connector settings',
			quota: 'Mailbox quota', noQuota: 'Mailbox quota unavailable.',
			warn: 'Issue warning', send: 'Prohibit sending', receive: 'Prohibit sending and receiving',
			invalidQuota: 'Each threshold must be a positive whole number of MiB.',
			order: 'The warning limit must not exceed the send limit, which must not exceed the send and receive limit.'
		},
		zh: {
			title: 'Exchange 邮件策略',
			abp: '地址簿策略 (ABP)',
			unassigned: '未分配 ABP。分配策略前，目录详情将保持隐藏。',
			unresolved: '分配的 ABP 不存在、匹配多项或信息不完整。已隐藏目录详情。',
			gal: '全局地址列表 (GAL)', oab: '脱机地址簿 (OAB)',
			rooms: '会议室列表', lists: '地址列表',
			connectors: '接收连接器', noConnectors: '暂无接收连接器数据。',
			bindings: 'IP 绑定', size: '邮件大小上限', recipients: '收件人数上限',
			auth: '身份验证机制', invalid: '无效或缺失', checkConnector: '请检查连接器设置',
			quota: '邮箱配额', noQuota: '暂无邮箱配额数据。',
			warn: '发出警告', send: '禁止发送', receive: '禁止发送和接收',
			invalidQuota: '各阈值必须为正整数，单位为 MiB。',
			order: '警告阈值不得高于禁止发送阈值，禁止发送阈值不得高于禁止收发阈值。'
		},
		de: {
			title: 'Exchange-E-Mail-Richtlinien',
			abp: 'Adressbuchrichtlinie (ABP)',
			unassigned: 'Keine ABP zugewiesen. Verzeichnisdetails bleiben bis zur Zuweisung ausgeblendet.',
			unresolved: 'Die zugewiesene ABP fehlt, ist mehrdeutig oder unvollständig. Verzeichnisdetails sind ausgeblendet.',
			gal: 'Globale Adressliste (GAL)', oab: 'Offlineadressbuch (OAB)',
			rooms: 'Raumliste', lists: 'Adresslisten',
			connectors: 'Empfangsconnectors', noConnectors: 'Keine Daten zu Empfangsconnectors verfügbar.',
			bindings: 'IP-Bindungen', size: 'Maximale Nachrichtengröße', recipients: 'Maximale Empfängerzahl',
			auth: 'Authentifizierungsmechanismen', invalid: 'Ungültig oder fehlend',
			checkConnector: 'Connectoreinstellungen prüfen',
			quota: 'Postfachkontingent', noQuota: 'Postfachkontingent nicht verfügbar.',
			warn: 'Warnung ausgeben', send: 'Senden verbieten', receive: 'Senden und Empfangen verbieten',
			invalidQuota: 'Jeder Grenzwert muss eine positive ganze Zahl in MiB sein.',
			order: 'Die Warngrenze darf die Sendegrenze nicht überschreiten. Diese darf höchstens der Grenze für Senden und Empfangen entsprechen.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	function hasText(value: unknown): value is string {
		return typeof value === 'string' && value.trim().length > 0;
	}

	function rows<T>(values?: readonly T[]): readonly T[] {
		return Array.isArray(values) ? values : [];
	}

	function hasEntries(values: readonly string[], validate: (value: string) => boolean = hasText): boolean {
		if (!rows(values).length) return false;
		for (const value of values) {
			if (!validate(value)) return false;
		}
		return true;
	}

	function positive(value: number): boolean {
		return Number.isSafeInteger(value) && value > 0;
	}

	function validBinding(value: string): boolean {
		if (!hasText(value)) return false;
		const match = /^(\[[\da-f:.]+\]|\d+(?:\.\d+){3}):(\d{1,5})$/i.exec(value);
		if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) return false;
		const host = match[1];
		if (host.startsWith('[')) return URL.canParse(`http://${host}`);
		return host.split('.').every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
	}
</script>

<script lang="ts">
	import { locale, localeCode } from '$lib/i18n';

	// The parent supplies an authorized snapshot for the current mailbox.
	let { assignedAbpId, policies, connectors, quota }: {
		assignedAbpId?: string | null;
		policies?: readonly AddressBookPolicy[];
		connectors?: readonly ReceiveConnector[];
		quota?: MailboxQuota | null;
	} = $props();

	const uid = $props.id();
	let copy = $derived({ ...messages[$locale], number: new Intl.NumberFormat(localeCode()) });
	let policy = $derived.by(() => {
		if (!hasText(assignedAbpId)) return;
		const matches = rows(policies).filter((item) => item?.id === assignedAbpId);
		if (matches.length !== 1) return;
		const item = matches[0];
		if (hasText(item.name) && hasText(item.gal) && hasText(item.oab)
			&& hasText(item.roomList) && hasEntries(item.addressLists)) return item;
	});

	let quotaError = $derived.by(() => {
		if (!quota) return copy.noQuota;
		const { issueWarningMiB, prohibitSendMiB, prohibitSendReceiveMiB } = quota;
		if (![issueWarningMiB, prohibitSendMiB, prohibitSendReceiveMiB].every(positive)) return copy.invalidQuota;
		if (issueWarningMiB > prohibitSendMiB || prohibitSendMiB > prohibitSendReceiveMiB) return copy.order;
	});
</script>

{#snippet limit(label: string, value: number, unit = 'MiB')}
	<div>
		<dt>{label}</dt>
		<dd class:invalid={!positive(value)}>
			{#if positive(value)}{copy.number.format(value)} {unit}{:else}{copy.invalid}{/if}
		</dd>
	</div>
{/snippet}

{#snippet entries(values: readonly string[], validate: (value: string) => boolean = hasText)}
	<ul>
		{#each rows(values) as value, index (index)}
			<li>
				{#if hasText(value)}<bdi>{value}</bdi>{/if}
				{#if !validate(value)}<span class="invalid">{copy.invalid}</span>{/if}
			</li>
		{:else}
			<li class="invalid">{copy.invalid}</li>
		{/each}
	</ul>
{/snippet}

<section class="card panel" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	<section aria-labelledby="{uid}-abp">
		<h3 id="{uid}-abp">{copy.abp}</h3>
		{#if policy}
			<strong><bdi>{policy.name}</bdi></strong>
			<dl>
				<div><dt>{copy.gal}</dt><dd><bdi>{policy.gal}</bdi></dd></div>
				<div><dt>{copy.oab}</dt><dd><bdi>{policy.oab}</bdi></dd></div>
				<div><dt>{copy.rooms}</dt><dd><bdi>{policy.roomList}</bdi></dd></div>
				<div><dt>{copy.lists}</dt><dd>{@render entries(policy.addressLists)}</dd></div>
			</dl>
		{:else}
			<p role="alert">{hasText(assignedAbpId) ? copy.unresolved : copy.unassigned}</p>
		{/if}
	</section>

	<section aria-labelledby="{uid}-connectors">
		<h3 id="{uid}-connectors">{copy.connectors}</h3>
		{#each rows(connectors) as connector, index (index)}
			{@const complete = hasText(connector?.name) && hasEntries(connector.bindings, validBinding)
				&& hasEntries(connector.authMechanisms)
				&& positive(connector.maxMessageSizeMiB) && positive(connector.maxRecipients)}
			<details open>
				<summary>
					<bdi>{hasText(connector?.name) ? connector.name : copy.invalid}</bdi>
					{#if !complete}<span class="invalid">{copy.checkConnector}</span>{/if}
				</summary>
				<dl>
					<div>
						<dt>{copy.bindings}</dt>
						<dd>{@render entries(connector?.bindings, validBinding)}</dd>
					</div>
					{@render limit(copy.size, connector?.maxMessageSizeMiB)}
					{@render limit(copy.recipients, connector?.maxRecipients, '')}
					<div>
						<dt>{copy.auth}</dt>
						<dd>{@render entries(connector?.authMechanisms)}</dd>
					</div>
				</dl>
			</details>
		{:else}
			<p role="status">{copy.noConnectors}</p>
		{/each}
	</section>

	<section aria-labelledby="{uid}-quota">
		<h3 id="{uid}-quota">{copy.quota}</h3>
		{#if quotaError}<p role="alert">{quotaError}</p>{/if}
		{#if quota}
			<dl>
				{@render limit(copy.warn, quota.issueWarningMiB)}
				{@render limit(copy.send, quota.prohibitSendMiB)}
				{@render limit(copy.receive, quota.prohibitSendReceiveMiB)}
			</dl>
		{/if}
	</section>
</section>

<style>
	.panel, .panel section { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); }
	.panel { color: var(--text-primary); overflow-wrap: anywhere; gap: var(--space-4); }
	.panel section { border-top: 1px solid var(--border-default); padding-top: var(--space-4); }
	h2, h3, p, dl, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	dt, p, .invalid { font-size: var(--text-sm); color: var(--text-secondary); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dd { margin-top: var(--space-1); font-variant-numeric: tabular-nums; }
	ul { list-style: none; padding: 0; }
	details { border: 1px solid var(--border-default); border-radius: var(--radius-md); }
	details dl { padding: var(--space-3); }
	summary {
		cursor: pointer;
		font-weight: var(--weight-semibold);
		padding: var(--space-2) var(--space-3);
		background: var(--surface-sunken);
	}
	summary:hover { background: var(--surface-hover); }
	summary:active { background: var(--surface-selected); }
	summary:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	bdi + .invalid { margin-inline-start: var(--space-2); }
	.invalid, [role="alert"] { color: var(--danger-fg); }
	[role="alert"] {
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
		background: var(--danger-bg);
		padding: var(--space-3);
		border-radius: var(--radius-md);
	}
	[role="alert"]::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}

	@media (pointer: coarse), (max-width: 767px) {
		summary { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.panel, details, [role="alert"] { border: 1px solid ButtonBorder; }
		summary:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
